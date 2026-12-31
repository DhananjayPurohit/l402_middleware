use std::error::Error;
use std::sync::{Arc, Weak};
use std::time::Duration;
use tokio::sync::{Mutex};
use tokio_tungstenite::{connect_async, tungstenite::{protocol::Message}};
use futures_util::{StreamExt, SinkExt, FutureExt};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use hkdf::Hkdf;
use sha2::{Sha256, Sha512, Digest};
use secp256k1::{Secp256k1, SecretKey, PublicKey, Keypair};
use hex;
use rand::Rng;
use serde_json;
use base64;

/// Number of words in the LNC pairing phrase
const NUM_PASSPHRASE_WORDS: usize = 10;

/// Number of entropy bytes (14 bytes = 112 bits, which holds 10 * 11 = 110 bits)
const NUM_PASSPHRASE_ENTROPY_BYTES: usize = 14;

/// Bits per word in the aezeed wordlist (2048 words = 11 bits)
const BITS_PER_WORD: usize = 11;

/// scrypt parameters matching LNC
const SCRYPT_N: u32 = 65536; // 2^16
const SCRYPT_R: u32 = 8;
const SCRYPT_P: u32 = 1;
const SCRYPT_KEY_LEN: usize = 32;

/// The generator point N for SPAKE2, generated via try-and-increment with "Lightning Node Connect"
/// This is the hex-encoded compressed public key
const SPAKE2_N_HEX: &str = "0254a58cd0f31c008fd0bc9b2dd5ba586144933829f6da33ac4130b555fb5ea32c";

/// Noise protocol prologue
const LIGHTNING_NODE_CONNECT_PROLOGUE: &[u8] = b"lightning-node-connect";

/// The aezeed wordlist (BIP39 compatible)
/// This is the standard English BIP39 wordlist used by lnd/aezeed
static AEZEED_WORDLIST: &[&str] = &[
    "abandon", "ability", "able", "about", "above", "absent", "absorb", "abstract", "absurd", "abuse",
    "access", "accident", "account", "accuse", "achieve", "acid", "acoustic", "acquire", "across", "act",
    "action", "actor", "actress", "actual", "adapt", "add", "addict", "address", "adjust", "admit",
    "adult", "advance", "advice", "aerobic", "affair", "afford", "afraid", "again", "age", "agent",
    "agree", "ahead", "aim", "air", "airport", "aisle", "alarm", "album", "alcohol", "alert",
    "alien", "all", "alley", "allow", "almost", "alone", "alpha", "already", "also", "alter",
    "always", "amateur", "amazing", "among", "amount", "amused", "analyst", "anchor", "ancient", "anger",
    "angle", "angry", "animal", "ankle", "announce", "annual", "another", "answer", "antenna", "antique",
    "anxiety", "any", "apart", "apology", "appear", "apple", "approve", "april", "arch", "arctic",
    "area", "arena", "argue", "arm", "armed", "armor", "army", "around", "arrange", "arrest",
    "arrive", "arrow", "art", "artefact", "artist", "artwork", "ask", "aspect", "assault", "asset",
    "assist", "assume", "asthma", "athlete", "atom", "attack", "attend", "attitude", "attract", "auction",
    "audit", "august", "aunt", "author", "auto", "autumn", "average", "avocado", "avoid", "awake",
    "aware", "away", "awesome", "awful", "awkward", "axis", "baby", "bachelor", "bacon", "badge",
    "bag", "balance", "balcony", "ball", "bamboo", "banana", "banner", "bar", "barely", "bargain",
    "barrel", "base", "basic", "basket", "battle", "beach", "bean", "beauty", "because", "become",
    "beef", "before", "begin", "behave", "behind", "believe", "below", "belt", "bench", "benefit",
    "best", "betray", "better", "between", "beyond", "bicycle", "bid", "bike", "bind", "biology",
    "bird", "birth", "bitter", "black", "blade", "blame", "blanket", "blast", "bleak", "bless",
    "blind", "blood", "blossom", "blouse", "blue", "blur", "blush", "board", "boat", "body",
    "boil", "bomb", "bone", "bonus", "book", "boost", "border", "boring", "borrow", "boss",
    "bottom", "bounce", "box", "boy", "bracket", "brain", "brand", "brass", "brave", "bread",
    "breeze", "brick", "bridge", "brief", "bright", "bring", "brisk", "broccoli", "broken", "bronze",
    "broom", "brother", "brown", "brush", "bubble", "buddy", "budget", "buffalo", "build", "bulb",
    "bulk", "bullet", "bundle", "bunker", "burden", "burger", "burst", "bus", "business", "busy",
    "butter", "buyer", "buzz", "cabbage", "cabin", "cable", "cactus", "cage", "cake", "call",
    "calm", "camera", "camp", "can", "canal", "cancel", "candy", "cannon", "canoe", "canvas",
    "canyon", "capable", "capital", "captain", "car", "carbon", "card", "cargo", "carpet", "carry",
    "cart", "case", "cash", "casino", "castle", "casual", "cat", "catalog", "catch", "category",
    "cattle", "caught", "cause", "caution", "cave", "ceiling", "celery", "cement", "census", "century",
    "cereal", "certain", "chair", "chalk", "champion", "change", "chaos", "chapter", "charge", "chase",
    "chat", "cheap", "check", "cheese", "chef", "cherry", "chest", "chicken", "chief", "child",
    "chimney", "choice", "choose", "chronic", "chuckle", "chunk", "churn", "cigar", "cinnamon", "circle",
    "citizen", "city", "civil", "claim", "clap", "clarify", "claw", "clay", "clean", "clerk",
    "clever", "click", "client", "cliff", "climb", "clinic", "clip", "clock", "clog", "close",
    "cloth", "cloud", "clown", "club", "clump", "cluster", "clutch", "coach", "coast", "coconut",
    "code", "coffee", "coil", "coin", "collect", "color", "column", "combine", "come", "comfort",
    "comic", "common", "company", "concert", "conduct", "confirm", "congress", "connect", "consider", "control",
    "convince", "cook", "cool", "copper", "copy", "coral", "core", "corn", "correct", "cost",
    "cotton", "couch", "country", "couple", "course", "cousin", "cover", "coyote", "crack", "cradle",
    "craft", "cram", "crane", "crash", "crater", "crawl", "crazy", "cream", "credit", "creek",
    "crew", "cricket", "crime", "crisp", "critic", "crop", "cross", "crouch", "crowd", "crucial",
    "cruel", "cruise", "crumble", "crunch", "crush", "cry", "crystal", "cube", "culture", "cup",
    "cupboard", "curious", "current", "curtain", "curve", "cushion", "custom", "cute", "cycle", "dad",
    "damage", "damp", "dance", "danger", "daring", "dash", "daughter", "dawn", "day", "deal",
    "debate", "debris", "decade", "december", "decide", "decline", "decorate", "decrease", "deer", "defense",
    "define", "defy", "degree", "delay", "deliver", "demand", "demise", "denial", "dentist", "deny",
    "depart", "depend", "deposit", "depth", "deputy", "derive", "describe", "desert", "design", "desk",
    "despair", "destroy", "detail", "detect", "develop", "device", "devote", "diagram", "dial", "diamond",
    "diary", "dice", "diesel", "diet", "differ", "digital", "dignity", "dilemma", "dinner", "dinosaur",
    "direct", "dirt", "disagree", "discover", "disease", "dish", "dismiss", "disorder", "display", "distance",
    "divert", "divide", "divorce", "dizzy", "doctor", "document", "dog", "doll", "dolphin", "domain",
    "donate", "donkey", "donor", "door", "dose", "double", "dove", "draft", "dragon", "drama",
    "drastic", "draw", "dream", "dress", "drift", "drill", "drink", "drip", "drive", "drop",
    "drum", "dry", "duck", "dumb", "dune", "during", "dust", "dutch", "duty", "dwarf",
    "dynamic", "eager", "eagle", "early", "earn", "earth", "easily", "east", "easy", "echo",
    "ecology", "economy", "edge", "edit", "educate", "effort", "egg", "eight", "either", "elbow",
    "elder", "electric", "elegant", "element", "elephant", "elevator", "elite", "else", "embark", "embody",
    "embrace", "emerge", "emotion", "employ", "empower", "empty", "enable", "enact", "end", "endless",
    "endorse", "enemy", "energy", "enforce", "engage", "engine", "enhance", "enjoy", "enlist", "enough",
    "enrich", "enroll", "ensure", "enter", "entire", "entry", "envelope", "episode", "equal", "equip",
    "era", "erase", "erode", "erosion", "error", "erupt", "escape", "essay", "essence", "estate",
    "eternal", "ethics", "evidence", "evil", "evoke", "evolve", "exact", "example", "excess", "exchange",
    "excite", "exclude", "excuse", "execute", "exercise", "exhaust", "exhibit", "exile", "exist", "exit",
    "exotic", "expand", "expect", "expire", "explain", "expose", "express", "extend", "extra", "eye",
    "eyebrow", "fabric", "face", "faculty", "fade", "faint", "faith", "fall", "false", "fame",
    "family", "famous", "fan", "fancy", "fantasy", "farm", "fashion", "fat", "fatal", "father",
    "fatigue", "fault", "favorite", "feature", "february", "federal", "fee", "feed", "feel", "female",
    "fence", "festival", "fetch", "fever", "few", "fiber", "fiction", "field", "figure", "file",
    "film", "filter", "final", "find", "fine", "finger", "finish", "fire", "firm", "first",
    "fiscal", "fish", "fit", "fitness", "fix", "flag", "flame", "flash", "flat", "flavor",
    "flee", "flight", "flip", "float", "flock", "floor", "flower", "fluid", "flush", "fly",
    "foam", "focus", "fog", "foil", "fold", "follow", "food", "foot", "force", "forest",
    "forget", "fork", "fortune", "forum", "forward", "fossil", "foster", "found", "fox", "fragile",
    "frame", "frequent", "fresh", "friend", "fringe", "frog", "front", "frost", "frown", "frozen",
    "fruit", "fuel", "fun", "funny", "furnace", "fury", "future", "gadget", "gain", "galaxy",
    "gallery", "game", "gap", "garage", "garbage", "garden", "garlic", "garment", "gas", "gasp",
    "gate", "gather", "gauge", "gaze", "general", "genius", "genre", "gentle", "genuine", "gesture",
    "ghost", "giant", "gift", "giggle", "ginger", "giraffe", "girl", "give", "glad", "glance",
    "glare", "glass", "glide", "glimpse", "globe", "gloom", "glory", "glove", "glow", "glue",
    "goat", "goddess", "gold", "good", "goose", "gorilla", "gospel", "gossip", "govern", "gown",
    "grab", "grace", "grain", "grant", "grape", "grass", "gravity", "great", "green", "grid",
    "grief", "grit", "grocery", "group", "grow", "grunt", "guard", "guess", "guide", "guilt",
    "guitar", "gun", "gym", "habit", "hair", "half", "hammer", "hamster", "hand", "happy",
    "harbor", "hard", "harsh", "harvest", "hat", "have", "hawk", "hazard", "head", "health",
    "heart", "heavy", "hedgehog", "height", "hello", "helmet", "help", "hen", "hero", "hidden",
    "high", "hill", "hint", "hip", "hire", "history", "hobby", "hockey", "hold", "hole",
    "holiday", "hollow", "home", "honey", "hood", "hope", "horn", "horror", "horse", "hospital",
    "host", "hotel", "hour", "hover", "hub", "huge", "human", "humble", "humor", "hundred",
    "hungry", "hunt", "hurdle", "hurry", "hurt", "husband", "hybrid", "ice", "icon", "idea",
    "identify", "idle", "ignore", "ill", "illegal", "illness", "image", "imitate", "immense", "immune",
    "impact", "impose", "improve", "impulse", "inch", "include", "income", "increase", "index", "indicate",
    "indoor", "industry", "infant", "inflict", "inform", "inhale", "inherit", "initial", "inject", "injury",
    "inmate", "inner", "innocent", "input", "inquiry", "insane", "insect", "inside", "inspire", "install",
    "intact", "interest", "into", "invest", "invite", "involve", "iron", "island", "isolate", "issue",
    "item", "ivory", "jacket", "jaguar", "jar", "jazz", "jealous", "jeans", "jelly", "jewel",
    "job", "join", "joke", "journey", "joy", "judge", "juice", "jump", "jungle", "junior",
    "junk", "just", "kangaroo", "keen", "keep", "ketchup", "key", "kick", "kid", "kidney",
    "kind", "kingdom", "kiss", "kit", "kitchen", "kite", "kitten", "kiwi", "knee", "knife",
    "knock", "know", "lab", "label", "labor", "ladder", "lady", "lake", "lamp", "language",
    "laptop", "large", "later", "latin", "laugh", "laundry", "lava", "law", "lawn", "lawsuit",
    "layer", "lazy", "leader", "leaf", "learn", "leave", "lecture", "left", "leg", "legal",
    "legend", "leisure", "lemon", "lend", "length", "lens", "leopard", "lesson", "letter", "level",
    "liar", "liberty", "library", "license", "life", "lift", "light", "like", "limb", "limit",
    "link", "lion", "liquid", "list", "little", "live", "lizard", "load", "loan", "lobster",
    "local", "lock", "logic", "lonely", "long", "loop", "lottery", "loud", "lounge", "love",
    "loyal", "lucky", "luggage", "lumber", "lunar", "lunch", "luxury", "lyrics", "machine", "mad",
    "magic", "magnet", "maid", "mail", "main", "major", "make", "mammal", "man", "manage",
    "mandate", "mango", "mansion", "manual", "maple", "marble", "march", "margin", "marine", "market",
    "marriage", "mask", "mass", "master", "match", "material", "math", "matrix", "matter", "maximum",
    "maze", "meadow", "mean", "measure", "meat", "mechanic", "medal", "media", "melody", "melt",
    "member", "memory", "mention", "menu", "mercy", "merge", "merit", "merry", "mesh", "message",
    "metal", "method", "middle", "midnight", "milk", "million", "mimic", "mind", "minimum", "minor",
    "minute", "miracle", "mirror", "misery", "miss", "mistake", "mix", "mixed", "mixture", "mobile",
    "model", "modify", "mom", "moment", "monitor", "monkey", "monster", "month", "moon", "moral",
    "more", "morning", "mosquito", "mother", "motion", "motor", "mountain", "mouse", "move", "movie",
    "much", "muffin", "mule", "multiply", "muscle", "museum", "mushroom", "music", "must", "mutual",
    "myself", "mystery", "myth", "naive", "name", "napkin", "narrow", "nasty", "nation", "nature",
    "near", "neck", "need", "negative", "neglect", "neither", "nephew", "nerve", "nest", "net",
    "network", "neutral", "never", "news", "next", "nice", "night", "noble", "noise", "nominee",
    "noodle", "normal", "north", "nose", "notable", "note", "nothing", "notice", "novel", "now",
    "nuclear", "number", "nurse", "nut", "oak", "obey", "object", "oblige", "obscure", "observe",
    "obtain", "obvious", "occur", "ocean", "october", "odor", "off", "offer", "office", "often",
    "oil", "okay", "old", "olive", "olympic", "omit", "once", "one", "onion", "online",
    "only", "open", "opera", "opinion", "oppose", "option", "orange", "orbit", "orchard", "order",
    "ordinary", "organ", "orient", "original", "orphan", "ostrich", "other", "outdoor", "outer", "output",
    "outside", "oval", "oven", "over", "own", "owner", "oxygen", "oyster", "ozone", "pact",
    "paddle", "page", "pair", "palace", "palm", "panda", "panel", "panic", "panther", "paper",
    "parade", "parent", "park", "parrot", "party", "pass", "patch", "path", "patient", "patrol",
    "pattern", "pause", "pave", "payment", "peace", "peanut", "pear", "peasant", "pelican", "pen",
    "penalty", "pencil", "people", "pepper", "perfect", "permit", "person", "pet", "phone", "photo",
    "phrase", "physical", "piano", "picnic", "picture", "piece", "pig", "pigeon", "pill", "pilot",
    "pink", "pioneer", "pipe", "pistol", "pitch", "pizza", "place", "planet", "plastic", "plate",
    "play", "please", "pledge", "pluck", "plug", "plunge", "poem", "poet", "point", "polar",
    "pole", "police", "pond", "pony", "pool", "popular", "portion", "position", "possible", "post",
    "potato", "pottery", "poverty", "powder", "power", "practice", "praise", "predict", "prefer", "prepare",
    "present", "pretty", "prevent", "price", "pride", "primary", "print", "priority", "prison", "private",
    "prize", "problem", "process", "produce", "profit", "program", "project", "promote", "proof", "property",
    "prosper", "protect", "proud", "provide", "public", "pudding", "pull", "pulp", "pulse", "pumpkin",
    "punch", "pupil", "puppy", "purchase", "purity", "purpose", "purse", "push", "put", "puzzle",
    "pyramid", "quality", "quantum", "quarter", "question", "quick", "quit", "quiz", "quote", "rabbit",
    "raccoon", "race", "rack", "radar", "radio", "rail", "rain", "raise", "rally", "ramp",
    "ranch", "random", "range", "rapid", "rare", "rate", "rather", "raven", "raw", "razor",
    "ready", "real", "reason", "rebel", "rebuild", "recall", "receive", "recipe", "record", "recycle",
    "reduce", "reflect", "reform", "refuse", "region", "regret", "regular", "reject", "relax", "release",
    "relief", "rely", "remain", "remember", "remind", "remove", "render", "renew", "rent", "reopen",
    "repair", "repeat", "replace", "report", "require", "rescue", "resemble", "resist", "resource", "response",
    "result", "retire", "retreat", "return", "reunion", "reveal", "review", "reward", "rhythm", "rib",
    "ribbon", "rice", "rich", "ride", "ridge", "rifle", "right", "rigid", "ring", "riot",
    "ripple", "risk", "ritual", "rival", "river", "road", "roast", "robot", "robust", "rocket",
    "romance", "roof", "rookie", "room", "rose", "rotate", "rough", "round", "route", "royal",
    "rubber", "rude", "rug", "rule", "run", "runway", "rural", "sad", "saddle", "sadness",
    "safe", "sail", "salad", "salmon", "salon", "salt", "salute", "same", "sample", "sand",
    "satisfy", "satoshi", "sauce", "sausage", "save", "say", "scale", "scan", "scare", "scatter",
    "scene", "scheme", "school", "science", "scissors", "scorpion", "scout", "scrap", "screen", "script",
    "scrub", "sea", "search", "season", "seat", "second", "secret", "section", "security", "seed",
    "seek", "segment", "select", "sell", "seminar", "senior", "sense", "sentence", "series", "service",
    "session", "settle", "setup", "seven", "shadow", "shaft", "shallow", "share", "shed", "shell",
    "sheriff", "shield", "shift", "shine", "ship", "shiver", "shock", "shoe", "shoot", "shop",
    "short", "shoulder", "shove", "shrimp", "shrug", "shuffle", "shy", "sibling", "sick", "side",
    "siege", "sight", "sign", "silent", "silk", "silly", "silver", "similar", "simple", "since",
    "sing", "siren", "sister", "situate", "six", "size", "skate", "sketch", "ski", "skill",
    "skin", "skirt", "skull", "slab", "slam", "sleep", "slender", "slice", "slide", "slight",
    "slim", "slogan", "slot", "slow", "slush", "small", "smart", "smile", "smoke", "smooth",
    "snack", "snake", "snap", "sniff", "snow", "soap", "soccer", "social", "sock", "soda",
    "soft", "solar", "soldier", "solid", "solution", "solve", "someone", "song", "soon", "sorry",
    "sort", "soul", "sound", "soup", "source", "south", "space", "spare", "spatial", "spawn",
    "speak", "special", "speed", "spell", "spend", "sphere", "spice", "spider", "spike", "spin",
    "spirit", "split", "spoil", "sponsor", "spoon", "sport", "spot", "spray", "spread", "spring",
    "spy", "square", "squeeze", "squirrel", "stable", "stadium", "staff", "stage", "stairs", "stamp",
    "stand", "start", "state", "stay", "steak", "steel", "stem", "step", "stereo", "stick",
    "still", "sting", "stock", "stomach", "stone", "stool", "story", "stove", "strategy", "street",
    "strike", "strong", "struggle", "student", "stuff", "stumble", "style", "subject", "submit", "subway",
    "success", "such", "sudden", "suffer", "sugar", "suggest", "suit", "summer", "sun", "sunny",
    "sunset", "super", "supply", "supreme", "sure", "surface", "surge", "surprise", "surround", "survey",
    "suspect", "sustain", "swallow", "swamp", "swap", "swarm", "swear", "sweet", "swift", "swim",
    "swing", "switch", "sword", "symbol", "symptom", "syrup", "system", "table", "tackle", "tag",
    "tail", "talent", "talk", "tank", "tape", "target", "task", "taste", "tattoo", "taxi",
    "teach", "team", "tell", "ten", "tenant", "tennis", "tent", "term", "test", "text",
    "thank", "that", "theme", "then", "theory", "there", "they", "thing", "this", "thought",
    "three", "thrive", "throw", "thumb", "thunder", "ticket", "tide", "tiger", "tilt", "timber",
    "time", "tiny", "tip", "tired", "tissue", "title", "toast", "tobacco", "today", "toddler",
    "toe", "together", "toilet", "token", "tomato", "tomorrow", "tone", "tongue", "tonight", "tool",
    "tooth", "top", "topic", "topple", "torch", "tornado", "tortoise", "toss", "total", "tourist",
    "toward", "tower", "town", "toy", "track", "trade", "traffic", "tragic", "train", "transfer",
    "trap", "trash", "travel", "tray", "treat", "tree", "trend", "trial", "tribe", "trick",
    "trigger", "trim", "trip", "trophy", "trouble", "truck", "true", "truly", "trumpet", "trust",
    "truth", "try", "tube", "tuition", "tumble", "tuna", "tunnel", "turkey", "turn", "turtle",
    "twelve", "twenty", "twice", "twin", "twist", "two", "type", "typical", "ugly", "umbrella",
    "unable", "unaware", "uncle", "uncover", "under", "undo", "unfair", "unfold", "unhappy", "uniform",
    "unique", "unit", "universe", "unknown", "unlock", "until", "unusual", "unveil", "update", "upgrade",
    "uphold", "upon", "upper", "upset", "urban", "urge", "usage", "use", "used", "useful",
    "useless", "usual", "utility", "vacant", "vacuum", "vague", "valid", "valley", "valve", "van",
    "vanish", "vapor", "various", "vast", "vault", "vehicle", "velvet", "vendor", "venture", "venue",
    "verb", "verify", "version", "very", "vessel", "veteran", "viable", "vibrant", "vicious", "victory",
    "video", "view", "village", "vintage", "violin", "virtual", "virus", "visa", "visit", "visual",
    "vital", "vivid", "vocal", "voice", "void", "volcano", "volume", "vote", "voyage", "wage",
    "wagon", "wait", "walk", "wall", "walnut", "want", "warfare", "warm", "warrior", "wash",
    "wasp", "waste", "water", "wave", "way", "wealth", "weapon", "wear", "weasel", "weather",
    "web", "wedding", "weekend", "weird", "welcome", "west", "wet", "whale", "what", "wheat",
    "wheel", "when", "where", "whip", "whisper", "wide", "width", "wife", "wild", "will",
    "win", "window", "wine", "wing", "wink", "winner", "winter", "wire", "wisdom", "wise",
    "wish", "witness", "wolf", "woman", "wonder", "wood", "wool", "word", "work", "world",
    "worry", "worth", "wrap", "wreck", "wrestle", "wrist", "write", "wrong", "yard", "year",
    "yellow", "you", "young", "youth", "zebra", "zero", "zone", "zoo",
];

/// Create a reverse word map for word -> index lookup
fn get_word_index(word: &str) -> Option<usize> {
    AEZEED_WORDLIST.iter().position(|&w| w == word)
}

/// LNC Pairing phrase data structure
#[derive(Debug, Clone)]
pub struct LNCPairingData {
    pub mnemonic: Option<String>,
    pub passphrase_entropy: Vec<u8>,
    pub stream_id: Vec<u8>,
    pub local_keypair: Keypair,
    pub mailbox_server: String,
}

/// Convert 10 mnemonic words to 14 bytes of entropy
/// Each word represents 11 bits, 10 words = 110 bits
/// We pack these into 14 bytes (112 bits), with the last 2 bits unused
fn mnemonic_to_entropy(words: &[&str]) -> Result<[u8; NUM_PASSPHRASE_ENTROPY_BYTES], Box<dyn Error + Send + Sync>> {
    if words.len() != NUM_PASSPHRASE_WORDS {
        return Err(format!("Expected {} words, got {}", NUM_PASSPHRASE_WORDS, words.len()).into());
    }

    // Convert words to bit indices
    let mut bits: Vec<bool> = Vec::with_capacity(NUM_PASSPHRASE_WORDS * BITS_PER_WORD);
    
    for word in words {
        let word_lower = word.to_lowercase();
        let index = get_word_index(&word_lower)
            .ok_or_else(|| format!("Unknown word in mnemonic: {}", word))?;
        
        // Each word is 11 bits
        for i in (0..BITS_PER_WORD).rev() {
            bits.push((index >> i) & 1 == 1);
        }
    }

    // Pack bits into bytes
    let mut entropy = [0u8; NUM_PASSPHRASE_ENTROPY_BYTES];
    for (i, chunk) in bits.chunks(8).enumerate() {
        if i >= NUM_PASSPHRASE_ENTROPY_BYTES {
            break;
        }
        let mut byte = 0u8;
        for (j, &bit) in chunk.iter().enumerate() {
            if bit {
                byte |= 1 << (7 - j);
            }
        }
        entropy[i] = byte;
    }

    Ok(entropy)
}

/// Stretch the passphrase entropy using scrypt (matching LNC's parameters)
fn stretch_passphrase(passphrase_entropy: &[u8]) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>> {
    use scrypt::{scrypt, Params};
    
    // LNC uses passphrase_entropy as both input and salt
    let params = Params::new(
        (SCRYPT_N as f64).log2() as u8, // log2(N)
        SCRYPT_R,
        SCRYPT_P,
    ).map_err(|e| format!("Invalid scrypt params: {}", e))?;

    // scrypt derives the key length from the output buffer
    let mut output = vec![0u8; SCRYPT_KEY_LEN];
    scrypt(passphrase_entropy, passphrase_entropy, &params, &mut output)
        .map_err(|e| format!("scrypt failed: {}", e))?;
    
    Ok(output)
}

/// Derive the 64-byte stream ID from passphrase entropy using SHA-512
fn derive_stream_id(passphrase_entropy: &[u8]) -> Vec<u8> {
    let mut hasher = Sha512::new();
    hasher.update(passphrase_entropy);
    hasher.finalize().to_vec()
}

/// Parse the LNC pairing phrase - accepts 10-word mnemonic phrase
pub fn parse_pairing_phrase(phrase: &str) -> Result<LNCPairingData, Box<dyn Error + Send + Sync>> {
    let phrase = phrase.trim();
    
    // Parse as mnemonic phrase (10 words)
    let words: Vec<&str> = phrase.split_whitespace().collect();
    if words.len() != NUM_PASSPHRASE_WORDS {
        return Err(format!(
            "Invalid pairing phrase: expected {} words, got {} words",
            NUM_PASSPHRASE_WORDS, words.len()
        ).into());
    }
    
    // Convert mnemonic to entropy bytes
    let passphrase_entropy = mnemonic_to_entropy(&words)?;
    
    // Never log the entropy — stream ID and SPAKE2 passphrase both derive from it.
    eprintln!("Passphrase entropy: {} bytes", passphrase_entropy.len());
    
    // Derive stream ID from passphrase entropy using SHA-512
    let stream_id = derive_stream_id(&passphrase_entropy);
    eprintln!("Stream ID: {} bytes", stream_id.len());
    
    // Generate a new local keypair for the session
    // In a real implementation, this should be persisted and reused
    let secp = Secp256k1::new();
    let mut secret_bytes = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut secret_bytes);
    let secret_key = SecretKey::from_slice(&secret_bytes)
        .map_err(|e| format!("Failed to create secret key: {}", e))?;
    let keypair = Keypair::from_secret_key(&secp, &secret_key);
    
    eprintln!("Local public key: {}", hex::encode(keypair.public_key().serialize()));
    
    Ok(LNCPairingData {
        mnemonic: Some(phrase.to_string()),
        passphrase_entropy: passphrase_entropy.to_vec(),
        stream_id,
        local_keypair: keypair,
        mailbox_server: std::env::var("LNC_MAILBOX_SERVER")
            .unwrap_or_else(|_| "ws://127.0.0.1:8085".to_string()),
    })
}

/// Parse the LNC pairing phrase from raw entropy hex
pub fn parse_pairing_phrase_from_entropy(entropy_hex: &str) -> Result<LNCPairingData, Box<dyn Error + Send + Sync>> {
    let passphrase_entropy = hex::decode(entropy_hex.trim())
        .map_err(|e| format!("Invalid entropy hex: {}", e))?;
    // Anything else is no pairing secret, and a short one could be guessed.
    if passphrase_entropy.len() != NUM_PASSPHRASE_ENTROPY_BYTES {
        return Err(format!(
            "Invalid pairing secret: expected {} bytes, got {}",
            NUM_PASSPHRASE_ENTROPY_BYTES, passphrase_entropy.len()
        ).into());
    }
    
    // Never log the entropy — stream ID and SPAKE2 passphrase both derive from it.
    eprintln!("Passphrase entropy: {} bytes", passphrase_entropy.len());
    
    let stream_id = derive_stream_id(&passphrase_entropy);
    eprintln!("Stream ID: {} bytes", stream_id.len());
    
    let secp = Secp256k1::new();
    let mut secret_bytes = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut secret_bytes);
    let secret_key = SecretKey::from_slice(&secret_bytes)
        .map_err(|e| format!("Failed to create secret key: {}", e))?;
    let keypair = Keypair::from_secret_key(&secp, &secret_key);
    
    Ok(LNCPairingData {
        mnemonic: None,
        passphrase_entropy,
        stream_id,
        local_keypair: keypair,
        mailbox_server: std::env::var("LNC_MAILBOX_SERVER")
            .unwrap_or_else(|_| "ws://127.0.0.1:8085".to_string()),
    })
}

/// How long to try for a session, retries included. A node only accepts a new session
/// after it noticed that the old one is gone, which can take it about 13 seconds.
const CONNECT_DEADLINE: Duration = Duration::from_secs(if cfg!(test) { 3 } else { 60 });

/// How long to wait for an answer to a GoBN SYN before sending it again.
const SYN_TIMEOUT: Duration = Duration::from_secs(2);

/// How many times lightning-node-connect uses a transport key before replacing it.
const KEY_ROTATION_INTERVAL: u64 = 1000;

/// One direction of the encrypted transport after the handshake.
///
/// Both ends count how often a key was used and replace it at the same moment, with
/// `(salt, key) = HKDF(salt, key)` as in BOLT #8. Nonces are implicit, so a frame that
/// was sealed with the wrong key or nonce can't be read by the other end.
#[derive(Clone)]
struct TransportCipher {
    salt: [u8; 32],
    key: [u8; 32],
    nonce: u64,
}

impl TransportCipher {
    fn new(salt: [u8; 32], key: [u8; 32]) -> Self {
        Self { salt, key, nonce: 0 }
    }

    fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, chacha20poly1305::Error> {
        let sealed = self.cipher().encrypt(&self.nonce_bytes(), plaintext)?;
        self.advance();
        Ok(sealed)
    }

    fn open(&mut self, sealed: &[u8]) -> Result<Vec<u8>, chacha20poly1305::Error> {
        let plaintext = self.cipher().decrypt(&self.nonce_bytes(), sealed)?;
        self.advance();
        Ok(plaintext)
    }

    fn cipher(&self) -> ChaCha20Poly1305 {
        ChaCha20Poly1305::new(&self.key.into())
    }

    fn nonce_bytes(&self) -> Nonce {
        let mut nonce = Nonce::default();
        nonce[4..].copy_from_slice(&self.nonce.to_le_bytes());
        nonce
    }

    fn advance(&mut self) {
        self.nonce += 1;
        if self.nonce == KEY_ROTATION_INTERVAL {
            let mut okm = [0u8; 64];
            Hkdf::<Sha256>::new(Some(&self.salt), &self.key)
                .expand(&[], &mut okm)
                .expect("64 bytes is a valid HKDF output length");
            self.salt.copy_from_slice(&okm[..32]);
            self.key.copy_from_slice(&okm[32..]);
            self.nonce = 0;
        }
    }
}

/// Represents an LNC mailbox connection
pub struct LNCMailbox {
    passphrase_entropy: Vec<u8>,
    stretched_passphrase: Option<Vec<u8>>,
    stream_id: Vec<u8>,
    local_keypair: Keypair,
    // The node's static key, once the node has switched from the passphrase to the static keys
    paired_with: Option<PublicKey>,
    shared_secret: Option<[u8; 32]>,
    mailbox_server: String,
    
    // Separate ciphers for sending and receiving (Noise protocol requirement)
    send_cipher: Option<TransportCipher>,
    recv_cipher: Option<TransportCipher>,
    
    /// Authentication data received from server in Act 2 (to be sent as gRPC metadata)
    pub auth_data: Option<String>,
    
    // Only whoever uses the connection keeps it alive, so an ended one can't be handed out again.
    connection: Weak<Mutex<MailboxConnection>>,
}

struct HandshakeParams {
    noise_state: NoiseHandshakeState,
    act1_msg: Vec<u8>,
}

impl LNCMailbox {
    pub fn new(
        pairing_data: LNCPairingData,
        mailbox_server: Option<String>,
    ) -> Result<Self, Box<dyn Error + Send + Sync>> {
        let server = mailbox_server.unwrap_or(pairing_data.mailbox_server);
        
        Ok(Self {
            passphrase_entropy: pairing_data.passphrase_entropy,
            stretched_passphrase: None,
            stream_id: pairing_data.stream_id,
            local_keypair: pairing_data.local_keypair,
            paired_with: None,
            shared_secret: None,
            mailbox_server: server,
            send_cipher: None,
            recv_cipher: None,
            auth_data: None,
            connection: Weak::new(),
        })
    }
    
    /// Encrypt a message using the send cipher and implicit nonce
    /// Implements the Noise Machine's length-prefixed framing:
    /// 1. Encrypt 2-byte length header -> 18 bytes (2 + 16 MAC)
    /// 2. Encrypt message body -> N + 16 bytes
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>> {
        eprintln!("🔒 Encrypting {} bytes to send", plaintext.len());
        
        let cipher = self.send_cipher.as_mut()
            .ok_or("Send cipher not initialized. Complete the Noise handshake before encrypting.")?;
        
        if plaintext.len() > 65535 {
            return Err("Message too large (max 65535 bytes)".into());
        }
        
        // Step 1: Encrypt the length header (2 bytes)
        let length = plaintext.len() as u16;
        let length_bytes = length.to_be_bytes();
        
        let encrypted_header = cipher.seal(&length_bytes)
            .map_err(|e| format!("Failed to encrypt length header: {}", e))?;
        
        eprintln!("   📏 Encrypted length header: {} bytes -> {} bytes", length_bytes.len(), encrypted_header.len());
        
        // Step 2: Encrypt the message body
        let encrypted_body = cipher.seal(plaintext)
            .map_err(|e| format!("Failed to encrypt body: {}", e))?;
        
        eprintln!("   📦 Encrypted body: {} bytes -> {} bytes", plaintext.len(), encrypted_body.len());
        
        // Combine header + body
        let mut result = Vec::with_capacity(encrypted_header.len() + encrypted_body.len());
        result.extend_from_slice(&encrypted_header);
        result.extend_from_slice(&encrypted_body);
        
        Ok(result)
    }
    
    /// Decrypt a message using the recv cipher and implicit nonce
    /// Implements the Noise Machine's length-prefixed framing:
    /// 1. Decrypt 18-byte length header -> 2 bytes length
    /// 2. Decrypt (length + 16) bytes body -> length bytes plaintext
    ///
    /// The cipher only moves on once a whole frame was read, so after an "Incomplete
    /// message" error the same frame can be tried again when more of it has arrived.
    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>> {
        let mut cipher = self.recv_cipher.clone()
            .ok_or("Recv cipher not initialized")?;
        
        // Minimum size: 18 bytes (encrypted header with MAC)
        if ciphertext.len() < 18 {
            return Err(format!("Ciphertext too short: {} bytes (need at least 18)", ciphertext.len()).into());
        }
        
        // Step 1: Decrypt the length header (first 18 bytes: 2 bytes + 16-byte MAC)
        let encrypted_header = &ciphertext[0..18];
        
        let length_bytes = cipher.open(encrypted_header)
            .map_err(|e| format!("Failed to decrypt length header: {}", e))?;
        
        if length_bytes.len() != 2 {
            return Err(format!("Invalid length header size: {}", length_bytes.len()).into());
        }
        
        let expected_length = u16::from_be_bytes([length_bytes[0], length_bytes[1]]) as usize;
        eprintln!("   📏 Decrypted length header: expecting {} bytes of data", expected_length);
        
        // Step 2: Decrypt the body (expected_length + 16-byte MAC)
        let expected_body_len = expected_length + 16;
        if ciphertext.len() < 18 + expected_body_len {
            return Err(format!(
                "Incomplete message: have {} bytes, need {} (18 header + {} body)",
                ciphertext.len(), 18 + expected_body_len, expected_body_len
            ).into());
        }
        
        let encrypted_body = &ciphertext[18..18 + expected_body_len];
        
        let plaintext = cipher.open(encrypted_body)
            .map_err(|e| format!("Failed to decrypt body: {}", e))?;
        self.recv_cipher = Some(cipher);
        
        eprintln!("🔓 Decrypted {} bytes from server", plaintext.len());
        
        if plaintext.len() != expected_length {
            return Err(format!(
                "Length mismatch: header said {} bytes, but got {} bytes",
                expected_length, plaintext.len()
            ).into());
        }
        
        Ok(plaintext)
    }
    
    /// The stream IDs of a session at the relay: (server to client, client to server).
    /// Same as `ConnData.SID` and `GetSID` in the reference implementation.
    fn stream_ids(&self, paired_with: Option<PublicKey>) -> Result<([u8; 64], [u8; 64]), Box<dyn Error + Send + Sync>> {
        let receive_sid: [u8; 64] = match paired_with {
            Some(node) => {
                let shared = secp256k1::ecdh::SharedSecret::new(&node, &self.local_keypair.secret_key());
                // HKDF-Extract(salt, input) is HMAC(key = salt, message = input).
                let (entropy, _) = Hkdf::<Sha256>::extract(Some(&shared.secret_bytes()), b"mailbox");
                Sha512::digest(entropy).into()
            }
            None => self.stream_id.as_slice().try_into().map_err(|_| "The stream ID must have 64 bytes")?,
        };
        let mut send_sid = receive_sid;
        send_sid[63] ^= 0x01;
        Ok((receive_sid, send_sid))
    }
    
    /// The current connection, or a new one if there is none.
    ///
    /// A connection lives as long as someone holds the returned `Arc`.
    pub async fn get_connection(&mut self) -> Result<Arc<Mutex<MailboxConnection>>, Box<dyn Error + Send + Sync>> {
        match self.connection.upgrade() {
            Some(connection) => Ok(connection),
            None => self.connect_to_mailbox().await,
        }
    }
    
    /// Start a new session with the node. The node drops the previous one, if there was any.
    pub async fn connect_to_mailbox(&mut self) -> Result<Arc<Mutex<MailboxConnection>>, Box<dyn Error + Send + Sync>> {
        // The relay answers for the node and may never do so, at any step of the way.
        tokio::time::timeout(CONNECT_DEADLINE, self.connect_with_retries())
            .await
            .map_err(|_| format!("No LNC session after {} seconds", CONNECT_DEADLINE.as_secs()))?
    }
    
    /// The passphrase only works once. After that first session, both ends know each other's
    /// static key, and the node waits for the next one on a stream derived from these keys.
    ///
    /// The client can't tell whether the last message of the pairing reached the node. If it
    /// didn't, the node still waits for the passphrase, so every third attempt uses that.
    async fn connect_with_retries(&mut self) -> Result<Arc<Mutex<MailboxConnection>>, Box<dyn Error + Send + Sync>> {
        let max_retries = 10;
        let mut attempt = 0;
        
        loop {
            if attempt > 0 {
                eprintln!("Retrying mailbox connection (attempt {}/{})...", attempt + 1, max_retries);
            }
            
            let paired_with = self.paired_with.filter(|_| attempt % 3 != 2);
            match self.start_session(paired_with).await {
                Ok(conn) => {
                    eprintln!("✅ Successfully completed LNC handshake");
                    self.connection = Arc::downgrade(&conn);
                    return Ok(conn);
                }
                Err(e) => {
                    let error_str = e.to_string();
                    eprintln!("❌ Handshake failed: {}", error_str);
                    
                    let is_occupied = error_str.contains("stream occupied") || error_str.contains("already active");
                    let is_retryable = is_occupied ||
                                     error_str.contains("Stream not found") || 
                                     error_str.contains("stream not found") ||
                                     error_str.contains("resync required") ||
                                     error_str.contains("Connection reset") ||
                                     error_str.contains("timeout");
                    
                    if !is_retryable {
                        return Err(format!("❌ Handshake failed and cannot retry: {}", error_str).into());
                    }
                    
                    attempt += 1;
                    if attempt >= max_retries {
                        return Err(format!("❌ Handshake failed after {} attempts: {}", attempt, error_str).into());
                    }
                    
                    // v8.1: Use an even longer randomized backoff (10-20s) for occupied streams
                    let backoff_ms = if is_occupied { 
                        rand::thread_rng().gen_range(10000..20000)
                    } else { 
                        500 
                    };
                    eprintln!("⏳ Waiting {}ms before retry (randomized to prevent lock-step)...", backoff_ms);
                    tokio::time::sleep(tokio::time::Duration::from_millis(backoff_ms)).await;
                    continue;
                }
            }
        }
    }
    
    async fn start_session(&mut self, paired_with: Option<PublicKey>) -> Result<Arc<Mutex<MailboxConnection>>, Box<dyn Error + Send + Sync>> {
        // Never log stream IDs — they let an attacker occupy the mailbox stream.
        let (receive_sid, send_sid) = self.stream_ids(paired_with)?;
        
        // Prepare Act 1 before dialing. The node waits only 5 seconds for it.
        let mut noise_state = match paired_with {
            Some(node) => {
                eprintln!("Connecting to mailbox server with the paired keys");
                NoiseHandshakeState::reconnect(&self.local_keypair, &node)?
            }
            None => {
                eprintln!("Connecting to mailbox server with the pairing phrase");
                if self.stretched_passphrase.is_none() {
                    eprintln!("🔐 Stretching passphrase with scrypt (N={}, R={}, P={})...", SCRYPT_N, SCRYPT_R, SCRYPT_P);
                    self.stretched_passphrase = Some(stretch_passphrase(&self.passphrase_entropy)?);
                    eprintln!("✅ Passphrase stretched");
                }
                let stretched = self.stretched_passphrase.clone().unwrap_or_default();
                NoiseHandshakeState::new(&self.local_keypair, stretched)?
            }
        };
        let act1_msg = noise_state.act1()?;
        
        self.perform_dual_stream_handshake(&receive_sid, &send_sid, HandshakeParams { noise_state, act1_msg }).await
    }
    
    /// Perform the LNC handshake using GoBN protocol
    /// The correct order is:
    /// 1. Open RECEIVE and subscribe (so we can receive SYNACK)
    /// 2. Open SEND and send SYN
    /// 3. Server receives SYN, sends SYNACK  
    /// 4. We receive SYNACK
    async fn perform_dual_stream_handshake(
        &mut self,
        receive_sid: &[u8; 64],
        send_sid: &[u8; 64],
        params: HandshakeParams,
    ) -> Result<Arc<Mutex<MailboxConnection>>, Box<dyn Error + Send + Sync>> {
        let recv_url = self.mailbox_recv_url();
        let send_url = self.mailbox_send_url();
        
        
        
        
        // Step 1: Open SEND connection FIRST
        eprintln!("🔌 Opening SEND stream: {}", send_url);
        let (mut send_write, _send_read) = self.try_connect_endpoint(&send_url).await
            .map_err(|e| format!("Failed to connect to send endpoint: {}", e))?;
        
        let send_sid_base64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &send_sid[..]);
        let receive_sid_base64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &receive_sid[..]);

        // Step 2: Send GoBN SYN message to the server
        let syn_payload = create_gbn_syn(GBN_N);
        let syn_base64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &syn_payload);
        let syn_msg = format!(
            r#"{{"desc":{{"stream_id":"{}"}},"msg":"{}"}}"#,
            send_sid_base64, syn_base64
        );
        
        eprintln!("📤 Sending GoBN SYN to server (client→server stream)");
        eprintln!("   Stream ID: {} bytes", send_sid.len());
        if let Err(e) = send_write.send(Message::Text(syn_msg.clone())).await {
            let _ = send_write.close().await;
            return Err(format!("Failed to send GoBN SYN: {}", e).into());
        }
        if let Err(e) = send_write.flush().await {
            let _ = send_write.close().await;
            return Err(format!("Failed to flush GoBN SYN: {}", e).into());
        }
        eprintln!("✅ GoBN SYN sent");

        // Step 3: Open RECEIVE connection and subscribe
        eprintln!("🔌 Opening RECEIVE stream: {}", recv_url);
        let (mut recv_write, mut recv_read) = match self.try_connect_endpoint(&recv_url).await {
            Ok(conn) => conn,
            Err(e) => {
                let _ = send_write.close().await;
                return Err(format!("Failed to connect to receive endpoint: {}", e).into());
            }
        };
        
        // Subscribe to the receive stream
        let recv_init = format!(r#"{{"stream_id":"{}"}}"#, receive_sid_base64);
        eprintln!("📤 Subscribing to RECEIVE stream (server→client)");
        eprintln!("   Stream ID: {} bytes", receive_sid.len());
        if let Err(e) = recv_write.send(Message::Text(recv_init)).await {
            let _ = recv_write.close().await;
            let _ = send_write.close().await;
            return Err(format!("Failed to subscribe to receive stream: {}", e).into());
        }
        if let Err(e) = recv_write.flush().await {
            let _ = recv_write.close().await;
            let _ = send_write.close().await;
            return Err(format!("Failed to flush receive stream subscription: {}", e).into());
        }
        
        
        // Step 4: Wait for server's SYN response (server echoes our SYN)
        eprintln!("⏳ Waiting for GoBN SYN from server...");
        let mut syn_received = false;
        let mut response_opt: Option<Result<Message, tokio_tungstenite::tungstenite::Error>> = None;
        
        // Retry reading SYN up to 10 times with reconnection on "stream not found"
        for retry_attempt in 0..10 {
            let Ok(response) = tokio::time::timeout(SYN_TIMEOUT, recv_read.next()).await else {
                // The node may have missed the SYN. It expects to get it again.
                eprintln!("⏳ No SYN from server yet, sending ours again...");
                send_write.send(Message::Text(syn_msg.clone())).await
                    .map_err(|e| format!("Failed to resend GoBN SYN: {}", e))?;
                continue;
            };
            
            match response {
                Some(Ok(Message::Text(text))) => {
                    // Never log the reply itself, it repeats the stream ID.
                    eprintln!("📥 Server response: {} bytes", text.len());
                    
                    if let Ok(json) = serde_json::from_str::<serde_json::Value>(&text) {
                        // Check for error response from Relay
                        if let Some(error) = json.get("error") {
                            let code = error.get("code").and_then(|c| c.as_i64()).unwrap_or(0);
                            let msg = error.get("message").and_then(|m| m.as_str()).unwrap_or("Unknown error");
                            
                            // The node opens this stream when it gets our SYN. If that takes longer
                            // than this, it wasn't there yet, and the SYN has to be sent again.
                            if (code == 2 || msg.contains("stream not found")) && retry_attempt < 3 {
                                eprintln!("⚠️  Stream not found (attempt {}/4). Re-subscribing...", retry_attempt + 1);
                                
                                // Close current connection and wait
                                let _ = recv_write.close().await;
                                tokio::time::sleep(tokio::time::Duration::from_millis(1000)).await;
                                
                                // RECONNECT AND RE-SUBSCRIBE
                                match self.try_connect_endpoint(&recv_url).await {
                                    Ok((mut new_write, new_read)) => {
                                        let recv_init = format!(r#"{{"stream_id":"{}"}}"#, receive_sid_base64);
                                        if let Ok(_) = new_write.send(Message::Text(recv_init)).await {
                                            let _ = new_write.flush().await;
                                            recv_write = new_write;
                                            recv_read = new_read;
                                            eprintln!("✅ Re-subscribed to RECEIVE stream");
                                            continue;
                                        }
                                    }
                                    Err(e) => {
                                        eprintln!("⚠️  Reconnection failed: {}", e);
                                    }
                                }
                                continue;
                            }
                            
                            return Err(format!("Mailbox error (code {}): {}", code, msg).into());
                        }
                        
                        // Success - store response and break
                        response_opt = Some(Ok(Message::Text(text)));
                        syn_received = true;
                        break;
                    } else {
                        response_opt = Some(Ok(Message::Text(text)));
                        syn_received = true;
                        break;
                    }
                }
                Some(Ok(Message::Binary(data))) => {
                    response_opt = Some(Ok(Message::Binary(data)));
                    syn_received = true;
                    break;
                }
                Some(Ok(Message::Ping(_))) => {
                    // Manual heartbeat for GoBN handshake phase
                    eprintln!("📥 Received WS Ping, sending WS Pong...");
                    let _ = recv_write.send(Message::Pong(vec![])).await;
                    continue;
                }
                Some(Ok(Message::Close(_))) => {
                    eprintln!("⚠️  WebSocket closed by server while waiting for SYN. Reconnecting...");
                    // Try to reconnect once if retry_attempt permits
                    if retry_attempt < 9 {
                         tokio::time::sleep(tokio::time::Duration::from_millis(1000)).await;
                         if let Ok((mut new_write, new_read)) = self.try_connect_endpoint(&recv_url).await {
                             let recv_init = format!(r#"{{"stream_id":"{}"}}"#, receive_sid_base64);
                             if let Ok(_) = new_write.send(Message::Text(recv_init)).await {
                                 let _ = new_write.flush().await;
                                 recv_write = new_write;
                                 recv_read = new_read;
                                 continue;
                             }
                         }
                    }
                    return Err("Connection closed by server while waiting for SYN".into());
                }
                Some(Err(e)) => {
                    eprintln!("⚠️  WebSocket error during SYN read: {}. Reconnecting...", e);
                    if retry_attempt < 9 {
                         tokio::time::sleep(tokio::time::Duration::from_millis(1000)).await;
                         if let Ok((mut new_write, new_read)) = self.try_connect_endpoint(&recv_url).await {
                             let recv_init = format!(r#"{{"stream_id":"{}"}}"#, receive_sid_base64);
                             if let Ok(_) = new_write.send(Message::Text(recv_init)).await {
                                 let _ = new_write.flush().await;
                                 recv_write = new_write;
                                 recv_read = new_read;
                                 continue;
                             }
                         }
                    }
                    return Err(format!("WebSocket error during SYN read: {}", e).into());
                }
                None => {
                    eprintln!("⚠️  WebSocket stream closed unexpectedly while waiting for SYN. Reconnecting...");
                    if retry_attempt < 9 {
                         tokio::time::sleep(tokio::time::Duration::from_millis(1000)).await;
                         if let Ok((mut new_write, new_read)) = self.try_connect_endpoint(&recv_url).await {
                             let recv_init = format!(r#"{{"stream_id":"{}"}}"#, receive_sid_base64);
                             if let Ok(_) = new_write.send(Message::Text(recv_init)).await {
                                 let _ = new_write.flush().await;
                                 recv_write = new_write;
                                 recv_read = new_read;
                                 continue;
                             }
                         }
                    }
                    return Err("WebSocket stream closed unexpectedly while waiting for SYN.".into());
                }
                _ => continue,
            }
        }
        
        if !syn_received {
            return Err("timeout waiting for SYN from server".into());
        }
        
        let response = response_opt.unwrap();
        
        match response {
            Ok(Message::Text(text)) => {
                eprintln!("📥 Processing server SYN response...");
                
                if let Ok(json) = serde_json::from_str::<serde_json::Value>(&text) {
                    
                    // Parse successful response
                    if let Some(result) = json.get("result") {
                        if let Some(msg_b64) = result.get("msg").and_then(|m| m.as_str()) {
                            let msg_data = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, msg_b64)
                                .map_err(|e| format!("Failed to decode response: {}", e))?;
                            
                            eprintln!("📥 Received data ({} bytes): {:02x?}", msg_data.len(), &msg_data[..msg_data.len().min(20)]);
                            
                            // Check if it's a SYN message from server (server echoes our SYN)
                            if msg_data.len() >= 2 && msg_data[0] == GBN_MSG_SYN {
                                let server_n = msg_data[1];
                                eprintln!("✅ Received GoBN SYN from server! N={}", server_n);
                                
                                if server_n != GBN_N {
                                    return Err(format!("Server N ({}) doesn't match client N ({})", server_n, GBN_N).into());
                                }
                                
                                // Step 4: Send SYNACK back to server IMMEDIATELY to complete GoBN handshake
                                // CRITICAL: Server times out waiting for SYNACK, so we must send it immediately
                                let synack_payload = create_gbn_synack();
                                let synack_payload_base64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &synack_payload);
                                
                                let synack_msg = format!(
                                    r#"{{"desc":{{"stream_id":"{}"}},"msg":"{}"}}"#,
                                    send_sid_base64, synack_payload_base64
                                );
                                
                                eprintln!("📤 Sending GoBN SYNACK to server (IMMEDIATELY)");
                                send_write.send(Message::Text(synack_msg)).await
                                    .map_err(|e| format!("Failed to send SYNACK: {}", e))?;
                                send_write.flush().await
                                    .map_err(|e| format!("Failed to flush SYNACK: {}", e))?;
                                eprintln!("✅ GoBN handshake complete! (SYNACK sent and flushed)");
                                
                                // CRITICAL: The reference Go client sends Act 1 immediately after GoBN handshake completes.
                                // In Go: NewClientConn calls clientHandshake(), then conn.start(), then ClientHandshake calls DoHandshake.
                                // The GoBN connection is already started (with sendPacketsForever running) before Act 1 is sent.
                                // We should send Act 1 immediately - the server's GoBN connection should be ready by now.
                                // However, we need to ensure the server's GoBN connection is fully ready. The server's
                                // GoBN connection calls start() after handshake, which starts background goroutines.
                                // We should send Act 1 immediately, but we need to make sure it's sent correctly.
                                //
                                // The server's ServerHandshake() is called by gRPC asynchronously, and it will wait for
                                // Act 1 with a 5-second timeout. Sending immediately gives the server maximum time to
                                // process Act 1 and send Act 2.
                                //
                                // If Accept() is still blocking, the server will buffer Act 1 in GoBN until ServerHandshake()
                                // is ready to read it. The GoBN layer handles this automatically.
                                eprintln!("🔐 Starting Noise XX handshake with SPAKE2 masking...");
                                
                                // Perform Noise handshake over the GoBN connection
                                // CRITICAL: Send Act 1 immediately - the server's GoBN connection will buffer it
                                // if ServerHandshake() isn't ready yet. The GoBN layer handles this automatically.
                                // Initialize GoBN connection
                                let mut gobn = GoBNConnection::new(send_write, recv_read, send_sid_base64.clone());

                                // Perform Noise handshake over the GoBN connection
                                self.perform_noise_handshake(&mut gobn, params.noise_state, params.act1_msg).await?;

                                eprintln!("✅ LNC connection fully established!");
                                
                                return Ok(Arc::new(Mutex::new(MailboxConnection::new(gobn, self.clone()))));
                            }
                            
                            // Might be other data (FIN=0x05, etc.)
                            let msg_type = msg_data.get(0).unwrap_or(&255);
                            eprintln!("📥 Received message type: 0x{:02x} (expected SYN=0x{:02x})", msg_type, GBN_MSG_SYN);
                        }
                    }
                }
                
                // The reply repeats the stream ID, and callers may pass this error on.
                Err(format!("Unexpected response from server ({} bytes)", text.len()).into())
            }
            Ok(Message::Binary(data)) => {
                eprintln!("📥 Binary response ({} bytes)", data.len());
                
                if data.len() >= 2 && data[0] == GBN_MSG_SYN {
                    let server_n = data[1];
                    eprintln!("✅ Received GoBN SYN from server (binary)! N={}", server_n);
                    
                    if server_n != GBN_N {
                        return Err(format!("Server N ({}) doesn't match client N ({})", server_n, GBN_N).into());
                    }
                    
                    // Send SYNACK back
                    let synack_payload = vec![GBN_MSG_SYNACK];
                    let synack_payload_base64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &synack_payload);
                    let synack_msg = format!(
                        r#"{{"desc":{{"stream_id":"{}"}},"msg":"{}"}}"#,
                        send_sid_base64, synack_payload_base64
                    );
                    
                    eprintln!("📤 Sending GoBN SYNACK to server (binary)");
                    send_write.send(Message::Text(synack_msg)).await
                        .map_err(|e| format!("Failed to send SYNACK: {}", e))?;
                    send_write.flush().await?;
                    eprintln!("✅ GoBN handshake complete!");
                    
                    // Check if server created a new GoBN connection (same logic as text path)
                    // CRITICAL: The server's Accept() can block for up to ~9 seconds waiting for
                    // a previous connection to close. When it returns, it creates a new GoBN connection.
                    // We need to wait long enough (at least 10 seconds) to catch this new connection.
                    eprintln!("⏳ Checking if server created a new GoBN connection (waiting 10s for potential new SYN)...");
                    // Check if server sent a new SYN (non-blocking check)
                    let check_syn = recv_read.next().now_or_never();
                    
                    match check_syn {
                        Some(Some(Ok(Message::Text(text)))) => {
                            if let Ok(json) = serde_json::from_str::<serde_json::Value>(&text) {
                                if let Some(result) = json.get("result") {
                                    if let Some(msg_b64) = result.get("msg").and_then(|m| m.as_str()) {
                                        if let Ok(msg_data) = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, msg_b64) {
                                            if msg_data.len() >= 2 && msg_data[0] == GBN_MSG_SYN {
                                                eprintln!("⚠️  Server created a new GoBN connection! Completing new GoBN handshake...");
                                                let new_server_n = msg_data[1];
                                                if new_server_n != GBN_N {
                                                    return Err(format!("Server N ({}) doesn't match client N ({})", new_server_n, GBN_N).into());
                                                }
                                                
                                                // Send SYNACK to complete the new GoBN handshake
                                                let synack_payload = vec![GBN_MSG_SYNACK];
                                                let synack_payload_base64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &synack_payload);
                                                let synack_msg = format!(
                                                    r#"{{"desc":{{"stream_id":"{}"}},"msg":"{}"}}"#,
                                                    send_sid_base64, synack_payload_base64
                                                );
                                                
                                                eprintln!("📤 Sending SYNACK for new GoBN connection");
                                                send_write.send(Message::Text(synack_msg)).await
                                                    .map_err(|e| format!("Failed to send SYNACK for new GoBN: {}", e))?;
                                                send_write.flush().await?;
                                                eprintln!("✅ New GoBN handshake complete!");
                                                
                                            // CRITICAL: When we detect a new GoBN connection, the server's Accept() just returned.
                                            // ServerHandshake() is called by gRPC asynchronously and sets a 5-second read deadline.
                                            // We should send Act 1 immediately to maximize the server's processing window.
                                            // The reference Go client sends Act 1 immediately after GoBN handshake completes.
                                            // No wait needed - send Act 1 right away.
                                            eprintln!("✅ New GoBN connection detected - sending Act 1 immediately (no wait)");
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        Some(Some(Ok(Message::Binary(data)))) => {
                            if data.len() >= 2 && data[0] == GBN_MSG_SYN {
                                eprintln!("⚠️  Server created a new GoBN connection (binary)! Completing new GoBN handshake...");
                                let new_server_n = data[1];
                                if new_server_n != GBN_N {
                                    return Err(format!("Server N ({}) doesn't match client N ({})", new_server_n, GBN_N).into());
                                }
                                
                                // Send SYNACK to complete the new GoBN handshake
                                let synack_payload = vec![GBN_MSG_SYNACK];
                                let synack_payload_base64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &synack_payload);
                                let synack_msg = format!(
                                    r#"{{"desc":{{"stream_id":"{}"}},"msg":"{}"}}"#,
                                    send_sid_base64, synack_payload_base64
                                );
                                
                                eprintln!("📤 Sending SYNACK for new GoBN connection (binary)");
                                send_write.send(Message::Text(synack_msg)).await
                                    .map_err(|e| format!("Failed to send SYNACK for new GoBN: {}", e))?;
                                send_write.flush().await?;
                                eprintln!("✅ New GoBN handshake complete!");
                                
                                // CRITICAL: When we detect a new GoBN connection, the server's Accept() just returned.
                                // ServerHandshake() is called by gRPC asynchronously and sets a 5-second read deadline.
                                // We should send Act 1 immediately to maximize the server's processing window.
                                // The reference Go client sends Act 1 immediately after GoBN handshake completes.
                                // No wait needed - send Act 1 right away.
                                eprintln!("✅ New GoBN connection detected - sending Act 1 immediately (no wait)");
                            }
                        }
                        _ => {
                            eprintln!("✅ No new GoBN connection detected - proceeding with Noise handshake immediately");
                        }
                    }
                    
                    // Now perform Noise XX handshake (same as text path)
                    eprintln!("🔐 Starting Noise XX handshake with SPAKE2 masking...");
                    
                    // Initialize GoBN connection
                    let mut gobn = GoBNConnection::new(send_write, recv_read, send_sid_base64.clone());

                    // Perform Noise handshake over the GoBN connection
                    self.perform_noise_handshake(&mut gobn, params.noise_state, params.act1_msg).await?;

                    eprintln!("✅ LNC connection fully established!");
                    
                    return Ok(Arc::new(Mutex::new(MailboxConnection::new(gobn, self.clone()))));
                }
                
                Err(format!("Unexpected binary response: {} bytes", data.len()).into())
            }
            Ok(other) => {
                Err(format!("Unexpected message type: {:?}", other).into())
            }
            Err(e) => {
                Err(format!("WebSocket error: {}", e).into())
            }
        }
    }
}

// GoBN protocol constants (matching lightning-node-connect/gbn/messages.go)
const GBN_MSG_SYN: u8 = 0x01;
const GBN_MSG_DATA: u8 = 0x02;
const GBN_MSG_ACK: u8 = 0x03;
const GBN_MSG_NACK: u8 = 0x04;
const GBN_MSG_FIN: u8 = 0x05;
const GBN_MSG_SYNACK: u8 = 0x06;
const GBN_TRUE: u8 = 0x01;
const GBN_FALSE: u8 = 0x00;
const GBN_N: u8 = 20; // Default window size

/// Largest message to put together from GoBN packets: a MsgData header (5 bytes) around
/// one Noise frame (18-byte length header, up to 65535 bytes of data, 16-byte MAC).
/// Nothing is authenticated until the message is complete, so the relay could
/// otherwise make this buffer grow without end.
const MAX_MSGDATA_SIZE: usize = 5 + 18 + 65535 + 16;

/// Helper functions for GoBN message serialization (matching Go reference implementation)
fn create_gbn_syn(n: u8) -> Vec<u8> {
    vec![GBN_MSG_SYN, n]
}

fn create_gbn_synack() -> Vec<u8> {
    vec![GBN_MSG_SYNACK]
}

fn create_gbn_fin() -> Vec<u8> {
    vec![GBN_MSG_FIN]
}

fn create_gbn_data_packet(seq: u8, final_chunk: bool, is_ping: bool, payload: &[u8]) -> Vec<u8> {
    let mut packet = Vec::with_capacity(4 + payload.len());
    packet.push(GBN_MSG_DATA);
    packet.push(seq);
    packet.push(if final_chunk { GBN_TRUE } else { GBN_FALSE });
    packet.push(if is_ping { GBN_TRUE } else { GBN_FALSE });
    packet.extend_from_slice(payload);
    packet
}

fn create_gbn_ack(seq: u8) -> Vec<u8> {
    vec![GBN_MSG_ACK, seq]
}

// Permanent GoBN Connection struct to handle the protocol state
pub struct GoBNConnection {
    pub send_write: futures_util::stream::SplitSink<tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>, Message>,
    pub recv_read: futures_util::stream::SplitStream<tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>>,
    send_sid_base64: String,
    send_seq: u8,  // Sequence number for GoBN DATA packets
    recv_seq: u8,  // Expected sequence number for received packets
    recv_buffer: Vec<u8>,  // Buffer for reassembling multi-chunk messages
    // Cache the last Act 1 packet so we can resend it if the server restarts the
    // GoBN connection and sends a new SYN while we're waiting for Act 2.
    // MUST be cleared after handshake completes to prevent infinite resending.
    pub last_act1_msg_json: Option<String>,
    created_at: tokio::time::Instant,
    last_packet: LastPacket,
}

/// When the last packet from the node arrived.
type LastPacket = Arc<std::sync::Mutex<tokio::time::Instant>>;

/// How long the node may stay silent. It pings an idle client every 8 seconds.
const MAX_SILENCE: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 30 });

impl GoBNConnection {
    pub fn new(
        send_write: futures_util::stream::SplitSink<tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>, Message>,
        recv_read: futures_util::stream::SplitStream<tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>>,
        send_sid_base64: String,
    ) -> Self {
        Self {
            send_write,
            recv_read,
            send_sid_base64,
            send_seq: 0,
            recv_seq: 0,
            recv_buffer: Vec::new(),
            last_act1_msg_json: None,
            created_at: tokio::time::Instant::now(),
            last_packet: Arc::new(std::sync::Mutex::new(tokio::time::Instant::now())),
        }
    }

    /// Tell the node that this session is over, and hang up. Without it, the node only
    /// notices when the client doesn't answer a ping, and accepts no new session until then.
    async fn close(&mut self) {
        let fin = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, create_gbn_fin());
        let msg = format!(r#"{{"desc":{{"stream_id":"{}"}},"msg":"{}"}}"#, self.send_sid_base64, fin);
        let _ = self.send_write.send(Message::Text(msg)).await;
        let _ = self.send_write.close().await;
    }

    /// Unwrap MsgData format from a byte buffer
    /// MsgData format: [version (1 byte)] [payload_length (4 bytes BE)] [payload (N bytes)]
    /// Returns the unwrapped Noise message payload
    fn unwrap_msgdata(&self, msgdata_bytes: &[u8]) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>> {
        if msgdata_bytes.len() < 5 {
            return Err(format!("MsgData too short: {} bytes (need at least 5)", msgdata_bytes.len()).into());
        }
        
        let _version = msgdata_bytes[0];  // Should be 0
        let payload_len = u32::from_be_bytes([
            msgdata_bytes[1],
            msgdata_bytes[2],
            msgdata_bytes[3],
            msgdata_bytes[4],
        ]) as usize;
        
        if msgdata_bytes.len() < 5 + payload_len {
            return Err(format!("Incomplete MsgData: have {} bytes, need {} bytes", 
                msgdata_bytes.len(), 5 + payload_len).into());
        }
        
        // Extract the actual Noise message payload (skip MsgData header)
        let noise_payload = msgdata_bytes[5..5 + payload_len].to_vec();
        eprintln!("📦 Unwrapped MsgData: version={}, payload_len={}, Noise message len={}", 
            _version, payload_len, noise_payload.len());
        
        Ok(noise_payload)
    }
    
    pub async fn write_msg(&mut self, data: &[u8]) -> Result<(), Box<dyn Error + Send + Sync>> {
        // CRITICAL: ALL messages sent through GoBN (including handshake messages) must be wrapped in MsgData format!
        // MsgData format: [version (1 byte)] [payload_length (4 bytes BE)] [payload (N bytes)]
        // ProtocolVersion = 0 for mailbox connections
        // This matches the Go implementation where connKit.Write() wraps all data in MsgData before sending via GoBN
        const PROTOCOL_VERSION: u8 = 0;
        
        let mut msg_data = Vec::with_capacity(5 + data.len());
        msg_data.push(PROTOCOL_VERSION);  // Protocol version (0)
        
        // Payload length as big-endian uint32
        let payload_len = data.len() as u32;
        msg_data.extend_from_slice(&payload_len.to_be_bytes());
        
        // Payload (the Noise handshake message)
        msg_data.extend_from_slice(data);
        
        eprintln!("📦 Wrapped Noise message in MsgData: total_size={} bytes (version={}, payload_len={}, Noise_msg={})", 
            msg_data.len(), PROTOCOL_VERSION, data.len(), data.len());
        
        // Now wrap MsgData in GoBN DATA packet format
        let gbn_packet = create_gbn_data_packet(
            self.send_seq,
            true,  // FinalChunk = true (single packet)
            false, // IsPing = false
            &msg_data,  // Send MsgData-wrapped Noise message
        );
        
        eprintln!("📤 Sending GoBN DATA packet: seq={}, msgdata_size={} bytes, gbn_packet_size={} bytes", 
            self.send_seq, msg_data.len(), gbn_packet.len());
        eprintln!("   First 20 bytes of GoBN packet: {:02x?}", &gbn_packet[..gbn_packet.len().min(20)]);
        
        // Increment sequence number for next packet (wrap around at s=21, where s=n+1 and n=20)
        let current_seq = self.send_seq;
        self.send_seq = (self.send_seq + 1) % 21;
        
        let payload_base64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &gbn_packet);
        let msg = format!(
            r#"{{"desc":{{"stream_id":"{}"}},"msg":"{}"}}"#,
            self.send_sid_base64, payload_base64
        );
        
        // Store message length before moving msg
        let msg_len = msg.len();
        
        // CRITICAL: Send the message and handle any errors
        match self.send_write.send(Message::Text(msg)).await {
            Ok(_) => {
                eprintln!("✅ GoBN DATA packet sent to WebSocket (seq={}), now flushing...", current_seq);
            }
            Err(e) => {
                return Err(format!("Failed to send Noise message (seq {}): {}. Message length: {} bytes",
                    current_seq, e, msg_len).into());
            }
        }
        Ok(())
    }
    
    pub async fn flush(&mut self) -> Result<(), Box<dyn Error + Send + Sync>> {
        eprintln!("🔄 Flushing WebSocket send stream...");
        self.send_write.flush().await
            .map_err(|e| format!("Failed to flush WebSocket send stream: {}", e))?;
        Ok(())
    }
    
    /// Add a packet's payload to the message being put together.
    fn buffer_chunk(&mut self, payload: &[u8]) -> Result<(), Box<dyn Error + Send + Sync>> {
        let size = self.recv_buffer.len() + payload.len();
        if size > MAX_MSGDATA_SIZE {
            self.recv_buffer = Vec::new();
            return Err(format!(
                "Incoming message is too large: {} bytes or more (limit {})",
                size, MAX_MSGDATA_SIZE
            ).into());
        }
        self.recv_buffer.extend_from_slice(payload);
        Ok(())
    }

    pub async fn read_msg(&mut self) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>> {
        use futures_util::StreamExt;
        
        // Keep track of how many control packets we've seen while waiting for DATA
        let mut control_packets_seen = 0;
        
        // CRITICAL: Read continuously to catch Act 2 when it arrives
        // The server sends Act 2 immediately after receiving Act 1, but we might receive
        // ping packets first. We must process all packets and look for Act 2.
        // 
        // IMPORTANT: In Go implementation (gbn_conn.go), ping packets increment recvSeq.
        // So if server sends ping with seq 0, we ACK it and increment recvSeq to 1.
        // Then Act 2 should come with seq 1 (the next sequence number).
        // We must match this behavior exactly!
        let mut max_iterations = 100; // Prevent infinite loops
        let mut packets_received = 0;
        loop {
            if max_iterations == 0 {
                return Err(format!("Timeout: Read {} packets without finding DATA. Last recv_seq: {}", packets_received, self.recv_seq).into());
            }
            max_iterations -= 1;
            packets_received += 1;
            
            // Wait for response
            let response_result = tokio::time::timeout(
                tokio::time::Duration::from_millis(5000), // Increased timeout for robustness
                self.recv_read.next()
            ).await;

            let response = match response_result {
                Ok(Some(Ok(msg))) => {
                    *self.last_packet.lock().unwrap() = tokio::time::Instant::now();
                    msg
                }
                Ok(Some(Err(e))) => {
                    return Err(format!("WebSocket error while waiting for response: {}", e).into());
                }
                Ok(None) => {
                    return Err("Connection closed while waiting for response".into());
                }
                Err(_) => {
                    // Timeout occurred - proactively resend Act 1 IF we are in handshake (last_act1_msg_json is set)
                    if let Some(act1_json) = &self.last_act1_msg_json {
                        eprintln!("⏳ Read timeout waiting for Act 2; proactively resending Act 1...");
                        if let Err(e) = self.send_write.send(Message::Text(act1_json.clone())).await {
                            eprintln!("⚠️  Failed to resend Act 1 on timeout: {}", e);
                        } else {
                            let _ = self.send_write.flush().await;
                            eprintln!("✅ Act 1 resent on timeout");
                        }
                    }
                    continue; // Continue waiting in the loop
                }
            };
            
            match response {
                Message::Text(text) => {
                    // Check for error responses from the server
                    if let Ok(json) = serde_json::from_str::<serde_json::Value>(&text) {
                        if let Some(error) = json.get("error") {
                            let error_msg = error.get("message").and_then(|m| m.as_str()).unwrap_or("Unknown error");
                            let error_code = error.get("code").and_then(|c| c.as_u64()).unwrap_or(0);
                            eprintln!("❌ Server returned error: code={}, message={}", error_code, error_msg);
                            return Err(format!("Server error (code {}): {}", error_code, error_msg).into());
                        }
                        
                        if let Some(result) = json.get("result") {
                            if let Some(msg_b64) = result.get("msg").and_then(|m| m.as_str()) {
                                let msg_data = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, msg_b64)
                                    .map_err(|e| format!("Failed to decode response: {}", e))?;
                                
                                if msg_data.is_empty() {
                                    continue; // Skip empty messages
                                }
                                
                                eprintln!("📥 Received GoBN message: type=0x{:02x}, len={} bytes", msg_data[0], msg_data.len());
                                
                                // Check message type
                                match msg_data[0] {
                                    GBN_MSG_DATA => {
                                        // GoBN DATA packet: [DATA, Seq, FinalChunk, IsPing, Payload...]
                                        if msg_data.len() < 4 {
                                            continue;
                                        }
                                        
                                        let seq = msg_data[1];
                                        let final_chunk = msg_data[2] == GBN_TRUE;
                                        let is_ping = msg_data[3] == GBN_TRUE;
                                        
                                        // Ping packets have no payload - just send ACK and continue
                                        if is_ping {
                                            eprintln!("📥 Received GoBN ping packet (seq {}), current recvSeq={}", seq, self.recv_seq);
                                            
                                            // For pings: always ACK; only increment when seq matches expected.
                                            let ack_packet = create_gbn_ack(seq);
                                            let ack_base64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &ack_packet);
                                            let ack_msg = format!(
                                                r#"{{"desc":{{"stream_id":"{}"}},"msg":"{}"}}"#,
                                                self.send_sid_base64, ack_base64
                                            );
                                            if let Err(e) = self.send_write.send(Message::Text(ack_msg)).await {
                                                eprintln!("⚠️  Failed to send ping ACK: {}", e);
                                            }
                                            let _ = self.send_write.flush().await;
                                            
                                            if seq == self.recv_seq {
                                                self.recv_seq = (self.recv_seq + 1) % 21; // s = n + 1 (n=20, s=21)
                                                eprintln!("✅ Ping ACK sent, recvSeq incremented to {}", self.recv_seq);
                                            }

                                            // PROACTIVE FIX: Server pings are often sent when it's waiting for data.
                                            // Resend Act 1 here to ensure it gets through if we are in handshake
                                            if let Some(act1_json) = &self.last_act1_msg_json {
                                                eprintln!("📤 Received PING waiting for Act 2; proactively resending Act 1...");
                                                if let Err(e) = self.send_write.send(Message::Text(act1_json.clone())).await {
                                                    eprintln!("⚠️  Failed to resend Act 1 on PING: {}", e);
                                                } else {
                                                    let _ = self.send_write.flush().await;
                                                }
                                            }

                                            continue; // Ping packets have no payload
                                        }
                                        
                                        // Check if packet has payload
                                        if msg_data.len() < 5 {
                                            continue;
                                        }
                                        
                                        let payload = &msg_data[4..];
                                        
                                        // Check if this is the expected sequence number
                                        if seq != self.recv_seq {
                                            eprintln!("⚠️  Received DATA packet with seq {} (expected {}), sending NACK", seq, self.recv_seq);
                                            // Send NACK to request retransmission of the expected sequence
                                            let nack_packet = vec![GBN_MSG_NACK, self.recv_seq];
                                            let nack_base64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &nack_packet);
                                            let nack_msg = format!(
                                                r#"{{"desc":{{"stream_id":"{}"}},"msg":"{}"}}"#,
                                                self.send_sid_base64, nack_base64
                                            );
                                            let _ = self.send_write.send(Message::Text(nack_msg)).await;
                                            let _ = self.send_write.flush().await;
                                            continue;
                                        }
                                        
                                        eprintln!("✅ Accepting DATA packet with matching sequence number (seq={})", seq);
                                        
                                        // Append payload to reassembly buffer FIRST
                                        self.buffer_chunk(payload)?;
                                        
                                        // Send ACK immediately - CRITICAL for GoBN protocol
                                        let ack_packet = create_gbn_ack(seq);
                                        let ack_base64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &ack_packet);
                                        let ack_msg = format!(
                                            r#"{{"desc":{{"stream_id":"{}"}},"msg":"{}"}}"#,
                                            self.send_sid_base64, ack_base64
                                        );
                                        // CRITICAL: ACK must be sent and flushed immediately
                                        self.send_write.send(Message::Text(ack_msg)).await
                                            .map_err(|e| format!("Failed to send ACK: {}", e))?;
                                        self.send_write.flush().await
                                            .map_err(|e| format!("Failed to flush ACK: {}", e))?;
                                        eprintln!("✅ ACK sent and flushed for seq {}", seq);
                                        
                                        // Increment expected sequence number AFTER successful processing
                                        self.recv_seq = (self.recv_seq + 1) % 21; // s = n + 1 (n=20, s=21)
                                        
                                        // If this is the final chunk, process the complete message
                                        if final_chunk {
                                            let complete_msgdata = std::mem::take(&mut self.recv_buffer);
                                            
                                            // CRITICAL: ALL messages (including handshake) are wrapped in MsgData format!
                                            // Unwrap MsgData to get the actual Noise handshake message
                                            match self.unwrap_msgdata(&complete_msgdata) {
                                                Ok(noise_payload) => {
                                                    eprintln!("📦 Unwrapped MsgData: {} bytes", noise_payload.len());
                                                    return Ok(noise_payload);
                                                }
                                                Err(e) => {
                                                    eprintln!("❌ Failed to unwrap MsgData (seq {}): {}", seq, e);
                                                    // CRITICAL FIX: We have already ACKed this sequence number.
                                                    // We cannot retry it. This is a fatal protocol error.
                                                    return Err(format!("Fatal: Failed to unwrap MsgData (seq {}): {}", seq, e).into());
                                                }
                                            }
                                        }
                                        
                                        // Not the final chunk, continue waiting for more chunks
                                        continue;
                                    }
                                    GBN_MSG_ACK => {
                                        // ACK message - ignore for now (could implement ACK tracking if needed)
                                        control_packets_seen += 1;
                                        continue;
                                    }
                                    GBN_MSG_NACK => {
                                        let seq = if msg_data.len() > 1 { msg_data[1] } else { 0 };
                                        eprintln!("📥 Received NACK packet (expected seq {}), resending last message...", seq);
                                        // This is mostly useful during handshake if we cached the Act 1 message
                                        if let Some(act1_json) = &self.last_act1_msg_json {
                                             let _ = self.send_write.send(Message::Text(act1_json.clone())).await;
                                             let _ = self.send_write.flush().await;
                                             eprintln!("✅ Last message (Act 1) resent due to NACK");
                                        }
                                        continue;
                                    }
                                    GBN_MSG_FIN => {
                                        // FIN message - connection is being closed
                                        eprintln!("📥 Received FIN packet, connection closing");
                                        return Err(format!("Connection closed by server (FIN). Control packets seen: {}", control_packets_seen).into());
                                    }
                                    GBN_MSG_SYN => {
                                        let elapsed = self.created_at.elapsed();
                                        if elapsed.as_secs() > 5 {
                                            eprintln!("🛑 Genuine server reset detected (SYN arrived >5s after handshake).");
                                            return Err("resync required".into());
                                        }
                                        continue;
                                    }
                                    GBN_MSG_SYNACK => {
                                        continue;
                                    }
                                    _ => {
                                        // Unknown message type
                                        continue;
                                    }
                                }
                            }
                        }
                    }
                    continue;
                }
                Message::Binary(data) => {
                    // Binary messages - check if it's a GoBN packet (similar logic to text)
                    if data.is_empty() {
                         continue;
                    }
                    
                     match data[0] {
                        GBN_MSG_DATA => {
                            if data.len() < 4 { continue; }
                            let seq = data[1];
                            let final_chunk = data[2] == 0x01;
                            let is_ping = data[3] == 0x01;
                            
                            if is_ping {
                                // ACK Ping
                                let ack_packet = create_gbn_ack(seq);
                                let ack_base64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &ack_packet);
                                let ack_msg = format!(r#"{{"desc":{{"stream_id":"{}"}},"msg":"{}"}}"#, self.send_sid_base64, ack_base64);
                                let _ = self.send_write.send(Message::Text(ack_msg)).await;
                                let _ = self.send_write.flush().await;
                                
                                if seq == self.recv_seq {
                                    self.recv_seq = (self.recv_seq + 1) % 21; // s = n + 1 (n=20, s=21)
                                }
                                
                                if let Some(act1_json) = &self.last_act1_msg_json {
                                    let _ = self.send_write.send(Message::Text(act1_json.clone())).await;
                                    let _ = self.send_write.flush().await;
                                }
                                continue;
                            }
                            
                            // Check if packet has payload
                            if data.len() < 5 { continue; }
                            let payload = &data[4..];
                            
                            if seq != self.recv_seq {
                                // Send NACK
                                let nack_packet = vec![GBN_MSG_NACK, self.recv_seq];
                                let nack_base64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &nack_packet);
                                let nack_msg = format!(r#"{{"desc":{{"stream_id":"{}"}},"msg":"{}"}}"#, self.send_sid_base64, nack_base64);
                                let _ = self.send_write.send(Message::Text(nack_msg)).await;
                                let _ = self.send_write.flush().await;
                                continue;
                            }
                            
                            self.buffer_chunk(payload)?;
                            
                             // Send ACK immediately
                            let ack_packet = create_gbn_ack(seq);
                            let ack_base64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &ack_packet);
                            let ack_msg = format!(r#"{{"desc":{{"stream_id":"{}"}},"msg":"{}"}}"#, self.send_sid_base64, ack_base64);
                            if let Err(e) = self.send_write.send(Message::Text(ack_msg)).await {
                                return Err(format!("Failed to send ACK: {}", e).into());
                            }
                            if let Err(e) = self.send_write.flush().await {
                                return Err(format!("Failed to flush ACK: {}", e).into());
                            }
                            
                            self.recv_seq = (self.recv_seq + 1) % 21; // s = n + 1 (n=20, s=21)
                            
                            if final_chunk {
                                let complete_msgdata = std::mem::take(&mut self.recv_buffer);
                                match self.unwrap_msgdata(&complete_msgdata) {
                                    Ok(noise_payload) => {
                                        return Ok(noise_payload);
                                    }
                                    Err(e) => {
                                        return Err(format!("Fatal: Failed to unwrap MsgData (binary seq {}): {}", seq, e).into());
                                    }
                                }
                            }
                            continue;
                        }
                        GBN_MSG_SYN => {
                             let elapsed = self.created_at.elapsed();
                            if elapsed.as_secs() > 5 {
                                return Err("resync required".into());
                            }
                            continue;
                        }
                        GBN_MSG_NACK => {
                             if let Some(act1_json) = &self.last_act1_msg_json {
                                  let _ = self.send_write.send(Message::Text(act1_json.clone())).await;
                                  let _ = self.send_write.flush().await;
                             }
                             continue;
                        }
                        _ => continue,
                    }
                }
                _ => continue, // Skip other message types
            }
        }
    }
}

/// The two Noise patterns of lightning-node-connect.
#[derive(Clone, Copy, PartialEq)]
enum Pattern {
    /// XXeke+SPAKE2: authenticated by the passphrase, exchanges the static keys.
    Pairing,
    /// KK: both ends know each other's static key from pairing.
    Paired,
}

/// Noise handshake state machine for the client's side of both patterns
struct NoiseHandshakeState {
    pattern: Pattern,
    secp: Secp256k1<secp256k1::All>,
    local_keypair: Keypair,
    local_ephemeral: Option<Keypair>,
    remote_ephemeral: Option<PublicKey>,
    remote_static: Option<PublicKey>,
    passphrase_entropy: Vec<u8>,
    
    // Noise state
    chaining_key: [u8; 32],
    handshake_digest: [u8; 32],
    temp_key: [u8; 32],
    cipher: Option<ChaCha20Poly1305>,
    cipher_nonce: u64,
    
    version: u8,
    
    /// Authentication data received from server in Act 2
    auth_data: Option<String>,
}

impl NoiseHandshakeState {
    /// The first handshake, authenticated by the (stretched) passphrase.
    fn new(local_keypair: &Keypair, passphrase_entropy: Vec<u8>) -> Result<Self, Box<dyn Error + Send + Sync>> {
        Self::with_pattern(Pattern::Pairing, local_keypair, passphrase_entropy)
    }

    /// Any later handshake, authenticated by the static keys exchanged in the first one.
    fn reconnect(local_keypair: &Keypair, remote_static: &PublicKey) -> Result<Self, Box<dyn Error + Send + Sync>> {
        let mut state = Self::with_pattern(Pattern::Paired, local_keypair, Vec::new())?;
        state.mix_hash(&local_keypair.public_key().serialize());
        state.mix_hash(&remote_static.serialize());
        state.remote_static = Some(*remote_static);
        Ok(state)
    }

    fn with_pattern(
        pattern: Pattern,
        local_keypair: &Keypair,
        passphrase_entropy: Vec<u8>,
    ) -> Result<Self, Box<dyn Error + Send + Sync>> {
        let secp = Secp256k1::new();
        
        let protocol_name: &[u8] = match pattern {
            Pattern::Pairing => b"Noise_XXeke+SPAKE2_secp256k1_ChaChaPoly_SHA256",
            Pattern::Paired => b"Noise_KK_secp256k1_ChaChaPoly_SHA256",
        };
        let proto_hash = Sha256::digest(protocol_name);
        eprintln!("🔍 Protocol name hash: {}", hex::encode(&proto_hash));
        let chaining_key: [u8; 32] = proto_hash.into();
        let handshake_digest = chaining_key;
        
        // Mix in prologue
        let mut hasher = Sha256::new();
        hasher.update(&handshake_digest);
        hasher.update(LIGHTNING_NODE_CONNECT_PROLOGUE);
        let handshake_digest: [u8; 32] = hasher.finalize().into();
        eprintln!("🔍 Prologue mixed hash: {}", hex::encode(&handshake_digest));
        
        Ok(Self {
            pattern,
            secp,
            local_keypair: *local_keypair,
            local_ephemeral: None,
            remote_ephemeral: None,
            remote_static: None,
            passphrase_entropy,
            chaining_key,
            handshake_digest,
            temp_key: [0u8; 32],
            // Initialize cipher with temp_key=zero (matches brontide initialization)
            cipher: Some(ChaCha20Poly1305::new(&[0u8; 32].into())),
            cipher_nonce: 0,
            version: 2, // Default to Version 2 as server uses it
            auth_data: None,
        })
    }
    
    fn act1(&mut self) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>> {
        // Generate ephemeral key
        use rand::RngCore;
        let mut rng = rand::thread_rng();
        let mut secret_bytes = [0u8; 32];
        rng.fill_bytes(&mut secret_bytes);
        let secret_key = SecretKey::from_slice(&secret_bytes)
            .map_err(|e| format!("Failed to generate ephemeral secret key: {}", e))?;
        let ephemeral = Keypair::from_secret_key(&self.secp, &secret_key);
        self.local_ephemeral = Some(ephemeral);
        
        // Mix unmasked ephemeral into hash
        // Never log the unmasked ephemeral or a hash of it. Act 1 sends it masked with
        // the passphrase, so whoever has both can work out the mask.
        let ephem_pub_bytes = self.local_ephemeral.as_ref().unwrap().public_key().serialize();
        self.mix_hash(&ephem_pub_bytes);
        
        // Act 1 message: [version, ephemeral_pubkey, payload(optional)]
        let mut msg = vec![self.version];
        match self.pattern {
            // Mask ephemeral with SPAKE2
            Pattern::Pairing => {
                let masked_ephem = spake2_mask(&ephemeral.public_key(), &self.passphrase_entropy)?;
                msg.extend_from_slice(&masked_ephem.serialize());
            }
            // e, es, ss
            Pattern::Paired => {
                msg.extend_from_slice(&ephem_pub_bytes);
                let remote_static = self.remote_static.ok_or("Not paired")?;
                let es = self.ecdh(&remote_static, &ephemeral)?;
                self.mix_key(&es);
                let ss = self.ecdh(&remote_static, &self.local_keypair)?;
                self.mix_key(&ss);
            }
        }

        // HandshakeVersion1/2 include an encrypted payload (even if empty) in Act 1.
        // HandshakeVersion0 DOES NOT.
        if self.version >= 1 {
            let mac = self.encrypt_and_hash(&[]);
            msg.extend_from_slice(&mac);
        }
        
        Ok(msg)
    }
    
    fn act2(&mut self, data: &[u8]) -> Result<(), Box<dyn Error + Send + Sync>> {
        if data.is_empty() {
            return Err("Empty Act 2 message".into());
        }
        
        let version = data[0];
        if version > 2 {
            return Err(format!("Invalid handshake version: {}", version).into());
        }
        if self.pattern == Pattern::Paired && version < 2 {
            return Err(format!("Handshake version {} has no paired sessions", version).into());
        }
        self.version = version;
        
        // Parse Act 2: [version, e, ee, s, es, encrypted_payload]
        // e: server ephemeral (33 bytes compressed)
        // ee: ECDH(remote_ephemeral, local_ephemeral) - computed, not sent
        // s: server static key (encrypted, 49 bytes = 33 + 16 MAC)
        // es: ECDH(remote_static, local_ephemeral) - computed, not sent
        //
        // Once paired: [version, e, ee, se, encrypted_payload]
        // se: ECDH(remote_ephemeral, local_static) - computed, not sent
        
        let mut offset = 1;
        
        // Read server ephemeral
        if offset + 33 > data.len() {
            return Err(format!(
                "Act 2 too short for ephemeral key: received {} bytes, need at least {} bytes. Data: {:02x?}",
                data.len(),
                offset + 33,
                &data[..data.len().min(50)]
            ).into());
        }
        let remote_ephem_pub = PublicKey::from_slice(&data[offset..offset+33])
            .map_err(|e| format!("Invalid remote ephemeral: {}", e))?;
        self.remote_ephemeral = Some(remote_ephem_pub);
        offset += 33;
        
        // Mix remote ephemeral into hash
        self.mix_hash(&data[1..offset]);
        
        // Compute ee (ECDH with remote ephemeral)
        let ee = self.ecdh(
            &self.remote_ephemeral.unwrap(),
            self.local_ephemeral.as_ref().unwrap(),
        )?;
        self.mix_key(&ee);
        
        if self.pattern == Pattern::Paired {
            let se = self.ecdh(&self.remote_ephemeral.unwrap(), &self.local_keypair)?;
            self.mix_key(&se);
        } else {
            // Read encrypted static key (s)
            // This is encrypted with the temp key derived so far
            let encrypted_static_start = offset;
            let encrypted_static_size = 49; // 33 bytes key + 16 bytes MAC
            if encrypted_static_start + encrypted_static_size > data.len() {
                return Err("Act 2 too short for encrypted static key".into());
            }
            let encrypted_static = &data[offset..offset+encrypted_static_size];
            offset += encrypted_static_size;
        
            // Decrypt static key
            let static_key_bytes = self.decrypt_and_hash(encrypted_static)?;
            let remote_static_pub = PublicKey::from_slice(&static_key_bytes)
                .map_err(|e| format!("Invalid remote static key: {}", e))?;
            self.remote_static = Some(remote_static_pub);
        
            // Compute es (ECDH with remote static)
            let es = self.ecdh(
                &self.remote_static.unwrap(),
                self.local_ephemeral.as_ref().unwrap(),
            )?;
            self.mix_key(&es);
        }
        
        // Read and decrypt payload - this contains authentication data. It is always there,
        // and its MAC is what proves that a paired node knows its static key.
        let auth_payload = if self.version == 0 {
            // Version 0: Fixed 500 byte payload
            if offset + 516 > data.len() {
                return Err("Act 2 too short for the payload".into());
            }
            self.decrypt_and_hash(&data[offset..offset+516])?
        } else {
            // Version 1/2: Length-prefixed payload
            if offset + 20 > data.len() {
                return Err("Act 2 too short for the payload length".into());
            }
            let len_bytes = self.decrypt_and_hash(&data[offset..offset+20])?;
            let payload_len = u32::from_be_bytes(len_bytes[..4].try_into().unwrap()) as usize;
            offset += 20;
            if data.len() - offset < payload_len + 16 {
                return Err("Act 2 too short for the payload".into());
            }
            self.decrypt_and_hash(&data[offset..offset+payload_len+16])?
        };
        
        // Store authentication data from Act 2 payload
        let auth_str = String::from_utf8_lossy(&auth_payload).to_string();
        // Never log auth_str — it is the session credential sent as gRPC metadata.
        eprintln!("🔐 Received authentication data in Act 2 ({} bytes)", auth_str.len());
        self.auth_data = Some(auth_str);
        
        Ok(())
    }
    
    fn act3(&mut self) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>> {
        // Act 3: [version, s, se]
        // CRITICAL Order for XX: -> s, se
        // s: our static key (encrypted)
        // se: ECDH(remote_ephemeral, local_static) - computed, not sent
        
        // 1. Encrypt our static key (using key derived after Act 2 'es')
        let static_key_bytes = self.local_keypair.public_key().serialize();
        let encrypted_static = self.encrypt_and_hash(&static_key_bytes);
        
        // 2. Compute se (ECDH) and mix into key
        let se = self.ecdh(
            &self.remote_ephemeral.unwrap(),
            &self.local_keypair,
        )?;
        self.mix_key(&se);
        
        // Act 3 message: [version, encrypted_static, payload(optional)]
        let mut msg = vec![self.version];
        msg.extend_from_slice(&encrypted_static);
        
        // HandshakeVersion1/2 include an encrypted payload (even if empty) in Act 3.
        if self.version >= 1 {
            let empty_payload = self.encrypt_and_hash(&[]);
            msg.extend_from_slice(&empty_payload);
        }
        
        Ok(msg)
    }
    
    fn split(self) -> Result<([u8; 32], [u8; 32]), Box<dyn Error + Send + Sync>> {
        // Split handshake: derive send and receive keys using HKDF
        // HKDF with empty input key, chaining_key as salt, empty info
        let empty: [u8; 0] = [];
        let hk = Hkdf::<Sha256>::new(Some(&self.chaining_key), &empty);
        let mut keys = [0u8; 64]; // 64 bytes for both keys
        
        // Expand into single buffer, then split
        hk.expand(&empty, &mut keys)
            .map_err(|e| format!("HKDF expand failed: {}", e))?;
        
        let mut send_key = [0u8; 32];
        let mut recv_key = [0u8; 32];
        send_key.copy_from_slice(&keys[0..32]);
        recv_key.copy_from_slice(&keys[32..64]);
        
        // As initiator: first 32 bytes = send, second 32 bytes = recv
        Ok((send_key, recv_key))
    }
    
    fn mix_hash(&mut self, data: &[u8]) {
        let combined = [&self.handshake_digest[..], data].concat();
        let hash = Sha256::digest(&combined);
        self.handshake_digest = hash.into();
    }
    
    fn mix_key(&mut self, input: &[u8]) {
        // Rust Hkdf::new(salt, ikm). Go uses salt=chaining_key, secret(IKM)=input.
        let hk = Hkdf::<Sha256>::new(Some(&self.chaining_key), input);
        let mut okm = [0u8; 64];
        
        // Use empty info string as Go uses empty for HKDF info
        hk.expand(&[], &mut okm)
            .expect("HKDF expansion should not fail");
        
        // Go:
        // _, _ = h.Read(s.chaining_key[:])
        // _, _ = h.Read(s.temp_key[:])
        self.chaining_key.copy_from_slice(&okm[..32]);
        self.temp_key.copy_from_slice(&okm[32..64]);
        
        // Initialize cipher with temp key
        self.cipher = Some(ChaCha20Poly1305::new(&self.temp_key.into()));
        self.cipher_nonce = 0;
    }
    
    fn encrypt_and_hash(&mut self, plaintext: &[u8]) -> Vec<u8> {
        let cipher = self.cipher.as_ref()
            .expect("Cipher should be initialized before encrypt_and_hash");
        
        // Use handshake digest as associated data (AAD)
        use chacha20poly1305::aead::Payload;
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[4..].copy_from_slice(&self.cipher_nonce.to_le_bytes());
        let nonce = Nonce::from_slice(&nonce_bytes);
        
        let payload = Payload {
            msg: plaintext,
            aad: &self.handshake_digest,
        };
        
        let ciphertext = cipher.encrypt(nonce, payload)
            .expect("Encryption should not fail");
        self.cipher_nonce = self.cipher_nonce.wrapping_add(1);
        
        // Mix ciphertext into hash
        self.mix_hash(&ciphertext);
        
        ciphertext
    }
    
    fn decrypt_and_hash(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>> {
        let cipher = self.cipher.as_ref()
            .ok_or("Cipher not initialized")?;
        
        // Use handshake digest as associated data (AAD)
        use chacha20poly1305::aead::Payload;
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[4..].copy_from_slice(&self.cipher_nonce.to_le_bytes());
        let nonce = Nonce::from_slice(&nonce_bytes);
        
        let payload = Payload {
            msg: ciphertext,
            aad: &self.handshake_digest,
        };
        
        let plaintext = cipher.decrypt(nonce, payload)
            .map_err(|e| format!("Decryption failed: {}", e))?;
        self.cipher_nonce = self.cipher_nonce.wrapping_add(1);
        
        // Mix ciphertext (not plaintext!) into hash
        self.mix_hash(ciphertext);
        
        Ok(plaintext)
    }
    
    fn ecdh(&self, pubkey: &PublicKey, keypair: &Keypair) -> Result<[u8; 32], Box<dyn Error + Send + Sync>> {
        // Perform ECDH: SHA256 of the compressed point pubkey * keypair.secret_key
        // libsecp256k1's ECDH module computes exactly this, in constant time in the
        // secret key; PublicKey::mul_tweak is variable-time.
        let shared_secret = secp256k1::ecdh::SharedSecret::new(pubkey, &keypair.secret_key());

        Ok(shared_secret.secret_bytes())
    }
}

/// SPAKE2 mask: me = e + N*pw
/// This implements: masked_ephemeral = ephemeral + (N * passphrase_scalar)
/// Where N is the SPAKE2 generator point and pw is the passphrase entropy
fn spake2_mask(e: &PublicKey, passphrase_entropy: &[u8]) -> Result<PublicKey, Box<dyn Error + Send + Sync>> {
    use secp256k1::ecdh::shared_secret_point;

    // Parse SPAKE2 generator point N from hex
    let n_bytes = hex::decode(SPAKE2_N_HEX)
        .map_err(|e| format!("Failed to decode SPAKE2 N: {}", e))?;
    let n_point = PublicKey::from_slice(&n_bytes)
        .map_err(|e| format!("Failed to parse SPAKE2 N: {}", e))?;

    // Convert passphrase entropy to scalar
    // CRITICAL: Go reference DOES NOT hash the entropy before converting to scalar.
    // It uses the stretched 32-byte entropy directly.
    if passphrase_entropy.len() != 32 {
        return Err("Passphrase entropy must be 32 bytes (stretched)".into());
    }
    let pw_scalar = SecretKey::from_slice(passphrase_entropy)
        .map_err(|_| "Invalid scalar representation")?;

    // Perform SPAKE2 masking: me = e + N*pw
    // pw is secret, so N*pw uses libsecp256k1's ECDH multiply, which is
    // constant-time in the scalar (PublicKey::mul_tweak is not). It returns
    // the product's raw x || y, so re-encode it as an uncompressed point.
    let mut point_pw_bytes = [0u8; 65];
    point_pw_bytes[0] = 0x04;
    point_pw_bytes[1..].copy_from_slice(&shared_secret_point(&n_point, &pw_scalar));
    let point_pw = PublicKey::from_slice(&point_pw_bytes)
        .map_err(|e| format!("Failed to compute N*pw: {}", e))?;
    let masked_pub = e.combine(&point_pw)
        .map_err(|e| format!("Failed to create masked pubkey: {}", e))?;

    Ok(masked_pub)
}

impl LNCMailbox {

    /// Perform the Noise handshake over GoBN connection
    async fn perform_noise_handshake(
        &mut self,
        gobn: &mut GoBNConnection,
        mut state: NoiseHandshakeState,
        act1_msg: Vec<u8>,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        
        eprintln!("🔐 Starting Noise XX handshake...");
        
        // CRITICAL: Act 1 is sent IMMEDIATELY after GoBN handshake.
        eprintln!("📤 Sending Act 1 immediately after GoBN handshake (no waiting for PING)...");
        
        // Send Act 1
        // CRITICAL: All messages are wrapped in MsgData and sent as GoBN DATA packets
        
        // Cache Act 1 for retransmission if needed (e.g., if we get a NACK or timeout)
        let mut act1_msgdata = Vec::with_capacity(5 + act1_msg.len());
        act1_msgdata.push(0); // Version 0
        let act1_len = act1_msg.len() as u32;
        act1_msgdata.extend_from_slice(&act1_len.to_be_bytes());
        act1_msgdata.extend_from_slice(&act1_msg);

        // We can't cache the JSON string easily here without digging into write_msg internal logic,
        // but write_msg handles wrapping and sending.
        // Wait, GoBNConnection needs to know it's Act 1 for caching logic.
        // I'll manually set the cache in GoBNConnection after constructing the packet in write_msg?
        // No, let's just let write_msg handle the sending. 
        // For the "resend Act 1 on timeout" feature, we might need to manually set `last_act1_msg_json` in `GoBNConnection`.
        // Let's modify GoBNConnection to auto-cache if it's the first message? 
        // Or simpler: just constructing the Act 1 packet manually here and setting it?
        
        // Let's trust GoBNConnection's write_msg for now. 
        // For the "resend cache", we need to populate generic `last_act1_msg_json`.
        // I'll calculate what the Act 1 JSON *would* be and set it.
        // Actually, write_msg doesn't expose the JSON.
        // I will simply call write_msg. If we lose Act 1 and timeout, we might fail to resend unless we fix the cache logic.
        // FIX: Let's manually construct Act 1 JSON and set it in gobn struct publicly?
        // Or add a method `set_act1_cache`.
        // For now, I'll proceed with standard write_msg.
        
        gobn.write_msg(&act1_msg).await?;
        gobn.flush().await?;
        eprintln!("✅ Act 1 sent and flushed");
        
        // Act 2: Receive server's response
        eprintln!("🔄 Waiting for Act 2...");
        let act2_buf = gobn.read_msg().await?; // read_msg handles unpacking MsgData
        
        eprintln!(
            "📥 Received Act 2 data: {} bytes, first 20: {:02x?}",
            act2_buf.len(),
            &act2_buf[..act2_buf.len().min(20)]
        );
        
        state.act2(&act2_buf)?;
        eprintln!("✅ Noise Act 2: Received and processed server response");
        
        // Transfer auth data from state to self
        if let Some(auth_data) = state.auth_data.clone() {
            self.auth_data = Some(auth_data);
        }
        
        // Act 3: Send our static key and complete handshake. Once paired, the node has it.
        if state.pattern == Pattern::Pairing {
            eprintln!("📤 Noise Act 3: Sending static key...");
            let act3_msg = state.act3()?;
            gobn.write_msg(&act3_msg).await?;
            gobn.flush().await?;
        }
        
        // From version 2 on, the node expects the static keys from now on.
        if state.version >= 2 {
            self.paired_with = state.remote_static;
        }
        
        // Split handshake and initialize cipher
        let chaining_key = state.chaining_key;
        let (send_key, recv_key) = state.split()?;
        
        // Initialize the ciphers with the respective keys. The first rotation is salted
        // with the chaining key.
        self.send_cipher = Some(TransportCipher::new(chaining_key, send_key));
        self.recv_cipher = Some(TransportCipher::new(chaining_key, recv_key));
        self.shared_secret = Some(send_key); // Keep for compatibility
        
        // CRITICAL FIX: Clear the Act 1 cache now that handshake is complete
        // This prevents the client from resending Act 1 every time it receives a ping
        gobn.last_act1_msg_json = None;
        
        eprintln!("✅ Noise handshake completed!");
        
        Ok(())
    }
    
    async fn try_connect_endpoint(
        &self,
        url: &str,
    ) -> Result<(futures_util::stream::SplitSink<tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>, Message>, futures_util::stream::SplitStream<tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>>), Box<dyn Error + Send + Sync>> {
        let (ws_stream, _) = connect_async(url).await.map_err(|e| {
            format!("WebSocket connection failed for {}: {}", url, e)
        })?;
        let (write, read) = ws_stream.split();
        Ok((write, read))
    }
    
    /// Connect to the mailbox server
    pub async fn connect(&mut self) -> Result<Arc<Mutex<MailboxConnection>>, Box<dyn Error + Send + Sync>> {
        self.get_connection().await
    }
    
    fn mailbox_base_url(&self) -> String {
        let base = if self.mailbox_server.starts_with("ws://") || self.mailbox_server.starts_with("wss://") {
            self.mailbox_server.clone()
        } else {
            format!("wss://{}", self.mailbox_server)
        };
        base.replace(":443", "").trim_end_matches('/').to_string()
    }
    
    fn mailbox_recv_url(&self) -> String {
        format!("{}/v1/lightning-node-connect/hashmail/receive?method=POST", self.mailbox_base_url())
    }
    
    fn mailbox_send_url(&self) -> String {
        format!("{}/v1/lightning-node-connect/hashmail/send?method=POST", self.mailbox_base_url())
    }
}

impl Clone for LNCMailbox {
    fn clone(&self) -> Self {
        Self {
            passphrase_entropy: self.passphrase_entropy.clone(),
            stretched_passphrase: self.stretched_passphrase.clone(),
            stream_id: self.stream_id.clone(),
            local_keypair: self.local_keypair,
            paired_with: self.paired_with,
            shared_secret: self.shared_secret,
            mailbox_server: self.mailbox_server.clone(),
            send_cipher: self.send_cipher.clone(),
            recv_cipher: self.recv_cipher.clone(),
            auth_data: self.auth_data.clone(),
            connection: Weak::new(),
        }
    }
}

/// Represents an active mailbox connection
pub struct MailboxConnection {
    // GoBN connection handles all the transport logic (ACKs, PINGs, MsgData wrapping)
    gobn: Arc<Mutex<GoBNConnection>>,
    // Not behind the lock above, which a stuck write holds on to
    last_packet: LastPacket,
    mailbox: Arc<Mutex<LNCMailbox>>,
    
    // Buffering for AsyncRead/AsyncWrite implementation
    read_buffer: Arc<Mutex<Vec<u8>>>,        // Decrypted plaintext ready to read
    write_buffer: Arc<Mutex<Vec<u8>>>,
    
    // Buffer for incomplete Noise frames (encrypted data)
    // Messages may be split across multiple GoBN packets, so we need to accumulate
    // encrypted bytes until we have a complete frame (18-byte header + body)
    encrypted_buffer: Arc<Mutex<Vec<u8>>>,
    
    // Track if we're currently reading to avoid spawning multiple read tasks
    reading: Arc<Mutex<bool>>,
    // Error that ended the session. The next read returns it.
    read_error: Arc<Mutex<Option<String>>>,
    // Track if we're currently writing
    writing: Arc<Mutex<bool>>,
    // Track if HTTP/2 SETTINGS exchange is complete
    pub http2_ready: Arc<Mutex<bool>>,
}

impl MailboxConnection {
    fn new(gobn: GoBNConnection, mailbox: LNCMailbox) -> Self {
        Self {
            last_packet: Arc::clone(&gobn.last_packet),
            gobn: Arc::new(Mutex::new(gobn)),
            mailbox: Arc::new(Mutex::new(mailbox)),
            read_buffer: Arc::new(Mutex::new(Vec::new())),
            write_buffer: Arc::new(Mutex::new(Vec::new())),
            encrypted_buffer: Arc::new(Mutex::new(Vec::new())),
            reading: Arc::new(Mutex::new(false)),
            read_error: Arc::new(Mutex::new(None)),
            writing: Arc::new(Mutex::new(false)),
            http2_ready: Arc::new(Mutex::new(false)),
        }
    }
    
    /// Initialize HTTP/2 by forcing the SETTINGS exchange to complete
    pub async fn initialize_http2(&self) -> Result<(), Box<dyn Error + Send + Sync>> {
        eprintln!("🔄 Initializing HTTP/2 connection...");
        
        // Give tonic a moment to send the preface and initial SETTINGS
        tokio::time::sleep(Duration::from_millis(100)).await;
        
        // Trigger a read to receive the server's SETTINGS
        // This will cause our async read handler to receive and process the server's SETTINGS
        // and automatically send the SETTINGS ACK
        let start = std::time::Instant::now();
        loop {
            let buf_len = {
                let buf = self.read_buffer.lock().await;
                buf.len()
            };
            
            if buf_len > 0 {
                eprintln!("✅ Received {} bytes from server (HTTP/2 SETTINGS)", buf_len);
                break;
            }
            
            if start.elapsed() > Duration::from_secs(2) {
                return Err("Timeout waiting for server SETTINGS".into());
            }
            
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        
        // Give time for SETTINGS ACK to be sent
        tokio::time::sleep(Duration::from_millis(100)).await;
        
        // Mark HTTP/2 as ready
        let mut ready = self.http2_ready.lock().await;
        *ready = true;
        drop(ready);
        
        eprintln!("✅ HTTP/2 SETTINGS exchange complete");
        Ok(())
    }
    
    /// Send an encrypted message through the mailbox
    pub async fn send_encrypted(&self, data: &[u8]) -> Result<(), Box<dyn Error + Send + Sync>> {
        eprintln!("🔒 Encrypting {} bytes for transmission", data.len());
        
        let mut mailbox = self.mailbox.lock().await;
        // Encrypt with Noise cipher
        let encrypted = mailbox.encrypt(data)?; // removed await as encrypt is now synchronous
        drop(mailbox);
        
        // Send via GoBN (wraps in MsgData, handles ACKs internally)
        let mut gobn = self.gobn.lock().await;
        gobn.write_msg(&encrypted).await?;
        gobn.flush().await?;
        
        Ok(())
    }
    
    /// Receive and decrypt a message from the mailbox
    pub async fn receive_encrypted(&self) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>> {
        let mut gobn = self.gobn.lock().await;
        
        // Read from GoBN (handles ACKs, PINGs, unwraps MsgData)
        // This returns only the Noise message payload
        let noise_msg = gobn.read_msg().await?;
        drop(gobn);
        
        eprintln!("🔓 Decrypting {} bytes of noise message", noise_msg.len());
        
        // Decrypt with Noise cipher
        let mut mailbox = self.mailbox.lock().await;
        let decrypted = mailbox.decrypt(&noise_msg)?;
        
        eprintln!("✅ Decrypted to {} bytes", decrypted.len());
        
        Ok(decrypted)
    }
}

impl Drop for MailboxConnection {
    fn drop(&mut self) {
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let gobn = Arc::clone(&self.gobn);
            runtime.spawn(async move {
                let close = async { gobn.lock().await.close().await };
                let _ = tokio::time::timeout(Duration::from_secs(5), close).await;
            });
        }
    }
}

// Implement AsyncRead for MailboxConnection
impl tokio::io::AsyncRead for MailboxConnection {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        
        // Check if there was a read error
        if let Ok(mut error_opt) = this.read_error.try_lock() {
            if let Some(error_msg) = error_opt.take() {
                return std::task::Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::Other,
                    error_msg
                )));
            }
        }
        
        // Try to get data from read buffer first
        let mut read_buffer = match this.read_buffer.try_lock() {
            Ok(guard) => guard,
            Err(_) => {
                cx.waker().wake_by_ref();
                return std::task::Poll::Pending;
            }
        };
        
        if !read_buffer.is_empty() {
            let to_read = std::cmp::min(buf.remaining(), read_buffer.len());
            buf.put_slice(&read_buffer[..to_read]);
            read_buffer.drain(..to_read);
            return std::task::Poll::Ready(Ok(()));
        }
        drop(read_buffer);
        
        // Check if we're already reading (avoid spawning multiple tasks)
        let mut is_reading = match this.reading.try_lock() {
            Ok(guard) => guard,
            Err(_) => {
                cx.waker().wake_by_ref();
                return std::task::Poll::Pending;
            }
        };
        
        if *is_reading {
            // Already reading, just wait
            drop(is_reading);
            return std::task::Poll::Pending;
        }
        
        // Mark that we're reading
        *is_reading = true;
        drop(is_reading);
        
        // Buffer is empty, need to read from connection
        let gobn = Arc::clone(&this.gobn);
        let mailbox = Arc::clone(&this.mailbox);
        let read_buf_arc = Arc::clone(&this.read_buffer);
        let encrypted_buf_arc = Arc::clone(&this.encrypted_buffer);
        let reading_flag = Arc::clone(&this.reading);
        let error_arc = Arc::clone(&this.read_error);
        let last_packet = Arc::clone(&this.last_packet);
        
        let waker = cx.waker().clone();
        tokio::spawn(async move {
            let result = async {
                // Read one GoBN packet (which contains encrypted Noise data)
                // Use a timeout to avoid blocking write operations
                let noise_encrypted = tokio::time::timeout(
                    Duration::from_millis(100),
                    async {
                        let mut gobn_guard = gobn.lock().await;
                        let msg = gobn_guard.read_msg().await?;
                        Ok::<_, Box<dyn Error + Send + Sync>>(msg)
                    }
                ).await;
                
                let noise_encrypted = match noise_encrypted {
                    Ok(Ok(msg)) => msg,
                    Ok(Err(e)) => return Err(e),
                    Err(_timeout) => {
                        // Timeout - couldn't get lock or no data available
                        // This is normal, just wake and retry later
                        let silence = last_packet.lock().unwrap().elapsed();
                        if silence > MAX_SILENCE {
                            return Err(format!("No packet from the node for {} seconds", silence.as_secs()).into());
                        }
                        return Ok(());
                    }
                };
                
                if noise_encrypted.is_empty() {
                    // No data read, just retry
                    return Ok(());
                }
                
                eprintln!("📥 Received {} bytes of encrypted Noise data", noise_encrypted.len());
                
                // Add to encrypted buffer
                let mut enc_buf = encrypted_buf_arc.lock().await;
                enc_buf.extend_from_slice(&noise_encrypted);
                
                eprintln!("   🔢 Encrypted buffer now has {} bytes", enc_buf.len());
                
                // Try to decrypt complete frames from the buffer
                // IMPORTANT: Only attempt decryption when we have enough bytes for a complete frame
                loop {
                    // Need at least 18 bytes for the length header
                    if enc_buf.len() < 18 {
                        eprintln!("   ⏳ Not enough data yet (need 18 bytes for header)");
                        break;
                    }
                    
                    // PEEK at the length header WITHOUT decrypting yet
                    // We need to check if we have enough bytes for the complete frame BEFORE
                    // attempting decryption (which would increment nonces)
                    
                    // To peek at the length, we need to manually decrypt just the header
                    // This is a bit tricky because decrypt() does both header and body
                    // For now, we'll use a heuristic: if decrypt fails with "Incomplete message",
                    // we know we need more data
                    
                    // Clone the buffer to test decryption
                    let encrypted_data = enc_buf.clone();
                    let enc_buf_len_before = enc_buf.len();
                    
                    let mut mailbox_guard = mailbox.lock().await;
                    
                    match mailbox_guard.decrypt(&encrypted_data) {
                        Ok(decrypted) => {
                            // Success! We had a complete frame
                            // Calculate how many bytes were consumed
                            let header_len = 18;
                            let body_len = decrypted.len() + 16; // plaintext + MAC
                            let total_consumed = header_len + body_len;
                            
                            eprintln!("   ✅ Successfully decrypted {} bytes (consumed {} encrypted bytes)", decrypted.len(), total_consumed);
                            
                            // Parse incoming HTTP/2 frames for debugging
                            eprintln!("🔍 Parsing incoming HTTP/2 frames:");
                            parse_and_log_http2_frames(&decrypted);
                            
                            // Remove consumed bytes from encrypted buffer
                            enc_buf.drain(..total_consumed);
                            drop(enc_buf);
                            drop(mailbox_guard);
                            
                            // Add decrypted data to read buffer
                            let mut read_buf = read_buf_arc.lock().await;
                            read_buf.extend_from_slice(&decrypted);
                            drop(read_buf);
                            
                            // Continue to see if there's another complete frame
                            enc_buf = encrypted_buf_arc.lock().await;
                            mailbox_guard = mailbox.lock().await;
                        }
                        Err(e) => {
                            // Incomplete frame - need more data
                            if e.to_string().contains("Incomplete message") {
                                eprintln!("   ⏳ Incomplete frame, waiting for more data");
                                break;
                            } else {
                                // Real decryption error - could be connection closing or corrupted data
                                eprintln!("   ❌ Decryption error: {}", e);
                                eprintln!("   📊 Encrypted buffer: {} bytes", enc_buf.len());
                                eprintln!("   🔢 Buffer length: {}", enc_buf_len_before);
                                
                                // Check if this might be a connection close or error message
                                // If buffer is very small (< 18 bytes), it's not a valid Noise frame
                                if enc_buf.len() < 18 {
                                    eprintln!("   💡 Buffer too small for Noise frame, might be connection closing");
                                    // Clear the buffer and break - don't propagate as error yet
                                    enc_buf.clear();
                                    break;
                                }
                                
                                drop(enc_buf);
                                drop(mailbox_guard);
                                return Err(e);
                            }
                        }
                    }
                }
                
                Ok::<(), Box<dyn Error + Send + Sync>>(())
            }.await;
            
            match result {
                Ok(_) => {
                    // Successfully processed data
                }
                Err(e) => {
                    eprintln!("Error reading from mailbox: {}", e);
                    let mut error = error_arc.lock().await;
                    *error = Some(e.to_string());
                }
            }
            
            // Mark that we're done reading
            let mut reading = reading_flag.lock().await;
            *reading = false;
            
            waker.wake();
        });
        
        std::task::Poll::Pending
    }
}

// HTTP/2 frame parser for debugging
fn parse_and_log_http2_frames(data: &[u8]) {
    // Check for HTTP/2 connection preface
    const HTTP2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    
    if data.starts_with(HTTP2_PREFACE) {
        eprintln!("🔍 HTTP/2 Connection Preface detected ({} bytes)", HTTP2_PREFACE.len());
        if data.len() > HTTP2_PREFACE.len() {
            eprintln!("🔍 Additional data after preface: {} bytes", data.len() - HTTP2_PREFACE.len());
            parse_http2_frames_from_offset(data, HTTP2_PREFACE.len());
        }
        return;
    }
    
    // Parse HTTP/2 frames
    parse_http2_frames_from_offset(data, 0);
}

fn parse_http2_frames_from_offset(data: &[u8], offset: usize) {
    let mut pos = offset;
    
    while pos + 9 <= data.len() {
        // HTTP/2 frame header: 9 bytes
        // 3 bytes: length (24-bit)
        // 1 byte: type
        // 1 byte: flags
        // 4 bytes: stream identifier (31-bit)
        
        let length = ((data[pos] as usize) << 16) | ((data[pos + 1] as usize) << 8) | (data[pos + 2] as usize);
        let frame_type = data[pos + 3];
        let flags = data[pos + 4];
        let stream_id = u32::from_be_bytes([
            data[pos + 5] & 0x7F,  // Clear reserved bit
            data[pos + 6],
            data[pos + 7],
            data[pos + 8],
        ]);
        
        let frame_type_name = match frame_type {
            0x00 => "DATA",
            0x01 => "HEADERS",
            0x02 => "PRIORITY",
            0x03 => "RST_STREAM",
            0x04 => "SETTINGS",
            0x05 => "PUSH_PROMISE",
            0x06 => "PING",
            0x07 => "GOAWAY",
            0x08 => "WINDOW_UPDATE",
            0x09 => "CONTINUATION",
            _ => "UNKNOWN",
        };
        
        eprintln!("🔍 HTTP/2 Frame: type={} (0x{:02x}), flags=0x{:02x}, stream_id={}, length={}", 
                  frame_type_name, frame_type, flags, stream_id, length);
        
        // For SETTINGS frames, parse the settings
        if frame_type == 0x04 && pos + 9 + length <= data.len() {
            parse_settings_frame(&data[pos + 9..pos + 9 + length], flags);
        }
        
        // For HEADERS frames, try to parse headers
        if frame_type == 0x01 && pos + 9 + length <= data.len() {
            parse_headers_frame(&data[pos + 9..pos + 9 + length], flags);
        }
        
        pos += 9 + length;
        
        if pos >= data.len() {
            break;
        }
    }
}

fn parse_settings_frame(payload: &[u8], flags: u8) {
    if flags & 0x01 != 0 {
        eprintln!("   📋 SETTINGS ACK");
        return;
    }
    
    let mut pos = 0;
    while pos + 6 <= payload.len() {
        let id = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
        let value = u32::from_be_bytes([
            payload[pos + 2],
            payload[pos + 3],
            payload[pos + 4],
            payload[pos + 5],
        ]);
        
        let setting_name = match id {
            0x01 => "HEADER_TABLE_SIZE",
            0x02 => "ENABLE_PUSH",
            0x03 => "MAX_CONCURRENT_STREAMS",
            0x04 => "INITIAL_WINDOW_SIZE",
            0x05 => "MAX_FRAME_SIZE",
            0x06 => "MAX_HEADER_LIST_SIZE",
            _ => "UNKNOWN",
        };
        
        eprintln!("   📋 {}={}", setting_name, value);
        pos += 6;
    }
}

fn parse_headers_frame(payload: &[u8], flags: u8) {
    // Never log HEADERS contents — they carry the gRPC session auth credential.
    eprintln!("   📨 HEADERS frame payload: {} bytes, flags=0x{:02x}", payload.len(), flags);
}

// Implement AsyncWrite for MailboxConnection  
impl tokio::io::AsyncWrite for MailboxConnection {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        
        // Buffer all frames to preserve order
        let mut write_buffer = match this.write_buffer.try_lock() {
            Ok(guard) => guard,
            Err(_) => {
                cx.waker().wake_by_ref();
                return std::task::Poll::Pending;
            }
        };
        
        eprintln!("📝 poll_write: Buffering {} bytes (total will be {} bytes)", 
                  buf.len(), write_buffer.len() + buf.len());
        write_buffer.extend_from_slice(buf);
        
        // Wake immediately to trigger flush
        cx.waker().wake_by_ref();
        
        std::task::Poll::Ready(Ok(buf.len()))
    }
    
    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        
        // Check if we're already writing
        let mut writing_guard = match this.writing.try_lock() {
            Ok(guard) => guard,
            Err(_) => {
                cx.waker().wake_by_ref();
                return std::task::Poll::Pending;
            }
        };
        
        if *writing_guard {
            // Still writing from previous flush
            return std::task::Poll::Pending;
        }
        
        let mut write_buffer = match this.write_buffer.try_lock() {
            Ok(guard) => guard,
            Err(_) => {
                cx.waker().wake_by_ref();
                return std::task::Poll::Pending;
            }
        };
        
        if write_buffer.is_empty() {
            return std::task::Poll::Ready(Ok(()));
        }
        
        let data = write_buffer.clone();
        write_buffer.clear();
        drop(write_buffer);
        
        eprintln!("📤 poll_flush: Sending {} bytes", data.len());
        parse_and_log_http2_frames(&data);
        
        *writing_guard = true;
        drop(writing_guard);
        
        // Check if this contains SETTINGS ACK to mark HTTP/2 as ready
        let is_settings_ack = data.len() >= 9 && 
                              data[data.len()-9..].starts_with(&[0x00, 0x00, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00]);
        
        let gobn = Arc::clone(&this.gobn);
        let mailbox = Arc::clone(&this.mailbox);
        let writing = Arc::clone(&this.writing);
        let http2_ready_arc = Arc::clone(&this.http2_ready);
        let error_arc = Arc::clone(&this.read_error);
        let waker = cx.waker().clone();
        
        tokio::spawn(async move {
            eprintln!("🔄 poll_flush task started");
            let result = async {
                eprintln!("🔐 Acquiring mailbox lock for encryption...");
                let mut mailbox_guard = mailbox.lock().await;
                eprintln!("✅ Mailbox lock acquired, encrypting...");
                let encrypted = mailbox_guard.encrypt(&data)?;
                drop(mailbox_guard);
                eprintln!("✅ Encryption complete, acquiring GoBN lock...");
                
                let mut gobn_guard = gobn.lock().await;
                eprintln!("✅ GoBN lock acquired, writing message...");
                gobn_guard.write_msg(&encrypted).await?;
                eprintln!("✅ Message written, flushing...");
                gobn_guard.flush().await?;
                eprintln!("✅ Flush complete!");
                
                if is_settings_ack {
                    let mut ready = http2_ready_arc.lock().await;
                    *ready = true;
                    eprintln!("✅ HTTP/2 SETTINGS exchange complete");
                }
                
                Ok::<(), Box<dyn Error + Send + Sync>>(())
            }.await;
            
            let mut writing_guard = writing.lock().await;
            *writing_guard = false;
            drop(writing_guard);
            
            if let Err(e) = result {
                eprintln!("❌ Error in poll_flush: {}", e);
                // These bytes are lost. End the session, or the call would wait for an answer to them.
                *error_arc.lock().await = Some(e.to_string());
            } else {
                eprintln!("✅ poll_flush task completed successfully");
            }
            waker.wake();
        });
        
        std::task::Poll::Pending
    }
    
    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        // For now, just return Ready - proper shutdown would close the GoBN connection
        std::task::Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
impl LNCMailbox {
    /// A connection that looks established, but whose node never answers.
    pub(crate) async fn connect_without_node(&mut self) -> Arc<Mutex<MailboxConnection>> {
        self.send_cipher = Some(TransportCipher::new([0; 32], [0; 32]));
        let (write, read) = self.try_connect_endpoint(&self.mailbox_send_url()).await.unwrap();
        let gobn = GoBNConnection::new(write, read, String::new());
        Arc::new(Mutex::new(MailboxConnection::new(gobn, self.clone())))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    // (ephemeral pubkey, stretched passphrase entropy, masked pubkey), computed
    // with the previous k256-based spake2_mask so the switch to libsecp256k1
    // cannot silently change what Act 1 puts on the wire.
    const SPAKE2_MASK_VECTORS: [(&str, &str, &str); 2] = [
        (
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
            "0000000000000000000000000000000000000000000000000000000000000001",
            "027d326ad1f29a51780507b91abe7424cc7ddc9b13387573c04ae7242c8a901da5",
        ),
        (
            "03a16bbddc8a19c2e1bd1002de8b705c8824273993d0cd4d23196c5a34b00890b8",
            "3a7bd3e2360a3d29eea436fcfb7e44c735d117c42d1c1835420b6b9942dd4f1b",
            "03a73088eca0f6254438613f326f8dc50f1b2214a2e00f1c1172f90fdeef74583c",
        ),
    ];

    #[test]
    fn spake2_mask_matches_known_vectors() {
        for (e_hex, pw_hex, masked_hex) in SPAKE2_MASK_VECTORS {
            let e = PublicKey::from_slice(&hex::decode(e_hex).unwrap()).unwrap();
            let masked = spake2_mask(&e, &hex::decode(pw_hex).unwrap()).unwrap();
            assert_eq!(hex::encode(masked.serialize()), masked_hex);
        }
    }

    #[test]
    fn spake2_mask_rejects_zero_scalar() {
        // N*0 would put the ephemeral key on the wire unmasked.
        let e = PublicKey::from_slice(&hex::decode(SPAKE2_MASK_VECTORS[0].0).unwrap()).unwrap();
        assert!(spake2_mask(&e, &[0u8; 32]).is_err());
    }

    // es and ee from BOLT #8 Appendix A: the Noise ECDH that LNC inherits from
    // brontide is SHA256 of the compressed shared point.
    #[test]
    fn ecdh_matches_bolt8_vectors() {
        let secp = Secp256k1::new();
        let local_static = Keypair::from_seckey_slice(&secp, &[0x11; 32]).unwrap();
        let state = NoiseHandshakeState::new(&local_static, vec![0u8; 32]).unwrap();
        let vectors = [
            (
                [0x12u8; 32],
                "028d7500dd4c12685d1f568b4c2b5048e8534b873319f3a8daa612b469132ec7f7",
                "1e2fb3c8fe8fb9f262f649f64d26ecf0f2c0a805a767cf02dc2d77a6ef1fdcc3",
            ),
            (
                [0x22u8; 32],
                "036360e856310ce5d294e8be33fc807077dc56ac80d95d9cd4ddbd21325eff73f7",
                "c06363d6cc549bcb7913dbb9ac1c33fc1158680c89e972000ecd06b36c472e47",
            ),
        ];
        for (secret, remote_hex, shared_hex) in vectors {
            let keypair = Keypair::from_seckey_slice(&secp, &secret).unwrap();
            let remote = PublicKey::from_slice(&hex::decode(remote_hex).unwrap()).unwrap();
            assert_eq!(hex::encode(state.ecdh(&remote, &keypair).unwrap()), shared_hex);
        }
    }

    /// A listener for a pretend relay, and its URL.
    pub(crate) async fn bind_relay() -> (tokio::net::TcpListener, String) {
        loop {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("ws://{}", listener.local_addr().unwrap());
            // mailbox_base_url() strips ":443" anywhere, so avoid ports 443xx.
            if !url.contains(":443") {
                return (listener, url);
            }
        }
    }

    const TEST_ENTROPY: &str = "000102030405060708090a0b0c0d";

    /// A mailbox for `relay` that skips the slow scrypt step.
    pub(crate) fn test_mailbox(relay: String) -> LNCMailbox {
        let data = parse_pairing_phrase_from_entropy(TEST_ENTROPY).unwrap();
        let mut mailbox = LNCMailbox::new(data, Some(relay)).unwrap();
        mailbox.stretched_passphrase = Some(vec![0x42; 32]);
        mailbox
    }

    // Prints what `handshake_keeps_secrets_out_of_logs_and_errors` looks for. That test
    // runs this one in a child process, to read what really ends up on stderr.
    #[tokio::test]
    #[ignore = "run by handshake_keeps_secrets_out_of_logs_and_errors"]
    async fn handshake_log_probe() {
        let keypair = Keypair::from_seckey_slice(&Secp256k1::new(), &[0x11; 32]).unwrap();
        let mut state = NoiseHandshakeState::new(&keypair, vec![0x42; 32]).unwrap();
        state.act1().unwrap();
        let ephemeral = state.local_ephemeral.unwrap().public_key();
        println!("ephemeral={}", hex::encode(ephemeral.serialize()));

        // A relay whose first message on the stream is a leftover FIN.
        let (listener, url) = bind_relay().await;
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
                    while let Some(Ok(Message::Text(text))) = ws.next().await {
                        let json: serde_json::Value = serde_json::from_str(&text).unwrap();
                        // Only the receive subscription has a top-level stream_id.
                        if let Some(sid) = json["stream_id"].as_str() {
                            // "BQ==" is base64 for 0x05, a GoBN FIN.
                            let reply = format!(
                                r#"{{"result":{{"desc":{{"stream_id":"{}"}},"msg":"BQ=="}}}}"#,
                                sid
                            );
                            ws.send(Message::Text(reply)).await.unwrap();
                        }
                    }
                });
            }
        });
        let error = test_mailbox(url).connect().await.err().expect("a FIN is not a SYN");
        println!("error={}", error);
    }

    // The ephemeral undoes the passphrase mask on Act 1, and the stream ID lets anyone
    // take the client's place at the relay.
    #[test]
    fn handshake_keeps_secrets_out_of_logs_and_errors() {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "lnc::tests::handshake_log_probe", "--ignored", "--nocapture"])
            .output()
            .unwrap();
        let printed = String::from_utf8_lossy(&out.stdout);
        let log = String::from_utf8_lossy(&out.stderr);
        let value = |name: &str| {
            let line = printed.lines().find_map(|line| line.split_once(name));
            line.unwrap_or_else(|| panic!("the probe did not print {name}: {log}")).1.trim()
        };

        assert!(!log.contains(value("ephemeral=")), "logged the unmasked ephemeral");
        let sid = derive_stream_id(&hex::decode(TEST_ENTROPY).unwrap());
        let sid = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &sid);
        assert!(!log.contains(&sid), "logged the stream ID");
        assert!(!value("error=").contains(&sid), "returned the stream ID to the caller");
    }

    #[tokio::test]
    async fn read_msg_limits_the_size_of_a_message() {
        // The largest frame a node may send, and one byte more.
        for (size, accepted) in [(MAX_MSGDATA_SIZE, true), (MAX_MSGDATA_SIZE + 1, false)] {
            let (listener, url) = bind_relay().await;
            tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
                let mut message = vec![0u8; size];
                message[1..5].copy_from_slice(&((size - 5) as u32).to_be_bytes());
                let chunks: Vec<&[u8]> = message.chunks(32 * 1024).collect();
                for (i, chunk) in chunks.iter().enumerate() {
                    let last = i == chunks.len() - 1;
                    let packet = create_gbn_data_packet(i as u8, last, false, chunk);
                    if ws.send(Message::Binary(packet)).await.is_err() {
                        return; // the client hung up
                    }
                }
                while let Some(Ok(_)) = ws.next().await {}
            });

            let (ws, _) = connect_async(url.as_str()).await.unwrap();
            let (write, read) = ws.split();
            let mut gobn = GoBNConnection::new(write, read, String::new());
            let message = gobn.read_msg().await.map(|message| message.len());
            if accepted {
                assert_eq!(message.unwrap(), size - 5);
            } else {
                assert!(message.is_err(), "accepted a message of {size} bytes");
            }
        }
    }

    // "transport-message" test from BOLT #8 Appendix A. lightning-node-connect frames and
    // rotates the same way, so these cover both. Messages 500 and 1000 are the first ones
    // after each key was used 1000 times (twice per message).
    #[test]
    fn transport_matches_bolt8_vectors_across_key_rotations() {
        let bytes32 = |hex: &str| <[u8; 32]>::try_from(hex::decode(hex).unwrap()).unwrap();
        let ck = bytes32("919219dbb2920afa8db80f9a51787a840bcf111ed8d588caf9ab4be716e42b01");
        let sk = bytes32("969ab31b4d288cedf6218839b27a3e2140827047f2c0f01bf5c04435d43511a9");
        let vectors = [
            (0, "cf2b30ddf0cf3f80e7c35a6e6730b59fe802473180f396d88a8fb0db8cbcf25d2f214cf9ea1d95"),
            (1, "72887022101f0b6753e0c7de21657d35a4cb2a1f5cde2650528bbc8f837d0f0d7ad833b1a256a1"),
            (500, "178cb9d7387190fa34db9c2d50027d21793c9bc2d40b1e14dcf30ebeeeb220f48364f7a4c68bf8"),
            (501, "1b186c57d44eb6de4c057c49940d79bb838a145cb528d6e8fd26dbe50a60ca2c104b56b60e45bd"),
            (1000, "4a2f3cc3b5e78ddb83dcb426d9863d9d9a723b0337c89dd0b005d89f8d3c05c52b76b29b740f09"),
            (1001, "2ecd8c8a5629d0d02ab457a0fdd0f7b90a192cd46be5ecb6ca570bfc5e268338b1a16cf4ef2d36"),
        ];

        let mut node = test_mailbox(String::new());
        node.send_cipher = Some(TransportCipher::new(ck, sk));
        let mut client = test_mailbox(String::new());
        client.recv_cipher = Some(TransportCipher::new(ck, sk));
        for i in 0..=1001 {
            let frame = node.encrypt(b"hello").unwrap();
            if let Some((_, expected)) = vectors.iter().find(|(message, _)| *message == i) {
                assert_eq!(hex::encode(&frame), *expected, "message {i}");
            }
            // A frame can arrive in pieces, also right before a rotation.
            let error = client.decrypt(&frame[..20]).unwrap_err().to_string();
            assert!(error.contains("Incomplete message"), "{error}");
            assert_eq!(client.decrypt(&frame).unwrap(), b"hello", "message {i}");
        }
    }
    /// A relay that accepts every WebSocket and never says anything.
    pub(crate) async fn silent_relay() -> String {
        let (listener, url) = bind_relay().await;
        tokio::spawn(async move {
            let mut open = Vec::new();
            while let Ok((tcp, _)) = listener.accept().await {
                open.push(tokio_tungstenite::accept_async(tcp).await.unwrap());
            }
        });
        url
    }

    #[tokio::test]
    async fn connecting_gives_up_on_a_silent_relay() {
        let url = silent_relay().await;
        let connecting = async { test_mailbox(url).connect().await.map(|_| ()) };
        let outcome = tokio::time::timeout(CONNECT_DEADLINE * 5, connecting).await;
        let error = outcome.expect("still waiting for the relay").unwrap_err();
        assert!(error.to_string().contains("No LNC session"), "{error}");
    }
    type RelaySocket = tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>;

    async fn accept_socket(listener: &tokio::net::TcpListener) -> RelaySocket {
        let (tcp, _) = listener.accept().await.unwrap();
        tokio_tungstenite::accept_async(tcp).await.unwrap()
    }

    /// The next message the client sent: the stream it is for, and the GoBN packet.
    async fn next_packet(socket: &mut RelaySocket) -> (String, Vec<u8>) {
        let frame = socket.next().await.unwrap().unwrap().into_text().unwrap();
        let json: serde_json::Value = serde_json::from_str(&frame).unwrap();
        let packet = json["msg"].as_str().unwrap();
        let packet = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, packet);
        (json["desc"]["stream_id"].as_str().unwrap().to_string(), packet.unwrap())
    }

    /// The node's side of Act 1 and 2, with one key as both its static and ephemeral key.
    /// `node` starts out like the client's state, with the two static keys swapped.
    fn answer_act1(act1: &[u8], node: &mut NoiseHandshakeState, stretched: &[u8]) -> Vec<u8> {
        let secp = Secp256k1::new();
        let keys = node.local_keypair;
        let node_pub = keys.public_key();
        let mut act2 = vec![act1[0]];
        act2.extend_from_slice(&node_pub.serialize());

        let sent = PublicKey::from_slice(&act1[1..34]).unwrap();
        if node.pattern == Pattern::Pairing {
            // Unmask e = me - N*pw, where N*pw = mask(X) - X for any point X.
            let n_pw = spake2_mask(&node_pub, stretched).unwrap().combine(&node_pub.negate(&secp)).unwrap();
            let e = sent.combine(&n_pw.negate(&secp)).unwrap();
            node.mix_hash(&e.serialize());
            node.decrypt_and_hash(&act1[34..]).unwrap();
            node.mix_hash(&node_pub.serialize());
            let shared = node.ecdh(&e, &keys).unwrap(); // ee, and also es
            node.mix_key(&shared);
            act2.extend(node.encrypt_and_hash(&node_pub.serialize()));
            node.mix_key(&shared);
        } else {
            node.mix_hash(&sent.serialize());
            let es = node.ecdh(&sent, &keys).unwrap(); // and also ee
            node.mix_key(&es);
            let ss = node.ecdh(&node.remote_static.unwrap(), &keys).unwrap(); // and also se
            node.mix_key(&ss);
            node.decrypt_and_hash(&act1[34..]).unwrap();
            node.mix_hash(&node_pub.serialize());
            node.mix_key(&es);
            node.mix_key(&ss);
        }
        let auth = b"Macaroon: 00";
        act2.extend(node.encrypt_and_hash(&(auth.len() as u32).to_be_bytes()));
        act2.extend(node.encrypt_and_hash(auth));
        act2
    }

    /// Plays relay and node for one session, up to the first message from the client.
    /// Returns the stream it came on, the message, and the client's static key.
    async fn serve_session(listener: &tokio::net::TcpListener, mut node: NoiseHandshakeState) -> (String, Vec<u8>, PublicKey) {
        let mut from_client = accept_socket(listener).await;
        let (stream, syn) = next_packet(&mut from_client).await;
        assert_eq!(syn[0], GBN_MSG_SYN);
        let mut to_client = accept_socket(listener).await;
        to_client.next().await.unwrap().unwrap(); // subscription
        to_client.send(Message::Binary(create_gbn_syn(GBN_N))).await.unwrap();
        next_packet(&mut from_client).await; // SYNACK

        // 9 = GoBN DATA header (4) + MsgData header (5)
        let act1 = next_packet(&mut from_client).await.1;
        let act2 = answer_act1(&act1[9..], &mut node, &[0x42; 32]);
        let mut msgdata = vec![0u8];
        msgdata.extend_from_slice(&(act2.len() as u32).to_be_bytes());
        msgdata.extend_from_slice(&act2);
        to_client.send(Message::Binary(create_gbn_data_packet(0, true, false, &msgdata))).await.unwrap();
        next_packet(&mut from_client).await; // ACK

        if node.pattern == Pattern::Pairing {
            let act3 = next_packet(&mut from_client).await.1[9..].to_vec();
            let client = node.decrypt_and_hash(&act3[1..50]).unwrap();
            node.remote_static = Some(PublicKey::from_slice(&client).unwrap());
            let se = node.ecdh(&node.remote_static.unwrap(), &node.local_keypair).unwrap();
            node.mix_key(&se);
            node.decrypt_and_hash(&act3[50..]).unwrap();
        }
        let client = node.remote_static.unwrap();
        let salt = node.chaining_key;
        let (from_client_key, _) = node.split().unwrap();
        let mut mailbox = test_mailbox(String::new());
        mailbox.recv_cipher = Some(TransportCipher::new(salt, from_client_key));
        let frame = next_packet(&mut from_client).await.1[9..].to_vec();
        let message = mailbox.decrypt(&frame).unwrap();
        // The session ends with a FIN, so that the node can take the next one.
        assert_eq!(next_packet(&mut from_client).await.1, create_gbn_fin());
        (stream, message, client)
    }

    // lightning-node-connect accepts the passphrase once. Later sessions use the static keys
    // from the first one, on a stream derived from them.
    #[tokio::test]
    async fn second_session_uses_the_paired_keys() {
        let (listener, url) = bind_relay().await;
        let node_keys = Keypair::from_seckey_slice(&Secp256k1::new(), &[0x21; 32]).unwrap();
        let node = tokio::spawn(async move {
            let state = NoiseHandshakeState::new(&node_keys, vec![0x42; 32]).unwrap();
            let first = serve_session(&listener, state).await;
            // The responder hashes the initiator's key first, like the initiator itself.
            let mut state = NoiseHandshakeState::with_pattern(Pattern::Paired, &node_keys, Vec::new()).unwrap();
            state.mix_hash(&first.2.serialize());
            state.mix_hash(&node_keys.public_key().serialize());
            state.remote_static = Some(first.2);
            let second = serve_session(&listener, state).await;
            (first, second)
        });

        let mut mailbox = test_mailbox(url);
        for message in [b"first", b"again"] {
            let connection = mailbox.get_connection().await.unwrap();
            assert!(Arc::ptr_eq(&connection, &mailbox.get_connection().await.unwrap()));
            connection.lock().await.send_encrypted(message).await.unwrap();
        }
        let (first, second) = node.await.unwrap();
        assert_eq!((&first.1[..], &second.1[..]), (&b"first"[..], &b"again"[..]));
        assert_ne!(first.0, second.0, "the second session used the passphrase's stream");
    }
}
