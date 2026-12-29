//! A macaroon is bound to a *protection space* plus an HTTP method, optionally
//! with an expiry:
//!
//!   - `RequestPath = /exact`  — exactly one URL (default; metered per path)
//!   - `Realm = name`          — a named protection space; one payment covers
//!                               every path the server maps to that realm
//!   - `RequestMethod = GET`   — the HTTP method (always bound)
//!   - `ExpiresAt = <unix>`    — optional absolute expiry
//!   - `<Key> = <value>`       — optional consumer-defined bindings (e.g.
//!                               `McpTool = search`), see [`RequestBinding::with_bound`]
//!
//! SECURITY: the scope and method caveats are enforced by EXACT match. The
//! verifier's general callback must REJECT any such predicate rather than let
//! it fall through — otherwise a token minted for one route/realm/method would
//! validate against another (an auth bypass). That guard lives in exactly one
//! place — `RequestBinding::verifier` — and is covered by the bypass tests at
//! the bottom of this file. Bound caveats can't be guarded there (a verifier
//! only judges the caveats a token carries, so it can't require one), so
//! `RequestBinding::check_bound` enforces them; `verify_l402_binding` runs both.

use libmacaroon::{Macaroon, Verifier};
use std::time::{SystemTime, UNIX_EPOCH};

/// The protection space a macaroon is bound to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Scope {
    /// Bind to one exact request path — one payment authorizes one URL.
    Path(String),
    /// Bind to a named realm — one payment authorizes every path the server
    /// maps to this realm.
    Realm(String),
}

impl Scope {
    /// The caveat string that carries this scope in the macaroon.
    fn caveat(&self) -> String {
        match self {
            Scope::Path(p) => format!("RequestPath = {}", p),
            Scope::Realm(r) => format!("Realm = {}", r),
        }
    }
}

/// A macaroon's binding to a request: protection space + HTTP method (+ expiry).
///
/// Build one from request context, then use it for BOTH minting (`to_caveats`)
/// and verification (`verifier` / [`crate::l402::verify_l402_binding`]) so the
/// two can never drift.
#[derive(Clone, Debug)]
pub struct RequestBinding {
    pub scope: Scope,
    pub method: String,
    /// Absolute expiry as a Unix timestamp (seconds). `None` = no expiry.
    /// Consulted only at mint time; at verify, the `ExpiresAt` caveat carried by
    /// the macaroon is what's checked.
    pub expires_at: Option<i64>,
    /// Extra `Key = value` bindings, enforced like scope and method. Set them
    /// with [`RequestBinding::with_bound`].
    pub bound: Vec<(String, String)>,
}

/// Caveat keys this module already owns; `with_bound` cannot take them.
const RESERVED_KEYS: [&str; 4] = ["RequestPath", "Realm", "RequestMethod", "ExpiresAt"];

impl RequestBinding {
    /// Bind to an exact request path + method (the default L402 behaviour).
    pub fn path(path: impl Into<String>, method: impl Into<String>) -> Self {
        Self {
            scope: Scope::Path(path.into()),
            method: method.into(),
            expires_at: None,
            bound: Vec::new(),
        }
    }

    /// Bind to a named realm + method — one payment authorizes the whole realm.
    pub fn realm(realm: impl Into<String>, method: impl Into<String>) -> Self {
        Self {
            scope: Scope::Realm(realm.into()),
            method: method.into(),
            expires_at: None,
            bound: Vec::new(),
        }
    }

    /// Set the expiry (Unix seconds). `None` leaves the token non-expiring.
    pub fn with_expiry(mut self, expires_at: Option<i64>) -> Self {
        self.expires_at = expires_at;
        self
    }

    /// Also bind the token to `Key = value` — e.g. `McpTool = search`, so a
    /// token bought for one tool behind a shared endpoint can't call another.
    ///
    /// [`crate::l402::verify_l402_binding`] enforces a bound caveat like scope
    /// and method: exact match, any other value for the same key is rejected,
    /// and so is a token that wasn't sold with the key at all. Setting a key
    /// twice keeps the last value.
    ///
    /// Returns `None` if `key` is empty, contains whitespace or `=`, or is one
    /// of the caveats this module already owns (`RequestPath`, `Realm`,
    /// `RequestMethod`, `ExpiresAt`).
    pub fn with_bound(mut self, key: impl Into<String>, value: impl Into<String>) -> Option<Self> {
        let key = key.into();
        if key.is_empty()
            || key.contains(|c: char| c.is_whitespace() || c == '=')
            || RESERVED_KEYS.contains(&key.as_str())
        {
            return None;
        }
        let value = value.into();
        match self.bound.iter_mut().find(|(k, _)| *k == key) {
            Some(entry) => entry.1 = value,
            None => self.bound.push((key, value)),
        }
        Some(self)
    }

    fn bound_caveats(&self) -> impl Iterator<Item = String> + '_ {
        self.bound.iter().map(|(k, v)| format!("{} = {}", k, v))
    }

    /// The caveats to bake into the macaroon at mint time.
    ///
    /// The bound ones come before the scope. The holder of a token can only add
    /// caveats after it, so that is how [`RequestBinding::check_bound`] knows
    /// which ones the token was sold with. Keep them there if you add your own.
    pub fn to_caveats(&self) -> Vec<String> {
        let mut caveats: Vec<String> = self.bound_caveats().collect();
        caveats.push(self.scope.caveat());
        caveats.push(format!("RequestMethod = {}", self.method));
        if let Some(ts) = self.expires_at {
            caveats.push(format!("ExpiresAt = {}", ts));
        }
        caveats
    }

    /// Check `mac` against the bound caveats: every bound key must appear before
    /// the scope, and every caveat under a bound key must carry exactly the
    /// bound value.
    ///
    /// This runs outside the [`Verifier`] because a verifier only judges caveats
    /// that are present — a token minted before the binding existed (no
    /// `McpTool` at all) would pass. After the scope the caveat proves nothing,
    /// because whoever holds a token can add it there. That also excludes bound
    /// tokens that were sold before version 2.3.8, which had it there.
    /// [`crate::l402::verify_l402_binding`] runs it on every verification.
    pub fn check_bound(&self, mac: &Macaroon) -> Result<(), String> {
        let predicates = predicates(mac);
        let sold = before_scope(&predicates);
        for (key, value) in &self.bound {
            let prefix = format!("{} = ", key);
            let mut values = predicates.iter().filter_map(|p| p.strip_prefix(prefix.as_bytes()));
            if values.any(|v| v != value.as_bytes()) {
                return Err(format!("macaroon is bound to a different {}", key));
            }
            if !sold.iter().any(|p| p.starts_with(prefix.as_bytes())) {
                return Err(format!("macaroon was not sold with required caveat {}", key));
            }
        }
        Ok(())
    }

    /// A [`Verifier`] that enforces this binding: the scope and method caveats
    /// by exact match, `ExpiresAt` by a time check, and — critically — REJECTS
    /// any other scope/method predicate instead of letting it pass. Bound
    /// caveats are exact-matched here too, but a wrong or missing bound value is
    /// only caught by [`RequestBinding::check_bound`]; verify through
    /// [`crate::l402::verify_l402_binding`], which runs both.
    pub fn verifier(&self) -> Verifier {
        let mut verifier = Verifier::default();
        verifier.satisfy_exact(self.scope.caveat());
        verifier.satisfy_exact(format!("RequestMethod = {}", self.method));
        for caveat in self.bound_caveats() {
            verifier.satisfy_exact(caveat);
        }
        verifier.satisfy_general(|predicate| match reserved_key(predicate) {
            Some("ExpiresAt") => !has_expired(predicate),
            // SECURITY: scope and method predicates are exact-matched above.
            // Accepting one here would let a token minted for one
            // route/realm/method verify against any other — an auth bypass.
            Some(_) => false,
            None => std::str::from_utf8(predicate).is_ok(),
        });
        verifier
    }
}

/// The first-party caveats of `mac`, in the order they were added.
pub(crate) fn predicates(mac: &Macaroon) -> Vec<&[u8]> {
    mac.first_party_caveats()
        .into_iter()
        .filter_map(|c| c.as_first_party().map(|fp| fp.predicate()))
        .collect()
}

/// Which of the caveats this module owns `predicate` is, in whatever spelling.
fn reserved_key(predicate: &[u8]) -> Option<&'static str> {
    let key = std::str::from_utf8(predicate).ok()?.split('=').next()?.trim();
    RESERVED_KEYS.into_iter().find(|reserved| *reserved == key)
}

/// The caveats in front of the first one this module owns. The holder of a token with a scope
/// can't add any there.
pub(crate) fn before_scope<C: AsRef<[u8]>>(caveats: &[C]) -> &[C] {
    let scope = caveats.iter().position(|c| reserved_key(c.as_ref()).is_some());
    &caveats[..scope.unwrap_or(caveats.len())]
}

/// Whether a token with these caveats is limited to a scope and a method.
pub(crate) fn has_scope_and_method<C: AsRef<[u8]>>(caveats: &[C]) -> bool {
    let has = |keys: &[&str]| {
        caveats.iter().filter_map(|c| reserved_key(c.as_ref())).any(|key| keys.contains(&key))
    };
    has(&["RequestPath", "Realm"]) && has(&["RequestMethod"])
}

/// Whether `caveat` is an expiry that has passed. One that can't be read counts too: someone
/// meant to limit the token, and ignoring that would make it valid forever.
pub(crate) fn has_expired(caveat: &[u8]) -> bool {
    if reserved_key(caveat) != Some("ExpiresAt") {
        return false;
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);
    let expiry = std::str::from_utf8(caveat)
        .ok()
        .and_then(|caveat| caveat.strip_prefix("ExpiresAt = ")?.parse::<i64>().ok());
    expiry.is_none_or(|expiry| now > expiry)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::l402::{verify_l402, verify_l402_binding, verify_l402_with_verifier};
    use crate::macaroon_util::get_macaroon_as_string;
    use crate::utils::parse_l402_header;
    use libmacaroon::MacaroonKey;
    use lightning::types::payment::{PaymentHash, PaymentPreimage};

    const ROOT_KEY: [u8; 4] = [1, 2, 3, 4];

    // Mint a macaroon carrying `caveats`, bound to the payment hash of a fixed
    // preimage, and return the parseable "<macaroon>:<preimage_hex>" auth value.
    fn mint(caveats: Vec<String>) -> (libmacaroon::Macaroon, PaymentPreimage) {
        let preimage = PaymentPreimage([7u8; 32]);
        let payment_hash = PaymentHash::from(preimage);
        let mac_str = get_macaroon_as_string(payment_hash, caveats, ROOT_KEY.to_vec()).unwrap();
        // Round-trip through the wire format the client would send.
        let hex_preimage = hex::encode(preimage.0);
        let auth = format!("{}:{}", mac_str, hex_preimage);
        parse_l402_header(&auth).unwrap()
    }

    // The same as version 2.3.7 minted it, with one key for all tokens.
    fn mint_2_3_7(caveats: &[String]) -> (Macaroon, PaymentPreimage) {
        let preimage = PaymentPreimage([7u8; 32]);
        let key = MacaroonKey::generate(&ROOT_KEY);
        let mut mac = Macaroon::create(Some("L402"), &key, PaymentHash::from(preimage).0).unwrap();
        for caveat in caveats {
            mac.add_first_party_caveat(caveat).unwrap();
        }
        (mac, preimage)
    }

    // What any holder can do to a token, without the root key.
    fn append(mut mac: Macaroon, caveat: &str) -> Macaroon {
        mac.add_first_party_caveat(caveat).unwrap();
        mac
    }

    #[test]
    fn path_token_verifies_on_its_path() {
        let (mac, preimage) = mint(RequestBinding::path("/a", "GET").to_caveats());
        let binding = RequestBinding::path("/a", "GET");
        assert!(verify_l402_binding(&mac, &binding, ROOT_KEY.to_vec(), preimage).is_ok());
    }

    #[test]
    fn path_token_rejected_on_other_path() {
        let (mac, preimage) = mint(RequestBinding::path("/a", "GET").to_caveats());
        let binding = RequestBinding::path("/b", "GET");
        assert!(verify_l402_binding(&mac, &binding, ROOT_KEY.to_vec(), preimage).is_err());
    }

    #[test]
    fn realm_token_verifies_across_paths_in_the_realm() {
        // One payment (realm token), two different request paths — both pass,
        // because the binding is the realm, not the path.
        let (mac, preimage) = mint(RequestBinding::realm("blobs", "GET").to_caveats());
        for path in ["/aaaa", "/bbbb", "/whatever"] {
            let _ = path; // path isn't part of a realm binding
            let binding = RequestBinding::realm("blobs", "GET");
            assert!(
                verify_l402_binding(&mac, &binding, ROOT_KEY.to_vec(), preimage).is_ok(),
                "realm token should cover every path in the realm"
            );
        }
    }

    #[test]
    fn realm_token_rejected_on_different_realm() {
        let (mac, preimage) = mint(RequestBinding::realm("read", "GET").to_caveats());
        let binding = RequestBinding::realm("write", "GET");
        assert!(verify_l402_binding(&mac, &binding, ROOT_KEY.to_vec(), preimage).is_err());
    }

    #[test]
    fn token_rejected_cross_method() {
        let (mac, preimage) = mint(RequestBinding::realm("blobs", "GET").to_caveats());
        let binding = RequestBinding::realm("blobs", "PUT");
        assert!(verify_l402_binding(&mac, &binding, ROOT_KEY.to_vec(), preimage).is_err());
    }

    #[test]
    fn path_token_cannot_pose_as_realm_token() {
        // A macaroon minted with a Realm caveat must NOT validate against a
        // path binding, and vice versa — the scope kinds don't cross.
        let (mac, preimage) = mint(RequestBinding::realm("blobs", "GET").to_caveats());
        let path_binding = RequestBinding::path("/aaaa", "GET");
        assert!(verify_l402_binding(&mac, &path_binding, ROOT_KEY.to_vec(), preimage).is_err());
    }

    #[test]
    fn token_sold_without_scope_or_method_rejected() {
        let binding = RequestBinding::path("/a", "POST");
        for (sold, missing) in [
            ("RequestPath = /a", "RequestMethod = POST"),
            ("RequestMethod = POST", "RequestPath = /a"),
        ] {
            let (mac, preimage) = mint(vec![sold.to_string()]);
            assert!(verify_l402_binding(&mac, &binding, ROOT_KEY.to_vec(), preimage).is_err(), "{sold}");

            let mac = append(mac, missing);
            let caveats = binding.to_caveats();
            let verifier = &mut binding.verifier();
            assert!(verify_l402_binding(&mac, &binding, ROOT_KEY.to_vec(), preimage).is_err(), "{sold}");
            assert!(verify_l402(&mac, caveats, ROOT_KEY.to_vec(), preimage).is_err(), "{sold}");
            assert!(verify_l402_with_verifier(&mac, verifier, ROOT_KEY.to_vec(), preimage).is_err(), "{sold}");
        }
    }

    #[test]
    fn token_sold_without_method_works_only_as_sold() {
        let sold = vec!["RequestPath = /a".to_string()];
        let more = vec!["RequestPath = /a".to_string(), "Tier = gold".to_string()];
        let mut verifier = Verifier::default();
        verifier.satisfy_exact(&sold[0]);

        let (mac, preimage) = mint(sold.clone());
        assert!(verify_l402(&mac, sold.clone(), ROOT_KEY.to_vec(), preimage).is_ok());
        assert!(verify_l402_with_verifier(&mac, &mut verifier, ROOT_KEY.to_vec(), preimage).is_ok());
        let mac = append(mac, &more[1]);
        assert!(verify_l402(&mac, more, ROOT_KEY.to_vec(), preimage).is_err());

        // Those sold earlier can't be told from completed ones, so they keep working.
        let (mac, preimage) = mint_2_3_7(&sold);
        assert!(verify_l402(&mac, sold, ROOT_KEY.to_vec(), preimage).is_ok());
        for (path, valid) in [("/a", true), ("/b", false)] {
            let binding = RequestBinding::path(path, "POST");
            assert_eq!(verify_l402_binding(&mac, &binding, ROOT_KEY.to_vec(), preimage).is_ok(), valid);
        }
    }

    #[test]
    fn token_that_carries_its_preimage_works() {
        let binding = RequestBinding::path("/a", "GET");
        for sold in [binding.to_caveats(), vec!["RequestPath = /a".to_string()]] {
            let (mac, preimage) = mint(sold.clone());
            for (carried, valid) in [(hex::encode(preimage.0), true), ("00".repeat(32), false)] {
                let mac = append(mac.clone(), &format!("preimage={carried}"));
                let result = verify_l402(&mac, sold.clone(), ROOT_KEY.to_vec(), preimage);
                assert_eq!(result.is_ok(), valid, "{sold:?}");
            }
        }
    }

    #[test]
    fn expired_token_rejected() {
        let past = 1_000_000_000i64; // 2001 — safely in the past
        let (mac, preimage) = mint(
            RequestBinding::realm("blobs", "GET")
                .with_expiry(Some(past))
                .to_caveats(),
        );
        let binding = RequestBinding::realm("blobs", "GET");
        assert!(verify_l402_binding(&mac, &binding, ROOT_KEY.to_vec(), preimage).is_err());
    }

    #[test]
    fn unreadable_expiry_or_scope_rejected() {
        let binding = RequestBinding::realm("blobs", "GET");
        for caveat in [
            "ExpiresAt = 4102444800.5",
            "ExpiresAt = 2100-01-01T00:00:00Z",
            "ExpiresAt = 4102444800 ",
            "ExpiresAt = ",
            "ExpiresAt=4102444800",
            "ExpiresAt",
            "Realm=other",
        ] {
            let mut caveats = binding.to_caveats();
            caveats.push(caveat.to_string());
            let (mac, preimage) = mint(caveats);
            assert!(
                verify_l402_binding(&mac, &binding, ROOT_KEY.to_vec(), preimage).is_err(),
                "{caveat:?} was ignored"
            );
        }
        // Other keys are the holder's business, also when they start like one of ours.
        let mut caveats = binding.to_caveats();
        caveats.push("RealmNote = x".to_string());
        let (mac, preimage) = mint(caveats);
        assert!(verify_l402_binding(&mac, &binding, ROOT_KEY.to_vec(), preimage).is_ok());
    }

    fn tool(name: &str) -> RequestBinding {
        RequestBinding::path("/mcp", "POST")
            .with_bound("McpTool", name)
            .unwrap()
    }

    #[test]
    fn bound_token_verifies_on_its_value() {
        let (mac, preimage) = mint(tool("search").to_caveats());
        assert!(verify_l402_binding(&mac, &tool("search"), ROOT_KEY.to_vec(), preimage).is_ok());
    }

    #[test]
    fn bound_token_rejected_on_other_value() {
        // The bypass this guards: a cheap tool's token calling an expensive one.
        let (mac, preimage) = mint(tool("search").to_caveats());
        assert!(
            verify_l402_binding(&mac, &tool("summarize"), ROOT_KEY.to_vec(), preimage).is_err()
        );
    }

    #[test]
    fn bound_value_is_not_a_prefix_match() {
        let (mac, preimage) = mint(tool("search").to_caveats());
        assert!(
            verify_l402_binding(&mac, &tool("search_all"), ROOT_KEY.to_vec(), preimage).is_err()
        );
    }

    #[test]
    fn token_without_bound_caveat_rejected_where_required() {
        // Minted before the binding existed: same path and method, no McpTool.
        let (mac, preimage) = mint(RequestBinding::path("/mcp", "POST").to_caveats());
        assert!(verify_l402_binding(&mac, &tool("search"), ROOT_KEY.to_vec(), preimage).is_err());
    }

    #[test]
    fn holder_cannot_add_a_bound_caveat() {
        let plain = RequestBinding::path("/mcp", "POST");
        let bound = |binding: &RequestBinding| binding.clone().with_bound("McpTool", "summarize").unwrap();
        for sold in [plain.clone(), plain.clone().with_bound("McpMethod", "tools/call").unwrap()] {
            let wanted = bound(&sold);
            let (mac, preimage) = mint(sold.to_caveats());
            let mac = append(mac, "McpTool = summarize");
            assert!(verify_l402_binding(&mac, &wanted, ROOT_KEY.to_vec(), preimage).is_err());
            assert!(verify_l402(&mac, wanted.to_caveats(), ROOT_KEY.to_vec(), preimage).is_err());

            // It still is what it was sold as.
            assert!(verify_l402_binding(&mac, &sold, ROOT_KEY.to_vec(), preimage).is_ok());

            let (mac, preimage) = mint(wanted.to_caveats());
            assert!(verify_l402_binding(&mac, &wanted, ROOT_KEY.to_vec(), preimage).is_ok());
            assert!(verify_l402(&mac, wanted.to_caveats(), ROOT_KEY.to_vec(), preimage).is_ok());
        }
    }

    #[test]
    fn bound_caveats_verify_in_any_order_and_after_custom_ones() {
        let binding = |keys: [&str; 2]| {
            let binding = RequestBinding::path("/mcp", "POST");
            keys.iter().fold(binding, |b, key| b.with_bound(*key, "x").unwrap())
        };
        let mut caveats = vec!["Customer = 7".to_string()];
        caveats.extend(binding(["McpTool", "McpMethod"]).to_caveats());
        let (mac, preimage) = mint(caveats);
        let mac = append(mac, "ExpiresAt = 4102444800");
        let other_order = binding(["McpMethod", "McpTool"]);
        assert!(verify_l402_binding(&mac, &other_order, ROOT_KEY.to_vec(), preimage).is_ok());
    }

    #[test]
    fn bound_token_sold_before_2_3_8_only_works_without_requirement() {
        // The bound caveat came last, just where a holder adds one.
        let sold = ["RequestPath = /mcp", "RequestMethod = POST", "McpTool = search"];
        let (mac, preimage) = mint_2_3_7(&sold.map(String::from));
        let plain = RequestBinding::path("/mcp", "POST");
        assert!(verify_l402_binding(&mac, &tool("search"), ROOT_KEY.to_vec(), preimage).is_err());
        assert!(verify_l402_binding(&mac, &plain, ROOT_KEY.to_vec(), preimage).is_ok());
    }

    #[test]
    fn bound_token_still_verifies_without_requirement() {
        // An extra caveat only narrows a token; a binding that doesn't ask for
        // McpTool treats it like any other attenuation.
        let (mac, preimage) = mint(tool("search").to_caveats());
        let plain = RequestBinding::path("/mcp", "POST");
        assert!(verify_l402_binding(&mac, &plain, ROOT_KEY.to_vec(), preimage).is_ok());
    }

    #[test]
    fn bound_token_still_checks_scope_and_method() {
        let (mac, preimage) = mint(tool("search").to_caveats());
        let other_path = RequestBinding::path("/other", "POST")
            .with_bound("McpTool", "search")
            .unwrap();
        let other_method = RequestBinding::path("/mcp", "GET")
            .with_bound("McpTool", "search")
            .unwrap();
        assert!(verify_l402_binding(&mac, &other_path, ROOT_KEY.to_vec(), preimage).is_err());
        assert!(verify_l402_binding(&mac, &other_method, ROOT_KEY.to_vec(), preimage).is_err());
    }

    #[test]
    fn token_with_two_values_for_a_bound_key_rejected() {
        let mut caveats = tool("search").to_caveats();
        caveats.push("McpTool = summarize".to_string());
        let (mac, preimage) = mint(caveats);
        for name in ["search", "summarize"] {
            assert!(
                verify_l402_binding(&mac, &tool(name), ROOT_KEY.to_vec(), preimage).is_err(),
                "{name}"
            );
        }
    }

    #[test]
    fn with_bound_rejects_reserved_and_malformed_keys() {
        let b = || RequestBinding::path("/a", "GET");
        for key in [
            "RequestPath",
            "Realm",
            "RequestMethod",
            "ExpiresAt",
            "",
            "Mcp Tool",
            "Mcp=Tool",
        ] {
            assert!(b().with_bound(key, "x").is_none(), "{key:?}");
        }
    }

    #[test]
    fn with_bound_same_key_keeps_last_value() {
        let b = RequestBinding::path("/a", "GET")
            .with_bound("McpTool", "a")
            .unwrap()
            .with_bound("McpTool", "b")
            .unwrap();
        assert_eq!(
            b.to_caveats(),
            vec!["McpTool = b", "RequestPath = /a", "RequestMethod = GET"]
        );
    }
}
