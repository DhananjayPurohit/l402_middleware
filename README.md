# l402_middleware
A middleware library for rust that uses [L402, formerly known as LSAT](https://github.com/lightninglabs/L402/blob/master/protocol-specification.md) (a protocol standard for authentication and paid APIs) and provides handler functions to accept microtransactions before serving ad-free content or any paid APIs. It supports Lightning Network Daemon (LND), Lightning Node Connect (LNC), Core Lightning (CLN), Eclair, Lightning URL (LNURL), Nostr Wallet Connect (NWC), and BOLT12 for generating invoices.

Check out the Go version here:
https://github.com/getAlby/lsat-middleware

The middleware:-

1. Checks the preference of the user whether they need paid content or free content.
2. Verify the L402 before serving paid content.
3. Send macaroon and invoice if the user prefers paid content and fails to present a valid L402.

It also supports **location-scoped ("realm") tokens** via `caveats::RequestBinding` — one payment can authorize a whole route rather than a single path — and **server-side settlement detection** via `LNClient::lookup_invoice`, so clients that can't return a usable preimage still work.

Settlement lookup is available on LND, CLN, BOLT12, and Eclair, and on NWC where the wallet implements the optional NIP-47 `lookup_invoice`. LNURL and LND over the LNC mailbox have no way to ask, and return an error. Settlement is always taken from the node's own status: a wallet knows the preimage of an invoice it minted before anyone pays it, so the preimage alone never counts as proof.

![186736015-f956dfe1-cba0-4dc3-9755-9d22cb1c7e77](https://github.com/user-attachments/assets/afc099e2-d0b8-4344-9665-17a81f6907bc)


## L402 Header Specifications

| **Header**            | **Description**                                                                                            | **Usage**                                                                                                  | **Example**                                                                                                                                   |
|-----------------------|------------------------------------------------------------------------------------------------------------|------------------------------------------------------------------------------------------------------------|-----------------------------------------------------------------------------------------------------------------------------------------------|
| **Accept-Authenticate** | Sent by the client to show interest in using L402 for authentication. | Used when the client wants to explore authentication options under L402. | `Accept-Authenticate: L402` |
| **WWW-Authenticate**   | Sent by the server to request L402 authentication, providing a macaroon and a payment invoice.             | Used when the client must pay or authenticate to access a resource.                                         | `WWW-Authenticate: L402 macaroon="AgEET...", invoice="lnbc1..."`                                                                              |
| **Authorization**      | Sent by the client to provide the macaroon and preimage (proof of payment) to access the resource.         | Used by the client after payment or authentication to prove access rights.                                  | `Authorization: L402 <macaroon>:<preimage>`                                                                                                  |


## Caveats: what a token is bound to

A macaroon carries caveats that limit where it can be spent. The crate
understands four:

| Caveat | Meaning |
|---|---|
| `RequestPath = /exact/path` | Valid for exactly one URL |
| `Realm = name` | Valid for every path the server maps to that realm |
| `RequestMethod = GET` | Valid for one HTTP method |
| `ExpiresAt = <unix seconds>` | Valid until an absolute time |
| `<Key> = <value>` | Your own binding, e.g. `McpTool = search` (see below) |

`RequestPath` and `Realm` are alternatives — a token carries one or the other,
never both. Build them with `caveats::RequestBinding` rather than by hand, so
minting and verification cannot drift apart:

```rust
use l402_middleware::caveats::RequestBinding;

// Exact path — one payment buys one URL. The default.
let binding = RequestBinding::path(req.uri().path().to_string(), "GET");

// Realm — one payment buys every route naming "library".
let binding = RequestBinding::realm("library", "GET");

// Either can expire.
let binding = binding.with_expiry(Some(expires_at_unix_seconds));

// Either can carry extra bindings: a token for one tool behind a shared
// endpoint can't call another. `None` for a reserved or malformed key.
let binding = binding.with_bound("McpTool", "search").expect("valid key");

let caveats = binding.to_caveats();   // mint these into the macaroon
```

Verify with the same binding:

```rust
use l402_middleware::l402;

l402::verify_l402_binding(&mac, &binding, root_key, preimage)?;
```

**Bind the method.** A binding always carries `RequestMethod`, so a token bought
for `GET` will not satisfy a `POST`. Hand-rolled caveat lists frequently omit
this, and a token that ignores the method is a token that can be replayed
against a different handler on the same path. `verify_l402_binding` rejects
tokens that were sold without a scope or a method. Those sold before version
2.3.8 can't be told apart and keep working for every method; to end them, change
the root key.

**Use `verify_l402_binding` where scope matters.** The older `verify_l402`,
which the Rocket middleware uses, exact-matches whatever caveat strings you hand
it. It rejects an `ExpiresAt` that has passed, but only accepts the very same
`ExpiresAt` that the token was sold with, so an expiry that moves with the clock
never matches, and it has no notion of realms. `verify_l402_binding` enforces
scope and method by exact match, checks the expiry that the token carries, and
rejects any scope or method predicate it was not given rather than letting it
pass.

That last part is the security-critical one: a verifier that lets an unknown
`RequestPath` or `Realm` predicate fall through to "satisfied" will accept a
token minted for a different route. `RequestBinding::verifier` is the single
place that guard lives, and the bypass tests at the bottom of `caveats.rs` cover
it.

**Bound caveats are checked by `verify_l402_binding`.** A token must have been
sold with every caveat added by `with_bound`, and with exactly the bound value.
Whoever holds a token can add caveats to it, but only at the end. So
`to_caveats` puts the bound ones first, and one that comes after the scope
doesn't count. Bound tokens that were sold before version 2.3.8 had it there and
have to be bought again. The check runs in `RequestBinding::check_bound`,
outside the `Verifier`, so code that builds its own verifier from
`binding.verifier()` must call `check_bound` too.


## Installation

Add the crate to your `Cargo.toml`:
```toml
[dependencies]
l402_middleware = "2.4.0"
```

By using the no-accept-authenticate-required feature, the check for the Accept-Authenticate header can be bypassed, allowing L402 to be treated as the default authentication option.
```toml
[dependencies]
l402_middleware = { version = "2.4.0", features = ["no-accept-authenticate-required"] }
```

The Rocket integration (Fairing, request guards, demo server) is behind the `rocket` feature, which is on by default. Library consumers that only call the handler functions (e.g. ngx_l402) can disable default features to drop rocket from their dependency tree:
```toml
[dependencies]
l402_middleware = { version = "2.4.0", default-features = false }
```

Ensure that you create a `.env` file based on the provided `.env_example` and configure all the necessary environment variables.

`ROOT_KEY` signs every token, so whoever knows or guesses it can make tokens without paying. Set it to at least 32 random bytes, e.g. from `openssl rand -hex 32`. A blank one is refused. Changing it invalidates every token sold so far.

### Upgrading from 2.3.8: tokens follow the L402 spec

New tokens have the [format of the L402 spec](https://github.com/lightninglabs/L402/blob/master/macaroon-spec.md),
so Lightning Labs' clients can pay for them. Tokens you have sold keep working.

If your code reads the payment hash from a token, it's now in
`mac.identifier()[2..34]`. In older tokens it's the whole identifier.

### Upgrading from 2.3.7: `libmacaroon` replaces `macaroon`

`macaroon` 0.3 depends on `sodiumoxide`, which is no longer maintained, so 2.3.8
uses `libmacaroon` 0.4. The `Macaroon` and `Verifier` types come from there in:

- `utils::parse_l402_header` and `utils::get_macaroon_from_string`
- `l402::verify_l402`, `l402::verify_l402_binding` and
  `l402::verify_l402_with_verifier`
- `RequestBinding::verifier` and `RequestBinding::check_bound`

Code that only passes these values on compiles as before. If your project uses
the `macaroon` crate itself, replace it:
```toml
[dependencies]
l402_middleware = "2.4.0"
libmacaroon = { version = "0.4", default-features = false } # instead of macaroon = "0.3"
```

Then rename `macaroon::` to `libmacaroon::` in your code and adapt the calls:

- `ByteString` is gone. Pass `&str` or `&[u8]`, and expect `&[u8]` back:
  `mac.identifier()` instead of `mac.identifier().0`.
- `Verifier::verify` takes `&[]` instead of `vec![]`.
- `macaroon::initialize()` is no longer needed. Remove it.

`libmacaroon` lists [all the differences](https://github.com/connyay/libmacaroon/blob/v0.4.0/README.md#api-changes-from-macaroon-030).

The new crate doesn't invalidate tokens you have sold. Only those with a
`with_bound` caveat have to be bought again, for the reason given under
[Caveats](#caveats-what-a-token-is-bound-to).

## Example
```rust
#[macro_use] extern crate rocket;

use rocket::serde::json::Json;
use rocket::serde::Serialize;
use rocket::http::Status;
use rocket::Request;
use dotenv::dotenv;
use std::env;
use std::sync::Arc;
use std::time::Duration;
use reqwest::Client;

use l402_middleware::{l402, lnclient, lnd, lnurl, nwc, cln, bolt12, eclair, middleware};
use l402_middleware::caveats::RequestBinding;

const SATS_PER_BTC: i64 = 100_000_000;
const MIN_SATS_TO_BE_PAID: i64 = 1;
const MSAT_PER_SAT: i64 = 1000;

#[derive(Serialize)]
#[serde(crate = "rocket::serde")]

pub struct FiatRateConfig {
    pub currency: String,
    pub amount: f64,
}

impl FiatRateConfig {
     // Converts fiat amount to BTC equivalent in millisats. Customization possible for different API endpoints.
    // Returns 0 if there is no price, and then the middleware answers with an error instead of an invoice.
    pub async fn fiat_to_btc_amount_func(&self) -> i64 {
        // Return the minimum sats if the amount is invalid.
        if self.amount <= 0.0 {
            return MIN_SATS_TO_BE_PAID * MSAT_PER_SAT;
        }

        // API request to get BTC equivalent of the fiat amount.
        // Every request without a token gets here, so cache the rate if you expect many.
        let url = format!(
            "https://blockchain.info/tobtc?currency={}&value={}",
            self.currency, self.amount
        );

        match fetch(&url).await {
            Ok(body) => btc_to_msat(&body).unwrap_or(0),
            Err(error) => {
                eprintln!("Exchange rate lookup failed: {}", error);
                0
            }
        }
    }
}

async fn fetch(url: &str) -> reqwest::Result<String> {
    let client = Client::builder().timeout(Duration::from_secs(10)).build()?;
    client.get(url).send().await?.error_for_status()?.text().await
}

// The amount in millisats, or None if the API sent anything but a positive number.
fn btc_to_msat(amount_in_btc: &str) -> Option<i64> {
    let amount: f64 = amount_in_btc.trim().parse().ok()?;
    let msat = (amount * SATS_PER_BTC as f64 * MSAT_PER_SAT as f64).round();
    (msat.is_finite() && msat > 0.0).then_some(msat as i64)
}

// Caveats the macaroon will carry. Customize as authentication needs require —
// but build them with RequestBinding, which also binds the HTTP method so a
// token bought for GET cannot be replayed against POST on the same path.
fn path_caveat(req: &Request<'_>) -> Vec<String> {
    RequestBinding::path(req.uri().path().to_string(), req.method().as_str())
        .to_caveats()
}

#[derive(Serialize)]
#[serde(crate = "rocket::serde")]

struct Response {
    code: u16,
    message: String
}

#[get("/")]
fn free() -> (Status, Json<Response>) {
    let response = Response {
        code: Status::Ok.code,
        message: String::from("Free content"),
    };

    (Status::Ok, Json(response))
}

#[get("/protected")]
fn protected(l402_info: l402::L402Info) -> (Status, Json<Response>) {
    let (status, message) = match l402_info.l402_type.as_str() {
        l402::L402_TYPE_FREE => (Status::Ok, String::from("Free content")),
        l402::L402_TYPE_PAYMENT_REQUIRED => (Status::PaymentRequired, String::from("Pay the invoice attached in response header")),
        l402::L402_TYPE_PAID => (Status::Ok, String::from("Protected content")),
        l402::L402_TYPE_ERROR => (
            Status::InternalServerError,
            l402_info.error.clone().unwrap_or_else(|| String::from("An error occurred")),
        ),
        _ => (Status::InternalServerError, String::from("Unknown type")),
    };

    let response = Response {
        code: status.code,
        message,
    };

    (status, Json(response))
}

// A variable that is set but left blank, as in .env_example, counts as unset.
fn optional_env(name: &str) -> Option<String> {
    env::var(name).ok().filter(|value| !value.trim().is_empty())
}

#[launch]
pub async fn rocket() -> rocket::Rocket<rocket::Build> {
     // Load environment variables from .env file
    dotenv().ok();

    // Get LN_CLIENT_TYPE from the environment
    let ln_client_type = env::var("LN_CLIENT_TYPE").expect("LN_CLIENT_TYPE not found in .env");

    // Initialize LNClientConfig based on LN_CLIENT_TYPE
    let ln_client_config = match ln_client_type.as_str() {
        "LNURL" => lnclient::LNClientConfig {
            ln_client_type,
            lnd_config: None,
            lnurl_config: Some(lnurl::LNURLOptions {
                address: env::var("LNURL_ADDRESS").expect("LNURL_ADDRESS not found in .env"),
            }),
            nwc_config: None,
            cln_config: None,
            bolt12_config: None,
            eclair_config: None,
            root_key: env::var("ROOT_KEY")
                .expect("ROOT_KEY not found in .env")
                .as_bytes()
                .to_vec(),
        },
        "LND" => {
            // Check if using LNC
            let lnc_pairing_phrase = optional_env("LNC_PAIRING_PHRASE");
            let lnc_mailbox_server = optional_env("LNC_MAILBOX_SERVER");
            
            // Configure based on connection type
            let lnd_options = if lnc_pairing_phrase.is_some() {
                // LNC mode - only pairing phrase needed, no cert/macaroon required
                lnd::LNDOptions {
                    address: None,
                    macaroon_file: None,
                    cert_file: None,
                    socks5_proxy: None,
                    lnc_pairing_phrase,
                    lnc_mailbox_server,
                }
            } else {
                // Traditional mode - all required
                lnd::LNDOptions {
                    address: Some(env::var("LND_ADDRESS").expect("LND_ADDRESS not found in .env")),
                    macaroon_file: Some(env::var("MACAROON_FILE_PATH").expect("MACAROON_FILE_PATH not found in .env")),
                    cert_file: Some(env::var("CERT_FILE_PATH").expect("CERT_FILE_PATH not found in .env")),
                    socks5_proxy: optional_env("SOCKS5_PROXY"), // Optional: e.g., "127.0.0.1:9050" for Tor
                    lnc_pairing_phrase: None,
                    lnc_mailbox_server: None,
                }
            };
            
            lnclient::LNClientConfig {
                ln_client_type,
                lnd_config: Some(lnd_options),
                lnurl_config: None,
                nwc_config: None,
                cln_config: None,
                bolt12_config: None,
                eclair_config: None,
                root_key: env::var("ROOT_KEY")
                    .expect("ROOT_KEY not found in .env")
                    .as_bytes()
                    .to_vec(),
            }
        },
        "NWC" => lnclient::LNClientConfig {
            ln_client_type,
            lnd_config: None,
            lnurl_config: None,
            cln_config: None,
            bolt12_config: None,
            eclair_config: None,
            nwc_config: Some(nwc::NWCOptions {
                uri: env::var("NWC_URI").expect("NWC_URI not found in .env"),
            }),
            root_key: env::var("ROOT_KEY")
                .expect("ROOT_KEY not found in .env")
                .as_bytes()
                .to_vec(),
        },
        "CLN" => lnclient::LNClientConfig {
            ln_client_type,
            lnd_config: None,
            lnurl_config: None,
            nwc_config: None,
            bolt12_config: None,
            eclair_config: None,
            cln_config: Some(cln::CLNOptions {
                lightning_dir: env::var("CLN_LIGHTNING_RPC_FILE_PATH").expect("CLN_LIGHTNING_RPC_FILE_PATH not found in .env"),
            }),
            root_key: env::var("ROOT_KEY")
                .expect("ROOT_KEY not found in .env")
                .as_bytes()
                .to_vec(),
        },
        "BOLT12" => lnclient::LNClientConfig {
            ln_client_type,
            lnd_config: None,
            lnurl_config: None,
            nwc_config: None,
            cln_config: None,
            eclair_config: None,
            bolt12_config: Some(bolt12::Bolt12Options {
                lightning_dir: env::var("CLN_LIGHTNING_RPC_FILE_PATH").expect("CLN_LIGHTNING_RPC_FILE_PATH not found in .env"),
                offer: env::var("BOLT12_LN_OFFER").expect("BOLT12_LN_OFFER not found in .env"),
            }),
            root_key: env::var("ROOT_KEY")
                .expect("ROOT_KEY not found in .env")
                .as_bytes()
                .to_vec(),
        },
        "ECLAIR" => lnclient::LNClientConfig {
            ln_client_type,
            lnd_config: None,
            lnurl_config: None,
            nwc_config: None,
            cln_config: None,
            bolt12_config: None,
            eclair_config: Some(eclair::EclairOptions {
                api_url: env::var("ECLAIR_API_URL").expect("ECLAIR_API_URL not found in .env"),
                password: env::var("ECLAIR_PASSWORD").expect("ECLAIR_PASSWORD not found in .env"),
            }),
            root_key: env::var("ROOT_KEY")
                .expect("ROOT_KEY not found in .env")
                .as_bytes()
                .to_vec(),
        },
        _ => panic!("Invalid LN_CLIENT_TYPE. Expected 'LNURL', 'LND', 'NWC', 'CLN', 'BOLT12', or 'ECLAIR'."),
    };

    // Initialize Fiat Rate Config
    let fiat_rate_config = Arc::new(FiatRateConfig {
        currency: "USD".to_string(),
        amount: 0.01,
    });

    let l402_middleware = middleware::L402Middleware::new_l402_middleware(
        ln_client_config.clone(),
        Arc::new(move |_req: &Request<'_>| {
            let fiat_rate_config = Arc::clone(&fiat_rate_config);
            Box::pin(async move {
                fiat_rate_config.fiat_to_btc_amount_func().await
            })
        }),
        Arc::new(move |req: &Request<'_>| {
            path_caveat(req)
        }),
    ).await.unwrap();

    rocket::build()
        .attach(l402_middleware)
        .mount("/", routes![free, protected])
}
```

## Testing

Run tests with:
- `cargo test --verbose` for standard tests
- `cargo test --verbose --features "no-accept-authenticate-required"` to run tests with accept-authenticate header requirements disabled
