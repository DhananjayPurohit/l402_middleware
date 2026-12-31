use crate::lndrpc::lnrpc;
use bitcoin::hashes::Hash;
use lightning_invoice::{Bolt11Invoice, SignedRawBolt11Invoice};
use reqwest::{redirect::Policy, Client, Response, Url};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use tokio::sync::Mutex;

use crate::lnclient;
use crate::utils;

#[derive(Debug, Clone)]
pub struct LNURLOptions {
    pub address: String,
}

#[derive(Debug, serde::Deserialize)]
pub struct LnAddressUrlResJson {
    callback: String,

    #[serde(rename = "maxSendable")]
    max_sendable: u64,

    #[serde(rename = "minSendable")]
    min_sendable: u64,

    metadata: String,

    #[serde(rename = "commentAllowed", default)]
    comment_allowed: u32,
    tag: String,
}

#[derive(Debug, serde::Deserialize)]
pub struct CallbackUrlResJson {
    pr: String,
}

#[derive(Debug, serde::Deserialize)]
pub struct DecodedPR {
    currency: String,
    created_at: i32,
    expiry: i32,
    payee: String,
    msatoshi: i64,
    description: Option<String>,
    description_hash: Option<String>,
    payment_hash: String,
    min_final_cltv_expiry: i32,
}

impl LnAddressUrlResJson {
    pub async fn new_client(ln_client_config: &lnclient::LNClientConfig) -> Result<Arc<Mutex<dyn lnclient::LNClient>>, Box<dyn std::error::Error + Send + Sync>> {
        let lnurl_options = ln_client_config
            .lnurl_config
            .clone()
            .ok_or("LN_CLIENT_TYPE is LNURL but lnurl_config is missing")?;
        let (username, domain) = utils::parse_ln_address(lnurl_options.address)?;

        // LUD-16: onion services are served over http; everything else https.
        let scheme = if domain.ends_with(".onion") { "http" } else { "https" };
        let ln_address_url = format!("{}://{}/.well-known/lnurlp/{}", scheme, domain, username);
        let ln_address_url_res_body = do_get_request(&ln_address_url).await?;

        let ln_address_url_res: LnAddressUrlResJson = serde_json::from_str(&ln_address_url_res_body)?;
        Ok(Arc::new(Mutex::new(ln_address_url_res)))
    }
}

impl lnclient::LNClient for LnAddressUrlResJson {
    fn add_invoice(
        &self,
        ln_invoice: lnrpc::Invoice,
    ) -> Pin<
        Box<
            dyn Future<
                    Output = Result<
                        lnrpc::AddInvoiceResponse,
                        Box<dyn std::error::Error + Send + Sync>,
                    >,
                > + Send,
        >,
    > {
        let callback = self.callback.clone();

        Box::pin(async move {
            let amount_msat = u64::try_from(ln_invoice.value_msat)?;
            let callback_url = callback_url(&callback, amount_msat)?;
            let callback_url_res_body = do_get_request(callback_url.as_str()).await?;

            let callback_url_res_json: CallbackUrlResJson =
                serde_json::from_str(&callback_url_res_body)?;

            read_invoice(callback_url_res_json.pr, amount_msat)
        })
    }
}

/// LUD-06: the amount goes into the query of the callback, which may have one already.
fn callback_url(callback: &str, amount_msat: u64) -> Result<Url, Box<dyn std::error::Error + Send + Sync>> {
    let mut url = Url::parse(callback)?;
    url.query_pairs_mut().append_pair("amount", &amount_msat.to_string());
    Ok(url)
}

/// Read the invoice that the provider returned for `amount_msat`. Paying it buys the token, so
/// one for less, or one that leaves the amount to the payer, is an error.
fn read_invoice(
    invoice: String,
    amount_msat: u64,
) -> Result<lnrpc::AddInvoiceResponse, Box<dyn std::error::Error + Send + Sync>> {
    // `pr` is whatever the remote provider returned — never unwrap it.
    let signed = invoice
        .parse::<SignedRawBolt11Invoice>()
        .map_err(|e| format!("LNURL callback returned an unparsable invoice: {:?}", e))?;
    let decoded_invoice = Bolt11Invoice::from_signed(signed)
        .map_err(|e| format!("LNURL callback invoice failed validation: {:?}", e))?;
    // LUD-06 wants the same amount, but some providers, like LNbits, round to whole sats.
    let invoice_msat = decoded_invoice.amount_milli_satoshis().unwrap_or(0);
    if invoice_msat == 0 || invoice_msat.abs_diff(amount_msat) >= 1000 {
        return Err(format!("LNURL callback returned an invoice for {invoice_msat} msat instead of {amount_msat}").into());
    }
    let payment_hash = decoded_invoice.payment_hash();
    let payment_addr = decoded_invoice.payment_secret();

    Ok(lnrpc::AddInvoiceResponse {
        r_hash: payment_hash.to_byte_array().to_vec(),
        payment_request: invoice,
        add_index: 0,
        payment_addr: payment_addr.0.to_vec(),
    })
}

/// Room for any LNURL reply: LUD-06 allows a thumbnail of 136536 characters.
const MAX_REPLY_BYTES: usize = 256 * 1024;

/// GET a URL the wallet server may have chosen: it names the callback, and it
/// can answer with a redirect.
async fn do_get_request(url: &str) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    let url = Url::parse(url)?;
    // LUD-01: https, or http to an onion service. Plain http would let the
    // wallet server reach internal services that trust this host.
    let onion = url.host_str().is_some_and(|host| host.ends_with(".onion"));
    if !onion && url.scheme() != "https" {
        return Err(format!("LNURL server gave a URL that is not https: {url}").into());
    }
    // The caller is holding a request open while this runs, so a provider that
    // stops answering has to fail rather than block indefinitely.
    let client = Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .https_only(!onion)
        .redirect(if onion { Policy::none() } else { Policy::default() })
        .build()?;

    read_reply(client.get(url).send().await?.error_for_status()?).await
}

async fn read_reply(mut resp: Response) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if body.len() + chunk.len() > MAX_REPLY_BYTES {
            return Err(format!("LNURL server sent more than {MAX_REPLY_BYTES} bytes").into());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(String::from_utf8_lossy(&body).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run<T>(future: impl Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(future)
    }

    #[test]
    fn plain_http_is_never_contacted() {
        let service = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        service.set_nonblocking(true).unwrap();
        let url = format!("http://{}/admin", service.local_addr().unwrap());

        assert!(run(do_get_request(&url)).is_err());
        assert!(service.accept().is_err(), "the service got a connection");
    }

    #[test]
    fn amount_is_added_to_the_callback() {
        for (callback, expected) in [
            ("https://a.example/cb", "https://a.example/cb?amount=1500"),
            ("https://a.example/cb?id=x%20y", "https://a.example/cb?id=x%20y&amount=1500"),
        ] {
            assert_eq!(callback_url(callback, 1500).unwrap().as_str(), expected);
        }
        assert!(callback_url("not a url", 1500).is_err());
    }

    #[test]
    fn invoice_has_to_charge_the_price() {
        // From the BOLT 11 specification: 250,000 sat, and an amount of the payer's choice.
        let fixed = "lnbc2500u1pvjluezsp5zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygspp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqdq5xysxxatsyp3k7enxv4jsxqzpu9qrsgquk0rl77nj30yxdy8j9vdx85fkpmdla2087ne0xh8nhedh8w27kyke0lp53ut353s06fv3qfegext0eh0ymjpf39tuven09sam30g4vgpfna3rh";
        let open = "lnbc1pvjluezsp5zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygspp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqdpl2pkx2ctnv5sxxmmwwd5kgetjypeh2ursdae8g6twvus8g6rfwvs8qun0dfjkxaq9qrsgq357wnc5r2ueh7ck6q93dj32dlqnls087fxdwk8qakdyafkq3yap9us6v52vjjsrvywa6rt52cm9r9zqt8r2t7mlcwspyetp5h2tztugp9lfyql";
        for (invoice, price_msat, accepted) in [
            (fixed, 250_000_000, true),
            // Rounded to whole sats
            (fixed, 250_000_999, true),
            (fixed, 250_001_000, false),
            (fixed, 249_999_000, false),
            (open, 250_000_000, false),
            (open, 500, false),
            ("lnbc", 250_000_000, false),
        ] {
            let result = read_invoice(invoice.to_string(), price_msat);
            assert_eq!(result.is_ok(), accepted, "{price_msat}: {invoice}");
        }
    }

    #[test]
    fn replies_are_capped() {
        let reply = |len| run(read_reply(http::Response::new(vec![b' '; len]).into()));

        assert!(reply(MAX_REPLY_BYTES).is_ok());
        assert!(reply(MAX_REPLY_BYTES + 1).is_err());
    }
}
