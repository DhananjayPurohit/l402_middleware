use crate::lndrpc::lnrpc;
use lightning_invoice::{Bolt11Invoice, SignedRawBolt11Invoice};
use nwc::prelude::*;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;

use crate::lnclient;

#[derive(Debug, Clone)]
pub struct NWCOptions {
    pub uri: String,
}

pub struct NWCWrapper {
    pub client: Arc<Mutex<NostrWalletConnect>>,
}

impl NWCWrapper {
    pub async fn new_client(
        ln_client_config: &lnclient::LNClientConfig,
    ) -> Result<Arc<Mutex<dyn lnclient::LNClient>>, Box<dyn std::error::Error + Send + Sync>> {
        let nwc_options = ln_client_config
            .nwc_config
            .clone()
            .ok_or("LN_CLIENT_TYPE is NWC but nwc_config is missing")?;
        let uri = NostrWalletConnectUri::parse(&nwc_options.uri)?;
        // nwc 0.45 defaults to a 10s request timeout; keep the 60s the 0.44
        // options used so slow wallets or relays don't start failing invoices.
        // Note: the first request's cipher-negotiation fetch is not covered by
        // this timeout (upstream nwc limitation).
        let nwc = NostrWalletConnect::builder(uri)
            .timeout(Duration::from_secs(60))
            .build();
        Ok(Arc::new(Mutex::new(NWCWrapper {
            client: Arc::new(Mutex::new(nwc)),
        })))
    }
}

/// Whether the wallet says that an invoice is paid.
///
/// Settlement comes from the wallet's status, never from the presence of a preimage: the
/// wallet minted this invoice, so it has known the preimage since before anyone paid it. The
/// time only counts without a state, and some wallets send 0 until the invoice is paid.
fn is_settled(state: Option<TransactionState>, settled_at: Option<Timestamp>) -> bool {
    match state {
        Some(state) => state == TransactionState::Settled,
        None => settled_at.is_some_and(|time| !time.is_zero()),
    }
}

impl lnclient::LNClient for NWCWrapper {
    fn add_invoice(
        &self,
        invoice: lnrpc::Invoice,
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
        let client = Arc::clone(&self.client);
        Box::pin(async move {
            // Clones share the relay connection, and match replies to their requests.
            let client = client.lock().await.clone();

            let params = MakeInvoiceRequest {
                amount: u64::try_from(invoice.value_msat)?,
                description: None,
                description_hash: None,
                expiry: None,
            };
            let response = match client.make_invoice(params).await {
                Ok(res) => {
                    // Log only the payment hash: the full response can carry the preimage.
                    println!("make_invoice response payment_hash: {:?}", res.payment_hash);

                    // res.invoice comes from the remote wallet — never unwrap it.
                    let signed = res
                        .invoice
                        .parse::<SignedRawBolt11Invoice>()
                        .map_err(|e| format!("NWC returned an unparsable invoice: {:?}", e))?;
                    let decoded_invoice = Bolt11Invoice::from_signed(signed)
                        .map_err(|e| format!("NWC invoice failed validation: {:?}", e))?;
                    let payment_addr = decoded_invoice.payment_secret();
                    // payment_hash is optional in the NIP-47 response.
                    let payment_hash = res
                        .payment_hash
                        .ok_or("NWC make_invoice response has no payment_hash")?;
                    lnrpc::AddInvoiceResponse {
                        r_hash: hex::decode(&payment_hash)
                            .map_err(|e| format!("invalid payment_hash from NWC: {}", e))?,
                        payment_request: res.invoice,
                        add_index: 0,
                        payment_addr: payment_addr.0.to_vec(),
                    }
                }
                Err(e) => {
                    eprintln!("Error adding invoice: {:?}", e);
                    let boxed_error: Box<dyn std::error::Error + Send + Sync> = Box::new(e);
                    return Err(boxed_error);
                }
            };
            Ok(response)
        })
    }

    /// NIP-47 makes `lookup_invoice` optional, so wallets without it return an
    /// error and auto-detect stays off for them.
    fn lookup_invoice(
        &self,
        payment_hash: Vec<u8>,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<Option<Vec<u8>>, Box<dyn std::error::Error + Send + Sync>>>
                + Send,
        >,
    > {
        let client = Arc::clone(&self.client);
        Box::pin(async move {
            // Clones share the relay connection, and match replies to their requests.
            let client = client.lock().await.clone();

            let request = LookupInvoiceRequest {
                payment_hash: Some(hex::encode(&payment_hash)),
                invoice: None,
            };
            let res = client
                .lookup_invoice(request)
                .await
                .map_err(|e| format!("NWC lookup_invoice failed: {:?}", e))?;

            if !is_settled(res.state, res.settled_at) {
                return Ok(None);
            }

            match res.preimage.as_deref().filter(|p| !p.is_empty()) {
                Some(preimage) => {
                    Ok(Some(hex::decode(preimage).map_err(|e| {
                        format!("invalid preimage from NWC: {}", e)
                    })?))
                }
                None => Err("NWC invoice settled but preimage missing".into()),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn pending_calls_leave_the_client_to_others() {
        use crate::lnclient::LNClient;

        // Connecting works, but nobody answers.
        let relay = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let uri = format!(
            "nostr+walletconnect://b889ff5b1513b641e2a139f661a661364979c5beee91842f8f0ef42ab558e9d4?relay=ws://{}&secret={}",
            relay.local_addr().unwrap(),
            "11".repeat(32)
        );
        let client = NostrWalletConnect::new(NostrWalletConnectUri::parse(&uri).unwrap());
        let nwc = NWCWrapper { client: Arc::new(Mutex::new(client)) };

        let invoice = tokio::spawn(nwc.add_invoice(Default::default()));
        let lookup = tokio::spawn(nwc.lookup_invoice(vec![0; 32]));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!invoice.is_finished() && !lookup.is_finished());
        assert!(nwc.client.try_lock().is_ok(), "everyone else waits for these calls");
    }

    #[test]
    fn state_decides_whether_an_invoice_is_paid() {
        // As the wallet sends it
        for (status, paid) in [
            (r#""state": "settled", "settled_at": 1700000000"#, true),
            (r#""state": "settled""#, true),
            (r#""settled_at": 1700000000"#, true),
            (r#""state": "pending", "settled_at": 1700000000"#, false),
            (r#""state": "expired", "settled_at": 0"#, false),
            (r#""state": "accepted""#, false),
            (r#""settled_at": 0"#, false),
            (r#""preimage": "00""#, false),
        ] {
            let reply = format!(r#"{{{status}, "payment_hash": "00", "created_at": 1700000000}}"#);
            let reply: LookupInvoiceResponse = serde_json::from_str(&reply).unwrap();
            assert_eq!(is_settled(reply.state, reply.settled_at), paid, "{status}");
        }
    }
}
