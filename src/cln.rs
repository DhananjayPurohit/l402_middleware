use std::{error::Error, sync::Arc, path::Path};
use tokio::sync::{Mutex, Semaphore};
use std::fmt::Debug;
use std::future::Future;
use std::pin::Pin;
use cln_rpc::{ClnRpc, TypedRequest};
use cln_rpc::model::requests::InvoiceRequest;
use cln_rpc::model::responses::InvoiceResponse;
use cln_rpc::primitives::{Amount, AmountOrAny, Sha256};
use crate::lndrpc::lnrpc;
use serde::{de::DeserializeOwned, Serialize};
use uuid::Uuid;

use crate::lnclient;

#[derive(Debug, Clone)]
pub struct CLNOptions {
    pub lightning_dir: String,
}

/// Calls to lightningd at a time. A few slow ones don't hold up the others then,
/// and a flood of requests doesn't use up its file descriptors.
const MAX_CALLS: usize = 16;

/// A connection to lightningd's RPC socket: opened when a call needs one and
/// kept for the next.
pub(crate) struct ClnConnection {
    kept: Mutex<Option<ClnRpc>>,
    calls: Semaphore,
    lightning_dir: String,
}

impl ClnConnection {
    pub(crate) fn new(lightning_dir: String) -> Arc<Self> {
        Arc::new(Self {
            kept: Mutex::new(None),
            calls: Semaphore::new(MAX_CALLS),
            lightning_dir,
        })
    }

    /// `cln-rpc` takes the next message on the socket as its reply, whichever
    /// call that answers. So a call takes the connection, or opens another if it
    /// is taken, and only gives it back once it got its reply: after one that
    /// failed or was cut short, the next caller would be handed the invoice
    /// meant for the last.
    pub(crate) async fn call<R>(&self, request: &R) -> Result<R::Response, Box<dyn Error + Send + Sync>>
    where
        R: TypedRequest + Serialize + Debug,
        R::Response: DeserializeOwned + Debug,
    {
        let _call = self.calls.acquire().await?;
        let kept = self.kept.lock().await.take();
        let mut rpc = match kept {
            Some(rpc) => rpc,
            None => ClnRpc::new(Path::new(&self.lightning_dir))
                .await
                .map_err(|e| format!("CLN RPC error: {}", e))?,
        };
        let response = rpc
            .call_typed(request)
            .await
            .map_err(|e| format!("CLN {} error: {}", request.method(), e))?;
        *self.kept.lock().await = Some(rpc);
        Ok(response)
    }
}

pub struct CLNWrapper {
    connection: Arc<ClnConnection>,
}

impl CLNWrapper {
    pub async fn new_client(
        ln_client_config: &lnclient::LNClientConfig,
    ) -> Result<Arc<Mutex<dyn lnclient::LNClient>>, Box<dyn Error + Send + Sync>> {
        let cln_options = ln_client_config
            .cln_config
            .clone()
            .ok_or("LN_CLIENT_TYPE is CLN but cln_config is missing")?;

        println!("CLN client {}", cln_options.lightning_dir);

        let wrapper = CLNWrapper {
            connection: ClnConnection::new(cln_options.lightning_dir),
        };

        Ok(Arc::new(Mutex::new(wrapper)))
    }
}

impl lnclient::LNClient for CLNWrapper {
    fn add_invoice(
        &self,
        invoice: lnrpc::Invoice,
    ) -> Pin<Box<dyn Future<Output = Result<lnrpc::AddInvoiceResponse, Box<dyn Error + Send + Sync>>> + Send>> {
        let connection = Arc::clone(&self.connection);

        Box::pin(async move {
            let invoice_request = InvoiceRequest {
                amount_msat: AmountOrAny::Amount(Amount::from_msat(
                    u64::try_from(invoice.value_msat)
                        .map_err(|_| format!("invalid value_msat: {}", invoice.value_msat))?,
                )),
                description: invoice.memo,
                label: format!("l402-{}", Uuid::new_v4()),
                expiry: None,
                fallbacks: None,
                preimage: None,
                cltv: None,
                deschashonly: None,
                exposeprivatechannels: None
            };

            let response: InvoiceResponse = connection.call(&invoice_request).await?;

            Ok(lnrpc::AddInvoiceResponse {
                r_hash: <Sha256 as AsRef<[u8]>>::as_ref(&response.payment_hash).to_vec(),
                payment_request: response.bolt11,
                add_index: 0, // CLN doesn't have this concept
                payment_addr: vec![], // CLN doesn't have this concept
            })
        })
    }

    fn lookup_invoice(
        &self,
        payment_hash: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<Option<Vec<u8>>, Box<dyn Error + Send + Sync>>> + Send>>
    {
        use cln_rpc::model::requests::ListinvoicesRequest;
        use cln_rpc::model::responses::ListinvoicesInvoicesStatus;

        let connection = Arc::clone(&self.connection);

        Box::pin(async move {
            let request = ListinvoicesRequest {
                payment_hash: Some(hex::encode(&payment_hash)),
                label: None,
                invstring: None,
                offer_id: None,
                index: None,
                start: None,
                limit: None,
            };
            let resp = connection.call(&request).await?;

            match resp.invoices.into_iter().next() {
                Some(inv) if inv.status == ListinvoicesInvoicesStatus::PAID => {
                    match inv.payment_preimage {
                        Some(preimage) => Ok(Some(preimage.to_vec())),
                        None => Err("CLN invoice settled but preimage missing".into()),
                    }
                }
                _ => Ok(None),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    use std::time::Duration;

    /// A lightningd that is slow if asked for 1000 msat. The invoice it returns is
    /// the price it was asked for.
    fn slow_lightningd(rpc_file: &Path) {
        let listener = UnixListener::bind(rpc_file).unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                std::thread::spawn(move || {
                    let requests = BufReader::new(stream.try_clone().unwrap()).lines();
                    // A blank line ends each message.
                    for request in requests.map_while(Result::ok).filter(|l| !l.is_empty()) {
                        let request: serde_json::Value = serde_json::from_str(&request).unwrap();
                        let price = request["params"]["amount_msat"].to_string();
                        if price.contains("1000") {
                            std::thread::sleep(Duration::from_millis(300));
                        }
                        let reply = serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": request["id"],
                            "result": {
                                "bolt11": price,
                                "expires_at": 0,
                                "payment_hash": "00".repeat(32),
                                "payment_secret": "00".repeat(32),
                            },
                        });
                        // Its caller may be gone.
                        let _ = write!(stream, "{reply}\n\n");
                    }
                });
            }
        });
    }

    #[test]
    fn a_slow_or_cut_short_call_does_not_affect_the_next() {
        let rpc_file = std::env::temp_dir().join(format!("l402-cln-{}", std::process::id()));
        slow_lightningd(&rpc_file);
        let config = lnclient::LNClientConfig {
            ln_client_type: "CLN".to_string(),
            lnd_config: None,
            lnurl_config: None,
            nwc_config: None,
            cln_config: Some(CLNOptions {
                lightning_dir: rpc_file.to_string_lossy().into_owned(),
            }),
            bolt12_config: None,
            eclair_config: None,
            root_key: Vec::new(),
        };

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let client = CLNWrapper::new_client(&config).await.unwrap();
            let client = client.lock().await;
            let invoice = |value_msat| {
                client.add_invoice(lnrpc::Invoice {
                    value_msat,
                    ..Default::default()
                })
            };

            let first = tokio::time::timeout(Duration::from_millis(100), invoice(1000)).await;
            assert!(first.is_err(), "the first call wasn't cut short");
            for price in [2000, 3000] {
                let reply = invoice(price).await.unwrap();
                assert!(
                    reply.payment_request.contains(&price.to_string()),
                    "asked for {price} msat, got the invoice for {}",
                    reply.payment_request
                );
            }

            let slow = async {
                let reply = invoice(1000).await.unwrap();
                (reply.payment_request, std::time::Instant::now())
            };
            let fast = async {
                let reply = invoice(2000).await.unwrap();
                (reply.payment_request, std::time::Instant::now())
            };
            let ((slow, slow_done), (fast, fast_done)) = tokio::join!(slow, fast);
            assert!(slow.contains("1000") && fast.contains("2000"), "{slow} {fast}");
            assert!(fast_done < slow_done, "the second call waited for the first");
        });
        std::fs::remove_file(rpc_file).unwrap();
    }
}
