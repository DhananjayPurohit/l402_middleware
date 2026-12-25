use rocket::{Request, Response, Data};
use rocket::fairing::{Fairing, Info, Kind};
use rocket::http::Header;
use std::sync::Arc;
use std::error::Error;
use lightning::types::payment::PaymentHash;
use crate::lndrpc::lnrpc;
use std::pin::Pin;
use std::future::Future;
use tokio::sync::Mutex;

use crate::caveats::has_expired;
use crate::utils;
use crate::l402;
use crate::lnclient;
use crate::macaroon_util::{get_macaroon_as_string, signing_key};

/// The price of a request in millisats. 0 or less means that there is none right now, e.g.
/// because an exchange rate is missing. The request then gets an error instead of an invoice.
type AmountFunc = Arc<dyn Fn(&Request<'_>) -> Pin<Box<dyn Future<Output = i64> + Send>> + Send + Sync>;

type CaveatFunc = Arc<dyn Fn(&Request<'_>) -> Vec<String> + Send + Sync>;

pub struct L402Middleware {
    pub amount_func: AmountFunc,
    pub caveat_func: CaveatFunc,
    pub ln_client: Arc<Mutex<dyn lnclient::LNClient>>,
    pub root_key: Vec<u8>,
}

impl L402Middleware {
    pub async fn new_l402_middleware(
        ln_client_config: lnclient::LNClientConfig,
        amount_func: AmountFunc,
        caveat_func: CaveatFunc,
    ) -> Result<L402Middleware, Box<dyn Error + Send + Sync>> {
        // Fail now rather than on the first request
        signing_key::<&str>(&ln_client_config.root_key, &[])?;

        // Initialize the LNClient using the configuration
        let ln_client = lnclient::LNClientConn::init(&ln_client_config).await?;
    
        // Create and return the L402Middleware instance
        Ok(L402Middleware {
            amount_func: amount_func,
            caveat_func: caveat_func,
            ln_client,
            root_key: ln_client_config.root_key.clone(),
        })
    }

    pub async fn set_l402_header(&self, request: &mut Request<'_>, caveats: Vec<String>) {
        let refuse = |request: &mut Request<'_>, error: String| {
            request.local_cache(|| l402::L402Info {
                l402_type: l402::L402_TYPE_ERROR.to_string(),
                error: Some(error),
                preimage: None,
                payment_hash: None,
                auth_header: None,
            });
        };
        // Don't take money for a token that is never accepted
        if let Some(expiry) = caveats.iter().find(|caveat| has_expired(caveat.as_bytes())) {
            return refuse(request, format!("`{}` has passed, or isn't a Unix time in seconds", expiry));
        }

        let value_msat = (self.amount_func)(request).await;
        // An invoice for 0 leaves the amount to the payer
        if value_msat <= 0 {
            return refuse(request, "There is no price for this request at the moment".to_string());
        }
        let ln_invoice = lnrpc::Invoice {
            value_msat: value_msat,
            memo: l402::L402_HEADER.to_string(),
            ..Default::default()
        };
        let ln_client_conn = lnclient::LNClientConn{
            ln_client: self.ln_client.clone(),
        };
        match ln_client_conn.generate_invoice(ln_invoice).await {
            Ok((invoice, payment_hash)) => {
                match get_macaroon_as_string(payment_hash, caveats, self.root_key.clone()) {
                    Ok(macaroon_string) => {
                        request.local_cache(|| l402::L402Info {
                            l402_type: l402::L402_TYPE_PAYMENT_REQUIRED.to_string(),
                            preimage: None,
                            payment_hash: None,
                            error: None,
                            auth_header: Some(l402::format_challenge(&macaroon_string, &invoice)),
                        });
                    },
                    Err(error) => {
                        request.local_cache(|| l402::L402Info {
                            l402_type: l402::L402_TYPE_ERROR.to_string(),
                            error: Some(error.to_string()),
                            preimage: None,
                            payment_hash: None,
                            auth_header: None,
                        });
                    }
                }
            },
            Err(error) => {
                request.local_cache(|| l402::L402Info {
                    l402_type: l402::L402_TYPE_ERROR.to_string(),
                    error: Some(error.to_string()),
                    preimage: None,
                    payment_hash: None,
                    auth_header: None,
                });
            },
        }
    }
}

#[rocket::async_trait]
impl Fairing for L402Middleware {
    fn info(&self) -> Info {
        Info {
            name: "L402 Middleware",
            kind: Kind::Request | Kind::Response,
        }
    }

    async fn on_request(&self, request: &mut Request<'_>, _: &mut Data<'_>) {
        let caveat_func = Arc::clone(&self.caveat_func);
        let caveats = caveat_func(request);
        if let Some(auth_field) = request.headers().get_one(l402::L402_AUTHORIZATION_HEADER_NAME) {
            match utils::parse_l402_header(auth_field) {
                Ok((mac, preimage)) => {
                    match l402::verify_l402(&mac, caveats, self.root_key.clone(), preimage) {
                        Ok(_) => {
                            let payment_hash: PaymentHash = PaymentHash::from(preimage);
                            request.local_cache(|| l402::L402Info {
                                l402_type: l402::L402_TYPE_PAID.to_string(),
                                preimage: Some(preimage),
                                payment_hash: Some(payment_hash),
                                error: None,
                                auth_header: None,
                            });
                        },
                        Err(error) => {
                            request.local_cache(|| l402::L402Info {
                                l402_type: l402::L402_TYPE_ERROR.to_string(),
                                error: Some(error.to_string()),
                                preimage: None,
                                payment_hash: None,
                                auth_header: None,
                            });
                            println!("Error verifying L402: {}", error);
                        }
                    }
                },
                Err(error) => {
                    #[cfg(feature = "no-accept-authenticate-required")]
                    L402Middleware::set_l402_header(self, request, caveats).await;

                    #[cfg(not(feature = "no-accept-authenticate-required"))]
                    if let Some(accept_l402_field) = request.headers().get_one(l402::L402_HEADER_NAME) {
                        if accept_l402_field.contains(l402::L402_HEADER) {
                            L402Middleware::set_l402_header(self, request, caveats).await;
                        } else {
                            request.local_cache(|| l402::L402Info {
                                l402_type: l402::L402_TYPE_FREE.to_string(),
                                preimage: None,
                                payment_hash: None,
                                error: None,
                                auth_header: None,
                            });
                        }
                    } else {
                        request.local_cache(|| l402::L402Info {
                            l402_type: l402::L402_TYPE_ERROR.to_string(),
                            error: Some(error.to_string()),
                            preimage: None,
                            payment_hash: None,
                            auth_header: None,
                        });
                        println!("Error parsing L402: {}", error);
                    }
                },
            }
        } else {
            #[cfg(feature = "no-accept-authenticate-required")]
            L402Middleware::set_l402_header(self, request, caveats).await;

            #[cfg(not(feature = "no-accept-authenticate-required"))]
            if let Some(accept_l402_field) = request.headers().get_one(l402::L402_HEADER_NAME) {
                if accept_l402_field.contains(l402::L402_HEADER) {
                    L402Middleware::set_l402_header(self, request, caveats).await;
                    request.local_cache(|| l402::L402Info {
                        l402_type: l402::L402_TYPE_PAYMENT_REQUIRED.to_string(),
                        preimage: None,
                        payment_hash: None,
                        error: None,
                        auth_header: None,
                    });
                } else {
                    request.local_cache(|| l402::L402Info {
                        l402_type: l402::L402_TYPE_FREE.to_string(),
                        preimage: None,
                        payment_hash: None,
                        error: None,
                        auth_header: None,
                    });
                }
            }
        }
    }

    async fn on_response<'r>(&self, request: &'r Request<'_>, response: &mut Response<'r>) {
        // Retrieve L402Info from the local cache
        let l402_info = request.local_cache::<l402::L402Info, _>(|| {
            l402::L402Info {
                l402_type: l402::L402_TYPE_ERROR.to_string(),
                error: Some("No L402 header present".to_string()),
                preimage: None,
                payment_hash: None,
                auth_header: None,
            }
        });

        // Check if the auth header is set and add it to the response
        if let Some(header_value) = &l402_info.auth_header {
            response.set_header(Header::new(l402::L402_AUTHENTICATE_HEADER_NAME, header_value));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::caveats::RequestBinding;
    use crate::cln::CLNOptions;
    use lightning::types::payment::PaymentPreimage;
    use rocket::local::asynchronous::Client;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const ROOT_KEY: &[u8] = b"root key for the middleware tests";

    /// Counts the invoices it is asked for, and has none.
    struct EmptyNode(Arc<AtomicUsize>);

    impl lnclient::LNClient for EmptyNode {
        fn add_invoice(
            &self,
            _: lnrpc::Invoice,
        ) -> Pin<Box<dyn Future<Output = Result<lnrpc::AddInvoiceResponse, Box<dyn Error + Send + Sync>>> + Send>> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Err("no invoice here".into()) })
        }
    }

    #[rocket::get("/")]
    fn page(info: l402::L402Info) -> String {
        info.l402_type
    }

    /// The type of a request with a token for `caveats`, or without one, and the number of
    /// invoices that the node was asked for.
    async fn get(price: i64, caveats: &[String], with_token: bool) -> (String, usize) {
        let invoices = Arc::new(AtomicUsize::new(0));
        let (preimage, sold) = (PaymentPreimage([7; 32]), caveats.to_vec());
        let middleware = L402Middleware {
            amount_func: Arc::new(move |_| Box::pin(async move { price })),
            caveat_func: Arc::new(move |_| sold.clone()),
            ln_client: Arc::new(Mutex::new(EmptyNode(invoices.clone()))),
            root_key: ROOT_KEY.to_vec(),
        };
        let server = rocket::build().attach(middleware).mount("/", rocket::routes![page]);
        let client = Client::tracked(server).await.unwrap();
        let mut request = client.get("/").header(Header::new(l402::L402_HEADER_NAME, l402::L402_HEADER));
        if with_token {
            let hash = PaymentHash::from(preimage);
            let token = get_macaroon_as_string(hash, caveats.to_vec(), ROOT_KEY.to_vec()).unwrap();
            let token = format!("L402 {}:{}", token, hex::encode(preimage.0));
            request = request.header(Header::new(l402::L402_AUTHORIZATION_HEADER_NAME, token));
        }
        let l402_type = request.dispatch().await.into_string().await.unwrap();
        (l402_type, invoices.load(Ordering::SeqCst))
    }

    #[rocket::async_test]
    async fn nothing_is_sold_without_a_price() {
        let caveats = RequestBinding::path("/", "GET").to_caveats();
        for (price, invoices) in [(1, 1), (0, 0), (-1, 0)] {
            assert_eq!(get(price, &caveats, false).await, (l402::L402_TYPE_ERROR.to_string(), invoices));
        }
    }

    #[rocket::async_test]
    async fn expired_token_is_neither_accepted_nor_sold() {
        for (expiry, valid) in [("4102444800", true), ("1000000000", false), ("2100-01-01", false)] {
            let mut caveats = RequestBinding::path("/", "GET").to_caveats();
            caveats.push(format!("ExpiresAt = {}", expiry));
            let (l402_type, _) = get(1000, &caveats, true).await;
            assert_eq!(l402_type == l402::L402_TYPE_PAID, valid, "{expiry}: {l402_type}");
            let (_, invoices) = get(1000, &caveats, false).await;
            assert_eq!(invoices == 1, valid, "{expiry}");
        }
    }

    #[tokio::test]
    async fn blank_root_key_fails_at_startup() {
        // This client only connects once it is used.
        let config = |root_key: &[u8]| lnclient::LNClientConfig {
            ln_client_type: "CLN".to_string(),
            lnd_config: None,
            lnurl_config: None,
            nwc_config: None,
            cln_config: Some(CLNOptions { lightning_dir: "/nonexistent".to_string() }),
            bolt12_config: None,
            eclair_config: None,
            root_key: root_key.to_vec(),
        };
        let start = |root_key| {
            L402Middleware::new_l402_middleware(
                config(root_key),
                Arc::new(|_| Box::pin(async { 1000 })),
                Arc::new(|_| Vec::new()),
            )
        };
        assert!(start(b"secret").await.is_ok());
        let error = start(b"").await.err().expect("refused").to_string();
        assert!(error.contains("root key"), "{error}");
    }
}
