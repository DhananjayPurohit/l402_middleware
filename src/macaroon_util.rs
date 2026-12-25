use libmacaroon::{Format, Macaroon, MacaroonKey};
use lightning::types::payment::{PaymentHash};
use crate::l402;

/// The key that tokens are signed with. Everyone knows the one for a blank root key, so that
/// is refused.
pub(crate) fn signing_key(root_key: &[u8]) -> Result<MacaroonKey, String> {
    if root_key.trim_ascii().is_empty() {
        return Err("The root key is blank. Set it to a secret, e.g. from `openssl rand -hex 32`".to_string());
    }
    Ok(MacaroonKey::generate(root_key))
}

/// Mint a token for `payment_hash`, signed with `root_key`.
///
/// Whoever knows or guesses the root key can make tokens without paying, so use at least 32
/// random bytes. A blank one is an error.
pub fn get_macaroon_as_string(
    payment_hash: PaymentHash,
    caveats: Vec<String>,
    root_key: Vec<u8>,
) -> Result<String, Box<dyn std::error::Error>> {
    let key = signing_key(&root_key)?;

    let mut mac = Macaroon::create(Some(l402::L402_HEADER), &key, payment_hash.0)?;

    for caveat in caveats {
        mac.add_first_party_caveat(caveat)?;
    }

    // V1 length-prefixes each packet with 4 hex digits, so a caveat over 65535
    // bytes fails to serialize.
    let macaroon_string = mac.serialize(Format::V1)?;

    Ok(macaroon_string)
}

#[cfg(test)]
mod tests {
    use super::get_macaroon_as_string;
    use crate::caveats::RequestBinding;
    use crate::l402::{verify_l402, verify_l402_binding, verify_l402_with_verifier};
    use crate::utils::parse_l402_header;
    use libmacaroon::{Macaroon, MacaroonKey};
    use lightning::types::payment::{PaymentHash, PaymentPreimage};

    // Tokens minted by macaroon 0.3.0, which the macaroon spec also yields (V1,
    // `macaroons-key-generator` key, HMAC-SHA256 chain). Issued tokens without
    // `ExpiresAt` never expire, so every macaroon backend must keep these exact.
    fn golden() -> Vec<(Vec<u8>, PaymentPreimage, RequestBinding, &'static str)> {
        vec![
            (
                vec![1, 2, 3, 4],
                PaymentPreimage([7; 32]),
                RequestBinding::path("/protected", "GET"),
                "MDAxMmxvY2F0aW9uIEw0MDIKMDAzMGlkZW50aWZpZXIgS7Bvjk46dxXSAdVz0KpCN2LlXavWGiwCJ4-lbMbSlOAKMDAyMWNpZCBSZXF1ZXN0UGF0aCA9IC9wcm90ZWN0ZWQKMDAxY2NpZCBSZXF1ZXN0TWV0aG9kID0gR0VUCjAwMmZzaWduYXR1cmUgFHX0TG82YkAPVEMRXbGzxgTntwauHbDekX2DenKNS48K",
            ),
            (
                b"ngx_l402 golden vector root key!".to_vec(),
                PaymentPreimage([0x11; 32]),
                RequestBinding::realm("api", "POST")
                    .with_bound("McpTool", "search")
                    .unwrap()
                    .with_expiry(Some(4_102_444_800)),
                "MDAxMmxvY2F0aW9uIEw0MDIKMDAzMGlkZW50aWZpZXIgAtRJox-7JnyPNS6ZaKeePl_JXBu-qlAv1kVOveWkvtwKMDAxNGNpZCBSZWFsbSA9IGFwaQowMDFkY2lkIFJlcXVlc3RNZXRob2QgPSBQT1NUCjAwMTljaWQgTWNwVG9vbCA9IHNlYXJjaAowMDFmY2lkIEV4cGlyZXNBdCA9IDQxMDI0NDQ4MDAKMDAyZnNpZ25hdHVyZSDAbqK7Nde2qH186okJ8-PVf3TIjbO8abL9unrqOzkB1wo=",
            ),
        ]
    }

    #[test]
    fn blank_root_key_is_refused() {
        let preimage = PaymentPreimage([7; 32]);
        let payment_hash = PaymentHash::from(preimage);
        let binding = RequestBinding::path("/a", "GET");
        for blank in ["", " ", "\r\n"] {
            let blank = blank.as_bytes().to_vec();
            assert!(get_macaroon_as_string(payment_hash, binding.to_caveats(), blank.clone()).is_err());

            // Anyone can make this one.
            let mut forged =
                Macaroon::create(Some("L402"), &MacaroonKey::generate(&blank), payment_hash.0).unwrap();
            for caveat in binding.to_caveats() {
                forged.add_first_party_caveat(caveat).unwrap();
            }
            let verifier = &mut binding.verifier();
            assert!(verify_l402(&forged, binding.to_caveats(), blank.clone(), preimage).is_err());
            assert!(verify_l402_binding(&forged, &binding, blank.clone(), preimage).is_err());
            assert!(verify_l402_with_verifier(&forged, verifier, blank, preimage).is_err());
        }
    }

    #[test]
    fn mints_the_golden_tokens() {
        for (root_key, preimage, binding, token) in golden() {
            let minted =
                get_macaroon_as_string(PaymentHash::from(preimage), binding.to_caveats(), root_key)
                    .unwrap();
            assert_eq!(minted, token);
        }
    }

    #[test]
    fn verifies_the_golden_tokens() {
        for (root_key, preimage, binding, token) in golden() {
            let auth = format!("{}:{}", token, hex::encode(preimage.0));
            let (mac, preimage) = parse_l402_header(&auth).unwrap();
            assert!(verify_l402_binding(&mac, &binding, root_key, preimage).is_ok());
            assert!(verify_l402_binding(&mac, &binding, b"other".to_vec(), preimage).is_err());
        }
    }
}
