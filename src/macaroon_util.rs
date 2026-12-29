use hkdf::Hkdf;
use libmacaroon::{Format, Macaroon, MacaroonKey};
use lightning::types::payment::{PaymentHash};
use rand::{rngs::OsRng, RngCore};
use sha2::Sha256;
use crate::caveats::has_scope_and_method;
use crate::l402;

/// The key for a token that is sold with `caveats`.
///
/// Whoever holds a token can add caveats to it. One that is sold without a scope or a method
/// could be completed that way, for any path or method. So its key depends on the caveats it
/// is sold with, and it stops working once there are more.
///
/// Everyone knows the key for a blank root key, so that is refused.
pub(crate) fn signing_key<C: AsRef<[u8]>>(root_key: &[u8], caveats: &[C]) -> Result<MacaroonKey, String> {
    if root_key.trim_ascii().is_empty() {
        return Err("The root key is blank. Set it to a secret, e.g. from `openssl rand -hex 32`".to_string());
    }
    if has_scope_and_method(caveats) {
        return Ok(MacaroonKey::generate(root_key));
    }
    let mut sold: Vec<&[u8]> = caveats.iter().map(AsRef::as_ref).collect();
    sold.sort_unstable();
    sold.dedup();
    let mut info = b"l402_middleware: no scope or no method".to_vec();
    for caveat in sold {
        info.extend((caveat.len() as u64).to_be_bytes());
        info.extend(caveat);
    }
    let mut key = [0u8; 32];
    Hkdf::<Sha256>::new(None, root_key)
        .expand(&info, &mut key)
        .expect("32 bytes is a valid HKDF output length");
    Ok(MacaroonKey::generate(&key))
}

/// The keys to try for a token that carries `caveats`.
pub(crate) fn verification_keys<C: AsRef<[u8]>>(root_key: &[u8], caveats: &[C]) -> Result<Vec<MacaroonKey>, String> {
    let mut keys = vec![signing_key(root_key, caveats)?];
    if !has_scope_and_method(caveats) {
        // Up to version 2.3.7 all tokens had the same key, and those keep working.
        keys.push(MacaroonKey::generate(root_key));
    }
    Ok(keys)
}

/// Mint a token for `payment_hash`, signed with `root_key`.
///
/// It has the format of the [L402 spec], because Lightning Labs' clients refuse any other. Its
/// identifier is version 0, the payment hash and 32 random bytes.
///
/// [L402 spec]: https://github.com/lightninglabs/L402/blob/master/macaroon-spec.md
///
/// Whoever knows or guesses the root key can make tokens without paying, so use at least 32
/// random bytes. A blank one is an error.
///
/// Build `caveats` with [`crate::caveats::RequestBinding::to_caveats`]. A token without a
/// scope or a method can only be used with exactly the caveats it was sold with, and versions
/// before 2.3.8 don't accept it.
pub fn get_macaroon_as_string(
    payment_hash: PaymentHash,
    caveats: Vec<String>,
    root_key: Vec<u8>,
) -> Result<String, Box<dyn std::error::Error>> {
    let key = signing_key(&root_key, &caveats)?;

    let mut identifier = [0u8; 66];
    identifier[2..34].copy_from_slice(&payment_hash.0);
    OsRng.try_fill_bytes(&mut identifier[34..])?;
    let mut mac = Macaroon::create(Some(l402::L402_HEADER), &key, identifier)?;

    for caveat in caveats {
        mac.add_first_party_caveat(caveat)?;
    }

    // The spec wants the standard base64 alphabet, but this is the URL-safe one.
    Ok(mac.serialize(Format::V2)?.replace('-', "+").replace('_', "/"))
}

#[cfg(test)]
mod tests {
    use super::get_macaroon_as_string;
    use crate::caveats::RequestBinding;
    use crate::l402::{verify_l402, verify_l402_binding, verify_l402_with_verifier};
    use crate::utils::{get_macaroon_from_string, parse_l402_header};
    use base64::{engine::general_purpose::STANDARD, Engine};
    use libmacaroon::{Macaroon, MacaroonKey};
    use lightning::types::payment::{PaymentHash, PaymentPreimage};
    use std::collections::HashSet;

    // The first is by Lightning Labs' own server, Aperture 0.4.2. The others are in the format of
    // versions before 2.4.0. Tokens without `ExpiresAt` never expire, so all of them must stay valid.
    fn golden() -> Vec<(Vec<u8>, PaymentPreimage, RequestBinding, &'static str)> {
        vec![
            (
                b"ngx_l402 golden vector root key!".to_vec(),
                PaymentPreimage([0x11; 32]),
                RequestBinding::path("/protected", "GET"),
                "AgEETDQwMgJCAAAC1EmjH7smfI81Lplop54+X8lcG76qUC/WRU695aS+3CIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiAAIYUmVxdWVzdFBhdGggPSAvcHJvdGVjdGVkAAITUmVxdWVzdE1ldGhvZCA9IEdFVAAABiAGL5XyGr3Cr9v3ybRkfUh+sWTitVecNv1WRUX64aiKqA==",
            ),
            (
                vec![1, 2, 3, 4],
                PaymentPreimage([7; 32]),
                RequestBinding::path("/protected", "GET"),
                "MDAxMmxvY2F0aW9uIEw0MDIKMDAzMGlkZW50aWZpZXIgS7Bvjk46dxXSAdVz0KpCN2LlXavWGiwCJ4-lbMbSlOAKMDAyMWNpZCBSZXF1ZXN0UGF0aCA9IC9wcm90ZWN0ZWQKMDAxY2NpZCBSZXF1ZXN0TWV0aG9kID0gR0VUCjAwMmZzaWduYXR1cmUgFHX0TG82YkAPVEMRXbGzxgTntwauHbDekX2DenKNS48K",
            ),
            (
                b"ngx_l402 golden vector root key!".to_vec(),
                PaymentPreimage([0x11; 32]),
                RequestBinding::realm("api", "POST").with_expiry(Some(4_102_444_800)),
                "MDAxMmxvY2F0aW9uIEw0MDIKMDAzMGlkZW50aWZpZXIgAtRJox-7JnyPNS6ZaKeePl_JXBu-qlAv1kVOveWkvtwKMDAxNGNpZCBSZWFsbSA9IGFwaQowMDFkY2lkIFJlcXVlc3RNZXRob2QgPSBQT1NUCjAwMWZjaWQgRXhwaXJlc0F0ID0gNDEwMjQ0NDgwMAowMDJmc2lnbmF0dXJlIGJB4dh83W34TJ_7H8tyo2gec_c35tMbvLKWF_nVYgZ1Cg==",
            ),
            (
                b"ngx_l402 golden vector root key!".to_vec(),
                PaymentPreimage([0x11; 32]),
                RequestBinding::realm("api", "POST")
                    .with_bound("McpTool", "search")
                    .unwrap()
                    .with_expiry(Some(4_102_444_800)),
                "MDAxMmxvY2F0aW9uIEw0MDIKMDAzMGlkZW50aWZpZXIgAtRJox-7JnyPNS6ZaKeePl_JXBu-qlAv1kVOveWkvtwKMDAxOWNpZCBNY3BUb29sID0gc2VhcmNoCjAwMTRjaWQgUmVhbG0gPSBhcGkKMDAxZGNpZCBSZXF1ZXN0TWV0aG9kID0gUE9TVAowMDFmY2lkIEV4cGlyZXNBdCA9IDQxMDI0NDQ4MDAKMDAyZnNpZ25hdHVyZSBZeOkzrWxGb8HO-0U311etzNl2QwQkAteTurb4JQidlAo=",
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
    fn minted_tokens_follow_the_l402_spec() {
        let payment_hash = PaymentHash::from(PaymentPreimage([7; 32]));
        let caveats = RequestBinding::path("/a", "GET").to_caveats();
        let token_ids: HashSet<_> = (0..8)
            .map(|_| {
                let token = get_macaroon_as_string(payment_hash, caveats.clone(), vec![1, 2, 3, 4]).unwrap();
                // A V2 macaroon starts with this byte.
                assert_eq!(STANDARD.decode(&token).unwrap()[0], 2);
                let mac = get_macaroon_from_string(token).unwrap();
                let (known, token_id) = mac.identifier().split_at(34);
                assert_eq!(known, [&[0, 0], &payment_hash.0[..]].concat());
                <[u8; 32]>::try_from(token_id).unwrap()
            })
            .collect();
        assert_eq!(token_ids.len(), 8);
    }

    // Computed from the macaroon and HKDF specs. A later version has to use the same key for
    // these tokens, or the ones already sold stop working.
    #[test]
    fn verifies_the_golden_token_without_a_method() {
        let caveats = vec!["RequestPath = /a".to_string(), "Tier = gold".to_string()];
        let root_key = b"ngx_l402 golden vector root key!".to_vec();
        let mac = get_macaroon_from_string(
            "MDAxMmxvY2F0aW9uIEw0MDIKMDAzMGlkZW50aWZpZXIgAtRJox-7JnyPNS6ZaKeePl_JXBu-qlAv1kVOveWkvtwKMDAxOWNpZCBSZXF1ZXN0UGF0aCA9IC9hCjAwMTRjaWQgVGllciA9IGdvbGQKMDAyZnNpZ25hdHVyZSAZEOPdQCuRliPG-sEfEkuYT1lHKZIBBzudjq14xpbs0Qo=".to_string(),
        )
        .unwrap();
        assert!(verify_l402(&mac, caveats, root_key, PaymentPreimage([0x11; 32])).is_ok());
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
