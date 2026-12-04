//! #751: the release signature of the gateway's `sgw-agent`.
//!
//! The sha256 in `/api/agent` comes from the same gateway as the binary, so it only guards against
//! a broken transfer. The signature is made in the release build with a key the gateway does not
//! hold (`scripts/sign-sgw-agent.sh`), over the version, the arch and the sha256; `setup` checks
//! it against the public keys compiled into this binary (`agent_signing_keys.txt`), so the base
//! image carries them. Unsigned (an older gateway, a local or preview build) or not verified by
//! any key: this image's own copy is kept.
//!
//! What it does not stop: any release ever signed verifies. Something that impersonates the
//! gateway can serve an older signed sgw-agent; `setup` installs it with a WARNING
//! (`docs/paths.yml`, `dev.agent -> gateway.webui`).

use anyhow::bail;
use base64::Engine as _;
use ring::signature::{UnparsedPublicKey, ED25519};

use super::from_gateway::Meta;

/// The trusted keys, one base64 line each; `#` starts a comment.
const KEYS: &str = include_str!("agent_signing_keys.txt");

/// The text the release build signs (`scripts/sign-sgw-agent.sh` prints the same).
pub fn message(m: &Meta) -> String {
    format!(
        "sekimore-gw sgw-agent signature v1\nversion {}\narch {}\nsha256 {}\n",
        m.version,
        m.arch,
        m.sha256.to_ascii_lowercase()
    )
}

/// The keys in `text`; a line that is not a 32-byte key in base64 is an error.
pub fn parse_keys(text: &str) -> anyhow::Result<Vec<[u8; 32]>> {
    let mut out = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let raw = base64::engine::general_purpose::STANDARD.decode(line)?;
        let Ok(key) = <[u8; 32]>::try_from(raw.as_slice()) else {
            bail!("{line} is not a 32-byte Ed25519 public key");
        };
        out.push(key);
    }
    Ok(out)
}

/// The keys this binary trusts. A test (`test-hooks`, never in an image) replaces them with
/// `SEKIMORE_TEST_AGENT_SIGNING_KEYS`, one per line.
pub fn trusted() -> anyhow::Result<Vec<[u8; 32]>> {
    #[cfg(feature = "test-hooks")]
    if let Ok(t) = std::env::var("SEKIMORE_TEST_AGENT_SIGNING_KEYS") {
        return parse_keys(&t);
    }
    parse_keys(KEYS)
}

/// The meta's signature verifies with one of `keys`. Checked before anything the gateway sent is
/// run; the bytes are then held to the signed sha256 by `check_bytes`.
pub fn verify(m: &Meta, keys: &[[u8; 32]]) -> anyhow::Result<()> {
    let Some(sig) = m.signature.as_deref().filter(|s| !s.is_empty()) else {
        bail!("the gateway's sgw-agent is not signed (an older gateway, or a build without the release key)");
    };
    let Ok(sig) = base64::engine::general_purpose::STANDARD.decode(sig) else {
        bail!("the gateway's sgw-agent signature is not base64");
    };
    if keys.is_empty() {
        bail!("this image trusts no key to check the gateway's sgw-agent with");
    }
    let msg = message(m);
    if keys.iter().any(|k| {
        UnparsedPublicKey::new(&ED25519, k)
            .verify(msg.as_bytes(), &sig)
            .is_ok()
    }) {
        return Ok(());
    }
    bail!("the gateway's sgw-agent signature does not verify with any key this image trusts")
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair as _};

    fn pair() -> Ed25519KeyPair {
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap()
    }

    fn signed(p: &Ed25519KeyPair) -> Meta {
        let mut m = Meta {
            version: "9.9.9".into(),
            sha256: "ab".repeat(32),
            size: 1,
            arch: "x86_64".into(),
            signature: None,
        };
        let sig = p.sign(message(&m).as_bytes());
        m.signature = Some(base64::engine::general_purpose::STANDARD.encode(sig.as_ref()));
        m
    }

    fn key(p: &Ed25519KeyPair) -> [u8; 32] {
        p.public_key().as_ref().try_into().unwrap()
    }

    #[test]
    fn the_compiled_keys_parse_and_there_is_one() {
        assert!(!parse_keys(KEYS).unwrap().is_empty());
        assert!(parse_keys("# only\n\nAAAA\n").is_err());
    }

    #[test]
    fn a_signature_by_a_trusted_key_verifies_and_nothing_else_does() {
        let (a, b) = (pair(), pair());
        let m = signed(&a);
        verify(&m, &[key(&b), key(&a)]).unwrap();
        let e = |m: &Meta, keys: &[[u8; 32]]| verify(m, keys).unwrap_err().to_string();
        assert!(e(&m, &[key(&b)]).contains("does not verify"));
        assert!(e(&m, &[]).contains("trusts no key"));
        // every signed field is bound
        for changed in [
            Meta {
                version: "9.9.8".into(),
                ..m.clone()
            },
            Meta {
                arch: "aarch64".into(),
                ..m.clone()
            },
            Meta {
                sha256: "cd".repeat(32),
                ..m.clone()
            },
        ] {
            assert!(e(&changed, &[key(&a)]).contains("does not verify"));
        }
        // the sha256's case does not matter, as check_bytes ignores it
        verify(
            &Meta {
                sha256: m.sha256.to_ascii_uppercase(),
                ..m.clone()
            },
            &[key(&a)],
        )
        .unwrap();
        for none in [None, Some(String::new())] {
            let unsigned = Meta {
                signature: none,
                ..m.clone()
            };
            assert!(e(&unsigned, &[key(&a)]).contains("not signed"));
        }
        let garbled = Meta {
            signature: Some("not base64!".into()),
            ..m
        };
        assert!(e(&garbled, &[key(&a)]).contains("not base64"));
    }
}
