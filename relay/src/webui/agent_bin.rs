//! #742: the gateway's own `sgw-agent`, for dev to run instead of the one its base image baked in.
//!
//! - `GET /api/agent`: `{"version", "sha256", "size", "arch", "signature"}` of the binary beside
//!   this process; `signature` (#751) is the release build's, from `sgw-agent.sig` beside it, and
//!   absent when that is empty or missing (a local or preview build)
//! - `GET /api/agent/sgw-agent`: the binary itself
//!
//! The file is in the gateway's image, which nothing in dev can write. It is public (it ships in
//! the published images), so it is served without authentication, on the listener dev already
//! reads `/api/proxy-env` from: no new port and no new egress. It is read and hashed once, on the
//! first request, and every answer after shares those bytes. The hash guards against a broken
//! transfer; what dev trusts is the signature, made with a key this gateway does not hold.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use bytes::Bytes;
use sha2::{Digest, Sha256};

use super::http::Resp;
use super::json::{obj, Json};

pub const META_ROUTE: &str = "/api/agent";
pub const BINARY_ROUTE: &str = "/api/agent/sgw-agent";
/// Both routes; in [`super::ROUTES`] too, so every boundary test covers them.
pub const AGENT_ROUTES: [&str; 2] = [META_ROUTE, BINARY_ROUTE];

/// The binary and its meta answer, read once.
pub struct Loaded {
    pub bytes: Bytes,
    pub meta: Bytes,
}

/// `sgw-agent`, beside the running `sekimore-relay` (`/usr/local/bin` in the image).
fn binary_path() -> Option<PathBuf> {
    #[cfg(feature = "test-hooks")]
    if let Some(p) = std::env::var_os("SEKIMORE_TEST_AGENT_BINARY").filter(|p| !p.is_empty()) {
        return Some(PathBuf::from(p));
    }
    Some(std::env::current_exe().ok()?.parent()?.join("sgw-agent"))
}

/// The meta answer's JSON for these bytes and their signature.
pub fn meta(bytes: &[u8], signature: Option<&str>) -> Json {
    let mut fields = vec![
        ("version", Json::str(env!("CARGO_PKG_VERSION"))),
        ("sha256", Json::str(hex::encode(Sha256::digest(bytes)))),
        ("size", Json::Int(bytes.len() as i128)),
        ("arch", Json::str(std::env::consts::ARCH)),
    ];
    if let Some(s) = signature {
        fields.push(("signature", Json::str(s)));
    }
    Json::Obj(
        fields
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
    )
}

/// The release signature beside `file` (`sgw-agent.sig`, base64); `None` when empty or missing.
fn signature_of(file: &Path) -> Option<String> {
    let mut name = file.file_name()?.to_os_string();
    name.push(".sig");
    let text = std::fs::read_to_string(file.with_file_name(name)).ok()?;
    Some(text.trim().to_string()).filter(|s| !s.is_empty())
}

/// Read `file` and build its meta; `None` when there is no file.
pub fn load(file: &Path) -> Option<Loaded> {
    let bytes = std::fs::read(file).ok()?;
    let meta = Bytes::from(meta(&bytes, signature_of(file).as_deref()).to_text());
    Some(Loaded {
        bytes: Bytes::from(bytes),
        meta,
    })
}

/// The answer for one of [`AGENT_ROUTES`] from what was loaded.
pub fn answer(path: &str, loaded: Option<&Loaded>) -> Resp {
    let Some(l) = loaded else {
        return Resp {
            status: 404,
            ..Resp::json(&obj([(
                "detail",
                Json::str("this gateway has no sgw-agent to serve"),
            )]))
        };
    };
    let (content_type, body) = if path == META_ROUTE {
        ("application/json", l.meta.clone())
    } else {
        ("application/octet-stream", l.bytes.clone())
    };
    Resp {
        status: 200,
        content_type: Some(content_type),
        headers: vec![],
        body,
    }
}

/// The answer for `path`, from the binary beside this process, loaded on the first call. Runs
/// on the blocking pool, as every route does.
pub fn route(path: &str) -> Resp {
    static LOADED: OnceLock<Option<Loaded>> = OnceLock::new();
    let loaded = LOADED.get_or_init(|| binary_path().and_then(|p| load(&p)));
    answer(path, loaded.as_ref())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn the_meta_names_the_version_hash_size_and_arch_of_the_file_served() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("sgw-agent");
        std::fs::write(&f, b"binary").unwrap();
        let l = load(&f).unwrap();
        let r = answer(META_ROUTE, Some(&l));
        assert_eq!((r.status, r.content_type), (200, Some("application/json")));
        let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(v["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(v["sha256"], hex::encode(Sha256::digest(b"binary")));
        assert_eq!(v["size"], 6);
        assert_eq!(v["arch"], std::env::consts::ARCH);
        // no sgw-agent.sig beside it: no signature field at all
        assert!(v.get("signature").is_none(), "{v}");
        let r = answer(BINARY_ROUTE, Some(&l));
        assert_eq!((r.status, &r.body[..]), (200, &b"binary"[..]));
        // the same bytes every time, not a copy
        assert_eq!(
            answer(BINARY_ROUTE, Some(&l)).body.as_ptr(),
            r.body.as_ptr()
        );
    }

    #[test]
    fn the_signature_beside_the_file_is_in_the_meta_and_an_empty_one_is_not() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("sgw-agent");
        std::fs::write(&f, b"binary").unwrap();
        let sig = |l: &Loaded| {
            let v: serde_json::Value =
                serde_json::from_slice(&answer(META_ROUTE, Some(l)).body).unwrap();
            v.get("signature").cloned()
        };
        std::fs::write(dir.path().join("sgw-agent.sig"), "c2ln\n").unwrap();
        assert_eq!(sig(&load(&f).unwrap()), Some("c2ln".into()));
        // what an unsigned build ships
        std::fs::write(dir.path().join("sgw-agent.sig"), "").unwrap();
        assert_eq!(sig(&load(&f).unwrap()), None);
    }

    #[test]
    fn no_file_is_a_404() {
        assert!(load(Path::new("/nonexistent/sgw-agent")).is_none());
        for p in AGENT_ROUTES {
            assert_eq!(answer(p, None).status, 404);
        }
    }
}
