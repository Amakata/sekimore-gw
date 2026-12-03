//! #742: the gateway's own `sgw-agent`, for dev to run instead of the one its base image baked in.
//!
//! - `GET /api/agent`: `{"version", "sha256", "size", "arch"}` of the binary beside this process
//! - `GET /api/agent/sgw-agent`: the binary itself
//!
//! Both read the file from the gateway's image, which nothing in dev can write. The binary is
//! public (it ships in the published images), so it is served without authentication, on the
//! listener dev already reads `/api/proxy-env` from: no new port and no new egress. The hash
//! guards against a broken transfer; `sgw-agent setup` also runs what it got and compares the
//! version it prints.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use bytes::Bytes;
use http_body_util::Full;
use hyper::Response;
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;

use super::json::{obj, Json};

pub const META_ROUTE: &str = "/api/agent";
pub const BINARY_ROUTE: &str = "/api/agent/sgw-agent";

/// How many answers read the file at once: each holds the whole binary in memory until it is
/// sent, and the listener takes 128 connections.
const READERS: usize = 2;

/// `sgw-agent`, beside the running `sekimore-relay` (`/usr/local/bin` in the image).
/// `SEKIMORE_AGENT_BINARY` names another file (tests).
pub fn binary_path() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("SEKIMORE_AGENT_BINARY").filter(|p| !p.is_empty()) {
        return Some(PathBuf::from(p));
    }
    Some(std::env::current_exe().ok()?.parent()?.join("sgw-agent"))
}

/// The meta answer's body for these bytes.
pub fn meta(bytes: &[u8]) -> Json {
    obj([
        ("version", Json::str(env!("CARGO_PKG_VERSION"))),
        ("sha256", Json::str(hex::encode(Sha256::digest(bytes)))),
        ("size", Json::Int(bytes.len() as i128)),
        ("arch", Json::str(std::env::consts::ARCH)),
    ])
}

fn plain(status: u16, msg: &'static str) -> Response<Full<Bytes>> {
    let mut r = Response::new(Full::new(Bytes::from_static(msg.as_bytes())));
    if let Ok(s) = hyper::StatusCode::from_u16(status) {
        *r.status_mut() = s;
    }
    r
}

/// The answer for `method path` when it is one of the two routes, read from `file`.
pub fn answer(method: &str, path: &str, file: Option<&Path>) -> Option<Response<Full<Bytes>>> {
    if path != META_ROUTE && path != BINARY_ROUTE {
        return None;
    }
    if method != "GET" {
        let mut r = plain(405, "Method Not Allowed\n");
        r.headers_mut()
            .insert("allow", hyper::header::HeaderValue::from_static("GET"));
        return Some(r);
    }
    let Some(bytes) = file.and_then(|f| std::fs::read(f).ok()) else {
        return Some(plain(404, "this gateway has no sgw-agent to serve\n"));
    };
    let (ct, body) = if path == META_ROUTE {
        ("application/json", Bytes::from(meta(&bytes).to_text()))
    } else {
        ("application/octet-stream", Bytes::from(bytes))
    };
    let mut r = Response::new(Full::new(body));
    r.headers_mut()
        .insert("content-type", hyper::header::HeaderValue::from_static(ct));
    r.headers_mut().insert(
        "x-content-type-options",
        hyper::header::HeaderValue::from_static("nosniff"),
    );
    Some(r)
}

/// [`answer`] off the async threads, at most [`READERS`] at a time.
pub async fn serve(method: &str, path: &str) -> Option<Response<Full<Bytes>>> {
    if path != META_ROUTE && path != BINARY_ROUTE {
        return None;
    }
    static GATE: OnceLock<Semaphore> = OnceLock::new();
    let _permit = GATE
        .get_or_init(|| Semaphore::new(READERS))
        .acquire()
        .await
        .ok()?;
    let (m, p) = (method.to_string(), path.to_string());
    tokio::task::spawn_blocking(move || answer(&m, &p, binary_path().as_deref()))
        .await
        .unwrap_or_else(|_| Some(plain(500, "Internal Server Error\n")))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;

    async fn body(r: Response<Full<Bytes>>) -> (u16, Vec<u8>) {
        let s = r.status().as_u16();
        (
            s,
            r.into_body().collect().await.unwrap().to_bytes().to_vec(),
        )
    }

    #[tokio::test]
    async fn the_meta_names_the_version_hash_size_and_arch_of_the_file_served() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("sgw-agent");
        std::fs::write(&f, b"binary").unwrap();
        let (s, b) = body(answer("GET", META_ROUTE, Some(&f)).unwrap()).await;
        assert_eq!(s, 200);
        let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(v["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(v["sha256"], hex::encode(Sha256::digest(b"binary")));
        assert_eq!(v["size"], 6);
        assert_eq!(v["arch"], std::env::consts::ARCH);
        let (s, b) = body(answer("GET", BINARY_ROUTE, Some(&f)).unwrap()).await;
        assert_eq!((s, b.as_slice()), (200, &b"binary"[..]));
    }

    #[tokio::test]
    async fn no_file_is_a_404_another_method_a_405_and_another_path_not_ours() {
        let gone = Path::new("/nonexistent/sgw-agent");
        for p in [META_ROUTE, BINARY_ROUTE] {
            assert_eq!(answer("GET", p, Some(gone)).unwrap().status(), 404);
            assert_eq!(answer("GET", p, None).unwrap().status(), 404);
            assert_eq!(answer("POST", p, Some(gone)).unwrap().status(), 405);
        }
        for p in ["/api/agent/", "/api/agent/other", "/api/agentx", "/"] {
            assert!(answer("GET", p, Some(gone)).is_none(), "{p}");
        }
    }
}
