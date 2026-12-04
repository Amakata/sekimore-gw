//! Where the host publishes a container's port (#750): the gateway's Web UI answers without
//! authentication, so the host publishes it on loopback only, and `sgw verify` warns when a
//! project publishes it anywhere else.

use std::net::IpAddr;

/// The container port the Web UI listens on, inside the gateway.
pub const WEBUI_PORT: u16 = 8080;

/// The lines of `docker port <cid> <port>` that do not bind a loopback address: `0.0.0.0:8080`,
/// `[::]:8080` (`:::8080` from an older docker), a LAN address. An address that does not parse
/// counts as not loopback. Empty lines are skipped, so an unpublished port gives nothing.
pub fn beyond_loopback(docker_port_output: &str) -> Vec<String> {
    docker_port_output
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .filter(|l| !is_loopback(l))
        .map(str::to_string)
        .collect()
}

fn is_loopback(binding: &str) -> bool {
    let Some((host, _port)) = binding.rsplit_once(':') else {
        return false;
    };
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_bindings_pass_and_every_other_one_is_named() {
        assert!(beyond_loopback("").is_empty());
        assert!(beyond_loopback("127.0.0.1:8080\n").is_empty());
        assert!(beyond_loopback("127.0.0.2:8080\n[::1]:8080\n").is_empty());
        assert_eq!(
            beyond_loopback("0.0.0.0:8080\n[::]:8080\n"),
            ["0.0.0.0:8080", "[::]:8080"]
        );
        assert_eq!(beyond_loopback(":::8080"), [":::8080"]);
        assert_eq!(
            beyond_loopback("127.0.0.1:8080\n192.168.1.5:8080\n"),
            ["192.168.1.5:8080"]
        );
        assert_eq!(beyond_loopback("garbage"), ["garbage"]);
    }
}
