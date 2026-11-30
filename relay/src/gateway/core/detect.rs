//! What the core learns about its own container before it builds anything: the interfaces, the
//! LAN address and subnet (from the Docker API, else from `lan_subnets`), the default route; and
//! two checks made at start-up: an upstream proxy inside one of our own subnets, and whether the
//! relay listens. Ports of `SecurityGatewayOrchestrator._detect_network_interfaces_from_docker_api`,
//! `_setup_default_route`, `_detect_network_interfaces`, `_own_subnets`,
//! `_warn_if_upstream_proxy_is_shadowed` and `_warn_if_relay_not_listening`.
//!
//! Every command goes through a [`Runner`], as `subprocess.run` did, with the same timeouts. An
//! error message keeps Python's meaning and, where it is cheap, its wording (`Command '[…]'
//! returned non-zero exit status 1.`).

use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use serde_json::Value;

use crate::gateway::runner::{Output, RunError, Runner};
use crate::gateway::squid::pyformat::repr;
use crate::gateway::squid::Journal;
use crate::settings::ip::{self, Address, Network};
use crate::settings::py::float_repr;

/// What was detected: `__init__`'s interface names, LAN address and the LAN subnets the firewall,
/// DNS and Squid are built with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Interfaces {
    pub wan_if: String,
    pub lan_if: String,
    pub lan_ip: String,
    /// The subnet the Docker API gave, or `network.lan_subnets`
    pub lan_subnets: Vec<String>,
}

/// `repr(list_of_str)`, as a `CalledProcessError` writes its command.
fn argv_repr(argv: &[String]) -> String {
    let items: Vec<String> = argv.iter().map(|a| repr(a)).collect();
    format!("[{}]", items.join(", "))
}

/// `subprocess.run(argv, capture_output=True, text=True, check=check, timeout=…)`: the output,
/// or the exception's text.
fn run(
    runner: &mut dyn Runner,
    argv: &[&str],
    timeout: Option<u64>,
    check: bool,
) -> Result<Output, String> {
    let argv: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
    match runner.run(&argv, timeout.map(Duration::from_secs)) {
        Ok(out) if check && out.status != 0 => Err(format!(
            "Command '{}' returned non-zero exit status {}.",
            argv_repr(&argv),
            out.status
        )),
        Ok(out) => Ok(out),
        Err(RunError::NotFound) => Err(format!(
            "[Errno 2] No such file or directory: {}",
            repr(argv.first().map(String::as_str).unwrap_or_default())
        )),
        Err(RunError::Timeout) => Err(format!(
            "Command '{}' timed out after {} seconds",
            argv_repr(&argv),
            timeout.unwrap_or_default()
        )),
        Err(RunError::Spawn(e)) => Err(e),
    }
}

/// `str(ip_network(…))`.
pub fn network_str(n: &Network) -> String {
    if n.v6 {
        format!("{}/{}", Ipv6Addr::from(n.bits), n.prefix)
    } else {
        format!("{}/{}", Ipv4Addr::from(n.bits as u32), n.prefix)
    }
}

/// `str(ip_address(…))`.
fn address_str(a: &Address) -> String {
    match a {
        Address::V4(v) => Ipv4Addr::from(*v).to_string(),
        Address::V6(v, None) => Ipv6Addr::from(*v).to_string(),
        Address::V6(v, Some(scope)) => format!("{}%{scope}", Ipv6Addr::from(*v)),
    }
}

/// `str(v)` of a JSON scalar as `json.loads` gave it to Python.
fn py_str(v: &Value) -> String {
    match v {
        Value::Null => "None".into(),
        Value::Bool(true) => "True".into(),
        Value::Bool(false) => "False".into(),
        Value::Number(n) => match (n.as_i64(), n.as_f64()) {
            (Some(i), _) => i.to_string(),
            (None, Some(f)) => float_repr(f),
            _ => n.to_string(),
        },
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// `x or "null"` / `str(x)` of an optional string.
fn or_null(v: &Option<String>) -> String {
    match v {
        Some(s) if !s.is_empty() => s.clone(),
        _ => "null".into(),
    }
}

fn str_or_none(v: &Option<String>) -> String {
    v.clone().unwrap_or_else(|| "None".into())
}

/// What the Docker API gave: (internet_if, internal_if, internal_ip, internet_ip, internet_gw,
/// internal_subnet).
pub type DockerDetection = (String, String, String, String, String, String);

/// `_detect_network_interfaces_from_docker_api`: None when `PROJECT_NAME` is unset or anything
/// fails (logged). `sleep` is the two seconds it waits for the interfaces to come up.
pub fn from_docker_api(
    runner: &mut dyn Runner,
    env: &dyn Fn(&str) -> Option<String>,
    sleep: &dyn Fn(Duration),
    journal: &Journal,
) -> Option<DockerDetection> {
    let Some(project) = env("PROJECT_NAME").filter(|p| !p.is_empty()) else {
        journal.info(
            "PROJECT_NAME not set, falling back to static subnet detection",
            &[],
        );
        return None;
    };
    match docker_api(runner, env, sleep, journal, &project) {
        Ok(found) => found,
        Err(e) => {
            journal.error(&format!("Docker API detection failed: {e}"));
            None
        }
    }
}

fn docker_api(
    runner: &mut dyn Runner,
    env: &dyn Fn(&str) -> Option<String>,
    sleep: &dyn Fn(Duration),
    journal: &Journal,
    project: &str,
) -> Result<Option<DockerDetection>, String> {
    let internal_name = env("INTERNAL_NETWORK_NAME").unwrap_or_else(|| "internal-net".into());
    let internet_name = env("INTERNET_NETWORK_NAME").unwrap_or_else(|| "internet".into());
    sleep(Duration::from_secs(2));
    let container_id = run(runner, &["hostname"], Some(5), true)?
        .stdout
        .trim()
        .to_string();
    journal.info(
        "Docker API detection started",
        &[
            ("container_id", container_id.clone()),
            ("project_name", project.to_string()),
        ],
    );
    let internal_full = format!("{project}_{internal_name}");
    let internet_full = format!("{project}_{internet_name}");
    let inspect = run(
        runner,
        &["docker", "inspect", &container_id],
        Some(10),
        true,
    )?;
    let data: Value = serde_json::from_str(&inspect.stdout).map_err(|e| e.to_string())?;
    let networks = data
        .get(0)
        .ok_or("list index out of range")?
        .get("NetworkSettings")
        .ok_or("'NetworkSettings'")?
        .get("Networks")
        .ok_or("'Networks'")?;
    let networks = networks.as_object().ok_or("'Networks' is not a mapping")?;
    let ip_of = |info: Option<&Value>| -> Result<Option<String>, String> {
        let info = match info {
            None => return Ok(None),
            Some(Value::Object(m)) => m,
            Some(_) => return Err("'IPAddress': not a mapping".into()),
        };
        Ok(match info.get("IPAddress") {
            None | Some(Value::Null) => None,
            Some(v) => Some(py_str(v)),
        })
    };
    let internal_info = networks.get(&internal_full);
    let internal_ip = ip_of(internal_info)?;
    let prefix = internal_info
        .and_then(|i| i.get("IPPrefixLen"))
        .cloned()
        .unwrap_or(Value::from(16));
    let internet_ip = ip_of(networks.get(&internet_full))?;
    journal.info(
        "Docker API IPs detected",
        &[
            ("internal_ip", or_null(&internal_ip)),
            ("internal_prefix_len", py_str(&prefix)),
            ("internet_ip", or_null(&internet_ip)),
        ],
    );
    let (internal_ip, internet_ip) = match (&internal_ip, &internet_ip) {
        (Some(a), Some(b)) if !a.is_empty() && !b.is_empty() => (a.clone(), b.clone()),
        _ => {
            journal.error(&format!(
                "Failed to get IPs from Docker API: internal={}, internet={}",
                str_or_none(&internal_ip),
                str_or_none(&internet_ip)
            ));
            return Ok(None);
        }
    };
    let text = format!("{internal_ip}/{}", py_str(&prefix));
    let net = ip::parse_network(&text).ok_or_else(|| {
        format!(
            "{} does not appear to be an IPv4 or IPv6 network",
            repr(&text)
        )
    })?;
    let internal_subnet = network_str(&net);

    let (mut internal_if, mut internet_if) = (None, None);
    for iface in ["eth0", "eth1", "eth2", "eth3"] {
        let out = run(runner, &["ip", "addr", "show", iface], Some(5), false)?;
        if out.status == 0 {
            if out.stdout.contains(&format!("{internal_ip}/")) {
                internal_if = Some(iface.to_string());
            }
            if out.stdout.contains(&format!("{internet_ip}/")) {
                internet_if = Some(iface.to_string());
            }
        }
    }
    let (Some(internal_if), Some(internet_if)) = (internal_if.clone(), internet_if.clone()) else {
        journal.error(&format!(
            "Failed to detect interfaces: internal={}, internet={}",
            str_or_none(&internal_if),
            str_or_none(&internet_if)
        ));
        return Ok(None);
    };
    let mut octets: Vec<&str> = internet_ip.split('.').collect();
    octets.pop();
    let internet_gw = format!("{}.1", octets.join("."));
    journal.info(
        "Docker API detection successful",
        &[
            ("internet_interface", internet_if.clone()),
            ("internet_ip", internet_ip.clone()),
            ("internet_gw", internet_gw.clone()),
            ("internal_interface", internal_if.clone()),
            ("internal_ip", internal_ip.clone()),
            ("internal_subnet", internal_subnet.clone()),
        ],
    );
    Ok(Some((
        internet_if,
        internal_if,
        internal_ip,
        internet_ip,
        internet_gw,
        internal_subnet,
    )))
}

/// `_setup_default_route`: the default route through the internet side. Its answer is not used.
pub fn setup_default_route(
    runner: &mut dyn Runner,
    gateway: &str,
    iface: &str,
    journal: &Journal,
) -> bool {
    let del = ["ip", "route", "del", "default"];
    if let Err(e) = run(runner, &del, Some(5), false) {
        journal.error(&format!("Failed to set default route: {e}"));
        return false;
    }
    let add = [
        "ip", "route", "add", "default", "via", gateway, "dev", iface,
    ];
    match run(runner, &add, Some(5), false) {
        Ok(out) if out.status == 0 => {
            journal.info(
                "Default route set",
                &[
                    ("gateway", gateway.to_string()),
                    ("interface", iface.to_string()),
                ],
            );
            true
        }
        // CalledProcessError: its stderr
        Ok(out) => {
            journal.error(&format!("Failed to set default route: {}", out.stderr));
            false
        }
        Err(e) => {
            journal.error(&format!("Failed to set default route: {e}"));
            false
        }
    }
}

/// `_detect_network_interfaces(lan_subnets)`: (wan, lan, lan_ip) from `ip -4 addr show`, else
/// `eth0`, `eth1` and the first host of the first subnet (logged).
pub fn from_subnets(
    runner: &mut dyn Runner,
    lan_subnets: &[String],
    journal: &Journal,
) -> (String, String, String) {
    match parse_interfaces(runner, lan_subnets, journal) {
        Ok(found) => found,
        Err(e) => {
            journal.error(&format!("Interface detection failed: {e}, using defaults"));
            let lan_ip = lan_subnets
                .first()
                .and_then(|s| ip::parse_network_strict(s))
                .map(|n| first_host(&n))
                .unwrap_or_else(|| "10.100.0.2".into());
            ("eth0".into(), "eth1".into(), lan_ip)
        }
    }
}

/// `str(list(subnet.hosts())[0])`: the address after the network's, except for the two smallest
/// prefixes, where the hosts are all the addresses.
fn first_host(n: &Network) -> String {
    let width = if n.v6 { 128 } else { 32 };
    let bits = if n.prefix + 1 >= width {
        n.bits
    } else {
        n.bits + 1
    };
    if n.v6 {
        Ipv6Addr::from(bits).to_string()
    } else {
        Ipv4Addr::from(bits as u32).to_string()
    }
}

fn parse_interfaces(
    runner: &mut dyn Runner,
    lan_subnets: &[String],
    journal: &Journal,
) -> Result<(String, String, String), String> {
    let out = run(runner, &["ip", "-4", "addr", "show"], Some(5), true)?;
    let (mut lan_if, mut wan_if, mut lan_ip): (Option<String>, Option<String>, Option<String>) =
        (None, None, None);
    let mut current: Option<String> = None;
    for line in out.stdout.split('\n') {
        if line.contains(':') && line.contains('<') {
            let parts: Vec<&str> = line.split(':').collect();
            if let Some(name) = parts.get(1) {
                let name = name.trim();
                current = Some(name.split('@').next().unwrap_or(name).to_string());
            }
        } else if line.contains("inet ") && line.contains("scope global") {
            let Some(iface) = current.clone().filter(|c| !c.is_empty()) else {
                continue;
            };
            let with_prefix = line
                .split_whitespace()
                .nth(1)
                .ok_or("list index out of range")?;
            let ip_text = with_prefix.split('/').next().unwrap_or(with_prefix);
            let addr = ip::parse_address(ip_text).ok_or_else(|| {
                format!(
                    "{} does not appear to be an IPv4 or IPv6 address",
                    repr(ip_text)
                )
            })?;
            let mut is_lan = false;
            for subnet in lan_subnets {
                let net = ip::parse_network_strict(subnet).ok_or_else(|| {
                    format!(
                        "{} does not appear to be an IPv4 or IPv6 network",
                        repr(subnet)
                    )
                })?;
                if net.contains(&addr) {
                    is_lan = true;
                    match &lan_if {
                        None => {
                            lan_if = Some(iface.clone());
                            lan_ip = Some(ip_text.to_string());
                            journal.info(
                                "LAN interface detected",
                                &[
                                    ("interface", iface.clone()),
                                    ("ip", ip_text.to_string()),
                                    ("subnet", subnet.clone()),
                                ],
                            );
                        }
                        Some(first) => journal.info(
                            "Multiple LAN interfaces detected, using first one",
                            &[
                                ("first_interface", first.clone()),
                                ("first_ip", lan_ip.clone().unwrap_or_default()),
                                ("additional_interface", iface.clone()),
                                ("additional_ip", ip_text.to_string()),
                            ],
                        ),
                    }
                    break;
                }
            }
            if !is_lan && iface != "lo" {
                match &wan_if {
                    None => {
                        wan_if = Some(iface.clone());
                        journal.info(
                            "WAN interface detected",
                            &[("interface", iface.clone()), ("ip", ip_text.to_string())],
                        );
                    }
                    Some(first) => journal.info(
                        "Multiple WAN interfaces detected, using first one",
                        &[
                            ("first_interface", first.clone()),
                            ("additional_interface", iface.clone()),
                            ("additional_ip", ip_text.to_string()),
                        ],
                    ),
                }
            }
        }
    }
    match (lan_if.clone(), wan_if.clone(), lan_ip.clone()) {
        (Some(l), Some(w), Some(ip)) => Ok((w, l, ip)),
        _ => Err(format!(
            "Failed to detect interfaces: lan={}, wan={}, lan_ip={}",
            str_or_none(&lan_if),
            str_or_none(&wan_if),
            str_or_none(&lan_ip)
        )),
    }
}

/// `_own_subnets`: this container's interface subnets, as (interface, cidr), loopback left out.
pub fn own_subnets(runner: &mut dyn Runner) -> Vec<(String, String)> {
    let Ok(out) = run(runner, &["ip", "-o", "-4", "addr", "show"], Some(5), false) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for line in out.stdout.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if let [_, iface, kind, cidr, ..] = parts.as_slice() {
            if *kind == "inet" && *iface != "lo" {
                found.push((iface.to_string(), cidr.to_string()));
            }
        }
    }
    found
}

/// `_warn_if_upstream_proxy_is_shadowed`: the error it logs when `proxy.upstream_proxy` is
/// inside one of this container's own subnets (the address looks like a neighbour on the bridge,
/// so connections time out without a packet reaching it), or None.
pub fn upstream_proxy_shadowed(
    upstream: Option<&str>,
    runner: &mut dyn Runner,
    gethostbyname: &dyn Fn(&str) -> Option<String>,
    journal: &Journal,
) -> Option<String> {
    let upstream = upstream.filter(|u| !u.is_empty())?;
    let head = upstream
        .rsplit_once(':')
        .map(|(h, _)| h)
        .unwrap_or(upstream);
    let host = head.trim_matches(|c| c == '[' || c == ']');
    let addr = match ip::parse_address(host) {
        Some(a) => a,
        None => ip::parse_address(&gethostbyname(host)?)?,
    };
    for (iface, cidr) in own_subnets(runner) {
        let Some(net) = ip::parse_network(&cidr) else {
            continue;
        };
        if net.contains(&addr) {
            let msg = format!(
                "proxy.upstream_proxy ({upstream}) resolves to {}, which is inside this \
                 container's own {iface} subnet {}. Connections to it will time out: the address \
                 looks like a neighbour on the bridge, so nothing is routed and the proxy never \
                 sees a packet. This is not a firewall rule and widening allow_ips or \
                 network.allowed_ports will not help — point docker at a range that does not \
                 overlap the site's, with `default-address-pools` in the daemon's \
                 /etc/docker/daemon.json, e.g. [{{\"base\": \"172.31.0.0/16\", \"size\": 24}}]. \
                 Naming a subnet per network works too but leaves you allocating addresses by \
                 hand.",
                address_str(&addr),
                network_str(&net)
            );
            journal.error(&msg);
            return Some(msg);
        }
    }
    None
}

/// `socket.gethostbyname`: the first IPv4 address the system resolver gives.
pub fn gethostbyname(host: &str) -> Option<String> {
    use std::net::ToSocketAddrs;
    (host, 0)
        .to_socket_addrs()
        .ok()?
        .find(|a| a.is_ipv4())
        .map(|a| a.ip().to_string())
}

/// `_warn_if_relay_not_listening` after its delay: whether `ss -tln` shows `port`, with an error
/// logged when it does not.
pub fn relay_listening(runner: &mut dyn Runner, port: i128, journal: &Journal) -> bool {
    let out = match runner.run(&["ss".to_string(), "-tln".to_string()], None) {
        Ok(out) => out,
        Err(e) => {
            let e = match e {
                RunError::NotFound => "[Errno 2] No such file or directory: 'ss'".to_string(),
                other => other.to_string(),
            };
            journal.error(&format!("cannot check relay listener: {e}"));
            return false;
        }
    };
    let listening = out.stdout.contains(&format!(":{port} "))
        || out.stdout.trim_end().ends_with(&format!(":{port}"));
    if !listening {
        journal.error(&format!(
            "domain_handlers has git-relay but sekimore-relay is not listening on :{port}; \
             agents will get connection refused for git. Check `sekimore-relay needs-relay` and \
             the container log."
        ));
    }
    listening
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use std::cell::Cell;

    use super::*;
    use crate::gateway::runner::testing::{printed, Recording};

    /// The upstream proxy is checked against each subnet as a range (a /20 read to its last
    /// address, not by its leading octets), and loopback is not one of our subnets. A literal
    /// address is never looked up.
    /// (was test_orchestrator.py: describe_an_upstream_proxy_inside_our_own_subnet::the_boundaries_of_the_range_are_read_correctly,
    /// describe_an_upstream_proxy_inside_our_own_subnet::loopback_is_ignored)
    #[test]
    fn the_range_is_read_to_its_boundaries_and_loopback_is_ignored() {
        let runner = Recording::new(|_| {
            Ok(printed(
                "1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever\n\
                 2: eth0    inet 192.168.0.3/20 brd 192.168.15.255 scope global eth0\\       valid_lft forever preferred_lft forever\n",
            ))
        });
        let looked_up = Cell::new(false);
        let gethostbyname = |_: &str| {
            looked_up.set(true);
            None
        };
        let journal = Journal::recording();
        let check = |upstream: &str| {
            upstream_proxy_shadowed(
                Some(upstream),
                &mut runner.clone(),
                &gethostbyname,
                &journal,
            )
        };
        let msg = check("192.168.15.254:3129").expect("inside the /20");
        for w in [
            "192.168.0.0/20",
            "eth0 subnet",
            "allow_ips",
            "network.allowed_ports",
        ] {
            assert!(msg.contains(w), "{w:?} not in {msg:?}");
        }
        assert_eq!(check("192.168.16.1:3129"), None);
        assert_eq!(check("127.0.0.1:3129"), None);
        assert!(!looked_up.get());
        assert_eq!(
            runner.lines(),
            [
                "ip -o -4 addr show",
                "ip -o -4 addr show",
                "ip -o -4 addr show"
            ]
        );
    }
}
