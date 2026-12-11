//! #760: dev's network probes, run outside dev's filesystem.
//!
//! dev's user has passwordless sudo, so root in dev can replace any tool a probe would run there
//! and write every file it would read (the env file, `~/.ssh/known_hosts`, `~/.curlrc`). A probe
//! run with `docker exec` in dev answers with whatever root put in its way. So each network probe
//! runs in a container of its own that shares only dev's network namespace:
//!
//! `docker run --rm --network container:<dev> --pull never <the gateway's image>`
//!
//! The image is the one the running gateway was created from (by its image ID): pinned by the
//! project, on the host already, and holding what the probes need (`ssh`, `openssl`, `ip`,
//! `perl`, `sgw-agent`). Where to go is decided on the host, from Docker and the gateway: the
//! gateway's address on the network dev shares, the relay's ports and first repository as the
//! gateway's own Web UI reports them from inside the gateway, the relay's host key read off its
//! key file. Nothing is read from dev but two credentials, as data (`docker cp`, which runs
//! nothing in dev): the disposable SSH key and the project token, since what is checked is that
//! the relay accepts and refuses dev's own. They travel on the probe's stdin, never in an argv
//! or an environment.
//!
//! The namespace itself is still dev's: root in dev holds `NET_ADMIN` there and can add packet
//! filter rules. The SSH probes are anchored by the relay's host key; the plain-HTTP ones and the
//! verdicts that pass on silence (the host, the route, direct egress) are not. What the gateway
//! decides (its policy, its configuration) is therefore read inside the gateway, not through
//! dev's network.

use super::docker::Captured;

/// The perl that the probes below call for what the gateway image has no tool for: ICMP (a
/// ping socket, which needs no capability), plain HTTP, a TCP reach and a DNS question put to
/// a given server. perl-base is part of every Debian image. Each prints one word first, so
/// nothing reads as an answer that is not one.
pub const PERL: &str = r#"use Socket; use IO::Socket::INET;
$| = 1;
my ($cmd, @a) = @ARGV;
$cmd = '' unless defined $cmd;
sub readable { my ($fh, $secs) = @_; my $rin = ''; vec($rin, fileno($fh), 1) = 1; return select(my $r = $rin, undef, undef, $secs) > 0 }
if ($cmd eq 'icmp') {
  socket(my $s, PF_INET, SOCK_DGRAM, 1) or do { print "noicmp $!\n"; exit 0 };
  send($s, pack('CCnnn', 8, 0, 0, 0, 1) . 'sgw-verify', 0, sockaddr_in(0, inet_aton($a[0]))) or do { print "noicmp $!\n"; exit 0 };
  print readable($s, 2) ? "answered\n" : "silent\n";
} elsif ($cmd eq 'http') {
  my ($ip, $port, $path) = @a;
  my $c = IO::Socket::INET->new(PeerAddr => $ip, PeerPort => $port, Proto => 'tcp', Timeout => 5) or do { print STDERR "connect to $ip:$port: $!\n"; exit 7 };
  print $c "GET $path HTTP/1.0\r\nHost: $ip:$port\r\nConnection: close\r\n\r\n";
  my $all = '';
  while (readable($c, 5)) { my $n = sysread($c, my $buf, 65536); last unless $n; $all .= $buf }
  my ($head, $body) = split /\r?\n\r?\n/, $all, 2;
  (defined $head && $head =~ m{^HTTP/\S+ \d{3}}) or do { print STDERR "no HTTP answer from $ip:$port\n"; exit 52 };
  print defined $body ? $body : '';
} elsif ($cmd eq 'reach') {
  my ($ip, $port) = @a;
  my $c = IO::Socket::INET->new(PeerAddr => $ip, PeerPort => $port, Proto => 'tcp', Timeout => 5) or do { print "blocked\n"; exit 0 };
  print $c "HEAD / HTTP/1.0\r\nHost: $ip\r\n\r\n";
  my $line = '';
  sysread($c, $line, 64) if readable($c, 5);
  print $line =~ m{^HTTP/} ? "reached\n" : "blocked\n";
} elsif ($cmd eq 'tcp') {
  my ($ip, $port) = @a;
  print IO::Socket::INET->new(PeerAddr => $ip, PeerPort => $port, Proto => 'tcp', Timeout => 5) ? "reached\n" : "blocked\n";
} elsif ($cmd eq 'dns') {
  my ($server, $name, $port) = @a;
  socket(my $u, PF_INET, SOCK_DGRAM, 17) or do { print "nodns $!\n"; exit 0 };
  my $id = int(rand(65536));
  my $q = pack('nnnnnn', $id, 0x0100, 1, 0, 0, 0) . join('', map { chr(length $_) . $_ } split /\./, $name) . "\0" . pack('nn', 1, 1);
  send($u, $q, 0, sockaddr_in($port || 53, inet_aton($server))) or do { print "nodns $!\n"; exit 0 };
  readable($u, 3) or do { print "nodns no answer from $server\n"; exit 0 };
  recv($u, my $r, 4096, 0);
  my ($rid, $flags, $qd, $an) = unpack('nnnn', $r);
  (defined $an && $rid == $id) or do { print "nodns not an answer\n"; exit 0 };
  my $skip = sub { my $p = shift; for (1 .. 128) { return length($r) if $p >= length($r); my $l = ord(substr($r, $p, 1)); return $p + 1 if $l == 0; return $p + 2 if ($l & 0xc0) == 0xc0; $p += $l + 1 } return length($r) };
  my $o = 12;
  $o = $skip->($o) + 4 for 1 .. $qd;
  for (1 .. $an) {
    $o = $skip->($o);
    last if $o + 10 > length($r);
    my ($t, $c, $ttl, $len) = unpack('nnNn', substr($r, $o, 10));
    $o += 10;
    if ($t == 1 && $len == 4 && $o + 4 <= length($r)) { print 'addr ', inet_ntoa(substr($r, $o, 4)), "\n"; exit 0 }
    $o += $len;
  }
  print "nodns no address for $name\n";
} else { print STDERR "unknown probe $cmd\n"; exit 2 }
"#;

/// `git ls-remote` through the relay, the way git does it over SSH, with ssh alone (the gateway
/// image has no git): `git-upload-pack '<repo>.git'` on the relay's port for the repository's
/// upstream, a flush on stdin. The relay's ref advertisement on stdout means it let the key in
/// and the repository through; its denial is on stderr. The key comes on stdin; the host key is
/// the gateway's, under an alias, so nothing else can answer for the relay.
/// `$1` known_hosts line, `$2` address, `$3` port, `$4` repository.
pub const GIT: &str = r#"d=${TMPDIR:-/tmp}
umask 077
cat > "$d/k" || exit 2
printf '%s\n' "$1" > "$d/kh"
printf 0000 | ssh -F none -o BatchMode=yes -o IdentitiesOnly=yes -o IdentityAgent=none \
  -o IdentityFile="$d/k" -o UserKnownHostsFile="$d/kh" -o GlobalKnownHostsFile=/dev/null \
  -o StrictHostKeyChecking=yes -o HostKeyAlias=sekimore-relay -o ConnectTimeout=10 \
  -p "$3" "git@$2" "git-upload-pack '$4.git'""#;

/// Whether [`GIT`]'s stdout is a ref advertisement: a pkt-line with something in it first (four
/// hex digits of its length, more than a flush's `0000`). An exit 0 with nothing else is no
/// answer from the relay.
pub fn ref_advertisement(stdout: &str) -> bool {
    stdout
        .get(..4)
        .and_then(|h| usize::from_str_radix(h, 16).ok())
        .is_some_and(|n| n > 4 && stdout.len() >= n)
}

/// The alias [`GIT`]'s known_hosts line is written for.
pub const HOST_KEY_ALIAS: &str = "sekimore-relay";

/// `sgw-agent` against the relay with dev's credentials, both on stdin: the token on the first
/// line, the key after it. The key's public half, worked out here, is what `sgw-agent` renews an
/// expired token with, as it would in dev; the renewed token stays in this container and is
/// labelled as verify's ([`AGENT_LABEL`]).
pub const AGENT: &str = r#"d=${TMPDIR:-/tmp}
umask 077
IFS= read -r t || exit 2
cat > "$d/k" || exit 2
ssh-keygen -y -f "$d/k" > "$d/k.pub" 2>/dev/null || rm -f "$d/k.pub"
rm -f "$d/k"
: > "$d/env"
SEKIMORE_TOKEN=$t SEKIMORE_AGENT_KEY="$d/k.pub" SEKIMORE_AGENT_ENV_FILE="$d/env" exec sgw-agent "$@""#;

/// The label a token renewed by [`AGENT`] is registered under, so the audit tells verify's from
/// dev's own.
pub const AGENT_LABEL: &str = "sgw-verify";

/// HTTPS to the relay's port 443 with the target's name in the SNI, the way dev's DNS sends it
/// there; what came back (the status line and headers, cut short) on stdout. The relay passes
/// TLS through unterminated, so the upstream's own certificate is checked.
/// `$1` address, `$2` port, `$3` name.
pub const HTTPS: &str = r#"d=${TMPDIR:-/tmp}
printf 'GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: sgw-verify\r\nAccept: */*\r\nConnection: close\r\n\r\n' "$3" |
  timeout 15 openssl s_client -quiet -connect "$1:$2" -servername "$3" -verify_return_error -verify_hostname "$3" > "$d/r" 2> "$d/e"
c=$?
head -c 8192 "$d/r"
[ "$c" = 0 ] || tail -n 3 "$d/e" >&2
exit "$c""#;

/// The port dev's HTTPS goes to: dev's DNS sends a relayed name to the gateway, and the URL
/// names no port.
pub const HTTPS_PORT: u16 = 443;

/// Plain HTTP to the gateway's Web UI port; the body on stdout. `$1` perl, then [`PERL`]'s
/// `http` arguments.
pub const HTTP: &str = r#"p=$1; shift; exec perl -e "$p" http "$@""#;

/// `docker exec`'d in the gateway: its own Web UI on loopback, at the port it listens on, for
/// what the gateway decided (`$1` perl, `$2` path). Read there, not through dev's network,
/// where root in dev could answer instead.
pub const IN_GATEWAY_GET: &str =
    r#"exec perl -e "$1" http 127.0.0.1 "${SEKIMORE_WEB_PORT:-8080}" "$2""#;

/// An ICMP echo to `$2` (`$1` perl): `answered`, `silent`, or `noicmp <why>`.
pub const ICMP: &str = r#"exec perl -e "$1" icmp "$2""#;

/// A host route to 1.1.1.1 through `$2` (the bridge's `.1`), then HTTP to it (`$1` perl):
/// `reached`, `blocked`, or `noroute`. The route goes away with the shell, however it ends: the
/// traps are set before it is added. Needs `NET_ADMIN`, the one capability a probe is given,
/// and only this one.
pub const ROUTE: &str = r#"trap 'ip route del 1.1.1.1/32 2>/dev/null' EXIT
trap 'exit 1' INT TERM
ip route replace 1.1.1.1/32 via "$2" 2>/dev/null || { echo noroute; exit 0; }
perl -e "$1" reach 1.1.1.1 80"#;

/// Direct egress (`$1` perl): `$3` asked of the gateway's DNS at `$2`, the way dev asks (the
/// answer is what lets an address through the gateway's allow list), then a TCP connection
/// straight to that address's 443, past every proxy: `reached` (anything answered, whatever
/// certificate it would show), `blocked`, `relayed` (the gateway gave its own address: a name it
/// relays, which says nothing about egress), or `nodns <why>`.
pub const EGRESS: &str = r#"a=$(perl -e "$1" dns "$2" "$3")
case $a in "addr "*) ;; *) echo "${a:-nodns no answer}"; exit 0 ;; esac
[ "${a#addr }" = "$2" ] && { echo relayed; exit 0; }
exec perl -e "$1" tcp "${a#addr }" 443"#;

/// What a probe needs that the host decided, and the two credentials read from dev.
#[derive(Clone)]
pub struct Probe {
    /// The gateway's image, by ID
    pub image: String,
    /// dev's container, whose network namespace the probes join
    pub dev: String,
    /// The gateway's address on the network dev shares with it
    pub gateway_ip: String,
    /// What the relay probes go to, or why there is nothing (no git-relay): an error for those
    /// items only, the others probe the network all the same
    pub relay: Result<Relay, String>,
    /// dev's disposable private key, or why there is none
    pub key: Result<String, String>,
    /// dev's project token, or why there is none
    pub token: Result<Token, String>,
}

/// The credentials are not printed, whatever prints a [`Probe`].
impl std::fmt::Debug for Probe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let held = |r: Result<(), &String>| match r {
            Ok(()) => "(held)".to_string(),
            Err(e) => format!("Err({e:?})"),
        };
        f.debug_struct("Probe")
            .field("image", &self.image)
            .field("dev", &self.dev)
            .field("gateway_ip", &self.gateway_ip)
            .field("relay", &self.relay)
            .field("key", &held(self.key.as_ref().map(|_| ())))
            .field("token", &held(self.token.as_ref().map(|_| ())))
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Token {
    pub value: String,
    pub expires: Option<String>,
}

impl std::fmt::Debug for Token {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Token")
            .field("value", &"(held)")
            .field("expires", &self.expires)
            .finish()
    }
}

/// The relay as the probes reach it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Relay {
    pub targets: Targets,
    /// `sekimore-relay <type> <key>`, the relay's host key as the gateway holds it
    pub known_hosts: String,
}

/// Where the relay probes go, as the gateway reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Targets {
    /// The relay's SSH port for the upstream of [`Targets::repo`]
    pub ssh_port: u16,
    pub api_port: u16,
    /// The project's first repository, as dev's env file names it (`Org/Repo`)
    pub repo: String,
    /// The relay's host key file in the gateway
    pub host_key: String,
}

/// The gateway's `/api/relay/config` (its Web UI, asked inside the gateway): the relay's SSH port
/// for the first repository's upstream, its API port, the repository and the host key's path.
/// The gateway reads its own config.yml for this, so a key this `sgw` does not know is no
/// reason to fail; only the fields used here are read.
pub fn relay_targets(json: &str) -> Result<Targets, String> {
    let v: serde_json::Value = serde_json::from_str(json)
        .map_err(|_| "the gateway's /api/relay/config is not JSON".to_string())?;
    if v.get("enabled").and_then(|e| e.as_bool()) != Some(true) {
        return Err("the gateway relays no git domain (no git-relay in its config.yml)".into());
    }
    fn s<'a>(v: &'a serde_json::Value, k: &str) -> &'a str {
        v.get(k).and_then(|x| x.as_str()).unwrap_or("")
    }
    let first = v
        .get("repos")
        .and_then(|r| r.as_array())
        .and_then(|r| r.first())
        .ok_or("the project has no repository")?;
    let ups = v
        .get("upstreams")
        .and_then(|u| u.as_array())
        .cloned()
        .unwrap_or_default();
    let host = s(first, "host");
    let upstream = ups
        .iter()
        .find(|u| !host.is_empty() && s(u, "domain") == host)
        .or_else(|| {
            ups.iter()
                .find(|u| u.get("default").and_then(|d| d.as_bool()) == Some(true))
        })
        .or_else(|| ups.first())
        .ok_or("the gateway relays no git domain")?;
    let port = |p: Option<u64>| p.and_then(|p| u16::try_from(p).ok()).filter(|p| *p > 0);
    let ssh_port = port(upstream.get("ssh_port").and_then(|p| p.as_u64()))
        .ok_or("the gateway reports no SSH port for the relay")?;
    let api_port = port(
        s(&v, "api_listen")
            .rsplit(':')
            .next()
            .and_then(|p| p.parse().ok()),
    )
    .ok_or("the gateway reports no API address for the relay")?;
    let state_dir = s(&v, "state_dir");
    if state_dir.is_empty() {
        return Err("the gateway reports no relay state directory".into());
    }
    Ok(Targets {
        ssh_port,
        api_port,
        repo: s(first, "name").to_string(),
        host_key: format!("{}/host_key", state_dir.trim_end_matches('/')),
    })
}

/// `name address` lines (`docker inspect` of each container's networks) → the gateway's
/// address on a network dev is on too: `*_internal-net` when there are several, else the first
/// by name.
pub fn shared_network_ip(gateway: &str, dev: &str) -> Option<String> {
    let parse = |s: &str| -> Vec<(String, String)> {
        s.lines()
            .filter_map(|l| {
                let mut it = l.split_whitespace();
                Some((it.next()?.to_string(), it.next()?.to_string()))
            })
            .collect()
    };
    let dev = parse(dev);
    let mut shared: Vec<(String, String)> = parse(gateway)
        .into_iter()
        .filter(|(n, ip)| {
            dev.iter().any(|(d, _)| d == n) && ip.parse::<std::net::Ipv4Addr>().is_ok()
        })
        .collect();
    shared.sort();
    shared
        .iter()
        .find(|(n, _)| n.ends_with("internal-net"))
        .or_else(|| shared.first())
        .map(|(_, ip)| ip.clone())
}

/// The relay's host key, as `ssh-keygen -y` printed it from the key file, as a known_hosts line
/// for [`HOST_KEY_ALIAS`]: its first line, of which only a key type and base64 go through.
pub fn known_hosts_line(public: &str) -> Option<String> {
    let mut it = public.lines().next()?.split_whitespace();
    let (kind, key) = (it.next()?, it.next()?);
    let kind_ok = kind.starts_with("ssh-") || kind.starts_with("ecdsa-sha2-");
    let b64 = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
    };
    let name_ok = kind
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'@'));
    (kind_ok && name_ok && b64(key)).then(|| format!("{HOST_KEY_ALIAS} {kind} {key}"))
}

/// dev's `Config.Env` (one `KEY=value` a line): where agent-setup put the disposable key and the
/// env file. Set by the project's compose when anywhere else, never by the agent.
pub fn dev_paths(config_env: &str) -> (String, String) {
    let var = |k: &str| {
        config_env
            .lines()
            .find_map(|l| l.strip_prefix(k)?.strip_prefix('='))
            .map(str::trim)
            .filter(|v| !v.is_empty())
    };
    let user = var("SEKIMORE_AGENT_USER").unwrap_or("vscode");
    let home = var("SEKIMORE_AGENT_HOME")
        .map(str::to_string)
        .unwrap_or_else(|| {
            if user == "root" {
                "/root".to_string()
            } else {
                format!("/home/{user}")
            }
        });
    let keydir = var("SEKIMORE_KEY_DIR")
        .map(str::to_string)
        .unwrap_or_else(|| format!("{home}/.ssh/sekimore"));
    let env =
        var("SEKIMORE_AGENT_ENV_FILE").unwrap_or(crate::cli::agent::standalone::DEFAULT_ENV_FILE);
    (format!("{keydir}/id_ed25519"), env.to_string())
}

/// The disposable key as read from dev: an OpenSSH private key and nothing else.
pub fn private_key(bytes: Option<Vec<u8>>, path: &str) -> Result<String, String> {
    let bytes = bytes.ok_or_else(|| format!("dev has no disposable key at {path}"))?;
    let text = String::from_utf8(bytes).map_err(|_| format!("{path} is not a key"))?;
    let t = text.trim();
    let ok = t.len() < 16 * 1024
        && t.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----")
        && t.ends_with("-----END OPENSSH PRIVATE KEY-----");
    if ok {
        Ok(format!("{t}\n"))
    } else {
        Err(format!("{path} is not an OpenSSH private key"))
    }
}

/// The token lines of dev's env file, read the way `sgw-agent` reads them; everything else in
/// the file is left alone. A value with anything but a token's characters is refused.
pub fn token(bytes: Option<Vec<u8>>, path: &str) -> Result<Token, String> {
    let bytes = bytes.ok_or_else(|| format!("dev has no env file at {path}"))?;
    let text = String::from_utf8_lossy(&bytes);
    let vars = crate::cli::agent::standalone::parse_env(&text);
    let get = |k: &str| {
        vars.iter()
            .rev()
            .find(|(kk, _)| kk == k)
            .map(|(_, v)| v.clone())
            .filter(|v| !v.is_empty())
    };
    let plain = |v: &str, extra: &[u8]| {
        v.len() <= 512
            && v.bytes()
                .all(|b| b.is_ascii_alphanumeric() || extra.contains(&b))
    };
    let value = get("SEKIMORE_TOKEN").ok_or_else(|| format!("{path} holds no SEKIMORE_TOKEN"))?;
    if !plain(&value, b"_-.") {
        return Err(format!("SEKIMORE_TOKEN in {path} is not a token"));
    }
    let expires = get("SEKIMORE_TOKEN_EXPIRES").filter(|e| plain(e, b":-+.TZ"));
    Ok(Token { value, expires })
}

/// A name the probes put in a command line: a domain or an `Org/Repo`.
pub fn plain_name(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'))
}

/// One probe: a script and its arguments, and what its container is given.
#[derive(Default)]
pub struct Run<'a> {
    pub script: &'a str,
    pub args: &'a [&'a str],
    /// `NET_ADMIN`, the route probe's alone
    pub net_admin: bool,
    /// given here (`-e NAME=value`)
    pub set: &'a [(&'a str, &'a str)],
}

/// The `docker run` arguments of one probe (everything after `run`): its script under `sh -c`,
/// in a container named `name` that joins dev's network namespace and gets nothing else: no
/// mount but a tmpfs on a read-only root, no capability but `NET_ADMIN` when asked for, no
/// privileges to gain, and the image as it is on the host.
pub fn run_args(p: &Probe, name: &str, limit: std::time::Duration, r: &Run) -> Vec<String> {
    let (net_admin, set, script, args) = (r.net_admin, r.set, r.script, r.args);
    let mut a: Vec<String> = [
        "--rm",
        "-i",
        "--name",
        name,
        "--pull",
        "never",
        "--network",
        &format!("container:{}", p.dev),
        "--user",
        "0:0",
        "--read-only",
        "--tmpfs",
        "/tmp",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "-e",
        "HOME=/tmp",
        "-e",
        "SEKIMORE_LANG=en",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    if net_admin {
        a.extend(["--cap-add".into(), "NET_ADMIN".into()]);
    }
    for (k, v) in set {
        a.extend(["-e".into(), format!("{k}={v}")]);
    }
    // the container's own limit, a little past the client's, which removes it by name
    a.extend([
        "--entrypoint".into(),
        "/usr/bin/timeout".into(),
        p.image.clone(),
        "-k".into(),
        "5".into(),
        (limit.as_secs() + 5).to_string(),
        "/bin/sh".into(),
        "-c".into(),
        script.into(),
        "sh".into(),
    ]);
    a.extend(args.iter().map(|s| s.to_string()));
    a
}

/// A name for one probe's container, unique on this host while it runs.
pub fn container_name() -> String {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static N: AtomicUsize = AtomicUsize::new(0);
    format!(
        "sgw-verify-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    )
}

/// A probe that never ran: Docker could not start it (125: the image is not there, dev is not
/// running) or the image could not run its command (126, 127). Some probes pass on a failing
/// one, so this is an error and not an exit status.
pub fn not_run(out: &Captured) -> Option<String> {
    matches!(out.code, 125..=127).then(|| {
        let why = out.stderr.lines().find(|l| !l.trim().is_empty());
        format!(
            "the probe container (the gateway's image, in dev's network) did not run (exit {}){}",
            out.code,
            why.map(|w| format!(": {}", w.trim())).unwrap_or_default()
        )
    })
}

/// What [`HTTPS`] got back as curl's `%{http_code} %header{x-squid-error}` wrote it, with the
/// exit status curl would have had. A status line is an answer whatever `openssl` exits with:
/// it arrives only after the verified handshake, and a server that closes without a TLS
/// close_notify can make `s_client` exit 1. Without one, `openssl`'s status, or curl's 52 (an
/// empty reply) when that is 0.
pub fn https_outcome(out: &Captured) -> (i32, String) {
    let answer = https_answer(&out.stdout);
    let code = if !answer.starts_with("000") {
        0
    } else if out.code == 0 {
        52
    } else {
        out.code
    };
    (code, answer)
}

/// The status line and headers of [`HTTPS`]'s answer as `<code> <x-squid-error>`: `000`
/// without a status line.
fn https_answer(response: &str) -> String {
    let mut lines = response.lines();
    let code = lines
        .next()
        .and_then(|l| l.strip_prefix("HTTP/"))
        .and_then(|l| l.split_whitespace().nth(1))
        .filter(|c| c.len() == 3 && c.bytes().all(|b| b.is_ascii_digit()))
        .unwrap_or("000");
    let squid = lines
        .take_while(|l| !l.trim().is_empty())
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("x-squid-error")
                .then(|| v.trim().to_string())
        })
        .unwrap_or_default();
    format!("{code} {squid}")
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONFIG: &str = "domain_handlers:\n  github.com: { handler: git-relay }\n  ghe.example.com: { handler: git-relay, ssh_port: 2222 }\nrelay:\n  project:\n    name: p\n    repos:\n      - { name: o/r, mode: read-only }\n";

    /// What the gateway's Web UI answers to `/api/relay/config` for `config_yml`: the real
    /// answer's shape, made by the Web UI's own code.
    fn relay_config(config_yml: &str) -> String {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yml");
        std::fs::write(&path, config_yml).unwrap();
        crate::webui::relay_view::config_json_at(&path)
    }

    #[test]
    fn the_targets_come_from_the_gateways_own_report() {
        let t = relay_targets(&relay_config(CONFIG)).unwrap();
        assert_eq!(t.repo, "o/r");
        assert_eq!(t.api_port, 8420);
        assert_eq!(t.host_key, "/data/relay/host_key");
        assert_eq!(t.ssh_port, 22);
        // the first repository on another upstream: that upstream's port
        let other = CONFIG.replace(
            "    repos:\n      - { name: o/r, mode: read-only }\n",
            "    upstreams:\n      ghe.example.com:\n        repos:\n          - { name: c/i, mode: read-only }\n",
        );
        let t = relay_targets(&relay_config(&other)).unwrap();
        assert_eq!((t.ssh_port, t.repo.as_str()), (2222, "c/i"));
        // where the relay keeps its state and listens, as configured
        let moved = format!("{CONFIG}  state_dir: /srv/relay/\n  api_listen: 0.0.0.0:9420\n");
        let t = relay_targets(&relay_config(&moved)).unwrap();
        assert_eq!(
            (t.host_key.as_str(), t.api_port),
            ("/srv/relay/host_key", 9420)
        );
        let none = CONFIG.replace("    repos:\n      - { name: o/r, mode: read-only }\n", "");
        assert!(relay_targets(&relay_config(&none))
            .unwrap_err()
            .contains("no repository"));
        assert!(relay_targets("not json").is_err());
        assert!(relay_targets("{}").unwrap_err().contains("no git-relay"));
    }

    /// The shipped configurations as the gateway reports them: the relay fixture, a project
    /// with an upstream proxy and a key this version does not know; the sample (git-relay
    /// commented out) and one without a relay section are said as such.
    #[test]
    fn the_shipped_configs_give_targets() {
        let newer = format!(
            "{CONFIG}  some_future_key: 1\nproxy:\n  enabled: true\n  upstream_proxy: proxy.example.com:3128\n"
        );
        for (name, text) in [
            (
                "with relay",
                include_str!("../../tests/fixtures/config_with_relay.yml"),
            ),
            ("with a proxy and an unknown key", newer.as_str()),
        ] {
            let t = relay_targets(&relay_config(text)).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert!(plain_name(&t.repo), "{name}: {t:?}");
            assert!(t.ssh_port > 0 && t.api_port > 0, "{name}: {t:?}");
        }
        for text in [
            include_str!("../../../config/config.sample.yml"),
            include_str!("../../tests/fixtures/config_without_relay.yml"),
        ] {
            assert!(relay_targets(&relay_config(text))
                .unwrap_err()
                .contains("git-relay"));
        }
    }

    #[test]
    fn the_gateway_is_found_on_the_network_dev_shares() {
        let gw = "bridge 172.17.0.2\nproj_internal-net 172.18.0.2\nproj_other 172.19.0.2\n";
        assert_eq!(
            shared_network_ip(gw, "proj_internal-net 172.18.0.3\n").as_deref(),
            Some("172.18.0.2")
        );
        assert_eq!(
            shared_network_ip(gw, "proj_other 172.19.0.3\nproj_internal-net 172.18.0.3\n")
                .as_deref(),
            Some("172.18.0.2")
        );
        assert_eq!(
            shared_network_ip(gw, "proj_other 172.19.0.3\n").as_deref(),
            Some("172.19.0.2")
        );
        assert_eq!(shared_network_ip(gw, "elsewhere 10.0.0.3\n"), None);
        assert_eq!(
            shared_network_ip("net <no value>\n", "net 10.0.0.3\n"),
            None
        );
    }

    #[test]
    fn only_a_key_type_and_base64_make_the_known_hosts_line() {
        assert_eq!(
            known_hosts_line("ssh-ed25519 AAAAC3Nza+/= sekimore-relay host key\n").as_deref(),
            Some("sekimore-relay ssh-ed25519 AAAAC3Nza+/=")
        );
        for bad in [
            "",
            "ssh-ed25519",
            "* ssh-ed25519 AAAA",
            "ssh-ed25519 AA$(x)",
            "cert-authority ssh-ed25519 AAAA",
        ] {
            assert_eq!(known_hosts_line(bad), None, "{bad}");
        }
    }

    #[test]
    fn devs_paths_come_from_its_container_environment() {
        assert_eq!(
            dev_paths("PATH=/usr/bin\n"),
            (
                "/home/vscode/.ssh/sekimore/id_ed25519".to_string(),
                "/etc/sekimore-agent/env".to_string()
            )
        );
        assert_eq!(
            dev_paths("SEKIMORE_AGENT_USER=node\n").0,
            "/home/node/.ssh/sekimore/id_ed25519"
        );
        assert_eq!(
            dev_paths("SEKIMORE_AGENT_HOME=/work\nSEKIMORE_AGENT_ENV_FILE=/x/env\n"),
            (
                "/work/.ssh/sekimore/id_ed25519".to_string(),
                "/x/env".to_string()
            )
        );
        assert_eq!(dev_paths("SEKIMORE_KEY_DIR=/k\n").0, "/k/id_ed25519");
    }

    #[test]
    fn the_credentials_are_read_as_data_and_checked_for_shape() {
        let k = "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n";
        assert_eq!(private_key(Some(k.into()), "/k").unwrap(), k);
        assert!(private_key(None, "/k")
            .unwrap_err()
            .contains("no disposable key at /k"));
        assert!(private_key(Some(b"#!/bin/sh\n".to_vec()), "/k").is_err());
        let env = "SEKIMORE_ENDPOINT=http://127.0.0.1:1\nSEKIMORE_TOKEN=skm_abc\nSEKIMORE_TOKEN_EXPIRES=2026-12-04T10:00:00Z\nPATH=/x:$PATH\n";
        assert_eq!(
            token(Some(env.into()), "/e").unwrap(),
            Token {
                value: "skm_abc".into(),
                expires: Some("2026-12-04T10:00:00Z".into())
            }
        );
        assert!(token(Some(b"SEKIMORE_TOKEN=a b\n".to_vec()), "/e").is_err());
        assert!(token(Some(b"SEKIMORE_TOKEN=$(x)\n".to_vec()), "/e").is_err());
        assert!(token(Some(b"X=1\n".to_vec()), "/e")
            .unwrap_err()
            .contains("no SEKIMORE_TOKEN"));
        assert!(token(None, "/e").unwrap_err().contains("no env file at /e"));
    }

    #[test]
    fn a_probe_container_joins_devs_network_and_gets_nothing_else() {
        let p = Probe {
            image: "sha256:abc".into(),
            dev: "dev1".into(),
            gateway_ip: "172.18.0.2".into(),
            relay: Err("none".into()),
            key: Ok("-----BEGIN OPENSSH PRIVATE KEY-----\nSECRETKEY\n".into()),
            token: Ok(Token {
                value: "skm_secret".into(),
                expires: None,
            }),
        };
        // the credentials are not in what prints a Probe
        let shown = format!("{p:?}");
        assert!(
            !shown.contains("SECRETKEY") && !shown.contains("skm_secret"),
            "{shown}"
        );
        let a = run_args(
            &p,
            "n1",
            std::time::Duration::from_secs(60),
            &Run {
                script: "echo",
                args: &["x"],
                set: &[("SEKIMORE_REPO", "o/r")],
                ..Run::default()
            },
        );
        let s = a.join(" ");
        assert!(
            s.starts_with("--rm -i --name n1 --pull never --network container:dev1 "),
            "{s}"
        );
        assert!(
            s.contains("--read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges"),
            "{s}"
        );
        assert!(
            s.contains(" -e SEKIMORE_LANG=en -e SEKIMORE_REPO=o/r "),
            "{s}"
        );
        assert!(
            s.ends_with("--entrypoint /usr/bin/timeout sha256:abc -k 5 65 /bin/sh -c echo sh x"),
            "{s}"
        );
        for gone in [
            "--cap-add",
            "-v",
            "--volume",
            "--mount",
            "--privileged",
            "--pid",
        ] {
            assert!(!a.iter().any(|x| x == gone), "{gone}: {s}");
        }
        let a = run_args(
            &p,
            "n2",
            std::time::Duration::from_secs(1),
            &Run {
                script: "x",
                net_admin: true,
                ..Run::default()
            },
        );
        assert!(a.join(" ").contains("--cap-drop ALL --security-opt no-new-privileges -e HOME=/tmp -e SEKIMORE_LANG=en --cap-add NET_ADMIN"));
    }

    #[test]
    fn a_status_line_is_an_answer_whatever_openssl_exits_with() {
        let c = |code, stdout: &str| Captured {
            code,
            stdout: stdout.into(),
            stderr: String::new(),
        };
        assert_eq!(
            https_outcome(&c(1, "HTTP/1.1 200 OK\r\n\r\n")),
            (0, "200 ".to_string())
        );
        assert_eq!(https_outcome(&c(0, "")), (52, "000 ".to_string()));
        assert_eq!(https_outcome(&c(1, "")), (1, "000 ".to_string()));
        assert_eq!(https_outcome(&c(124, "garbage")), (124, "000 ".to_string()));
    }

    #[test]
    fn the_https_answer_reads_as_curl_wrote_it() {
        assert_eq!(
            https_answer("HTTP/1.1 200 OK\r\nServer: x\r\n\r\nbody X-Squid-Error: no\r\n"),
            "200 "
        );
        assert_eq!(
            https_answer("HTTP/1.1 503 Service Unavailable\r\nx-squid-error: ERR_SEKIMORE_STORE_LOCKED 0\r\n\r\n"),
            "503 ERR_SEKIMORE_STORE_LOCKED 0"
        );
        assert_eq!(https_answer(""), "000 ");
        assert_eq!(https_answer("garbage\r\n"), "000 ");
    }

    #[test]
    fn a_probe_docker_could_not_start_is_no_answer() {
        let c = |code| Captured {
            code,
            stdout: String::new(),
            stderr: "\nUnable to find image 'sha256:abc' locally\n".into(),
        };
        assert!(not_run(&c(125))
            .unwrap()
            .ends_with("did not run (exit 125): Unable to find image 'sha256:abc' locally"));
        assert!(not_run(&c(127)).is_some());
        assert!(not_run(&c(1)).is_none());
        assert!(not_run(&c(0)).is_none());
    }

    /// Runs `script` in a real shell with `args`, `input` on stdin, TMPDIR a scratch directory
    /// and PATH a directory of recording fakes: each prints its name and argv, and `ssh-keygen`
    /// writes a public key. Returns stdout and the scratch directory.
    fn in_shell(script: &str, args: &[&str], input: &str) -> (String, tempfile::TempDir) {
        use std::io::Write;
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        for tool in ["ssh", "sgw-agent", "openssl", "perl", "ip", "timeout"] {
            let body = match tool {
                "timeout" => "#!/bin/sh\nshift; exec \"$@\"\n".to_string(),
                // dns answers for two names: an address, and the server's own (a relayed name)
                "perl" => format!(
                    "#!/bin/sh\nshift 2\ncase \"$1 $3\" in \"dns ok.example\") echo \"addr 10.0.0.9\"; exit ;; \"dns relayed.example\") echo \"addr $2\"; exit ;; esac\necho \"{tool} $*\"\n"
                ),
                _ => format!(
                    "#!/bin/sh\necho \"{tool} $*\"\necho \"stdin: $(cat)\"\nenv | grep '^SEKIMORE_' | sort\n"
                ),
            };
            let p = bin.join(tool);
            std::fs::write(&p, body).unwrap();
            let mut perm = std::fs::metadata(&p).unwrap().permissions();
            std::os::unix::fs::PermissionsExt::set_mode(&mut perm, 0o755);
            std::fs::set_permissions(&p, perm).unwrap();
        }
        let p = bin.join("ssh-keygen");
        std::fs::write(&p, "#!/bin/sh\necho 'ssh-ed25519 AAAApub'\n").unwrap();
        let mut perm = std::fs::metadata(&p).unwrap().permissions();
        std::os::unix::fs::PermissionsExt::set_mode(&mut perm, 0o755);
        std::fs::set_permissions(&p, perm).unwrap();
        let mut child = std::process::Command::new("/bin/sh")
            .args(["-c", script, "sh"])
            .args(args)
            .env_clear()
            .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
            .env("TMPDIR", dir.path())
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        (String::from_utf8_lossy(&out.stdout).into_owned(), dir)
    }

    /// The git probe: the key from stdin into a file of its own, the gateway's host key as the
    /// only known host, ssh with no config file, no agent, the host's address and port, and
    /// git's own request for the repository with a flush after it.
    #[test]
    fn the_git_probe_asks_the_relay_as_git_would() {
        let key = "-----BEGIN OPENSSH PRIVATE KEY-----\nk\n-----END OPENSSH PRIVATE KEY-----\n";
        let (out, dir) = in_shell(
            GIT,
            &[
                "sekimore-relay ssh-ed25519 AAAA",
                "172.18.0.2",
                "2222",
                "o/r",
            ],
            key,
        );
        let d = dir.path().display();
        assert_eq!(
            out.lines().next().unwrap(),
            format!(
                "ssh -F none -o BatchMode=yes -o IdentitiesOnly=yes -o IdentityAgent=none \
                 -o IdentityFile={d}/k -o UserKnownHostsFile={d}/kh -o GlobalKnownHostsFile=/dev/null \
                 -o StrictHostKeyChecking=yes -o HostKeyAlias=sekimore-relay -o ConnectTimeout=10 \
                 -p 2222 git@172.18.0.2 git-upload-pack 'o/r.git'"
            )
        );
        assert!(out.contains("stdin: 0000"), "{out}");
        assert_eq!(std::fs::read_to_string(dir.path().join("k")).unwrap(), key);
        assert_eq!(
            std::fs::read_to_string(dir.path().join("kh")).unwrap(),
            "sekimore-relay ssh-ed25519 AAAA\n"
        );
    }

    /// The API probe: sgw-agent with the arguments given, the token from stdin's first line, the
    /// public half of the key after it for a renewal, an env file of its own; the private half
    /// is gone before it runs.
    #[test]
    fn the_agent_probe_runs_sgw_agent_with_a_key_and_env_file_of_its_own() {
        let (out, dir) = in_shell(
            AGENT,
            &["github", "pr", "list", "--limit", "1"],
            "skm_tok\nPRIVATE\n",
        );
        let d = dir.path().display();
        assert!(
            out.starts_with("sgw-agent github pr list --limit 1\nstdin: \n"),
            "{out}"
        );
        assert!(out.contains("SEKIMORE_TOKEN=skm_tok\n"), "{out}");
        assert!(
            out.contains(&format!("SEKIMORE_AGENT_ENV_FILE={d}/env\n")),
            "{out}"
        );
        assert!(
            out.contains(&format!("SEKIMORE_AGENT_KEY={d}/k.pub\n")),
            "{out}"
        );
        assert!(!dir.path().join("k").exists());
        assert_eq!(
            std::fs::read_to_string(dir.path().join("k.pub")).unwrap(),
            "ssh-ed25519 AAAApub\n"
        );
    }

    /// HTTPS to the relay: the name only in the SNI and the Host header, the address and port
    /// given; the response comes back as it was.
    #[test]
    fn the_https_probe_goes_to_the_address_given_with_the_name_in_the_sni() {
        let (out, _dir) = in_shell(HTTPS, &["172.18.0.2", "443", "api.github.com"], "");
        assert!(
            out.starts_with(
                "openssl s_client -quiet -connect 172.18.0.2:443 -servername api.github.com \
                 -verify_return_error -verify_hostname api.github.com\n"
            ),
            "{out}"
        );
        assert!(out.contains("Host: api.github.com"), "{out}");
    }

    /// The probes that call perl hand it the helper and their words; the route probe adds and
    /// removes its route around the reach.
    #[test]
    fn the_perl_probes_say_what_they_ask() {
        assert_eq!(
            in_shell(ICMP, &[PERL, "172.18.0.1"], "").0,
            "perl icmp 172.18.0.1\n"
        );
        assert_eq!(
            in_shell(HTTP, &[PERL, "172.18.0.2", "8080", "/api/config"], "").0,
            "perl http 172.18.0.2 8080 /api/config\n"
        );
        let (out, _) = in_shell(ROUTE, &[PERL, "172.18.0.1"], "");
        let lines: Vec<&str> = out.lines().filter(|l| !l.starts_with("stdin")).collect();
        assert_eq!(
            lines,
            [
                "ip route replace 1.1.1.1/32 via 172.18.0.1",
                "perl reach 1.1.1.1 80",
                "ip route del 1.1.1.1/32"
            ]
        );
        // TCP to the address the gateway's DNS gave; its own address is a relayed name; no
        // address is what the DNS step said
        let egress = |name: &str| in_shell(EGRESS, &[PERL, "172.18.0.2", name], "").0;
        assert_eq!(egress("ok.example"), "perl tcp 10.0.0.9 443\n");
        assert_eq!(egress("relayed.example"), "relayed\n");
        assert_eq!(
            egress("other.example"),
            "perl dns 172.18.0.2 other.example\n"
        );
        assert_eq!(
            in_shell(IN_GATEWAY_GET, &[PERL, "/api/config"], "").0,
            "perl http 127.0.0.1 8080 /api/config\n"
        );
    }

    /// [`PERL`] run by the real perl (skipped without one), against servers on loopback.
    fn perl(args: &[&str]) -> Option<String> {
        let out = std::process::Command::new("perl")
            .arg("-e")
            .arg(PERL)
            .args(args)
            .output()
            .ok()?;
        Some(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    #[test]
    fn the_perl_helper_speaks_http_and_reads_only_an_http_answer() {
        use std::io::{Read, Write};
        if perl(&["none"]).is_none() {
            eprintln!("skipping: no perl");
            return;
        }
        let serve = |answer: &'static [u8]| {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = l.local_addr().unwrap().port().to_string();
            std::thread::spawn(move || {
                let (mut c, _) = l.accept().unwrap();
                let mut buf = [0u8; 1024];
                let _ = c.read(&mut buf);
                let _ = c.write_all(answer);
            });
            port
        };
        let port = serve(b"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n{\"a\":1}");
        assert_eq!(
            perl(&["http", "127.0.0.1", &port, "/api/config"]).unwrap(),
            "{\"a\":1}"
        );
        let port = serve(b"HTTP/1.1 301 Moved\r\n\r\n");
        assert_eq!(perl(&["reach", "127.0.0.1", &port]).unwrap(), "reached\n");
        let port = serve(b"SSH-2.0-x\r\n");
        assert_eq!(perl(&["reach", "127.0.0.1", &port]).unwrap(), "blocked\n");
        assert_eq!(perl(&["http", "127.0.0.1", &port, "/"]).unwrap(), "");
        // nothing listening
        let port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port().to_string()
        };
        assert_eq!(perl(&["reach", "127.0.0.1", &port]).unwrap(), "blocked\n");
        assert_eq!(perl(&["tcp", "127.0.0.1", &port]).unwrap(), "blocked\n");
        let port = serve(b"");
        assert_eq!(perl(&["tcp", "127.0.0.1", &port]).unwrap(), "reached\n");
    }

    /// The DNS question goes to the server given, and the first A record after a CNAME is the
    /// answer; a server that says nothing is said as such.
    #[test]
    fn the_perl_helper_asks_the_dns_server_it_is_given() {
        if perl(&["none"]).is_none() {
            eprintln!("skipping: no perl");
            return;
        }
        let u = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = u.local_addr().unwrap().port().to_string();
        std::thread::spawn(move || {
            let mut q = [0u8; 512];
            let (n, from) = u.recv_from(&mut q).unwrap();
            let mut r = q[..n].to_vec();
            r[2] = 0x81;
            r[3] = 0x80;
            r[7] = 2; // two answers
            r.extend_from_slice(&[
                0xc0, 0x0c, 0, 5, 0, 1, 0, 0, 0, 60, 0, 5, 3, b'f', b'o', b'o', 0,
            ]);
            r.extend_from_slice(&[
                3, b'f', b'o', b'o', 0, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34,
            ]);
            u.send_to(&r, from).unwrap();
        });
        assert_eq!(
            perl(&["dns", "127.0.0.1", "example.com", &port]).unwrap(),
            "addr 93.184.216.34\n"
        );
        let quiet = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = quiet.local_addr().unwrap().port().to_string();
        assert!(perl(&["dns", "127.0.0.1", "example.com", &port])
            .unwrap()
            .starts_with("nodns no answer"));
    }

    #[test]
    fn only_a_pkt_line_with_something_in_it_is_a_ref_advertisement() {
        assert!(ref_advertisement("000dabc HEAD\n0000"));
        for no in [
            "",
            "0000",
            "0004",
            "00",
            "zzzzabc",
            "003fabc HEAD\n",
            "HTTP/1.1 200",
        ] {
            assert!(!ref_advertisement(no), "{no:?}");
        }
    }

    #[test]
    fn plain_names_only() {
        for ok in ["github.com", "o/r", "Org/re_po.js"] {
            assert!(plain_name(ok), "{ok}");
        }
        for bad in ["", "-oProxyCommand=x", "o/r'", "a b", "a;b", "$(x)"] {
            assert!(!plain_name(bad), "{bad}");
        }
    }
}
