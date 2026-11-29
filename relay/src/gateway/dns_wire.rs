//! The DNS messages as the Python server reads and writes them (`dnslib` in `src/dns_server.py`):
//! the query it accepts, the name and type it reads from it, and the bytes of the reply.
//!
//! Reading: the names — the part of a query a hostile client shapes most, with its compression
//! pointers — are decoded by `hickory-proto`; the fixed-size fields around them are read with its
//! decoder too. What is accepted follows `DNSRecord.parse`: every question and every record the
//! header counts must be there, each label must be UTF-8, an OPT record's options must fit, any
//! other record must have rdata. Bytes after the last record are ignored. The reply is built from
//! the first question (or, when there is none, a question for the root, type A, class IN, which is
//! what `DNSRecord.q` falls back to).
//!
//! Where hickory is stricter than dnslib, the query is refused here and the Python server would
//! have read it: a label longer than 63 bytes (length bytes 0x40–0xBF), a name longer than 255
//! bytes on the wire, and a compression pointer into the name it is part of. Python went on to
//! decide, write a row, and then failed to encode the reply, so the client gets no answer either
//! way; the row is the difference (the 0.3.0 plan's ledger). Rdata other than OPT is not parsed
//! (dnslib parses twenty types and fails the query when one does not parse); a client never sends
//! records but OPT in a query.
//!
//! Writing: `request.reply()` and `reply.pack()`. The header copies the query's flags word —
//! opcode, TC, RD, Z, AD, CD and the rcode bits included — and sets QR, AA and RA; NXDOMAIN
//! replaces the rcode. The question is the query's, its labels as they were (case kept), not
//! compressed; each answer's name is a pointer to it.

use std::net::{Ipv4Addr, Ipv6Addr};

use hickory_proto::rr::Name;
use hickory_proto::serialize::binary::{BinDecodable, BinDecoder};

/// The query, as far as the server reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub id: u16,
    /// The second word of the header: QR, opcode, AA, TC, RD, RA, Z, AD, CD, rcode
    pub flags: u16,
    pub question: Question,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    /// The labels of the name, as sent
    pub labels: Vec<Vec<u8>>,
    pub qtype: u16,
    pub qclass: u16,
}

/// A query that cannot be read, or a reply that cannot be written (dnslib raises).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireError(pub String);

impl std::fmt::Display for WireError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<hickory_proto::serialize::binary::DecodeError> for WireError {
    fn from(e: hickory_proto::serialize::binary::DecodeError) -> WireError {
        WireError(format!("Error unpacking DNSRecord: {e}"))
    }
}

const OPT: u16 = 41;

/// `DNSRecord.parse(data)`, reduced to what the server uses.
pub fn parse(data: &[u8]) -> Result<Request, WireError> {
    let mut d = BinDecoder::new(data);
    let id = d.read_u16()?.unverified();
    let flags = d.read_u16()?.unverified();
    let counts = [
        d.read_u16()?.unverified(),
        d.read_u16()?.unverified(),
        d.read_u16()?.unverified(),
        d.read_u16()?.unverified(),
    ];
    let mut first = None;
    for _ in 0..counts[0] {
        let labels = read_name(&mut d)?;
        let qtype = d.read_u16()?.unverified();
        let qclass = d.read_u16()?.unverified();
        first.get_or_insert(Question {
            labels,
            qtype,
            qclass,
        });
    }
    let records = u32::from(counts[1]) + u32::from(counts[2]) + u32::from(counts[3]);
    for _ in 0..records {
        read_name(&mut d)?;
        let rtype = d.read_u16()?.unverified();
        let _class = d.read_u16()?.unverified();
        let _ttl = d.read_u32()?.unverified();
        let rdlength = usize::from(d.read_u16()?.unverified());
        let rdata = d.read_slice(rdlength)?.unverified();
        if rtype == OPT {
            // `while option_buffer.remaining() > 4`: code, length, then that many bytes
            let mut rest = rdata;
            while rest.len() > 4 {
                let len = match rest {
                    [_, _, hi, lo, ..] => usize::from(u16::from_be_bytes([*hi, *lo])),
                    _ => 0,
                };
                rest = rest.get(4 + len..).ok_or_else(|| {
                    WireError("Error unpacking RR: an EDNS option overruns".into())
                })?;
            }
        } else if rdlength == 0 {
            return Err(WireError("Error: Empty RR".into()));
        }
    }
    Ok(Request {
        id,
        flags,
        question: first.unwrap_or(Question {
            labels: Vec::new(),
            qtype: 1,
            qclass: 1,
        }),
    })
}

/// A name's labels; each must be UTF-8 (`decode_name` refuses a label that is not).
fn read_name(d: &mut BinDecoder<'_>) -> Result<Vec<Vec<u8>>, WireError> {
    let name = Name::read(d)?;
    name.iter()
        .map(|l| {
            std::str::from_utf8(l)
                .map(|_| l.to_vec())
                .map_err(|_| WireError(format!("Invalid label <{}>", l.escape_ascii())))
        })
        .collect()
}

/// `str(request.q.qname).rstrip(".")`: the labels joined with `.`, every byte outside the
/// printable ASCII range (33–126) written `\DDD`, and every trailing `.` removed — including a
/// `.` that ends the last label's own bytes. A `.` inside a label is printable and stays as it is.
pub fn name_text(labels: &[Vec<u8>]) -> String {
    let mut s = String::new();
    for (i, label) in labels.iter().enumerate() {
        if i > 0 {
            s.push('.');
        }
        for &b in label {
            if (33..=126).contains(&b) {
                s.push(char::from(b));
            } else {
                s.push_str(&format!("\\{b:03}"));
            }
        }
    }
    s.trim_end_matches('.').to_string()
}

/// `QTYPE[qtype]`: dnslib's name for a type, or `TYPE<n>`.
pub fn qtype_name(qtype: u16) -> String {
    let known = match qtype {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        10 => "NULL",
        12 => "PTR",
        13 => "HINFO",
        15 => "MX",
        16 => "TXT",
        17 => "RP",
        18 => "AFSDB",
        24 => "SIG",
        25 => "KEY",
        28 => "AAAA",
        29 => "LOC",
        33 => "SRV",
        35 => "NAPTR",
        36 => "KX",
        37 => "CERT",
        38 => "A6",
        39 => "DNAME",
        41 => "OPT",
        42 => "APL",
        43 => "DS",
        44 => "SSHFP",
        45 => "IPSECKEY",
        46 => "RRSIG",
        47 => "NSEC",
        48 => "DNSKEY",
        49 => "DHCID",
        50 => "NSEC3",
        51 => "NSEC3PARAM",
        52 => "TLSA",
        // dnslib's table has HIP under both numbers
        53 | 55 => "HIP",
        59 => "CDS",
        60 => "CDNSKEY",
        61 => "OPENPGPKEY",
        62 => "CSYNC",
        63 => "ZONEMD",
        64 => "SVCB",
        65 => "HTTPS",
        99 => "SPF",
        108 => "EUI48",
        109 => "EUI64",
        249 => "TKEY",
        250 => "TSIG",
        251 => "IXFR",
        252 => "AXFR",
        255 => "ANY",
        256 => "URI",
        257 => "CAA",
        32768 => "TA",
        32769 => "DLV",
        n => return format!("TYPE{n}"),
    };
    known.to_string()
}

/// One answer record's data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rdata {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Answer {
    pub ttl: u32,
    pub rdata: Rdata,
}

impl Answer {
    /// `RR(…, rdata=A(ip))` / `AAAA(ip)` from an address as the resolver wrote it. dnslib reads
    /// an IPv6 address itself and cannot read a dotted tail (`::ffff:1.2.3.4`) or a scope id
    /// (`fe80::1%eth0`): the query then fails, and so it does here.
    pub fn from_text(aaaa: bool, ip: &str, ttl: u32) -> Result<Answer, WireError> {
        let bad = || WireError(format!("invalid address for an answer: {ip}"));
        let rdata = if aaaa {
            if ip.contains('.') || ip.contains('%') {
                return Err(bad());
            }
            Rdata::Aaaa(ip.parse().map_err(|_| bad())?)
        } else {
            Rdata::A(ip.parse().map_err(|_| bad())?)
        };
        Ok(Answer { ttl, rdata })
    }
}

pub const NXDOMAIN: u16 = 3;

/// `request.reply()` with `answers` added and, when given, the rcode set; then `pack()`.
pub fn reply(req: &Request, rcode: Option<u16>, answers: &[Answer]) -> Result<Vec<u8>, WireError> {
    let labels = &req.question.labels;
    // DNSBuffer.encode_name
    let joined = labels.iter().map(Vec::len).sum::<usize>() + labels.len().saturating_sub(1);
    if joined > 253 {
        return Err(WireError("Domain label too long".into()));
    }
    if labels.iter().any(|l| l.len() > 63) {
        return Err(WireError("Label component too long".into()));
    }
    let mut flags = req.flags | 0x8000 | 0x0400 | 0x0080;
    if let Some(rc) = rcode {
        flags = (flags & !0x000F) | (rc & 0x000F);
    }
    let count = u16::try_from(answers.len()).map_err(|_| WireError("too many answers".into()))?;
    let mut out = Vec::with_capacity(512);
    for word in [req.id, flags, 1, count, 0, 0] {
        out.extend_from_slice(&word.to_be_bytes());
    }
    for label in labels {
        // at most 63, checked above
        out.push(label.len() as u8);
        out.extend_from_slice(label);
    }
    out.push(0);
    out.extend_from_slice(&req.question.qtype.to_be_bytes());
    out.extend_from_slice(&req.question.qclass.to_be_bytes());
    for a in answers {
        if labels.is_empty() {
            out.push(0);
        } else {
            // the question's name, at offset 12
            out.extend_from_slice(&[0xC0, 0x0C]);
        }
        let (rtype, data): (u16, Vec<u8>) = match a.rdata {
            Rdata::A(ip) => (1, ip.octets().to_vec()),
            Rdata::Aaaa(ip) => (28, ip.octets().to_vec()),
        };
        out.extend_from_slice(&rtype.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&a.ttl.to_be_bytes());
        out.extend_from_slice(&(data.len() as u16).to_be_bytes());
        out.extend_from_slice(&data);
    }
    Ok(out)
}

/// `inet_ntop(AF_INET6, …)` as glibc writes it, which is what Python's `getaddrinfo` hands the
/// DNS server: the first longest run of two or more zero groups as `::`, and the last 32 bits
/// dotted for `::ffff:a.b.c.d` and for `::a.b.c.d` (unless the run reaches into them).
pub fn inet_ntop6(addr: Ipv6Addr) -> String {
    let w = addr.segments();
    let (mut best, mut cur): ((usize, usize), Option<(usize, usize)>) = ((0, 0), None);
    for (i, &g) in w.iter().enumerate() {
        if g == 0 {
            let c = cur.get_or_insert((i, 0));
            c.1 += 1;
            if c.1 > best.1 {
                best = *c;
            }
        } else {
            cur = None;
        }
    }
    let run = (best.1 >= 2).then_some(best);
    let dotted_tail = run.is_some_and(|(base, len)| {
        base == 0 && (len == 6 || (len == 5 && w.get(5) == Some(&0xffff)))
    });
    let mut s = String::new();
    let mut i = 0;
    while let Some(group) = w.get(i) {
        if let Some((base, len)) = run {
            if i == base {
                s.push(':');
                i += len;
                if i == 8 {
                    s.push(':');
                }
                continue;
            }
        }
        if i != 0 {
            s.push(':');
        }
        if i == 6 && dotted_tail {
            let [.., a, b, c, d] = addr.octets();
            s.push_str(&format!("{a}.{b}.{c}.{d}"));
            break;
        }
        s.push_str(&format!("{group:x}"));
        i += 1;
    }
    s
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    fn header(id: u16, flags: u16, counts: [u16; 4]) -> Vec<u8> {
        let mut v = Vec::new();
        for w in [id, flags, counts[0], counts[1], counts[2], counts[3]] {
            v.extend_from_slice(&w.to_be_bytes());
        }
        v
    }

    fn name(labels: &[&[u8]]) -> Vec<u8> {
        let mut v = Vec::new();
        for l in labels {
            v.push(l.len() as u8);
            v.extend_from_slice(l);
        }
        v.push(0);
        v
    }

    fn query(flags: u16, labels: &[&[u8]], qtype: u16) -> Vec<u8> {
        let mut q = header(0x1234, flags, [1, 0, 0, 0]);
        q.extend(name(labels));
        q.extend_from_slice(&qtype.to_be_bytes());
        q.extend_from_slice(&1u16.to_be_bytes());
        q
    }

    /// What dnslib 0.9.26 answered for these, byte for byte (`relay/tests/equivalence/` checks
    /// the rest against the live Python server)
    #[test]
    fn replies_match_dnslib() {
        // every flag of the query is kept, QR set
        let r = parse(&query(0x7fff, &[b"Ex", b"com"], 1)).unwrap();
        assert_eq!(
            hex::encode(reply(&r, None, &[]).unwrap()),
            "1234ffff000100000000000002457803636f6d0000010001"
        );
        // no question: the root, A, IN
        let r = parse(&header(1, 0x0100, [0, 0, 0, 0])).unwrap();
        assert_eq!(name_text(&r.question.labels), "");
        assert_eq!(
            hex::encode(reply(&r, None, &[]).unwrap()),
            "0001858000010000000000000000010001"
        );
        // NXDOMAIN, and two answers pointing at the question
        let r = parse(&query(0x0100, &[b"a", b"example"], 1)).unwrap();
        let nx = reply(&r, Some(NXDOMAIN), &[]).unwrap();
        assert_eq!(&nx[2..4], &[0x85, 0x83]);
        let answers = [
            Answer::from_text(false, "192.0.2.1", 300).unwrap(),
            Answer::from_text(false, "192.0.2.2", 300).unwrap(),
        ];
        let out = reply(&r, None, &answers).unwrap();
        assert_eq!(
            hex::encode(&out[27..]),
            "c00c000100010000012c0004c0000201c00c000100010000012c0004c0000202"
        );
    }

    #[test]
    fn names_read_as_dnslib_writes_them() {
        let r = parse(&query(0x0100, &[b"a.b", b"x y", "é".as_bytes()], 28)).unwrap();
        assert_eq!(name_text(&r.question.labels), "a.b.x\\032y.\\195\\169");
        assert_eq!(qtype_name(r.question.qtype), "AAAA");
        assert_eq!(qtype_name(999), "TYPE999");
        assert_eq!(qtype_name(55), "HIP");
        // trailing dots, even inside the last label, go
        assert_eq!(name_text(&[b"x".to_vec(), b"a..".to_vec()]), "x.a");
        // a label that is not UTF-8 is refused
        assert!(parse(&query(0x0100, &[b"\xff"], 1)).is_err());
    }

    #[test]
    fn what_is_refused() {
        // short header, missing question, missing type
        assert!(parse(&[0; 11]).is_err());
        assert!(parse(&header(1, 0, [1, 0, 0, 0])).is_err());
        let mut q = header(1, 0, [1, 0, 0, 0]);
        q.extend(name(&[b"x"]));
        q.push(0);
        assert!(parse(&q).is_err());
        // a second question must be there too, and is not answered
        let mut two = query(0x0100, &[b"x"], 1);
        two[5] = 2;
        assert!(parse(&two).is_err());
        two.extend(name(&[b"y"]));
        two.extend_from_slice(&[0, 28, 0, 1]);
        assert_eq!(parse(&two).unwrap().question.labels, [b"x".to_vec()]);
        // a record with no rdata, and an OPT whose option overruns
        let mut empty = query(0x0100, &[b"x"], 1);
        empty[11] = 1;
        empty.extend(name(&[]));
        empty.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 0, 0, 0]);
        assert!(parse(&empty).is_err());
        let mut opt = query(0x0100, &[b"x"], 1);
        opt[11] = 1;
        opt.extend(name(&[]));
        opt.extend_from_slice(&[0, 41, 4, 0, 0, 0, 0, 0, 0, 6, 0, 10, 0, 9, 1, 2]);
        assert!(parse(&opt).is_err());
        // four bytes left over are not read as an option (`remaining() > 4`)
        let mut ok = query(0x0100, &[b"x"], 1);
        ok[11] = 1;
        ok.extend(name(&[]));
        ok.extend_from_slice(&[0, 41, 4, 0, 0, 0, 0, 0, 0, 4, 0, 10, 0, 9]);
        assert!(parse(&ok).is_ok());
        // trailing bytes are ignored
        let mut trailing = query(0x0100, &[b"x"], 1);
        trailing.extend_from_slice(b"junk");
        assert!(parse(&trailing).is_ok());
    }

    #[test]
    fn an_answer_dnslib_cannot_write_fails() {
        assert!(Answer::from_text(true, "::ffff:1.2.3.4", 300).is_err());
        assert!(Answer::from_text(true, "fe80::1%eth0", 300).is_err());
        assert!(Answer::from_text(true, "2001:db8::1", 300).is_ok());
        assert!(Answer::from_text(false, "2001:db8::1", 300).is_err());
    }

    #[test]
    fn ipv6_text_is_glibcs() {
        for (a, s) in [
            ("::", "::"),
            ("::1", "::1"),
            ("2001:db8::1", "2001:db8::1"),
            ("2001:db8:0:1:0:0:0:1", "2001:db8:0:1::1"),
            ("2001:0:0:1:0:0:0:1", "2001:0:0:1::1"),
            ("1:0:2:3:4:5:6:7", "1:0:2:3:4:5:6:7"),
            ("::ffff:1.2.3.4", "::ffff:1.2.3.4"),
            ("::1.2.3.4", "::1.2.3.4"),
            ("::0.0.1.2", "::102"),
            ("fe80::", "fe80::"),
            ("1::", "1::"),
        ] {
            assert_eq!(inet_ntop6(a.parse().unwrap()), s, "{a}");
        }
    }
}
