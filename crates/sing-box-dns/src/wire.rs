use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::IpNet;
use rand::Rng;

pub const RCODE_NOERROR: u8 = 0;
pub const RCODE_FORMERR: u8 = 1;
pub const RCODE_SERVFAIL: u8 = 2;
pub const RCODE_NXDOMAIN: u8 = 3;
pub const RCODE_NOTIMP: u8 = 4;
pub const RCODE_REFUSED: u8 = 5;

pub const QTYPE_A: u16 = 1;
pub const QTYPE_CNAME: u16 = 5;
pub const QTYPE_SOA: u16 = 6;
pub const QTYPE_PTR: u16 = 12;
pub const QTYPE_TXT: u16 = 16;
pub const QTYPE_AAAA: u16 = 28;
pub const QTYPE_OPT: u16 = 41;
pub const QTYPE_HTTPS: u16 = 65;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DnsQuestion {
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsRdata {
    A(Ipv4Addr),
    AAAA(Ipv6Addr),
    Cname(String),
    Raw(Vec<u8>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsRecord {
    pub name: String,
    pub rtype: u16,
    pub rclass: u16,
    pub ttl: u32,
    pub rdata: DnsRdata,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsMessage {
    pub id: u16,
    pub is_response: bool,
    pub opcode: u8,
    pub authoritative: bool,
    pub truncated: bool,
    pub recursion_desired: bool,
    pub recursion_available: bool,
    pub checking_disabled: bool,
    pub rcode: u8,
    pub questions: Vec<DnsQuestion>,
    pub answers: Vec<DnsRecord>,
    pub authorities: Vec<DnsRecord>,
    pub additionals: Vec<DnsRecord>,
}

impl DnsMessage {
    pub fn new_query(domain: &str, qtype: u16) -> Self {
        let id: u16 = rand::thread_rng().r#gen();
        Self {
            id,
            is_response: false,
            opcode: 0,
            authoritative: false,
            truncated: false,
            recursion_desired: true,
            recursion_available: false,
            checking_disabled: false,
            rcode: RCODE_NOERROR,
            questions: vec![DnsQuestion {
                name: normalize_fqdn(domain),
                qtype,
                qclass: 1,
            }],
            answers: Vec::new(),
            authorities: Vec::new(),
            additionals: Vec::new(),
        }
    }

    pub fn answer_ips(&self) -> Vec<IpAddr> {
        let mut out = Vec::new();
        for rec in &self.answers {
            match rec.rdata {
                DnsRdata::A(v4) => out.push(IpAddr::V4(v4)),
                DnsRdata::AAAA(v6) => out.push(IpAddr::V6(v6)),
                _ => {}
            }
        }
        out
    }

    pub fn min_ttl(&self, default_ttl: u32) -> u32 {
        self.answers
            .iter()
            .filter(|r| r.rtype != QTYPE_OPT)
            .map(|r| r.ttl)
            .min()
            .unwrap_or(default_ttl)
    }

    /// Matches Hiddify `hasAnswer`: an `A` or `AAAA` query requires at least one `A`/`AAAA` record
    /// (a lonely `CNAME` after `ignore_ranges` filtering does NOT count as an accepted answer!).
    pub fn has_usable_answer(&self) -> bool {
        if self.answers.is_empty() {
            return false;
        }
        if let Some(q) = self.questions.first() {
            if q.qtype == QTYPE_A || q.qtype == QTYPE_AAAA {
                return self
                    .answers
                    .iter()
                    .any(|r| matches!(r.rdata, DnsRdata::A(_) | DnsRdata::AAAA(_)));
            }
        }
        true
    }

    /// Drops `A` / `AAAA` answers inside `ignore_ranges`, returning `(filtered_msg, any_removed)`.
    pub fn filter_ignored_ranges(&self, ignore_ranges: &[IpNet]) -> (Self, bool) {
        if ignore_ranges.is_empty() || self.answers.is_empty() {
            return (self.clone(), false);
        }
        let mut kept = Vec::with_capacity(self.answers.len());
        let mut removed = false;
        for rec in &self.answers {
            let ignored = match rec.rdata {
                DnsRdata::A(v4) => ignore_ranges.iter().any(|p| p.contains(&IpAddr::V4(v4))),
                DnsRdata::AAAA(v6) => ignore_ranges.iter().any(|p| p.contains(&IpAddr::V6(v6))),
                _ => false,
            };
            if ignored {
                removed = true;
            } else {
                kept.push(rec.clone());
            }
        }
        if !removed {
            return (self.clone(), false);
        }
        let mut copy = self.clone();
        copy.answers = kept;
        (copy, true)
    }

    pub fn rewrite_ttl(&mut self, ttl: u32) {
        for rec in &mut self.answers {
            if rec.rtype != QTYPE_OPT {
                rec.ttl = ttl;
            }
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128);
        out.extend_from_slice(&self.id.to_be_bytes());
        let mut flags1 = (self.opcode & 0x0f) << 3;
        if self.is_response {
            flags1 |= 0x80;
        }
        if self.authoritative {
            flags1 |= 0x04;
        }
        if self.truncated {
            flags1 |= 0x02;
        }
        if self.recursion_desired {
            flags1 |= 0x01;
        }
        let mut flags2 = self.rcode & 0x0f;
        if self.recursion_available {
            flags2 |= 0x80;
        }
        if self.checking_disabled {
            flags2 |= 0x10;
        }
        out.push(flags1);
        out.push(flags2);
        out.extend_from_slice(&(self.questions.len() as u16).to_be_bytes());
        out.extend_from_slice(&(self.answers.len() as u16).to_be_bytes());
        out.extend_from_slice(&(self.authorities.len() as u16).to_be_bytes());
        out.extend_from_slice(&(self.additionals.len() as u16).to_be_bytes());

        for q in &self.questions {
            encode_name(&q.name, &mut out);
            out.extend_from_slice(&q.qtype.to_be_bytes());
            out.extend_from_slice(&q.qclass.to_be_bytes());
        }
        for rec in self
            .answers
            .iter()
            .chain(self.authorities.iter())
            .chain(self.additionals.iter())
        {
            encode_record(rec, &mut out);
        }
        out
    }

    pub fn decode(wire: &[u8]) -> io::Result<Self> {
        if wire.len() < 12 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "DNS message shorter than 12 bytes",
            ));
        }
        let id = u16::from_be_bytes([wire[0], wire[1]]);
        let f1 = wire[2];
        let f2 = wire[3];
        let qd = u16::from_be_bytes([wire[4], wire[5]]) as usize;
        let an = u16::from_be_bytes([wire[6], wire[7]]) as usize;
        let ns = u16::from_be_bytes([wire[8], wire[9]]) as usize;
        let ar = u16::from_be_bytes([wire[10], wire[11]]) as usize;

        let mut pos = 12usize;
        let mut questions = Vec::with_capacity(qd.min(16));
        for _ in 0..qd {
            let (name, next) = decode_name(wire, pos)?;
            if next + 4 > wire.len() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated DNS question",
                ));
            }
            let qtype = u16::from_be_bytes([wire[next], wire[next + 1]]);
            let qclass = u16::from_be_bytes([wire[next + 2], wire[next + 3]]);
            pos = next + 4;
            questions.push(DnsQuestion {
                name,
                qtype,
                qclass,
            });
        }

        let mut answers = Vec::with_capacity(an.min(64));
        for _ in 0..an {
            let (rec, next) = decode_record(wire, pos)?;
            pos = next;
            answers.push(rec);
        }
        let mut authorities = Vec::with_capacity(ns.min(32));
        for _ in 0..ns {
            let (rec, next) = decode_record(wire, pos)?;
            pos = next;
            authorities.push(rec);
        }
        let mut additionals = Vec::with_capacity(ar.min(32));
        for _ in 0..ar {
            let (rec, next) = decode_record(wire, pos)?;
            pos = next;
            additionals.push(rec);
        }

        Ok(Self {
            id,
            is_response: (f1 & 0x80) != 0,
            opcode: (f1 >> 3) & 0x0f,
            authoritative: (f1 & 0x04) != 0,
            truncated: (f1 & 0x02) != 0,
            recursion_desired: (f1 & 0x01) != 0,
            recursion_available: (f2 & 0x80) != 0,
            checking_disabled: (f2 & 0x10) != 0,
            rcode: f2 & 0x0f,
            questions,
            answers,
            authorities,
            additionals,
        })
    }
}

pub fn normalize_fqdn(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

pub fn set_wire_txid(wire: &mut [u8], id: u16) {
    if wire.len() >= 2 {
        let b = id.to_be_bytes();
        wire[0] = b[0];
        wire[1] = b[1];
    }
}

pub fn build_fixed_response(query: &DnsMessage, ips: &[IpAddr], ttl: u32) -> DnsMessage {
    let q = query.questions.first().cloned();
    let mut answers = Vec::new();
    if let Some(ref question) = q {
        for &ip in ips {
            match (question.qtype, ip) {
                (QTYPE_A, IpAddr::V4(v4)) => answers.push(DnsRecord {
                    name: question.name.clone(),
                    rtype: QTYPE_A,
                    rclass: 1,
                    ttl,
                    rdata: DnsRdata::A(v4),
                }),
                (QTYPE_AAAA, IpAddr::V6(v6)) => answers.push(DnsRecord {
                    name: question.name.clone(),
                    rtype: QTYPE_AAAA,
                    rclass: 1,
                    ttl,
                    rdata: DnsRdata::AAAA(v6),
                }),
                _ => {}
            }
        }
    }
    DnsMessage {
        id: query.id,
        is_response: true,
        opcode: query.opcode,
        authoritative: false,
        truncated: false,
        recursion_desired: query.recursion_desired,
        recursion_available: true,
        checking_disabled: query.checking_disabled,
        rcode: RCODE_NOERROR,
        questions: query.questions.clone(),
        answers,
        authorities: Vec::new(),
        additionals: Vec::new(),
    }
}

pub fn build_rcode_response(query: &DnsMessage, rcode: u8) -> DnsMessage {
    DnsMessage {
        id: query.id,
        is_response: true,
        opcode: query.opcode,
        authoritative: false,
        truncated: false,
        recursion_desired: query.recursion_desired,
        recursion_available: true,
        checking_disabled: query.checking_disabled,
        rcode,
        questions: query.questions.clone(),
        answers: Vec::new(),
        authorities: Vec::new(),
        additionals: Vec::new(),
    }
}

/// Appends or updates an EDNS0 OPT record carrying RFC 7871 Client Subnet (`option-code = 8`).
pub fn inject_edns0_client_subnet(msg: &mut DnsMessage, subnet: IpNet) {
    msg.additionals.retain(|r| r.rtype != QTYPE_OPT);
    let (family, addr_bytes): (u16, Vec<u8>) = match subnet.network() {
        IpAddr::V4(v4) => (1, v4.octets().to_vec()),
        IpAddr::V6(v6) => (2, v6.octets().to_vec()),
    };
    let prefix_len = subnet.prefix_len();
    let addr_octets = usize::from(prefix_len).div_ceil(8).min(addr_bytes.len());
    let opt_len = (4 + addr_octets) as u16;
    let mut rdata = Vec::with_capacity(4 + usize::from(opt_len));
    rdata.extend_from_slice(&8u16.to_be_bytes()); // ECS option code 8
    rdata.extend_from_slice(&opt_len.to_be_bytes());
    rdata.extend_from_slice(&family.to_be_bytes());
    rdata.push(prefix_len);
    rdata.push(0); // scope prefix-length = 0
    rdata.extend_from_slice(&addr_bytes[..addr_octets]);

    msg.additionals.push(DnsRecord {
        name: String::new(),
        rtype: QTYPE_OPT,
        rclass: 4096, // UDP payload size
        ttl: 0,
        rdata: DnsRdata::Raw(rdata),
    });
}

fn encode_name(name: &str, out: &mut Vec<u8>) {
    let trimmed = name.trim_matches('.');
    if trimmed.is_empty() {
        out.push(0);
        return;
    }
    for label in trimmed.split('.') {
        let b = label.as_bytes();
        let len = b.len().min(63);
        out.push(len as u8);
        out.extend_from_slice(&b[..len]);
    }
    out.push(0);
}

fn encode_record(rec: &DnsRecord, out: &mut Vec<u8>) {
    encode_name(&rec.name, out);
    out.extend_from_slice(&rec.rtype.to_be_bytes());
    out.extend_from_slice(&rec.rclass.to_be_bytes());
    out.extend_from_slice(&rec.ttl.to_be_bytes());
    match &rec.rdata {
        DnsRdata::A(v4) => {
            out.extend_from_slice(&4u16.to_be_bytes());
            out.extend_from_slice(&v4.octets());
        }
        DnsRdata::AAAA(v6) => {
            out.extend_from_slice(&16u16.to_be_bytes());
            out.extend_from_slice(&v6.octets());
        }
        DnsRdata::Cname(target) => {
            let mut cname_buf = Vec::new();
            encode_name(target, &mut cname_buf);
            out.extend_from_slice(&(cname_buf.len() as u16).to_be_bytes());
            out.extend_from_slice(&cname_buf);
        }
        DnsRdata::Raw(raw) => {
            out.extend_from_slice(&(raw.len() as u16).to_be_bytes());
            out.extend_from_slice(raw);
        }
    }
}

fn decode_name(wire: &[u8], start: usize) -> io::Result<(String, usize)> {
    let mut labels = Vec::new();
    let mut pos = start;
    let mut next_after_jump: Option<usize> = None;
    let mut jumps = 0usize;

    loop {
        if pos >= wire.len() || jumps > 64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed DNS domain name",
            ));
        }
        let len = wire[pos];
        if len == 0 {
            let end = next_after_jump.unwrap_or(pos + 1);
            return Ok((labels.join(".").to_ascii_lowercase(), end));
        }
        if (len & 0xc0) == 0xc0 {
            if pos + 1 >= wire.len() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated DNS name pointer",
                ));
            }
            if next_after_jump.is_none() {
                next_after_jump = Some(pos + 2);
            }
            let offset = (usize::from(len & 0x3f) << 8) | usize::from(wire[pos + 1]);
            pos = offset;
            jumps += 1;
            continue;
        }
        if (len & 0xc0) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid DNS label type",
            ));
        }
        let l = usize::from(len);
        if pos + 1 + l > wire.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated DNS label",
            ));
        }
        labels.push(String::from_utf8_lossy(&wire[pos + 1..pos + 1 + l]).into_owned());
        pos += 1 + l;
    }
}

fn decode_record(wire: &[u8], pos: usize) -> io::Result<(DnsRecord, usize)> {
    let (name, next) = decode_name(wire, pos)?;
    if next + 10 > wire.len() {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated DNS resource record header",
        ));
    }
    let rtype = u16::from_be_bytes([wire[next], wire[next + 1]]);
    let rclass = u16::from_be_bytes([wire[next + 2], wire[next + 3]]);
    let ttl = u32::from_be_bytes([
        wire[next + 4],
        wire[next + 5],
        wire[next + 6],
        wire[next + 7],
    ]);
    let rdlen = usize::from(u16::from_be_bytes([wire[next + 8], wire[next + 9]]));
    let rdata_start = next + 10;
    let rdata_end = rdata_start + rdlen;
    if rdata_end > wire.len() {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated DNS resource record RDATA",
        ));
    }
    let rdata = match (rtype, rdlen) {
        (QTYPE_A, 4) => DnsRdata::A(Ipv4Addr::new(
            wire[rdata_start],
            wire[rdata_start + 1],
            wire[rdata_start + 2],
            wire[rdata_start + 3],
        )),
        (QTYPE_AAAA, 16) => {
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&wire[rdata_start..rdata_end]);
            DnsRdata::AAAA(Ipv6Addr::from(oct))
        }
        (QTYPE_CNAME, _) => match decode_name(wire, rdata_start) {
            Ok((cname, _)) => DnsRdata::Cname(cname),
            Err(_) => DnsRdata::Raw(wire[rdata_start..rdata_end].to_vec()),
        },
        _ => DnsRdata::Raw(wire[rdata_start..rdata_end].to_vec()),
    };
    Ok((
        DnsRecord {
            name,
            rtype,
            rclass,
            ttl,
            rdata,
        },
        rdata_end,
    ))
}
