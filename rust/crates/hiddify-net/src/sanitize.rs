use std::net::Ipv6Addr;

#[inline]
fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\x0b' | b'\x0c' | b'\r')
}

#[inline]
fn is_word(b: u8) -> bool {
    b == b'_' || b.is_ascii_alphanumeric()
}

#[inline]
fn is_word_boundary(s: &[u8], i: usize) -> bool {
    let left = i > 0 && is_word(s[i - 1]);
    let right = i < s.len() && is_word(s[i]);
    left != right
}

#[inline]
fn eq_ignore_ascii_case(a: &[u8], b: &[u8]) -> bool {
    a.eq_ignore_ascii_case(b)
}

const PROXY_SCHEMES: &[&[u8]] = &[
    b"shadowtls",
    b"wireguard",
    b"hysteria2",
    b"hysteria",
    b"trojan",
    b"socks5",
    b"anytls",
    b"sudoku",
    b"vless",
    b"vmess",
    b"socks",
    b"mieru",
    b"naive",
    b"tuic",
    b"warp",
    b"sdns",
    b"ssr",
    b"hy2",
    b"awg",
    b"ssh",
    b"ss",
    b"wg",
];

const URL_SCHEMES: &[&[u8]] = &[b"https", b"http", b"wss", b"ws"];

const SECRET_KEYS: &[&[u8]] = &[
    b"preshared_key",
    b"preshared-key",
    b"presharedkey",
    b"private_key",
    b"private-key",
    b"privatekey",
    b"auth_token",
    b"auth-token",
    b"authtoken",
    b"password",
    b"license",
    b"passwd",
    b"secret",
    b"cookie",
    b"token",
    b"uuid",
    b"key",
    b"psk",
];

fn scrub_links(src: &[u8], dst: &mut Vec<u8>) -> bool {
    dst.clear();
    let mut changed = false;
    let mut last = 0usize;
    let mut i = 0usize;
    while i < src.len() {
        if (i == 0 || !is_word(src[i - 1])) && src[i].is_ascii_alphabetic() {
            let mut matched_end = None;
            for &scheme in PROXY_SCHEMES {
                let after_scheme = i + scheme.len();
                if after_scheme + 3 < src.len()
                    && eq_ignore_ascii_case(&src[i..after_scheme], scheme)
                    && &src[after_scheme..after_scheme + 3] == b"://"
                {
                    let mut p = after_scheme + 3;
                    while p < src.len()
                        && !is_space(src[p])
                        && !matches!(src[p], b'"' | b'\'' | b'<' | b'>')
                    {
                        p += 1;
                    }
                    if p > after_scheme + 3 {
                        matched_end = Some(p);
                        break;
                    }
                }
            }
            if let Some(end) = matched_end {
                changed = true;
                dst.extend_from_slice(&src[last..i]);
                dst.extend_from_slice(b"<link>");
                last = end;
                i = end;
                continue;
            }
        }
        i += 1;
    }
    if changed {
        dst.extend_from_slice(&src[last..]);
    }
    changed
}

fn scrub_urls(src: &[u8], dst: &mut Vec<u8>) -> bool {
    dst.clear();
    let mut changed = false;
    let mut last = 0usize;
    let mut i = 0usize;
    while i < src.len() {
        if (i == 0 || !is_word(src[i - 1])) && src[i].is_ascii_alphabetic() {
            let mut found = None;
            for &scheme in URL_SCHEMES {
                let after_scheme = i + scheme.len();
                if after_scheme + 3 < src.len()
                    && eq_ignore_ascii_case(&src[i..after_scheme], scheme)
                    && &src[after_scheme..after_scheme + 3] == b"://"
                {
                    let host_start = after_scheme + 3;
                    let mut p = host_start;
                    while p < src.len()
                        && !is_space(src[p])
                        && !matches!(src[p], b'/' | b'"' | b'\'' | b'<' | b'>' | b'?' | b'#')
                    {
                        p += 1;
                    }
                    if p > host_start {
                        while p < src.len()
                            && !is_space(src[p])
                            && !matches!(src[p], b'"' | b'\'' | b'<' | b'>')
                        {
                            p += 1;
                        }
                        found = Some((after_scheme, p));
                        break;
                    }
                }
            }
            if let Some((scheme_end, end)) = found {
                changed = true;
                dst.extend_from_slice(&src[last..i]);
                dst.extend_from_slice(&src[i..scheme_end]);
                dst.extend_from_slice(b"://<host>");
                last = end;
                i = end;
                continue;
            }
        }
        i += 1;
    }
    if changed {
        dst.extend_from_slice(&src[last..]);
    }
    changed
}

fn is_uuid_at(s: &[u8]) -> bool {
    if s.len() < 36 {
        return false;
    }
    for (idx, &b) in s[..36].iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn scrub_uuids(src: &[u8], dst: &mut Vec<u8>) -> bool {
    dst.clear();
    let mut changed = false;
    let mut last = 0usize;
    let mut i = 0usize;
    while i + 36 <= src.len() {
        if (i == 0 || !is_word(src[i - 1]))
            && (i + 36 == src.len() || !is_word(src[i + 36]))
            && is_uuid_at(&src[i..])
        {
            changed = true;
            dst.extend_from_slice(&src[last..i]);
            dst.extend_from_slice(b"<uuid>");
            last = i + 36;
            i += 36;
            continue;
        }
        i += 1;
    }
    if changed {
        dst.extend_from_slice(&src[last..]);
    }
    changed
}

#[inline]
fn is_email_local(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-')
}

#[inline]
fn is_email_domain(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'.' || b == b'-'
}

fn scrub_emails(src: &[u8], dst: &mut Vec<u8>) -> bool {
    dst.clear();
    let mut changed = false;
    let mut last = 0usize;
    let mut i = 0usize;
    while i < src.len() {
        if is_word_boundary(src, i) && is_email_local(src[i]) {
            let mut p = i;
            while p < src.len() && is_email_local(src[p]) {
                p += 1;
            }
            if p < src.len() && src[p] == b'@' {
                let dom_start = p + 1;
                let mut run_end = dom_start;
                while run_end < src.len() && is_email_domain(src[run_end]) {
                    run_end += 1;
                }
                let mut best_end = None;
                let mut cand_end = run_end;
                while cand_end >= dom_start + 4 {
                    if is_word_boundary(src, cand_end) {
                        if let Some(rel_dot) = src[dom_start..cand_end].iter().rposition(|&b| b == b'.') {
                            let dot = dom_start + rel_dot;
                            let tld = &src[dot + 1..cand_end];
                            if dot > dom_start
                                && tld.len() >= 2
                                && tld.iter().all(|b| b.is_ascii_alphabetic())
                            {
                                best_end = Some(cand_end);
                                break;
                            }
                        }
                    }
                    cand_end -= 1;
                }
                if let Some(end) = best_end {
                    changed = true;
                    dst.extend_from_slice(&src[last..i]);
                    dst.extend_from_slice(b"<email>");
                    last = end;
                    i = end;
                    continue;
                }
            }
        }
        i += 1;
    }
    if changed {
        dst.extend_from_slice(&src[last..]);
    }
    changed
}

fn scrub_secrets(src: &[u8], dst: &mut Vec<u8>) -> bool {
    dst.clear();
    let mut changed = false;
    let mut last = 0usize;
    let mut i = 0usize;
    while i < src.len() {
        if (i == 0 || !is_word(src[i - 1])) && src[i].is_ascii_alphabetic() {
            let mut matched = None;
            for &key in SECRET_KEYS {
                let key_end = i + key.len();
                if key_end < src.len() && eq_ignore_ascii_case(&src[i..key_end], key) {
                    let mut p = key_end;
                    if p < src.len() && matches!(src[p], b'"' | b'\'') {
                        p += 1;
                    }
                    while p < src.len() && is_space(src[p]) {
                        p += 1;
                    }
                    if p < src.len() && matches!(src[p], b':' | b'=') {
                        p += 1;
                        while p < src.len() && is_space(src[p]) {
                            p += 1;
                        }
                        if p < src.len() && matches!(src[p], b'"' | b'\'') {
                            p += 1;
                        }
                        let sep_end = p;
                        while p < src.len()
                            && !is_space(src[p])
                            && !matches!(src[p], b'"' | b'\'' | b',' | b';' | b'&')
                        {
                            p += 1;
                        }
                        if p > sep_end {
                            matched = Some((sep_end, p));
                            break;
                        }
                    }
                }
            }
            if let Some((sep_end, end)) = matched {
                changed = true;
                dst.extend_from_slice(&src[last..i]);
                dst.extend_from_slice(&src[i..sep_end]);
                dst.extend_from_slice(b"<redacted>");
                last = end;
                i = end;
                continue;
            }
        }
        i += 1;
    }
    if changed {
        dst.extend_from_slice(&src[last..]);
    }
    changed
}

fn match_ipv4_at(s: &[u8]) -> Option<usize> {
    let mut p = 0usize;
    for group in 0..4 {
        let start = p;
        while p < s.len() && p - start < 3 && s[p].is_ascii_digit() {
            p += 1;
        }
        if p == start {
            return None;
        }
        if group < 3 {
            if p >= s.len() || s[p] != b'.' {
                return None;
            }
            p += 1;
        }
    }
    Some(p)
}

fn scrub_ipv4(src: &[u8], dst: &mut Vec<u8>) -> bool {
    dst.clear();
    let mut changed = false;
    let mut last = 0usize;
    let mut i = 0usize;
    while i < src.len() {
        if (i == 0 || !is_word(src[i - 1])) && src[i].is_ascii_digit() {
            if let Some(len) = match_ipv4_at(&src[i..]) {
                let end = i + len;
                if end == src.len() || !is_word(src[end]) {
                    changed = true;
                    dst.extend_from_slice(&src[last..i]);
                    dst.extend_from_slice(b"<ipv4>");
                    last = end;
                    i = end;
                    continue;
                }
            }
        }
        i += 1;
    }
    if changed {
        dst.extend_from_slice(&src[last..]);
    }
    changed
}

fn is_mac_at(s: &[u8]) -> bool {
    if s.len() < 17 {
        return false;
    }
    for g in 0..6 {
        let base = g * 3;
        if !s[base].is_ascii_hexdigit() || !s[base + 1].is_ascii_hexdigit() {
            return false;
        }
        if g < 5 && !matches!(s[base + 2], b':' | b'-') {
            return false;
        }
    }
    true
}

fn scrub_mac(src: &[u8], dst: &mut Vec<u8>) -> bool {
    dst.clear();
    let mut changed = false;
    let mut last = 0usize;
    let mut i = 0usize;
    while i + 17 <= src.len() {
        if (i == 0 || !is_word(src[i - 1]))
            && (i + 17 == src.len() || !is_word(src[i + 17]))
            && is_mac_at(&src[i..])
        {
            changed = true;
            dst.extend_from_slice(&src[last..i]);
            dst.extend_from_slice(b"<mac>");
            last = i + 17;
            i += 17;
            continue;
        }
        i += 1;
    }
    if changed {
        dst.extend_from_slice(&src[last..]);
    }
    changed
}

fn trim_single_colons(mut s: &[u8]) -> &[u8] {
    if s.starts_with(b":") && !s.starts_with(b"::") {
        s = &s[1..];
    }
    if s.ends_with(b":") && !s.ends_with(b"::") {
        s = &s[..s.len() - 1];
    }
    s
}

fn is_valid_ipv6_with_zone(candidate: &[u8]) -> bool {
    let s = match std::str::from_utf8(candidate) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let ip_part = if let Some((ip, zone)) = s.split_once('%') {
        if zone.is_empty() {
            return false;
        }
        ip
    } else {
        s
    };
    ip_part.parse::<Ipv6Addr>().is_ok()
}

fn scrub_ipv6(src: &[u8], dst: &mut Vec<u8>) -> bool {
    dst.clear();
    let mut changed = false;
    let mut last = 0usize;
    let mut i = 0usize;
    while i < src.len() {
        if src[i].is_ascii_hexdigit() || src[i] == b':' {
            let start = i;
            let mut colons = 0usize;
            while i < src.len() && (src[i].is_ascii_hexdigit() || src[i] == b':') {
                if src[i] == b':' {
                    colons += 1;
                }
                i += 1;
            }
            if colons >= 2 {
                if i + 1 < src.len()
                    && src[i] == b'%'
                    && (src[i + 1].is_ascii_alphanumeric()
                        || matches!(src[i + 1], b'.' | b'_' | b'-'))
                {
                    i += 1;
                    while i < src.len()
                        && (src[i].is_ascii_alphanumeric()
                            || matches!(src[i], b'.' | b'_' | b'-'))
                    {
                        i += 1;
                    }
                }
                let end = i;
                let word_bounded =
                    !(start > 0 && is_word(src[start - 1]) || end < src.len() && is_word(src[end]));
                if word_bounded {
                    let cand = &src[start..end];
                    let trimmed = trim_single_colons(cand);
                    let chosen = if is_valid_ipv6_with_zone(cand) {
                        Some(cand)
                    } else if is_valid_ipv6_with_zone(trimmed) {
                        Some(trimmed)
                    } else {
                        None
                    };
                    if let Some(target) = chosen {
                        changed = true;
                        dst.extend_from_slice(&src[last..start]);
                        let rel = cand
                            .windows(target.len())
                            .position(|w| w == target)
                            .unwrap_or(0);
                        dst.extend_from_slice(&cand[..rel]);
                        dst.extend_from_slice(b"<ipv6>");
                        dst.extend_from_slice(&cand[rel + target.len()..]);
                        last = end;
                    }
                }
            }
            continue;
        }
        i += 1;
    }
    if changed {
        dst.extend_from_slice(&src[last..]);
    }
    changed
}

fn is_generic_tld(tld_lower: &[u8]) -> bool {
    matches!(
        tld_lower,
        b"ir"
            | b"com"
            | b"net"
            | b"org"
            | b"info"
            | b"biz"
            | b"edu"
            | b"gov"
            | b"mil"
            | b"int"
            | b"xyz"
            | b"top"
            | b"online"
            | b"site"
            | b"cloud"
            | b"club"
            | b"shop"
            | b"store"
            | b"tech"
            | b"space"
            | b"website"
            | b"icu"
            | b"vip"
            | b"pro"
            | b"live"
            | b"link"
            | b"click"
            | b"fun"
            | b"life"
            | b"world"
            | b"today"
            | b"news"
            | b"blog"
            | b"host"
            | b"network"
            | b"digital"
            | b"media"
            | b"work"
            | b"cyou"
            | b"buzz"
            | b"sbs"
            | b"lol"
            | b"monster"
            | b"rest"
            | b"best"
            | b"asia"
            | b"mobi"
            | b"name"
            | b"email"
            | b"lat"
            | b"uno"
            | b"run"
            | b"hair"
            | b"beauty"
            | b"quest"
            | b"skin"
    )
}

fn is_file_ext_tld(tld_lower: &[u8]) -> bool {
    matches!(
        tld_lower,
        b"so"
            | b"sh"
            | b"py"
            | b"rs"
            | b"md"
            | b"pl"
            | b"cc"
            | b"mm"
            | b"js"
            | b"ts"
            | b"go"
            | b"kt"
            | b"gz"
            | b"xz"
            | b"db"
            | b"rb"
            | b"cs"
            | b"hh"
    )
}

fn parse_dns_label(s: &[u8], start: usize) -> Option<usize> {
    if start >= s.len() || !s[start].is_ascii_alphanumeric() {
        return None;
    }
    let mut p = start + 1;
    while p < s.len() && p - start < 63 && (s[p].is_ascii_alphanumeric() || s[p] == b'-') {
        p += 1;
    }
    while p > start && s[p - 1] == b'-' {
        p -= 1;
    }
    if p > start {
        Some(p)
    } else {
        None
    }
}

fn scrub_domains(src: &[u8], dst: &mut Vec<u8>) -> bool {
    dst.clear();
    let mut changed = false;
    let mut last = 0usize;
    let mut i = 0usize;
    let mut labels: Vec<(usize, usize)> = Vec::with_capacity(8);

    while i < src.len() {
        if is_word_boundary(src, i) && src[i].is_ascii_alphanumeric() {
            labels.clear();
            let mut p = i;
            while let Some(end_lbl) = parse_dns_label(src, p) {
                labels.push((p, end_lbl));
                if end_lbl < src.len() && src[end_lbl] == b'.' {
                    p = end_lbl + 1;
                } else {
                    break;
                }
            }
            if labels.len() >= 2 {
                let mut found_k = None;
                for k in (1..labels.len()).rev() {
                    let (ls, le) = labels[k];
                    let len = le - ls;
                    if (2..=24).contains(&len)
                        && is_word_boundary(src, le)
                        && src[ls..le].iter().all(|b| b.is_ascii_alphabetic())
                    {
                        found_k = Some(k);
                        break;
                    }
                }
                if let Some(k) = found_k {
                    let (tld_start, tld_end) = labels[k];
                    let match_end = if tld_end < src.len() && src[tld_end] == b'.' {
                        tld_end + 1
                    } else {
                        tld_end
                    };
                    let mut tld_lower = [0u8; 24];
                    let tld_len = tld_end - tld_start;
                    for (idx, &b) in src[tld_start..tld_end].iter().enumerate() {
                        tld_lower[idx] = b.to_ascii_lowercase();
                    }
                    let tld_lc = &tld_lower[..tld_len];
                    let known_tld = is_generic_tld(tld_lc)
                        || (tld_len == 2 && !is_file_ext_tld(tld_lc));
                    let in_path = (i > 0 && matches!(src[i - 1], b'/' | b'\\' | b'<' | b'@'))
                        || (match_end < src.len() && src[match_end] == b'/');
                    if known_tld && !in_path {
                        changed = true;
                        dst.extend_from_slice(&src[last..i]);
                        dst.extend_from_slice(b"<domain>.");
                        dst.extend_from_slice(&src[tld_start..tld_end]);
                        if src[match_end - 1] == b'.' {
                            dst.push(b'.');
                        }
                        last = match_end;
                    }
                    i = match_end;
                    continue;
                }
            }
        }
        i += 1;
    }
    if changed {
        dst.extend_from_slice(&src[last..]);
    }
    changed
}

pub fn sanitize_report_text(content: &[u8]) -> Vec<u8> {
    let mut cur = content.to_vec();
    let mut scratch = Vec::with_capacity(content.len());

    type ScrubPass = fn(&[u8], &mut Vec<u8>) -> bool;
    let passes: [ScrubPass; 9] = [
        scrub_links,
        scrub_urls,
        scrub_uuids,
        scrub_emails,
        scrub_secrets,
        scrub_ipv4,
        scrub_mac,
        scrub_ipv6,
        scrub_domains,
    ];

    for pass in passes {
        if pass(&cur, &mut scratch) {
            std::mem::swap(&mut cur, &mut scratch);
        }
    }
    cur
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sanitize_keeps_times_and_scrubs_ips_links_secrets() {
        let cases = [
            (
                "[2026-11-09 10:01:22 +0000] (packet-tunnel) starting",
                "[2026-11-09 10:01:22 +0000] (packet-tunnel) starting",
            ),
            (
                "10:01:22.534989 [DEBUG] dns: exchange",
                "10:01:22.534989 [DEBUG] dns: exchange",
            ),
            (
                "+0330 2026-11-09 13:32:04 INFO[0004] started",
                "+0330 2026-11-09 13:32:04 INFO[0004] started",
            ),
            ("connect to 2001:db8::1 failed", "connect to <ipv6> failed"),
            ("connect to [2001:db8:0:0:1:2:3:4]:443", "connect to [<ipv6>]:443"),
            ("from fe80::1%en0: refused", "from <ipv6>: refused"),
            (
                "lookup succeed: 2606:4700:4700::1111 2606:4700:4700::1001",
                "lookup succeed: <ipv6> <ipv6>",
            ),
            ("std::vector, Foo::Bar", "std::vector, Foo::Bar"),
            ("dial ::1 and ::", "dial <ipv6> and <ipv6>"),
            (
                "WIFI state changed: SSID=home, BSSID=a4:2b:b0:1c:9e:7f",
                "WIFI state changed: SSID=home, BSSID=<mac>",
            ),
            (
                "inbound connection from 192.0.2.4:52862 to 198.51.100.7:443",
                "inbound connection from <ipv4>:52862 to <ipv4>:443",
            ),
            (
                "connection download closed: remote error: resolve error: lookup ire-oneid.shalltry.com on 10.0.0.1:53: no such host",
                "connection download closed: remote error: resolve error: lookup <domain>.com on <ipv4>:53: no such host",
            ),
            (
                "dns: exchanged A www.digikala.ir. 60 IN A 192.0.2.1",
                "dns: exchanged A <domain>.ir. 60 IN A <ipv4>",
            ),
            (
                "outbound/vless[proxy]: outbound connection to Example.CO.uk:443",
                "outbound/vless[proxy]: outbound connection to <domain>.uk:443",
            ),
            (
                "sniffed domain=api.telegram.org protocol=tls",
                "sniffed domain=<domain>.org protocol=tls",
            ),
            (
                "open configuration.json and libbox.so failed",
                "open configuration.json and libbox.so failed",
            ),
            (
                "github.com/sagernet/sing-box/route.(*Router).Start",
                "github.com/sagernet/sing-box/route.(*Router).Start",
            ),
            (
                "/Applications/Hiddify.app/Contents/MacOS/Hiddify",
                "/Applications/Hiddify.app/Contents/MacOS/Hiddify",
            ),
            (
                "#0 ref.read (package:hiddify/main.dart:12)",
                "#0 ref.read (package:hiddify/main.dart:12)",
            ),
            ("version 5.9.2 build 1.2.3", "version 5.9.2 build 1.2.3"),
            ("send to bug@hiddify.com", "send to <email>"),
            ("fetch https://sub.example.com/x?token=1", "fetch https://<host>"),
            (
                "share vless://550e8400-e29b-41d4-a716-446655440000@1.2.3.4:443#node and auth_token=\"mysecret\"",
                "share <link> and auth_token=\"<redacted>\"",
            ),
        ];
        for (input, expected) in cases {
            let got = String::from_utf8(sanitize_report_text(input.as_bytes())).unwrap();
            assert_eq!(got, expected, "input: {input}");
        }
    }
}
