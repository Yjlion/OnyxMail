//! IMAP syntax helpers: tokenizer, sequence sets, string encoding, dates and
//! modified UTF-7 mailbox names.

/// A parsed command argument.
#[derive(Debug, Clone, PartialEq)]
pub enum Token {
    /// Atom, including things like `\Seen`, `1:*`, `BODY.PEEK[HEADER]<0.100>`.
    Atom(String),
    /// Quoted string or literal (both may contain arbitrary bytes).
    Str(Vec<u8>),
    List(Vec<Token>),
    Nil,
}

impl Token {
    pub fn as_str(&self) -> Option<String> {
        match self {
            Token::Atom(a) => Some(a.clone()),
            Token::Str(s) => Some(String::from_utf8_lossy(s).into_owned()),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Token::Atom(a) => Some(a.as_bytes()),
            Token::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn is_atom(&self, s: &str) -> bool {
        matches!(self, Token::Atom(a) if a.eq_ignore_ascii_case(s))
    }
}

/// Tokenize a full command line (literals already inlined as `{n}\r\n<bytes>`).
pub fn tokenize(input: &[u8]) -> Result<Vec<Token>, String> {
    let mut p = 0usize;
    let mut stack: Vec<Vec<Token>> = vec![vec![]];
    while p < input.len() {
        let c = input[p];
        match c {
            b' ' | b'\r' | b'\n' => p += 1,
            b'(' => {
                stack.push(vec![]);
                p += 1;
            }
            b')' => {
                let done = stack.pop().ok_or("unbalanced )")?;
                stack
                    .last_mut()
                    .ok_or("unbalanced )")?
                    .push(Token::List(done));
                p += 1;
            }
            b'"' => {
                p += 1;
                let mut s = Vec::new();
                loop {
                    let Some(&b) = input.get(p) else {
                        return Err("unterminated string".into());
                    };
                    p += 1;
                    match b {
                        b'\\' => {
                            let Some(&n) = input.get(p) else {
                                return Err("bad escape".into());
                            };
                            s.push(n);
                            p += 1;
                        }
                        b'"' => break,
                        _ => s.push(b),
                    }
                }
                stack.last_mut().unwrap().push(Token::Str(s));
            }
            b'{' => {
                let end = input[p..]
                    .iter()
                    .position(|&b| b == b'}')
                    .ok_or("bad literal")?
                    + p;
                let n: usize = std::str::from_utf8(&input[p + 1..end])
                    .map_err(|_| "bad literal")?
                    .trim_end_matches('+')
                    .parse()
                    .map_err(|_| "bad literal size")?;
                p = end + 1;
                // skip CRLF
                if input.get(p) == Some(&b'\r') {
                    p += 1;
                }
                if input.get(p) == Some(&b'\n') {
                    p += 1;
                }
                if p + n > input.len() {
                    return Err("literal too short".into());
                }
                stack
                    .last_mut()
                    .unwrap()
                    .push(Token::Str(input[p..p + n].to_vec()));
                p += n;
            }
            _ => {
                // Atom; brackets may contain spaces and parentheses.
                let start = p;
                let mut depth = 0;
                while p < input.len() {
                    let b = input[p];
                    if b == b'[' {
                        depth += 1;
                    } else if b == b']' {
                        depth -= 1;
                    } else if depth == 0
                        && (b == b' ' || b == b'(' || b == b')' || b == b'\r' || b == b'\n')
                    {
                        break;
                    }
                    p += 1;
                }
                let a = String::from_utf8_lossy(&input[start..p]).into_owned();
                let tok = if a.eq_ignore_ascii_case("NIL") {
                    Token::Nil
                } else {
                    Token::Atom(a)
                };
                stack.last_mut().unwrap().push(tok);
            }
        }
    }
    if stack.len() != 1 {
        return Err("unbalanced (".into());
    }
    Ok(stack.pop().unwrap())
}

/// A sequence set resolved against a maximum value (`*`).
#[derive(Debug, Clone)]
pub struct SeqSet(pub Vec<(u32, u32)>);

impl SeqSet {
    pub fn parse(s: &str, max: u32) -> Option<SeqSet> {
        let mut out = Vec::new();
        for part in s.split(',') {
            let num = |x: &str| -> Option<u32> {
                if x == "*" {
                    Some(max)
                } else {
                    x.parse().ok().filter(|n| *n > 0)
                }
            };
            let (a, b) = match part.split_once(':') {
                Some((a, b)) => (num(a)?, num(b)?),
                None => {
                    let n = num(part)?;
                    (n, n)
                }
            };
            out.push((a.min(b), a.max(b)));
        }
        Some(SeqSet(out))
    }

    pub fn contains(&self, n: u32) -> bool {
        self.0.iter().any(|(a, b)| n >= *a && n <= *b)
    }
}

/// Encode a string as an IMAP quoted string or literal.
pub fn string(s: &[u8]) -> Vec<u8> {
    let safe = s.len() < 1000 && s.iter().all(|&b| (0x20..0x7f).contains(&b));
    if safe {
        let mut out = Vec::with_capacity(s.len() + 2);
        out.push(b'"');
        for &b in s {
            if b == b'"' || b == b'\\' {
                out.push(b'\\');
            }
            out.push(b);
        }
        out.push(b'"');
        out
    } else {
        literal(s)
    }
}

pub fn literal(s: &[u8]) -> Vec<u8> {
    let mut out = format!("{{{}}}\r\n", s.len()).into_bytes();
    out.extend_from_slice(s);
    out
}

pub fn nstring(s: Option<&[u8]>) -> Vec<u8> {
    match s {
        Some(s) => string(s),
        None => b"NIL".to_vec(),
    }
}

pub fn qstr(s: &str) -> String {
    String::from_utf8(string(s.as_bytes())).unwrap_or_else(|_| "\"\"".into())
}

// ---------- dates ----------

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// Days since 1970-01-01 → (year, month 1-12, day).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = m as i64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// INTERNALDATE format: `"17-Jul-1996 02:44:25 +0000"`.
pub fn internal_date(ts: i64) -> String {
    let (y, m, d) = civil_from_days(ts.div_euclid(86400));
    let secs = ts.rem_euclid(86400);
    format!(
        "\"{:02}-{}-{:04} {:02}:{:02}:{:02} +0000\"",
        d,
        MONTHS[m as usize - 1],
        y,
        secs / 3600,
        (secs / 60) % 60,
        secs % 60
    )
}

/// Parse `1-Feb-1994` (SEARCH dates) to the unix timestamp of midnight UTC.
pub fn parse_date(s: &str) -> Option<i64> {
    let mut it = s.trim_matches('"').split('-');
    let d: u32 = it.next()?.parse().ok()?;
    let mon = it.next()?;
    let m = MONTHS.iter().position(|x| x.eq_ignore_ascii_case(mon))? as u32 + 1;
    let y: i64 = it.next()?.parse().ok()?;
    Some(days_from_civil(y, m, d) * 86400)
}

/// Parse an APPEND date-time `"17-Jul-1996 02:44:25 -0700"`.
pub fn parse_datetime(s: &str) -> Option<i64> {
    let s = s.trim().trim_matches('"').trim();
    let mut parts = s.split_whitespace();
    let day = parse_date(parts.next()?)?;
    let mut t = parts.next()?.split(':');
    let (h, mi, se): (i64, i64, i64) = (
        t.next()?.parse().ok()?,
        t.next()?.parse().ok()?,
        t.next()?.parse().ok()?,
    );
    let zone = parts.next().unwrap_or("+0000");
    let sign = if zone.starts_with('-') { -1 } else { 1 };
    let z: i64 = zone.trim_start_matches(['+', '-']).parse().ok()?;
    let offset = sign * ((z / 100) * 3600 + (z % 100) * 60);
    Some(day + h * 3600 + mi * 60 + se - offset)
}

// ---------- modified UTF-7 (RFC 3501 §5.1.3) ----------

const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+,";

pub fn mutf7_encode(s: &str) -> String {
    let mut out = String::new();
    let mut pending: Vec<u16> = Vec::new();
    let flush = |pending: &mut Vec<u16>, out: &mut String| {
        if pending.is_empty() {
            return;
        }
        let bytes: Vec<u8> = pending.iter().flat_map(|u| u.to_be_bytes()).collect();
        out.push('&');
        let mut bits = 0u32;
        let mut n = 0;
        for b in bytes {
            bits = (bits << 8) | b as u32;
            n += 8;
            while n >= 6 {
                out.push(B64[((bits >> (n - 6)) & 63) as usize] as char);
                n -= 6;
            }
        }
        if n > 0 {
            out.push(B64[((bits << (6 - n)) & 63) as usize] as char);
        }
        out.push('-');
        pending.clear();
    };
    for c in s.chars() {
        if (' '..='~').contains(&c) {
            flush(&mut pending, &mut out);
            if c == '&' {
                out.push_str("&-");
            } else {
                out.push(c);
            }
        } else {
            let mut buf = [0u16; 2];
            pending.extend_from_slice(c.encode_utf16(&mut buf));
        }
    }
    flush(&mut pending, &mut out);
    out
}

pub fn mutf7_decode(s: &str) -> String {
    let mut out = String::new();
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '&' {
            out.push(c);
            continue;
        }
        let mut enc = String::new();
        for c in chars.by_ref() {
            if c == '-' {
                break;
            }
            enc.push(c);
        }
        if enc.is_empty() {
            out.push('&');
            continue;
        }
        let mut bits = 0u32;
        let mut n = 0;
        let mut bytes = Vec::new();
        for ch in enc.bytes() {
            let Some(v) = B64.iter().position(|&b| b == ch) else {
                continue;
            };
            bits = (bits << 6) | v as u32;
            n += 6;
            if n >= 8 {
                bytes.push(((bits >> (n - 8)) & 0xff) as u8);
                n -= 8;
            }
        }
        let units: Vec<u16> = bytes
            .chunks(2)
            .filter(|c| c.len() == 2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        out.push_str(&String::from_utf16_lossy(&units));
    }
    out
}

/// IMAP LIST pattern match (`*` matches anything, `%` anything but the delimiter).
pub fn list_match(pattern: &str, name: &str) -> bool {
    fn rec(p: &[char], n: &[char]) -> bool {
        match p.first() {
            None => n.is_empty(),
            Some('*') => (0..=n.len()).any(|i| rec(&p[1..], &n[i..])),
            Some('%') => (0..=n.len())
                .take_while(|&i| i == 0 || n[i - 1] != '/')
                .any(|i| rec(&p[1..], &n[i..])),
            Some(c) => n.first() == Some(c) && rec(&p[1..], &n[1..]),
        }
    }
    // INBOX is case-insensitive.
    let pattern =
        if name == "INBOX" && pattern.len() >= 5 && pattern[..5].eq_ignore_ascii_case("INBOX") {
            format!("INBOX{}", &pattern[5..])
        } else {
            pattern.to_string()
        };
    let p: Vec<char> = pattern.chars().collect();
    let n: Vec<char> = name.chars().collect();
    rec(&p, &n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens() {
        let t = tokenize(b"UID FETCH 1:* (FLAGS BODY.PEEK[HEADER.FIELDS (FROM TO)]<0.10>) \"a \\\"b\" {3}\r\nxyz NIL").unwrap();
        assert_eq!(t[0], Token::Atom("UID".into()));
        assert_eq!(t[2], Token::Atom("1:*".into()));
        assert_eq!(
            t[3],
            Token::List(vec![
                Token::Atom("FLAGS".into()),
                Token::Atom("BODY.PEEK[HEADER.FIELDS (FROM TO)]<0.10>".into())
            ])
        );
        assert_eq!(t[4], Token::Str(b"a \"b".to_vec()));
        assert_eq!(t[5], Token::Str(b"xyz".to_vec()));
        assert_eq!(t[6], Token::Nil);
    }

    #[test]
    fn seqsets() {
        let s = SeqSet::parse("1,3:5,7:*", 9).unwrap();
        assert!(s.contains(1) && !s.contains(2) && s.contains(4) && s.contains(9));
        assert!(SeqSet::parse("*:3", 2).unwrap().contains(2));
    }

    #[test]
    fn dates() {
        assert_eq!(internal_date(0), "\"01-Jan-1970 00:00:00 +0000\"");
        assert_eq!(internal_date(1637446921), "\"20-Nov-2021 22:22:01 +0000\"");
        assert_eq!(parse_date("20-Nov-2021"), Some(1637366400));
        assert_eq!(
            parse_datetime("\"20-Nov-2021 14:22:01 -0800\""),
            Some(1637446921)
        );
    }

    #[test]
    fn utf7() {
        assert_eq!(mutf7_encode("Entwürfe"), "Entw&APw-rfe");
        assert_eq!(mutf7_decode("Entw&APw-rfe"), "Entwürfe");
        assert_eq!(mutf7_encode("A&B"), "A&-B");
        assert_eq!(mutf7_decode("A&-B"), "A&B");
        assert_eq!(
            mutf7_decode(&mutf7_encode("日本語/テスト")),
            "日本語/テスト"
        );
    }

    #[test]
    fn patterns() {
        assert!(list_match("*", "Projects/2027"));
        assert!(!list_match("%", "Projects/2027"));
        assert!(list_match("Projects/%", "Projects/2027"));
        assert!(list_match("INBOX", "INBOX"));
    }
}
