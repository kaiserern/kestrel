//! Version comparators matching Trivy's behaviour per package ecosystem:
//! Debian/dpkg, RPM (rpmvercmp) and Alpine (apk) versions.

// ---------------------------------------------------------------- deb

pub fn split_deb(v: &str) -> (i64, &str, &str) {
    let mut v = v;
    let mut epoch = 0i64;
    if let Some(i) = v.find(':') {
        epoch = v[..i].trim().parse().unwrap_or(0);
        v = &v[i + 1..];
    }
    let mut rev = "";
    if let Some(i) = v.rfind('-') {
        rev = &v[i + 1..];
        v = &v[..i];
    }
    (epoch, v, rev)
}

fn order(c: u8) -> i32 {
    match c {
        b'~' => -1,
        0 => 0,
        b'A'..=b'Z' | b'a'..=b'z' => c as i32,
        _ => c as i32 + 256,
    }
}

fn verrevcmp(a: &[u8], b: &[u8]) -> i32 {
    let (mut a, mut b) = (a, b);
    while !a.is_empty() || !b.is_empty() {
        while (!a.is_empty() && !a[0].is_ascii_digit()) || (!b.is_empty() && !b[0].is_ascii_digit()) {
            let ac = if a.is_empty() { 0 } else { order(a[0]) };
            let bc = if b.is_empty() { 0 } else { order(b[0]) };
            if ac != bc {
                return if ac < bc { -1 } else { 1 };
            }
            if !a.is_empty() {
                a = &a[1..];
            }
            if !b.is_empty() {
                b = &b[1..];
            }
        }
        while !a.is_empty() && a[0] == b'0' {
            a = &a[1..];
        }
        while !b.is_empty() && b[0] == b'0' {
            b = &b[1..];
        }
        let mut first_diff = 0i32;
        while !a.is_empty() && a[0].is_ascii_digit() && !b.is_empty() && b[0].is_ascii_digit() {
            if first_diff == 0 {
                first_diff = (a[0] as i32) - (b[0] as i32);
            }
            a = &a[1..];
            b = &b[1..];
        }
        if !a.is_empty() && a[0].is_ascii_digit() {
            return 1;
        }
        if !b.is_empty() && b[0].is_ascii_digit() {
            return -1;
        }
        if first_diff != 0 {
            return if first_diff < 0 { -1 } else { 1 };
        }
    }
    0
}

pub fn deb_cmp(a: &str, b: &str) -> i32 {
    let (ea, ua, ra) = split_deb(a);
    let (eb, ub, rb) = split_deb(b);
    if ea != eb {
        return if ea < eb { -1 } else { 1 };
    }
    let c = verrevcmp(ua.as_bytes(), ub.as_bytes());
    if c != 0 {
        return c;
    }
    verrevcmp(ra.as_bytes(), rb.as_bytes())
}

// ---------------------------------------------------------------- rpm

#[derive(PartialEq, Eq, Debug, Clone)]
pub struct RpmVer {
    pub epoch: i64,
    pub version: String,
    pub release: String,
}

impl RpmVer {
    pub fn parse(v: &str) -> RpmVer {
        let mut out = RpmVer { epoch: 0, version: String::new(), release: String::new() };
        let mut rest = v;
        if let Some(i) = rest.find(':') {
            out.epoch = rest[..i].trim().parse().unwrap_or(0);
            rest = &rest[i + 1..];
        }
        if let Some(i) = rest.find('-') {
            out.version = rest[..i].to_string();
            out.release = rest[i + 1..].to_string();
        } else {
            out.version = rest.to_string();
        }
        out
    }

    pub fn normalized(&self) -> String {
        let mut s = String::new();
        if self.epoch > 0 {
            s.push_str(&format!("{}:", self.epoch));
        }
        s.push_str(&self.version);
        if !self.release.is_empty() {
            s.push('-');
            s.push_str(&self.release);
        }
        s
    }
}

fn rpm_segments(v: &str) -> Vec<&str> {
    let bytes = v.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        if c == b'~' || c == b'^' {
            out.push(&v[i..i + 1]);
            i += 1;
        } else if c.is_ascii_alphabetic() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
                i += 1;
            }
            out.push(&v[start..i]);
        } else if c.is_ascii_digit() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            out.push(&v[start..i]);
        } else {
            i += 1;
        }
    }
    out
}

fn rpmvercmp(a: &str, b: &str) -> i32 {
    if a == b {
        return 0;
    }
    let segsa = rpm_segments(a);
    let segsb = rpm_segments(b);
    let segs = segsa.len().min(segsb.len());
    for i in 0..segs {
        let mut sa = segsa[i];
        let mut sb = segsb[i];
        if sa == "~" || sb == "~" {
            if sa != "~" {
                return 1;
            }
            if sb != "~" {
                return -1;
            }
        }
        if sa == "^" || sb == "^" {
            if sa != "^" {
                return 1;
            }
            if sb != "^" {
                return -1;
            }
        }
        let a_num = sa.as_bytes()[0].is_ascii_digit();
        let b_num = sb.as_bytes()[0].is_ascii_digit();
        if a_num {
            if !b_num {
                return 1;
            }
            sa = sa.trim_start_matches('0');
            sb = sb.trim_start_matches('0');
            if sa.len() > sb.len() {
                return 1;
            }
            if sb.len() > sa.len() {
                return -1;
            }
        } else if b_num {
            return -1;
        }
        if sa < sb {
            return -1;
        }
        if sa > sb {
            return 1;
        }
    }
    if segsa.len() == segsb.len() {
        return 0;
    }
    if segsa.len() > segs && segsa[segs] == "~" {
        return -1;
    } else if segsb.len() > segs && segsb[segs] == "~" {
        return 1;
    }
    if segsa.len() > segsb.len() {
        1
    } else {
        -1
    }
}

pub fn rpm_cmp(a: &str, b: &str) -> i32 {
    let va = RpmVer::parse(a);
    let vb = RpmVer::parse(b);
    if va == vb {
        return 0;
    }
    if va.epoch != vb.epoch {
        return if va.epoch > vb.epoch { 1 } else { -1 };
    }
    let c = rpmvercmp(&va.version, &vb.version);
    if c != 0 {
        return c;
    }
    rpmvercmp(&va.release, &vb.release)
}

// ---------------------------------------------------------------- apk
// Port of github.com/knqyf263/go-apk-version (state machine from apk-tools version.c).

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Tok {
    Invalid,
    DigitOrZero,
    Digit,
    Letter,
    Suffix,
    SuffixNo,
    RevisionNo,
    End,
}

const PRE_SUFFIXES: [&str; 4] = ["alpha", "beta", "pre", "rc"];
const POST_SUFFIXES: [&str; 5] = ["cvs", "svn", "git", "hg", "p"];

struct ApkReader {
    chars: Vec<char>,
    pos: usize,
    can_unread: bool,
}

impl ApkReader {
    fn new(s: &str) -> Self {
        ApkReader { chars: s.chars().collect(), pos: 0, can_unread: false }
    }
    /// Returns (rune, eof). Like Go's ReadRune: (0, true) at EOF.
    fn read(&mut self) -> (char, bool) {
        if self.pos >= self.chars.len() {
            self.can_unread = false;
            return (0 as char, true);
        }
        let c = self.chars[self.pos];
        self.pos += 1;
        self.can_unread = true;
        (c, false)
    }
    fn unread(&mut self) {
        if self.can_unread && self.pos > 0 {
            self.pos -= 1;
            self.can_unread = false;
        }
    }
    fn peek(&self, n: usize) -> Option<String> {
        if self.pos + n > self.chars.len() {
            return None;
        }
        Some(self.chars[self.pos..self.pos + n].iter().collect())
    }
    fn discard(&mut self, n: usize) {
        self.pos = (self.pos + n).min(self.chars.len());
        self.can_unread = false;
    }
}

impl Tok {
    fn idx(self) -> i32 {
        match self {
            Tok::Invalid => -1,
            Tok::DigitOrZero => 0,
            Tok::Digit => 1,
            Tok::Letter => 2,
            Tok::Suffix => 3,
            Tok::SuffixNo => 4,
            Tok::RevisionNo => 5,
            Tok::End => 6,
        }
    }
}

fn next_token(r: &mut ApkReader, token_type: Tok) -> Tok {
    let (c, eof) = r.read();
    let mut n = Tok::Invalid;
    if eof {
        n = Tok::End;
    }
    if (token_type == Tok::Digit || token_type == Tok::DigitOrZero) && c.is_ascii_lowercase() {
        n = Tok::Letter;
    } else if token_type == Tok::Letter && c.is_ascii_digit() {
        n = Tok::Digit;
    } else if token_type == Tok::Suffix && c.is_ascii_digit() {
        n = Tok::SuffixNo;
    } else {
        match c {
            '.' => n = Tok::DigitOrZero,
            '_' => n = Tok::Suffix,
            '-' => {
                let (c2, eof2) = r.read();
                if eof2 || c2 == 0 as char {
                    n = Tok::Invalid;
                } else {
                    n = Tok::RevisionNo;
                }
            }
            _ => {}
        }
    }
    if n == Tok::End || n == Tok::Letter || n == Tok::Digit || n == Tok::SuffixNo {
        r.unread();
    }
    if n.idx() < token_type.idx() {
        if n == Tok::DigitOrZero && token_type == Tok::Digit {
            return n;
        }
        if n == Tok::Suffix && token_type == Tok::SuffixNo {
            return n;
        }
        if n == Tok::Digit && token_type == Tok::Letter {
            return n;
        }
        return Tok::Invalid;
    }
    n
}

fn get_token(r: &mut ApkReader, mut token_type: Tok) -> (i32, Tok) {
    let (c, eof) = r.read();
    if eof {
        // Go continues with rune 0 and EOF; the digit branch reads nothing, unread fails,
        // then Peek(1) at EOF yields tokenEnd.
        if r.peek(1).is_none() {
            return (0, Tok::End);
        }
    }
    let mut value: i32 = 0;
    let mut nt = Tok::Invalid;
    match token_type {
        Tok::DigitOrZero | Tok::Digit | Tok::SuffixNo | Tok::RevisionNo => {
            let mut zero_path = false;
            if token_type == Tok::DigitOrZero && c == '0' {
                zero_path = true;
                loop {
                    value -= 1;
                    let (c2, eof2) = r.read();
                    if eof2 {
                        break;
                    }
                    if c2 != '0' {
                        r.unread();
                        break;
                    }
                }
                nt = Tok::Digit;
            }
            if !zero_path {
                let mut cur = c;
                loop {
                    if !cur.is_ascii_digit() {
                        break;
                    }
                    value = value * 10 + (cur as u8 - b'0') as i32;
                    let (c2, eof2) = r.read();
                    if eof2 {
                        break;
                    }
                    cur = c2;
                }
                r.unread();
            }
        }
        Tok::Letter => {
            value = c as i32;
        }
        Tok::Suffix => {
            r.unread();
            let mut matched = false;
            for (i, s) in PRE_SUFFIXES.iter().enumerate() {
                if r.peek(s.len()).as_deref() == Some(*s) {
                    value = i as i32 - PRE_SUFFIXES.len() as i32;
                    r.discard(s.len());
                    matched = true;
                    break;
                }
            }
            if !matched {
                value = -1;
                for (i, s) in POST_SUFFIXES.iter().enumerate() {
                    if r.peek(s.len()).as_deref() == Some(*s) {
                        value = i as i32;
                        r.discard(s.len());
                        matched = true;
                        break;
                    }
                }
            }
            if !matched {
                return (-1, Tok::Invalid);
            }
        }
        _ => {
            return (-1, Tok::Invalid);
        }
    }
    if r.peek(1).is_none() {
        token_type = Tok::End;
    } else if nt != Tok::Invalid {
        token_type = nt;
    } else {
        token_type = next_token(r, token_type);
    }
    (value, token_type)
}

pub fn apk_valid(ver: &str) -> bool {
    let mut r = ApkReader::new(ver);
    let mut t = Tok::Digit;
    while t != Tok::End && t != Tok::Invalid {
        let (_, nt) = get_token(&mut r, t);
        t = nt;
    }
    t == Tok::End
}

pub fn apk_cmp(v1: &str, v2: &str) -> i32 {
    let mut r1 = ApkReader::new(v1);
    let mut r2 = ApkReader::new(v2);
    let mut at = Tok::Digit;
    let mut bt = Tok::Digit;
    let mut av = 0i32;
    let mut bv = 0i32;
    while at == bt && at != Tok::End && at != Tok::Invalid && av == bv {
        let (x, t1) = get_token(&mut r1, at);
        av = x;
        at = t1;
        let (y, t2) = get_token(&mut r2, bt);
        bv = y;
        bt = t2;
    }
    if av < bv {
        return -1;
    }
    if av > bv {
        return 1;
    }
    if at == bt {
        return 0;
    }
    if at == Tok::Suffix {
        let (v, _) = get_token(&mut r1, at);
        if v < 0 {
            return -1;
        }
    }
    if bt == Tok::Suffix {
        let (v, _) = get_token(&mut r2, bt);
        if v < 0 {
            return 1;
        }
    }
    if at.idx() > bt.idx() {
        return -1;
    }
    if at.idx() < bt.idx() {
        return 1;
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deb_ordering() {
        assert!(deb_cmp("1.0-1", "1.0-2") < 0);
        assert!(deb_cmp("1.0-1", "1.0-1") == 0);
        assert!(deb_cmp("1:1.0-1", "2.0-1") > 0);
        assert!(deb_cmp("1.0~rc1-1", "1.0-1") < 0);
        assert!(deb_cmp("3.0.13-0ubuntu3.18", "3.0.13-0ubuntu3.19") < 0);
        assert!(deb_cmp("6.8.0-147.147", "6.8.0-151.151") < 0);
        assert!(deb_cmp("2:2.5-3ubuntu4.2", "2:2.4-3ubuntu1") > 0);
    }

    #[test]
    fn rpm_ordering() {
        assert!(rpm_cmp("2.1.3-4.el9_1", "2.1.3-5.el9_1") < 0);
        assert!(rpm_cmp("0:2.1.3-4.el9_1", "2.1.3-4.el9_1") == 0);
        assert!(rpm_cmp("1:1.0-1", "2.0-1") > 0);
        assert!(rpm_cmp("2.2.8~git-1", "2.2.8-1") < 0);
        assert!(rpm_cmp("1.0^git1-1", "1.0.1-1") < 0);
        assert!(rpm_cmp("1.0-1", "") > 0);
        assert!(rpm_cmp("", "1.0-1") < 0);
        assert_eq!(RpmVer::parse("0:2.1.3-4.el9_1").normalized(), "2.1.3-4.el9_1");
        assert_eq!(RpmVer::parse("2:1.2-3.el9").normalized(), "2:1.2-3.el9");
    }

    #[test]
    fn apk_ordering() {
        assert!(apk_cmp("1.2.3-r0", "1.2.4-r0") < 0);
        assert!(apk_cmp("1.2.3-r0", "1.2.3-r0") == 0);
        assert!(apk_cmp("1.2.3_alpha1-r0", "1.2.3-r0") < 0);
        assert!(apk_cmp("1.2.3_git20240101-r0", "1.2.3-r0") > 0);
        assert!(apk_cmp("0.4.12-r6", "0.4.12-r7") < 0);
        assert!(apk_cmp("3.0.13-r0", "0") > 0);
        assert!(apk_valid("1.2.3-r0"));
        assert!(!apk_valid("not a version"));
    }
}
