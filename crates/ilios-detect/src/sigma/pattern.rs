//! Sigma values: text with the wildcards `*` and `?` and `\` as escape.

use super::emit::Cond;

/// What Windows programs accept in front of an option.
const DASHES: [char; 5] = ['-', '/', '\u{2013}', '\u{2014}', '\u{2015}'];
/// Characters of a value with `windash`, which stands for up to 125 values.
const MAX_WINDASH: usize = 2000;

#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum Tok {
    Lit(char),
    /// `?`
    One,
    /// `*`
    Many,
}

/// A value that must match the whole field.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Pattern(pub Vec<Tok>);

/// A backslash only escapes a wildcard or another backslash; before anything
/// else it stands for itself.
pub(super) fn parse(s: &str) -> Pattern {
    let mut out = Vec::new();
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next_if(|n| matches!(n, '\\' | '*' | '?')) {
                Some(n) => out.push(Tok::Lit(n)),
                None => out.push(Tok::Lit('\\')),
            },
            '*' => out.push(Tok::Many),
            '?' => out.push(Tok::One),
            c => out.push(Tok::Lit(c)),
        }
    }
    Pattern(out).collapsed()
}

impl Pattern {
    fn collapsed(mut self) -> Pattern {
        self.0.dedup_by(|a, b| *a == Tok::Many && *b == Tok::Many);
        self
    }

    pub fn literal(s: &str) -> Pattern {
        Pattern(s.chars().map(Tok::Lit).collect())
    }

    pub fn prefixed(mut self) -> Pattern {
        self.0.push(Tok::Many);
        self.collapsed()
    }

    pub fn suffixed(mut self) -> Pattern {
        self.0.insert(0, Tok::Many);
        self.collapsed()
    }

    pub fn surrounded(self) -> Pattern {
        self.prefixed().suffixed()
    }

    pub fn is_anything(&self) -> bool {
        self.0 == [Tok::Many]
    }

    /// The text when there is no wildcard.
    pub fn as_literal(&self) -> Option<String> {
        self.0.iter().map(|t| if let Tok::Lit(c) = t { Some(*c) } else { None }).collect()
    }

    /// The literal text without wildcards at either end.
    pub fn core(&self) -> Option<String> {
        let t = self.0.strip_prefix(&[Tok::Many]).unwrap_or(&self.0);
        Pattern(t.strip_suffix(&[Tok::Many]).unwrap_or(t).to_vec()).as_literal()
    }

    /// All literal characters, for a look at what the author meant.
    pub fn text(&self) -> String {
        self.0.iter().filter_map(|t| if let Tok::Lit(c) = t { Some(*c) } else { None }).collect()
    }

    /// The test of `path` with the simplest operator that says the same.
    pub fn test(&self, path: &str, cased: bool) -> Cond {
        if self.is_anything() {
            return Cond::Exists(path.into(), true);
        }
        let cs = if cased { "|cs" } else { "" };
        let key = |op: &str| format!("{path}{op}{cs}");
        if let Some(text) = self.core() {
            let (start, end) = (self.0.first() == Some(&Tok::Many), self.0.last() == Some(&Tok::Many));
            let op = match (start, end) {
                (false, false) => "",
                (true, true) => "|contains",
                (false, true) => "|startswith",
                (true, false) => "|endswith",
            };
            return Cond::test(key(op), text);
        }
        if self.0.iter().any(|t| matches!(t, Tok::Lit('*' | '?'))) {
            // Our globs have no escape.
            let body: String = self
                .0
                .iter()
                .map(|t| match t {
                    Tok::Lit(c) => regex::escape(c.encode_utf8(&mut [0; 4])),
                    Tok::One => ".".into(),
                    Tok::Many => ".*".into(),
                })
                .collect();
            return Cond::test(key("|regex"), format!(r"(?s)\A{body}\z"));
        }
        let glob = self.0.iter().map(|t| match t {
            Tok::Lit(c) => *c,
            Tok::One => '?',
            Tok::Many => '*',
        });
        Cond::test(key("|glob"), glob.collect::<String>())
    }

    /// Where a dash or slash introduces an option.
    fn options(&self) -> Result<Vec<usize>, String> {
        if self.0.len() > MAX_WINDASH {
            return Err(format!("a value longer than {MAX_WINDASH} characters with 'windash' cannot be translated"));
        }
        let word = |t: Option<&Tok>| matches!(t, Some(Tok::Lit(c)) if c.is_alphanumeric() || *c == '_');
        let t = &self.0;
        let at: Vec<usize> =
            (0..t.len()).filter(|&i| matches!(t[i], Tok::Lit('-' | '/')) && word(t.get(i + 1)) && !(i > 0 && word(t.get(i - 1)))).collect();
        if at.len() > 3 {
            return Err("more than three options in one value with 'windash' cannot be translated".into());
        }
        Ok(at)
    }

    /// How many patterns [`Pattern::windash`] will return.
    pub fn windash_count(&self) -> Result<usize, String> {
        Ok(DASHES.len().pow(self.options()?.len() as u32))
    }

    /// `|windash`: the dash or slash that introduces an option may be any of
    /// the characters Windows programs accept for it.
    pub fn windash(self) -> Result<Vec<Pattern>, String> {
        let at = self.options()?;
        let mut out = vec![self];
        for i in at {
            out = out
                .into_iter()
                .flat_map(|p| {
                    DASHES.map(|d| {
                        let mut p = p.clone();
                        p.0[i] = Tok::Lit(d);
                        p
                    })
                })
                .collect();
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(p: Pattern) -> (String, String) {
        match p.test("f", false) {
            Cond::Test { key, values } => (key, values[0].clone()),
            c => panic!("{c:?}"),
        }
    }

    #[test]
    fn escapes_and_operators() {
        let s = |a: &str, b: &str| (a.to_string(), b.to_string());
        assert_eq!(t(parse(r"C:\Windows\cmd.exe")), s("f", r"C:\Windows\cmd.exe"));
        assert_eq!(t(parse(r"*\cmd.exe")), s("f|endswith", r"\cmd.exe"));
        assert_eq!(t(parse(r"C:\Temp\\*")), s("f|startswith", r"C:\Temp\"));
        assert_eq!(t(parse(r"\\\\server")), s("f", r"\\server"));
        assert_eq!(t(parse(r"\*")), s("f", "*"));
        assert_eq!(t(parse("**a**")), s("f|contains", "a"));
        assert_eq!(t(parse("a*b?")), s("f|glob", "a*b?"));
        assert_eq!(t(parse(r"a.\?b*c")), s("f|regex", r"(?s)\Aa\.\?b.*c\z"));
        assert_eq!(parse("*").test("f", false), Cond::Exists("f".into(), true));
        assert_eq!(parse("").test("f", true), Cond::test("f|cs", ""));
    }

    #[test]
    fn windash_replaces_only_option_dashes() {
        let v = parse(" -enc").windash().unwrap();
        assert_eq!(v.len(), 5);
        assert!(v.contains(&Pattern::literal(" /enc")));
        assert_eq!(parse("a-b").windash().unwrap().len(), 1);
        assert_eq!(parse("-a -b").windash().unwrap().len(), 25);
        assert!(parse("-a -b -c -d").windash().is_err());
        assert_eq!(parse("-a -b").windash_count(), Ok(25));
        assert!(parse(&format!("-a{}", "x".repeat(2000))).windash().is_err());
    }
}
