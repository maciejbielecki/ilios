//! The condition language of Sigma: `selection and not 1 of filter_*`.

/// Nesting of parentheses and `not`.
const MAX_DEPTH: usize = 20;
const MAX_TOKENS: usize = 2000;
/// Bytes of one condition.
const MAX_TEXT: usize = 32 * 1024;

#[derive(Debug, Clone, PartialEq)]
pub(super) enum Expr {
    Ref(String),
    Not(Box<Expr>),
    And(Vec<Expr>),
    Or(Vec<Expr>),
}

impl Expr {
    pub fn names(&self) -> Vec<String> {
        match self {
            Expr::Ref(n) => vec![n.clone()],
            Expr::Not(e) => e.names(),
            Expr::And(v) | Expr::Or(v) => v.iter().flat_map(Expr::names).collect(),
        }
    }
}

/// Parse a condition; `names` are the search identifiers of the detection.
/// `refs` is how many times they may still be used: `1 of x*` stands for one
/// use of every name that fits.
pub(super) fn parse(text: &str, names: &[&str], refs: &mut usize) -> Result<Expr, String> {
    if text.len() > MAX_TEXT {
        return Err("it is too long".into());
    }
    if text.contains('|') {
        return Err("counting and other aggregations over several events ('|') cannot be translated".into());
    }
    let spaced = text.replace('(', " ( ").replace(')', " ) ");
    let tokens: Vec<&str> = spaced.split_whitespace().collect();
    if tokens.is_empty() {
        return Err("it is empty".into());
    }
    if tokens.len() > MAX_TOKENS {
        return Err("it is too long".into());
    }
    let mut p = Parser { tokens, pos: 0, names, refs };
    let e = p.or(0)?;
    match p.tokens.get(p.pos) {
        None => Ok(e),
        Some(t) => Err(format!("unexpected {t:?}")),
    }
}

struct Parser<'a> {
    tokens: Vec<&'a str>,
    pos: usize,
    names: &'a [&'a str],
    refs: &'a mut usize,
}

impl<'a> Parser<'a> {
    fn reference(&mut self, name: &str) -> Result<Expr, String> {
        *self.refs = self.refs.checked_sub(1).ok_or("it uses too many parts of the detection")?;
        Ok(Expr::Ref(name.to_string()))
    }

    fn word(&self, w: &str) -> bool {
        self.tokens.get(self.pos).is_some_and(|t| t.eq_ignore_ascii_case(w))
    }

    fn take(&mut self, w: &str) -> bool {
        let hit = self.word(w);
        self.pos += usize::from(hit);
        hit
    }

    fn or(&mut self, depth: usize) -> Result<Expr, String> {
        let mut v = vec![self.and(depth)?];
        while self.take("or") {
            v.push(self.and(depth)?);
        }
        Ok(if v.len() == 1 { v.remove(0) } else { Expr::Or(v) })
    }

    fn and(&mut self, depth: usize) -> Result<Expr, String> {
        let mut v = vec![self.unary(depth)?];
        while self.take("and") {
            v.push(self.unary(depth)?);
        }
        Ok(if v.len() == 1 { v.remove(0) } else { Expr::And(v) })
    }

    fn unary(&mut self, depth: usize) -> Result<Expr, String> {
        if depth > MAX_DEPTH {
            return Err("it is nested too deeply".into());
        }
        if self.take("not") {
            return Ok(Expr::Not(Box::new(self.unary(depth + 1)?)));
        }
        if self.take("(") {
            let e = self.or(depth + 1)?;
            return if self.take(")") { Ok(e) } else { Err("a closing parenthesis is missing".into()) };
        }
        let Some(token) = self.tokens.get(self.pos).copied() else {
            return Err("it ends too early".into());
        };
        self.pos += 1;
        // `1 of x*`; an identifier may itself be called "all".
        if self.word("of") {
            self.pos += 1;
            return self.of(token);
        }
        if self.names.contains(&token) {
            return self.reference(token);
        }
        Err(match token.to_ascii_lowercase().as_str() {
            "near" => "'near' (several events together) cannot be translated".into(),
            _ => format!("{token:?} is not defined in the detection"),
        })
    }

    fn of(&mut self, quantity: &str) -> Result<Expr, String> {
        let all = match quantity.to_ascii_lowercase().as_str() {
            "1" | "any" => false,
            "all" => true,
            q => return Err(format!("'{q} of' cannot be translated, only '1 of' and 'all of'")),
        };
        let Some(pattern) = self.tokens.get(self.pos).copied() else {
            return Err("it ends too early".into());
        };
        self.pos += 1;
        let names = self.names;
        let hits: Vec<Expr> = if pattern.eq_ignore_ascii_case("them") {
            names.iter().filter(|n| !n.starts_with('_')).map(|n| self.reference(n)).collect::<Result<_, _>>()?
        } else if pattern.contains('*') {
            names.iter().filter(|n| like(pattern, n)).map(|n| self.reference(n)).collect::<Result<_, _>>()?
        } else if !self.names.contains(&pattern) {
            Vec::new()
        } else if all {
            // Older rules mean every entry of the list, newer tools the
            // identifier as a whole.
            return Err(format!("'all of {pattern}' without a wildcard has two meanings and cannot be translated"));
        } else {
            vec![self.reference(pattern)?]
        };
        if hits.is_empty() {
            return Err(format!("nothing in the detection matches {pattern:?}"));
        }
        Ok(match (hits.len(), all) {
            (1, _) => hits.into_iter().next().unwrap_or(Expr::Or(Vec::new())),
            (_, true) => Expr::And(hits),
            (_, false) => Expr::Or(hits),
        })
    }
}

/// Match a name against a pattern with `*`.
fn like(pattern: &str, name: &str) -> bool {
    let mut parts = pattern.split('*');
    let first = parts.next().unwrap_or_default();
    let Some(mut rest) = name.strip_prefix(first) else { return false };
    let mut parts: Vec<&str> = parts.collect();
    let Some(last) = parts.pop() else { return rest.is_empty() };
    for p in parts {
        match rest.find(p) {
            Some(i) => rest = &rest[i + p.len()..],
            None => return false,
        }
    }
    rest.ends_with(last)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(n: &str) -> Expr {
        Expr::Ref(n.into())
    }

    #[test]
    fn precedence_and_quantifiers() {
        let names = ["sel_a", "sel_b", "filter", "_private"];
        let p = |t: &str| parse(t, &names, &mut 100);
        assert_eq!(
            p("sel_a or sel_b and not filter").unwrap(),
            Expr::Or(vec![r("sel_a"), Expr::And(vec![r("sel_b"), Expr::Not(Box::new(r("filter")))])])
        );
        assert_eq!(p("(sel_a OR sel_b) AND filter").unwrap(), Expr::And(vec![Expr::Or(vec![r("sel_a"), r("sel_b")]), r("filter")]));
        assert_eq!(p("1 of sel_*").unwrap(), Expr::Or(vec![r("sel_a"), r("sel_b")]));
        assert_eq!(p("all of them").unwrap(), Expr::And(vec![r("sel_a"), r("sel_b"), r("filter")]));
        assert_eq!(p("all of *_b").unwrap(), r("sel_b"));
        for bad in [
            "",
            "sel_a and",
            "(sel_a",
            "sel_a)",
            "sel_a sel_b",
            "2 of sel_*",
            "1 of nothing*",
            "unknown",
            "sel_a | count() > 5",
            "sel_a near sel_b",
            "all of sel_a",
            "1 of",
            "not",
        ] {
            assert!(p(bad).is_err(), "{bad:?} was accepted");
        }
        assert!(p(&"(".repeat(5000)).is_err());
        assert!(p(&"not ".repeat(1500)).is_err());
        assert!(parse("1 of them or 1 of them", &names, &mut 6).is_ok());
        assert!(parse("1 of them or 1 of them", &names, &mut 5).is_err());
    }

    #[test]
    fn wildcard_names() {
        assert!(like("sel*", "selection"));
        assert!(like("*_x_*", "a_x_b"));
        assert!(!like("sel*x", "sel"));
        assert!(!like("aa*aa", "aaa"));
    }
}
