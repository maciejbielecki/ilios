//! What everybody removes from text before it is stored or sent: passwords,
//! tokens and keys in the forms in which programs commonly print them.
//!
//! These are heuristics. Ordinary text has to stay readable, because people
//! and detection rules read it: "password changed for user bob" is not a
//! secret, so a word after "password" without `=` or `:` counts only when it
//! is quoted, follows an option (`--password x`) or looks made up (`hunter2`).

use std::borrow::Cow;
use std::sync::LazyLock;

use regex::{Captures, Regex, RegexSet};

/// Replacement text.
pub const REDACTED: &str = "[REDACTED]";

/// The built-in patterns up to version 0.1.3, some of which are stored in
/// policies. [`text`] covers all of them and more. As patterns of a policy
/// they would do harm: the first takes the word after "password" in any
/// sentence.
pub const SUPERSEDED: [&str; 3] = [
    r#"(?i)(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|authorization)(\s*[=:]\s*|\s+)("[^"]*"|'[^']*'|\S+)"#,
    r"(?i)://[^/\s:@]+:[^/\s@]+@",
    r"(?i)bearer\s+[a-z0-9._~+/=-]{16,}",
];

/// The end of a name whose value is a secret.
const NAME: &str = r"(?:pass(?:word|wd|phrase|wort)|pwd|secret|token|(?:api|access|private|subscription|encryption|signing)[ _-]?key|authorization|(?:php|j)sessionid|phpsessid)(?:[_-]?(?:key|value|hash))?";

/// A quoted value, also with escaped quotes and when the text was cut off.
const QUOTED: &str = r#"\\{2,}"[^"]*(?:"|$)|\\"(?:[^"\\]|\\\\\\"|\\\\|\\[^"\\])*(?:\\"|$)|"(?:[^"\\]|\\.)*(?:"|$)|'(?:[^'\\]|\\.)*(?:'|$)"#;

/// What may stand between `Authorization:` and the secret.
const SCHEME: &str = r"\[?(?:(?:bearer|basic|token|negotiate|ntlm|apikey)\s+)?";

/// A pattern and what replaces a match; groups of the pattern are kept.
struct Pattern {
    src: String,
    with: &'static str,
    /// Also for paths and names, which are full of telling words.
    names: bool,
}

fn patterns() -> Vec<Pattern> {
    let all = |src: String| Pattern { src, with: REDACTED, names: true };
    let text = |src: String| Pattern { src, with: REDACTED, names: false };
    let after = |src: &str| Pattern { src: src.into(), with: "${1}[REDACTED]", names: false };
    vec![
        all(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)".into()),
        // Schemes with several words: Digest username="…", response="…"
        all(r#"authorization\\*["']?\s*[:=]\s*\\*["']?(?:digest|aws4-hmac-sha256|signature|oauth|hawk)\s(?:[^\r\n"'\\]|\\.|"[^"\r\n]*")*"#.into()),
        // "--password", "x" in a list of arguments
        text(format!(r#"\\*["']--?[\w-]*(?:{NAME}|pass)\\*["'],\s*(?:{QUOTED})"#)),
        // "password": "x", also with an object or a list, which is searched for its end three levels deep
        all(format!(
            r#"\\*["'][\w .$-]*(?:{NAME}|cookie)s?\\*["']\s*(?::|=>?)\s*(?:{QUOTED}|\{{(?:[^{{}}]|\{{(?:[^{{}}]|\{{[^{{}}]*\}})*\}})*\}}|\[(?:[^\[\]]|\[[^\[\]]*\])*\]|[\{{\[][\s\S]*)"#
        )),
        // "password": 123
        all(format!(r#"\\*["'][\w .$-]*(?:{NAME}|cookie)\\*["']\s*(?::|=>?)\s*[^\s,}}\]]+"#)),
        // <password>x</password>, <add key="ApiKey" value="x"/>
        text(format!(r"<[\w:.-]*{NAME}(?:\s[^<>]*)?>[^<]+")),
        text(format!(r#"\b(?:key|name)\s*=\s*"[\w:. -]*{NAME}"\s+value\s*=\s*"[^"]*""#)),
        text(r#"(?:set-)?cookie\\*["']?\s*[:=]\s*\[?[^\s=;"']+=[^\r\n"']*"#.into()),
        // password=x, X-Api-Key: x, Authorization: Bearer x
        all(format!(r#"(?<name>{NAME})\\*["']?\s*(?::=|=>|[=:])\s*(?:{QUOTED}|(?<value>{SCHEME}[^\s"']\S*|\S+))"#)),
        all(r#"://[^/\s:@"']*:[^/\s"']+@"#.into()),
        all(r"bearer\s+(?:[a-z0-9._~+/=-]{16,}|[a-z._~+/=-]*[0-9][a-z0-9._~+/=-]{5,})".into()),
        // Signed addresses
        text(r#"[?&](?:x-amz-|x-goog-)?sig(?:nature)?=[^&\s"']+"#.into()),
        after(r"((?:[_-]|\s/)pass\s*[:=]\s*)\S+"),
        after(r"(\bpass:)[^\s:]\S*"),
        // Options of programs
        after(r#"(\bcurl\b[^\r\n|;]*?\s(?:-u|--user|--proxy-user)[\s=]*["']?[^\s:"']+:)[^\s"']+"#),
        after(r"(\b(?:mysql|mariadb)[a-z-]*(?:\.exe)?\b[^\r\n|;]*?\s(?-i:-p))[^\s-]\S*"),
        after(r"(\bsshpass\s+-p\s*)\S+"),
        after(r"(\b(?:plink|pscp|psftp)(?:\.exe)?\b[^\r\n|;]*?\s-pw\s+)\S+"),
        after(r"(\bpsexec(?:64)?(?:\.exe)?\b[^\r\n]*?\s-p\s+)\S+"),
        after(r"(\bschtasks(?:\.exe)?\b[^\r\n]*?\s/r?p\s+)[^\s/]\S*"),
        after(r#"(\bnet1?(?:\.exe)?"?\s+user\s+(?:"[^"]+"|[^\s/"]\S*)\s+)[^\s/*]\S*"#),
        after(r#"(\bnet1?(?:\.exe)?"?\s+use\s+(?:(?:[a-z]:|\*)\s+)?"?\\\\\S+\s+)[^\s/*]\S*"#),
        after(r#"(ConvertTo-SecureString\s+(?:-String\s+)?)(?:'[^']*'|"[^"]*"|\S+)"#),
        // --token x
        after(&format!(r#"((?:^|[\s"'(=,])--?[\w-]*?){NAME}\s+(?:{QUOTED}|\S+)"#)),
        after(r"((?:^|\s)--?[\w-]*?)pass\s+\S+"),
        // IDENTIFIED BY 'x', password "x", password hunter2
        text(format!(r"(?:identified\s+by|pass(?:word|wd|phrase|wort)|pwd|secret)\s+(?:{QUOTED})")),
        text(
            r"(?:pass(?:word|wd|phrase|wort)|pwd|secret|token|api[_-]?key|access[_-]?key)\s+(?:W*[0-9]X{5,}|W{5,}[0-9]X*|W+[0-9]X{3,})"
                .replace('W', r"[^\s0-9\\/]")
                .replace('X', r"[^\s\\/]"),
        ),
        // Keys and tokens with a known form
        all(r"\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]*".into()),
        all(r"\b(?:gh[pousr]_[a-z0-9]{30,}|github_pat_\w{20,}|glpat-[\w-]{20,}|xox[abeprs]-[a-z0-9-]{10,}|sk-[\w-]{20,}|[rs]k_live_[a-z0-9]{16,})".into()),
    ]
}

struct Patterns {
    /// Finds out in one pass which of `each` are worth running.
    set: RegexSet,
    each: Vec<(Regex, &'static str)>,
}

impl Patterns {
    fn new(list: impl Iterator<Item = Pattern>) -> Patterns {
        let (sources, with): (Vec<String>, Vec<&'static str>) = list.map(|p| (format!("(?i){}", p.src), p.with)).unzip();
        // Constants, compiled by the tests.
        #[allow(clippy::expect_used)]
        Patterns {
            set: regex::RegexSetBuilder::new(&sources).size_limit(1 << 26).build().expect("valid patterns"),
            each: sources.iter().map(|s| Regex::new(s).expect("a valid pattern")).zip(with).collect(),
        }
    }

    fn apply<'a>(&self, s: &'a str) -> Cow<'a, str> {
        let mut out = Cow::Borrowed(s);
        for i in self.set.matches(s) {
            let (re, with) = &self.each[i];
            let new = re.replace_all(&out, |c: &Captures| {
                let mut r = String::new();
                if is_ordinary(c) {
                    r.push_str(&c[0])
                } else {
                    c.expand(with, &mut r)
                }
                r
            });
            if let Cow::Owned(n) = new
                && n != *out
            {
                out = Cow::Owned(n);
            }
        }
        out
    }
}

/// The program `passwd` in the log of a Linux computer:
/// `passwd: pam_unix(passwd:chauthtok): password changed for bob`.
fn is_ordinary(c: &Captures) -> bool {
    let is = |g: &str, f: fn(&str) -> bool| c.name(g).is_some_and(|m| f(&m.as_str().to_ascii_lowercase()));
    is("name", |n| n == "passwd") && is("value", |v| v == "password" || v.starts_with("chauthtok") || v.starts_with("pam_"))
}

/// Free text without secrets; borrowed when there was none.
pub fn text(s: &str) -> Cow<'_, str> {
    static ALL: LazyLock<Patterns> = LazyLock::new(|| Patterns::new(patterns().into_iter()));
    ALL.apply(s)
}

/// The same for a path or a name, which may contain words such as "password"
/// (`…\1Password 7\1Password.exe`): only what is unmistakable is removed.
pub fn name(s: &str) -> Cow<'_, str> {
    static NAMES: LazyLock<Patterns> = LazyLock::new(|| Patterns::new(patterns().into_iter().filter(|p| p.names)));
    NAMES.apply(s)
}

/// Whether the value stored under this name is a secret as a whole. `plural`
/// also counts "tokens", which can be a number of tokens.
pub fn is_secret_name(name: &str, plural: bool) -> bool {
    #[allow(clippy::expect_used)]
    static ONE: LazyLock<Regex> = LazyLock::new(|| Regex::new(&format!(r"(?i)(?:{NAME}|cookie)\s*$")).expect("a valid pattern"));
    #[allow(clippy::expect_used)]
    static MANY: LazyLock<Regex> = LazyLock::new(|| Regex::new(&format!(r"(?i)(?:{NAME}|cookie)s\s*$")).expect("a valid pattern"));
    ONE.is_match(name) || plural && MANY.is_match(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn common_forms_of_secrets_are_removed() {
        for s in [
            "Authorization: Bearer S3CR",
            "authorization=Basic S3CR=",
            "Authorization: S3CR",
            "GET / Authorization:Bearer S3CR/x+y== from 10.0.0.1",
            r#"curl -H "Authorization: Bearer S3CR" https://a.example/x"#,
            r#"["curl","-H","Authorization: Basic S3CR","https://a.example/x"]"#,
            r#"Authorization: Digest username="bob", realm="a", response="S3CR""#,
            "Authorization: AWS4-HMAC-SHA256 Credential=AKIA/1/s3, SignedHeaders=host, Signature=S3CR",
            "map[Authorization:[Bearer S3CR] Accept:[*/*]]",
            "X-Auth-Token: Bearer S3CR",
            r#"{"user":"bob","password":"S3CR"}"#,
            r#"{ "password" : "a \" S3CR" , "user" : "bob" }"#,
            r#"{"token":"S3CR"}"#,
            r#"{"token":12345,"n":1}"#,
            r#"{"access_token" : "S3CR","expires_in":3600}"#,
            r#"{"Authorization":["Bearer S3CR"],"Accept":["*/*"]}"#,
            r#"{"password":{"value":"S3CR","salt":{"a":"S3CR"}},"user":"bob"}"#,
            r#"{"passwords":["S3CR","S3CR two"],"user":"bob"}"#,
            r#"{"secret":{"a":{"b":{"c":{"d":"S3CR"}}}}}"#,
            r#"{"msg":"{\"token\":\"S3CR\",\"user\":\"bob\"}"}"#,
            r#"{"msg":"{\"token\": \"a\\\" S3CR\"}"}"#,
            r#"{"m":"{\"m\":\"{\\\"token\\\":\\\"S3CR\\\"}\"}"}"#,
            r#"cut off {"password":"S3CR and more"#,
            r#"cut off {"password":{"value":"S3CR"#,
            r#"cut off {\"password\":\"S3CR and more"#,
            "{'password': 'S3CR', 'user': 'bob'}",
            r#"{:password=>"S3CR", "api_key"=>"S3CR"}"#,
            r#"['mysql', '--password', 'S3CR two']"#,
            "X-Api-Key: S3CR",
            "Ocp-Apim-Subscription-Key: S3CR",
            "tool --password=S3CR --quiet",
            "tool --password S3CR --quiet",
            "tool --client-secret 'S3CR two' --quiet",
            "tool -Token S3CR",
            "tool /password:S3CR",
            "tool --db-pass S3CR",
            "PGPASSWORD=S3CR psql",
            "MYSQL_PASS=S3CR x",
            "SECRET_KEY = 'S3CR'",
            "grant_type=x&client_secret=S3CR&a=b",
            "AWS_SECRET_ACCESS_KEY=S3CR",
            "password: S3CR",
            "password hunter2S3CR",
            "Cookie: sid=S3CR; theme=dark",
            "Set-Cookie: PHPSESSID=S3CR; HttpOnly",
            "Server=db;User ID=sa;Password=S3CR;",
            "<Password>S3CR</Password>",
            r#"<add key="ApiKey" value="S3CR"/>"#,
            "postgres://bob:S3CR@db/x",
            "redis://:S3CR@db",
            "amqp://bob:p@S3CR@db",
            "https://x.blob.core.windows.net/a?sv=1&sig=S3CR",
            "ALTER USER bob IDENTIFIED BY 'S3CR'",
            "ALTER ROLE bob WITH PASSWORD 'S3CR'",
            "curl -s -u bob:S3CR https://a.example",
            "mysqldump -u root -pS3CR db",
            "sshpass -p S3CR ssh a",
            "plink.exe -ssh a -pw S3CR",
            "net user bob S3CR /add",
            r"net use Z: \\srv\share S3CR /user:bob",
            "ConvertTo-SecureString 'S3CR' -AsPlainText -Force",
            "-----BEGIN RSA PRIVATE KEY-----\nS3CR\n-----END RSA PRIVATE KEY-----",
            "openssl rsa -passin pass:S3CR",
            "jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxS3CR.S3CRx",
        ] {
            let r = text(s);
            assert!(!r.contains("S3CR") && !r.contains("12345") && r.contains(REDACTED), "{s}\n→ {r}");
            assert_eq!(text(&r), r, "a second time");
        }
    }

    /// The rest of the text is still there.
    #[test]
    fn only_the_secret_is_removed() {
        for (s, want) in [
            (r#"{"user":"bob","password":"x","ip":"10.0.0.1"}"#, r#"{"user":"bob",[REDACTED],"ip":"10.0.0.1"}"#),
            (r#"{"password":{"value":"x"},"user":"bob"}"#, r#"{[REDACTED],"user":"bob"}"#),
            (r#"{\"token\":\"abc\",\"user\":\"bob\"}"#, r#"{[REDACTED],\"user\":\"bob\"}"#),
            (r#"{"token":5,"user":"bob"}"#, r#"{[REDACTED],"user":"bob"}"#),
            (r#"curl -H 'Cookie: a=b' https://a.example/x"#, r#"curl -H '[REDACTED]' https://a.example/x"#),
            ("net user bob Secret1 /add", "net user bob [REDACTED] /add"),
            ("curl -u bob:x https://a.example", "curl -u bob:[REDACTED] https://a.example"),
            ("sh --token s3cr3t -x", "sh --[REDACTED] -x"),
        ] {
            assert_eq!(text(s), want, "{s}");
        }
    }

    #[test]
    fn ordinary_text_stays() {
        for s in [
            "password changed for user bob",
            "pam_unix(passwd:chauthtok): password changed for bob",
            "passwd: password updated successfully",
            "Accepted password for ann from 10.0.0.1 port 50000 ssh2",
            "Failed password for invalid user admin from 10.0.0.1 port 22 ssh2",
            "Authentication token is no longer valid; new one required",
            "authorization failed for user bob",
            "Bearer authentication failed",
            "syntax error near unexpected token in line 5",
            r#"{"usage":{"total_tokens":1500,"max_tokens":4096}}"#,
            r#"{"token_type":"access","password_changed":true}"#,
            "the cookie was not set",
            r"C:\Program Files\1Password 7\1Password.exe",
            "/etc/ilios/token.d/readme",
            "net user bob /add",
            r"net use Z: \\srv\share",
            "net user /domain",
            "curl -u bob https://a.example",
            "mysql -h db -P 3306 --protocol tcp",
            "3 tests pass, 0 fail; bypass: none",
            "http://a.example:8080/x",
            "2026-01-01T10:00:00Z INFO GET /api/v1/tokens 200",
        ] {
            assert!(matches!(text(s), Cow::Borrowed(_)), "{s}\n→ {}", text(s));
            assert!(matches!(name(s), Cow::Borrowed(_)), "as a name: {s}\n→ {}", name(s));
        }
        assert_eq!(name("/srv/tool --password hunter22"), "/srv/tool --password hunter22");
    }

    #[test]
    fn names_of_secrets() {
        for n in [
            "password",
            "DefaultPassword",
            "db_password",
            "client_secret",
            "X-Api-Key",
            "accessToken",
            "PGPASSWORD",
            "http_cookie",
            "password_hash",
        ] {
            assert!(is_secret_name(n, false), "{n}");
        }
        for n in ["secret.type", "token_type", "LimitBlankPasswordUse", "password_changed", "user", "tokens", "key"] {
            assert!(!is_secret_name(n, false), "{n}");
        }
        assert!(is_secret_name("tokens", true) && !is_secret_name("total", true));
    }

    /// What the earlier patterns removed is removed still, except for ordinary
    /// words after "password" and the like.
    #[test]
    fn earlier_patterns_are_covered() {
        assert_eq!(crate::agent::default_redactions(), SUPERSEDED);
        let old: Vec<Regex> = SUPERSEDED.iter().map(|p| Regex::new(p).unwrap()).collect();
        for s in [
            "login with password=hunter2 ok",
            "api_key: zzz",
            "raw secret=xyz",
            "curl -H 'X-Auth: Bearer abcdefghijklmnopqrstuvwxyz' https://u:pw@host/x",
            r"C:\u.exe --token abc123 --quiet",
            "sync https://bob:hunter2@host/x",
        ] {
            let was = old.iter().fold(s.to_string(), |t, r| r.replace_all(&t, REDACTED).into_owned());
            assert_eq!(text(s), was);
        }
    }

    /// A long line without secrets must not become slow.
    #[test]
    fn long_text_is_no_problem() {
        let long = "password token secret {[(\"' ".repeat(20_000);
        let t = std::time::Instant::now();
        let _ = text(&long);
        assert!(t.elapsed().as_secs() < 20, "{:?}", t.elapsed());
    }
}
