//! SQL statement classification, unusual-query heuristics and literal masking.

use std::sync::LazyLock;

use ilios_core::Severity;
use regex::Regex;

fn re(s: &str) -> Regex {
    // compile-time constant patterns, covered by tests
    #[allow(clippy::unwrap_used)]
    Regex::new(s).unwrap()
}

/// Replace string, dollar-quoted and numeric literals with `?`.
/// Double-quoted tokens are kept (identifiers in PostgreSQL / SQL Server).
pub fn mask_literals(sql: &str) -> String {
    let b: Vec<char> = sql.chars().collect();
    let mut out = String::with_capacity(sql.len());
    let mut i = 0;
    let ident = |c: char| c.is_alphanumeric() || c == '_' || c == '$' || c == '.';
    while i < b.len() {
        let c = b[i];
        // -- comments and /* */ comments are copied verbatim (heuristics need them)
        if c == '\''
            || ((c == 'E' || c == 'e' || c == 'N' || c == 'n' || c == 'B' || c == 'b' || c == 'X' || c == 'x')
                && b.get(i + 1) == Some(&'\'')
                && (i == 0 || !ident(b[i - 1])))
        {
            let mut j = if c == '\'' { i + 1 } else { i + 2 };
            while j < b.len() {
                if b[j] == '\\' {
                    j += 2;
                    continue;
                }
                if b[j] == '\'' {
                    if b.get(j + 1) == Some(&'\'') {
                        j += 2;
                        continue;
                    }
                    break;
                }
                j += 1;
            }
            out.push('?');
            i = j + 1;
            continue;
        }
        if c == '$' && (i == 0 || !ident(b[i - 1])) {
            // $tag$ ... $tag$
            if let Some(end) = b[i + 1..].iter().position(|&x| x == '$') {
                let tag: String = b[i..i + end + 2].iter().collect();
                if tag[1..tag.len() - 1].chars().all(|x| x.is_alphanumeric() || x == '_') {
                    let rest: String = b[i + tag.chars().count()..].iter().collect();
                    if let Some(close) = rest.find(&tag) {
                        out.push('?');
                        let consumed = tag.chars().count() + rest[..close].chars().count() + tag.chars().count();
                        i += consumed;
                        continue;
                    }
                }
            }
        }
        if c.is_ascii_digit() && (i == 0 || !ident(b[i - 1])) {
            let mut j = i;
            if c == '0' && matches!(b.get(i + 1), Some('x') | Some('X')) {
                j += 2;
                while j < b.len() && b[j].is_ascii_hexdigit() {
                    j += 1;
                }
            } else {
                while j < b.len() && (b[j].is_ascii_digit() || b[j] == '.' || b[j] == 'e' || b[j] == 'E') {
                    j += 1;
                }
            }
            if j >= b.len() || !(b[j].is_alphanumeric() || b[j] == '_') {
                out.push('?');
                i = j;
                continue;
            }
        }
        out.push(c);
        i += 1;
    }
    out
}

static PASSWORD_CLAUSE: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r#"(?i)(\b(?:password|identified\s+by|identified\s+with\s+\S+\s+(?:by|as))\s*(?:=\s*)?)('(?:[^'\\]|\\.|'')*'|"(?:[^"\\]|\\.)*"|\$\w*\$.*?\$\w*\$)"#,
    )
});

/// Always-on redaction of password clauses (even when literal masking is off).
pub fn redact_passwords(sql: &str) -> String {
    PASSWORD_CLAUSE.replace_all(sql, "${1}'***'").into_owned()
}

/// Remove leading comments/whitespace and collapse whitespace; uppercase.
fn head_upper(sql: &str) -> String {
    let mut s = sql.trim_start();
    loop {
        if let Some(r) = s.strip_prefix("--") {
            s = r.split_once('\n').map(|x| x.1).unwrap_or("").trim_start();
        } else if let Some(r) = s.strip_prefix("/*") {
            s = r.split_once("*/").map(|x| x.1).unwrap_or("").trim_start();
        } else if let Some(r) = s.strip_prefix('(') {
            s = r.trim_start();
        } else {
            break;
        }
    }
    s.split_whitespace().take(64).collect::<Vec<_>>().join(" ").to_ascii_uppercase()
}

/// Settings that influence classification.
#[derive(Debug, Clone, Default)]
pub struct ClassifyCfg {
    /// Lowercase table names (optionally schema-qualified) considered sensitive.
    pub sensitive_tables: Vec<String>,
    pub bulk_row_threshold: u64,
    /// Lowercase client application names of dump tools.
    pub dump_applications: Vec<String>,
}

/// Result of classifying a statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Class {
    pub action: &'static str,
    pub severity: Severity,
    pub tags: Vec<&'static str>,
    /// Statement command, e.g. `GRANT`, `DROP TABLE`.
    pub command: String,
}

static USER_CREATE: LazyLock<Regex> =
    LazyLock::new(|| re(r"^(CREATE (USER|ROLE|LOGIN)\b|(EXEC(UTE)? )?SP_ADDLOGIN\b|(EXEC(UTE)? )?SP_ADDUSER\b)"));
static USER_DELETE: LazyLock<Regex> =
    LazyLock::new(|| re(r"^(DROP (USER|ROLE|LOGIN)\b|(EXEC(UTE)? )?SP_DROPLOGIN\b|(EXEC(UTE)? )?SP_DROPUSER\b)"));
static PERMISSION: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"^(GRANT\b|REVOKE\b|DENY\b|ALTER (USER|ROLE|LOGIN|SERVER ROLE|DEFAULT PRIVILEGES|AUTHORIZATION)\b|RENAME USER\b|SET PASSWORD\b|SET ROLE\b|SET DEFAULT ROLE\b|(EXEC(UTE)? )?SP_(ADDROLEMEMBER|DROPROLEMEMBER|ADDSRVROLEMEMBER|DROPSRVROLEMEMBER|GRANTDBACCESS|REVOKEDBACCESS|PASSWORD|CHANGE_USERS_LOGIN)\b)",
    )
});
static HIGH_PRIV: LazyLock<Regex> = LazyLock::new(|| {
    re(r"\b(SUPERUSER|SYSADMIN|ALL PRIVILEGES|WITH GRANT OPTION|DB_OWNER|BYPASSRLS|CREATEROLE|SECURITYADMIN|SUPER\b|ON \*\.\*)")
});
static DDL: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"^((CREATE|ALTER|DROP)( OR REPLACE)?( UNIQUE)?( MATERIALIZED)? (TABLE|VIEW|INDEX|SCHEMA|DATABASE|FUNCTION|PROCEDURE|TRIGGER|SEQUENCE|EXTENSION|TYPE|EVENT|POLICY|DOMAIN|RULE|AGGREGATE|OPERATOR|TABLESPACE|PUBLICATION|SUBSCRIPTION|COLLECTION|SYNONYM|PACKAGE)\b|TRUNCATE\b|RENAME TABLE\b|COMMENT ON\b)",
    )
});
static TEMP_DDL: LazyLock<Regex> = LazyLock::new(|| re(r"^CREATE (GLOBAL |LOCAL )?(TEMP|TEMPORARY) "));
static ADMIN: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"^(VACUUM\b|ANALYZE\b|REINDEX\b|CLUSTER\b|CHECKPOINT\b|ALTER SYSTEM\b|SET GLOBAL\b|SET PERSIST\b|SHUTDOWN\b|KILL\b|FLUSH\b|RESET (MASTER|SLAVE|REPLICA)\b|CHANGE (MASTER|REPLICATION)\b|START (SLAVE|REPLICA)\b|STOP (SLAVE|REPLICA)\b|INSTALL (PLUGIN|COMPONENT)\b|UNINSTALL (PLUGIN|COMPONENT)\b|LOAD DATA\b|DBCC\b|BACKUP\b|RESTORE\b|RECONFIGURE\b|(EXEC(UTE)? )?SP_CONFIGURE\b|LOCK TABLES?\b|(CREATE|ALTER|DROP) SERVER\b|PURGE BINARY\b|LOAD EXTENSION\b|ALTER INSTANCE\b|SELECT PG_(TERMINATE_BACKEND|CANCEL_BACKEND|RELOAD_CONF|ROTATE_LOGFILE)\b)",
    )
});
static HIGH_ADMIN: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"^(ALTER SYSTEM|SP_CONFIGURE|EXEC(UTE)? SP_CONFIGURE|INSTALL|SHUTDOWN|SET GLOBAL (GENERAL_LOG|AUDIT|LOG_|SQL_LOG)|SET PERSIST (GENERAL_LOG|AUDIT)|PURGE BINARY|RESET MASTER)",
    )
});
static COPY_TO: LazyLock<Regex> = LazyLock::new(|| re(r"^(\\?COPY\b.*\bTO\b|SELECT\b.*\bINTO (OUTFILE|DUMPFILE)\b|BULK EXPORT\b)"));
static LIMITED: LazyLock<Regex> = LazyLock::new(|| re(r"\b(WHERE|LIMIT|TOP|FETCH FIRST|FETCH NEXT|OFFSET)\b"));

static STACKED: LazyLock<Regex> = LazyLock::new(|| {
    re(r"(?i);\s*(DROP|DELETE|INSERT|UPDATE|CREATE|ALTER|EXEC|EXECUTE|SHUTDOWN|GRANT|SELECT|DECLARE|TRUNCATE|WAITFOR|COPY)\b")
});
static UNION_SELECT: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)\bunion\b(\s+all)?\s+(/\*.*?\*/\s*)?select\b"));
static UNION_MARKERS: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)(null\s*,\s*null|(--|#)[^\n]*$|\bchar\s*\(|\bconcat(_ws)?\s*\(|0x[0-9a-f]{6,}|@@version|\bversion\s*\(\s*\)|\buser\s*\(\s*\)|information_schema|\bpg_catalog\b|\bsysobjects\b)",
    )
});
static TAUTOLOGY: LazyLock<Regex> =
    LazyLock::new(|| re(r#"(?i)('\s*or\s*'?[\w]+'?\s*=\s*'?[\w]+|\bor\s+(\d+)\s*=\s*\d+\b|\bor\s+true\b|'\s*(--|#))"#));
static TIME_BASED: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)(\b(sleep|pg_sleep|benchmark|dbms_lock\.sleep)\s*\(|\bwaitfor\s+delay\b)"));
static COMMENT_EVASION: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)(/\*!\d*|\w/\*[^*]*\*/\w|/\*\*/)"));
static SCHEMA_PROBE: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)\b(information_schema\.(tables|columns|schemata|routines)|pg_catalog\.pg_(tables|class|namespace|proc)|sys\.(objects|tables|columns|databases)|sysobjects|syscolumns|mysql\.innodb_table_stats|sqlite_master)\b",
    )
});
static PRIV_PROBE: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)(\bpg_(shadow|authid|user)\b|\bmysql\.(user|db|tables_priv|global_priv)\b|\bsys\.(sql_logins|server_principals|syslogins|server_role_members|database_principals)\b|\bhas_\w+_privilege\s*\(|\bis_srvrolemember\s*\(|\bis_member\s*\(|\bfn_my_permissions\s*\(|\bshow\s+grants\b|\bcurrent_setting\s*\(\s*'is_superuser'|\brolsuper\b|\buser_privileges\b|\bsyslogins\b)",
    )
});
static CMD_EXEC: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)(\bxp_cmdshell\b|\bsp_oacreate\b|\bprogram\s+'|\bsys_exec\s*\(|\bsys_eval\s*\(|\bxp_regwrite\b|\bsp_execute_external_script\b|\bopenrowset\s*\(|\bopendatasource\s*\()",
    )
});
static FILE_ACCESS: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)(\bpg_read_(binary_)?file\s*\(|\bpg_ls_dir\s*\(|\blo_(import|export)\s*\(|\bload_file\s*\(|\binto\s+(outfile|dumpfile)\b|\bbulk\s+insert\b|\bxp_dirtree\b)",
    )
});

/// Classify a statement. `masked` must be the literal-masked form of `sql`.
pub fn classify(sql: &str, application: Option<&str>, rows: Option<u64>, cfg: &ClassifyCfg) -> Class {
    let masked = mask_literals(sql);
    let head = head_upper(&masked);
    let command: String = head.split(' ').take(2).collect::<Vec<_>>().join(" ");
    let mut tags = heuristics(sql, &masked);
    let (mut action, mut sev) = if USER_CREATE.is_match(&head) {
        ("db_user_create", Severity::Medium)
    } else if USER_DELETE.is_match(&head) {
        ("db_user_delete", Severity::Medium)
    } else if PERMISSION.is_match(&head) {
        ("db_permission_change", if HIGH_PRIV.is_match(&sql.to_ascii_uppercase()) { Severity::High } else { Severity::Medium })
    } else if DDL.is_match(&head) && !TEMP_DDL.is_match(&head) {
        let s = if head.starts_with("DROP DATABASE") || head.starts_with("DROP SCHEMA") {
            Severity::High
        } else if head.starts_with("DROP ") || head.starts_with("TRUNCATE") {
            Severity::Medium
        } else {
            Severity::Low
        };
        ("db_schema_change", s)
    } else if COPY_TO.is_match(&head) {
        ("db_bulk_read", Severity::Medium)
    } else if ADMIN.is_match(&head) {
        ("db_admin_operation", if HIGH_ADMIN.is_match(&head) { Severity::High } else { Severity::Low })
    } else {
        ("db_query", Severity::Info)
    };
    if action == "db_query" {
        let app = application.map(|a| a.to_ascii_lowercase()).unwrap_or_default();
        let dump_app = !app.is_empty() && cfg.dump_applications.iter().any(|d| app.contains(d.as_str()));
        let big = rows.is_some_and(|r| cfg.bulk_row_threshold > 0 && r >= cfg.bulk_row_threshold);
        let unbounded_sensitive =
            head.starts_with("SELECT") && !LIMITED.is_match(&head) && touches_sensitive(&masked, &cfg.sensitive_tables);
        if dump_app || big || unbounded_sensitive {
            action = "db_bulk_read";
            sev = Severity::Medium;
            if dump_app {
                tags.push("dump_tool");
            }
            if unbounded_sensitive {
                tags.push("sensitive_table");
            }
        }
    }
    if tags.contains(&"sqli_suspected") || tags.contains(&"command_execution") {
        sev = sev.max(Severity::High);
    } else if tags.contains(&"privilege_probe") || tags.contains(&"file_access") {
        sev = sev.max(Severity::Medium);
    } else if !tags.is_empty() {
        sev = sev.max(Severity::Low);
    }
    Class { action, severity: sev, tags, command }
}

fn touches_sensitive(masked: &str, tables: &[String]) -> bool {
    if tables.is_empty() {
        return false;
    }
    let l = masked.to_ascii_lowercase();
    let Some(from) = l.find(" from ") else { return false };
    let tail = &l[from + 6..];
    tables.iter().any(|t| {
        tail.split(|c: char| !(c.is_alphanumeric() || c == '_' || c == '.' || c == '"' || c == '`' || c == '[' || c == ']'))
            .map(|w| w.trim_matches(['"', '`', '[', ']']))
            .any(|w| w == t || w.rsplit('.').next() == Some(t.as_str()))
    })
}

/// Unusual-query heuristics → tags.
pub fn heuristics(sql: &str, masked: &str) -> Vec<&'static str> {
    let mut tags = Vec::new();
    let trimmed = masked.trim().trim_end_matches(';');
    let stacked = STACKED.is_match(trimmed);
    let union = UNION_SELECT.is_match(masked) && UNION_MARKERS.is_match(sql);
    let tautology = TAUTOLOGY.is_match(sql);
    let time = TIME_BASED.is_match(sql);
    let evasion = COMMENT_EVASION.is_match(sql);
    let schema = SCHEMA_PROBE.is_match(sql);
    if stacked || union || tautology || time || evasion || (schema && UNION_SELECT.is_match(masked)) {
        tags.push("sqli_suspected");
    }
    if stacked {
        tags.push("stacked_query");
    }
    if schema {
        tags.push("schema_probe");
    }
    if PRIV_PROBE.is_match(sql) {
        tags.push("privilege_probe");
    }
    if CMD_EXEC.is_match(sql) {
        tags.push("command_execution");
    }
    if FILE_ACCESS.is_match(sql) {
        tags.push("file_access");
    }
    tags
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> ClassifyCfg {
        ClassifyCfg {
            sensitive_tables: vec!["customers".into(), "public.cards".into(), "cards".into()],
            bulk_row_threshold: 10_000,
            dump_applications: vec!["pg_dump".into(), "mysqldump".into()],
        }
    }

    #[test]
    fn classification_table() {
        let t: &[(&str, &str, Severity)] = &[
            ("CREATE USER bob WITH PASSWORD 'x'", "db_user_create", Severity::Medium),
            ("create role app login", "db_user_create", Severity::Medium),
            ("CREATE LOGIN eve WITH PASSWORD = 'P@ss'", "db_user_create", Severity::Medium),
            ("DROP USER IF EXISTS bob", "db_user_delete", Severity::Medium),
            ("GRANT SELECT ON t TO bob", "db_permission_change", Severity::Medium),
            ("GRANT ALL PRIVILEGES ON *.* TO 'x'@'%' WITH GRANT OPTION", "db_permission_change", Severity::High),
            ("ALTER ROLE bob SUPERUSER", "db_permission_change", Severity::High),
            ("REVOKE INSERT ON t FROM bob", "db_permission_change", Severity::Medium),
            ("EXEC sp_addsrvrolemember 'eve', 'sysadmin'", "db_permission_change", Severity::High),
            ("/* app */ CREATE TABLE t (id int)", "db_schema_change", Severity::Low),
            ("DROP TABLE customers", "db_schema_change", Severity::Medium),
            ("DROP DATABASE prod", "db_schema_change", Severity::High),
            ("TRUNCATE audit_log", "db_schema_change", Severity::Medium),
            ("CREATE TEMP TABLE x AS SELECT 1", "db_query", Severity::Info),
            ("ALTER SYSTEM SET log_statement = 'none'", "db_admin_operation", Severity::High),
            ("VACUUM ANALYZE t", "db_admin_operation", Severity::Low),
            ("EXEC sp_configure 'xp_cmdshell', 1", "db_admin_operation", Severity::High),
            ("SET GLOBAL general_log = 'OFF'", "db_admin_operation", Severity::High),
            ("SELECT pg_terminate_backend(123)", "db_admin_operation", Severity::Low),
            ("COPY customers TO '/tmp/c.csv'", "db_bulk_read", Severity::Medium),
            ("COPY t FROM '/tmp/in.csv'", "db_query", Severity::Info),
            ("SELECT * FROM customers", "db_bulk_read", Severity::Medium),
            ("SELECT * FROM public.cards", "db_bulk_read", Severity::Medium),
            ("SELECT * FROM customers WHERE id = 5", "db_query", Severity::Info),
            ("SELECT * FROM orders", "db_query", Severity::Info),
            ("SELECT * FROM t INTO OUTFILE '/tmp/x'", "db_bulk_read", Severity::Medium),
        ];
        for (sql, action, sev) in t {
            let c = classify(sql, None, None, &cfg());
            assert_eq!((c.action, c.severity), (*action, *sev), "{sql} → {c:?}");
        }
        let c = classify("SELECT * FROM orders", Some("pg_dump"), None, &cfg());
        assert_eq!(c.action, "db_bulk_read");
        assert!(c.tags.contains(&"dump_tool"));
        assert_eq!(classify("SELECT id FROM orders", None, Some(50_000), &cfg()).action, "db_bulk_read");
    }

    #[test]
    fn heuristics_table() {
        let t: &[(&str, &[&str])] = &[
            ("SELECT * FROM users WHERE id = 1; DROP TABLE users", &["sqli_suspected", "stacked_query"]),
            ("SELECT name FROM items WHERE id = -1 UNION SELECT NULL, NULL, version()--", &["sqli_suspected"]),
            ("SELECT * FROM users WHERE name = '' OR '1'='1'", &["sqli_suspected"]),
            ("SELECT * FROM users WHERE id = 1 OR 1=1", &["sqli_suspected"]),
            ("SELECT * FROM t WHERE id = 1 AND SLEEP(5)", &["sqli_suspected"]),
            ("SELECT 1; WAITFOR DELAY '0:0:5'", &["sqli_suspected"]),
            ("SEL/**/ECT * FROM users", &["sqli_suspected"]),
            ("SELECT /*!50000 user()*/", &["sqli_suspected"]),
            ("SELECT x FROM a WHERE 1=2 UNION SELECT table_name FROM information_schema.tables", &["sqli_suspected", "schema_probe"]),
            ("SELECT table_name FROM information_schema.tables", &["schema_probe"]),
            ("SELECT usename, passwd FROM pg_shadow", &["privilege_probe"]),
            ("SELECT user, authentication_string FROM mysql.user", &["privilege_probe"]),
            ("SHOW GRANTS FOR CURRENT_USER", &["privilege_probe"]),
            ("EXEC xp_cmdshell 'whoami'", &["command_execution"]),
            ("COPY t FROM PROGRAM 'id'", &["command_execution"]),
            ("SELECT pg_read_file('/etc/passwd')", &["file_access"]),
            ("SELECT * FROM orders WHERE note = 'a; DROP TABLE x'", &[]),
            ("SELECT a FROM t1 UNION SELECT a FROM t2", &[]),
            ("INSERT INTO t VALUES (1, 'x'); ", &[]),
        ];
        for (sql, want) in t {
            let got = heuristics(sql, &mask_literals(sql));
            for w in *want {
                assert!(got.contains(w), "{sql}: missing {w} in {got:?}");
            }
            if want.is_empty() {
                assert!(got.is_empty(), "{sql}: unexpected {got:?}");
            }
        }
        assert_eq!(classify("EXEC xp_cmdshell 'dir'", None, None, &cfg()).severity, Severity::High);
    }

    #[test]
    fn masking() {
        let t = [
            ("SELECT * FROM t WHERE a = 'x''y' AND b = 42", "SELECT * FROM t WHERE a = ? AND b = ?"),
            ("UPDATE t SET v = E'a\\'b', n = 3.14 WHERE id IN (1, 2)", "UPDATE t SET v = ?, n = ? WHERE id IN (?, ?)"),
            ("SELECT $$secret$$, $q$x$q$, col1, t2.c3 FROM t2", "SELECT ?, ?, col1, t2.c3 FROM t2"),
            (r#"SELECT "Name" FROM "T" WHERE x = 0x1F"#, r#"SELECT "Name" FROM "T" WHERE x = ?"#),
            ("CREATE USER bob WITH PASSWORD 'hunter2'", "CREATE USER bob WITH PASSWORD ?"),
        ];
        for (inp, want) in t {
            assert_eq!(mask_literals(inp), want, "{inp}");
        }
        assert_eq!(redact_passwords("ALTER USER x IDENTIFIED BY 'p4ss' REQUIRE SSL"), "ALTER USER x IDENTIFIED BY '***' REQUIRE SSL");
        assert_eq!(redact_passwords("CREATE ROLE a PASSWORD 'abc' LOGIN"), "CREATE ROLE a PASSWORD '***' LOGIN");
        assert_eq!(redact_passwords("CREATE LOGIN e WITH PASSWORD = 'P@ss'"), "CREATE LOGIN e WITH PASSWORD = '***'");
    }
}
