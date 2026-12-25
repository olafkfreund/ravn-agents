//! Deterministic secret redaction for event text that is sent to an
//! inference endpoint (#213). Best-effort: a rule may hide a harmless
//! value; it must not let a listed kind of secret through.

use std::borrow::Cow;
use std::sync::LazyLock;

use regex::Regex;

const MARK: &str = "[REDACTED]";

/// Key names whose value is a secret. A bare `PWD=` is the working directory;
/// `pass`, `psk` and `auth` count only as a whole word (`DB_PASS`, not `passed`).
const KEY: &str = r"password|passwd|passphrase|secret|token|credential|api[_-]?key|access[_-]?key|private[_-]?key|account[_-]?key|preshared[_-]?key|[_.-]pwd|(?:\b|_)(?:pass|psk)\b|_auth\b";

/// The value after a key or a flag: an earlier marker, a quoted string (to the
/// end of the line when the closing quote is cut off), or all up to the next
/// space, because a password may hold `;`, `,` or `&`.
const VALUE: &str = r#"\[REDACTED\]|"(?:[^"\\\n]|\\.)*"?|'[^'\n]*'?|[^\s"']+"#;

static RULES: LazyLock<Vec<(Regex, &'static str)>> = LazyLock::new(|| {
    let rules: Vec<(String, &'static str)> = vec![
        // PEM private key; a block with no END line is cut to the end of the text.
        (r"-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----(?s:.*?)(?:-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----|\z)".into(), MARK),
        // A Digest value has several quoted parts (nonce, response): take
        // the rest of the line.
        (r#"(?i)\b((?:proxy-)?authorization["']?[ \t]*[:=][ \t]*["']?digest[ \t]+)[^\n]*"#.into(), "${1}[REDACTED]"),
        // Authorization headers, with or without a scheme word; the value
        // may open with a quote (JSON).
        (r#"(?i)\b((?:proxy-)?authorization["']?[ \t]*[:=][ \t]*["']?(?:(?:bearer|basic|digest|token|negotiate)[ \t]+)?)[^\s"',;]+"#.into(), "${1}[REDACTED]"),
        (r"(?i)\b(bearer|basic)[ \t]+[A-Za-z0-9._~+/=-]{16,}".into(), "${1} [REDACTED]"),
        // key=value, key: value, "key": "value", key => value, key := value.
        // Spaces and tabs only around the separator, so a key at the end of
        // a line never eats the next line.
        (format!(r#"(?i)([\w.-]*(?:{KEY})[\w.-]*["']?[ \t]*[:=]+>?[ \t]*)(?:{VALUE})"#), "${1}[REDACTED]"),
        // --password value, --password "two words"
        (format!(r#"(?i)(--[\w-]*(?:{KEY})[\w-]*[ \t]+)(?:{VALUE})"#), "${1}[REDACTED]"),
        // The URL rules run after key=value: a URL with a port must not take
        // a later `password=P@ss` for its credentials.
        // A URL cut by a length limit (`…`): its `@` may be in the part cut off.
        (r#"\b([A-Za-z][A-Za-z0-9+.-]*://)[^\s"']*(\n?…)"#.into(), "${1}[REDACTED]${2}"),
        // Connection strings and URLs: scheme://user:password@host. The
        // password may hold `/` or `@`: take all up to the last `@` of the word.
        (r#"\b([A-Za-z][A-Za-z0-9+.-]*://)[^\s/:@"']*:[^\s"']*@"#.into(), "${1}[REDACTED]@"),
        // A user part without a password: scheme://token@host
        (r#"\b([A-Za-z][A-Za-z0-9+.-]*://)[^/\s"',;]+@"#.into(), "${1}[REDACTED]@"),
        // crypt(3) password hashes (/etc/shadow, htpasswd)
        (r"\$(?:1|2[aby]?|5|6|y|apr1|argon2(?:id|i|d))\$[./A-Za-z0-9$=,+-]{8,}".into(), MARK),
        // Tokens with a known shape: AWS, GitHub, GitLab, Slack, sk-, Google,
        // JWT, Stripe, npm, age, Slack webhook.
        (r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b".into(), MARK),
        (r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})".into(), MARK),
        (r"\bglpat-[A-Za-z0-9_-]{20,}".into(), MARK),
        (r"\bxox[abprs]-[A-Za-z0-9-]{10,}".into(), MARK),
        (r"\bsk-[A-Za-z0-9_-]{20,}".into(), MARK),
        (r"\bAIza[0-9A-Za-z_-]{35}".into(), MARK),
        (r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*".into(), MARK),
        (r"\b(?:[sr]k_(?:live|test)_[A-Za-z0-9]{16,}|npm_[A-Za-z0-9]{36,}|AGE-SECRET-KEY-1[A-Z0-9]{20,})".into(), MARK),
        (r#"\b(https://hooks\.slack\.com/services/)[^\s"']+"#.into(), "${1}[REDACTED]"),
    ];
    rules
        .into_iter()
        .map(|(re, with)| (Regex::new(&re).expect("redaction rule compiles"), with))
        .collect()
});

/// Replace secrets in `text` with `[REDACTED]`, keeping the key name, the
/// URL scheme and host, and the header name.
pub fn redact(text: &str) -> String {
    let mut out = Cow::Borrowed(text);
    for (re, with) in RULES.iter() {
        if let Cow::Owned(s) = re.replace_all(&out, *with) {
            out = Cow::Owned(s);
        }
    }
    out.into_owned()
}

#[cfg(test)]
mod tests {
    use super::redact;

    /// A vendor-shaped token built at run time: no complete token literal in the source.
    fn shaped(prefix: &str, n: usize) -> String {
        format!("{prefix}{}", "Ab1".repeat(n))
    }

    /// A key block in a diff, built from its label: no complete block literal in the source.
    fn pem(label: &str, end: bool) -> String {
        let mut s = format!("+-----BEGIN {label}-----\n+b3BlbnNzaC1rZXktdjEFixtureBody213\n");
        if end {
            s.push_str(&format!("+-----END {label}-----\n unchanged line\n"));
        }
        s
    }

    #[test]
    fn redacts_every_listed_kind_of_secret() {
        let pw = "Fixture-Pw-213";
        let cases: Vec<(String, &str)> = vec![
            ("connect postgres://app:Fixture-Pw-213@db.internal:5432/app failed".into(), pw),
            ("redis://:Fixture-Pw-213@cache:6379/0".into(), pw),
            ("git clone https://x-access-token:Fixture-Pw-213@github.com/o/r".into(), pw),
            ("postgres://app:p@ss-Fixture-Pw-213@db:5432/app".into(), "ss-"),
            ("postgres://app:pa/ss-Fixture-Pw-213@db:5432/app".into(), "pa/ss"),
            (r#"parse "postgres://app:pa/Fixture-Pw-213@db:5432/app": invalid port"#.into(), pw),
            ("https://tok-Fixture-Pw-213@github.com/o/r".into(), pw),
            ("curl -H 'Authorization: Bearer fixture213fixture213' https://api".into(), "fixture213fixture213"),
            ("Authorization: Basic Zml4dHVyZTpmaXh0dXJl".into(), "Zml4dHVyZTpmaXh0dXJl"),
            (r#"Authorization: Digest username="bob", nonce="Fixture-Nonce-213", response="Fixture-Resp-213""#.into(), "Fixture-Nonce-213"),
            (r#"Authorization: Digest username="bob", nonce="Fixture-Nonce-213", response="Fixture-Resp-213""#.into(), "Fixture-Resp-213"),
            ("authorization=shortTok1".into(), "shortTok1"),
            (r#"{"Authorization": "Bearer shortTok1"}"#.into(), "shortTok1"),
            (r#"{"Authorization": "Token abc123456"}"#.into(), "abc123456"),
            (r#"{"proxy-authorization":"Fixture-Hdr-213"}"#.into(), "Fixture-Hdr-213"),
            ("got header bearer fixture213fixture213fixture213 from client".into(), "fixture213fixture213fixture213"),
            ("Environment=DB_PASSWORD=Fixture-Pw-213".into(), pw),
            (r#"+password: "two words 213""#.into(), "two words 213"),
            (r#"{"user":"bob","api_key":"Fixture-Key-213","n":1}"#.into(), "Fixture-Key-213"),
            ("Server=db;User Id=sa;Password=Fixture-Pw-213;Encrypt=true".into(), pw),
            ("AccountName=x;AccountKey=Rml4dHVyZTIxMw==;EndpointSuffix=core".into(), "Rml4dHVyZTIxMw=="),
            ("aws_secret_access_key = Fixture/Secret+213".into(), "Fixture/Secret+213"),
            ("MYSQL_PWD=Fixture-Pw-213 mysqldump".into(), pw),
            ("mysql --password Fixture-Pw-213 -h db".into(), pw),
            (r#"mysql --password "two words 213" -h db"#.into(), "words 213"),
            ("mysql --password 'two words 213' -h db".into(), "words 213"),
            ("vault login --token=Fixture-Tok-213".into(), "Fixture-Tok-213"),
            ("client_secret: Fixture-Sec-213".into(), "Fixture-Sec-213"),
            ("+root:$6$saltsalt$Fixturehash213Fixturehash213:19000:0:99999:7:::".into(), "Fixturehash213"),
            (format!("key AKIA{} used", "ABCDEFGHIJKLMNOP"), "ABCDEFGHIJKLMNOP"),
            (shaped("ghp_", 12), "Ab1Ab1Ab1"),
            (shaped("github_pat_", 10), "Ab1Ab1Ab1"),
            (shaped("glpat-", 8), "Ab1Ab1Ab1"),
            (shaped("xoxb-", 6), "Ab1Ab1Ab1"),
            (shaped("sk-", 10), "Ab1Ab1Ab1"),
            (shaped("AIza", 11) + "Ab", "Ab1Ab1Ab1"),
            (format!("eyJ{0}.eyJ{0}.{0}", "hbGciOiJIUzI1NiJ9"), "hbGciOiJIUzI1NiJ9"),
            (pem("OPENSSH PRIVATE KEY", true), "FixtureBody213"),
            (pem("RSA PRIVATE KEY", false), "FixtureBody213"),
            (pem("PGP PRIVATE KEY BLOCK", true), "FixtureBody213"),
            // A URL with a port, then a key whose value holds `@` (claude-diff r1 F3).
            (r#"{"level":"error","url":"http://api:8080","password":"P@ssw0rdTail213"}"#.into(), "ssw0rdTail213"),
            ("https://host:8443/login?user=bob&password=P@ssw0rdTail213".into(), "ssw0rdTail213"),
            ("url=http://api:8080,password=P@ssw0rdTail213".into(), "ssw0rdTail213"),
            ("jdbc:sqlserver://host:1433;database=x;password=P@ssw0rdTail213".into(), "ssw0rdTail213"),
            // A URL or a quoted value cut by a length limit (F2).
            ("app.service: error connecting: postgres://app_user:Sup3rS3cretPassw0…".into(), "Sup3rS3cret"),
            ("+DATABASE_URL=postgres://app_user:Sup3rS3cretPassw0\n… (diff truncated)".into(), "Sup3rS3cret"),
            ("https://tok-Fixture-Pw-213…".into(), pw),
            (r#"app.service: login failed password: "two wor…"#.into(), "two wor"),
            // Values with `;`, `&`, `,` or an escaped quote; other separators (F4).
            ("DB_PASSWORD=Xk3;f9&Lq,2zz".into(), "f9&Lq"),
            ("password => 'Hunter2secretval'".into(), "Hunter2secretval"),
            (r#"password := "Hunter2secretval""#.into(), "Hunter2secretval"),
            (r#"if password == "Hunter2secretval""#.into(), "Hunter2secretval"),
            (r#"{"password": "ab\"Hunter2secretval"}"#.into(), "Hunter2secretval"),
            // More key names and token shapes (F5).
            ("DB_PASS=Fixture-Pw-213".into(), pw),
            ("SMTP_PASS=Fixture-Pw-213".into(), pw),
            ("REDIS_AUTH=Fixture-Pw-213".into(), pw),
            (r#"psk="Fixture-Pw-213""#.into(), pw),
            ("PresharedKey = Rml4dHVyZTIxMw==".into(), "Rml4dHVyZTIxMw=="),
            (shaped("sk_live_", 8), "Ab1Ab1Ab1"),
            (shaped("npm_", 12), "Ab1Ab1Ab1"),
            (format!("AGE-SECRET-KEY-1{}", "QPZRY9X8".repeat(7)), "QPZRY9X8"),
            (format!("https://hooks.slack.com/services/T{0}/B{0}/{0}", "Ab1Ab1Ab1"), "Ab1Ab1Ab1"),
            ("bob:$apr1$saltsalt$Fixturehash213Fixtu".into(), "Fixturehash213"),
            // A marker followed by `}`: the second pass must leave the `}` (F7).
            (r#"{"url":"http://api:8080/v1","password":"Fixture-Pw-213"}"#.into(), pw),
        ];
        let mut failed = Vec::new();
        for (text, secret) in &cases {
            let out = redact(text);
            if out.contains(secret) || !out.contains("[REDACTED]") || redact(&out) != out {
                failed.push(format!("{text:?} -> {out:?}"));
            }
        }
        assert!(
            failed.is_empty(),
            "not redacted, or not stable on a second pass:\n{}",
            failed.join("\n")
        );
    }

    #[test]
    fn keeps_context_around_a_secret() {
        for (text, want) in [
            (
                "connect postgres://app:Fixture-Pw-213@db.internal:5432/app failed",
                "connect postgres://[REDACTED]@db.internal:5432/app failed",
            ),
            (
                "curl -H 'Authorization: Bearer fixture213fixture213' https://api",
                "curl -H 'Authorization: Bearer [REDACTED]' https://api",
            ),
            (
                r#"{"Authorization": "Bearer shortTok1"}"#,
                r#"{"Authorization": "Bearer [REDACTED]"}"#,
            ),
            (
                // An unquoted value runs to the next space: it may hold `;`.
                "Server=db;User Id=sa;Password=Fixture-Pw-213;Encrypt=true",
                "Server=db;User Id=sa;Password=[REDACTED]",
            ),
            (
                r#"{"level":"error","url":"http://api:8080","password":"P@ssw0rdTail213"}"#,
                r#"{"level":"error","url":"http://api:8080","password":[REDACTED]}"#,
            ),
            (
                "https://host:8443/login?user=bob&password=P@ssw0rdTail213",
                "https://host:8443/login?user=bob&password=[REDACTED]",
            ),
            (
                "error connecting: postgres://app_user:Sup3rS3cretPassw0…",
                "error connecting: postgres://[REDACTED]…",
            ),
            (
                "+root:$6$saltsalt$Fixturehash213Fixturehash213:19000:0:99999:7:::",
                "+root:[REDACTED]:19000:0:99999:7:::",
            ),
            (
                r#"mysql --password "two words 213" -h db"#,
                "mysql --password [REDACTED] -h db",
            ),
            (
                r#"Authorization: Digest username="bob", nonce="Fixture-Nonce-213", response="Fixture-Resp-213""#,
                "Authorization: Digest [REDACTED]",
            ),
        ] {
            assert_eq!(redact(text), want);
        }
        // A complete PEM block ends at its END line: the text after it stays.
        assert!(redact(&pem("OPENSSH PRIVATE KEY", true)).ends_with("\n unchanged line\n"));
    }

    #[test]
    fn leaves_ordinary_operations_text_alone() {
        for line in [
            "Failed password for root from 203.0.113.7 port 52144 ssh2",
            "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.7  user=root",
            "+PasswordAuthentication yes",
            "sudo: bob : TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/usr/bin/systemctl restart nginx",
            r#"Error: secret "db-creds" not found"#,
            "couldn't find key password in Secret shop/db-creds",
            "Back-off restarting failed container api in pod api-0_shop(6f1c2a3e-8b1d-4c57-9a43-0d6f6c2e1b77)",
            "image sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08 not found",
            "bind() to 0.0.0.0:80 failed (98: Address already in use)",
            "GET https://registry.example.com/v2/app/manifests/1.2: 401 Unauthorized",
            "user@example.com logged in from 10.0.0.5",
            "basic authentication is disabled; bearer token missing",
            r#"Liveness probe failed: Get "http://10.42.0.9:8080/healthz": dial tcp 10.42.0.9:8080: connect: connection refused"#,
            "system updated: generation 41 → 42",
            r#"{"url":"http://api:8080","user":"bob@example.com"}"#,
            "bypass=true passed=3 auth_method=peer",
        ] {
            assert_eq!(redact(line), line);
        }
    }
}
