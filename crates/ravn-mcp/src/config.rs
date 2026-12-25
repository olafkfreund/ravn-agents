//! Startup configuration for the MCP server, from flags and environment.
//!
//! Precedence, per option: an explicit CLI flag wins over the environment
//! variable, which wins over the default. We hand-roll the parse (a handful of
//! flags) to keep the workspace dependency-light, matching the other crates.

use std::net::{Ipv4Addr, SocketAddr};

/// Resolved configuration for one MCP server run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// Control-plane base URL, e.g. `http://127.0.0.1:8080`.
    pub base_url: String,
    /// Bearer token presented to the control plane. Optional (auth may be off).
    pub token: Option<String>,
    /// Whether the gated mutating tools are exposed and callable.
    pub allow_mutations: bool,
    /// Tracing filter (`RUST_LOG`-style). Defaults to `warn` on stdio and to
    /// `info` over HTTP, where the audit lines must show; logs go to stderr.
    pub log: String,
    /// Serve Streamable HTTP instead of stdio (`--listen`).
    pub http: Option<HttpConfig>,
}

/// The HTTP transport's settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpConfig {
    pub listen: SocketAddr,
    /// The callers allowed in, from `--http-tokens-file`.
    pub tokens: Vec<HttpToken>,
    /// Replaces rmcp's loopback `Host` allowlist when set.
    pub allowed_hosts: Option<Vec<String>>,
    /// Browser origins, each `scheme://host:port`.
    pub allowed_origins: Vec<String>,
}

/// One caller of the HTTP transport.
#[derive(Clone, PartialEq, Eq)]
pub struct HttpToken {
    pub name: String,
    pub scope: Scope,
    pub token: String,
}

// By hand: a derived `Debug` would print the token.
impl std::fmt::Debug for HttpToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpToken")
            .field("name", &self.name)
            .field("scope", &self.scope)
            .field("token", &"<redacted>")
            .finish()
    }
}

/// What an HTTP caller may do.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Scope {
    Read,
    /// Approve and reject too, when the server runs with `--allow-mutations`.
    Mutate,
}

/// The flags that only make sense with `--listen`, plus `--listen` itself.
const HTTP_FLAGS: [&str; 4] = [
    "--listen",
    "--http-tokens-file",
    "--allowed-hosts",
    "--allowed-origins",
];

/// The default control-plane URL when none is configured.
const DEFAULT_BASE_URL: &str = "http://127.0.0.1:8080";

impl Config {
    /// Parse from `args` (excluding the program name) and the process
    /// environment. Returns `Err` with a usage message on a bad flag, or
    /// `Ok(None)` when `--help` was requested.
    pub fn parse<I, S>(args: I) -> Result<Option<Self>, String>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        Self::parse_with(args, |k| std::env::var(k).ok())
    }

    fn parse_with<I, S>(
        args: I,
        lookup: impl Fn(&str) -> Option<String>,
    ) -> Result<Option<Self>, String>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let env = |k: &str| lookup(k).filter(|v| !v.is_empty());

        let mut base_url = env("RAVN_MCP_URL");
        let mut token = env("RAVN_MCP_TOKEN");
        // The env opt-in mirrors the flag: any truthy value enables mutations.
        let mut allow_mutations = env("RAVN_MCP_ALLOW_MUTATIONS")
            .map(|v| matches!(v.as_str(), "1" | "true" | "yes" | "on"))
            .unwrap_or(false);
        let log = env("RAVN_MCP_LOG").or_else(|| env("RUST_LOG"));
        let mut listen = env("RAVN_MCP_LISTEN");
        // Only the path: the file is read after the checks, so a flag wins
        // over a bad env path.
        let mut tokens_path = env("RAVN_MCP_HTTP_TOKENS_FILE");
        let mut allowed_hosts = env("RAVN_MCP_ALLOWED_HOSTS");
        let mut allowed_origins = env("RAVN_MCP_ALLOWED_ORIGINS");

        let mut it = args.into_iter().map(|s| s.as_ref().to_string()).peekable();
        while let Some(arg) = it.next() {
            match arg.as_str() {
                "--help" | "-h" => return Ok(None),
                "--allow-mutations" => allow_mutations = true,
                "--url" => {
                    base_url = Some(it.next().ok_or_else(|| usage("--url needs a value"))?);
                }
                other if other.starts_with("--url=") => {
                    base_url = Some(other.trim_start_matches("--url=").to_string());
                }
                "--token-file" => {
                    let path = it
                        .next()
                        .ok_or_else(|| usage("--token-file needs a value"))?;
                    token = Some(read_token_file(&path)?);
                }
                other if other.starts_with("--token-file=") => {
                    let path = other.trim_start_matches("--token-file=");
                    token = Some(read_token_file(path)?);
                }
                // Must stay ahead of the catch-all, which would echo the value.
                other if other == "--token" || other.starts_with("--token=") => {
                    return Err(usage(
                        "--token was removed (it exposed the token in the process list); \
                         use --token-file PATH or RAVN_MCP_TOKEN",
                    ));
                }
                other
                    if HTTP_FLAGS
                        .iter()
                        .any(|f| other == *f || other.starts_with(&format!("{f}="))) =>
                {
                    let (flag, value) = match other.split_once('=') {
                        Some((flag, value)) => (flag, value.to_string()),
                        None => (
                            other,
                            it.next()
                                .ok_or_else(|| usage(&format!("{other} needs a value")))?,
                        ),
                    };
                    let slot = match flag {
                        "--listen" => &mut listen,
                        "--http-tokens-file" => &mut tokens_path,
                        "--allowed-hosts" => &mut allowed_hosts,
                        _ => &mut allowed_origins,
                    };
                    *slot = Some(value);
                }
                other => return Err(usage(&format!("unknown argument: {other}"))),
            }
        }

        let allowed_hosts = Some(comma_list(allowed_hosts)).filter(|h| !h.is_empty());
        let allowed_origins = comma_list(allowed_origins);
        let http = match listen {
            None if tokens_path.is_some()
                || allowed_hosts.is_some()
                || !allowed_origins.is_empty() =>
            {
                return Err(usage(
                    "--http-tokens-file, --allowed-hosts and --allowed-origins need --listen",
                ));
            }
            None => None,
            Some(listen) => {
                let listen = parse_listen(&listen)?;
                let tokens_path = tokens_path.ok_or_else(|| {
                    usage("--listen needs --http-tokens-file (env RAVN_MCP_HTTP_TOKENS_FILE)")
                })?;
                if !listen.ip().is_loopback() && allowed_hosts.is_none() {
                    return Err(usage(
                        "--listen on a non-loopback address needs --allowed-hosts \
                         (the Host names clients or a proxy send)",
                    ));
                }
                if let Some(bad) = allowed_origins.iter().find(|o| !has_port(o)) {
                    return Err(usage(&format!(
                        "--allowed-origins: {bad} needs an explicit port (scheme://host:port)"
                    )));
                }
                Some(HttpConfig {
                    listen,
                    tokens: read_tokens_file(&tokens_path)?,
                    allowed_hosts,
                    allowed_origins,
                })
            }
        };

        Ok(Some(Config {
            base_url: base_url.unwrap_or_else(|| DEFAULT_BASE_URL.to_string()),
            token,
            allow_mutations,
            // rmcp logs every stateless request at info; keep the audit lines only.
            log: log.unwrap_or_else(|| {
                if http.is_some() {
                    "info,rmcp=warn"
                } else {
                    "warn"
                }
                .into()
            }),
            http,
        }))
    }
}

/// Split a comma list, trim it and drop blank entries.
fn comma_list(value: Option<String>) -> Vec<String> {
    value
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}

/// `ip:port` (an IP address, not a name), or a bare port meaning `127.0.0.1:<port>`.
fn parse_listen(value: &str) -> Result<SocketAddr, String> {
    value
        .parse()
        .or_else(|_| value.parse().map(|port| (Ipv4Addr::LOCALHOST, port).into()))
        .map_err(|_| {
            usage(&format!(
                "--listen: expected ip:port or a port (no host names), got {value}"
            ))
        })
}

/// Whether an origin is `scheme://host:port` with a numeric port.
fn has_port(origin: &str) -> bool {
    origin
        .split_once("://")
        .and_then(|(_, rest)| rest.rsplit_once(':'))
        .is_some_and(|(host, port)| !host.is_empty() && port.parse::<u16>().is_ok())
}

/// Read the callers' tokens: `NAME SCOPE TOKEN` per line, `#` comments and
/// blank lines skipped. Errors name the line number, never its text or the
/// path, as for `--token-file`.
fn read_tokens_file(path: &str) -> Result<Vec<HttpToken>, String> {
    let fail = |message: String| usage(&format!("--http-tokens-file: {message}"));
    let text =
        std::fs::read_to_string(path).map_err(|e| fail(format!("cannot read the file: {e}")))?;
    let mut tokens: Vec<HttpToken> = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let at = |what: &str| fail(format!("line {}: {what}", i + 1));
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [name, scope, token] = fields[..] else {
            return Err(at("expected NAME SCOPE TOKEN"));
        };
        let scope = match scope {
            "read" => Scope::Read,
            "mutate" => Scope::Mutate,
            _ => return Err(at("unknown scope (expected read or mutate)")),
        };
        if token.chars().count() < 32 {
            return Err(at("token shorter than 32 characters"));
        }
        if tokens.iter().any(|t| t.name == name) {
            return Err(at("repeated name"));
        }
        if tokens.iter().any(|t| t.token == token) {
            return Err(at("repeated token"));
        }
        tokens.push(HttpToken {
            name: name.into(),
            scope,
            token: token.into(),
        });
    }
    if tokens.is_empty() {
        return Err(fail("no token in the file".into()));
    }
    Ok(tokens)
}

/// Read and trim the bearer token. The errors name neither the path nor the
/// content: an operator may pass the token itself where the path belongs.
fn read_token_file(path: &str) -> Result<String, String> {
    let token = std::fs::read_to_string(path)
        .map_err(|e| usage(&format!("--token-file: cannot read the file: {e}")))?;
    let token = token.trim();
    if token.is_empty() {
        return Err(usage("--token-file: the file is empty"));
    }
    Ok(token.to_string())
}

/// The usage text, prefixed with an error line.
fn usage(error: &str) -> String {
    format!(
        "{error}\n\n{}",
        "ravn-mcp — the Ravn MCP server (read-only by default)\n\
         \n\
         USAGE:\n    \
             ravn-mcp [--url URL] [--token-file PATH] [--allow-mutations]\n    \
             \x20        [--listen ADDR --http-tokens-file PATH [--allowed-hosts LIST] [--allowed-origins LIST]]\n\
         \n\
         OPTIONS:\n    \
             --url URL           Control-plane base URL (env RAVN_MCP_URL, default http://127.0.0.1:8080)\n    \
             --token-file PATH   File holding the bearer token (wins over env RAVN_MCP_TOKEN)\n    \
             --allow-mutations   Expose approve/reject remediation tools (env RAVN_MCP_ALLOW_MUTATIONS).\n    \
             \x20                  Requires an admin-scoped token. NEVER auto-executes.\n    \
             --listen ADDR       Serve Streamable HTTP at /mcp on ADDR (ip:port, or a port on 127.0.0.1)\n    \
             \x20                  instead of stdio (env RAVN_MCP_LISTEN)\n    \
             --http-tokens-file PATH  Callers' tokens, lines of NAME read|mutate TOKEN; required with\n    \
             \x20                  --listen (env RAVN_MCP_HTTP_TOKENS_FILE)\n    \
             --allowed-hosts LIST     Comma list of allowed Host names; required for a non-loopback\n    \
             \x20                  ADDR (env RAVN_MCP_ALLOWED_HOSTS, default loopback names)\n    \
             --allowed-origins LIST   Comma list of browser origins, scheme://host:port\n    \
             \x20                  (env RAVN_MCP_ALLOWED_ORIGINS, default none)\n    \
             -h, --help          Print this help\n\
         \n\
         The server speaks MCP over stdio by default, and Streamable HTTP with --listen."
    )
}

/// The bare help text (no error prefix), for `--help`.
pub fn help_text() -> String {
    usage("").trim_start().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    // The env vars are process-global; these tests avoid setting them and pass
    // only flags, so they don't race. Defaults are exercised via the no-flag
    // case being tolerant of ambient env (asserting only flag-driven fields).

    #[test]
    fn defaults_when_no_flags() {
        let cfg = Config::parse(Vec::<String>::new()).unwrap().unwrap();
        // base_url may come from ambient env in some shells; only assert the
        // mutation default, which no test env sets.
        assert!(!cfg.allow_mutations || std::env::var("RAVN_MCP_ALLOW_MUTATIONS").is_ok());
    }

    #[test]
    fn url_flag_space_form() {
        let cfg = Config::parse(["--url", "http://host:9000"])
            .unwrap()
            .unwrap();
        assert_eq!(cfg.base_url, "http://host:9000");
    }

    #[test]
    fn url_flag_equals_form() {
        let cfg = Config::parse(["--url=http://host:9000"]).unwrap().unwrap();
        assert_eq!(cfg.base_url, "http://host:9000");
    }

    #[test]
    fn token_flag_is_rejected_without_echoing_the_value() {
        for args in [vec!["--token", "s3cret"], vec!["--token=s3cret"]] {
            let error = Config::parse(args).unwrap_err();
            let first = error.lines().next().unwrap();
            assert!(first.contains("--token-file"), "{first}");
            assert!(!error.contains("s3cret"), "value echoed");
        }
    }

    #[test]
    fn token_file_is_trimmed_and_wins_over_env() {
        let path = temp_file("token", "  from-file\n");
        let env = |k: &str| (k == "RAVN_MCP_TOKEN").then(|| "from-env".to_string());
        let cfg = Config::parse_with(Vec::<String>::new(), env)
            .unwrap()
            .unwrap();
        assert_eq!(cfg.token.as_deref(), Some("from-env"));
        for args in [
            vec!["--token-file".to_string(), path.clone()],
            vec![format!("--token-file={path}")],
        ] {
            let cfg = Config::parse_with(args, env).unwrap().unwrap();
            assert_eq!(cfg.token.as_deref(), Some("from-file"));
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn unreadable_or_empty_token_file_is_an_error() {
        let empty = temp_file("empty", " \n");
        for path in [empty.as_str(), "/nonexistent/s3cret"] {
            let error = Config::parse(["--token-file", path]).unwrap_err();
            let first = error.lines().next().unwrap();
            assert!(first.starts_with("--token-file:"), "{first}");
            // A token passed where a path belongs must not be echoed back.
            assert!(!error.contains("s3cret"), "value echoed");
        }
        std::fs::remove_file(empty).unwrap();
    }

    fn temp_file(name: &str, content: &str) -> String {
        let path = std::env::temp_dir().join(format!("ravn-mcp-{name}-{}", std::process::id()));
        std::fs::write(&path, content).unwrap();
        path.to_str().unwrap().to_string()
    }

    #[test]
    fn allow_mutations_flag() {
        let cfg = Config::parse(["--allow-mutations"]).unwrap().unwrap();
        assert!(cfg.allow_mutations);
    }

    #[test]
    fn help_returns_none() {
        assert!(Config::parse(["--help"]).unwrap().is_none());
    }

    #[test]
    fn unknown_flag_errors() {
        assert!(Config::parse(["--nope"]).is_err());
    }

    #[test]
    fn missing_value_errors() {
        assert!(Config::parse(["--url"]).is_err());
    }

    fn no_env(_: &str) -> Option<String> {
        None
    }

    fn token(c: char) -> String {
        std::iter::repeat_n(c, 32).collect()
    }

    fn tokens_file(name: &str) -> String {
        temp_file(name, &format!("reader read {}\n", token('a')))
    }

    #[test]
    fn listen_bare_port_is_loopback() {
        let path = tokens_file("bare");
        let cfg = Config::parse_with(["--listen", "8781", "--http-tokens-file", &path], no_env)
            .unwrap()
            .unwrap();
        assert_eq!(cfg.http.unwrap().listen, "127.0.0.1:8781".parse().unwrap());
        let args = [
            "--listen=127.0.0.1:9".to_string(),
            format!("--http-tokens-file={path}"),
        ];
        let cfg = Config::parse_with(args, no_env).unwrap().unwrap();
        assert_eq!(cfg.http.unwrap().listen, "127.0.0.1:9".parse().unwrap());
        assert!(
            Config::parse_with(["--listen", "nope", "--http-tokens-file", &path], no_env).is_err()
        );
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn listen_requires_tokens_file() {
        let error = Config::parse_with(["--listen", "8781"], no_env).unwrap_err();
        assert!(
            error.lines().next().unwrap().contains("--http-tokens-file"),
            "{error}"
        );
    }

    #[test]
    fn non_loopback_requires_allowed_hosts() {
        let path = tokens_file("nonloop");
        let base = [
            "--listen",
            "0.0.0.0:8781",
            "--http-tokens-file",
            path.as_str(),
        ];
        for extra in [&[][..], &["--allowed-hosts", " , "][..]] {
            let error = Config::parse_with([&base[..], extra].concat(), no_env).unwrap_err();
            assert!(
                error.lines().next().unwrap().contains("--allowed-hosts"),
                "{error}"
            );
        }
        let args = [&base[..], &["--allowed-hosts", "mcp.example.com, "]].concat();
        let http = Config::parse_with(args, no_env)
            .unwrap()
            .unwrap()
            .http
            .unwrap();
        assert_eq!(
            http.allowed_hosts,
            Some(vec!["mcp.example.com".to_string()])
        );
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn http_flags_require_listen() {
        for args in [
            ["--http-tokens-file", "/nonexistent"],
            ["--allowed-hosts", "a.example"],
            ["--allowed-origins", "http://a.example:1"],
        ] {
            let error = Config::parse_with(args, no_env).unwrap_err();
            assert!(
                error.lines().next().unwrap().contains("--listen"),
                "{error}"
            );
        }
        let env = |k: &str| (k == "RAVN_MCP_ALLOWED_HOSTS").then(|| "a.example".to_string());
        assert!(Config::parse_with(Vec::<String>::new(), env).is_err());
    }

    #[test]
    fn allowed_origins_need_a_port() {
        let path = tokens_file("origins");
        let base = ["--listen", "8781", "--http-tokens-file", path.as_str()];
        for bad in [
            "https://a.example",
            "a.example:443",
            "http://[::1]",
            "http://a.example:*",
        ] {
            let error =
                Config::parse_with([&base[..], &["--allowed-origins", bad]].concat(), no_env)
                    .unwrap_err();
            assert!(
                error.lines().next().unwrap().contains("--allowed-origins"),
                "{error}"
            );
        }
        let good = "https://a.example:443, http://[::1]:3000";
        let args = [&base[..], &["--allowed-origins", good]].concat();
        let http = Config::parse_with(args, no_env)
            .unwrap()
            .unwrap()
            .http
            .unwrap();
        assert_eq!(
            http.allowed_origins,
            ["https://a.example:443", "http://[::1]:3000"]
        );
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn tokens_file_flag_wins_over_bad_env_path() {
        let path = tokens_file("flagwins");
        let env = |k: &str| (k == "RAVN_MCP_HTTP_TOKENS_FILE").then(|| "/nonexistent".to_string());
        let cfg = Config::parse_with(["--listen", "8781", "--http-tokens-file", &path], env)
            .unwrap()
            .unwrap();
        assert_eq!(cfg.http.unwrap().tokens.len(), 1);
        assert!(Config::parse_with(["--listen", "8781"], env).is_err());
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn http_mode_logs_info_by_default() {
        let path = tokens_file("log");
        let args = ["--listen", "8781", "--http-tokens-file", path.as_str()];
        assert_eq!(
            Config::parse_with(args, no_env).unwrap().unwrap().log,
            "info,rmcp=warn"
        );
        let cfg = Config::parse_with(Vec::<String>::new(), no_env)
            .unwrap()
            .unwrap();
        assert_eq!(cfg.log, "warn");
        let env = |k: &str| (k == "RAVN_MCP_LOG").then(|| "debug".to_string());
        assert_eq!(Config::parse_with(args, env).unwrap().unwrap().log, "debug");
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn tokens_file_parses_scopes_and_skips_comments() {
        let content = format!(
            "# callers\n\nreader read {}\n  operator\tmutate {}  \n",
            token('a'),
            token('b')
        );
        let path = temp_file("parse", &content);
        let tokens = read_tokens_file(&path).unwrap();
        std::fs::remove_file(path).unwrap();
        assert_eq!(tokens.len(), 2);
        assert_eq!(
            (tokens[0].name.as_str(), tokens[0].scope),
            ("reader", Scope::Read)
        );
        assert_eq!(
            (tokens[1].name.as_str(), tokens[1].scope),
            ("operator", Scope::Mutate)
        );
        assert_eq!(tokens[1].token, token('b'));
    }

    #[test]
    fn tokens_file_rejects_bad_lines_without_echoing() {
        let (a, b) = (token('a'), token('b'));
        let short = &a[..31];
        let cases = [
            (format!("r read\n{a}\n"), "line 1"),
            (format!("# x\nr admin {a}\n"), "line 2"),
            (format!("r read {short}\n"), "line 1"),
            (format!("r read {a}\nr read {b}\n"), "line 2"),
            (format!("r read {a}\nm mutate {a}\n"), "line 2"),
            (format!("r read {a} extra\n"), "line 1"),
            ("# only a comment\n\n".to_string(), "no token"),
        ];
        for (i, (content, needle)) in cases.iter().enumerate() {
            let path = temp_file(&format!("bad{i}"), content);
            let error = read_tokens_file(&path).unwrap_err();
            std::fs::remove_file(&path).unwrap();
            let first = error.lines().next().unwrap();
            assert!(first.starts_with("--http-tokens-file:"), "{first}");
            assert!(first.contains(needle), "{first}");
            assert!(
                !error.contains(short) && !error.contains(&b),
                "token echoed: {first}"
            );
            assert!(!error.contains(&path), "path echoed: {first}");
        }
        let error = read_tokens_file(&format!("/nonexistent/{a}")).unwrap_err();
        assert!(!error.contains(short), "path echoed");
    }

    #[test]
    fn http_token_debug_redacts() {
        let t = HttpToken {
            name: "reader".into(),
            scope: Scope::Read,
            token: token('a'),
        };
        let debug = format!("{t:?}");
        assert!(
            debug.contains("reader") && debug.contains("<redacted>"),
            "{debug}"
        );
        assert!(!debug.contains(&token('a')), "{debug}");
    }
}
