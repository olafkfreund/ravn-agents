//! Black-box HTTP tests (#257): spawn the real binary with `--listen` and speak
//! MCP to it over Streamable HTTP, with the callers' bearer tokens.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ravn_mcp::tools;
use serde_json::{json, Value};

const DEADLINE: Duration = Duration::from_secs(10);
const READER: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const OPERATOR: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

/// The callers' tokens file, removed on drop.
struct TokensFile(String);

impl TokensFile {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("ravn-mcp-http-{name}-{}", std::process::id()));
        std::fs::write(
            &path,
            format!("reader read {READER}\noperator mutate {OPERATOR}\n"),
        )
        .unwrap();
        Self(path.to_str().unwrap().to_string())
    }
}

impl Drop for TokensFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// A control plane that records each request line and answers `[]` to a GET
/// and `{"rejected": true}` to anything else.
fn control_plane() -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = requests.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut buffer = [0; 4096];
            let n = stream.read(&mut buffer).unwrap();
            let head = String::from_utf8_lossy(&buffer[..n]);
            let line = head.lines().next().unwrap_or_default().to_string();
            let body = if line.starts_with("GET ") {
                "[]"
            } else {
                r#"{"rejected":true}"#
            };
            seen.lock().unwrap().push(line);
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).unwrap();
        }
    });
    (url, requests)
}

/// Drop ANSI colour codes from a log line.
fn strip_ansi(line: &str) -> String {
    let mut out = String::new();
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            chars.by_ref().find(|c| c.is_ascii_alphabetic());
        } else {
            out.push(c);
        }
    }
    out
}

struct Server {
    child: Child,
    stderr: Arc<Mutex<Vec<String>>>,
    url: String,
    http: reqwest::Client,
}

impl Server {
    fn spawn(tokens: &TokensFile, control_plane: &str, extra: &[&str]) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_ravn-mcp"));
        for name in [
            "RAVN_MCP_URL",
            "RAVN_MCP_TOKEN",
            "RAVN_MCP_ALLOW_MUTATIONS",
            "RAVN_MCP_LOG",
            "RUST_LOG",
            "RAVN_MCP_LISTEN",
            "RAVN_MCP_HTTP_TOKENS_FILE",
            "RAVN_MCP_ALLOWED_HOSTS",
            "RAVN_MCP_ALLOWED_ORIGINS",
        ] {
            command.env_remove(name);
        }
        let mut child = command
            .args(["--listen", "127.0.0.1:0", "--http-tokens-file", &tokens.0])
            .args(["--url", control_plane])
            .args(extra)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stderr = Arc::new(Mutex::new(Vec::new()));
        let sink = stderr.clone();
        let pipe = child.stderr.take().unwrap();
        std::thread::spawn(move || {
            for line in BufReader::new(pipe).lines() {
                let Ok(line) = line else { break };
                sink.lock().unwrap().push(strip_ansi(&line));
            }
        });
        let start = Instant::now();
        let addr = loop {
            let found = stderr.lock().unwrap().iter().find_map(|line| {
                line.contains("ravn-mcp listening")
                    .then(|| line.split("addr=").nth(1)?.split_whitespace().next())
                    .flatten()
                    .map(String::from)
            });
            if let Some(addr) = found {
                break addr;
            }
            assert!(
                start.elapsed() < DEADLINE,
                "never listened: {:?}",
                stderr.lock().unwrap()
            );
            std::thread::sleep(Duration::from_millis(20));
        };
        Self {
            child,
            stderr,
            url: format!("http://{addr}/mcp"),
            http: reqwest::Client::new(),
        }
    }

    fn stderr(&self) -> Vec<String> {
        self.stderr.lock().unwrap().clone()
    }

    /// Wait until a stderr line contains every needle; panic after the deadline.
    fn wait_for(&self, needles: &[&str]) -> String {
        let start = Instant::now();
        loop {
            if let Some(line) = self
                .stderr()
                .into_iter()
                .find(|line| needles.iter().all(|n| line.contains(n)))
            {
                return line;
            }
            assert!(
                start.elapsed() < DEADLINE,
                "no {needles:?} in {:?}",
                self.stderr()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    async fn post(
        &self,
        token: Option<&str>,
        headers: &[(&str, &str)],
        body: Value,
    ) -> reqwest::Response {
        let mut request = self
            .http
            .post(&self.url)
            .header("Content-Type", "application/json")
            .header("Accept", "application/json, text/event-stream")
            .body(body.to_string());
        if let Some(token) = token {
            request = request.header("Authorization", format!("Bearer {token}"));
        }
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        request.send().await.unwrap()
    }

    /// A JSON-RPC request that must answer 200; returns the response body.
    async fn rpc(&self, token: &str, version: &str, method: &str, params: Value) -> Value {
        let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
        let headers = [("MCP-Protocol-Version", version), ("Mcp-Method", method)];
        let response = self.post(Some(token), &headers, body).await;
        let status = response.status();
        let text = response.text().await.unwrap();
        assert_eq!(status, 200, "{text}");
        serde_json::from_str(&text).unwrap_or_else(|_| panic!("not JSON: {text}"))
    }

    async fn tool_names(&self, token: &str) -> Vec<String> {
        let response = self.rpc(token, "2025-11-25", "tools/list", json!({})).await;
        response["result"]["tools"]
            .as_array()
            .unwrap_or_else(|| panic!("no tools in {response}"))
            .iter()
            .map(|tool| tool["name"].as_str().unwrap().to_string())
            .collect()
    }

    async fn call(&self, token: &str, name: &str, arguments: Value) -> Value {
        let params = json!({ "name": name, "arguments": arguments });
        self.rpc(token, "2025-11-25", "tools/call", params).await
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[tokio::test]
async fn initialize_and_stateless_clients_list_and_call() {
    let tokens = TokensFile::new("lifecycle");
    let (url, _) = control_plane();
    let server = Server::spawn(&tokens, &url, &[]);

    let init = server
        .post(
            Some(READER),
            &[],
            json!({
                "jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {
                    "protocolVersion": "2025-11-25",
                    "capabilities": {},
                    "clientInfo": { "name": "test", "version": "0" }
                }
            }),
        )
        .await;
    assert_eq!(init.status(), 200);
    let init: Value = init.json().await.unwrap();
    assert_eq!(init["result"]["serverInfo"]["name"], "ravn-mcp", "{init}");

    let read_only = tools::read_only_tools().len();
    assert_eq!(server.tool_names(READER).await.len(), read_only);

    let call = server.call(READER, "list_agents", json!({})).await;
    assert_ne!(call["result"]["isError"], true, "{call}");
    assert_eq!(
        call["result"]["structuredContent"],
        json!({ "agents": [] }),
        "{call}"
    );

    let params = json!({
        "_meta": {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientInfo": { "name": "test", "version": "0" },
            "io.modelcontextprotocol/clientCapabilities": {}
        }
    });
    let modern = server.rpc(READER, "2026-07-28", "tools/list", params).await;
    let count = modern["result"]["tools"].as_array().map(Vec::len);
    assert_eq!(count, Some(read_only), "{modern}");
}

#[tokio::test]
async fn missing_or_wrong_token_is_401_and_logged() {
    let tokens = TokensFile::new("auth");
    let (url, _) = control_plane();
    let server = Server::spawn(&tokens, &url, &[]);
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} });

    for authorization in [None, Some("Bearer wrong"), Some("Basic x")] {
        let headers: Vec<(&str, &str)> = authorization
            .map(|a| ("Authorization", a))
            .into_iter()
            .collect();
        let response = server.post(None, &headers, body.clone()).await;
        assert_eq!(response.status(), 401, "{authorization:?}");
        assert_eq!(response.headers()["www-authenticate"], "Bearer");
    }
    server.wait_for(&["mcp http auth refused", "peer=", "reason=missing"]);
    server.wait_for(&["mcp http auth refused", "peer=", "reason=invalid"]);

    server.tool_names(READER).await;
    server.wait_for(&["mcp http auth ok", "token=reader", "peer="]);

    for line in server.stderr() {
        assert!(
            !line.contains(READER) && !line.contains(OPERATOR),
            "token logged: {line}"
        );
    }
}

#[tokio::test]
async fn scopes_gate_mutating_tools() {
    let tokens = TokensFile::new("scopes");
    let (url, requests) = control_plane();
    let server = Server::spawn(&tokens, &url, &["--allow-mutations"]);

    let reader = server.tool_names(READER).await;
    assert!(
        !reader.iter().any(|n| n == "approve_remediation"),
        "{reader:?}"
    );
    let operator = server.tool_names(OPERATOR).await;
    for gated in ["approve_remediation", "reject_remediation"] {
        assert!(operator.iter().any(|n| n == gated), "{operator:?}");
    }

    // reject needs no pending-proposal lookup, so only the scope gate can refuse it.
    let refused = server
        .call(READER, "reject_remediation", json!({ "id": "p1" }))
        .await;
    assert_eq!(refused["result"]["isError"], true, "{refused}");
    assert!(
        requests.lock().unwrap().is_empty(),
        "{:?}",
        requests.lock().unwrap()
    );

    let rejected = server
        .call(OPERATOR, "reject_remediation", json!({ "id": "p2" }))
        .await;
    assert_ne!(rejected["result"]["isError"], true, "{rejected}");
    server.wait_for(&[
        "mcp mutating call",
        "token=operator",
        "tool=reject_remediation",
        "id=p2",
    ]);
    let mutating: Vec<String> = server
        .stderr()
        .into_iter()
        .filter(|l| l.contains("mcp mutating call"))
        .collect();
    assert_eq!(
        mutating.len(),
        1,
        "the refused call was logged: {mutating:?}"
    );

    drop(server);
    let server = Server::spawn(&tokens, &url, &[]);
    let operator = server.tool_names(OPERATOR).await;
    assert_eq!(
        operator.len(),
        tools::read_only_tools().len(),
        "{operator:?}"
    );
}

#[tokio::test]
async fn bad_origin_and_host_are_403() {
    let tokens = TokensFile::new("origin");
    let (url, _) = control_plane();
    let server = Server::spawn(&tokens, &url, &[]);
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} });
    let evil = [("Origin", "http://evil.example")];

    assert_eq!(
        server
            .post(Some(READER), &evil, body.clone())
            .await
            .status(),
        403
    );
    assert_eq!(server.post(None, &evil, body.clone()).await.status(), 403);
    let host = [("Host", "evil.example")];
    assert_eq!(server.post(Some(READER), &host, body).await.status(), 403);
}
