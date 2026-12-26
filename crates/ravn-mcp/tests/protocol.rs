//! Black-box protocol tests (#182): spawn the real binary and speak MCP to it
//! over stdio, on both the `initialize` lifecycle and the stateless
//! `2026-07-28` one.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

const DEADLINE: Duration = Duration::from_secs(10);

struct Server {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: mpsc::Receiver<String>,
}

impl Server {
    fn spawn(args: &[&str]) -> Self {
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
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = child.stdout.take().unwrap();
        let (sender, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                if sender.send(line.unwrap()).is_err() {
                    break;
                }
            }
        });
        Self {
            stdin: child.stdin.take(),
            child,
            lines,
        }
    }

    fn send_line(&mut self, line: &str) {
        writeln!(self.stdin.as_mut().unwrap(), "{line}").unwrap();
    }

    /// The next message on stdout; every one must be JSON-RPC.
    fn read(&mut self) -> Value {
        let line = self.lines.recv_timeout(DEADLINE).expect("no response");
        let message: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(message["jsonrpc"], "2.0", "{line}");
        message
    }

    fn request(&mut self, id: u64, method: &str, params: Value) -> Value {
        let request = json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params });
        self.send_line(&request.to_string());
        let response = self.read();
        assert_eq!(response["id"], id, "{response}");
        response
    }

    fn initialize(&mut self, version: &str) -> Value {
        let response = self.request(
            1,
            "initialize",
            json!({
                "protocolVersion": version,
                "capabilities": {},
                "clientInfo": { "name": "test", "version": "0" }
            }),
        );
        self.send_line(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
        response
    }

    /// Close stdin and wait for the process to exit.
    fn close(mut self) -> bool {
        drop(self.stdin.take());
        let start = Instant::now();
        while start.elapsed() < DEADLINE {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status.success();
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        false
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The per-request metadata a `2026-07-28` client sends instead of `initialize`.
fn modern(mut params: Value) -> Value {
    params["_meta"] = json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientInfo": { "name": "test", "version": "0" },
        "io.modelcontextprotocol/clientCapabilities": {}
    });
    params
}

/// A control plane that answers every request with an empty JSON array.
fn empty_control_plane() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut buffer = [0; 4096];
            let _ = stream.read(&mut buffer).unwrap();
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                      Content-Length: 2\r\nConnection: close\r\n\r\n[]",
                )
                .unwrap();
        }
    });
    url
}

fn tool_names(response: &Value) -> Vec<&str> {
    response["result"]["tools"]
        .as_array()
        .unwrap_or_else(|| panic!("no tools in {response}"))
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect()
}

fn assert_list_agents_succeeded(response: &Value) {
    let result = &response["result"];
    assert_ne!(result["isError"], true, "{response}");
    assert_eq!(
        result["structuredContent"],
        json!({ "agents": [] }),
        "{response}"
    );
    assert!(result["content"][0]["text"].is_string(), "{response}");
}

#[test]
fn stateless_2026_07_28_client() {
    let url = empty_control_plane();
    let mut server = Server::spawn(&["--url", &url]);

    let discover = server.request(1, "server/discover", modern(json!({})));
    let versions = discover["result"]["supportedVersions"]
        .as_array()
        .unwrap_or_else(|| panic!("no versions in {discover}"));
    assert!(versions.contains(&json!("2026-07-28")), "{discover}");

    let tools = server.request(2, "tools/list", modern(json!({})));
    assert_eq!(tool_names(&tools).len(), 8);

    let call = server.request(
        3,
        "tools/call",
        modern(json!({ "name": "list_agents", "arguments": {} })),
    );
    assert_list_agents_succeeded(&call);
    assert!(server.close());
}

#[test]
fn initialize_clients_keep_their_version() {
    let url = empty_control_plane();
    for version in ["2025-06-18", "2025-11-25"] {
        let mut server = Server::spawn(&["--url", &url]);
        let init = server.initialize(version);
        assert_eq!(init["result"]["protocolVersion"], version, "{init}");
        assert_eq!(init["result"]["serverInfo"]["name"], "ravn-mcp");
        assert_eq!(
            init["result"]["serverInfo"]["version"],
            env!("CARGO_PKG_VERSION")
        );
        assert!(init["result"]["capabilities"]["tools"].is_object());

        let tools = server.request(2, "tools/list", json!({}));
        assert!(tool_names(&tools).contains(&"list_agents"));
        assert!(!tool_names(&tools).contains(&"approve_remediation"));

        let call = server.request(
            3,
            "tools/call",
            json!({ "name": "list_agents", "arguments": {} }),
        );
        assert_list_agents_succeeded(&call);
        assert!(server.close());
    }
}

#[test]
fn mutating_tools_are_listed_only_when_enabled() {
    let mut server = Server::spawn(&["--allow-mutations"]);
    server.initialize("2025-11-25");
    let tools = server.request(2, "tools/list", json!({}));
    assert_eq!(tool_names(&tools).len(), 10);
}

#[test]
fn protocol_errors_carry_the_right_codes() {
    let mut server = Server::spawn(&[]);
    server.initialize("2025-11-25");

    let unknown = server.request(2, "tools/call", json!({ "name": "nope", "arguments": {} }));
    assert_eq!(unknown["error"]["code"], -32602, "{unknown}");

    let method = server.request(3, "frobnicate", json!({}));
    assert_eq!(method["error"]["code"], -32601, "{method}");

    server.send_line(r#"{"foo":"bar"}"#);
    let invalid = server.read();
    assert_eq!(invalid["error"]["code"], -32600, "{invalid}");

    // Not JSON at all: nothing is owed, but the server must keep serving.
    server.send_line("this is not json");
    let pong = server.request(4, "ping", json!({}));
    assert!(pong["result"].is_object(), "{pong}");
}

#[test]
fn closing_stdin_before_initialize_exits_cleanly() {
    assert!(Server::spawn(&[]).close());
}
