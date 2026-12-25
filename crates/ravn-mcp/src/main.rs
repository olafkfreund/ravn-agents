//! `ravn-mcp` binary entrypoint.
//!
//! Parses flags/env, builds the control-plane client, and serves MCP on stdio
//! or, with `--listen`, Streamable HTTP. All logging goes to **stderr** so
//! stdout carries only JSON-RPC frames on stdio — mixing log lines into stdout
//! would corrupt the protocol stream.

use std::process::ExitCode;

use ravn_mcp::config::{help_text, Config, Scope};
use ravn_mcp::{serve_http, serve_stdio, ControlPlaneClient, Handler};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> ExitCode {
    let config = match Config::parse(std::env::args().skip(1)) {
        Ok(Some(config)) => config,
        Ok(None) => {
            // --help
            println!("{}", help_text());
            return ExitCode::SUCCESS;
        }
        Err(usage) => {
            eprintln!("{usage}");
            return ExitCode::FAILURE;
        }
    };

    init_tracing(&config.log);

    if config.allow_mutations && config.token.is_none() {
        tracing::warn!(
            "--allow-mutations set but no --token-file/RAVN_MCP_TOKEN supplied; the control plane \
             will reject mutating calls unless its own auth is disabled"
        );
    }
    let transport = if config.http.is_some() {
        "http"
    } else {
        "stdio"
    };
    if let Some(http) = &config.http {
        if !http.listen.ip().is_loopback() {
            tracing::warn!(
                addr = %http.listen,
                "listening on a non-loopback address over plain HTTP; put a TLS reverse proxy in front"
            );
        }
        if !config.allow_mutations && http.tokens.iter().any(|t| t.scope == Scope::Mutate) {
            tracing::warn!("mutate tokens act as read: the server runs without --allow-mutations");
        }
    }
    tracing::info!(
        url = %config.base_url,
        allow_mutations = config.allow_mutations,
        authenticated = config.token.is_some(),
        "ravn-mcp starting ({transport})"
    );

    let client = match ControlPlaneClient::new(config.base_url, config.token) {
        Ok(client) => client,
        Err(error) => {
            tracing::error!(%error, "failed to build control-plane client");
            return ExitCode::FAILURE;
        }
    };

    let result = match config.http {
        Some(http) => serve_http(client, config.allow_mutations, http).await,
        None => serve_stdio(Handler::new(client, config.allow_mutations, false)).await,
    };
    if let Err(error) = result {
        tracing::error!(%error, "MCP {transport} server ended with error");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

/// Initialise tracing to **stderr** with the configured filter. `RUST_LOG`, if
/// set, is already folded into `config.log` by the parser.
fn init_tracing(filter: &str) {
    let env_filter = EnvFilter::try_new(filter).unwrap_or_else(|_| EnvFilter::new("warn"));
    tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_writer(std::io::stderr)
        .init();
}
