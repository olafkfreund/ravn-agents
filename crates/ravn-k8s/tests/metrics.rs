//! Scrape the same listener and dispatch wrapper used by the binaries.

use std::net::SocketAddr;

use ravn_k8s::{
    config::Config,
    metrics::{parse_bind, Metrics},
    publish::Publisher,
};
use reqwest::{Client, StatusCode};

#[tokio::test]
async fn bind_is_explicit_and_errors_reach_startup() {
    let (metrics, _) = Metrics::executor().unwrap();
    for value in [None, Some(""), Some(" \t ")] {
        assert_eq!(
            metrics.serve(parse_bind(value).unwrap()).await.unwrap(),
            None
        );
    }
    assert_eq!(
        parse_bind(Some("[::1]:9090")).unwrap(),
        Some("[::1]:9090".parse().unwrap())
    );
    assert!(parse_bind(Some("localhost:wrong")).is_err());
    let occupied = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    assert!(metrics
        .serve(Some(occupied.local_addr().unwrap()))
        .await
        .is_err());
}

async fn scrape(addr: SocketAddr, expected: &[(&str, &str, u64)]) {
    let response = Client::new()
        .get(format!("http://{addr}/metrics"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()["content-type"],
        "text/plain; version=0.0.4; charset=utf-8"
    );
    let body = response.text().await.unwrap();
    let lines: Vec<_> = body
        .lines()
        .filter(|line| !line.starts_with("# HELP "))
        .collect();
    assert_eq!(lines.len(), 2 * expected.len(), "{body}");
    for (name, kind, value) in expected {
        assert!(
            lines.contains(&format!("# TYPE {name} {kind}").as_str()),
            "{body}"
        );
        assert!(
            lines.contains(&format!("{name} {value}").as_str()),
            "{body}"
        );
    }
}

#[tokio::test]
async fn idle_publisher_serves_only_its_scrape_resource() {
    let config = Config {
        nats_url: String::new(),
        agent_id: ravn_core::AgentId(uuid::Uuid::now_v7()),
        host: "cluster".into(),
        namespace: None,
        node_name: None,
        ingest_url: Some("http://127.0.0.1:1".into()),
        sa_token_file: "/missing".into(),
        buffer_path: ":memory:".into(),
        buffer_max: 100,
    };
    let publisher = Publisher::connect(&config).await.unwrap();
    let addr = publisher
        .metrics()
        .serve(parse_bind(Some("127.0.0.1:0")).unwrap())
        .await
        .unwrap()
        .unwrap();
    scrape(
        addr,
        &[
            ("ravn_k8s_events_published_total", "counter", 0),
            ("ravn_k8s_publish_failures_total", "counter", 0),
            ("ravn_k8s_queue_depth", "gauge", 0),
        ],
    )
    .await;
    let client = Client::new();
    assert_eq!(
        client
            .post(format!("http://{addr}/metrics"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::METHOD_NOT_ALLOWED
    );
    assert_eq!(
        client
            .get(format!("http://{addr}/other"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn executor_counts_dispatch_on_first_poll() {
    let (metrics, commands) = Metrics::executor().unwrap();
    let addr = metrics
        .serve(parse_bind(Some("127.0.0.1:0")).unwrap())
        .await
        .unwrap()
        .unwrap();
    let name = "ravn_k8s_executor_commands_started_total";
    drop(commands.clone().dispatch(async { panic!("never polled") }));
    scrape(addr, &[(name, "counter", 0)]).await;
    commands
        .dispatch(async { scrape(addr, &[(name, "counter", 1)]).await })
        .await;
    scrape(addr, &[(name, "counter", 1)]).await;
}
