//! The Prometheus endpoint: format, bearer token, and counters that move.

mod common;

use common::mail;

fn value(text: &str, series: &str) -> f64 {
    text.lines()
        .find_map(|l| l.strip_prefix(series)?.strip_prefix(' ')?.parse().ok())
        .unwrap_or_else(|| panic!("no {series} in\n{text}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metrics_endpoint() {
    let h = common::start(
        &[],
        "[metrics]\nlisten = \"127.0.0.1:0\"\ntoken = \"s3cret\"",
    )
    .await;
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/metrics", l.local_addr().unwrap());
    tokio::spawn(onyx_server::metrics::serve(h.st.clone(), l));
    let http = reqwest::Client::new();

    // The token is required.
    let r = http.get(&url).send().await.unwrap();
    assert_eq!(r.status(), 401);
    let r = http.get(&url).bearer_auth("wrong").send().await.unwrap();
    assert_eq!(r.status(), 401);

    let scrape = || async {
        let r = http.get(&url).bearer_auth("s3cret").send().await.unwrap();
        assert_eq!(r.status(), 200);
        assert!(
            r.headers()["content-type"]
                .to_str()
                .unwrap()
                .starts_with("text/plain")
        );
        r.text().await.unwrap()
    };
    let before = scrape().await;
    assert!(before.contains("# TYPE onyx_queue_messages gauge"));
    assert!(before.contains(&format!(
        "onyx_build_info{{version=\"{}\"}} 1",
        env!("CARGO_PKG_VERSION")
    )));
    assert_eq!(value(&before, "onyx_queue_messages"), 0.0);
    assert_eq!(value(&before, "onyx_queue_oldest_age_seconds"), 0.0);
    assert_eq!(value(&before, "onyx_users{state=\"active\"}"), 0.0);

    let _ann = h.user("ann@onyx.test", false).await;
    let delivered = value(&before, "onyx_inbound_messages_total{result=\"delivered\"}");
    let rejected = value(&before, "onyx_inbound_messages_total{result=\"rejected\"}");
    h.smtp(
        "x@ext.test",
        &["ann@onyx.test"],
        &mail("x@ext.test", "ann@onyx.test", "m1"),
    )
    .await;
    h.smtp(
        "x@ext.test",
        &["nobody@onyx.test"],
        &mail("x@ext.test", "nobody@onyx.test", "m2"),
    )
    .await;

    let after = scrape().await;
    assert_eq!(value(&after, "onyx_users{state=\"active\"}"), 1.0);
    assert_eq!(value(&after, "onyx_messages"), 1.0);
    assert!(value(&after, "onyx_storage_bytes") > 0.0);
    // Counters are process-wide (other tests in this binary may add to them).
    assert!(value(&after, "onyx_inbound_messages_total{result=\"delivered\"}") >= delivered + 1.0);
    assert!(value(&after, "onyx_inbound_messages_total{result=\"rejected\"}") >= rejected + 1.0);
    // No addresses or user names are exposed.
    assert!(!after.contains("ann@"));
}
