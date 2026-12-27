//! The first-active checkpoint as the pipeline calls it, wait included.
//!
//! Its own file, and therefore its own test binary and its own process. The
//! sibling `checkpoint_allow_file.rs` mutates the same environment variables,
//! and integration tests inside one binary still run as parallel threads — two
//! files is what actually keeps them from racing.

use harness::checkpoint::{ALLOW_FILE_ENV, FIRST_ACTIVE};

/// The gate as the pipeline actually calls it, including the wait.
///
/// Same single-test discipline as above, and for the same reason. The wait is
/// shortened to a second so the timeout path is a test and not a coffee break.
#[tokio::test]
async fn the_first_active_gate_holds_releases_and_times_out() {
    use harness::pipeline::first_active_checkpoint;

    let dir = std::env::temp_dir().join(format!("ns-gate-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let file = dir.join("allow.json");
    // Drain into a channel wide enough that the gate never blocks on the feed.
    let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(256);
    let drain = |rx: &mut tokio::sync::mpsc::Receiver<String>| {
        let mut out = Vec::new();
        while let Ok(l) = rx.try_recv() {
            out.push(l);
        }
        out.join("\n")
    };

    std::env::remove_var("NEUROSPLOIT_CHECKPOINT_ALLOW");
    std::env::remove_var("NEUROSPLOIT_CHECKPOINT_ALLOW_HIGH");
    std::env::remove_var(ALLOW_FILE_ENV);
    std::env::set_var("NEUROSPLOIT_CHECKPOINT_WAIT", "1");

    // `off` — the CLI default — is a no-op, which is why adding this gate
    // changed nothing for runs that never asked for it.
    std::env::set_var("NEUROSPLOIT_CHECKPOINTS", "off");
    assert!(first_active_checkpoint(&tx).await.is_ok());
    assert_eq!(drain(&mut rx), "", "off says nothing at all");

    // `record` — what the console already passes — notes it and proceeds.
    std::env::set_var("NEUROSPLOIT_CHECKPOINTS", "record");
    assert!(first_active_checkpoint(&tx).await.is_ok());
    let said = drain(&mut rx);
    assert!(said.contains("checkpoint") && said.contains(FIRST_ACTIVE), "{said}");

    // `enforce` with no way to answer refuses AT ONCE rather than holding: a
    // gate nobody can open is a denial, and saying so late helps no one.
    std::env::set_var("NEUROSPLOIT_CHECKPOINTS", "enforce");
    let started = std::time::Instant::now();
    let err = first_active_checkpoint(&tx).await.unwrap_err();
    assert!(err.starts_with("DENY_CHECKPOINT_NO_OPERATOR"), "{err}");
    assert!(started.elapsed() < std::time::Duration::from_millis(500), "it must not wait");
    assert!(drain(&mut rx).contains("BLOCKED"));

    // With a channel but no grant, it waits and then refuses.
    std::env::set_var(ALLOW_FILE_ENV, file.to_str().unwrap());
    std::fs::write(&file, "[]").unwrap();
    let err = first_active_checkpoint(&tx).await.unwrap_err();
    assert!(err.starts_with("DENY_CHECKPOINT_TIMEOUT"), "{err}");
    let said = drain(&mut rx);
    assert!(said.contains("operator checkpoint") && said.contains("ACTIVE testing"), "{said}");

    // Granted up front, it never holds at all: an already-allowed action is
    // the `record` case, so it is logged as allowed and the run goes on.
    std::fs::write(&file, format!(r#"["{FIRST_ACTIVE}"]"#)).unwrap();
    let started = std::time::Instant::now();
    assert!(first_active_checkpoint(&tx).await.is_ok());
    assert!(started.elapsed() < std::time::Duration::from_millis(500), "a standing grant must not wait");
    let said = drain(&mut rx);
    assert!(said.contains("allowing") && said.contains(FIRST_ACTIVE), "{said}");

    // And granted WHILE it waits — the case the whole file exists for. The gate
    // is already holding when the operator answers.
    std::fs::write(&file, "[]").unwrap();
    std::env::set_var("NEUROSPLOIT_CHECKPOINT_WAIT", "20");
    let grant = file.clone();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(600)).await;
        std::fs::write(&grant, format!(r#"["{FIRST_ACTIVE}"]"#)).unwrap();
    });
    let started = std::time::Instant::now();
    assert!(first_active_checkpoint(&tx).await.is_ok(), "a grant made mid-wait must release the run");
    assert!(started.elapsed() < std::time::Duration::from_secs(10), "it must not sit out the full wait");
    assert!(drain(&mut rx).contains("operator allowed"));

    std::env::remove_var("NEUROSPLOIT_CHECKPOINTS");
    std::env::remove_var("NEUROSPLOIT_CHECKPOINT_WAIT");
    std::env::remove_var(ALLOW_FILE_ENV);
    let _ = std::fs::remove_dir_all(&dir);
}
