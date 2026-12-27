//! The operator allow-file, exercised against the real environment.
//!
//! This lives in its own integration test rather than in `checkpoint.rs`'s unit
//! tests for one reason: it has to set process environment variables, and the
//! library's 1400-odd unit tests run as parallel threads in a single process.
//! A test that mutates shared process state cannot be one of them without
//! making its neighbours flaky. An integration test file is its own binary, and
//! keeping the whole thing inside a single `#[test]` means nothing inside it
//! runs concurrently either.
//!
//! The property that matters is the last one: the allow-file is re-read on
//! every check. That is what turns `enforce` from "a mode you satisfy by
//! relaunching" into "a question an operator can answer while the run waits".

use harness::checkpoint::{allow_channel_open, allowlisted, gate_first_active, GateDecision, ALLOW_FILE_ENV, FIRST_ACTIVE};

#[test]
fn the_allow_file_opens_and_closes_the_gate_while_a_run_is_in_flight() {
    let dir = std::env::temp_dir().join(format!("ns-allow-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let file = dir.join("checkpoint-allow.json");

    // A clean slate: enforce, and no channel at all.
    std::env::set_var("NEUROSPLOIT_CHECKPOINTS", "enforce");
    std::env::remove_var("NEUROSPLOIT_CHECKPOINT_ALLOW");
    std::env::remove_var("NEUROSPLOIT_CHECKPOINT_ALLOW_HIGH");
    std::env::remove_var(ALLOW_FILE_ENV);

    assert!(!allow_channel_open(), "no env, no file — nobody can open this gate");
    assert!(matches!(gate_first_active(), GateDecision::Block(_)));

    // Pointing at a file that does not exist yet still counts as a channel:
    // the console creates it when the operator answers.
    std::env::set_var(ALLOW_FILE_ENV, file.to_str().unwrap());
    assert!(allow_channel_open(), "a configured path is a channel, even before the file exists");
    assert!(matches!(gate_first_active(), GateDecision::Block(_)), "an absent file grants nothing");

    // A file that is there but says nothing is still not an allow.
    std::fs::write(&file, "[]").unwrap();
    assert!(matches!(gate_first_active(), GateDecision::Block(_)));

    // Nor is a broken one — a malformed allow must never read as permission.
    std::fs::write(&file, "{ not json").unwrap();
    assert!(matches!(gate_first_active(), GateDecision::Block(_)));

    // The operator grants a DIFFERENT id: still blocked, because the grant is
    // per action and not a switch.
    std::fs::write(&file, r#"["ad.dcsync"]"#).unwrap();
    assert!(matches!(gate_first_active(), GateDecision::Block(_)));
    assert!(allowlisted("ad.dcsync"));
    assert!(!allowlisted(FIRST_ACTIVE));

    // Now the real grant, written while the "run" is waiting. No relaunch, no
    // new process, no re-read of the environment — the next check sees it.
    std::fs::write(&file, format!(r#"{{"allow":["{FIRST_ACTIVE}"]}}"#)).unwrap();
    assert!(matches!(gate_first_active(), GateDecision::Record(_)), "the gate opens on the operator's grant");

    // And revoking it closes the gate again, which is what makes the file the
    // live channel rather than a one-way latch.
    std::fs::write(&file, "[]").unwrap();
    assert!(matches!(gate_first_active(), GateDecision::Block(_)));

    // A wildcard grants everything, as it does in the env allow-list.
    std::fs::write(&file, r#"["*"]"#).unwrap();
    assert!(matches!(gate_first_active(), GateDecision::Record(_)));

    // `record` never blocks, whatever the file says, so a console that already
    // passes --checkpoints record is unaffected by any of this.
    std::fs::write(&file, "[]").unwrap();
    std::env::set_var("NEUROSPLOIT_CHECKPOINTS", "record");
    assert!(matches!(gate_first_active(), GateDecision::Record(_)));

    // And `off` — the CLI default — allows outright, which is why adding this
    // gate changed no existing run.
    std::env::set_var("NEUROSPLOIT_CHECKPOINTS", "off");
    assert_eq!(gate_first_active(), GateDecision::Allow);

    std::env::remove_var("NEUROSPLOIT_CHECKPOINTS");
    std::env::remove_var(ALLOW_FILE_ENV);
    let _ = std::fs::remove_dir_all(&dir);
}
