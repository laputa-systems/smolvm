//! Claimed native scratch through the real CLI, using an isolated state root and no VMs.
#![cfg(unix)]

use std::process::{Command, Output};

const NAME: &str = "claimed-start";
const SCRATCH_ID: &str = "123e4567-e89b-42d3-a456-426614174000";

fn smolvm(root: &std::path::Path, args: &[&str]) -> Output {
    // A supervised start requires its readiness channel on descriptor 4.
    Command::new("/bin/sh")
        .args(["-c", "exec \"$0\" \"$@\" 4>/dev/null", env!("CARGO_BIN_EXE_smolvm")])
        .args(args)
        .env("SMOLVM_DATA_DIR", root)
        .env("SMOLVM_CONFIG", root.join("settings.toml"))
        .env("SMOLVM_AGENT_ROOTFS", root.join("no-rootfs-needed"))
        .env("NO_COLOR", "1")
        .output()
        .unwrap()
}

fn start(root: &std::path::Path, claim: &[&str]) -> String {
    let mut args = vec!["machine", "start", "--name", NAME, "--no-workload"];
    args.extend(claim);
    let output = smolvm(root, &args);
    assert!(!output.status.success());
    String::from_utf8(output.stderr).unwrap()
}

#[test]
fn a_supervised_start_reaches_the_claim_check_and_a_plain_start_does_not() {
    let directory = tempfile::Builder::new().prefix("cs-").tempdir_in("/tmp").unwrap();
    // The database is opened without following links, and macOS links /tmp.
    let root = &directory.path().canonicalize().unwrap();
    let plan = smolvm(root, &[
        "machine", "scratch-plan", "--name", NAME, "--scratch-id", SCRATCH_ID,
        "--activation-budget-bytes", "1073741824", "--capture-budget-bytes", "1073741824",
        "--mem", "512", "--storage", "1", "--overlay", "1", "--json",
    ]);
    assert!(plan.status.success(), "{}", String::from_utf8_lossy(&plan.stderr));
    let plan: serde_json::Value = serde_json::from_slice(&plan.stdout).unwrap();
    let digest = plan["planDigest"].as_str().unwrap();
    let created = smolvm(root, &[
        "machine", "create", "--name", NAME, "--disk-profile", "private-raw-v1",
        "--scratch-id", SCRATCH_ID, "--scratch-plan-digest", digest, "--scratch-incarnation", "1",
        "--scratch-activation-budget-bytes", "1073741824", "--scratch-capture-budget-bytes", "1073741824",
        "--cpus", "1", "--mem", "512", "--storage", "1", "--overlay", "1",
    ]);
    assert!(created.status.success(), "{}", String::from_utf8_lossy(&created.stderr));

    let plain = start(root, &[]);
    assert!(plain.contains("requires matching scratch identity"), "{plain}");

    let other = format!("sha256:{}", "0".repeat(64));
    let mismatched = start(root, &["--scratch-id", SCRATCH_ID, "--scratch-plan-digest", &other, "--supervise"]);
    assert!(mismatched.contains("require matching supervised start"), "{mismatched}");

    // Without an execution lease the matching claim is refused after the lock, before any boot.
    let matching = start(root, &["--scratch-id", SCRATCH_ID, "--scratch-plan-digest", digest, "--supervise"]);
    assert!(matching.contains("outside the supervised private-raw profile"), "{matching}");
}
