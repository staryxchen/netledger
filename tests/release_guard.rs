use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn package_assignment(text: &str, key: &str) -> Option<String> {
    let mut in_package = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            in_package = trimmed == "[package]";
            continue;
        }
        if !in_package {
            continue;
        }
        let Some(rest) = trimmed.strip_prefix(key) else {
            continue;
        };
        if !rest.starts_with(|c: char| c.is_whitespace() || c == '=') {
            continue;
        }
        let Some(rest) = rest.trim_start().strip_prefix('=') else {
            continue;
        };
        let rest = rest.trim();
        let Some(rest) = rest.strip_prefix('"') else {
            continue;
        };
        let Some(value) = rest.strip_suffix('"') else {
            continue;
        };
        return Some(value.to_string());
    }
    None
}

fn read_package_assignment(path: &Path, key: &str) -> String {
    let text = fs::read_to_string(path).unwrap_or_else(|err| {
        panic!("read {}: {err}", path.display());
    });
    package_assignment(&text, key).unwrap_or_else(|| {
        panic!("missing [package] {key} in {}", path.display());
    })
}

fn run_bash(script: &Path, args: &[&str]) -> std::process::Output {
    Command::new("bash")
        .arg(script)
        .args(args)
        .output()
        .unwrap_or_else(|err| panic!("run {}: {err}", script.display()))
}

fn assert_success(output: &std::process::Output, context: &str) {
    assert!(
        output.status.success(),
        "{context} failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn mit_license_matches_package_manifests() {
    let root = repo_root();
    let license = fs::read_to_string(root.join("LICENSE")).expect("LICENSE");
    assert!(
        license.starts_with("MIT License\n"),
        "LICENSE is not the MIT text"
    );
    assert!(
        license.contains("Permission is hereby granted, free of charge"),
        "LICENSE is missing the MIT grant"
    );
    assert!(
        license.contains("THE SOFTWARE IS PROVIDED \"AS IS\""),
        "LICENSE is missing the MIT warranty disclaimer"
    );
    for rel in [
        "Cargo.toml",
        "netledger-bpf-abi/Cargo.toml",
        "netledger-ebpf/Cargo.toml",
    ] {
        let path = root.join(rel);
        assert_eq!(
            read_package_assignment(&path, "license"),
            "MIT",
            "{rel} license"
        );
    }
}

#[test]
fn service_unit_bounds_memlock() {
    let text = fs::read_to_string(repo_root().join("deploy/netledger.service")).expect("unit");
    let memlock: Vec<_> = text
        .lines()
        .filter(|line| line.trim_start().starts_with("LimitMEMLOCK="))
        .collect();
    assert_eq!(memlock, ["LimitMEMLOCK=8M"]);
    assert!(!text.contains("LimitMEMLOCK=infinity"));
    assert!(text.lines().any(|line| line == "User=netledger"));
    assert!(text.lines().any(|line| line == "MemoryMax=64M"));
}

#[test]
fn release_tag_matches_workspace_versions() {
    let root = repo_root();
    let version = read_package_assignment(&root.join("Cargo.toml"), "version");
    let script = root.join("scripts/check-release-version.sh");
    let output = run_bash(
        &script,
        &[&format!("v{version}"), root.to_str().expect("utf-8 root")],
    );
    assert_success(&output, "workspace version guard");
}

#[test]
fn release_version_script_self_test() {
    let script = repo_root().join("scripts/check-release-version.sh");
    let output = run_bash(&script, &["--self-test"]);
    assert_success(&output, "check-release-version --self-test");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("check-release-version: self-test OK"),
        "unexpected self-test output:\n{stdout}"
    );
}

#[test]
fn bpf_linker_download_stays_in_stage_dir() {
    let script = repo_root().join("scripts/build-release.sh");
    let output = run_bash(&script, &["--self-test"]);
    assert_success(&output, "build-release --self-test");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("build-release: self-test OK"),
        "unexpected self-test output:\n{stdout}"
    );
}

#[test]
fn build_release_self_test_rejects_other_arguments() {
    let script = repo_root().join("scripts/build-release.sh");
    let cases: &[&[&str]] = &[
        &["--self-test", "--smoke"],
        &["--smoke", "--self-test"],
        &["--self-test", "--ebpf"],
        &["--ebpf", "--self-test"],
        &["--self-test", "dist"],
        &["--self-test", "--", "dist"],
    ];
    for args in cases {
        let output = run_bash(&script, args);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success(),
            "expected failure for {args:?}\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert!(
            stderr.contains("usage:") && stderr.contains("--self-test"),
            "expected self-test usage on stderr for {args:?}:\n{stderr}"
        );
        assert!(
            !stdout.contains("self-test OK"),
            "self-test ran despite extra arguments {args:?}"
        );
    }
}

#[test]
fn publish_release_self_test() {
    let script = repo_root().join("scripts/publish-release.sh");
    let output = run_bash(&script, &["--self-test"]);
    assert_success(&output, "publish-release --self-test");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("publish-release: self-test OK"),
        "unexpected self-test output:\n{stdout}"
    );
}

#[test]
fn publish_release_self_test_rejects_other_arguments() {
    let script = repo_root().join("scripts/publish-release.sh");
    let output = run_bash(&script, &["--self-test", "release"]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "expected failure\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stderr.contains("usage:") && stderr.contains("--self-test"),
        "expected self-test usage on stderr:\n{stderr}"
    );
    assert!(
        !stdout.contains("self-test OK"),
        "self-test ran despite extra arguments"
    );
}

fn remove_on_drop(path: &std::path::Path) -> impl Drop {
    struct Guard(std::path::PathBuf);
    impl Drop for Guard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let _ = fs::create_dir_all(path);
    Guard(path.to_path_buf())
}

fn assert_script_resolves_relative_binary(script_name: &str) {
    let root = repo_root();
    let scratch = std::env::temp_dir().join(format!(
        "netledger-{script_name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    let _guard = remove_on_drop(&scratch);
    let physical = fs::canonicalize(&scratch).unwrap_or_else(|err| {
        panic!("canonicalize {}: {err}", scratch.display());
    });
    let output = Command::new("bash")
        .arg(root.join("scripts").join(script_name))
        .arg("missing-bin")
        .current_dir(&physical)
        .output()
        .unwrap_or_else(|err| panic!("run {script_name}: {err}"));
    let stderr = String::from_utf8_lossy(&output.stderr);
    let expected = physical.join("missing-bin");
    assert!(
        !output.status.success(),
        "{script_name} should fail for a missing binary\n{stderr}"
    );
    assert!(
        stderr.contains(&expected.display().to_string()),
        "{script_name} did not resolve the relative binary from the caller cwd.\nexpected: {}\nstderr:\n{stderr}",
        expected.display()
    );
}

fn assert_script_keeps_absolute_binary_path(script_name: &str) {
    let root = repo_root();
    let scratch = std::env::temp_dir().join(format!(
        "netledger-{script_name}-abs-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    let _guard = remove_on_drop(&scratch);
    let missing = fs::canonicalize(&scratch)
        .unwrap_or_else(|err| panic!("canonicalize {}: {err}", scratch.display()))
        .join("no-such-netledger");
    let output = Command::new("bash")
        .arg(root.join("scripts").join(script_name))
        .arg(&missing)
        .current_dir(&root)
        .output()
        .unwrap_or_else(|err| panic!("run {script_name}: {err}"));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "{script_name} should fail for a missing absolute binary\n{stderr}"
    );
    assert!(
        stderr.contains(&missing.display().to_string()),
        "{script_name} rewrote an absolute binary path.\nexpected: {}\nstderr:\n{stderr}",
        missing.display()
    );
}

#[test]
fn verify_scripts_resolve_relative_binaries_from_the_caller_cwd() {
    assert_script_resolves_relative_binary("verify-e2e.sh");
    assert_script_resolves_relative_binary("verify-ebpf.sh");
}

#[test]
fn verify_scripts_keep_absolute_binary_paths() {
    assert_script_keeps_absolute_binary_path("verify-e2e.sh");
    assert_script_keeps_absolute_binary_path("verify-ebpf.sh");
}
