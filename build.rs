fn main() {
    println!("cargo:rerun-if-env-changed=NETLEDGER_VERSION");
    println!("cargo:rerun-if-env-changed=NETLEDGER_COMMIT");
    println!("cargo:rerun-if-env-changed=NETLEDGER_BUILD_TIME");

    let version = std::env::var("NETLEDGER_VERSION")
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string());
    let commit = std::env::var("NETLEDGER_COMMIT")
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "unknown".to_string());
    let build_time = std::env::var("NETLEDGER_BUILD_TIME")
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "unknown".to_string());

    println!("cargo:rustc-env=NETLEDGER_VERSION={version}");
    println!("cargo:rustc-env=NETLEDGER_COMMIT={commit}");
    println!("cargo:rustc-env=NETLEDGER_BUILD_TIME={build_time}");
}
