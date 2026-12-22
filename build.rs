fn main() {
    println!("cargo::rerun-if-env-changed=NETLEDGER_VERSION");
    println!("cargo::rerun-if-env-changed=NETLEDGER_COMMIT");
    println!("cargo::rerun-if-env-changed=NETLEDGER_BUILD_TIME");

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

    println!("cargo::rustc-env=NETLEDGER_VERSION={version}");
    println!("cargo::rustc-env=NETLEDGER_COMMIT={commit}");
    println!("cargo::rustc-env=NETLEDGER_BUILD_TIME={build_time}");

    if std::env::var_os("CARGO_FEATURE_EBPF").is_none() {
        return;
    }

    println!("cargo::rerun-if-env-changed=NETLEDGER_BPF_ELF");
    let src = std::env::var("NETLEDGER_BPF_ELF").unwrap_or_else(|_| {
        panic!("NETLEDGER_BPF_ELF must point at the bpfel ELF when building with --features ebpf");
    });
    println!("cargo::rerun-if-changed={src}");
    let dest = std::path::PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"))
        .join("netledger.bpf.o");
    std::fs::copy(&src, &dest).unwrap_or_else(|err| {
        panic!("failed to copy BPF ELF '{src}' into OUT_DIR: {err}");
    });
}
