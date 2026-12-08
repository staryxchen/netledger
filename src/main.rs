#![cfg_attr(
    not(test),
    warn(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap,
        clippy::unwrap_used,
        clippy::panic,
    )
)]

use std::io;
use std::process::ExitCode;

use netledger::cli::{self, LinuxRuntime};

fn main() -> ExitCode {
    #[cfg(feature = "ebpf")]
    std::hint::black_box(netledger::ebpf_embed::embedded_elf());

    let args: Vec<String> = std::env::args().skip(1).collect();
    let runtime = LinuxRuntime::default();
    let code = cli::run(args, &runtime, io::stdout().lock(), io::stderr().lock());
    ExitCode::from(code)
}
