use std::io;
use std::process::ExitCode;

use netledger::cli::{self, LinuxRuntime};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let runtime = LinuxRuntime::default();
    let code = cli::run(args, &runtime, io::stdout().lock(), io::stderr().lock());
    ExitCode::from(code)
}
