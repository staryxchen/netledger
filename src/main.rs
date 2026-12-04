use std::io;
use std::process::ExitCode;

use netledger::check::LinuxEnvProbe;
use netledger::cli;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let probe = LinuxEnvProbe;
    let code = cli::run(args, &probe, io::stdout().lock(), io::stderr().lock());
    ExitCode::from(code)
}
