use std::io::{self, Write};
use std::process::ExitCode;

const VERSION: &str = env!("NETLEDGER_VERSION");
const COMMIT: &str = env!("NETLEDGER_COMMIT");
const BUILD_TIME: &str = env!("NETLEDGER_BUILD_TIME");

fn version_line() -> String {
    format!("netledger {VERSION} (commit {COMMIT}, built {BUILD_TIME})")
}

fn usage_text() -> &'static str {
    "netledger - lightweight Linux network traffic ledger\n\
     \n\
     USAGE:\n\
     \x20   netledger <COMMAND>\n\
     \n\
     COMMANDS:\n\
     \x20   version     Print version information\n\
     \x20   help        Print this help message\n\
     \n\
     OPTIONS:\n\
     \x20   -V, --version   Print version information\n\
     \x20   -h, --help      Print this help message\n"
}

fn run<I, S, W, E>(args: I, mut out: W, mut err: E) -> u8
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
    W: Write,
    E: Write,
{
    let args: Vec<String> = args.into_iter().map(|s| s.as_ref().to_string()).collect();

    match args.as_slice() {
        [] => {
            let _ = out.write_all(usage_text().as_bytes());
            0
        }
        [arg] if arg == "--version" || arg == "-V" || arg == "version" => {
            let _ = writeln!(out, "{}", version_line());
            0
        }
        [arg] if arg == "--help" || arg == "-h" || arg == "help" => {
            let _ = out.write_all(usage_text().as_bytes());
            0
        }
        [arg, ..] => {
            let _ = writeln!(
                err,
                "error: unknown argument '{arg}'\n\nRun 'netledger --help' for usage."
            );
            2
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = run(args, io::stdout().lock(), io::stderr().lock());
    ExitCode::from(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prints_version_for_flag_and_subcommand() {
        for arg in ["--version", "-V", "version"] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run([arg], &mut out, &mut err);
            assert_eq!(code, 0);
            assert!(err.is_empty());
            assert_eq!(String::from_utf8(out).unwrap().trim_end(), version_line());
        }
    }

    #[test]
    fn prints_help_for_empty_and_help_args() {
        for args in [vec![], vec!["--help"], vec!["-h"], vec!["help"]] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run(args, &mut out, &mut err);
            assert_eq!(code, 0);
            assert!(err.is_empty());
            assert!(String::from_utf8(out).unwrap().contains("USAGE:"));
        }
    }

    #[test]
    fn rejects_unknown_arguments_with_exit_code_2() {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run(["--unknown-flag"], &mut out, &mut err);
        assert_eq!(code, 2);
        assert!(out.is_empty());
        assert!(String::from_utf8(err).unwrap().contains("--unknown-flag"));
    }
}
