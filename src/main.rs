use firestarter::cmdline;
use std::process::ExitCode;

fn main() -> ExitCode {
    env_logger::init();
    match cmdline::execute() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("firestarter: {:#}", err);
            ExitCode::FAILURE
        }
    }
}
