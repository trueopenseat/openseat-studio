//! `openseat-studio-agent <runtime directory>`

use openseat_studio_agent::{bootstrap, session};
use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let (Some(dir), None) = (args.next().map(PathBuf::from), args.next()) else {
        eprintln!("usage: openseat-studio-agent <runtime directory>");
        return ExitCode::from(2);
    };
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .init();
    let outcome = bootstrap::read(&dir).and_then(|bootstrap| {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build();
        let runtime = runtime.map_err(|e| {
            openseat_studio_types::Error::new(
                openseat_studio_types::error::ErrorCode::InternalUnexpected,
                e.to_string(),
            )
        })?;
        runtime.block_on(session::run(session::Start {
            runtime_dir: dir,
            bootstrap,
        }))
    });
    match outcome {
        Ok(status) => ExitCode::from(status),
        Err(error) => {
            tracing::error!(code = error.code.as_str(), "{}", error.message);
            ExitCode::FAILURE
        }
    }
}
