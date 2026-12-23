use crate::config::WorkerConfig;
use std::{io, path, time};

pub fn executable(config: &WorkerConfig) -> io::Result<(path::PathBuf, time::SystemTime)> {
    let path = path::Path::new(&config.working_directory)
        .join(&config.exec_start_cmd[0])
        .canonicalize()?;
    let modified = path.metadata()?.modified()?;
    Ok((path, modified))
}
