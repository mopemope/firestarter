use crate::app::get_app_name;
use anyhow::{Error, Result};
use libc;
use log::warn;
use std::path::PathBuf;
use std::time::Duration;
use std::{env, io, time};

pub trait IsMinusOne {
    fn is_minus_one(&self) -> bool;
}

impl IsMinusOne for i32 {
    fn is_minus_one(&self) -> bool {
        *self == -1
    }
}
impl IsMinusOne for isize {
    fn is_minus_one(&self) -> bool {
        *self == -1
    }
}

pub fn cvt<T: IsMinusOne>(t: T) -> Result<T> {
    if t.is_minus_one() {
        Err(Error::new(io::Error::last_os_error()))
    } else {
        Ok(t)
    }
}

pub fn set_nonblock(fd: libc::c_int) -> Result<()> {
    unsafe {
        let flags = cvt(libc::fcntl(fd, libc::F_GETFL))?;
        cvt(libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK)).map(|_| ())
    }
}

pub fn format_duration(d: &Duration) -> String {
    let h = d.as_secs() / 3600;
    let m = (d.as_secs() / 60) % 60;
    let s = d.as_secs() % 60;
    format!("{:02}:{:02}:{:02}", h, m, s)
}

pub fn get_process_watch_file(name: &str, id: u64) -> PathBuf {
    let mut dir = env::temp_dir();
    dir.push(format!("{}-process-{}-{}.id", get_app_name(), name, id));
    dir
}

pub fn get_process_mtime(name: &str, id: u64) -> Result<time::SystemTime> {
    let path = get_process_watch_file(name, id);
    let metadata = path.metadata()?;
    Ok(metadata.modified()?)
}

pub fn timeout_process(timeout: u64, name: &str, id: u64) -> Result<bool> {
    let mtime = get_process_mtime(name, id)?;
    let ret = match mtime.elapsed() {
        Ok(elapsed) => {
            let sec = elapsed.as_secs();
            sec > timeout
        }
        Err(e) => {
            warn!("fail get elapsed. caused by: {}", e);
            false
        }
    };
    Ok(ret)
}

#[test]
fn test_format_duration() {
    assert_eq!("00:00:06", format_duration(&Duration::from_secs(6)));
    assert_eq!("01:02:03", format_duration(&Duration::from_secs(3723)));
    assert_eq!("25:00:00", format_duration(&Duration::from_secs(25 * 3600)));
}
