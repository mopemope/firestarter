use anyhow::{Error, Result};
use jiff::{tz::TimeZone, Timestamp};
use log::debug;
use std::convert::TryFrom;
use std::fs::{self, remove_file, rename, File, OpenOptions};
use std::io;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::{Duration, SystemTime};

// Keep the historical extra dot for extensionless log names.
fn backup_path(p: &Path, suffix: impl std::fmt::Display) -> PathBuf {
    let mut name = p.as_os_str().to_owned();
    name.push(if p.extension().is_some() { "." } else { ".." });
    name.push(suffix.to_string());
    PathBuf::from(name)
}

pub trait RotatePolicy {
    fn rotate(&mut self, buf: &[u8], p: &Path, file: &File) -> io::Result<bool>;
}

struct SizeRotatePolicy {
    max_file_size: u64,
    max_backup: u32,
}

impl SizeRotatePolicy {
    fn new(max_file_size: u64, max_backup: u32) -> Self {
        SizeRotatePolicy {
            max_file_size,
            max_backup,
        }
    }
}

impl RotatePolicy for SizeRotatePolicy {
    fn rotate(&mut self, buf: &[u8], p: &Path, file: &File) -> io::Result<bool> {
        let max_file_size = self.max_file_size;
        let max_backup = self.max_backup;
        let buf_len = buf.len() as u64;

        let metadata = file.metadata()?;
        let size = metadata.len();
        if max_file_size > buf_len + size {
            return Ok(false);
        }
        if !p.exists() {
            return Ok(false);
        }
        if max_backup == 0 {
            file.set_len(0)?;
            return Ok(false);
        }
        let mut last = 1;
        while last < max_backup && backup_path(p, last).try_exists()? {
            last += 1;
        }
        for index in (1..last).rev() {
            rename(backup_path(p, index), backup_path(p, index + 1))?;
        }
        rename(p, backup_path(p, 1))?;
        Ok(true)
    }
}

struct TimedRotatePolicy {
    rollover_at: SystemTime,
    duration: Duration,
    format: &'static str,
    interval_start: SystemTime,
    max_backup: u32,
    check_time: SystemTime,
    midnight: bool,
    zone: TimeZone,
}

impl TimedRotatePolicy {
    fn new(interval: u32, when: &str, utc: &str, max_backup: u32, log_file: &str) -> Result<Self> {
        let utc = utc == "U" || utc == "UTC";
        let (interval_secs, fmt, midnight): (u64, &str, bool) = match when {
            "S" => (1, "%Y%m%d%H%M%S", false),
            "M" => (60, "%Y%m%d%H%M", false),
            "H" => (60 * 60, "%Y%m%d%H", false),
            "D" => (60 * 60 * 24, "%Y%m%d", false),
            "MIDNIGHT" => (60 * 60 * 24, "%Y%m%d", true),
            _ => anyhow::bail!("unknown log rotation interval {}", when),
        };
        let duration = if when == "MIDNIGHT" {
            Duration::from_secs(interval_secs)
        } else {
            Duration::from_secs(interval_secs * u64::from(interval))
        };
        anyhow::ensure!(
            !duration.is_zero(),
            "log rotation interval must be positive"
        );
        let f = Path::new(log_file);
        let now = if f.exists() {
            f.metadata()?.modified()?
        } else {
            SystemTime::now()
        };
        let zone = if utc {
            TimeZone::UTC
        } else {
            TimeZone::system()
        };
        let rollover_at = Self::compute_rollover(now, &zone, midnight, duration)?;
        let check_time = SystemTime::now();

        Ok(TimedRotatePolicy {
            rollover_at,
            duration,
            format: fmt,
            interval_start: now,
            max_backup,
            check_time,
            midnight,
            zone,
        })
    }

    fn compute_rollover(
        now: SystemTime,
        zone: &TimeZone,
        midnight: bool,
        duration: Duration,
    ) -> io::Result<SystemTime> {
        if midnight {
            let ts = Timestamp::try_from(now).map_err(io::Error::other)?;
            let tomorrow = zone
                .to_datetime(ts)
                .date()
                .tomorrow()
                .map_err(io::Error::other)?;
            let next = zone
                .to_timestamp(tomorrow.at(0, 0, 0, 0))
                .map_err(io::Error::other)?;
            SystemTime::try_from(next).map_err(io::Error::other)
        } else {
            now.checked_add(duration)
                .ok_or_else(|| io::Error::other("rotation time out of range"))
        }
    }

    fn timed_rotate(&mut self, now: SystemTime, p: &Path) -> io::Result<bool> {
        let max_backup = self.max_backup;
        if self.rollover_at > now {
            return Ok(false);
        }
        if !p.exists() {
            return Ok(false);
        }
        let start = Timestamp::try_from(self.interval_start).map_err(io::Error::other)?;
        let suffix = start
            .to_zoned_datetime(self.zone.clone())
            .strftime(self.format)
            .to_string();
        let new_path = backup_path(p, &suffix);
        debug!("rename backup log file. {:?} -> {:?}", p, new_path);
        rename(p, &new_path)?;
        self.interval_start = now;
        self.rollover_at = Self::compute_rollover(now, &self.zone, self.midnight, self.duration)?;
        Self::remove_old_backup(p, max_backup as usize, suffix.len())?;
        Ok(true)
    }

    fn remove_old_backup(p: &Path, max_backup: usize, digits: usize) -> io::Result<()> {
        let prefix = backup_path(p, "");
        let prefix = prefix
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| io::Error::other("invalid log filename"))?;
        let parent = p
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut backups = Vec::new();
        for entry in fs::read_dir(parent)? {
            let entry = entry?;
            let name = entry.file_name();
            if let Some(suffix) = name.to_str().and_then(|s| s.strip_prefix(prefix)) {
                if suffix.len() == digits
                    && suffix.bytes().all(|b| b.is_ascii_digit())
                    && entry.file_type()?.is_file()
                {
                    backups.push(entry.path());
                }
            }
        }
        backups.sort_unstable();
        for path in backups
            .iter()
            .take(backups.len().saturating_sub(max_backup))
        {
            remove_file(path)?;
        }
        Ok(())
    }
}

impl RotatePolicy for TimedRotatePolicy {
    fn rotate(&mut self, _buf: &[u8], p: &Path, _file: &File) -> io::Result<bool> {
        if let Ok(elapsed) = self.check_time.elapsed() {
            if elapsed.as_secs() >= 1 {
                self.check_time = SystemTime::now();
                return self.timed_rotate(SystemTime::now(), p);
            }
        }
        Ok(false)
    }
}

pub struct LogFile {
    inner: Option<File>,
    log_file: PathBuf,
    policy: Box<dyn RotatePolicy>,
}

impl LogFile {
    pub fn new(log_file: PathBuf, policy: Box<dyn RotatePolicy>) -> Self {
        LogFile {
            inner: None,
            log_file,
            policy,
        }
    }

    pub fn open(&mut self) -> io::Result<()> {
        let file = OpenOptions::new()
            .append(true)
            .create(true)
            .open(self.log_file.as_path())?;
        self.inner = Some(file);
        Ok(())
    }

    fn try_rotate(&mut self, buf: &[u8]) -> io::Result<()> {
        let newfile = if let Some(ref mut inner) = self.inner {
            inner.flush()?;

            let &mut LogFile {
                ref log_file,
                ref mut policy,
                ..
            } = self;

            if policy.rotate(buf, log_file, &inner)? {
                let file = OpenOptions::new()
                    .append(true)
                    .create(true)
                    .open(log_file)?;
                Some(file)
            } else {
                None
            }
        } else {
            None
        };

        if newfile.is_some() {
            self.inner = newfile;
        }

        Ok(())
    }
}

impl Write for LogFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.try_rotate(buf)?;
        if let Some(ref mut inner) = self.inner {
            inner.write(buf)
        } else {
            Ok(0)
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        if let Some(ref mut inner) = self.inner {
            inner.flush()
        } else {
            Ok(())
        }
    }
}

impl FromStr for LogFile {
    type Err = Error;

    fn from_str(s: &str) -> Result<LogFile, Error> {
        let (kind, args) = s
            .split_once(':')
            .ok_or_else(|| anyhow::anyhow!("invalid log specification"))?;
        let fields: Vec<_> = args
            .splitn(if kind == "size" { 3 } else { 5 }, ':')
            .collect();
        let (path, policy): (&str, Box<dyn RotatePolicy>) = match (kind, fields.as_slice()) {
            ("size", [size, backups, path]) => (
                *path,
                Box::new(SizeRotatePolicy::new(size.parse()?, backups.parse()?)),
            ),
            ("time", [interval, when, utc, backups, path]) => (
                *path,
                Box::new(TimedRotatePolicy::new(
                    interval.parse()?,
                    &when.to_ascii_uppercase(),
                    &utc.to_ascii_uppercase(),
                    backups.parse()?,
                    path,
                )?),
            ),
            _ => anyhow::bail!("invalid {} log specification", kind),
        };
        anyhow::ensure!(
            Path::new(path).file_name().is_some(),
            "missing log filename"
        );
        Ok(LogFile::new(PathBuf::from(path), policy))
    }
}

#[test]
fn test_log_file_from_str() {
    assert!("size:10240:5:/tmp/out.log".parse::<LogFile>().is_ok());
    assert!("time:3:D:U:7:/tmp/out.log".parse::<LogFile>().is_ok());
    for invalid in [
        "size:1",
        "size:x:0:log",
        "size:1:1:",
        "time:0:S:U:3:log",
        "time:1:X:U:3:log",
    ] {
        assert!(invalid.parse::<LogFile>().is_err(), "{}", invalid);
    }
    assert!("rotate:1:/tmp/out.log".parse::<LogFile>().is_err());
}

#[test]
fn test_midnight_rollover_crosses_dst() {
    let zone = TimeZone::get("America/New_York").unwrap();
    for (start, expected_hours) in [("2024-03-10T05:00:00Z", 23), ("2024-11-03T04:00:00Z", 25)] {
        let now = SystemTime::try_from(start.parse::<Timestamp>().unwrap()).unwrap();
        let next =
            TimedRotatePolicy::compute_rollover(now, &zone, true, Duration::from_secs(86400))
                .unwrap();
        assert_eq!(
            next.duration_since(now).unwrap().as_secs(),
            expected_hours * 3600
        );
    }
}
