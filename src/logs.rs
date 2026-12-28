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

    fn write_limit(&self) -> usize {
        usize::MAX
    }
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
    fn write_limit(&self) -> usize {
        usize::try_from(self.max_file_size).unwrap_or(usize::MAX)
    }

    fn rotate(&mut self, buf: &[u8], p: &Path, file: &File) -> io::Result<bool> {
        let max_file_size = self.max_file_size;
        let max_backup = self.max_backup;
        let buf_len = buf.len() as u64;

        let metadata = file.metadata()?;
        let size = metadata.len();
        if buf_len <= max_file_size.saturating_sub(size) {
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
    midnight: bool,
    zone: TimeZone,
}

impl TimedRotatePolicy {
    fn new(interval: u32, when: &str, utc: &str, max_backup: u32, log_file: &str) -> Result<Self> {
        let utc = match utc {
            "U" | "UTC" => true,
            "L" | "LOCAL" => false,
            _ => anyhow::bail!("unknown log rotation timezone {}", utc),
        };
        let (interval_secs, fmt, midnight): (u64, &str, bool) = match when {
            "S" => (1, "%Y%m%d%H%M%S", false),
            "M" => (60, "%Y%m%d%H%M", false),
            "H" => (60 * 60, "%Y%m%d%H", false),
            "D" => (60 * 60 * 24, "%Y%m%d", false),
            "MIDNIGHT" => (60 * 60 * 24, "%Y%m%d", true),
            _ => anyhow::bail!("unknown log rotation interval {}", when),
        };
        let duration = Duration::from_secs(interval_secs * u64::from(interval));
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

        Ok(TimedRotatePolicy {
            rollover_at,
            duration,
            format: fmt,
            interval_start: now,
            max_backup,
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
            let date = zone
                .to_datetime(ts)
                .date()
                .checked_add(duration)
                .map_err(io::Error::other)?;
            let next = zone
                .to_timestamp(date.at(0, 0, 0, 0))
                .map_err(io::Error::other)?;
            SystemTime::try_from(next).map_err(io::Error::other)
        } else {
            now.checked_add(duration)
                .ok_or_else(|| io::Error::other("rotation time out of range"))
        }
    }

    fn timed_rotate(&mut self, now: SystemTime, p: &Path, file: &File) -> io::Result<bool> {
        let max_backup = self.max_backup;
        if self.rollover_at > now {
            return Ok(false);
        }
        if !p.exists() {
            return Ok(false);
        }
        let next = Self::compute_rollover(now, &self.zone, self.midnight, self.duration)?;
        if file.metadata()?.len() == 0 {
            // An idle interval must not evict a backup containing real data.
            self.interval_start = now;
            self.rollover_at = next;
            return Ok(false);
        }
        let start = Timestamp::try_from(self.interval_start).map_err(io::Error::other)?;
        let suffix = start
            .to_zoned_datetime(self.zone.clone())
            .strftime(self.format)
            .to_string();
        // A local timestamp can repeat when clocks move back. Reserve a
        // distinct name before rename, which would otherwise replace a backup.
        let mut index = 0u64;
        loop {
            let new_path = if index == 0 {
                backup_path(p, &suffix)
            } else {
                backup_path(p, format!("{}.{}", suffix, index))
            };
            match File::create_new(&new_path) {
                Ok(_) => {
                    debug!("rename backup log file. {:?} -> {:?}", p, new_path);
                    if let Err(e) = rename(p, &new_path) {
                        let _ = remove_file(&new_path);
                        return Err(e);
                    }
                    break;
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => index += 1,
                Err(e) => return Err(e),
            }
        }
        self.interval_start = now;
        self.rollover_at = next;
        Self::remove_old_backup(p, max_backup as usize, suffix.len())?;
        Ok(true)
    }

    fn backup_index(suffix: &str, digits: usize) -> Option<u64> {
        let (stamp, index) = match suffix.split_once('.') {
            None => (suffix, 0),
            Some((stamp, index)) => {
                let n = index.parse::<u64>().ok()?;
                if n == 0 || n.to_string() != index {
                    return None;
                }
                (stamp, n)
            }
        };
        if stamp.len() != digits || !stamp.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        // Pad omitted hours, minutes and seconds to validate the civil date.
        let full = format!("{:0<14}", stamp);
        // Jiff normalizes a leap second to 59. Only accept names we emit.
        let fmt = "%Y%m%d%H%M%S";
        let date = jiff::civil::DateTime::strptime(fmt, &full).ok()?;
        (date.strftime(fmt).to_string() == full).then_some(index)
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
                if let Some(index) = Self::backup_index(suffix, digits) {
                    if entry.file_type()?.is_file() {
                        // During a repeated local hour the filename alone cannot
                        // tell us which log was written most recently.
                        backups.push((entry.metadata()?.modified()?, index, entry.path()));
                    }
                }
            }
        }
        backups.sort_unstable();
        for (_, _, path) in backups
            .iter()
            .take(backups.len().saturating_sub(max_backup))
        {
            remove_file(path)?;
        }
        Ok(())
    }
}

impl RotatePolicy for TimedRotatePolicy {
    fn rotate(&mut self, _buf: &[u8], p: &Path, file: &File) -> io::Result<bool> {
        self.timed_rotate(SystemTime::now(), p, file)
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
        if buf.is_empty() {
            return Ok(0);
        }
        let buf = &buf[..buf.len().min(self.policy.write_limit())];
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
            ("size", [size, backups, path]) => {
                let size = size.parse()?;
                anyhow::ensure!(size > 0, "log size must be positive");
                (
                    *path,
                    Box::new(SizeRotatePolicy::new(size, backups.parse()?)),
                )
            }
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
        "size:0:2:log",
        "time:0:MIDNIGHT:U:3:log",
        "time:1:D:invalid:3:log",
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

#[test]
fn test_timed_backup_names() {
    for (stamp, digits, index) in [
        ("20240229", 8, Some(0)),
        ("2024110301.2", 10, Some(2)),
        ("202403101230", 12, Some(0)),
        ("20240310123059.1", 14, Some(1)),
        ("20230229", 8, None),
        ("20240310123060.1", 14, None),
        ("20240229.0", 8, None),
        ("20240229.01", 8, None),
        ("2024022924", 10, None),
        ("20240229.notes", 8, None),
        ("20240229", 14, None),
    ] {
        assert_eq!(
            TimedRotatePolicy::backup_index(stamp, digits),
            index,
            "{}",
            stamp
        );
    }
}

#[test]
fn test_midnight_uses_calendar_day_interval() {
    let zone = TimeZone::get("America/New_York").unwrap();
    let start = SystemTime::try_from("2024-03-09T17:00:00Z".parse::<Timestamp>().unwrap()).unwrap();
    let next =
        TimedRotatePolicy::compute_rollover(start, &zone, true, Duration::from_secs(2 * 86400))
            .unwrap();
    assert_eq!(next.duration_since(start).unwrap().as_secs(), 35 * 3600);
}
