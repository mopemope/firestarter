use crate::config::WorkerConfig;
use crate::utils::{get_process_watch_file, timeout_process};
use log::{debug, error, info, warn};
use std::collections::HashMap;
use std::io::Write;
use std::os::unix::process::CommandExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::{fs, io, time};

#[derive(Debug)]
pub struct Process<'a> {
    pub id: u64,
    pub name: &'a str,
    pub cmdline: &'a [String],
    environment: HashMap<String, String>,
    working_directory: &'a str,
    child: Option<Child>,
    stdout_pipe: bool,
    stderr_pipe: bool,
    uid: Option<u32>,
    gid: Option<u32>,
    watch_file: Option<PathBuf>,
    watch_env: String,
}

impl PartialEq for Process<'_> {
    fn eq(&self, other: &Process) -> bool {
        self.cmdline == other.cmdline
    }
}

impl<'a> Process<'a> {
    pub fn new(
        id: u64,
        name: &'a str,
        working_directory: &'a str,
        environment: HashMap<String, String>,
        config: &'a WorkerConfig,
    ) -> Self {
        let watch_file = if config.live_check_timeout > 0 {
            Some(PathBuf::new())
        } else {
            None
        };
        Process {
            id,
            name,
            cmdline: &config.exec_start_cmd,
            environment,
            working_directory,
            child: None,
            stdout_pipe: config.stdout_log.is_some(),
            stderr_pipe: config.stderr_log.is_some(),
            uid: config.uid,
            gid: config.gid,
            watch_file,
            watch_env: format!("{}_WATCH_FILE", config.environment_base_name),
        }
    }

    pub fn process_name(&mut self) -> String {
        let name = &self.name;
        let id = self.id;
        let pid = self.child.as_ref().unwrap();
        format!("[{}] pid [{}] (id:{})", name, pid.id(), id)
    }

    pub fn spawn(&mut self) -> io::Result<()> {
        let &mut Process {
            id,
            ref name,
            ref cmdline,
            ref working_directory,
            ref mut environment,
            uid,
            gid,
            ref mut watch_file,
            ..
        } = self;

        let cmd: Vec<&str> = cmdline.iter().map(|c| c.as_ref()).collect();
        let current_dir_path = Path::new(working_directory);
        let path = current_dir_path.canonicalize()?;
        let current_dir = path.as_path();

        // new command
        let mut process = Command::new(current_dir.join(cmd[0]));
        // add args
        process.args(&cmd[1..]);
        // set current dir
        process.current_dir(current_dir);
        if self.stdout_pipe {
            process.stdout(Stdio::piped());
        } else {
            process.stdout(Stdio::null());
        }
        if self.stderr_pipe {
            process.stderr(Stdio::piped());
        } else {
            process.stderr(Stdio::null());
        }
        if let Some(uid) = uid {
            process.uid(uid);
        }
        if let Some(gid) = gid {
            process.gid(gid);
        }
        Process::create_watch_file(name, id, &self.watch_env, watch_file, environment)?;
        debug!("process cmd {:?}", cmd);
        debug!("process current_dir {:?}", current_dir);
        debug!("process environment {:?}", environment);
        debug!("process watch_file {:?}", watch_file);
        // set environment
        process.envs(environment);
        match process.spawn() {
            Ok(child) => {
                self.child = Some(child);
                Ok(())
            }
            Err(e) => {
                error!("fail spawn process command {}. caused by: {}", &cmd[0], e);
                Err(e)
            }
        }
    }

    fn create_watch_file(
        name: &str,
        id: u64,
        watch_env: &str,
        watch_file: &mut Option<PathBuf>,
        environment: &mut HashMap<String, String>,
    ) -> io::Result<()> {
        if let Some(ref mut watch_file) = watch_file {
            let path = get_process_watch_file(name, id);
            let mut f = fs::File::create(&path)?;
            f.write_all(format!("{}-{}", name, id).as_bytes())?;
            f.sync_all()?;
            if let Some(file_path) = path.to_str() {
                environment.insert("FIRESTARTER_WATCH_FILE".to_owned(), file_path.to_owned());
                environment.insert(watch_env.to_owned(), file_path.to_owned());
            }
            *watch_file = path;
        }
        Ok(())
    }

    pub fn try_wait(&mut self) -> Option<i32> {
        let &mut Process {
            ref mut child,
            ref mut watch_file,
            ..
        } = self;

        let child: &mut Child = child.as_mut()?;
        let pid = child.id();
        match child.try_wait() {
            Ok(Some(status)) => {
                Process::remove_watch_file(watch_file);
                if status.success() {
                    status.code()
                } else {
                    warn!(
                        "exited process. catch signal {:?} pid [{}]",
                        status.signal(),
                        pid
                    );
                    Some(-1)
                }
            }
            Ok(None) => None,
            Err(e) => {
                error!("fail process wait. caused by: {}", e);
                Process::remove_watch_file(watch_file);
                Some(-1)
            }
        }
    }

    pub fn wait(&mut self) -> Option<i32> {
        let &mut Process {
            ref mut child,
            ref mut watch_file,
            ..
        } = self;

        let child: &mut Child = child.as_mut()?;
        let pid = child.id();
        match child.wait() {
            Ok(status) => {
                Process::remove_watch_file(watch_file);
                if status.success() {
                    status.code()
                } else {
                    warn!(
                        "exited process. catch signal {:?} pid [{}]",
                        status.signal(),
                        pid
                    );
                    Some(-1)
                }
            }
            Err(e) => {
                error!("fail process wait. caused by: {}", e);
                Process::remove_watch_file(watch_file);
                Some(-1)
            }
        }
    }

    fn remove_watch_file(watch_file: &mut Option<PathBuf>) {
        if let Some(watch_file) = watch_file.take().filter(|p| !p.as_os_str().is_empty()) {
            if let Err(e) = fs::remove_file(&watch_file) {
                warn!("fail remove watch file {:?}. caused by: {}", watch_file, e);
            } else {
                info!("remove watch file {:?}", watch_file);
            }
        }
    }

    pub fn check_live_timeout(&mut self, timeout: u64) -> bool {
        let &mut Process {
            id,
            ref name,
            ref mut watch_file,
            ..
        } = self;
        if timeout == 0 || watch_file.is_none() {
            return false;
        }
        match timeout_process(timeout, name, id) {
            Ok(ret) => ret,
            Err(e) => {
                warn!("fail get mtime. caused by: {}", e);
                false
            }
        }
    }

    pub fn pid(&mut self) -> Option<u32> {
        self.child.as_mut().map(|child| child.id())
    }

    pub fn kill(&mut self) -> io::Result<u32> {
        if let Some(ref mut child) = self.child {
            child.kill()?;
            return Ok(child.id());
        }
        Ok(0)
    }

    pub fn child(&mut self) -> Option<&mut Child> {
        self.child.as_mut()
    }
}

pub struct HelperProcess {
    child: Child,
    started: time::Instant,
    timeout: Option<time::Duration>,
}

impl HelperProcess {
    pub fn spawn(cmd: &[String], timeout_secs: Option<u64>) -> io::Result<Self> {
        // Stream helper output directly. Waiting for exit before reading piped
        // stdout/stderr deadlocks once either pipe fills.
        let child = Command::new(&cmd[0])
            .args(&cmd[1..])
            .stdin(Stdio::null())
            .spawn()?;
        info!("running helper {:?}. pid [{}]", cmd, child.id());
        Ok(Self {
            child,
            started: time::Instant::now(),
            timeout: timeout_secs.map(time::Duration::from_secs),
        })
    }

    pub fn try_wait(&mut self) -> io::Result<Option<bool>> {
        if let Some(status) = self.child.try_wait()? {
            Ok(Some(status.success()))
        } else if self
            .timeout
            .is_some_and(|limit| self.started.elapsed() >= limit)
        {
            self.child.kill()?;
            self.child.wait()?;
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "upgrader timed out",
            ))
        } else {
            Ok(None)
        }
    }
}

impl Drop for HelperProcess {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

pub fn process_exited(p: &mut Process) -> bool {
    p.try_wait().is_some()
}

// A worker can leave a lifecycle operation through an error after spawning.
impl Drop for Process<'_> {
    fn drop(&mut self) {
        if let Some(child) = &mut self.child {
            if matches!(child.try_wait(), Ok(None)) {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
        Self::remove_watch_file(&mut self.watch_file);
    }
}
