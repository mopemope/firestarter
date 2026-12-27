use crate::command::*;
use crate::config::Config;
use crate::monitor::{ExitStatus, MonitorProcess};
use crate::process::HelperProcess;
use crate::reloader;
use crate::sock::ListenFd;
use anyhow::{Context, Result};
use libc::pid_t;
use log::{error, info, warn};
use mio::unix::SourceFd;
use mio::{Events, Interest, Poll, Token};
use nix::sys::signal;
use nix::sys::signal::{sigaction, SaFlags, SigAction, SigHandler, SigSet};
use nix::unistd::{getpid, Pid};
use serde_json;
use std::collections::HashMap;
use std::io::ErrorKind;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::{thread, time};

static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_signal(_signum: i32) {
    STOP_REQUESTED.store(true, Ordering::Relaxed);
}

// #[derive(Debug)]
pub struct Daemon {
    config: Config,
    monitors: HashMap<String, MonitorProcess>,
    pid: Pid,
    monitor_failure: Option<String>,
}

impl Daemon {
    pub fn new(config: Config) -> Result<Self> {
        let sa = SigAction::new(
            SigHandler::Handler(handle_signal),
            SaFlags::empty(),
            SigSet::empty(),
        );
        unsafe {
            sigaction(signal::SIGINT, &sa).context("failed set sigaction")?;
            sigaction(signal::SIGTERM, &sa).context("failed set sigaction")?;
            sigaction(signal::SIGQUIT, &sa).context("failed set sigaction")?;
        }

        let pid = getpid();
        Ok(Daemon {
            config,
            monitors: HashMap::new(),
            monitor_failure: None,
            pid,
        })
    }

    fn worker_response(&self, name: &str, cmd: &CtrlCommand) -> CommandResponse {
        let result = self
            .monitors
            .get(name)
            .context("worker is unavailable")
            .and_then(|monitor| send_ctrl_command(&monitor.sock_path, cmd, &STOP_REQUESTED));
        result.unwrap_or_else(|e| CommandResponse {
            status: Status::Error,
            command: cmd.command.clone(),
            pid: self.pid.as_raw() as u32,
            message: format!("[{}] {}", name, e),
        })
    }

    fn handle_connection(&mut self, stream: &mut UnixStream) -> Result<bool> {
        let cmd = read_daemon_command(stream)?;
        match cmd.command_type {
            CommandType::List => self.send_list(stream)?,
            CommandType::CtrlWorker => {
                let name = cmd.worker.context("missing worker name")?;
                let command = cmd.command.context("missing worker command")?;
                send_response(stream, &self.worker_response(&name, &command))?;
            }
            CommandType::Status | CommandType::Stop => {
                let expected = cmd
                    .command_type
                    .broadcast_command()
                    .context("invalid broadcast")?;
                let command = cmd.command.context("missing worker command")?;
                let valid = command.command == expected;
                let responses: Vec<_> = self
                    .config
                    .workers
                    .keys()
                    .map(|n| {
                        if valid {
                            self.worker_response(n, &command)
                        } else {
                            CommandResponse {
                                status: Status::Error,
                                command: expected.clone(),
                                pid: self.pid.as_raw() as u32,
                                message: format!("[{}] mismatched broadcast command", n),
                            }
                        }
                    })
                    .collect();
                let stop = valid && expected == Command::Stop;
                let result = serde_json::to_writer(&mut *stream, &responses);
                if stop {
                    // A disconnect must not cancel an accepted stop request.
                    let _ = result;
                    let _ = stream.write_all(b"\n");
                    return Ok(true);
                }
                result?;
                stream.write_all(b"\n")?;
            }
        }
        Ok(false)
    }

    fn check_upgrade(&mut self) {
        for (name, monitor) in &mut self.monitors {
            let config = &self.config.workers[name];
            if let Some(interval) = config.upgrader_active_sec {
                if config.upgrader.is_some()
                    && monitor.upgrade_process.is_none()
                    && monitor.is_upgrade_active_time(interval)
                {
                    monitor.upgrade_active_time = time::Instant::now();
                    match HelperProcess::spawn(&config.upgrader_cmd, Some(config.upgrader_timeout))
                    {
                        Ok(proc) => monitor.upgrade_process = Some(proc),
                        Err(e) => warn!("[{}] cannot start upgrader: {}", name, e),
                    }
                }
            }
        }
    }

    fn check_cmd_modified(&mut self) {
        for (name, monitor) in &mut self.monitors {
            let config = &self.config.workers[name];
            if !config.auto_upgrade {
                continue;
            }
            match reloader::executable(config) {
                Ok(executable) if executable != monitor.executable => {
                    let cmd = CtrlCommand {
                        command: Command::Upgrade,
                        pid: self.pid.as_raw() as u32,
                        signal: None,
                    };
                    match send_ctrl_command(&monitor.sock_path, &cmd, &STOP_REQUESTED) {
                        Ok(res) if matches!(res.status, Status::Ok) => {
                            monitor.executable = executable
                        }
                        Ok(res) => warn!("[{}] upgrade failed: {}", name, res.message),
                        Err(e) => warn!("[{}] failed to request upgrade: {}", name, e),
                    }
                }
                Err(e) => warn!("[{}] failed to check executable: {}", name, e),
                _ => {}
            }
        }
    }

    pub fn wait(&mut self, listener: &UnixListener) -> Result<()> {
        let timeout = time::Duration::from_secs(1);
        let mut poll = Poll::new().context("failed create Poll")?;
        let ctrl_fd = listener.as_raw_fd();
        let listen_token = Token(1);
        poll.registry()
            .register(&mut SourceFd(&ctrl_fd), listen_token, Interest::READABLE)?;

        // start loop
        let mut now = time::SystemTime::now();
        let mut events = Events::with_capacity(128);
        while !self.monitors.is_empty() && !STOP_REQUESTED.load(Ordering::Relaxed) {
            if let Err(e) = poll.poll(&mut events, Some(timeout)) {
                if e.kind() == ErrorKind::Interrupted {
                    continue;
                }
                return Err(e.into());
            }
            for event in &events {
                if event.token() == listen_token {
                    while !STOP_REQUESTED.load(Ordering::Relaxed) {
                        let mut stream = match listener.accept() {
                            Ok((stream, _)) => stream,
                            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                            Err(e) => return Err(e.into()),
                        };
                        match self.handle_connection(&mut stream) {
                            Ok(true) => return Ok(()),
                            Ok(false) => {}
                            Err(e) => warn!("failed daemon request: {:#}", e),
                        }
                    }
                }
            }

            // check every 1sec
            if let Ok(elapsed) = now.elapsed() {
                if elapsed.as_secs() >= 1 {
                    self.check_cmd_modified();
                    self.check_upgrade();
                    self.check_upgrader_process();
                    self.check_monitor_processes();
                    now = time::SystemTime::now();
                }
            }
        }
        info!("exited daemon. pid [{}]", self.pid);
        Ok(())
    }

    fn check_upgrader_process(&mut self) {
        for (name, monitor) in &mut self.monitors {
            let Some(helper) = &mut monitor.upgrade_process else {
                continue;
            };
            let result = helper.try_wait();
            if matches!(result, Ok(None)) {
                continue;
            }
            monitor.upgrade_process.take();
            monitor.upgrade_active_time = time::Instant::now();
            match result {
                Ok(Some(true)) => {
                    let cmd = CtrlCommand {
                        command: Command::Upgrade,
                        pid: self.pid.as_raw() as u32,
                        signal: None,
                    };
                    if let Err(e) = send_ctrl_command(&monitor.sock_path, &cmd, &STOP_REQUESTED) {
                        warn!("[{}] failed to request upgrade: {}", name, e);
                    }
                }
                Err(e) => warn!("[{}] upgrader failed: {}", name, e),
                _ => warn!("[{}] upgrader exited unsuccessfully", name),
            }
        }
    }

    fn check_monitors(&mut self) -> Vec<String> {
        let mut exit_keys: Vec<String> = Vec::new();
        let mut restart_keys: Vec<String> = Vec::new();
        for (name, monitor) in &mut self.monitors {
            match monitor.try_wait() {
                Ok(ExitStatus::Failed(code)) => {
                    let message = format!("monitor [{}] exited with status {}", name, code);
                    error!("{}", message);
                    self.monitor_failure = Some(message);
                    exit_keys.push(name.to_owned());
                }
                Ok(ExitStatus::Interrupt) => {
                    exit_keys.push(name.to_owned());
                }
                Ok(ExitStatus::ForceExit) => {
                    exit_keys.push(name.to_owned());
                }
                Ok(ExitStatus::Restart) => {
                    restart_keys.push(name.to_owned());
                }
                Err(e) => {
                    error!(
                        "exited monitor [{}] process. caused by: {}",
                        monitor.name, e
                    );
                    exit_keys.push(name.to_owned());
                }
                _ => {}
            };
        }
        for key in exit_keys.iter().chain(&restart_keys) {
            self.monitors.remove(key);
        }
        restart_keys
    }

    fn check_monitor_processes(&mut self) {
        let restarts = self.check_monitors();
        if !restarts.is_empty() {
            thread::sleep(time::Duration::from_millis(500));
        }
        for name in restarts {
            if STOP_REQUESTED.load(Ordering::Relaxed) {
                break;
            }
            match MonitorProcess::launch(&name, &self.config.workers[&name]) {
                Ok(monitor) => {
                    self.monitors.insert(name, monitor);
                }
                Err(e) => {
                    let message = format!("failed to restart monitor [{}]: {:#}", name, e);
                    error!("{}", message);
                    self.monitor_failure = Some(message);
                }
            }
        }
    }

    fn shutdown(&mut self) {
        for monitor in self.monitors.values() {
            if let Some(pid) = monitor.pid {
                let _ = signal::kill(pid, signal::SIGTERM);
            }
        }
        // A restart exit status must never spawn a new monitor during shutdown.
        while !self.monitors.is_empty() {
            self.check_monitors();
            if !self.monitors.is_empty() {
                thread::sleep(time::Duration::from_millis(50));
            }
        }
    }

    pub fn run(&mut self) -> Result<()> {
        info!("start daemon. pid [{}]", self.pid);
        let (listener, _path) = ListenFd::bind_control(&self.config.control_sock)?;
        let result = (|| {
            for (name, config) in &self.config.workers {
                let monitor = MonitorProcess::launch(name, config)?;
                self.monitors.insert(name.to_owned(), monitor);
            }
            self.wait(&listener)
        })();
        self.shutdown();
        result?;
        if let Some(message) = self.monitor_failure.take() {
            anyhow::bail!(message);
        }
        Ok(())
    }

    fn send_list(&mut self, stream: &mut UnixStream) -> Result<()> {
        let pid = pid_t::from(getpid());
        let mut v: Vec<String> = Vec::new();
        for name in self.config.workers.keys() {
            v.push(name.to_owned());
        }
        let res = ListResponse {
            pid: pid as u32,
            workers: v,
        };
        let buf = serde_json::to_string(&res)?;
        stream.write_all(buf.as_bytes())?;
        stream.write_all(b"\n")?;
        stream.flush()?;
        Ok(())
    }
}
