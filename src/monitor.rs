use crate::app::get_app_name;
use crate::command::*;
use crate::config::WorkerConfig;
use crate::process::{process_exited, HelperProcess};
use crate::reloader;
use crate::signal::Signal;
use crate::sock::{ListenFd, SocketPath};
use crate::utils::{format_duration, set_nonblock};
use crate::worker::Worker;
use anyhow::{Context, Error, Result};
use libc;
use log::{debug, error, info, trace, warn};
use mio::unix::SourceFd;
use mio::{Events, Interest, Poll, Token};
use nix::sys::signal;
use nix::sys::wait::{waitpid, WaitPidFlag, WaitStatus};
use nix::unistd::{close, fork, getpid, ForkResult, Pid};
use std::collections::{HashMap, HashSet};
use std::convert::TryFrom;
use std::io::{copy, ErrorKind, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixListener;
use std::process::exit;
use std::string::String;
use std::sync::atomic::{AtomicI32, Ordering};
use std::{env, fs, path, thread, time};

static MONITOR_SIGNAL: AtomicI32 = AtomicI32::new(0);

extern "C" fn handle_signal(signum: i32) {
    MONITOR_SIGNAL.store(signum, Ordering::Relaxed);
}

pub fn wait_delay(seconds: u64) -> Result<()> {
    let start = time::Instant::now();
    let delay = time::Duration::from_secs(seconds);
    loop {
        anyhow::ensure!(
            MONITOR_SIGNAL.load(Ordering::Relaxed) == 0,
            "monitor received a signal"
        );
        let remaining = delay.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            return Ok(());
        }
        thread::sleep(remaining.min(time::Duration::from_millis(100)));
    }
}

pub enum ExitStatus {
    StillAlive,
    Interrupt,
    ForceExit,
    Failed(i32),
    Restart,
}

pub struct MonitorProcess {
    pub name: String,
    pub pid: Option<Pid>,
    pub(crate) sock_path: String,
    control_path: Option<SocketPath>,
    pub executable: (path::PathBuf, time::SystemTime),
    pub upgrade_process: Option<HelperProcess>,
    pub upgrade_active_time: time::Instant,
}

fn close_fds(except: RawFd, end: RawFd) {
    for i in 3..128.max(end) {
        let fd = i as RawFd;
        if fd == except {
            continue;
        }
        // ignore
        if let Err(e) = close(fd) {
            trace!("fd close err {}", e);
        }
    }
}

impl Drop for MonitorProcess {
    fn drop(&mut self) {
        if self.pid.is_some() {
            self.remove_process_watch_files();
        }
    }
}

impl MonitorProcess {
    pub fn launch(name: &str, config: &WorkerConfig) -> Result<Self> {
        let sock_path = config.control_sock(name)?;
        let executable = reloader::executable(config)
            .with_context(|| format!("[{}] invalid exec_start", name))?;
        let mut monitor = MonitorProcess {
            name: name.to_owned(),
            pid: None,
            sock_path,
            control_path: None,
            executable,
            upgrade_process: None,
            upgrade_active_time: time::Instant::now(),
        };
        monitor.spawn(name, config)?;
        Ok(monitor)
    }

    pub fn is_upgrade_active_time(&self, timeout: u64) -> bool {
        self.upgrade_active_time.elapsed() >= time::Duration::from_secs(timeout)
    }

    fn remove_process_watch_files(&self) {
        let prefix = format!("{}-process-{}-", get_app_name(), self.name);
        if let Ok(entries) = fs::read_dir(env::temp_dir()) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let id = name
                    .to_str()
                    .and_then(|n| n.strip_prefix(&prefix))
                    .and_then(|n| n.strip_suffix(".id"));
                if id.is_some_and(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit())) {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
    }

    pub fn try_wait(&mut self) -> Result<ExitStatus> {
        let self_pid = getpid();
        let flag = WaitPidFlag::WNOHANG;
        match waitpid(self.pid.context("monitor has no pid")?, Some(flag)) {
            Err(nix::errno::Errno::EINTR) => Ok(ExitStatus::StillAlive),
            Ok(WaitStatus::StillAlive) => Ok(ExitStatus::StillAlive),
            Ok(WaitStatus::Exited(pid, status)) => {
                debug!(
                    "exited monitor exit_code [{:?}] pid [{}]",
                    status,
                    libc::pid_t::from(pid),
                );
                Ok(match status {
                    255 => ExitStatus::Restart,
                    0 => ExitStatus::Interrupt,
                    other => ExitStatus::Failed(other),
                })
            }
            Ok(WaitStatus::Continued(_pid)) => Ok(ExitStatus::StillAlive),
            Ok(WaitStatus::Stopped(pid, signal)) => {
                debug!(
                    "catch signal {:?}. name [{}] pid [{}]",
                    signal, self.name, pid
                );
                match signal {
                    signal::SIGINT => Ok(ExitStatus::Interrupt),
                    signal::SIGQUIT => Ok(ExitStatus::Interrupt),
                    signal::SIGKILL => Ok(ExitStatus::ForceExit),
                    signal::SIGABRT => Ok(ExitStatus::ForceExit),
                    _ => Ok(ExitStatus::Restart),
                }
            }
            Ok(WaitStatus::Signaled(pid, signal, _)) => {
                debug!(
                    "catch signal {:?}. name [{}] pid [{}]",
                    signal, self.name, pid
                );
                match signal {
                    signal::SIGINT => Ok(ExitStatus::Interrupt),
                    signal::SIGQUIT => Ok(ExitStatus::Interrupt),
                    signal::SIGKILL => Ok(ExitStatus::ForceExit),
                    signal::SIGABRT => Ok(ExitStatus::ForceExit),
                    _ => Ok(ExitStatus::Restart),
                }
            }
            Ok(_) => Ok(ExitStatus::ForceExit),
            Err(e) => Err(anyhow::format_err!(
                "fail monitor process wait. caused by: {}. pid [{}]",
                e,
                self_pid
            )),
        }
    }

    fn spawn(&mut self, name: &str, config: &WorkerConfig) -> Result<()> {
        let (listener, path) = ListenFd::bind_control(&self.sock_path)?;
        self.control_path = Some(path);
        let mut signals = signal::SigSet::empty();
        for sig in [
            signal::SIGINT,
            signal::SIGQUIT,
            signal::SIGTERM,
            signal::SIGABRT,
            signal::SIGHUP,
        ] {
            signals.add(sig);
        }
        let old_mask = signals.thread_swap_mask(signal::SigmaskHow::SIG_BLOCK)?;
        let fork_result = unsafe { fork() };
        match fork_result {
            Err(e) => {
                old_mask.thread_set_mask()?;
                Err(e.into())
            }
            Ok(ForkResult::Parent { child }) => {
                self.pid = Some(child);
                old_mask.thread_set_mask()?;
                Ok(())
            }
            Ok(ForkResult::Child) => {
                self.pid = Some(getpid());
                let result = self.start_monitoring(name, config, listener, old_mask);
                if let Err(e) = &result {
                    warn!("exited monitor [{}]. caused by: {:#}", name, e);
                }
                // Never return into the daemon loop or drop inherited daemon resources.
                let code = match MONITOR_SIGNAL.load(Ordering::Relaxed) {
                    n if n == libc::SIGTERM || n == libc::SIGHUP || n == libc::SIGABRT => 255,
                    n if n == libc::SIGINT || n == libc::SIGQUIT => 0,
                    _ => i32::from(result.is_err()),
                };
                exit(code);
            }
        }
    }

    fn start_monitoring(
        &self,
        name: &str,
        config: &WorkerConfig,
        listener: UnixListener,
        old_mask: signal::SigSet,
    ) -> Result<()> {
        let key = &config.environment_base_name;
        let mut worker = Worker::new(name, config);
        let sa = signal::SigAction::new(
            signal::SigHandler::Handler(handle_signal),
            signal::SaFlags::empty(),
            signal::SigSet::empty(),
        );
        unsafe {
            signal::sigaction(signal::SIGINT, &sa).context("failed set sigaction")?;
            signal::sigaction(signal::SIGQUIT, &sa).context("failed set sigaction")?;
            signal::sigaction(signal::SIGTERM, &sa).context("failed set sigaction")?;
            signal::sigaction(signal::SIGABRT, &sa).context("failed set sigaction")?;
            signal::sigaction(signal::SIGHUP, &sa).context("failed set sigaction")?;
        }
        old_mask.thread_set_mask()?;
        wait_delay(config.warmup_delay)?;

        let pid = self.pid.context("failed get pid")?;
        info!("launched [{}] monitor process. pid [{}]", worker.name, pid);
        // Reserve the control fd just above the systemd shared-fd range.
        // Other inherited fds (including the daemon listener) belong to the parent.
        let source = listener.into_raw_fd();
        let ctrl_fd = i32::try_from(config.socket_address.len())?
            .checked_add(3)
            .context("too many sockets")?;
        close_fds(source, ctrl_fd);
        if source != ctrl_fd {
            crate::utils::cvt(unsafe { libc::dup2(source, ctrl_fd) })?;
            close(source)?;
        }
        let listener = unsafe { UnixListener::from_raw_fd(ctrl_fd) };
        crate::utils::cvt(unsafe { libc::fcntl(ctrl_fd, libc::F_SETFD, 0) })?;
        let mut sockets = Vec::new();
        for (i, addr) in config.socket_address.iter().enumerate() {
            let spec: ListenFd = addr.parse().context("failed parse socket address")?;
            let (fd, path) = spec.bind(128)?;
            info!(
                "listen {}. pid [{}]",
                spec.describe_raw_fd(fd.as_raw_fd())?,
                pid
            );
            worker.add_extra_env(&format!("{}_FD_{}", key, i), &fd.as_raw_fd().to_string());
            sockets.push((fd, path));
        }
        // With no shared sockets fd 3 is the monitor control socket.
        // Never let inherited counts advertise it as a worker listener.
        let count = sockets.len().to_string();
        worker.add_extra_env("LISTEN_FDS", &count);
        worker.add_extra_env(&format!("{}_FD_COUNT", key), &count);
        worker.add_extra_env(&format!("{}_SOCK_FD", key), &ctrl_fd.to_string());
        worker.add_extra_env(&format!("{}_SOCK_PATH", key), &self.sock_path);
        worker.add_extra_env(&format!("{}_MASTER_PID", key), &pid.to_string());

        let giveup = config.giveup;
        // 4. create monitor
        let mut monitor = Monitor::new(listener, giveup)?;
        monitor.watch_ctrl_fd(ctrl_fd)?;
        if sockets.is_empty() || worker.start_immediate() {
            worker.run(&mut monitor)?;
        } else {
            for (fd, _) in &sockets {
                monitor.watch_listen_fd(fd.as_raw_fd())?;
            }
        }
        let result = monitor.start(&mut worker);
        if result.is_err() {
            let _ = worker.signal_all(Signal::SIGTERM);
            let _ = monitor.wait_process_io(&mut worker, 1);
        }
        result
    }
}

pub enum OutputKind {
    StdOut,
    StdErr,
}

struct IOEvent {
    pub reader: fs::File,
    pub kind: OutputKind,
}

enum FdEvent {
    CtrlFdEvent,
    ListenFdEvent(RawFd),
}

pub struct Monitor {
    poll: Poll,
    token_count: usize,
    io_events: HashMap<Token, IOEvent>,
    pending_logs: HashSet<Token>,
    fd_events: HashMap<Token, FdEvent>,
    ctrl_sock: UnixListener,
    giveup: u64,
    active: bool,
    pid: Pid,
}

impl Monitor {
    pub fn new(listener: UnixListener, giveup: u64) -> Result<Self> {
        let pid = getpid();
        let poll = Poll::new().context("failed create poll")?;
        Ok(Monitor {
            poll,
            token_count: 0,
            io_events: HashMap::new(),
            pending_logs: HashSet::new(),
            fd_events: HashMap::new(),
            ctrl_sock: listener,
            giveup,
            active: false,
            pid,
        })
    }

    fn next_token(&mut self) -> Token {
        self.token_count += 1;
        Token(self.token_count)
    }

    pub fn watch_io(&mut self, reader: OwnedFd, kind: OutputKind) -> Result<()> {
        let fd = reader.as_raw_fd();
        let token = self.next_token();
        set_nonblock(fd)?;
        self.poll
            .registry()
            .register(&mut SourceFd(&fd), token, Interest::READABLE)?;
        self.io_events.insert(
            token,
            IOEvent {
                reader: fs::File::from(reader),
                kind,
            },
        );
        Ok(())
    }

    pub fn watch_listen_fd(&mut self, fd: RawFd) -> Result<()> {
        let token = self.next_token();
        self.poll
            .registry()
            .register(&mut SourceFd(&fd), token, Interest::READABLE)?;
        self.fd_events.insert(token, FdEvent::ListenFdEvent(fd));
        Ok(())
    }

    pub fn watch_ctrl_fd(&mut self, fd: RawFd) -> Result<()> {
        let token = self.next_token();
        self.poll
            .registry()
            .register(&mut SourceFd(&fd), token, Interest::READABLE)?;
        self.fd_events.insert(token, FdEvent::CtrlFdEvent);
        Ok(())
    }

    fn exec_command(
        &mut self,
        command: &Command,
        signal: Option<Signal>,
        worker: &mut Worker,
    ) -> Result<CommandResponse> {
        let name = worker.name.to_owned();
        let ack_signal = worker.config.ack_signal;
        let self_pid = libc::pid_t::from(self.pid) as u32;
        debug!("exec_command {:?} pid [{}]", command, self.pid);
        let res = match command {
            Command::KillAll => {
                let pids = worker.kill()?;
                CommandResponse {
                    status: Status::Ok,
                    command: command.clone(),
                    pid: self_pid,
                    message: format!("kill processes pid {:?}", pids),
                }
            }
            Command::Start => {
                let pids = worker.run(self)?;
                CommandResponse {
                    status: Status::Ok,
                    command: command.clone(),
                    pid: self_pid,
                    message: format!("start processes pid {:?}", pids),
                }
            }
            Command::Stop => {
                let signal = signal.unwrap_or(Signal::SIGTERM);
                let pids = worker.stop(self, signal)?;
                CommandResponse {
                    status: Status::Ok,
                    command: command.clone(),
                    pid: self_pid,
                    message: format!("send signal {:?} pid {:?}", signal, pids),
                }
            }
            Command::Restart => {
                let signal = signal.unwrap_or(Signal::SIGTERM);
                let (new, old) = worker.restart(self, signal)?;
                CommandResponse {
                    status: Status::Ok,
                    command: command.clone(),
                    pid: self_pid,
                    message: format!("restart processes new {:?} old {:?}", new, old),
                }
            }
            Command::Inc => {
                let pid = worker.inc(self)?;
                CommandResponse {
                    status: Status::Ok,
                    command: command.clone(),
                    pid: self_pid,
                    message: format!("increments worker process pid [{}]", pid),
                }
            }
            Command::Dec => {
                let signal = signal.unwrap_or(Signal::SIGTERM);
                let pid = worker.dec(signal)?;
                CommandResponse {
                    status: Status::Ok,
                    command: command.clone(),
                    pid: self_pid,
                    message: format!("decrements worker process pid [{}]", pid),
                }
            }
            Command::Upgrade => {
                let signal = signal.unwrap_or(ack_signal);
                let (new, old) = worker.upgrade(self, signal)?;
                CommandResponse {
                    status: Status::Ok,
                    command: command.clone(),
                    pid: self_pid,
                    message: format!("upgrade processes new {:?} old {:?}", new, old),
                }
            }
            Command::Ack => CommandResponse {
                status: Status::Ok,
                command: command.clone(),
                pid: self_pid,
                message: "received ack".to_string(),
            },
            Command::Status => {
                let active = if worker.is_alive() {
                    "active"
                } else {
                    "stopped"
                };

                CommandResponse {
                    status: Status::Ok,
                    command: command.clone(),
                    pid: self_pid,
                    message: format!(
                        "[{}] {}\nprocesses {:?}\ntime {}",
                        name,
                        active,
                        worker.process_pid(),
                        format_duration(&worker.uptime()),
                    ),
                }
            }
            Command::StopMonitor => {
                self.active = false;
                let signal = signal.unwrap_or(Signal::SIGTERM);
                worker.signal_all(signal)?;
                self.wait_process_io(worker, 1)?;
                worker.kill()?;
                CommandResponse {
                    status: Status::Ok,
                    command: command.clone(),
                    pid: self_pid,
                    message: format!("stop monitor pid {:?}", self_pid),
                }
            }

            cmd => CommandResponse {
                status: Status::Error,
                command: cmd.clone(),
                pid: self_pid,
                message: "not implement".to_string(),
            },
        };
        Ok(res)
    }

    fn send_ctrl_command(&mut self, cmd: &CtrlCommand, worker: &mut Worker) -> CommandResponse {
        let CtrlCommand {
            ref command,
            signal,
            ..
        } = cmd;

        match self.exec_command(command, *signal, worker) {
            Ok(res) => res,
            Err(e) => {
                error!("fail exec command. caused by: {} pid [{}]", e, self.pid);
                let pid = libc::pid_t::from(self.pid);
                CommandResponse {
                    status: Status::Error,
                    command: Command::None,
                    pid: pid as u32,
                    message: format!("error: {}", e.to_string()),
                }
            }
        }
    }

    fn wait_activate_socket(&mut self, worker: &mut Worker) -> Result<()> {
        // activate
        let mut events = Events::with_capacity(8);
        while self.active && !worker.active {
            info!(
                "wait client connection [{}]. pid [{}]",
                worker.name, self.pid
            );
            self.poll_events(worker, &mut events, time::Duration::from_secs(1), true)?;
            for event in &events {
                let token = event.token();
                if let Some(fd) = self.get_listen_event(token)? {
                    self.poll.registry().deregister(&mut SourceFd(&fd))?;
                    // spawn
                    if !worker.active {
                        worker.run(self)?;
                    }
                }
                if let Err(e) = self.process_ctrl_event(worker, token) {
                    warn!("fail process ctrl event. caused by: {}", e);
                }
            }
        }
        Ok(())
    }

    pub(crate) fn is_terminating(&self) -> bool {
        MONITOR_SIGNAL.load(Ordering::Relaxed) != 0
    }

    fn poll_events(
        &mut self,
        worker: &mut Worker,
        events: &mut Events,
        timeout: time::Duration,
        interruptible: bool,
    ) -> Result<()> {
        let start = time::Instant::now();
        loop {
            if interruptible && self.is_terminating() {
                anyhow::bail!("monitor received termination signal");
            }
            let remaining = if self.pending_logs.is_empty() {
                timeout.saturating_sub(start.elapsed())
            } else {
                time::Duration::ZERO
            };
            match self.poll.poll(events, Some(remaining)) {
                Ok(()) => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            }
        }

        for event in events.iter() {
            if self.io_events.contains_key(&event.token()) {
                self.pending_logs.insert(event.token());
            }
        }
        // Edge-triggered readiness need not recur until WouldBlock. Keep
        // unfinished streams ready across polls, including nested ACK waits.
        for token in self.pending_logs.iter().copied().collect::<Vec<_>>() {
            let event = self
                .io_events
                .get_mut(&token)
                .context("missing log stream")?;
            let writer = match event.kind {
                OutputKind::StdOut => &mut worker.stdout_log,
                OutputKind::StdErr => &mut worker.stderr_log,
            };
            let writer = writer.as_mut().context("missing worker log")?;
            match copy_log_chunk(&mut event.reader, writer)? {
                LogRead::Pending => continue,
                LogRead::Eof => {
                    self.io_events.remove(&token);
                }
                LogRead::WouldBlock => {}
            }
            self.pending_logs.remove(&token);
        }
        Ok(())
    }

    fn get_listen_event(&mut self, token: Token) -> Result<Option<RawFd>> {
        let res = if let Some(ref mut event) = self.fd_events.get_mut(&token) {
            match event {
                FdEvent::ListenFdEvent(fd) => Some(*fd),
                _ => None,
            }
        } else {
            None
        };
        Ok(res)
    }

    fn is_ctrl_event(&self, token: Token) -> bool {
        if let Some(event) = self.fd_events.get(&token) {
            if let FdEvent::CtrlFdEvent = event {
                return true;
            }
        }
        false
    }

    fn read_acks(&self, default: Signal, acks: &mut Vec<Signal>) -> Result<()> {
        loop {
            let (stream, _) = match self.ctrl_sock.accept() {
                Ok(pair) => pair,
                Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(()),
                Err(e) => return Err(e.into()),
            };
            match read_command(&stream) {
                Ok(cmd) if cmd.command == Command::Ack => acks.push(cmd.signal.unwrap_or(default)),
                Ok(_) => warn!("now upgrading. ignore command. pid [{}]", self.pid),
                Err(e) => warn!("invalid monitor command: {}", e),
            }
        }
    }

    fn process_ctrl_event(&mut self, worker: &mut Worker, token: Token) -> Result<()> {
        if !self.is_ctrl_event(token) {
            return Ok(());
        }
        // mio 1.x is edge-triggered only: drain accepts so concurrent client
        // connections are handled in one pass instead of one per poll tick.
        loop {
            let (mut stream, _addr) = match self.ctrl_sock.accept() {
                Ok(pair) => pair,
                Err(ref e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) => return Err(Error::new(e)),
            };
            let cmd = match read_command(&stream) {
                Ok(cmd) => cmd,
                Err(e) => {
                    warn!("invalid monitor command: {}", e);
                    continue;
                }
            };
            let res = self.send_ctrl_command(&cmd, worker);
            match res.command {
                Command::Ack => debug!("ignore ack response.it is not an upgrade"),
                _ => {
                    if let Err(e) = send_response(&mut stream, &res) {
                        warn!("failed to send response: {}", e);
                    }
                }
            }
        }
        Ok(())
    }

    pub fn start(&mut self, worker: &mut Worker) -> Result<()> {
        info!("start [{}] monitor. pid [{}]", worker.name, self.pid);
        self.active = true;
        // listen activate socket
        if let Err(e) = self.wait_activate_socket(worker) {
            error!(
                "fail spawn process [{}] monitor. caused by: {}",
                worker.name, e
            );
            info!("exited [{}] monitor. pid [{}]", worker.name, self.pid);
            return Err(e);
        };

        let mut fail = 0;
        let mut pending = 0;
        let mut retry_at = time::Instant::now();
        let timeout = time::Duration::from_secs(1);
        let mut events = Events::with_capacity(1024);
        let mut now = time::SystemTime::now();

        while self.active {
            self.poll_events(worker, &mut events, timeout, true)?;
            for event in &events {
                let token = event.token();
                if let Err(e) = self.process_ctrl_event(worker, token) {
                    warn!(
                        "fail process ctrl event. caused by: {} pid [{}]",
                        e, self.pid
                    );
                }
            }

            if let Ok(elapsed) = now.elapsed() {
                if elapsed.as_secs() > 1 {
                    worker.check_live_processes();
                    now = time::SystemTime::now();
                }
            }
            if !self.active {
                break;
            }
            let (alive, respawn) = worker.health_check();
            if !worker.active {
                pending = 0;
                fail = 0;
                continue;
            }
            pending =
                (pending + respawn).min((worker.num_processes as usize).saturating_sub(alive));
            while pending > 0 && time::Instant::now() >= retry_at {
                match worker.run_process(self) {
                    Ok(_) => {
                        pending -= 1;
                        fail = 0;
                    }
                    Err(e) => {
                        fail += 1;
                        error!("respawn error. caused by: {} pid [{}]", e, self.pid);
                        anyhow::ensure!(
                            self.giveup == 0 || fail < self.giveup,
                            "gave up after {} spawn failures",
                            fail
                        );
                        retry_at = time::Instant::now() + time::Duration::from_secs(1);
                    }
                }
            }
        }
        worker.active = false;
        info!("exited [{}] monitor. pid [{}]", worker.name, self.pid);
        Ok(())
    }

    pub fn wait_ack(&mut self, worker: &mut Worker, ack_signal: Signal) -> Result<Vec<Signal>> {
        let mut events = Events::with_capacity(1024);
        let mut ack = Vec::new();
        let timeout = time::Duration::from_secs(1);
        // Commands and logs may have become ready in another nested poll.
        self.read_acks(ack_signal, &mut ack)?;
        if ack.is_empty() {
            self.poll_events(worker, &mut events, timeout, true)?;
            for event in &events {
                let token = event.token();
                if self.is_ctrl_event(token) {
                    self.read_acks(ack_signal, &mut ack)?;
                }
            }
        }
        worker.processes.retain_mut(|p| !process_exited(p));
        Ok(ack)
    }

    pub fn wait_on_helper(
        &mut self,
        worker: &mut Worker,
        helper: &mut HelperProcess,
    ) -> Result<bool> {
        let mut events = Events::with_capacity(1024);
        loop {
            if let Some(success) = helper.try_wait()? {
                return Ok(success);
            }
            self.poll_events(worker, &mut events, time::Duration::from_secs(1), true)?;
            worker.check_live_processes();
        }
    }

    pub(crate) fn wait_timer_ack(&mut self, worker: &mut Worker, secs: u64) -> Result<()> {
        self.drain_logs(worker, secs, true)
    }

    pub fn wait_process_io(&mut self, worker: &mut Worker, secs: u64) -> Result<()> {
        // Shutdown must still drain final output after the termination flag is raised.
        self.drain_logs(worker, secs, false)
    }

    fn drain_logs(&mut self, worker: &mut Worker, secs: u64, interruptible: bool) -> Result<()> {
        let mut events = Events::with_capacity(1024);
        let duration = time::Duration::from_secs(secs);
        let start = time::Instant::now();
        loop {
            if interruptible && self.is_terminating() {
                anyhow::bail!("monitor received termination signal");
            }
            let remaining = duration.saturating_sub(start.elapsed());
            if remaining.is_zero() {
                return Ok(());
            }
            // Bound the delay if a signal arrives just before poll.
            let timeout = remaining.min(time::Duration::from_millis(100));
            self.poll_events(worker, &mut events, timeout, interruptible)?;
        }
    }
}

const LOG_CHUNK: u64 = 64 * 1024;

#[derive(Debug, PartialEq)]
enum LogRead {
    Pending,
    WouldBlock,
    Eof,
}

fn copy_log_chunk(reader: &mut impl Read, writer: &mut impl Write) -> std::io::Result<LogRead> {
    let result = match copy(&mut reader.take(LOG_CHUNK), writer) {
        Ok(LOG_CHUNK) => LogRead::Pending,
        Ok(_) => LogRead::Eof,
        Err(e) if e.kind() == ErrorKind::WouldBlock => LogRead::WouldBlock,
        Err(e) => return Err(e),
    };
    writer.flush()?;
    Ok(result)
}

#[test]
fn test_log_chunk_yields_and_resumes() {
    let input = vec![42; LOG_CHUNK as usize + 1];
    let mut reader = input.as_slice();
    let mut output = Vec::new();
    assert_eq!(
        copy_log_chunk(&mut reader, &mut output).unwrap(),
        LogRead::Pending
    );
    assert_eq!(output.len(), LOG_CHUNK as usize);
    assert_eq!(
        copy_log_chunk(&mut reader, &mut output).unwrap(),
        LogRead::Eof
    );
    assert_eq!(output, input);
}
