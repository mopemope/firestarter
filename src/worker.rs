use crate::config::{AckKind, RestartStrategy, RunUpgrader, WorkerConfig};
use crate::logs::LogFile;
use crate::monitor::{Monitor, OutputKind};
use crate::process::{process_exited, HelperProcess, Process};
use crate::signal::{Signal, SignalSend};
use anyhow::Result;
use log::{debug, info, warn};
use nix::unistd::getpid;
use std::collections::HashMap;
use std::{io, time};

// #[derive(Debug)]
pub struct Worker<'a> {
    pub id: u64,
    pub name: &'a str,
    pub config: &'a WorkerConfig,
    pub processes: Vec<Process<'a>>,
    retiring: Vec<Process<'a>>,
    pub stdout_log: Option<Box<dyn io::Write>>,
    pub stderr_log: Option<Box<dyn io::Write>>,
    pub active: bool,
    pub num_processes: u64,
    extra_env: Vec<String>,
    started_at: Option<time::Instant>,
}

impl<'a> Worker<'a> {
    pub fn new(name: &'a str, config: &'a WorkerConfig) -> Self {
        let num_processes = config.numprocesses;
        Worker {
            id: 0,
            name,
            config,
            processes: Vec::new(),
            retiring: Vec::new(),
            stdout_log: None,
            stderr_log: None,
            active: false,
            num_processes,
            extra_env: Vec::new(),
            started_at: None,
        }
    }

    pub fn add_extra_env(&mut self, k: &str, v: &str) {
        self.extra_env.push(format!("{}={}", k, v));
    }

    fn get_log_writer(s: &str) -> Result<Box<dyn io::Write>> {
        let mut log: LogFile = s.parse()?;
        log.open()?;
        Ok(Box::new(log))
    }

    pub fn run(&mut self, monitor: &mut Monitor) -> Result<Vec<u32>> {
        let pid = getpid();
        debug!("prepare [{}] worker. pid [{}]", self.name, pid);
        let mut res = Vec::new();
        info!("start [{}] worker. pid [{}]", self.name, pid);
        let num = (self.num_processes as usize).saturating_sub(self.processes.len());
        info!(
            "spawn [{}] {} processes wait. pid [{}]",
            self.name, num, pid
        );
        for _ in 0..num {
            let pid = self.run_process(monitor)?;
            res.push(pid);
        }
        self.started_at = Some(time::Instant::now());
        self.active = true;
        Ok(res)
    }

    pub fn inc(&mut self, monitor: &mut Monitor) -> Result<u32> {
        let pid = getpid();
        info!("inc [{}] worker. pid [{}]", self.name, pid);
        let child = self.run_process(monitor)?;
        self.active = true;
        self.started_at.get_or_insert_with(time::Instant::now);
        self.num_processes += 1;
        Ok(child)
    }

    pub fn dec(&mut self, signal: Signal) -> Result<u32> {
        let pid = getpid();
        if self.num_processes > 1 {
            info!("dec [{}] worker. pid [{}]", self.name, pid);
            let child = self.signal_one_process(signal)?;
            self.num_processes -= 1;
            Ok(child)
        } else {
            Ok(0)
        }
    }

    pub fn run_process(&mut self, monitor: &mut Monitor) -> Result<u32> {
        if self.stdout_log.is_none() {
            if let Some(ref s) = self.config.stdout_log {
                let w = Worker::get_log_writer(s)?;
                self.stdout_log = Some(w);
            }
        }

        // A second file descriptor would keep writing into the old backup
        // after the first stream rotates a shared log.
        let shared_log = self.config.stdout_log == self.config.stderr_log;
        if !shared_log && self.stderr_log.is_none() {
            if let Some(ref s) = self.config.stderr_log {
                let w = Worker::get_log_writer(s)?;
                self.stderr_log = Some(w);
            }
        }

        match self.spawn_process() {
            Ok(mut p) => {
                if let Some(ref mut child) = p.child() {
                    if let Some(stdout) = child.stdout.take() {
                        monitor.watch_io(stdout.into(), OutputKind::StdOut)?;
                    }
                    if let Some(stderr) = child.stderr.take() {
                        let kind = if shared_log {
                            OutputKind::StdOut
                        } else {
                            OutputKind::StdErr
                        };
                        monitor.watch_io(stderr.into(), kind)?;
                    }
                }
                info!("spawned process {}", p.process_name());
                let pid = p.pid().unwrap();
                self.processes.push(p);
                Ok(pid)
            }
            Err(e) => Err(e),
        }
    }

    fn process_health_check(
        restarter: RestartStrategy,
        p: &mut Process,
        respawn: &mut usize,
    ) -> bool {
        p.try_wait()
            .map(|exit_code| {
                info!(
                    "detect exited process {}. exit_code [{}]",
                    p.process_name(),
                    exit_code
                );
                if restarter.need_respawn(exit_code) {
                    *respawn += 1;
                    warn!("respawn process scheduled. {}", p.process_name());
                }
                true
            })
            .unwrap_or(false)
    }

    pub fn health_check(&mut self) -> (usize, usize) {
        self.retiring.retain_mut(|p| p.try_wait().is_none());
        if self.processes.is_empty() {
            self.started_at = None;
            return (0, 0);
        }

        let restarter = if self.active {
            self.config.restart
        } else {
            RestartStrategy::None
        };
        let respawn = &mut 0;
        let mut i = 0;
        while i != self.processes.len() {
            if Worker::process_health_check(restarter, &mut self.processes[i], respawn) {
                let _p = self.processes.remove(i);
            } else {
                i += 1;
            }
        }
        (self.processes.len(), *respawn)
    }

    pub fn is_alive(&self) -> bool {
        !self.processes.is_empty()
    }

    pub fn process_pid(&mut self) -> Vec<u32> {
        let mut ret = Vec::new();
        for p in &mut self.processes {
            if let Some(pid) = p.pid() {
                ret.push(pid);
            }
        }

        ret
    }

    pub fn start_immediate(&mut self) -> bool {
        self.config.start_immediate
    }

    fn spawn_process(&mut self) -> Result<Process<'a>> {
        self.id += 1;
        let mut penv: HashMap<String, String> = HashMap::new();
        for env in &self.config.environments {
            let v: Vec<&str> = env.splitn(2, '=').collect();
            if v.len() == 2 {
                penv.insert(v[0].to_string(), v[1].to_string());
            } else {
                warn!("skip broken env configuration. {:?}", v);
            }
        }
        for env in &self.extra_env {
            let v: Vec<&str> = env.splitn(2, '=').collect();
            if v.len() == 2 {
                penv.insert(v[0].to_string(), v[1].to_string());
            } else {
                warn!("skip broken env configuration. {:?}", v);
            }
        }
        if self.config.exec_start_cmd.is_empty() {
            return Err(anyhow::format_err!("fail command not found"));
        }
        let mut p = Process::new(
            self.id,
            self.name,
            &self.config.working_directory,
            penv,
            &self.config,
        );
        p.spawn()?;
        Ok(p)
    }

    pub fn signal_one_process(&mut self, signal: Signal) -> Result<u32> {
        let Some(p) = self.processes.last_mut() else {
            return Ok(0);
        };
        let pid = p.pid().unwrap();
        pid.signal(signal)?;
        self.retiring.push(self.processes.pop().unwrap());
        Ok(pid)
    }

    fn kill_process(p: &mut Process) -> Option<u32> {
        if let Err(e) = p.kill() {
            warn!("fail kill process. caused by: {}", e);
            None
        } else {
            if let Some(pid) = p.pid() {
                info!("kill process. pid [{}]", pid);
                return Some(pid);
            }
            None
        }
    }

    pub fn kill(&mut self) -> Result<Vec<u32>> {
        debug!("kill worker processes {}", self.processes.len());
        let mut res = Vec::new();
        self.processes.append(&mut self.retiring);
        while let Some(ref mut p) = self.processes.pop() {
            if let Some(pid) = Worker::kill_process(p) {
                res.push(pid);
            }
            p.wait();
        }
        Ok(res)
    }

    pub fn signal_all(&mut self, sig: Signal) -> Result<Vec<u32>> {
        let mut pids: Vec<u32> = Vec::new();
        for p in self.processes.iter_mut().chain(&mut self.retiring) {
            let pid = p.pid().unwrap();
            debug!("send signal {:?}. {}", sig, p.process_name());
            if let Err(e) = pid.signal(sig) {
                warn!(
                    "fail send signal {:?} to pid [{}]. caused by: {}",
                    sig, pid, e
                );
            } else {
                info!("send signal {:?} to pid [{}]", sig, pid);
                pids.push(pid);
            };
        }
        debug!("sended signal pid {:?}", pids);
        Ok(pids)
    }

    fn move_old_process(&mut self) -> Vec<Process<'a>> {
        let self_pid = getpid();
        let mut old_processes: Vec<Process> = Vec::with_capacity(self.processes.len());
        while let Some(p) = self.processes.pop() {
            old_processes.push(p);
        }
        info!(
            "move old processes. [{}] worker. pid [{}]",
            self.name, self_pid
        );
        old_processes
    }

    fn spawn_upgrade_processes(&mut self, monitor: &mut Monitor) -> Result<Vec<u32>> {
        let self_pid = getpid();
        let mut new = Vec::new();
        let num: usize = self.num_processes as usize;
        for _ in 0..num {
            let pid = self.run_process(monitor)?;
            new.push(pid);
        }
        info!(
            "spawn new processes {:?}. [{}] worker. pid [{}]",
            new, self.name, self_pid
        );
        Ok(new)
    }

    fn start_replacements(&mut self, monitor: &mut Monitor) -> Result<Vec<Process<'a>>> {
        let old = self.move_old_process();
        if let Err(err) = self.spawn_upgrade_processes(monitor) {
            self.processes = old;
            return Err(err);
        }
        Ok(old)
    }

    fn run_timer_ack(
        &mut self,
        monitor: &mut Monitor,
        signal: Signal,
    ) -> Result<(Vec<u32>, Vec<u32>)> {
        let mut old = Vec::new();
        let self_pid = getpid();
        let mut old_processes = self.start_replacements(monitor)?;
        info!(
            "upgrading. wait ack [{:?}] [{}] worker. pid [{}]",
            self.config.ack, self.name, self_pid
        );
        if let Err(e) = monitor.wait_timer_ack(self, self.config.ack_timeout) {
            // Restore the serving set on log errors. During shutdown both
            // generations need the normal signal and output-drain sequence.
            std::mem::swap(&mut self.processes, &mut old_processes);
            if monitor.is_terminating() {
                self.retiring.append(&mut old_processes);
            }
            return Err(e);
        }
        // check new process ACK'd
        let mut failed = 0;
        let mut i = 0;
        while i != self.processes.len() {
            if process_exited(&mut self.processes[i]) {
                let mut p = self.processes.remove(i);
                info!("exited process {}", p.process_name(),);
                failed += 1;
            } else {
                i += 1;
            }
        }

        let keep = failed.min(old_processes.len());
        self.processes
            .extend(old_processes.drain(old_processes.len() - keep..));

        for p in &mut old_processes {
            if let Some(pid) = p.pid() {
                info!("send ack signal {:?} {}", signal, p.process_name(),);
                pid.signal(signal)?;
                old.push(pid);
            }
        }
        monitor.wait_process_io(self, 1)?;
        while let Some(ref mut p) = old_processes.pop() {
            if p.try_wait().is_none() {
                if let Err(e) = p.kill() {
                    warn!("fail old kill process. caused by: {}", e);
                }
                warn!("no reaction. killed old process {}", p.process_name(),);
            }
            info!("exited old process {}", p.process_name());
        }
        Ok((self.process_pid(), old))
    }

    fn run_manual_ack(
        &mut self,
        monitor: &mut Monitor,
        signal: Signal,
    ) -> Result<(Vec<u32>, Vec<u32>)> {
        let mut old = Vec::new();
        let self_pid = getpid();
        let mut old_processes = self.start_replacements(monitor)?;
        info!(
            "upgrading. wait ack [{:?}] [{}] worker. pid [{}]",
            self.config.ack, self.name, self_pid
        );
        let mut tmp: Vec<Process> = Vec::with_capacity(old_processes.len());
        while !old_processes.is_empty() {
            let signals = match monitor.wait_ack(self, signal) {
                Ok(signals) => signals,
                Err(e) => {
                    self.retiring.append(&mut old_processes);
                    self.retiring.append(&mut tmp);
                    return Err(e);
                }
            };
            debug!("receive ack. custom signals {:?}", signals);
            // wait_ack has already reaped failed replacements. Reserve their
            // old workers before applying ACKs from the same poll cycle.
            let failed = (self.num_processes as usize).saturating_sub(self.processes.len());
            let keep = failed.min(old_processes.len());
            self.processes
                .extend(old_processes.drain(old_processes.len() - keep..));
            for ack_sig in signals {
                if let Some(mut p) = old_processes.pop() {
                    if let Some(pid) = p.pid() {
                        info!("send ack signal {:?} {}", ack_sig, p.process_name());
                        pid.signal(ack_sig)?;
                        old.push(pid);
                        tmp.push(p);
                    }
                }
            }
        }

        monitor.wait_process_io(self, 1)?;
        while let Some(ref mut p) = tmp.pop() {
            if p.try_wait().is_none() {
                if let Err(e) = p.kill() {
                    warn!("fail kill old process. caused by: {}", e);
                }
                warn!("no reaction. killed old process {}", p.process_name());
            }
            info!("exited old process {}", p.process_name());
        }

        Ok((self.process_pid(), old))
    }

    fn run_no_ack(
        &mut self,
        monitor: &mut Monitor,
        signal: Signal,
    ) -> Result<(Vec<u32>, Vec<u32>)> {
        let self_pid = getpid();
        info!(
            "upgrading. wait ack [{:?}] [{}] worker. pid [{}]",
            self.config.ack, self.name, self_pid
        );

        let old_pid = self.stop_processes(monitor, signal)?;
        self.kill()?;
        self.spawn_upgrade_processes(monitor)?;
        Ok((self.process_pid(), old_pid))
    }

    pub fn upgrade(
        &mut self,
        monitor: &mut Monitor,
        signal: Signal,
    ) -> Result<(Vec<u32>, Vec<u32>)> {
        let self_pid = getpid();
        info!("start upgrade [{}] worker. pid [{}]", self.name, self_pid);
        if !self.active {
            let new_pid = Vec::new();
            let old_pid = Vec::new();
            warn!(
                "worker not active [{}] worker. pid [{}]",
                self.name, self_pid
            );
            return Ok((new_pid, old_pid));
        }

        if self.config.run_upgrader == RunUpgrader::OnUpgrade {
            if let Some(ref _upgrader) = self.config.upgrader {
                let mut proc = HelperProcess::spawn(
                    &self.config.upgrader_cmd,
                    Some(self.config.upgrader_timeout),
                )?;
                if !monitor.wait_on_helper(self, &mut proc)? {
                    return Err(anyhow::format_err!("upgrade process terminated abnormally"));
                }
            }
        }

        let result = match self.config.ack {
            AckKind::Timer => self.run_timer_ack(monitor, signal)?,
            AckKind::Manual => self.run_manual_ack(monitor, signal)?,
            AckKind::None => self.run_no_ack(monitor, signal)?,
        };

        info!(
            "success upgrade [{}] worker. new_pid {:?} old_pid {:?}. pid [{}]",
            self.name, result.0, result.1, self_pid
        );
        Ok(result)
    }

    pub fn uptime(&self) -> time::Duration {
        self.started_at
            .map(|start| start.elapsed())
            .unwrap_or_default()
    }

    pub fn check_live_processes(&mut self) {
        for p in &mut self.processes {
            if p.check_live_timeout(self.config.live_check_timeout) {
                // timeout process
                if let Some(pid) = p.pid() {
                    if let Err(e) = p.kill() {
                        warn!("fail kill process. caused by: {}", e);
                    } else {
                        info!("kill process. pid [{}]", pid);
                    }
                }
            }
        }
    }

    pub fn stop(&mut self, monitor: &mut Monitor, signal: Signal) -> Result<Vec<u32>> {
        let pids = self.stop_processes(monitor, signal)?;
        self.retiring.append(&mut self.processes);
        self.active = false;
        Ok(pids)
    }

    fn stop_processes(&mut self, monitor: &mut Monitor, signal: Signal) -> Result<Vec<u32>> {
        if self.processes.is_empty() && self.retiring.is_empty() {
            return Ok(Vec::new());
        }
        let pids = if self.config.exec_stop_cmd.is_empty() {
            self.signal_all(signal)?
        } else {
            let mut helper = HelperProcess::spawn(&self.config.exec_stop_cmd, None)?;
            anyhow::ensure!(
                monitor.wait_on_helper(self, &mut helper)?,
                "exec_stop exited unsuccessfully"
            );
            self.processes
                .iter_mut()
                .chain(&mut self.retiring)
                .filter_map(|p| p.pid())
                .collect()
        };
        monitor.wait_process_io(self, 1)?;
        Ok(pids)
    }

    pub fn restart(
        &mut self,
        monitor: &mut Monitor,
        signal: Signal,
    ) -> Result<(Vec<u32>, Vec<u32>)> {
        let self_pid = getpid();
        info!("start restart [{}] worker. pid [{}]", self.name, self_pid);
        if !self.active {
            let new_pid = Vec::new();
            let old_pid = Vec::new();
            warn!(
                "worker not active [{}] worker. pid [{}]",
                self.name, self_pid
            );
            return Ok((new_pid, old_pid));
        }

        let old_pid = self.stop_processes(monitor, signal)?;
        self.kill()?;
        self.spawn_upgrade_processes(monitor)?;
        let new_pid = self.process_pid();
        info!(
            "success restart [{}] worker. new_pid {:?} old_pid {:?}. pid [{}]",
            self.name, new_pid, old_pid, self_pid
        );
        Ok((new_pid, old_pid))
    }
}
