use anyhow::{Error, Result};
use log::{debug, warn};
use nix::unistd::getpid;
use serde::{Deserialize, Serialize};
use serde_json;
use std::io::{BufRead, BufReader, Write};
use std::ops::Add;
use std::os::unix::net::UnixStream;
use std::path;
use std::str::FromStr;
use std::string::ToString;

use crate::signal::Signal;

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub enum Command {
    #[serde(rename = "none")]
    None,
    #[serde(rename = "worker:killall")]
    KillAll,
    #[serde(rename = "worker:start")]
    Start,
    #[serde(rename = "worker:stop")]
    Stop,
    #[serde(rename = "worker:restart")]
    Restart,
    #[serde(rename = "worker:upgrade")]
    Upgrade, // upgrade swap process
    #[serde(rename = "worker:ack")]
    Ack,
    #[serde(rename = "worker:inc")]
    Inc,
    #[serde(rename = "worker:dec")]
    Dec,
    #[serde(rename = "worker:status")]
    Status,
    #[serde(rename = "monitor:stop")]
    StopMonitor,
}

// Use from client
impl FromStr for Command {
    type Err = Error;

    fn from_str(s: &str) -> Result<Command> {
        match s {
            "upgrade" => Ok(Command::Upgrade),
            "killall" => Ok(Command::KillAll),
            "start" => Ok(Command::Start),
            "stop" => Ok(Command::Stop),
            "inc" => Ok(Command::Inc),
            "dec" => Ok(Command::Dec),
            "status" => Ok(Command::Status),
            "restart" => Ok(Command::Restart),
            _ => Err(anyhow::format_err!("{} not support.", s)),
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct DaemonCommand {
    pub command_type: CommandType,
    pub worker: Option<String>,
    pub command: Option<CtrlCommand>,
    pub pid: u32,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub enum CommandType {
    #[serde(rename = "list")]
    List,
    #[serde(rename = "status")]
    Status,
    #[serde(rename = "ctrl_worker")]
    CtrlWorker,
    #[serde(rename = "stop")]
    Stop,
}

impl CommandType {
    pub fn broadcast_command(&self) -> Option<Command> {
        match self {
            Self::Status => Some(Command::Status),
            Self::Stop => Some(Command::Stop),
            Self::List | Self::CtrlWorker => None,
        }
    }
}

#[test]
fn test_broadcast_commands() {
    assert_eq!(
        CommandType::Status.broadcast_command(),
        Some(Command::Status)
    );
    assert_eq!(CommandType::Stop.broadcast_command(), Some(Command::Stop));
    assert_eq!(CommandType::List.broadcast_command(), None);
    assert_eq!(CommandType::CtrlWorker.broadcast_command(), None);
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct CtrlCommand {
    pub command: Command,
    pub pid: u32,
    pub signal: Option<Signal>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub enum Status {
    #[serde(rename = "ok")]
    Ok,
    #[serde(rename = "error")]
    Error,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct CommandResponse {
    pub status: Status,
    pub command: Command,
    pub pid: u32,
    pub message: String,
}

impl ToString for CommandResponse {
    fn to_string(&self) -> String {
        let buf = String::new();
        // buf = buf.add(&format!("status  {:?}\n", self.status));
        // buf.add(&format!("{}", self.message))
        // buf.add(&format!("\nresponse from pid [{}]\n", self.pid))
        buf.add(&self.message)
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ListResponse {
    pub pid: u32,
    pub workers: Vec<String>,
}

impl ToString for ListResponse {
    fn to_string(&self) -> String {
        let mut buf = String::new();
        for w in &self.workers {
            buf = buf.add(&format!("{}\n", w));
        }
        buf
        // buf.add(&format!("\nresponse from pid [{}]\n", self.pid))
    }
}

pub fn read_daemon_command(stream: &mut UnixStream) -> Result<DaemonCommand> {
    let pid = getpid();
    stream.set_read_timeout(Some(std::time::Duration::from_secs(5)))?;
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let _len = reader.read_line(&mut line)?;
    debug!("receive daemon command {:?}. pid [{}]", line, pid);
    match serde_json::from_str(&line) {
        Err(e) => {
            warn!("ctrl socket error. caused by: {}. pid [{}]", e, pid);
            Err(anyhow::format_err!("failed parse json"))
        }
        Ok(cmd) => {
            debug!("receive command. {:?}. pid [{}]", cmd, pid);
            Ok(cmd)
        }
    }
}

pub fn read_command(stream: &UnixStream) -> Result<CtrlCommand> {
    let pid = getpid();
    stream.set_read_timeout(Some(std::time::Duration::from_secs(5)))?;
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let _len = reader.read_line(&mut line)?;
    debug!("receive command {:?}. pid [{}]", line, pid);
    match serde_json::from_str(&line) {
        Err(e) => {
            warn!("fail deserialize command. caused by: {}. pid [{}]", e, pid);
            Err(anyhow::format_err!("failed parse json"))
        }
        Ok(cmd) => {
            debug!("receive command. {:?}. pid [{}]", cmd, pid);
            Ok(cmd)
        }
    }
}

pub fn send_ctrl_command(
    sock_path: &str,
    cmd: &CtrlCommand,
    interrupted: &std::sync::atomic::AtomicBool,
) -> Result<CommandResponse> {
    if path::Path::new(sock_path).exists() {
        let pid = getpid();
        debug!("send command to {}. pid [{}]", sock_path, pid);
        let buf = serde_json::to_string(cmd)?;
        let mut stream = UnixStream::connect(sock_path)?;
        stream.write_all(buf.as_bytes())?;
        stream.write_all(b"\n")?;
        stream.flush()?;
        debug!("sended ctrl command {:?}. pid [{}]", cmd, pid);
        // An upgrade can legitimately wait indefinitely for a manual ACK.
        // Periodically check for daemon shutdown without imposing an ACK deadline.
        stream.set_read_timeout(Some(std::time::Duration::from_millis(200)))?;
        let mut reader = BufReader::new(&stream);
        let mut line = Vec::new();
        loop {
            anyhow::ensure!(
                !interrupted.load(std::sync::atomic::Ordering::Relaxed),
                "daemon is stopping"
            );
            match reader.read_until(b'\n', &mut line) {
                Ok(_) => break,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    continue
                }
                Err(e) => return Err(e.into()),
            }
        }
        let res = serde_json::from_slice(&line)?;
        Ok(res)
    } else {
        Err(anyhow::format_err!("require sock path"))
    }
}

pub fn send_daemon_command(sock_path: &str, cmd: &DaemonCommand) -> Result<Box<dyn ToString>> {
    if !path::Path::new(sock_path).exists() {
        return Err(anyhow::format_err!("require sock path",));
    }
    let pid = getpid();
    debug!("send command to {}. cmd {:?} pid [{}]", sock_path, cmd, pid);
    let buf = serde_json::to_string(cmd)?;
    let mut stream = UnixStream::connect(sock_path)?;
    stream.write_all(buf.as_bytes())?;
    stream.write_all(b"\n")?;
    stream.flush()?;
    debug!(
        "sended command to {}. cmd {:?} pid [{}]",
        sock_path, cmd, pid
    );
    let mut reader = BufReader::new(&stream);
    let mut line = String::new();
    debug!("wait receive command response. pid [{}]", pid);
    let _len = reader.read_line(&mut line)?;
    debug!("received response {}. pid [{}]", line, pid);
    if let Ok(res @ ListResponse { .. }) = serde_json::from_str(&line) {
        Ok(Box::new(res))
    } else {
        let res: CommandResponse = serde_json::from_str(&line)?;
        anyhow::ensure!(matches!(res.status, Status::Ok), "{}", res.message);
        Ok(Box::new(res))
    }
}

pub fn send_daemon_list_command(
    sock_path: &str,
    cmd: &DaemonCommand,
) -> Result<Vec<Box<dyn ToString>>> {
    if !path::Path::new(sock_path).exists() {
        return Err(anyhow::format_err!("require sock path",));
    }
    let pid = getpid();
    debug!("send command to {}. cmd {:?} pid [{}]", sock_path, cmd, pid);
    let buf = serde_json::to_string(cmd)?;
    let mut stream = UnixStream::connect(sock_path)?;
    stream.write_all(buf.as_bytes())?;
    stream.write_all(b"\n")?;
    stream.flush()?;
    debug!(
        "sended command to {}. cmd {:?} pid [{}]",
        sock_path, cmd, pid
    );

    let mut reader = BufReader::new(&stream);
    let mut line = String::new();
    debug!("wait receive command response. pid [{}]", pid);
    let _len = reader.read_line(&mut line)?;
    debug!("received response {}. pid [{}]", line, pid);
    let response: Vec<CommandResponse> = serde_json::from_str(&line)?;
    let mut result: Vec<Box<dyn ToString>> = Vec::new();
    for res in response {
        anyhow::ensure!(matches!(res.status, Status::Ok), "{}", res.message);
        result.push(Box::new(res));
    }
    Ok(result)
}

pub fn send_response(stream: &mut UnixStream, res: &CommandResponse) -> Result<()> {
    let buf = serde_json::to_string(res)?;
    stream.write_all(buf.as_bytes())?;
    stream.write_all(b"\n")?;
    stream.flush()?;
    Ok(())
}

// The JSON names below are the wire protocol between daemon, monitor and ctrl client.
#[test]
fn test_command_wire_format() {
    let cmd = CtrlCommand {
        command: Command::Upgrade,
        pid: 1,
        signal: Some(Signal::SIGUSR2),
    };
    assert_eq!(
        r#"{"command":"worker:upgrade","pid":1,"signal":"SIGUSR2"}"#,
        serde_json::to_string(&cmd).unwrap()
    );
    // the manual-ack message sent by workers (see demo/src/main.rs)
    let ack: CtrlCommand =
        serde_json::from_str(r#"{"command":"worker:ack", "pid":0,"signal":null}"#).unwrap();
    assert_eq!(Command::Ack, ack.command);
    assert!(ack.signal.is_none());
}

#[test]
fn test_command_from_str() {
    for name in &[
        "start", "stop", "inc", "dec", "upgrade", "killall", "status", "restart",
    ] {
        assert!(name.parse::<Command>().is_ok(), "{}", name);
    }
    assert!("ack".parse::<Command>().is_err());
    assert!("bogus".parse::<Command>().is_err());
}
