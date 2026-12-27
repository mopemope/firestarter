use crate::app::{get_app_name, APP_NAME_UPPER};
use crate::logs::LogFile;
use crate::signal;
use anyhow::{Context, Result};
use log::debug;
use nom::branch::alt;
use nom::bytes::complete::{tag, take_until, take_while1};
use nom::character::complete::{char, multispace0, multispace1};
use nom::combinator::all_consuming;
use nom::multi::{many1, separated_list1};
use nom::sequence::{delimited, preceded};
use nom::{IResult, Parser};
use serde::Deserialize;
use std::collections::HashMap;
use std::env;
use std::fs::File;
use std::io::Read;
use toml::from_str;

#[derive(Debug, Clone)]
pub struct Config {
    pub control_sock: String,
    pub workers: HashMap<String, WorkerConfig>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct WorkerConfig {
    pub exec_start: String,
    pub exec_stop: Option<String>,
    #[serde(default = "default_num")]
    pub numprocesses: u64,
    #[serde(default = "default_bool")]
    pub start_immediate: bool,
    #[serde(default = "default_vec_str")]
    pub socket_address: Vec<String>,
    #[serde(default = "default_vec_str")]
    pub environments: Vec<String>,
    #[serde(default = "default_directory")]
    pub working_directory: String,
    #[serde(default = "default_restart")]
    pub restart: RestartStrategy,
    #[serde(default = "default_ack")]
    pub ack: AckKind,
    #[serde(default = "default_num")]
    pub ack_timeout: u64,
    #[serde(default = "default_ack_signal")]
    pub ack_signal: signal::Signal,
    #[serde(default = "default_base_name")]
    pub environment_base_name: String,
    #[serde(default = "default_zero")]
    pub giveup: u64,
    #[serde(default = "default_zero")]
    pub warmup_delay: u64,
    pub stdout_log: Option<String>,
    pub stderr_log: Option<String>,
    pub control_socket: Option<String>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    #[serde(default = "default_bool")]
    pub auto_upgrade: bool,
    #[serde(default = "default_zero")]
    pub live_check_timeout: u64,
    pub upgrader: Option<String>,
    #[serde(skip, default = "default_run_upgrader")]
    pub run_upgrader: RunUpgrader,
    pub upgrader_active_sec: Option<u64>,
    #[serde(default = "default_upgrader_timeout")]
    pub upgrader_timeout: u64,

    #[serde(skip, default = "default_vec_str")]
    pub exec_start_cmd: Vec<String>,
    #[serde(skip, default = "default_vec_str")]
    pub exec_stop_cmd: Vec<String>,
    #[serde(skip, default = "default_vec_str")]
    pub upgrader_cmd: Vec<String>,
}

fn default_bool() -> bool {
    false
}
fn default_num() -> u64 {
    1
}
fn default_zero() -> u64 {
    0
}
fn default_vec_str() -> Vec<String> {
    Vec::new()
}
fn default_directory() -> String {
    "./".to_owned()
}
fn default_base_name() -> String {
    APP_NAME_UPPER.to_owned()
}
fn default_ack() -> AckKind {
    AckKind::Timer
}
fn default_ack_signal() -> signal::Signal {
    signal::Signal::SIGUSR2
}
fn default_restart() -> RestartStrategy {
    RestartStrategy::None
}
fn default_run_upgrader() -> RunUpgrader {
    RunUpgrader::None
}
fn default_upgrader_timeout() -> u64 {
    300
}

#[derive(Debug, Deserialize, Clone, Copy)]
pub enum RestartStrategy {
    #[serde(rename = "none")]
    None,
    #[serde(rename = "always")]
    Always,
    #[serde(rename = "on-failure")]
    OnFailure,
}

#[derive(Debug, Deserialize, Clone, Copy)]
pub enum AckKind {
    #[serde(rename = "timer")]
    Timer,
    #[serde(rename = "manual")]
    Manual,
    #[serde(rename = "none")]
    None,
}

#[derive(Debug, Deserialize, Clone, Copy, PartialEq)]
pub enum RunUpgrader {
    #[serde(rename = "none")]
    None,
    #[serde(rename = "on-upgrade")]
    OnUpgrade,
    #[serde(rename = "on-active-sec")]
    OnActiveSec,
    // TODO schedule upgrade
    // #[serde(rename = "on-calendar")]
    // OnCalendar,
}

impl RestartStrategy {
    pub fn need_respawn(self, code: i32) -> bool {
        match self {
            RestartStrategy::None => false,
            RestartStrategy::Always => true,
            RestartStrategy::OnFailure => code != 0,
        }
    }
}

impl Config {}

impl WorkerConfig {
    pub fn control_sock(&self, name: &str) -> Result<String> {
        let path = match &self.control_socket {
            Some(path) => std::path::PathBuf::from(path),
            None => env::temp_dir().join(format!("{}-{}.socket", get_app_name(), name)),
        };
        // Bind, forward and export exactly the same name, even if workers chdir.
        let path = std::path::absolute(path)?;
        std::os::unix::net::SocketAddr::from_pathname(&path).with_context(|| {
            format!("[{}] invalid monitor socket path {}", name, path.display())
        })?;
        Ok(path
            .to_str()
            .context("invalid monitor socket path")?
            .to_owned())
    }
}

pub fn parse_config(path: &str) -> Result<Config> {
    let mut config_toml = String::new();
    let mut file = File::open(path)?;
    file.read_to_string(&mut config_toml)?;
    parse_config_toml(&config_toml)
}

fn parse_config_toml(config_toml: &str) -> Result<Config> {
    let mut dir = env::temp_dir();
    dir.push(format!("{}-control.socket", get_app_name()));
    let path = dir.to_str().context("invalid daemon socket path")?;
    let sock = String::from(path);

    let mut config = Config {
        control_sock: sock,
        workers: HashMap::new(),
    };

    let mut wrkrs: HashMap<String, WorkerConfig> =
        from_str(config_toml).context("invalid TOML configuration")?;

    for (name, wrk_config) in &mut wrkrs {
        if let Some(spec) = &wrk_config.control_socket {
            wrk_config.control_socket = Some(
                crate::sock::control_path(spec)
                    .with_context(|| format!("[{}] invalid control_socket", name))?,
            );
        }

        let cmd = parse_cmd(&wrk_config.exec_start)
            .with_context(|| format!("[{}] invalid exec_start", name))?;
        wrk_config.exec_start_cmd = cmd;

        if let Some(ref cmd) = wrk_config.exec_stop {
            let cmd = parse_cmd(cmd).with_context(|| format!("[{}] invalid exec_stop", name))?;
            wrk_config.exec_stop_cmd = cmd;
        }

        if let Some(ref stdout) = wrk_config.stdout_log {
            let _stdout_log: LogFile = stdout
                .parse()
                .with_context(|| format!("[{}] invalid stdout_log", name))?;
        }
        if let Some(ref stderr) = wrk_config.stderr_log {
            let _stderr_log: LogFile = stderr
                .parse()
                .with_context(|| format!("[{}] invalid stderr_log", name))?;
        }

        if let Some(ref upgrader) = wrk_config.upgrader {
            let cmd =
                parse_cmd(upgrader).with_context(|| format!("[{}] invalid upgrader", name))?;
            wrk_config.upgrader_cmd = cmd;
            if wrk_config.upgrader_active_sec.is_some() {
                wrk_config.run_upgrader = RunUpgrader::OnActiveSec;
            } else {
                wrk_config.run_upgrader = RunUpgrader::OnUpgrade;
            }
        }

        debug!("{:?}", wrk_config);
    }
    config.workers = wrkrs;
    Ok(config)
}

fn token_char(ch: char) -> bool {
    if ch.len_utf8() > 1 {
        return false;
    }
    match ch {
        '\x00'..='\x20' => false,
        '\x7f' | '"' | '\'' | '>' | '<' | '|' | ';' | '{' | '}' | '$' => false,
        _ => true,
    }
}

fn var_char(ch: char) -> bool {
    match ch {
        'a'..='z' => true,
        'A'..='Z' => true,
        '0'..='9' => true,
        '_' => true,
        _ => false,
    }
}

enum TokenPart {
    Bare(String),
    Placeholder,
    EnvVariable(String),
}

struct Token(Vec<TokenPart>);

impl Token {
    fn into_string(self) -> Result<String, env::VarError> {
        let mut token = String::from("");
        for part in self.0 {
            match part {
                TokenPart::Bare(s) => token += &s,
                TokenPart::Placeholder => token += "{}",
                TokenPart::EnvVariable(name) => {
                    debug!("Environment variable {}", name);
                    token += &env::var(name)?
                }
            }
        }
        Ok(token)
    }
}

fn command_token(input: &str) -> IResult<&str, Token> {
    let bare = take_while1(token_char).map(|s: &str| TokenPart::Bare(s.to_owned()));
    let quoted = delimited(char('"'), take_until("\""), char('"'))
        .map(|s: &str| TokenPart::Bare(s.to_owned()));
    let placeholder = tag("{}").map(|_| TokenPart::Placeholder);
    let variable = preceded(char('$'), take_while1(var_char))
        .map(|s: &str| TokenPart::EnvVariable(s.to_owned()));
    many1(alt((bare, quoted, placeholder, variable)))
        .map(Token)
        .parse(input)
}

fn parse_cmd(cmd: &str) -> Result<Vec<String>> {
    let (_, tokens) = all_consuming(delimited(
        multispace0,
        separated_list1(multispace1, command_token),
        multispace0,
    ))
    .parse(cmd)
    .map_err(|e| anyhow::anyhow!("invalid command syntax: {}", e))?;
    tokens
        .into_iter()
        .map(|token| token.into_string())
        .collect::<Result<Vec<_>, _>>()
        .context("failed to expand command environment variable")
}

#[test]
fn test_parse_cmd() {
    let tokens = parse_cmd(
        r#"cmd 1 2
                              3 "
  4" {}"#,
    )
    .unwrap();
    assert_eq!("cmd", tokens[0]);
    assert_eq!("1", tokens[1]);
    assert_eq!("2", tokens[2]);
    assert_eq!("3", tokens[3]);
    assert_eq!("\n  4", tokens[4]);
    assert_eq!("{}", tokens[5]);
}

#[test]
fn test_parse_cmd_env() {
    env::set_var("MY_VAR", "VALUE");
    let tokens = parse_cmd("echo $MY_VAR/dir").unwrap();
    assert_eq!("VALUE/dir", tokens[1]);
}

#[test]
fn test_need_respawn() {
    assert!(!RestartStrategy::None.need_respawn(0));
    assert!(!RestartStrategy::None.need_respawn(1));
    assert!(RestartStrategy::Always.need_respawn(0));
    assert!(RestartStrategy::Always.need_respawn(1));
    assert!(!RestartStrategy::OnFailure.need_respawn(0));
    assert!(RestartStrategy::OnFailure.need_respawn(1));
}

#[test]
fn test_parse_sample_config() {
    // keeps misc/config.toml (and the README example derived from it) parseable.
    let config = parse_config("misc/config.toml").unwrap();
    let w = &config.workers["worker1"];
    assert_eq!(vec!["./demo/target/debug/demo"], w.exec_start_cmd);
    assert_eq!(1, w.numprocesses);
    assert!(w.start_immediate);
    assert_eq!(vec!["127.0.0.1:4000"], w.socket_address);
    assert!(matches!(w.restart, RestartStrategy::OnFailure));
    assert!(matches!(w.ack, AckKind::Manual));
    assert_eq!(RunUpgrader::None, w.run_upgrader);
    assert!(w.upgrader_cmd.is_empty());
    assert!(w.control_socket.is_none());
    assert!(w.stdout_log.is_none() && w.stderr_log.is_none());
}

#[test]
fn test_log_config_validation() {
    for (field, spec) in [
        ("stdout_log", "size:0:2:worker.log"),
        ("stderr_log", "time:0:MIDNIGHT:U:2:worker.log"),
        ("stdout_log", "time:1:H:invalid:2:worker.log"),
    ] {
        let input = format!(
            r#"[worker]
exec_start = "/bin/true"
{} = "{}""#,
            field, spec
        );
        let err = parse_config_toml(&input).unwrap_err();
        assert_eq!(err.to_string(), format!("[worker] invalid {}", field));
    }
}

#[test]
fn test_on_upgrade_command() {
    let config = parse_config_toml(
        r#"[worker1]
exec_start = "/bin/true"
upgrader = "/a/b/upgrader --config abc""#,
    )
    .unwrap();
    let w = &config.workers["worker1"];
    assert_eq!(RunUpgrader::OnUpgrade, w.run_upgrader);
    assert_eq!(vec!["/a/b/upgrader", "--config", "abc"], w.upgrader_cmd);
}

#[test]
fn test_monitor_control_path_is_validated_after_resolution() {
    let mut w: WorkerConfig = from_str(r#"exec_start = "/bin/true""#).unwrap();
    // Keep the valid case independent of the checkout directory length.
    w.control_socket = Some("/worker.sock".into());
    assert_eq!(w.control_sock("w").unwrap(), "/worker.sock");
    w.control_socket = Some("x".repeat(107));
    assert!(w.control_sock("w").is_err());
}

#[test]
fn test_worker_config_defaults() {
    let w: WorkerConfig = from_str(r#"exec_start = "/bin/true""#).unwrap();
    assert_eq!(1, w.numprocesses);
    assert!(w.control_socket.is_none());
    assert!(w.stdout_log.is_none() && w.stderr_log.is_none());
    assert!(!w.start_immediate);
    assert!(matches!(w.restart, RestartStrategy::None));
    assert!(matches!(w.ack, AckKind::Timer));
    assert_eq!(signal::Signal::SIGUSR2, w.ack_signal);
    assert_eq!(300, w.upgrader_timeout);
    assert_eq!(0, w.live_check_timeout);
}

#[test]
fn test_command_boundaries() {
    assert_eq!(
        parse_cmd(r#"  "path with space" "" pre" x"{}  "#).unwrap(),
        ["path with space", "", "pre x{}"]
    );
    for invalid in ["", "  ", "echo a; b", "echo \"open", "echo $", "echo 'x'"] {
        assert!(parse_cmd(invalid).is_err(), "{:?}", invalid);
    }
}
