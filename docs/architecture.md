# Architecture and behavior spec

Authoritative description of how firestarter behaves. Config option *syntax* lives in
`README.md` / `misc/config.toml`; this file covers what the code does with them.
When behavior changes, update this file in the same commit.

## 1. Process model

```
firestarter run            (daemon; src/daemon.rs)
 ├─ monitor process [w1]   (fork per worker group; src/monitor.rs)
 │   ├─ worker process 1   (std::process::Command; src/process.rs)
 │   └─ worker process N
 └─ monitor process [w2] ...
```

- **Daemon** (`Daemon::run`): binds the daemon control socket, then forks one *monitor* per `[worker]` table, then loops
  (`Daemon::wait`, mio poll, 1 s tick) serving the daemon control socket. The loop ends when no monitors
  remain, after a `stop` command, or on SIGTERM/SIGINT/SIGQUIT.
- **Monitor** (`MonitorProcess::spawn` -> `start_monitoring`, runs in the forked child): closes fds 3..127,
  binds the shared sockets, uses the inherited per-group control socket, spawns the worker processes, then runs `Monitor::start`
  (mio poll, 1 s timeout) which pumps stdout/stderr into log files (up to 64 KiB per ready stream per poll, immediately polling again for unfinished reads), serves control commands, and respawns dead
  workers according to `restart` / `giveup`.
- **Worker processes**: plain children of the monitor. They inherit the shared socket fds and find them via env.
- The code is single-threaded on purpose (`fork` safety). `thread::sleep` is used only for delays. Do not
  introduce threads before `fork`.

### Startup order inside a monitor (order matters)
1. the daemon binds the per-group control socket before forking and owns its pathname
2. the child installs its signal handlers, restores the signal mask and waits for `warmup_delay`
3. close inherited fds 3..127 except the control socket and place it immediately above the shared fd range
4. bind each `socket_address` (backlog 128), starting at fd 3
5. export env for workers (below), create `Monitor`
6. if there are no sockets or `start_immediate`: spawn workers now; otherwise wait for the first client
   connection on a shared socket (`wait_activate_socket`) and spawn then
7. `Monitor::start` loop

### Environment given to workers
| Variable | Meaning |
|---|---|
| `LISTEN_FDS` | number of shared sockets, including zero (systemd protocol; fds are allocated after step 3, so normally start at 3) |
| `<BASE>_FD_COUNT`, `<BASE>_FD_<i>` | same count, and the i-th fd number |
| `<BASE>_SOCK_FD`, `<BASE>_SOCK_PATH` | monitor control socket fd / absolute filesystem path (workers use it for manual ack) |
| `<BASE>_MASTER_PID` | monitor pid |
| `<BASE>_WATCH_FILE` | only if `live_check_timeout > 0`; worker must touch it periodically. The legacy FIRESTARTER_WATCH_FILE alias is also exported |
| `environments = [...]` from config | user env, applied first (extras above win on conflict) |

`<BASE>` is `environment_base_name` (default `FIRESTARTER`).

### Files in `$TMPDIR` (`std::env::temp_dir()`)
`<app>-control.socket` (daemon), `<app>-<worker>.socket` (monitor, or config `control_socket`),
`<app>-process-<worker>-<id>.id` (live-check watch files). `<app>` is `firestarter` unless the env var
`FIRESTARTER_APP_NAME` is set — **use that plus `TMPDIR` to isolate test daemons** (`scripts/smoke.sh` does).

Custom daemon (`-d`) and monitor (`control_socket`) paths accept an optional `unix::` prefix.
Use `./name` or `unix::name` for a local filename. Relative paths resolve from the invoking process's current directory.
Monitor paths must fit the Unix socket address limit after conversion to absolute paths. A worker's
`working_directory` does not affect the path exported for manual ACKs.

## 2. Control protocol

Newline-delimited JSON over Unix stream sockets; one request, one response, then close.

```
client ──DaemonCommand──▶ daemon ──CtrlCommand──▶ monitor
client ◀────response───── daemon ◀──CommandResponse── monitor
```

- `DaemonCommand { command_type: "list"|"status"|"ctrl_worker"|"stop", worker?: str, command?: CtrlCommand, pid }`
- `CtrlCommand { command, pid, signal?: "SIGTERM"|... }`
- `command` wire names: `none`, `worker:killall|start|stop|restart|upgrade|ack|inc|dec|status`, `monitor:stop`.
  The CLI accepts `start stop inc dec upgrade killall status restart` only (`Command::from_str`); `ack` is sent by workers.
- Responses: `ctrl_worker` -> one `CommandResponse { status: "ok"|"error", command, pid, message }`;
  `status` and `stop` -> JSON array of `CommandResponse` (one per worker); `list` -> `ListResponse { pid, workers }`.
- `status` and `stop` require a matching nested `worker:status` or `worker:stop` command.
  A mismatch returns an error for each group without forwarding or shutting down.
- `stop` = send `worker:stop` to every worker group, then signal and reap each monitor. Monitors clean up workers before exit.
- `worker:ack` never gets a response (the monitor ignores it outside an upgrade).
- The wire names are pinned by `command::test_command_wire_format`; changing them breaks workers that ack manually.

## 3. Worker lifecycle semantics (`src/worker.rs`)

- `restart` policy (`RestartStrategy::need_respawn`): `none` never, `always` always, `on-failure` when exit code != 0.
  A process killed by a signal counts as exit code -1 (failure). `giveup = N` stops the monitor after N consecutive
  respawn *spawn errors* (e.g. exec fails; a worker that starts then dies does not count); 0 = never give up.
- `inc` / `dec`: change `numprocesses` by one. `dec` is a no-op at 1.
- `stop`: runs `exec_stop` if configured, otherwise sends the signal (default SIGTERM) to every worker; then
  drains IO for up to 1 s. An explicit stop suspends automatic respawn and tracks the old workers separately until they exit. `restart` = stop, kill and reap stragglers (including workers previously retired by `dec` or `stop`), spawn `numprocesses` new ones.
- `upgrade` (zero-downtime swap) — first runs `upgrader` if `run_upgrader == OnUpgrade` (abort on non-zero
  exit or after `upgrader_timeout`), then by `ack`:
  - `timer`: spawn new workers, drain worker logs for `ack_timeout` seconds; new workers that already died are "failed" and keep one old
    worker alive each; signal the other old workers with `ack_signal` (default SIGUSR2); kill any that do not exit.
  - `manual`: spawn new workers, then wait for `worker:ack` messages on the monitor control socket (each ack may carry
    a `signal` overriding `ack_signal`); reserve one available old worker per detected replacement failure before applying pending ACKs. Each ACK signals at most one remaining old worker.
  - `none`: stop and reap old workers (including retiring workers, as in `restart`), then spawn new ones (brief downtime).
- Both restart and upgrade return empty PID lists for inactive groups. Use `start` to resume after `stop`.
- `auto_upgrade`: daemon checks every second whether the `exec_start` binary's path/mtime changed and, if so,
  sends `worker:upgrade`. `upgrader_active_sec`: daemon runs the upgrader every N seconds after the preceding attempt completes and upgrades on success. Upgrader and exec_stop output stream to the invoking daemon’s stdout/stderr.
- `live_check_timeout`: monitor kills workers whose watch file mtime is older than the timeout (checked ~every 1 s).

### Monitor exit codes (as seen by the daemon, `MonitorProcess::try_wait`)
Exit code 255 (`exit(-1)` after SIGTERM/SIGHUP/SIGABRT hit the monitor) -> **daemon respawns the monitor** after 500 ms.
Any other exit code, or death by SIGINT/SIGQUIT/SIGKILL/SIGABRT -> monitor is dropped, not respawned.
Death by any other signal -> treated like 255 (respawned).

## 4. Module map

| File | Responsibility |
|---|---|
| `main.rs`, `cmdline.rs` | entry point; clap 4 CLI (`run list stop status ctrl`), default socket paths |
| `config.rs` | TOML -> `WorkerConfig` (serde defaults), command-line tokenizer (nom 8 parsers for quoting and `$VAR`) |
| `daemon.rs` | daemon loop, forwarding commands to monitors, upgrade/upgrader scheduling |
| `monitor.rs` | `MonitorProcess` (fork + setup, runs in daemon) and `Monitor` (event loop, runs in child) |
| `worker.rs` | worker group state machine: run/inc/dec/stop/restart/upgrade/health check |
| `process.rs` | one OS process: spawn, wait, kill, watch file; upgrader / exec_stop helpers |
| `command.rs` | wire types and socket send/read helpers |
| `client.rs` | CLI-side wrappers that build and print `DaemonCommand`s |
| `sock.rs` | `ListenFd` parsing (`4000`, `host:port`, `/path`, `tcp::`/`udp::`/`unix::` prefixes), bind/listen via nix |
| `logs.rs` | `LogFile` with size / timed rotation (`size:...`, `time:...` specs) |
| `signal.rs` | `Signal` enum (serde names), `kill(2)` wrappers |
| `reloader.rs` | locate the `exec_start` binary and detect modification |
| `app.rs`, `utils.rs` | app name / env override, small helpers |
| `demo/` | separate crate, zero external dependencies; std-only sample worker (LISTEN_FDS handoff + manual ack); excluded from the package |

## 5. Error handling and compatibility

- Both executable lookup and worker launch resolve `exec_start` against `working_directory`. Configuration and CLI errors produce a diagnostic and a nonzero status.
- Each monitor is reaped by its own PID. Signal handlers set atomic flags, and shutdown waits without respawning exiting monitors.
- Identical `stdout_log` and `stderr_log` specifications within a worker group share one writer.
  Use separate files for distinct policies or groups. Ordering between the two streams is not guaranteed.
- Size rotation allows an exact fit and splits oversized writes at the byte limit. Backups start at 1.
- Timed rotation checks the deadline before each write, including the first write after startup.
  The initial interval starts at the existing log's modification time. `MIDNIGHT` counts calendar days
  in the chosen timezone across clock changes. `D` counts elapsed 24-hour periods.
  Empty intervals advance the deadline without evicting an existing backup.
  Repeated timestamps get a numeric suffix such as `.1`. Retention uses modification time and
  only considers regular files with valid timestamps of the configured precision and optional collision suffix.
- Sizes and intervals must be positive. Timezones accept U/UTC and L/LOCAL (case insensitive).
  A zero backup count retains no rotated data.
- The build requires Rust 1.85 or newer. The project checks the lockfile on the minimum toolchain and on stable, beta and nightly Rust.
