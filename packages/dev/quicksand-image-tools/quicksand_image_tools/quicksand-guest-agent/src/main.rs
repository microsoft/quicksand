//! Quicksand Guest Agent (quicksand-guest-agent)
//!
//! Minimal HTTP API running inside the guest VM to handle commands from the host.
//! Reads configuration (token, port) from kernel command line.

mod native_ops;
mod stdin_execution;

use axum::{
    extract::State,
    http::{header, StatusCode},
    response::{
        sse::{Event, Sse},
        IntoResponse,
    },
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use std::{
    convert::Infallible,
    ffi::CString,
    fs,
    io::Write,
    net::SocketAddr,
    os::unix::fs::{MetadataExt, PermissionsExt},
    os::unix::process::{CommandExt, ExitStatusExt},
    process::{Command, ExitStatus, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::io::AsyncReadExt;
use tokio::time::{sleep_until, timeout, Instant};
use tokio_stream::{wrappers::ReceiverStream, StreamExt};

use stdin_execution::{ExecutionRequest, InputRequest, RequestError, StdinExecutions, Utf8Decoder};

// ============================================================================
// Logging
// ============================================================================

fn log(msg: &str) {
    let formatted = format!("[quicksand-guest-agent] {}", msg);
    eprintln!("{}", formatted);
    // Also write to kernel console for visibility in boot output
    if let Ok(mut console) = fs::OpenOptions::new().write(true).open("/dev/console") {
        let _ = writeln!(console, "{}", formatted);
    }
}

// ============================================================================
// Configuration
// ============================================================================

fn get_cmdline_param(name: &str) -> Option<String> {
    let cmdline = fs::read_to_string("/proc/cmdline").ok()?;
    let prefix = format!("{}=", name);
    for part in cmdline.split_whitespace() {
        if let Some(value) = part.strip_prefix(&prefix) {
            return Some(value.to_string());
        }
    }
    None
}

fn get_param(name: &str) -> Option<String> {
    get_cmdline_param(name)
}

#[derive(Clone)]
struct AppState {
    token: Arc<String>,
    /// True while an exclusive command (sync, fstrim, etc.) is running.
    /// Other execute requests are rejected with 503 while this is set.
    exclusive_busy: Arc<AtomicBool>,
    stdin_executions: StdinExecutions,
}

// ============================================================================
// Request/Response Types
// ============================================================================

#[derive(Deserialize)]
struct AuthRequest {
    token: String,
}

/// Features this agent advertises on authentication. Hosts gate new
/// behavior on these so older guest images keep working unchanged.
///
/// - `stdin_streaming`: execute_stream with stdin_id, /stdin, /cancel
/// - `argv`: execute with an `argv` array, run directly without a shell
/// - `shell`: the `shell` field of execute is honored (older agents ignored it)
/// - `mount`: /mount and /unmount via mount(2)/umount2(2)
/// - `resize_fs`: /resize_fs grows ext4 online via ioctl
/// - `sync`: /sync and /fstrim via sync(2) and FITRIM
/// - `env`: execute applies an `env` map of extra environment variables
const CAPABILITIES: &[&str] =
    &["stdin_streaming", "argv", "shell", "mount", "resize_fs", "sync", "env"];

#[derive(Serialize)]
struct AuthResponse {
    authenticated: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    capabilities: Vec<&'static str>,
}

impl AuthResponse {
    fn new(authenticated: bool) -> Self {
        Self {
            authenticated,
            capabilities: if authenticated {
                CAPABILITIES.to_vec()
            } else {
                Vec::new()
            },
        }
    }
}

#[derive(Deserialize)]
struct ExecuteRequest {
    /// Shell command line, run as `<shell> -c <command>`. Ignored when `argv` is set.
    #[serde(default)]
    command: String,
    /// Program and arguments to run directly, with no shell involved. Lets
    /// images without /bin/sh (distroless, scratch) run commands.
    #[serde(default)]
    argv: Option<Vec<String>>,
    /// Extra environment variables for the command. Applied before any
    /// user-specific variables (HOME, USER, LOGNAME), which take precedence.
    #[serde(default)]
    env: Option<std::collections::HashMap<String, String>>,
    #[serde(default = "default_timeout")]
    timeout: f64,
    cwd: Option<String>,
    /// When true, reject all other execute requests while this one is running.
    #[serde(default)]
    exclusive: bool,
    shell: Option<String>,
    stdin_id: Option<String>,
    /// Optional OS user to run the command as. When set, the command is
    /// executed with that user's uid/gid/groups and HOME, defaulting cwd to
    /// the user's home directory.
    #[serde(default)]
    user: Option<String>,
}

impl ExecuteRequest {
    fn into_stdin_execution(self) -> ExecutionRequest {
        ExecutionRequest {
            stdin_id: self.stdin_id.expect("stdin_id was checked"),
            command: self.command,
            argv: self.argv,
            env: self.env,
            shell: self.shell.unwrap_or_else(|| "/bin/sh".into()),
            cwd: self.cwd,
            user: self.user,
            timeout: self.timeout,
            exclusive: self.exclusive,
        }
    }
}

fn default_timeout() -> f64 {
    30.0
}

#[derive(Deserialize)]
struct UserRequest {
    name: String,
    /// On delete, also remove the user's home directory.
    #[serde(default)]
    remove_home: bool,
}

#[derive(Serialize)]
struct UserCreatedResponse {
    uid: u32,
    gid: u32,
    home: String,
}

#[derive(Serialize)]
struct ExecuteResponse {
    stdout: String,
    stderr: String,
    exit_code: i32,
}

#[derive(Serialize)]
struct PingResponse {
    pong: bool,
    pid: u32,
}

#[derive(Serialize)]
struct ErrorResponse {
    detail: String,
}

// ============================================================================
// Authentication
// ============================================================================

fn extract_bearer_token(headers: &axum::http::HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
}

fn verify_token(headers: &axum::http::HeaderMap, expected: &str) -> Result<(), (StatusCode, Json<ErrorResponse>)> {
    match extract_bearer_token(headers) {
        Some(token) if token == expected => Ok(()),
        _ => Err((
            StatusCode::UNAUTHORIZED,
            Json(ErrorResponse {
                detail: "Invalid token".to_string(),
            }),
        )),
    }
}

// ============================================================================
// Multi-user support
// ============================================================================
//
// Users are managed by editing the standard POSIX account files directly
// (/etc/passwd, /etc/group, /etc/shadow). This keeps the behaviour identical
// across every distro (Alpine, Ubuntu, ...) because those formats are
// standardised and every minimal guest defaults to the `files` nsswitch
// backend — no dependency on distro-specific `adduser`/`useradd` tools.

/// uid/gid range for quicksand-managed users.
const UID_MIN: u32 = 1000;
const UID_MAX: u32 = 60000;

/// Serializes account-file mutations so concurrent create/delete requests
/// (the agent multiplexes requests) can't produce a torn /etc/passwd write.
static USER_MGMT_LOCK: Mutex<()> = Mutex::new(());

#[derive(Clone, Debug, PartialEq, Eq)]
struct PwEntry {
    uid: u32,
    gid: u32,
    home: String,
    /// True when the account came from `/etc/passwd` (safe to pass to `initgroups`).
    from_passwd: bool,
    /// True when the caller explicitly specified a group (`user:group` / `uid:gid`).
    /// Per Docker/OCI semantics, an explicit group clears supplementary groups
    /// rather than loading `/etc/group` memberships via `initgroups`.
    explicit_group: bool,
}

/// Look up an existing user in /etc/passwd by name. Returns None if absent.
fn lookup_user(name: &str) -> Option<PwEntry> {
    let content = fs::read_to_string("/etc/passwd").ok()?;
    parse_passwd_by_name(&content, name)
}

fn parse_passwd_by_name(content: &str, name: &str) -> Option<PwEntry> {
    for line in content.lines() {
        let f: Vec<&str> = line.split(':').collect();
        if f.len() >= 7 && f[0] == name {
            return Some(PwEntry {
                uid: f[2].parse().ok()?,
                gid: f[3].parse().ok()?,
                home: f[5].to_string(),
                from_passwd: true,
                explicit_group: false,
            });
        }
    }
    None
}

fn parse_passwd_by_uid(content: &str, uid: u32) -> Option<(String, PwEntry)> {
    for line in content.lines() {
        let f: Vec<&str> = line.split(':').collect();
        if f.len() >= 7 && f[2].parse::<u32>().ok() == Some(uid) {
            return Some((
                f[0].to_string(),
                PwEntry {
                    uid,
                    gid: f[3].parse().ok()?,
                    home: f[5].to_string(),
                    from_passwd: true,
                    explicit_group: false,
                },
            ));
        }
    }
    None
}

fn parse_group_gid(content: &str, group: &str) -> Option<u32> {
    for line in content.lines() {
        let f: Vec<&str> = line.split(':').collect();
        if f.len() >= 3 && f[0] == group {
            return f[2].parse().ok();
        }
    }
    None
}

/// Validate a username to prevent injection into the colon/newline-delimited
/// account files. POSIX-portable subset: starts with [a-z_], then [a-z0-9_-].
fn valid_username(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name.bytes().enumerate().all(|(i, b)| match b {
            b'a'..=b'z' | b'_' => true,
            b'0'..=b'9' | b'-' if i > 0 => true,
            _ => false,
        })
}

/// Highest id in [UID_MIN, UID_MAX) across passwd+group, plus one.
fn next_free_id() -> u32 {
    let mut max = UID_MIN - 1;
    for (path, field) in [("/etc/passwd", 2usize), ("/etc/group", 2usize)] {
        if let Ok(content) = fs::read_to_string(path) {
            for line in content.lines() {
                let f: Vec<&str> = line.split(':').collect();
                if f.len() > field {
                    if let Ok(id) = f[field].parse::<u32>() {
                        if (UID_MIN..UID_MAX).contains(&id) && id > max {
                            max = id;
                        }
                    }
                }
            }
        }
    }
    max + 1
}

fn append_line(path: &str, line: &str) -> std::io::Result<()> {
    let mut f = fs::OpenOptions::new().append(true).create(true).open(path)?;
    f.write_all(line.as_bytes())?;
    f.write_all(b"\n")
}

fn remove_lines_for_user(path: &str, name: &str) -> std::io::Result<()> {
    let content = match fs::read_to_string(path) {
        Ok(c) => c,
        Err(_) => return Ok(()), // file may not exist (e.g. shadow); nothing to do
    };
    let prefix = format!("{}:", name);
    let mut out: String = content
        .lines()
        .filter(|l| !l.starts_with(&prefix))
        .collect::<Vec<_>>()
        .join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    fs::write(path, out)
}

/// SIGKILL every process owned by `uid` (each /proc/<pid> dir is owned by the
/// process's real uid).
fn kill_user_processes(uid: u32) {
    if let Ok(entries) = fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let fname = entry.file_name();
            let pid = match fname.to_string_lossy().parse::<i32>() {
                Ok(p) => p,
                Err(_) => continue,
            };
            if let Ok(meta) = fs::metadata(format!("/proc/{}", pid)) {
                if meta.uid() == uid {
                    unsafe {
                        libc::kill(pid, libc::SIGKILL);
                    }
                }
            }
        }
    }
}

/// Create a new user account (distro-agnostic, native file manipulation).
fn create_user(name: &str) -> Result<PwEntry, String> {
    let _guard = USER_MGMT_LOCK.lock().unwrap();

    if !valid_username(name) {
        return Err(format!("Invalid username: {}", name));
    }
    if lookup_user(name).is_some() {
        return Err(format!("User already exists: {}", name));
    }

    let id = next_free_id();
    if id >= UID_MAX {
        return Err("No free uid available".to_string());
    }
    let home = format!("/home/{}", name);

    // group: name:x:gid:
    append_line("/etc/group", &format!("{}:x:{}:", name, id))
        .map_err(|e| format!("write /etc/group: {}", e))?;
    // passwd: name:x:uid:gid:gecos:home:shell  (gecos empty; /bin/sh is universal)
    append_line(
        "/etc/passwd",
        &format!("{}:x:{}:{}::{}:/bin/sh", name, id, id, home),
    )
    .map_err(|e| format!("write /etc/passwd: {}", e))?;
    // shadow: locked password (`!`); we never password-auth, only setuid.
    let _ = append_line("/etc/shadow", &format!("{}:!::0:99999:7:::", name));

    fs::create_dir_all(&home).map_err(|e| format!("create {}: {}", home, e))?;
    let c_home = CString::new(home.as_str()).map_err(|e| e.to_string())?;
    unsafe {
        if libc::chown(c_home.as_ptr(), id as _, id as _) != 0 {
            return Err(format!("chown {}: {}", home, std::io::Error::last_os_error()));
        }
    }
    fs::set_permissions(&home, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod {}: {}", home, e))?;

    Ok(PwEntry {
        uid: id,
        gid: id,
        home,
        from_passwd: true,
        explicit_group: false,
    })
}

/// Delete a user: kill its processes, strip account-file entries, optionally
/// remove its home directory.
fn delete_user(name: &str, remove_home: bool) -> Result<(), String> {
    let _guard = USER_MGMT_LOCK.lock().unwrap();

    if !valid_username(name) {
        return Err(format!("Invalid username: {}", name));
    }
    let pw = lookup_user(name).ok_or_else(|| format!("No such user: {}", name))?;

    kill_user_processes(pw.uid);

    remove_lines_for_user("/etc/passwd", name).map_err(|e| format!("edit /etc/passwd: {}", e))?;
    remove_lines_for_user("/etc/group", name).map_err(|e| format!("edit /etc/group: {}", e))?;
    let _ = remove_lines_for_user("/etc/shadow", name);

    if remove_home {
        let _ = fs::remove_dir_all(&pw.home);
    }
    Ok(())
}

/// Resolve a user spec (`name`, `uid`, `name:group`, `uid:gid`) against
/// `/etc/passwd` and `/etc/group` contents.
fn resolve_user_spec(spec: &str, passwd: &str, group_file: &str) -> Result<(String, PwEntry), String> {
    let (user_part, group_part) = match spec.split_once(':') {
        Some((u, g)) => (u, Some(g)),
        None => (spec, None),
    };
    if user_part.is_empty() {
        return Err(format!("Invalid user specification: {}", spec));
    }

    // Numeric UIDs/GIDs take precedence over passwd/group name lookups so an
    // image with a numeric login or group name whose ID differs from its
    // spelling cannot override an explicitly requested UID or GID.
    let (name, mut pw) = if let Ok(uid) = user_part.parse::<u32>() {
        if let Some(found) = parse_passwd_by_uid(passwd, uid) {
            found
        } else {
            // Match Docker/runc semantics: a numeric UID without an /etc/passwd
            // entry runs with gid 0 and HOME=/ unless an explicit group is given.
            (
                uid.to_string(),
                PwEntry {
                    uid,
                    gid: 0,
                    home: "/".to_string(),
                    from_passwd: false,
                    explicit_group: false,
                },
            )
        }
    } else if let Some(pw) = parse_passwd_by_name(passwd, user_part) {
        (user_part.to_string(), pw)
    } else {
        return Err(format!("No such user: {}", user_part));
    };

    if let Some(g) = group_part {
        if g.is_empty() {
            return Err(format!("Invalid group specification: {}", spec));
        }
        let gid = if let Ok(gid) = g.parse::<u32>() {
            gid
        } else if let Some(gid) = parse_group_gid(group_file, g) {
            gid
        } else {
            return Err(format!("No such group: {}", g));
        };
        pw.gid = gid;
        pw.explicit_group = true;
    }

    Ok((name, pw))
}

/// Resolve an optional username or `uid[:gid]` spec into a `PwEntry`,
/// returning an error string if the user or group doesn't exist.
fn resolve_user(user: &Option<String>) -> Result<Option<(String, PwEntry)>, String> {
    match user {
        None => Ok(None),
        Some(u) => {
            let passwd = fs::read_to_string("/etc/passwd").unwrap_or_default();
            let group_file = fs::read_to_string("/etc/group").unwrap_or_default();
            resolve_user_spec(u, &passwd, &group_file).map(Some)
        }
    }
}

/// Configure std commands and tokio commands (via `as_std_mut`) identically:
/// explicit cwd overrides the user's home, and the child joins supplementary
/// groups before dropping gid and uid. For bare numeric UIDs absent from
/// `/etc/passwd`, or when an explicit group (`user:group` / `uid:gid`) is
/// supplied, supplementary groups are cleared instead of calling `initgroups`.
/// The privilege drop happens only in pre_exec, while the forked child is
/// still root.
fn configure_user(cmd: &mut Command, cwd: Option<&str>, user_pw: Option<&(String, PwEntry)>) {
    if let Some(cwd) = cwd {
        cmd.current_dir(cwd);
    } else if let Some((_, pw)) = user_pw {
        cmd.current_dir(&pw.home);
    }
    if let Some((name, pw)) = user_pw {
        let uid = pw.uid;
        let gid = pw.gid;
        let load_supplementary_groups = pw.from_passwd && !pw.explicit_group;
        let name_c = CString::new(name.as_str()).expect("validated username");
        cmd.env("HOME", &pw.home).env("USER", name).env("LOGNAME", name);
        unsafe {
            cmd.pre_exec(move || {
                // `as _` adapts to the target's libc types (e.g. initgroups'
                // basegroup is gid_t on Linux but c_int on macOS).
                if load_supplementary_groups {
                    if libc::initgroups(name_c.as_ptr(), gid as _) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                } else if libc::setgroups(0 as _, std::ptr::null()) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::setgid(gid as _) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::setuid(uid as _) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
}

/// Resolve what to spawn: an explicit `argv` (program plus arguments, no
/// shell) or `<shell> -c <command>` with `/bin/sh` as the default shell.
pub(crate) fn command_spec(
    argv: Option<&[String]>,
    shell: Option<&str>,
    command: &str,
) -> Result<(String, Vec<String>), String> {
    match argv {
        Some(argv) if !argv.is_empty() => Ok((argv[0].clone(), argv[1..].to_vec())),
        Some(_) => Err("argv must contain at least the program to run".into()),
        None => Ok((
            shell.unwrap_or("/bin/sh").to_string(),
            vec!["-c".to_string(), command.to_string()],
        )),
    }
}

/// Apply extra environment variables to a command. Called before
/// `configure_user` so the user's HOME/USER/LOGNAME win.
pub(crate) fn apply_env(cmd: &mut Command, env: Option<&std::collections::HashMap<String, String>>) {
    if let Some(env) = env {
        cmd.envs(env);
    }
}

/// Parse an optional `env` object out of a virtio-serial params object.
fn env_param(
    params: &serde_json::Value,
) -> Result<Option<std::collections::HashMap<String, String>>, String> {
    match params.get("env") {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(v) => serde_json::from_value(v.clone())
            .map(Some)
            .map_err(|e| format!("Invalid 'env': {e}")),
    }
}

/// Parse an optional `argv` array out of a virtio-serial params object.
fn argv_param(params: &serde_json::Value) -> Result<Option<Vec<String>>, String> {
    match params.get("argv") {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(v) => serde_json::from_value::<Vec<String>>(v.clone())
            .map(Some)
            .map_err(|e| format!("Invalid 'argv': {e}")),
    }
}

// ============================================================================
// Handlers
// ============================================================================

async fn authenticate(
    State(state): State<AppState>,
    Json(req): Json<AuthRequest>,
) -> impl IntoResponse {
    if req.token == *state.token {
        (StatusCode::OK, Json(AuthResponse::new(true)))
    } else {
        (StatusCode::UNAUTHORIZED, Json(AuthResponse::new(false)))
    }
}

async fn execute(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(req): Json<ExecuteRequest>,
) -> impl IntoResponse {
    if let Err(e) = verify_token(&headers, &state.token) {
        return e.into_response();
    }

    // Resolve the target user (if any) before touching the exclusive lock so a
    // bad username can't leave the lock claimed.
    let user_pw = match resolve_user(&req.user) {
        Ok(v) => v,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(ErrorResponse { detail: e })).into_response(),
    };
    let (program, args) = match command_spec(req.argv.as_deref(), req.shell.as_deref(), &req.command) {
        Ok(spec) => spec,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(ErrorResponse { detail: e })).into_response(),
    };

    let timeout_duration = match parse_timeout(req.timeout) {
        Ok(d) => d,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(ErrorResponse { detail: e })).into_response(),
    };

    // Reject if an exclusive command is already running.
    if state.exclusive_busy.load(Ordering::SeqCst) {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorResponse {
                detail: "Exclusive command in progress".to_string(),
            }),
        )
            .into_response();
    }

    // If this request is exclusive, atomically claim the lock.
    let _exclusive_guard = if req.exclusive {
        match ExclusiveGuard::try_acquire(&state.exclusive_busy) {
            Some(guard) => Some(guard),
            None => {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(ErrorResponse {
                        detail: "Exclusive command in progress".to_string(),
                    }),
                )
                    .into_response();
            }
        }
    } else {
        None
    };

    let cmd = build_async_command(
        &program,
        &args,
        req.cwd.as_deref(),
        req.env.as_ref(),
        user_pw.as_ref(),
    );
    let result = run_command(cmd, req.timeout, timeout_duration).await;

    let response = ExecuteResponse {
        stdout: result.stdout,
        stderr: result.stderr,
        exit_code: result.exit_code,
    };

    (StatusCode::OK, Json(response)).into_response()
}

async fn execute_stream(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(req): Json<ExecuteRequest>,
) -> impl IntoResponse {
    if let Err(e) = verify_token(&headers, &state.token) {
        return e.into_response();
    }

    if req.stdin_id.is_some() {
        let output = match state.stdin_executions.start(
            req.into_stdin_execution(),
            Arc::clone(&state.exclusive_busy),
        ) {
            Ok(output) => output,
            Err(error) => return stdin_request_error(error),
        };
        let stream = ReceiverStream::new(output).map(|event| {
            Ok::<_, Infallible>(
                Event::default().data(serde_json::to_string(&event).expect("serializable output")),
            )
        });
        return Sse::new(stream).into_response();
    }

    // Resolve the target user (if any) before touching the exclusive lock.
    let user_pw = match resolve_user(&req.user) {
        Ok(v) => v,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(ErrorResponse { detail: e })).into_response(),
    };
    let (program, args) = match command_spec(req.argv.as_deref(), req.shell.as_deref(), &req.command) {
        Ok(spec) => spec,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(ErrorResponse { detail: e })).into_response(),
    };

    let timeout_duration = match parse_timeout(req.timeout) {
        Ok(d) => d,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(ErrorResponse { detail: e })).into_response(),
    };

    // Reject if an exclusive command is already running.
    if state.exclusive_busy.load(Ordering::SeqCst) {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorResponse {
                detail: "Exclusive command in progress".to_string(),
            }),
        )
            .into_response();
    }

    // If this request is exclusive, atomically claim the lock.
    let exclusive_guard = if req.exclusive {
        match ExclusiveGuard::try_acquire(&state.exclusive_busy) {
            Some(guard) => Some(guard),
            None => {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(ErrorResponse {
                        detail: "Exclusive command in progress".to_string(),
                    }),
                )
                    .into_response();
            }
        }
    } else {
        None
    };

    let (tx, rx) = tokio::sync::mpsc::channel::<StreamEvent>(64);
    let timeout_secs = req.timeout;
    let cmd = build_async_command(
        &program,
        &args,
        req.cwd.as_deref(),
        req.env.as_ref(),
        user_pw.as_ref(),
    );

    tokio::spawn(async move {
        run_command_stream(cmd, timeout_secs, timeout_duration, tx, exclusive_guard).await;
    });

    let stream = ReceiverStream::new(rx).map(|event| {
        let data = match event {
            StreamEvent::Stdout(text) => serde_json::json!({"stream": "stdout", "data": text}),
            StreamEvent::Stderr(text) => serde_json::json!({"stream": "stderr", "data": text}),
            StreamEvent::Exit(exit_code) => {
                serde_json::json!({"stream": "exit", "exit_code": exit_code})
            }
        };
        Ok::<_, Infallible>(Event::default().data(data.to_string()))
    });
    Sse::new(stream).into_response()
}

fn stdin_request_error(error: RequestError) -> axum::response::Response {
    let status = match &error {
        RequestError::Invalid(_) => StatusCode::BAD_REQUEST,
        RequestError::Conflict(_) => StatusCode::CONFLICT,
        RequestError::ExclusiveBusy => StatusCode::SERVICE_UNAVAILABLE,
        RequestError::Io(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (
        status,
        Json(ErrorResponse {
            detail: error.to_string(),
        }),
    )
        .into_response()
}

async fn stdin(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(value): Json<serde_json::Value>,
) -> axum::response::Response {
    if let Err(error) = verify_token(&headers, &state.token) {
        return error.into_response();
    }
    let ack = match InputRequest::parse(value).and_then(|input| state.stdin_executions.submit(input)) {
        Ok(ack) => ack,
        Err(error) => return stdin_request_error(error),
    };
    match ack.wait().await {
        Ok(closed) => Json(serde_json::json!({"closed": closed})).into_response(),
        Err(error) => stdin_request_error(error),
    }
}

async fn cancel(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(value): Json<serde_json::Value>,
) -> axum::response::Response {
    if let Err(error) = verify_token(&headers, &state.token) {
        return error.into_response();
    }
    let stdin_id = match stdin_execution::parse_cancel(value) {
        Ok(stdin_id) => stdin_id,
        Err(error) => return stdin_request_error(error),
    };
    let cancelled = state.stdin_executions.cancel(&stdin_id).await;
    Json(serde_json::json!({"cancelled": cancelled})).into_response()
}

fn native_response(result: Result<serde_json::Value, String>) -> axum::response::Response {
    match result {
        Ok(value) => (StatusCode::OK, Json(value)).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(ErrorResponse { detail: e })).into_response(),
    }
}

async fn mount_handler(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(req): Json<native_ops::MountRequest>,
) -> axum::response::Response {
    if let Err(e) = verify_token(&headers, &state.token) {
        return e.into_response();
    }
    native_response(tokio::task::spawn_blocking(move || native_ops::mount(&req)).await.unwrap())
}

async fn unmount_handler(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(req): Json<native_ops::UnmountRequest>,
) -> axum::response::Response {
    if let Err(e) = verify_token(&headers, &state.token) {
        return e.into_response();
    }
    native_response(tokio::task::spawn_blocking(move || native_ops::unmount(&req)).await.unwrap())
}

async fn resize_fs_handler(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(req): Json<native_ops::ResizeRequest>,
) -> axum::response::Response {
    if let Err(e) = verify_token(&headers, &state.token) {
        return e.into_response();
    }
    native_response(tokio::task::spawn_blocking(move || native_ops::resize_fs(&req)).await.unwrap())
}

struct ExclusiveGuard(Arc<AtomicBool>);

impl ExclusiveGuard {
    fn try_acquire(flag: &Arc<AtomicBool>) -> Option<Self> {
        flag.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .ok()
            .map(|_| Self(Arc::clone(flag)))
    }
}

impl Drop for ExclusiveGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

async fn sync_handler(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
) -> axum::response::Response {
    if let Err(e) = verify_token(&headers, &state.token) {
        return e.into_response();
    }
    let Some(_guard) = ExclusiveGuard::try_acquire(&state.exclusive_busy) else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorResponse {
                detail: "Exclusive command in progress".to_string(),
            }),
        )
            .into_response();
    };
    native_response(Ok(tokio::task::spawn_blocking(native_ops::sync).await.unwrap()))
}

async fn fstrim_handler(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(req): Json<native_ops::FstrimRequest>,
) -> axum::response::Response {
    if let Err(e) = verify_token(&headers, &state.token) {
        return e.into_response();
    }
    let Some(_guard) = ExclusiveGuard::try_acquire(&state.exclusive_busy) else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorResponse {
                detail: "Exclusive command in progress".to_string(),
            }),
        )
            .into_response();
    };
    native_response(tokio::task::spawn_blocking(move || native_ops::fstrim(&req)).await.unwrap())
}

async fn ping(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
) -> impl IntoResponse {
    if let Err(e) = verify_token(&headers, &state.token) {
        return e.into_response();
    }

    (
        StatusCode::OK,
        Json(PingResponse {
            pong: true,
            pid: std::process::id(),
        }),
    )
        .into_response()
}

async fn create_user_handler(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(req): Json<UserRequest>,
) -> impl IntoResponse {
    if let Err(e) = verify_token(&headers, &state.token) {
        return e.into_response();
    }
    match create_user(&req.name) {
        Ok(pw) => (
            StatusCode::OK,
            Json(UserCreatedResponse {
                uid: pw.uid,
                gid: pw.gid,
                home: pw.home,
            }),
        )
            .into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(ErrorResponse { detail: e })).into_response(),
    }
}

async fn delete_user_handler(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(req): Json<UserRequest>,
) -> impl IntoResponse {
    if let Err(e) = verify_token(&headers, &state.token) {
        return e.into_response();
    }
    match delete_user(&req.name, req.remove_home) {
        Ok(()) => (StatusCode::OK, Json(serde_json::json!({"removed": true}))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(ErrorResponse { detail: e })).into_response(),
    }
}

// ============================================================================
// Shared command execution (used by both HTTP and virtio-serial transports)
// ============================================================================

struct ExecResult {
    stdout: String,
    stderr: String,
    exit_code: i32,
}

enum StreamEvent {
    Stdout(String),
    Stderr(String),
    Exit(i32),
}

pub(crate) fn exit_code_from_status(status: ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        code
    } else if let Some(sig) = status.signal() {
        128 + sig
    } else {
        -1
    }
}

fn parse_timeout(timeout_secs: f64) -> Result<Duration, String> {
    let duration = Duration::try_from_secs_f64(timeout_secs)
        .map_err(|_| "timeout must be finite and nonnegative".to_string())?;
    Instant::now()
        .checked_add(duration)
        .ok_or_else(|| "timeout is too large".to_string())?;
    Ok(duration)
}

fn kill_process_group(pgid: i32) {
    if pgid > 0 {
        unsafe {
            libc::kill(-pgid, libc::SIGKILL);
        }
    }
}

struct KillGroupOnDrop {
    pgid: Option<i32>,
}

impl KillGroupOnDrop {
    fn new(pgid: Option<i32>) -> Self {
        Self { pgid }
    }

    fn disarm(&mut self) {
        self.pgid = None;
    }

    fn kill_now(&mut self) {
        if let Some(pgid) = self.pgid.take() {
            kill_process_group(pgid);
        }
    }
}

impl Drop for KillGroupOnDrop {
    fn drop(&mut self) {
        self.kill_now();
    }
}

fn build_async_command(
    program: &str,
    args: &[String],
    cwd: Option<&str>,
    env: Option<&std::collections::HashMap<String, String>>,
    user_pw: Option<&(String, PwEntry)>,
) -> tokio::process::Command {
    let mut cmd = tokio::process::Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .kill_on_drop(true);
    apply_env(cmd.as_std_mut(), env);
    configure_user(cmd.as_std_mut(), cwd, user_pw);
    cmd
}

async fn run_command(
    mut cmd: tokio::process::Command,
    timeout_secs: f64,
    timeout_duration: Duration,
) -> ExecResult {
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return ExecResult {
                stdout: String::new(),
                stderr: e.to_string(),
                exit_code: -1,
            };
        }
    };

    let mut kill_guard = KillGroupOnDrop::new(child.id().map(|id| id as i32));
    let mut stdout_pipe = child.stdout.take().expect("stdout piped");
    let mut stderr_pipe = child.stderr.take().expect("stderr piped");

    let run = async {
        let mut stdout_buf = Vec::new();
        let mut stderr_buf = Vec::new();
        let (out_res, err_res) = tokio::join!(
            stdout_pipe.read_to_end(&mut stdout_buf),
            stderr_pipe.read_to_end(&mut stderr_buf),
        );
        out_res?;
        err_res?;
        let status = child.wait().await?;
        Ok::<_, std::io::Error>((stdout_buf, stderr_buf, status))
    };

    match timeout(timeout_duration, run).await {
        Ok(Ok((stdout_buf, stderr_buf, status))) => {
            kill_guard.disarm();
            ExecResult {
                stdout: String::from_utf8_lossy(&stdout_buf).to_string(),
                stderr: String::from_utf8_lossy(&stderr_buf).to_string(),
                exit_code: exit_code_from_status(status),
            }
        }
        Ok(Err(e)) => {
            kill_guard.kill_now();
            let _ = child.wait().await;
            ExecResult {
                stdout: String::new(),
                stderr: e.to_string(),
                exit_code: -1,
            }
        }
        Err(_) => {
            kill_guard.kill_now();
            let _ = child.wait().await;
            ExecResult {
                stdout: String::new(),
                stderr: format!("Command timed out after {} seconds", timeout_secs),
                exit_code: -1,
            }
        }
    }
}

async fn run_command_stream(
    mut cmd: tokio::process::Command,
    timeout_secs: f64,
    timeout_duration: Duration,
    tx: tokio::sync::mpsc::Sender<StreamEvent>,
    exclusive_guard: Option<ExclusiveGuard>,
) {
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            drop(exclusive_guard);
            let _ = tx.send(StreamEvent::Stderr(e.to_string())).await;
            let _ = tx.send(StreamEvent::Exit(-1)).await;
            return;
        }
    };

    let child_pid = child.id().expect("new child has no PID") as i32;
    let mut kill_guard = KillGroupOnDrop::new(Some(child_pid));
    let mut stdout_pipe = child.stdout.take().expect("stdout piped");
    let mut stderr_pipe = child.stderr.take().expect("stderr piped");
    let deadline = Instant::now() + timeout_duration;

    let mut stdout_buf = [0u8; 8192];
    let mut stderr_buf = [0u8; 8192];
    let mut stdout_decoder = Utf8Decoder::default();
    let mut stderr_decoder = Utf8Decoder::default();
    let mut stdout_done = false;
    let mut stderr_done = false;
    let mut stdout_capped = false;
    let mut stderr_capped = false;
    let mut child_exited = false;
    let mut exit_code: Option<i32> = None;
    let mut idle_drain_deadline: Option<Instant> = None;
    let mut post_exit_wait = Duration::ZERO;
    let mut post_exit_stdout_bytes: usize = 0;
    let mut post_exit_stderr_bytes: usize = 0;
    let mut post_exit_stdout_queued: usize = 0;
    let mut post_exit_stderr_queued: usize = 0;
    let mut post_exit_stdout_max: usize = stdin_execution::POST_EXIT_MAX_DRAIN_BYTES;
    let mut post_exit_stderr_max: usize = stdin_execution::POST_EXIT_MAX_DRAIN_BYTES;
    let exit_wait = stdin_execution::wait_exited_without_reap(child_pid);
    tokio::pin!(exit_wait);

    enum StreamOutcome {
        Completed,
        TimedOut,
        Disconnected,
    }

    async fn send_before_deadline(
        tx: &tokio::sync::mpsc::Sender<StreamEvent>,
        event: StreamEvent,
        deadline: Instant,
    ) -> Option<StreamOutcome> {
        tokio::select! {
            biased;
            _ = sleep_until(deadline) => Some(StreamOutcome::TimedOut),
            res = tx.send(event) => {
                if res.is_err() {
                    Some(StreamOutcome::Disconnected)
                } else {
                    None
                }
            }
        }
    }

    let outcome = loop {
        if tx.is_closed() {
            break StreamOutcome::Disconnected;
        }
        if Instant::now() >= deadline {
            break StreamOutcome::TimedOut;
        }

        let stdout_active = !stdout_done && !stdout_capped;
        let stderr_active = !stderr_done && !stderr_capped;

        if !stdout_active && !stderr_active {
            if child_exited {
                break StreamOutcome::Completed;
            }
            break tokio::select! {
                biased;
                _ = tx.closed() => StreamOutcome::Disconnected,
                _ = sleep_until(deadline) => StreamOutcome::TimedOut,
                status = child.wait() => {
                    kill_guard.disarm();
                    exit_code = Some(match status {
                        Ok(s) => exit_code_from_status(s),
                        Err(_) => -1,
                    });
                    StreamOutcome::Completed
                }
            };
        }

        let draining_queued = (stdout_active && post_exit_stdout_bytes < post_exit_stdout_queued)
            || (stderr_active && post_exit_stderr_bytes < post_exit_stderr_queued);

        if child_exited && !draining_queued && post_exit_wait >= stdin_execution::POST_EXIT_MAX_WAIT
        {
            if stdout_active {
                let tail = stdout_decoder.decode(&[], true);
                if !tail.is_empty() {
                    if let Some(early) =
                        send_before_deadline(&tx, StreamEvent::Stdout(tail), deadline).await
                    {
                        break early;
                    }
                }
            }
            if stderr_active {
                let tail = stderr_decoder.decode(&[], true);
                if !tail.is_empty() {
                    if let Some(early) =
                        send_before_deadline(&tx, StreamEvent::Stderr(tail), deadline).await
                    {
                        break early;
                    }
                }
            }
            break StreamOutcome::Completed;
        }

        let select_wait_start = if child_exited && !draining_queued {
            Some(Instant::now())
        } else {
            None
        };
        let effective_idle_deadline = if draining_queued {
            None
        } else {
            idle_drain_deadline.map(|d| {
                let max_at = Instant::now()
                    + stdin_execution::POST_EXIT_MAX_WAIT.saturating_sub(post_exit_wait);
                d.min(max_at)
            })
        };

        // Unbiased select ensures continuous stdout cannot starve stderr;
        // disconnect and deadline are also checked at the top of each iteration.
        tokio::select! {
            _ = tx.closed() => break StreamOutcome::Disconnected,
            _ = sleep_until(deadline) => break StreamOutcome::TimedOut,
            wait_res = &mut exit_wait, if !child_exited => {
                child_exited = true;
                if wait_res.is_err() {
                    // Fallback if waitid/SIGCHLD failed: disarm before reaping so
                    // later cleanup can never signal a reused PGID.
                    kill_guard.disarm();
                    exit_code = Some(match child.wait().await {
                        Ok(s) => exit_code_from_status(s),
                        Err(_) => -1,
                    });
                }
                let queued_stdout = if stdout_done {
                    0
                } else {
                    stdin_execution::pipe_queued_bytes(std::os::fd::AsRawFd::as_raw_fd(&stdout_pipe))
                };
                let queued_stderr = if stderr_done {
                    0
                } else {
                    stdin_execution::pipe_queued_bytes(std::os::fd::AsRawFd::as_raw_fd(&stderr_pipe))
                };
                post_exit_stdout_queued = queued_stdout;
                post_exit_stderr_queued = queued_stderr;
                post_exit_stdout_max =
                    queued_stdout.saturating_add(stdin_execution::POST_EXIT_MAX_DRAIN_BYTES);
                post_exit_stderr_max =
                    queued_stderr.saturating_add(stdin_execution::POST_EXIT_MAX_DRAIN_BYTES);
                // Keep the exited leader un-reaped until the stream completes so
                // timeout or disconnect during post-exit drain can still safely
                // kill the process group; on normal completion we disarm and reap.
                idle_drain_deadline = Some(Instant::now() + stdin_execution::POST_EXIT_DRAIN_GRACE);
            }
            _ = async { sleep_until(effective_idle_deadline.expect("idle drain deadline set")).await }, if effective_idle_deadline.is_some() => {
                if let Some(start) = select_wait_start {
                    post_exit_wait += start.elapsed();
                }
                // Drain any immediately-ready pipe bytes before completing so
                // scheduling jitter cannot drop buffered output on slow consumers.
                if stdout_active {
                    if let Ok(read_res) = tokio::time::timeout(Duration::ZERO, stdout_pipe.read(&mut stdout_buf)).await {
                        match read_res {
                            Ok(0) => {
                                let tail = stdout_decoder.decode(&[], true);
                                if !tail.is_empty() {
                                    if let Some(early) = send_before_deadline(&tx, StreamEvent::Stdout(tail), deadline).await {
                                        break early;
                                    }
                                }
                                stdout_done = true;
                            }
                            Ok(n) => {
                                post_exit_stdout_bytes += n;
                                let text = stdout_decoder.decode(&stdout_buf[..n], false);
                                if !text.is_empty() {
                                    if let Some(early) = send_before_deadline(&tx, StreamEvent::Stdout(text), deadline).await {
                                        break early;
                                    }
                                }
                                if post_exit_stdout_bytes >= post_exit_stdout_max {
                                    let tail = stdout_decoder.decode(&[], true);
                                    if !tail.is_empty() {
                                        if let Some(early) = send_before_deadline(&tx, StreamEvent::Stdout(tail), deadline).await {
                                            break early;
                                        }
                                    }
                                    stdout_capped = true;
                                } else {
                                    idle_drain_deadline = Some(Instant::now() + stdin_execution::POST_EXIT_DRAIN_GRACE);
                                }
                                continue;
                            }
                            Err(_) => stdout_done = true,
                        }
                    }
                }
                if stderr_active {
                    if let Ok(read_res) = tokio::time::timeout(Duration::ZERO, stderr_pipe.read(&mut stderr_buf)).await {
                        match read_res {
                            Ok(0) => {
                                let tail = stderr_decoder.decode(&[], true);
                                if !tail.is_empty() {
                                    if let Some(early) = send_before_deadline(&tx, StreamEvent::Stderr(tail), deadline).await {
                                        break early;
                                    }
                                }
                                stderr_done = true;
                            }
                            Ok(n) => {
                                post_exit_stderr_bytes += n;
                                let text = stderr_decoder.decode(&stderr_buf[..n], false);
                                if !text.is_empty() {
                                    if let Some(early) = send_before_deadline(&tx, StreamEvent::Stderr(text), deadline).await {
                                        break early;
                                    }
                                }
                                if post_exit_stderr_bytes >= post_exit_stderr_max {
                                    let tail = stderr_decoder.decode(&[], true);
                                    if !tail.is_empty() {
                                        if let Some(early) = send_before_deadline(&tx, StreamEvent::Stderr(tail), deadline).await {
                                            break early;
                                        }
                                    }
                                    stderr_capped = true;
                                } else {
                                    idle_drain_deadline = Some(Instant::now() + stdin_execution::POST_EXIT_DRAIN_GRACE);
                                }
                                continue;
                            }
                            Err(_) => stderr_done = true,
                        }
                    }
                }
                if !stdout_done && !stdout_capped {
                    let tail = stdout_decoder.decode(&[], true);
                    if !tail.is_empty() {
                        if let Some(early) = send_before_deadline(&tx, StreamEvent::Stdout(tail), deadline).await {
                            break early;
                        }
                    }
                }
                if !stderr_done && !stderr_capped {
                    let tail = stderr_decoder.decode(&[], true);
                    if !tail.is_empty() {
                        if let Some(early) = send_before_deadline(&tx, StreamEvent::Stderr(tail), deadline).await {
                            break early;
                        }
                    }
                }
                break StreamOutcome::Completed;
            }
            read_res = stdout_pipe.read(&mut stdout_buf), if stdout_active => {
                if let Some(start) = select_wait_start {
                    post_exit_wait += start.elapsed();
                }
                match read_res {
                    Ok(0) => {
                        let tail = stdout_decoder.decode(&[], true);
                        if !tail.is_empty() {
                            if let Some(early) = send_before_deadline(&tx, StreamEvent::Stdout(tail), deadline).await {
                                break early;
                            }
                        }
                        stdout_done = true;
                    }
                    Ok(n) => {
                        if child_exited {
                            post_exit_stdout_bytes += n;
                        }
                        let text = stdout_decoder.decode(&stdout_buf[..n], false);
                        if !text.is_empty() {
                            if let Some(early) = send_before_deadline(&tx, StreamEvent::Stdout(text), deadline).await {
                                break early;
                            }
                        }
                        if child_exited {
                            if post_exit_stdout_bytes >= post_exit_stdout_max {
                                let tail = stdout_decoder.decode(&[], true);
                                if !tail.is_empty() {
                                    if let Some(early) = send_before_deadline(&tx, StreamEvent::Stdout(tail), deadline).await {
                                        break early;
                                    }
                                }
                                stdout_capped = true;
                            } else {
                                idle_drain_deadline = Some(Instant::now() + stdin_execution::POST_EXIT_DRAIN_GRACE);
                            }
                        }
                    }
                    Err(_) => stdout_done = true,
                }
            }
            read_res = stderr_pipe.read(&mut stderr_buf), if stderr_active => {
                if let Some(start) = select_wait_start {
                    post_exit_wait += start.elapsed();
                }
                match read_res {
                    Ok(0) => {
                        let tail = stderr_decoder.decode(&[], true);
                        if !tail.is_empty() {
                            if let Some(early) = send_before_deadline(&tx, StreamEvent::Stderr(tail), deadline).await {
                                break early;
                            }
                        }
                        stderr_done = true;
                    }
                    Ok(n) => {
                        if child_exited {
                            post_exit_stderr_bytes += n;
                        }
                        let text = stderr_decoder.decode(&stderr_buf[..n], false);
                        if !text.is_empty() {
                            if let Some(early) = send_before_deadline(&tx, StreamEvent::Stderr(text), deadline).await {
                                break early;
                            }
                        }
                        if child_exited {
                            if post_exit_stderr_bytes >= post_exit_stderr_max {
                                let tail = stderr_decoder.decode(&[], true);
                                if !tail.is_empty() {
                                    if let Some(early) = send_before_deadline(&tx, StreamEvent::Stderr(tail), deadline).await {
                                        break early;
                                    }
                                }
                                stderr_capped = true;
                            } else {
                                idle_drain_deadline = Some(Instant::now() + stdin_execution::POST_EXIT_DRAIN_GRACE);
                            }
                        }
                    }
                    Err(_) => stderr_done = true,
                }
            }
        }
    };

    match outcome {
        StreamOutcome::Completed => {
            kill_guard.disarm();
            let final_exit_code = match exit_code {
                Some(code) => code,
                None => match child.wait().await {
                    Ok(s) => exit_code_from_status(s),
                    Err(_) => -1,
                },
            };
            drop(exclusive_guard);
            // Keep open pipes draining until EOF so background jobs that write
            // later (e.g. `python3 -m http.server &`) do not hit SIGPIPE/EPIPE.
            if !stdout_done {
                tokio::spawn(async move {
                    let _ = tokio::io::copy(&mut stdout_pipe, &mut tokio::io::sink()).await;
                });
            }
            if !stderr_done {
                tokio::spawn(async move {
                    let _ = tokio::io::copy(&mut stderr_pipe, &mut tokio::io::sink()).await;
                });
            }
            let _ = tx.send(StreamEvent::Exit(final_exit_code)).await;
        }
        StreamOutcome::TimedOut => {
            if exit_code.is_none() {
                kill_guard.kill_now();
                let _ = child.wait().await;
            }
            drop(exclusive_guard);
            let _ = tx
                .send(StreamEvent::Stderr(format!(
                    "Command timed out after {} seconds\n",
                    timeout_secs
                )))
                .await;
            let _ = tx.send(StreamEvent::Exit(-1)).await;
        }
        StreamOutcome::Disconnected => {
            if exit_code.is_none() {
                kill_guard.kill_now();
                let _ = child.wait().await;
            }
            drop(exclusive_guard);
        }
    }
}

// ============================================================================
// Virtio-serial transport (length-prefixed JSON frames)
// ============================================================================

const VIRTIO_SERIAL_PATH: &str = "/dev/virtio-ports/quicksand.agent.0";

/// Async duplex wrapper over the virtio-serial char device fd.
///
/// The port permits only a single open handle, and a buffered `tokio::fs::File`
/// reconciles its position by seeking whenever reads and writes interleave —
/// which fails on this non-seekable char device with ESPIPE the moment a
/// command response is written while the read loop is waiting for the next
/// frame. Driving the raw fd through `AsyncFd` sidesteps both problems: it is a
/// single fd used for both directions, and it issues plain `read(2)`/`write(2)`
/// syscalls (never `lseek`). `AsyncFd` tracks read- and write-readiness
/// independently, so the read loop and the writer task can make progress
/// concurrently on the one fd.
struct SerialChannel {
    fd: tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>,
}

impl SerialChannel {
    fn open(path: &str) -> std::io::Result<Self> {
        use std::os::fd::{FromRawFd, OwnedFd};

        let c_path = std::ffi::CString::new(path)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
        // O_RDWR: one handle for both directions. O_NONBLOCK: required for
        // AsyncFd readiness-driven I/O. O_CLOEXEC: never leak the management
        // channel into spawned guest commands.
        let raw = unsafe {
            libc::open(
                c_path.as_ptr(),
                libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if raw < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `raw` is a fresh, valid fd we just opened and now own.
        let owned = unsafe { OwnedFd::from_raw_fd(raw) };
        Ok(Self {
            fd: tokio::io::unix::AsyncFd::new(owned)?,
        })
    }

    /// Read exactly `buf.len()` bytes, waiting for readability as needed.
    async fn read_exact(&self, buf: &mut [u8]) -> std::io::Result<()> {
        use std::os::fd::AsRawFd;

        let mut filled = 0;
        while filled < buf.len() {
            let mut guard = self.fd.readable().await?;
            let raw = guard.get_ref().as_raw_fd();
            let dst = &mut buf[filled..];
            let ret = unsafe { libc::read(raw, dst.as_mut_ptr() as *mut libc::c_void, dst.len()) };
            if ret < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::WouldBlock {
                    guard.clear_ready();
                    continue;
                }
                return Err(err);
            }
            if ret == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "virtio-serial channel closed",
                ));
            }
            filled += ret as usize;
        }
        Ok(())
    }

    /// Write the whole buffer, waiting for writability as needed.
    async fn write_all(&self, buf: &[u8]) -> std::io::Result<()> {
        use std::os::fd::AsRawFd;

        let mut sent = 0;
        while sent < buf.len() {
            let mut guard = self.fd.writable().await?;
            let raw = guard.get_ref().as_raw_fd();
            let src = &buf[sent..];
            let ret = unsafe { libc::write(raw, src.as_ptr() as *const libc::c_void, src.len()) };
            if ret < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::WouldBlock {
                    guard.clear_ready();
                    continue;
                }
                return Err(err);
            }
            sent += ret as usize;
        }
        Ok(())
    }
}

/// Read one length-prefixed JSON frame from the serial channel.
async fn read_frame_serial(chan: &SerialChannel) -> std::io::Result<serde_json::Value> {
    let mut len_buf = [0u8; 4];
    chan.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > 64 * 1024 * 1024 {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "Frame too large"));
    }
    let mut buf = vec![0u8; len];
    chan.read_exact(&mut buf).await?;
    serde_json::from_slice(&buf).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

/// Write one length-prefixed JSON frame to the serial channel.
async fn write_frame_serial(chan: &SerialChannel, msg: &serde_json::Value) -> std::io::Result<()> {
    let payload = serde_json::to_vec(msg).unwrap();
    let len = (payload.len() as u32).to_be_bytes();
    chan.write_all(&len).await?;
    chan.write_all(&payload).await?;
    Ok(())
}

/// Sender used by request handlers to hand output frames to the writer task.
///
/// Command handlers run on their own spawned tasks so a long-running command
/// never blocks the read loop (previously each command was awaited inline, so
/// one slow command — e.g. `systemctl stop` under WHPX — stalled the reader and
/// any queued request until it finished, which could wedge the whole session).
/// Handlers never touch the device directly; they only produce frames. A single
/// dedicated writer task owns the write handle and drains this channel, so the
/// frames for different request ids never interleave on the wire.
type FrameSender = tokio::sync::mpsc::UnboundedSender<serde_json::Value>;

fn send_frame(tx: &FrameSender, msg: serde_json::Value) {
    // The only way this fails is if the writer task has exited (receiver
    // dropped), which means the session is already tearing down.
    let _ = tx.send(msg);
}

async fn handle_virtio_serial(token: String, exclusive_busy: Arc<AtomicBool>) {
    // One non-blocking fd drives both directions through `AsyncFd` (see
    // `SerialChannel`): the port allows only a single open handle, and a
    // buffered `tokio::fs::File` seeks on read/write interleave (ESPIPE on this
    // non-seekable char device).
    let chan = match SerialChannel::open(VIRTIO_SERIAL_PATH) {
        Ok(c) => Arc::new(c),
        Err(e) => {
            log(&format!("Failed to open {}: {}", VIRTIO_SERIAL_PATH, e));
            return;
        }
    };

    log(&format!("Virtio-serial channel open: {}", VIRTIO_SERIAL_PATH));

    serve_virtio_serial(chan, token, exclusive_busy, StdinExecutions::default()).await;
}

async fn serve_virtio_serial(
    chan: Arc<SerialChannel>,
    token: String,
    exclusive_busy: Arc<AtomicBool>,
    stdin_executions: StdinExecutions,
) {
    // Dedicated writer task: request handlers (including spawned command tasks)
    // send frames through output channels. One writer serialises whole frames,
    // preserving each stream's order without interleaving bytes from different
    // request ids. The reader loop below shares the same fd via
    // `AsyncFd`, which tracks read/write readiness independently.
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<serde_json::Value>();
    // Keep legacy output unchanged, but backpressure the new stdin executions.
    let (stream_tx, mut stream_rx) = tokio::sync::mpsc::channel::<serde_json::Value>(64);
    let writer_chan = Arc::clone(&chan);
    let mut legacy_stream_tasks = tokio::task::JoinSet::new();
    let writer_task = tokio::spawn(async move {
        loop {
            let msg = tokio::select! {
                Some(msg) = rx.recv() => msg,
                Some(msg) = stream_rx.recv() => msg,
                else => break,
            };
            if let Err(e) = write_frame_serial(&writer_chan, &msg).await {
                log(&format!("Write error: {}", e));
                break;
            }
        }
    });

    let mut authenticated = false;

    loop {
        let frame = tokio::select! {
            frame = read_frame_serial(&chan) => match frame {
                Ok(frame) => frame,
                Err(error) => {
                    log(&format!("Virtio-serial read error: {error}"));
                    break;
                }
            },
            _ = tx.closed() => {
                log("Virtio-serial writer disconnected");
                break;
            }
        };

        let id = frame.get("id").and_then(|v| v.as_u64()).unwrap_or(0);
        let method = frame.get("method").and_then(|v| v.as_str()).unwrap_or("");
        let params = frame.get("params").cloned().unwrap_or(serde_json::json!({}));

        match method {
            "authenticate" => {
                let req_token = params.get("token").and_then(|v| v.as_str()).unwrap_or("");
                authenticated = req_token == token;
                send_frame(&tx, serde_json::json!({"id": id, "result": AuthResponse::new(authenticated)}));
            }
            "ping" if authenticated => {
                send_frame(&tx, serde_json::json!({"id": id, "result": {"pong": true, "pid": std::process::id()}}));
            }
            "execute" if authenticated => {
                let command = params.get("command").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let timeout_secs = params.get("timeout").and_then(|v| v.as_f64()).unwrap_or(30.0);
                let cwd = params.get("cwd").and_then(|v| v.as_str()).map(|s| s.to_string());
                let user = params.get("user").and_then(|v| v.as_str()).map(|s| s.to_string());
                let is_exclusive = params.get("exclusive").and_then(|v| v.as_bool()).unwrap_or(false);
                let argv = match argv_param(&params) {
                    Ok(v) => v,
                    Err(e) => {
                        send_frame(&tx, serde_json::json!({"id": id, "error": {"message": e}}));
                        continue;
                    }
                };
                let shell = params.get("shell").and_then(|v| v.as_str()).map(|s| s.to_string());
                let env = match env_param(&params) {
                    Ok(v) => v,
                    Err(e) => {
                        send_frame(&tx, serde_json::json!({"id": id, "error": {"message": e}}));
                        continue;
                    }
                };

                let user_pw = match resolve_user(&user) {
                    Ok(v) => v,
                    Err(e) => {
                        send_frame(&tx, serde_json::json!({"id": id, "result": {"stdout": "", "stderr": e, "exit_code": -1}}));
                        continue;
                    }
                };
                let (program, args) = match command_spec(argv.as_deref(), shell.as_deref(), &command) {
                    Ok(spec) => spec,
                    Err(e) => {
                        send_frame(&tx, serde_json::json!({"id": id, "result": {"stdout": "", "stderr": e, "exit_code": -1}}));
                        continue;
                    }
                };
                let timeout_duration = match parse_timeout(timeout_secs) {
                    Ok(d) => d,
                    Err(e) => {
                        send_frame(&tx, serde_json::json!({"id": id, "error": {"message": e}}));
                        continue;
                    }
                };

                if exclusive_busy.load(Ordering::SeqCst) {
                    send_frame(&tx, serde_json::json!({"id": id, "error": {"message": "Exclusive command in progress"}}));
                    continue;
                }
                let exclusive_guard = if is_exclusive {
                    match ExclusiveGuard::try_acquire(&exclusive_busy) {
                        Some(guard) => Some(guard),
                        None => {
                            send_frame(&tx, serde_json::json!({"id": id, "error": {"message": "Exclusive command in progress"}}));
                            continue;
                        }
                    }
                } else {
                    None
                };

                let tx = tx.clone();
                let cmd = build_async_command(
                    &program,
                    &args,
                    cwd.as_deref(),
                    env.as_ref(),
                    user_pw.as_ref(),
                );
                tokio::spawn(async move {
                    let _guard = exclusive_guard;
                    let result = run_command(cmd, timeout_secs, timeout_duration).await;

                    send_frame(&tx, serde_json::json!({
                        "id": id,
                        "result": {
                            "stdout": result.stdout,
                            "stderr": result.stderr,
                            "exit_code": result.exit_code
                        }
                    }));
                });
            }
            "execute_stream" if authenticated => {
                if params.get("stdin_id").is_some_and(|value| !value.is_null()) {
                    let result = serde_json::from_value::<ExecuteRequest>(params)
                        .map_err(|error| RequestError::Invalid(format!("Invalid stdin execution request: {error}")))
                        .and_then(|request| {
                            stdin_executions.start(
                                request.into_stdin_execution(),
                                Arc::clone(&exclusive_busy),
                            )
                        });
                    match result {
                        Ok(mut output) => {
                            let tx = stream_tx.clone();
                            tokio::spawn(async move {
                                while let Some(event) = output.recv().await {
                                    let mut frame = serde_json::to_value(event).expect("serializable output");
                                    frame["id"] = serde_json::json!(id);
                                    if tx.send(frame).await.is_err() {
                                        break;
                                    }
                                }
                            });
                        }
                        Err(error) => {
                            send_frame(&tx, serde_json::json!({"id": id, "error": {"message": error.to_string()}}));
                            send_frame(&tx, serde_json::json!({"id": id, "stream": "exit", "exit_code": -1}));
                        }
                    }
                    continue;
                }

                let command = params.get("command").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let timeout_secs = params.get("timeout").and_then(|v| v.as_f64()).unwrap_or(30.0);
                let cwd = params.get("cwd").and_then(|v| v.as_str()).map(|s| s.to_string());
                let user = params.get("user").and_then(|v| v.as_str()).map(|s| s.to_string());
                let is_exclusive = params.get("exclusive").and_then(|v| v.as_bool()).unwrap_or(false);
                let argv = match argv_param(&params) {
                    Ok(v) => v,
                    Err(e) => {
                        send_frame(&tx, serde_json::json!({"id": id, "error": {"message": e}}));
                        send_frame(&tx, serde_json::json!({"id": id, "stream": "exit", "exit_code": -1}));
                        continue;
                    }
                };
                let shell = params.get("shell").and_then(|v| v.as_str()).map(|s| s.to_string());
                let env = match env_param(&params) {
                    Ok(v) => v,
                    Err(e) => {
                        send_frame(&tx, serde_json::json!({"id": id, "error": {"message": e}}));
                        send_frame(&tx, serde_json::json!({"id": id, "stream": "exit", "exit_code": -1}));
                        continue;
                    }
                };

                // Resolve the target user before claiming the exclusive lock.
                let user_pw = match resolve_user(&user) {
                    Ok(v) => v,
                    Err(e) => {
                        send_frame(&tx, serde_json::json!({"id": id, "stream": "stderr", "data": format!("{}\n", e)}));
                        send_frame(&tx, serde_json::json!({"id": id, "stream": "exit", "exit_code": -1}));
                        continue;
                    }
                };
                let (program, args) = match command_spec(argv.as_deref(), shell.as_deref(), &command) {
                    Ok(spec) => spec,
                    Err(e) => {
                        send_frame(&tx, serde_json::json!({"id": id, "stream": "stderr", "data": format!("{}\n", e)}));
                        send_frame(&tx, serde_json::json!({"id": id, "stream": "exit", "exit_code": -1}));
                        continue;
                    }
                };
                let timeout_duration = match parse_timeout(timeout_secs) {
                    Ok(d) => d,
                    Err(e) => {
                        send_frame(&tx, serde_json::json!({"id": id, "error": {"message": e}}));
                        send_frame(&tx, serde_json::json!({"id": id, "stream": "exit", "exit_code": -1}));
                        continue;
                    }
                };

                if exclusive_busy.load(Ordering::SeqCst) {
                    send_frame(&tx, serde_json::json!({"id": id, "error": {"message": "Exclusive command in progress"}}));
                    continue;
                }
                let exclusive_guard = if is_exclusive {
                    match ExclusiveGuard::try_acquire(&exclusive_busy) {
                        Some(guard) => Some(guard),
                        None => {
                            send_frame(&tx, serde_json::json!({"id": id, "error": {"message": "Exclusive command in progress"}}));
                            continue;
                        }
                    }
                } else {
                    None
                };

                let (event_tx, mut event_rx) = tokio::sync::mpsc::channel::<StreamEvent>(64);
                let out_tx = stream_tx.clone();
                let cmd = build_async_command(
                    &program,
                    &args,
                    cwd.as_deref(),
                    env.as_ref(),
                    user_pw.as_ref(),
                );
                while legacy_stream_tasks.try_join_next().is_some() {}
                legacy_stream_tasks.spawn(async move {
                    run_command_stream(cmd, timeout_secs, timeout_duration, event_tx, exclusive_guard)
                        .await;
                });
                tokio::spawn(async move {
                    loop {
                        let event = tokio::select! {
                            biased;
                            _ = out_tx.closed() => break,
                            event = event_rx.recv() => match event {
                                Some(event) => event,
                                None => break,
                            },
                        };
                        let frame = match event {
                            StreamEvent::Stdout(text) => {
                                serde_json::json!({"id": id, "stream": "stdout", "data": text})
                            }
                            StreamEvent::Stderr(text) => {
                                serde_json::json!({"id": id, "stream": "stderr", "data": text})
                            }
                            StreamEvent::Exit(exit_code) => {
                                serde_json::json!({"id": id, "stream": "exit", "exit_code": exit_code})
                            }
                        };
                        if out_tx.send(frame).await.is_err() {
                            break;
                        }
                    }
                });
            }
            "stdin" if authenticated => {
                match InputRequest::parse(params).and_then(|input| stdin_executions.submit(input)) {
                    Ok(ack) => {
                        let tx = tx.clone();
                        tokio::spawn(async move {
                            match ack.wait().await {
                                Ok(closed) => send_frame(&tx, serde_json::json!({"id": id, "result": {"closed": closed}})),
                                Err(error) => send_frame(&tx, serde_json::json!({"id": id, "error": {"message": error.to_string()}})),
                            }
                        });
                    }
                    Err(error) => send_frame(&tx, serde_json::json!({"id": id, "error": {"message": error.to_string()}})),
                }
            }
            "cancel" if authenticated => {
                match stdin_execution::parse_cancel(params) {
                    Ok(stdin_id) => {
                        let executions = stdin_executions.clone();
                        let tx = tx.clone();
                        tokio::spawn(async move {
                            let cancelled = executions.cancel(&stdin_id).await;
                            send_frame(&tx, serde_json::json!({"id": id, "result": {"cancelled": cancelled}}));
                        });
                    }
                    Err(error) => send_frame(&tx, serde_json::json!({"id": id, "error": {"message": error.to_string()}})),
                }
            }
            "create_user" if authenticated => {
                let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let resp = match create_user(name) {
                    Ok(pw) => serde_json::json!({"id": id, "result": {"uid": pw.uid, "gid": pw.gid, "home": pw.home}}),
                    Err(e) => serde_json::json!({"id": id, "error": {"message": e}}),
                };
                send_frame(&tx, resp);
            }
            "delete_user" if authenticated => {
                let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let remove_home = params.get("remove_home").and_then(|v| v.as_bool()).unwrap_or(false);
                let resp = match delete_user(name, remove_home) {
                    Ok(()) => serde_json::json!({"id": id, "result": {"removed": true}}),
                    Err(e) => serde_json::json!({"id": id, "error": {"message": e}}),
                };
                send_frame(&tx, resp);
            }
            "mount" | "unmount" | "resize_fs" | "sync" | "fstrim" if authenticated => {
                let guard = if matches!(method, "sync" | "fstrim") {
                    match ExclusiveGuard::try_acquire(&exclusive_busy) {
                        Some(g) => Some(g),
                        None => {
                            send_frame(
                                &tx,
                                serde_json::json!({
                                    "id": id,
                                    "error": {"message": "Another exclusive operation is in progress"}
                                }),
                            );
                            continue;
                        }
                    }
                } else {
                    None
                };
                let tx = tx.clone();
                let method = method.to_string();
                tokio::spawn(async move {
                    let _guard = guard;
                    let result = tokio::task::spawn_blocking(move || match method.as_str() {
                        "mount" => native_ops::parse(params).and_then(|r| native_ops::mount(&r)),
                        "unmount" => native_ops::parse(params).and_then(|r| native_ops::unmount(&r)),
                        "resize_fs" => native_ops::parse(params).and_then(|r| native_ops::resize_fs(&r)),
                        "fstrim" => native_ops::parse(params).and_then(|r| native_ops::fstrim(&r)),
                        _ => Ok(native_ops::sync()),
                    })
                    .await
                    .unwrap();
                    let frame = match result {
                        Ok(value) => serde_json::json!({"id": id, "result": value}),
                        Err(e) => serde_json::json!({"id": id, "error": {"message": e}}),
                    };
                    send_frame(&tx, frame);
                });
            }
            _ if !authenticated => {
                send_frame(&tx, serde_json::json!({"id": id, "error": {"message": "Not authenticated"}}));
            }
            _ => {
                send_frame(&tx, serde_json::json!({"id": id, "error": {"message": format!("Unknown method: {}", method)}}));
            }
        }
    }

    stdin_executions.cancel_all().await;
    // A disconnected peer may leave the device writer blocked on writability.
    // Do not wait for legacy command senders to close before ending transport I/O.
    writer_task.abort();
    if let Err(error) = writer_task.await {
        if !error.is_cancelled() {
            log(&format!("Virtio-serial writer task failed: {error}"));
        }
    }
    while legacy_stream_tasks.join_next().await.is_some() {}
}

// ============================================================================
// Main
// ============================================================================

fn http_router(state: AppState) -> Router {
    Router::new()
        .route("/authenticate", post(authenticate))
        .route("/execute", post(execute))
        .route("/execute_stream", post(execute_stream))
        .route("/stdin", post(stdin))
        .route("/cancel", post(cancel))
        .route("/create_user", post(create_user_handler))
        .route("/delete_user", post(delete_user_handler))
        .route("/mount", post(mount_handler))
        .route("/unmount", post(unmount_handler))
        .route("/resize_fs", post(resize_fs_handler))
        .route("/sync", post(sync_handler))
        .route("/fstrim", post(fstrim_handler))
        .route("/ping", get(ping))
        .with_state(state)
}

#[tokio::main]
async fn main() {
    log("Rust agent starting...");

    // Read config from kernel command line (injected by host via -append).
    let token = match get_param("quicksand_token") {
        Some(t) => t,
        None => {
            log("ERROR: No quicksand_token in /proc/cmdline");
            if let Ok(cmdline) = fs::read_to_string("/proc/cmdline") {
                log(&format!("cmdline: {}", cmdline.trim()));
            }
            std::process::exit(1);
        }
    };

    let exclusive_busy = Arc::new(AtomicBool::new(false));

    // Try virtio-serial first (no network dependency, faster boot).
    if std::path::Path::new(VIRTIO_SERIAL_PATH).exists() {
        log("Virtio-serial port detected, using serial transport");
        handle_virtio_serial(token, exclusive_busy).await;
        return;
    }

    // Fallback: HTTP server on TCP port
    let port: u16 = match get_param("quicksand_port") {
        Some(p) => match p.parse() {
            Ok(port) => port,
            Err(_) => {
                log(&format!("ERROR: Invalid quicksand_port: {}", p));
                std::process::exit(1);
            }
        },
        None => {
            log("ERROR: No quicksand_port in /proc/cmdline");
            std::process::exit(1);
        }
    };

    log(&format!("Token: {}... Port: {}", &token[..8.min(token.len())], port));

    let state = AppState {
        token: Arc::new(token),
        exclusive_busy,
        stdin_executions: StdinExecutions::default(),
    };

    let app = http_router(state);

    let addr = SocketAddr::from(([0, 0, 0, 0], port));
    log(&format!("Listening on {}", addr));

    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
    axum::serve(listener, app).await.unwrap();
}

#[cfg(test)]
mod transport_tests;
