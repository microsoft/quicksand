use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fmt, io,
    process::Stdio,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    process::{Child, ChildStdin, Command},
    sync::{mpsc, oneshot, watch},
    time::{sleep_until, Instant},
};

pub const MAX_STDIN_CHUNK: usize = 65_536;
const MAX_ENCODED_CHUNK: usize = MAX_STDIN_CHUNK.div_ceil(3) * 4;
const OUTPUT_CHUNK: usize = 8192;
pub(crate) const POST_EXIT_DRAIN_GRACE: Duration = Duration::from_millis(250);
pub(crate) const POST_EXIT_MAX_WAIT: Duration = Duration::from_millis(500);
pub(crate) const POST_EXIT_MAX_DRAIN_BYTES: usize = 256 * 1024;

pub(crate) fn pipe_queued_bytes(fd: std::os::fd::RawFd) -> usize {
    let mut queued: libc::c_int = 0;
    let rc = unsafe { libc::ioctl(fd, libc::FIONREAD, &mut queued) };
    if rc == 0 && queued > 0 {
        queued as usize
    } else {
        0
    }
}

#[derive(Debug)]
pub enum RequestError {
    Invalid(String),
    Conflict(&'static str),
    ExclusiveBusy,
    Io(String),
}

impl fmt::Display for RequestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(message) | Self::Io(message) => f.write_str(message),
            Self::Conflict(message) => f.write_str(message),
            Self::ExclusiveBusy => f.write_str("Exclusive command in progress"),
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(tag = "stream", rename_all = "lowercase")]
pub enum OutputEvent {
    Ready,
    Stdout { data: String },
    Stderr { data: String },
    Exit { exit_code: i32 },
}

pub struct ExecutionRequest {
    pub stdin_id: String,
    pub command: String,
    /// Program and arguments to run directly instead of `<shell> -c <command>`.
    pub argv: Option<Vec<String>>,
    pub env: Option<std::collections::HashMap<String, String>>,
    pub shell: String,
    pub cwd: Option<String>,
    pub user: Option<String>,
    pub timeout: f64,
    pub exclusive: bool,
}

impl ExecutionRequest {
    fn build_command(&self) -> Result<Command, RequestError> {
        let user_pw = crate::resolve_user(&self.user).map_err(RequestError::Invalid)?;
        let (program, args) =
            crate::command_spec(self.argv.as_deref(), Some(&self.shell), &self.command)
                .map_err(RequestError::Invalid)?;
        let mut command = Command::new(program);
        command
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0)
            .kill_on_drop(true);
        crate::apply_env(command.as_std_mut(), self.env.as_ref());
        crate::configure_user(command.as_std_mut(), self.cwd.as_deref(), user_pw.as_ref());
        Ok(command)
    }
}

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum StdinWireRequest {
    Data { stdin_id: String, data: String },
    Eof { stdin_id: String, eof: bool },
}

pub struct InputRequest {
    stdin_id: String,
    input: Input,
}

enum Input {
    Data(Vec<u8>),
    Eof,
}

fn validate_id(stdin_id: &str) -> Result<(), RequestError> {
    if stdin_id.len() != 32 || !stdin_id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(RequestError::Invalid(
            "stdin_id must be a 32-character UUID hex string".into(),
        ));
    }
    Ok(())
}

impl InputRequest {
    pub fn parse(value: serde_json::Value) -> Result<Self, RequestError> {
        let request = serde_json::from_value(value).map_err(|error| {
            RequestError::Invalid(format!(
                "Expected stdin_id and either base64 data or eof: true: {error}"
            ))
        })?;
        let (stdin_id, input) = match request {
            StdinWireRequest::Data { stdin_id, data } => {
                if data.len() > MAX_ENCODED_CHUNK {
                    return Err(RequestError::Invalid(
                        "stdin data exceeds the maximum decoded chunk size of 65536 bytes".into(),
                    ));
                }
                let bytes = STANDARD.decode(data).map_err(|error| {
                    RequestError::Invalid(format!("Invalid base64 stdin data: {error}"))
                })?;
                if bytes.len() > MAX_STDIN_CHUNK {
                    return Err(RequestError::Invalid(
                        "stdin data exceeds the maximum decoded chunk size of 65536 bytes".into(),
                    ));
                }
                (stdin_id, Input::Data(bytes))
            }
            StdinWireRequest::Eof { stdin_id, eof } => {
                if !eof {
                    return Err(RequestError::Invalid("eof must be true".into()));
                }
                (stdin_id, Input::Eof)
            }
        };
        validate_id(&stdin_id)?;
        Ok(Self { stdin_id, input })
    }
}

pub fn parse_cancel(value: serde_json::Value) -> Result<String, RequestError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct CancelRequest {
        stdin_id: String,
    }

    let request: CancelRequest = serde_json::from_value(value)
        .map_err(|error| RequestError::Invalid(format!("Invalid cancel request: {error}")))?;
    validate_id(&request.stdin_id)?;
    Ok(request.stdin_id)
}

struct InputWrite {
    input: Input,
    ack: oneshot::Sender<Result<bool, String>>,
}

pub struct InputAck {
    pending: Option<oneshot::Receiver<Result<bool, String>>>,
}

impl InputAck {
    pub async fn wait(self) -> Result<bool, RequestError> {
        match self.pending {
            Some(ack) => match ack.await {
                Ok(result) => result.map_err(RequestError::Io),
                // Dropping the writer closes its pipe and any outstanding ACKs.
                Err(_) => Ok(true),
            },
            None => Ok(true),
        }
    }
}

struct Control {
    input: mpsc::Sender<InputWrite>,
    input_closed: Arc<AtomicBool>,
    cancel: watch::Sender<bool>,
    done: watch::Receiver<bool>,
}

#[derive(Clone, Default)]
pub struct StdinExecutions {
    entries: Arc<Mutex<HashMap<String, Arc<Control>>>>,
}

impl StdinExecutions {
    pub fn start(
        &self,
        request: ExecutionRequest,
        exclusive_busy: Arc<AtomicBool>,
    ) -> Result<mpsc::Receiver<OutputEvent>, RequestError> {
        validate_id(&request.stdin_id)?;
        let duration = Duration::try_from_secs_f64(request.timeout)
            .map_err(|_| RequestError::Invalid("timeout must be finite and nonnegative".into()))?;
        let deadline = Instant::now()
            .checked_add(duration)
            .ok_or_else(|| RequestError::Invalid("timeout is too large".into()))?;
        // Resolve and configure the requested user before reserving an ID or
        // claiming exclusivity; an unknown user must never start a child.
        let command = request.build_command()?;

        let mut entries = self.entries.lock().expect("stdin registry poisoned");
        if entries.contains_key(&request.stdin_id) {
            return Err(RequestError::Conflict("stdin_id is already active"));
        }
        let exclusive = ExclusiveGuard::acquire(exclusive_busy, request.exclusive)?;
        let (input_tx, input_rx) = mpsc::channel(1);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let (done_tx, done_rx) = watch::channel(false);
        let control = Arc::new(Control {
            input: input_tx,
            input_closed: Arc::new(AtomicBool::new(false)),
            cancel: cancel_tx,
            done: done_rx,
        });
        // A following serial cancel frame must find the ID even before the
        // execution task runs or emits ready.
        entries.insert(request.stdin_id.clone(), Arc::clone(&control));
        let registration = Registration {
            executions: self.clone(),
            stdin_id: request.stdin_id.clone(),
            control,
            exclusive,
            done: done_tx,
        };
        drop(entries);

        let (output_tx, output_rx) = mpsc::channel(16);
        tokio::spawn(run(
            command,
            request.timeout,
            deadline,
            input_rx,
            cancel_rx,
            output_tx,
            registration,
        ));
        Ok(output_rx)
    }

    pub fn submit(&self, request: InputRequest) -> Result<InputAck, RequestError> {
        let control = self
            .entries
            .lock()
            .expect("stdin registry poisoned")
            .get(&request.stdin_id)
            .cloned();
        let Some(control) = control else {
            return Ok(InputAck { pending: None });
        };
        if control.input_closed.load(Ordering::SeqCst) || *control.cancel.borrow() {
            return Ok(InputAck { pending: None });
        }
        let (ack_tx, ack_rx) = oneshot::channel();
        // Never retain an unbounded number of chunks in pending HTTP/serial tasks.
        // There is one in-flight write and at most one queued request.
        match control.input.try_send(InputWrite {
            input: request.input,
            ack: ack_tx,
        }) {
            Ok(()) => Ok(InputAck {
                pending: Some(ack_rx),
            }),
            Err(mpsc::error::TrySendError::Closed(_)) => Ok(InputAck { pending: None }),
            Err(mpsc::error::TrySendError::Full(_)) => {
                Err(RequestError::Conflict("A stdin request is already pending"))
            }
        }
    }

    pub async fn cancel(&self, stdin_id: &str) -> bool {
        let control = self
            .entries
            .lock()
            .expect("stdin registry poisoned")
            .get(stdin_id)
            .cloned();
        let Some(control) = control else {
            return false;
        };
        // EOF/BrokenPipe can precede command completion; input_closed must not
        // disable cancellation of a command that is still processing.
        if *control.done.borrow() {
            return false;
        }
        let already_cancelled = control.cancel.send_replace(true);
        let mut done = control.done.clone();
        // The registration owns the sender, so closure also means it was dropped.
        let _ = done.wait_for(|done| *done).await;
        !already_cancelled
    }

    pub async fn cancel_all(&self) {
        let controls: Vec<_> = self
            .entries
            .lock()
            .expect("stdin registry poisoned")
            .values()
            .cloned()
            .collect();
        for control in &controls {
            control.cancel.send_replace(true);
        }
        for control in controls {
            let mut done = control.done.clone();
            let _ = done.wait_for(|done| *done).await;
        }
    }
}

struct ExclusiveGuard {
    busy: Arc<AtomicBool>,
}

impl ExclusiveGuard {
    fn acquire(busy: Arc<AtomicBool>, exclusive: bool) -> Result<Option<Self>, RequestError> {
        if busy.load(Ordering::SeqCst) {
            return Err(RequestError::ExclusiveBusy);
        }
        if exclusive {
            busy.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .map_err(|_| RequestError::ExclusiveBusy)?;
            Ok(Some(Self { busy }))
        } else {
            Ok(None)
        }
    }
}

impl Drop for ExclusiveGuard {
    fn drop(&mut self) {
        self.busy.store(false, Ordering::SeqCst);
    }
}

struct Registration {
    executions: StdinExecutions,
    stdin_id: String,
    control: Arc<Control>,
    exclusive: Option<ExclusiveGuard>,
    done: watch::Sender<bool>,
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.control.input_closed.store(true, Ordering::SeqCst);
        let mut entries = self
            .executions
            .entries
            .lock()
            .expect("stdin registry poisoned");
        if entries
            .get(&self.stdin_id)
            .is_some_and(|entry| Arc::ptr_eq(entry, &self.control))
        {
            entries.remove(&self.stdin_id);
        }
        drop(entries);
        self.exclusive.take();
        self.done.send_replace(true);
    }
}

fn wait_exited_without_reap(pid: i32, stop_wait: &AtomicBool) -> io::Result<()> {
    if stop_wait.load(Ordering::SeqCst) {
        return Ok(());
    }
    let mut siginfo: libc::siginfo_t = unsafe { std::mem::zeroed() };
    loop {
        if stop_wait.load(Ordering::SeqCst) {
            return Ok(());
        }
        let rc = unsafe {
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                &mut siginfo,
                libc::WEXITED | libc::WNOWAIT,
            )
        };
        if rc == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
}

#[cfg(target_os = "macos")]
fn is_unreaped_zombie(pid: i32) -> bool {
    let mut siginfo: libc::siginfo_t = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::waitid(
            libc::P_PID,
            pid as libc::id_t,
            &mut siginfo,
            libc::WEXITED | libc::WNOWAIT | libc::WNOHANG,
        )
    };
    rc == 0 && siginfo.si_pid == pid
}

struct ProcessGroup {
    child: Child,
    pgid: i32,
    armed: bool,
    reaped: bool,
    stop_wait: Arc<AtomicBool>,
    exit_watcher: Option<tokio::task::JoinHandle<io::Result<()>>>,
}

impl ProcessGroup {
    fn new(child: Child) -> Self {
        Self {
            pgid: child.id().expect("new child has no PID") as i32,
            child,
            armed: true,
            reaped: false,
            stop_wait: Arc::new(AtomicBool::new(false)),
            exit_watcher: None,
        }
    }

    fn start_exit_watcher(&mut self) {
        if self.exit_watcher.is_some() || self.reaped {
            return;
        }
        let pid = self.pgid;
        let stop_wait = Arc::clone(&self.stop_wait);
        self.exit_watcher = Some(tokio::task::spawn_blocking(move || {
            wait_exited_without_reap(pid, &stop_wait)
        }));
    }

    fn kill_group(&mut self) -> io::Result<()> {
        if self.armed {
            // Each stdin execution is a new process group, never the agent's group.
            let result = unsafe { libc::kill(-self.pgid, libc::SIGKILL) };
            if result < 0 {
                let error = io::Error::last_os_error();
                // On macOS (XNU), kill(-pgid, SIGKILL) returns EPERM when the only
                // remaining member of the group is the un-reaped zombie leader.
                #[cfg(target_os = "macos")]
                let macos_zombie_only_eperm =
                    error.raw_os_error() == Some(libc::EPERM) && is_unreaped_zombie(self.pgid);
                #[cfg(not(target_os = "macos"))]
                let macos_zombie_only_eperm = false;
                if error.raw_os_error() != Some(libc::ESRCH) && !macos_zombie_only_eperm {
                    return Err(error);
                }
            }
            self.armed = false;
        }
        Ok(())
    }

    async fn reap(&mut self) -> io::Result<std::process::ExitStatus> {
        let status = self.child.wait().await?;
        self.reaped = true;
        Ok(status)
    }

    async fn terminate_and_reap(&mut self) -> io::Result<()> {
        self.stop_wait.store(true, Ordering::SeqCst);
        let group_result = self.kill_group();
        if group_result.is_err() && !self.reaped {
            // Still ensure the direct child exits so waitid wakes up before reaping.
            let _ = self.child.start_kill();
        }
        // Wait for the non-reaping waitid thread to finish while the zombie still
        // pins self.pgid, before reaping the leader below.
        if let Some(handle) = self.exit_watcher.take() {
            let _ = handle.await;
        }
        if !self.reaped {
            self.child.wait().await?;
            self.reaped = true;
        }
        group_result
    }
}

impl Drop for ProcessGroup {
    fn drop(&mut self) {
        if let Err(error) = self.kill_group() {
            crate::log(&format!("Failed to kill stdin process group: {error}"));
        }
        // Child::kill_on_drop is a second guard; normal paths explicitly reap it.
    }
}

enum Outcome {
    Exit(i32),
    Failed(String),
    Disconnected,
}

async fn run(
    mut command: Command,
    timeout_seconds: f64,
    deadline: Instant,
    input: mpsc::Receiver<InputWrite>,
    mut cancel: watch::Receiver<bool>,
    output: mpsc::Sender<OutputEvent>,
    registration: Registration,
) {
    let outcome = {
        // On startup failure, drop any queued input ACKs before terminal output.
        let input_requests = input;
        if output.is_closed() {
            Outcome::Disconnected
        } else if *cancel.borrow() {
            Outcome::Failed("Command cancelled".into())
        } else {
            match command.spawn() {
                Err(error) => Outcome::Failed(format!("Failed to start command: {error}")),
                Ok(child) => {
                    let mut process = ProcessGroup::new(child);
                    let input_closed = Arc::clone(&registration.control.input_closed);
                    let result = tokio::select! {
                        biased;
                        _ = cancel.wait_for(|cancelled| *cancelled) => {
                            Outcome::Failed("Command cancelled".into())
                        }
                        _ = output.closed() => Outcome::Disconnected,
                        _ = sleep_until(deadline) => {
                            Outcome::Failed(format!("Command timed out after {} seconds", timeout_seconds))
                        }
                        result = drive(&mut process, input_requests, input_closed, &output) => {
                            match result {
                                Ok(code) => Outcome::Exit(code),
                                Err(error) => Outcome::Failed(error),
                            }
                        }
                    };
                    match process.terminate_and_reap().await {
                        Ok(()) => result,
                        Err(error) => {
                            Outcome::Failed(format!("Failed to terminate command: {error}"))
                        }
                    }
                }
            }
        }
    };

    // Reaping, closing stdin and releasing exclusivity must not depend on a slow
    // output consumer accepting the final events.
    drop(registration);
    let exit_code = match outcome {
        Outcome::Disconnected => return,
        Outcome::Exit(code) => code,
        Outcome::Failed(message) => {
            if output
                .send(OutputEvent::Stderr { data: message })
                .await
                .is_err()
            {
                return;
            }
            -1
        }
    };
    // The receiver disappearing here is an ordinary transport disconnection.
    let _ = output.send(OutputEvent::Exit { exit_code }).await;
}

async fn drive(
    process: &mut ProcessGroup,
    input: mpsc::Receiver<InputWrite>,
    input_closed: Arc<AtomicBool>,
    output: &mpsc::Sender<OutputEvent>,
) -> Result<i32, String> {
    let stdin = process.child.stdin.take().expect("stdin was piped");
    let stdout = process.child.stdout.take().expect("stdout was piped");
    let stderr = process.child.stderr.take().expect("stderr was piped");
    let stdout_fd = std::os::fd::AsRawFd::as_raw_fd(&stdout);
    let stderr_fd = std::os::fd::AsRawFd::as_raw_fd(&stderr);
    let mut writer = Some(Box::pin(write_input(
        stdin,
        input,
        Arc::clone(&input_closed),
    )));
    let (stdout_exited_tx, stdout_exited_rx) = watch::channel(None);
    let (stderr_exited_tx, stderr_exited_rx) = watch::channel(None);
    let stdout = read_output(stdout, false, output, stdout_exited_rx);
    let stderr = read_output(stderr, true, output, stderr_exited_rx);
    tokio::pin!(stdout, stderr);
    output
        .send(OutputEvent::Ready)
        .await
        .map_err(|_| "Output transport closed".to_string())?;

    let mut exit_code = None;
    let mut stdout_done = false;
    let mut stderr_done = false;
    process.start_exit_watcher();
    loop {
        if stdout_done && stderr_done {
            if let Some(code) = exit_code {
                return Ok(code);
            }
        }
        // These are independent futures: a blocked pipe write or output send
        // cannot keep the child wait (or the outer cancellation) from progressing.
        tokio::select! {
            wait_res = async {
                process
                    .exit_watcher
                    .as_mut()
                    .expect("exit watcher started")
                    .await
            }, if exit_code.is_none() => {
                process.exit_watcher.take();
                input_closed.store(true, Ordering::SeqCst);
                writer.take();
                match wait_res {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => return Err(format!("Failed to wait for command: {error}")),
                    Err(error) => return Err(format!("Failed to wait for command: {error}")),
                }
                // Signal the process group BEFORE reaping the zombie group leader so
                // the kernel cannot recycle the numeric PGID in between.
                process.kill_group().map_err(|error| format!("Failed to kill command descendants: {error}"))?;
                let status = process
                    .reap()
                    .await
                    .map_err(|error| format!("Failed to wait for command: {error}"))?;
                exit_code = Some(crate::exit_code_from_status(status));
                // Preserve every byte already queued in each pipe at exit (even on
                // enlarged Linux pipes) while still bounding new post-exit output.
                let stdout_queued = if stdout_done { 0 } else { pipe_queued_bytes(stdout_fd) };
                let stderr_queued = if stderr_done { 0 } else { pipe_queued_bytes(stderr_fd) };
                let _ = stdout_exited_tx.send(Some(stdout_queued));
                let _ = stderr_exited_tx.send(Some(stderr_queued));
            }
            result = async { writer.as_mut().expect("input writer exists").await }, if writer.is_some() => {
                writer.take();
                result?;
            }
            result = &mut stdout, if !stdout_done => {
                stdout_done = true;
                result?;
            }
            result = &mut stderr, if !stderr_done => {
                stderr_done = true;
                result?;
            }
        }
    }
}

struct InputClosed(Arc<AtomicBool>);

impl Drop for InputClosed {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

async fn write_input(
    mut stdin: ChildStdin,
    mut input: mpsc::Receiver<InputWrite>,
    closed: Arc<AtomicBool>,
) -> Result<(), String> {
    let _closed = InputClosed(closed);
    while let Some(request) = input.recv().await {
        match request.input {
            Input::Eof => {
                drop(stdin);
                // A lost ACK receiver means the host abandoned its control request.
                let _ = request.ack.send(Ok(true));
                return Ok(());
            }
            Input::Data(bytes) => match stdin.write_all(&bytes).await {
                Ok(()) => {
                    let _ = request.ack.send(Ok(false));
                }
                Err(error) if error.kind() == io::ErrorKind::BrokenPipe => {
                    let _ = request.ack.send(Ok(true));
                    return Ok(());
                }
                Err(error) => {
                    let message = format!("Failed to write stdin: {error}");
                    let _ = request.ack.send(Err(message.clone()));
                    return Err(message);
                }
            },
        }
    }
    Ok(())
}

#[derive(Default)]
pub(crate) struct Utf8Decoder {
    pending: Vec<u8>,
}

impl Utf8Decoder {
    pub(crate) fn decode(&mut self, bytes: &[u8], eof: bool) -> String {
        self.pending.extend_from_slice(bytes);
        let mut text = String::new();
        let mut consumed = 0;
        while consumed < self.pending.len() {
            match std::str::from_utf8(&self.pending[consumed..]) {
                Ok(valid) => {
                    text.push_str(valid);
                    consumed = self.pending.len();
                }
                Err(error) => {
                    let valid_end = consumed + error.valid_up_to();
                    text.push_str(
                        std::str::from_utf8(&self.pending[consumed..valid_end])
                            .expect("UTF-8 valid prefix"),
                    );
                    consumed = valid_end;
                    match error.error_len() {
                        Some(length) => {
                            text.push('\u{fffd}');
                            consumed += length;
                        }
                        None => {
                            if eof {
                                text.push('\u{fffd}');
                                consumed = self.pending.len();
                            }
                            break;
                        }
                    }
                }
            }
        }
        self.pending.drain(..consumed);
        text
    }
}

async fn read_output(
    mut reader: impl AsyncRead + Unpin,
    is_stderr: bool,
    output: &mpsc::Sender<OutputEvent>,
    mut exited: watch::Receiver<Option<usize>>,
) -> Result<(), String> {
    let mut buffer = [0; OUTPUT_CHUNK];
    let mut decoder = Utf8Decoder::default();
    let mut post_exit_wait = Duration::ZERO;
    let mut post_exit_bytes: usize = 0;
    loop {
        let queued = *exited.borrow_and_update();
        let length = if let Some(queued_at_exit) = queued {
            let max_bytes = queued_at_exit.saturating_add(POST_EXIT_MAX_DRAIN_BYTES);
            if post_exit_bytes >= max_bytes {
                0
            } else if post_exit_bytes < queued_at_exit {
                // Always finish draining bytes already queued in the kernel pipe
                // at exit before applying the post-exit time limit.
                let n = reader
                    .read(&mut buffer)
                    .await
                    .map_err(|error| format!("Failed to read command output: {error}"))?;
                post_exit_bytes += n;
                n
            } else if post_exit_wait >= POST_EXIT_MAX_WAIT {
                0
            } else {
                let wait_budget = POST_EXIT_DRAIN_GRACE
                    .min(POST_EXIT_MAX_WAIT.saturating_sub(post_exit_wait));
                let wait_start = Instant::now();
                // Only time out while waiting idly on the pipe after exit;
                // output.send().await below is never cut short for slow consumers.
                match tokio::time::timeout(wait_budget, reader.read(&mut buffer)).await {
                    Ok(result) => {
                        post_exit_wait += wait_start.elapsed();
                        let n = result
                            .map_err(|error| format!("Failed to read command output: {error}"))?;
                        post_exit_bytes += n;
                        n
                    }
                    Err(_) => 0,
                }
            }
        } else {
            // Biased toward the exit notification so bytes counted in the exit
            // FIONREAD snapshot are never consumed by the pre-exit read branch
            // without advancing post_exit_bytes.
            tokio::select! {
                biased;
                changed = exited.changed() => {
                    if changed.is_ok() && exited.borrow_and_update().is_some() {
                        continue;
                    }
                    0
                }
                result = reader.read(&mut buffer) => {
                    result.map_err(|error| format!("Failed to read command output: {error}"))?
                }
            }
        };
        let data = decoder.decode(&buffer[..length], length == 0);
        if !data.is_empty() {
            let event = if is_stderr {
                OutputEvent::Stderr { data }
            } else {
                OutputEvent::Stdout { data }
            };
            output
                .send(event)
                .await
                .map_err(|_| "Output transport closed".to_string())?;
        }
        if length == 0 {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests;
