use super::*;
use axum::{
    body::{to_bytes, Body, BodyDataStream},
    http::Request,
    response::Response,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use tokio::time::sleep;
use tower::ServiceExt;

const ID: &str = "0123456789abcdef0123456789abcdef";
const TOKEN: &str = "test-token";
const MISSING_USER: &str = "quicksand-no-such-stdin-user";

#[test]
fn resolve_user_spec_handles_names_numeric_uids_and_groups() {
    let passwd = "\
root:x:0:0:root:/root:/bin/sh
alice:x:1000:1000:Alice:/home/alice:/bin/sh
nonroot:x:65532:65532:nonroot:/home/nonroot:/sbin/nologin
";
    let group = "\
root:x:0:
alice:x:1000:
staff:x:50:
";

    // Named user
    let (name, pw) = resolve_user_spec("alice", passwd, group).unwrap();
    assert_eq!(name, "alice");
    assert_eq!(
        (pw.uid, pw.gid, pw.from_passwd, pw.explicit_group),
        (1000, 1000, true, false)
    );
    assert_eq!(pw.home, "/home/alice");

    // Numeric UID present in /etc/passwd inherits passwd metadata
    let (name, pw) = resolve_user_spec("65532", passwd, group).unwrap();
    assert_eq!(name, "nonroot");
    assert_eq!(
        (pw.uid, pw.gid, pw.from_passwd, pw.explicit_group),
        (65532, 65532, true, false)
    );
    assert_eq!(pw.home, "/home/nonroot");

    // Bare numeric UID absent from /etc/passwd (e.g. scratch/minimal container)
    // matches Docker/runc semantics: gid 0, HOME=/.
    let (name, pw) = resolve_user_spec("1234", passwd, group).unwrap();
    assert_eq!(name, "1234");
    assert_eq!(
        (pw.uid, pw.gid, pw.from_passwd, pw.explicit_group),
        (1234, 0, false, false)
    );
    assert_eq!(pw.home, "/");

    // Numeric uid:gid override clears supplementary groups (explicit_group=true)
    let (name, pw) = resolve_user_spec("65532:50", passwd, group).unwrap();
    assert_eq!(name, "nonroot");
    assert_eq!(
        (pw.uid, pw.gid, pw.from_passwd, pw.explicit_group),
        (65532, 50, true, true)
    );

    // Named user:group override clears supplementary groups (explicit_group=true)
    let (name, pw) = resolve_user_spec("alice:staff", passwd, group).unwrap();
    assert_eq!(name, "alice");
    assert_eq!(
        (pw.uid, pw.gid, pw.from_passwd, pw.explicit_group),
        (1000, 50, true, true)
    );

    // Numeric UID/GID takes precedence over numeric account/group names with different IDs
    let tricky_passwd = "1000:x:2000:2000:Fake:/home/fake:/bin/sh\nreal:x:1000:1000:Real:/home/real:/bin/sh\n";
    let tricky_group = "1000:x:3000:\n";
    let (name, pw) = resolve_user_spec("1000:1000", tricky_passwd, tricky_group).unwrap();
    assert_eq!(name, "real");
    assert_eq!((pw.uid, pw.gid, pw.explicit_group), (1000, 1000, true));
    assert_eq!(pw.home, "/home/real");

    // Unknown named user or group fails
    assert!(resolve_user_spec("nobody_here", passwd, group).is_err());
    assert!(resolve_user_spec("alice:nogroup", passwd, group).is_err());
    assert!(resolve_user_spec("", passwd, group).is_err());
}

#[test]
fn configure_user_clears_supplementary_groups_for_explicit_group() {
    // Only runnable when the test process has root privileges (e.g. in rust:alpine).
    if unsafe { libc::geteuid() } != 0 {
        return;
    }

    // Without an explicit group, `root` loads its supplementary groups from /etc/group.
    let root_only = resolve_user(&Some("root".to_string())).unwrap().unwrap();
    let mut cmd_default = Command::new("/bin/sh");
    cmd_default.args(["-c", "id -G"]);
    configure_user(&mut cmd_default, Some("/"), Some(&root_only));
    let out_default = cmd_default.output().unwrap();
    assert!(out_default.status.success());
    let default_groups: Vec<String> = String::from_utf8_lossy(&out_default.stdout)
        .split_whitespace()
        .map(|s| s.to_string())
        .collect();
    assert!(
        default_groups.len() > 1,
        "expected root to have supplementary groups, got {:?}",
        default_groups
    );

    // With an explicit group (`root:65534`), supplementary groups must be cleared.
    let explicit = resolve_user(&Some("root:65534".to_string())).unwrap().unwrap();
    let mut cmd_explicit = Command::new("/bin/sh");
    cmd_explicit.args(["-c", "id -G"]);
    configure_user(&mut cmd_explicit, Some("/"), Some(&explicit));
    let out_explicit = cmd_explicit.output().unwrap();
    assert!(out_explicit.status.success());
    let explicit_groups: Vec<String> = String::from_utf8_lossy(&out_explicit.stdout)
        .split_whitespace()
        .map(|s| s.to_string())
        .collect();
    assert_eq!(explicit_groups, vec!["65534".to_string()]);
}

#[test]
fn stdin_request_conversion_preserves_user_and_execution_options() {
    let request: ExecuteRequest = serde_json::from_value(json!({
        "stdin_id": ID,
        "command": "cat",
        "shell": "/bin/bash",
        "cwd": "src",
        "user": "quicksand-stream-user",
        "timeout": 12.5,
        "exclusive": true
    }))
    .unwrap();
    let execution = request.into_stdin_execution();
    assert_eq!(execution.stdin_id, ID);
    assert_eq!(execution.command, "cat");
    assert_eq!(execution.shell, "/bin/bash");
    assert_eq!(execution.cwd.as_deref(), Some("src"));
    assert_eq!(execution.user.as_deref(), Some("quicksand-stream-user"));
    assert_eq!(execution.timeout, 12.5);
    assert!(execution.exclusive);

    let request: ExecuteRequest =
        serde_json::from_value(json!({"stdin_id": ID, "command": "cat"})).unwrap();
    let execution = request.into_stdin_execution();
    assert_eq!(execution.shell, "/bin/sh");
    assert!(execution.cwd.is_none());
    assert!(execution.user.is_none());
    assert_eq!(execution.timeout, 30.0);
    assert!(!execution.exclusive);
}

fn state() -> AppState {
    AppState {
        token: Arc::new(TOKEN.into()),
        exclusive_busy: Arc::new(AtomicBool::new(false)),
        stdin_executions: StdinExecutions::default(),
    }
}

async fn post_json(app: &Router, path: &str, value: Value, authenticated: bool) -> Response {
    let mut request = Request::builder()
        .method("POST")
        .uri(path)
        .header(header::CONTENT_TYPE, "application/json");
    if authenticated {
        request = request.header(header::AUTHORIZATION, format!("Bearer {TOKEN}"));
    }
    app.clone()
        .oneshot(request.body(Body::from(value.to_string())).unwrap())
        .await
        .unwrap()
}

async fn response_json(response: Response) -> Value {
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

async fn sse_next(stream: &mut BodyDataStream) -> Value {
    let frame = timeout(Duration::from_secs(3), stream.next())
        .await
        .expect("SSE event timed out")
        .expect("SSE ended before exit")
        .unwrap();
    let frame = std::str::from_utf8(&frame).unwrap();
    serde_json::from_str(frame.trim().strip_prefix("data:").unwrap().trim_start()).unwrap()
}

async fn wait_until_idle(busy: &AtomicBool) {
    timeout(Duration::from_secs(3), async {
        while busy.load(Ordering::SeqCst) {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("exclusive state was not released");
}

struct CommandSideEffect {
    path: std::path::PathBuf,
}

impl CommandSideEffect {
    fn new(name: &str) -> Self {
        fs::create_dir_all("target").unwrap();
        let path = std::path::Path::new("target")
            .join(format!("auth-boundary-{name}-{}", std::process::id()));
        assert!(!path.exists(), "side-effect witness already exists");
        Self { path }
    }

    fn command(&self) -> String {
        format!(
            "printf started > '{}' && cat >/dev/null && printf done",
            self.path.display()
        )
    }
}

impl Drop for CommandSideEffect {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

#[tokio::test]
async fn http_capability_gating_and_control_authentication() {
    let app = http_router(state());
    let response = post_json(&app, "/authenticate", json!({"token": TOKEN}), false).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response_json(response).await,
        json!({"authenticated": true, "capabilities": ["stdin_streaming", "argv", "shell", "mount", "resize_fs", "sync", "env"]})
    );
    let response = post_json(&app, "/authenticate", json!({"token": "wrong"}), false).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        response_json(response).await,
        json!({"authenticated": false})
    );
    for (path, params) in [
        ("/stdin", json!({"stdin_id": ID, "data": ""})),
        ("/stdin", json!({"stdin_id": ID, "eof": true})),
        ("/cancel", json!({"stdin_id": ID})),
        ("/create_user", json!({"name": "invalid:name"})),
        ("/delete_user", json!({"name": "invalid:name"})),
    ] {
        let response = post_json(&app, path, params, false).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            response_json(response).await,
            json!({"detail": "Invalid token"})
        );
    }
}

#[tokio::test]
async fn http_stdin_execution_requires_authentication_before_start() {
    let state = state();
    let app = http_router(state.clone());
    let denied = CommandSideEffect::new("http-denied");
    let allowed = CommandSideEffect::new("http-allowed");
    let params = json!({
        "stdin_id": ID,
        "command": denied.command(),
        "exclusive": true
    });
    for authorization in [None, Some("Bearer wrong-token")] {
        let mut request = Request::builder()
            .method("POST")
            .uri("/execute_stream")
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(authorization) = authorization {
            request = request.header(header::AUTHORIZATION, authorization);
        }
        let response = app
            .clone()
            .oneshot(request.body(Body::from(params.to_string())).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
        assert!(!state.exclusive_busy.load(Ordering::SeqCst));
        state.stdin_executions.assert_no_registrations();
        assert!(!denied.path.exists());
        assert_eq!(
            response_json(response).await,
            json!({"detail": "Invalid token"})
        );
    }

    // Reuse the rejected ID and actually exchange stdin after authenticating.
    let response = post_json(
        &app,
        "/execute_stream",
        json!({"stdin_id": ID, "command": allowed.command(), "exclusive": true}),
        true,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(state.exclusive_busy.load(Ordering::SeqCst));
    let mut output = response.into_body().into_data_stream();
    assert_eq!(sse_next(&mut output).await, json!({"stream": "ready"}));
    let response = post_json(
        &app,
        "/stdin",
        json!({"stdin_id": ID, "data": STANDARD.encode(b"authenticated input")}),
        true,
    )
    .await;
    assert_eq!(response_json(response).await, json!({"closed": false}));
    let response = post_json(&app, "/stdin", json!({"stdin_id": ID, "eof": true}), true).await;
    assert_eq!(response_json(response).await, json!({"closed": true}));
    let mut stdout = String::new();
    loop {
        let event = sse_next(&mut output).await;
        match event["stream"].as_str().unwrap() {
            "stdout" => stdout.push_str(event["data"].as_str().unwrap()),
            "exit" => {
                assert_eq!(event["exit_code"], 0);
                break;
            }
            stream => panic!("unexpected stream {stream}: {event}"),
        }
    }
    assert_eq!(stdout, "done");
    assert_eq!(fs::read_to_string(&allowed.path).unwrap(), "started");
    assert!(!denied.path.exists());
    assert!(!state.exclusive_busy.load(Ordering::SeqCst));
    state.stdin_executions.assert_no_registrations();
}

#[tokio::test]
async fn http_account_management_routes_remain_available() {
    let app = http_router(state());
    // Invalid names exercise both handlers without touching any host accounts.
    for path in ["/create_user", "/delete_user"] {
        let response = post_json(&app, path, json!({"name": "invalid:name"}), true).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            response_json(response).await,
            json!({"detail": "Invalid username: invalid:name"})
        );
    }
}

#[tokio::test]
async fn http_unknown_users_are_rejected_before_exclusive_state_changes() {
    assert!(lookup_user(MISSING_USER).is_none());
    let state = state();
    let app = http_router(state.clone());
    for already_busy in [false, true] {
        state.exclusive_busy.store(already_busy, Ordering::SeqCst);
        for (path, piped) in [
            ("/execute", false),
            ("/execute_stream", false),
            ("/execute_stream", true),
        ] {
            let mut params = json!({
                "command": "printf should-not-run",
                "user": MISSING_USER,
                "exclusive": true
            });
            if piped {
                params["stdin_id"] = json!(ID);
            }
            let response = post_json(&app, path, params, true).await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            assert_eq!(
                response_json(response).await,
                json!({"detail": format!("No such user: {MISSING_USER}")})
            );
            assert_eq!(
                state.exclusive_busy.load(Ordering::SeqCst),
                already_busy
            );
            let response = post_json(&app, "/cancel", json!({"stdin_id": ID}), true).await;
            assert_eq!(response_json(response).await, json!({"cancelled": false}));
        }
    }
}

#[tokio::test]
async fn http_binary_input_eof_and_exclusive_controls() {
    let state = state();
    let app = http_router(state.clone());
    let response = post_json(
        &app,
        "/execute_stream",
        json!({"stdin_id": ID, "command": "od -An -v -tx1", "exclusive": true}),
        true,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()[header::CONTENT_TYPE],
        "text/event-stream"
    );
    let mut output = response.into_body().into_data_stream();
    assert_eq!(sse_next(&mut output).await, json!({"stream": "ready"}));
    let response = post_json(&app, "/execute", json!({"command": "printf wrong"}), true).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    for bytes in [&b"\0\xff"[..], &b"\x80\n\r"[..]] {
        let response = post_json(
            &app,
            "/stdin",
            json!({"stdin_id": ID, "data": STANDARD.encode(bytes)}),
            true,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response_json(response).await, json!({"closed": false}));
    }
    let response = post_json(&app, "/stdin", json!({"stdin_id": ID, "eof": true}), true).await;
    assert_eq!(response_json(response).await, json!({"closed": true}));
    let mut stdout = String::new();
    loop {
        let event = sse_next(&mut output).await;
        assert!(event.get("id").is_none());
        match event["stream"].as_str().unwrap() {
            "stdout" => stdout.push_str(event["data"].as_str().unwrap()),
            "exit" => {
                assert_eq!(event["exit_code"], 0);
                break;
            }
            stream => panic!("unexpected stream {stream}: {event}"),
        }
    }
    assert_eq!(
        stdout.split_whitespace().collect::<Vec<_>>(),
        ["00", "ff", "80", "0a", "0d"]
    );
    assert!(!state.exclusive_busy.load(Ordering::SeqCst));
    let response = post_json(&app, "/stdin", json!({"stdin_id": ID, "data": ""}), true).await;
    assert_eq!(response_json(response).await, json!({"closed": true}));
    let response = post_json(&app, "/cancel", json!({"stdin_id": ID}), true).await;
    assert_eq!(response_json(response).await, json!({"cancelled": false}));
}

#[tokio::test]
async fn http_validation_duplicate_ids_and_startup_errors_are_explicit() {
    let state = state();
    let app = http_router(state.clone());
    for params in [
        json!({"stdin_id": ID, "eof": false}),
        json!({"stdin_id": ID, "eof": true, "data": ""}),
        json!({"stdin_id": ID, "data": "!!!"}),
        json!({"stdin_id": ID, "data": STANDARD.encode(vec![0; 65537])}),
    ] {
        let response = post_json(&app, "/stdin", params, true).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(response_json(response).await["detail"].is_string());
    }
    for params in [
        json!({"stdin_id": "invalid", "command": "cat"}),
        json!({"stdin_id": ID, "command": "cat", "timeout": -1}),
    ] {
        let response = post_json(&app, "/execute_stream", params, true).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }
    let params = json!({"stdin_id": ID, "command": "cat", "exclusive": true});
    let response = post_json(&app, "/execute_stream", params.clone(), true).await;
    let mut output = response.into_body().into_data_stream();
    assert_eq!(sse_next(&mut output).await["stream"], "ready");
    let duplicate = post_json(&app, "/execute_stream", params, true).await;
    assert_eq!(duplicate.status(), StatusCode::CONFLICT);
    let response = post_json(&app, "/cancel", json!({"stdin_id": ID}), true).await;
    assert_eq!(response_json(response).await, json!({"cancelled": true}));
    assert!(!state.exclusive_busy.load(Ordering::SeqCst));
    assert_eq!(sse_next(&mut output).await["stream"], "stderr");
    assert_eq!(
        sse_next(&mut output).await,
        json!({"stream": "exit", "exit_code": -1})
    );
    let response = post_json(
        &app,
        "/execute_stream",
        json!({"stdin_id": ID, "command": "cat", "shell": "./quicksand-no-such-shell", "exclusive": true}),
        true,
    )
    .await;
    let mut output = response.into_body().into_data_stream();
    let error = sse_next(&mut output).await;
    assert_eq!(error["stream"], "stderr");
    assert!(error["data"]
        .as_str()
        .unwrap()
        .contains("Failed to start command"));
    assert_eq!(
        sse_next(&mut output).await,
        json!({"stream": "exit", "exit_code": -1})
    );
    assert!(!state.exclusive_busy.load(Ordering::SeqCst));
}

#[tokio::test]
async fn http_sse_disconnection_cancels_the_execution() {
    let state = state();
    let app = http_router(state.clone());
    let response = post_json(
        &app,
        "/execute_stream",
        json!({"stdin_id": ID, "command": "sleep 30", "exclusive": true}),
        true,
    )
    .await;
    let mut output = response.into_body().into_data_stream();
    assert_eq!(sse_next(&mut output).await["stream"], "ready");
    drop(output);
    wait_until_idle(&state.exclusive_busy).await;
    assert!(!state.stdin_executions.cancel(ID).await);
}

#[tokio::test]
async fn http_disconnection_before_ready_cancels_execution() {
    let state = state();
    let app = http_router(state.clone());
    let response = post_json(
        &app,
        "/execute_stream",
        json!({"stdin_id": ID, "command": "sleep 30", "exclusive": true}),
        true,
    )
    .await;
    assert!(state.exclusive_busy.load(Ordering::SeqCst));
    // Abandon the response without ever polling its SSE body.
    drop(response);
    wait_until_idle(&state.exclusive_busy).await;
    assert!(!state.stdin_executions.cancel(ID).await);
}

#[tokio::test]
async fn http_legacy_execution_shapes_and_raw_streaming() {
    let app = http_router(state());
    let response = post_json(&app, "/execute", json!({"command": "printf legacy"}), true).await;
    assert_eq!(
        response_json(response).await,
        json!({"stdout": "legacy", "stderr": "", "exit_code": 0})
    );
    let response = post_json(
        &app,
        "/execute_stream",
        json!({"command": "printf 'legacy\\rno-nl'"}),
        true,
    )
    .await;
    let mut output = response.into_body().into_data_stream();
    let mut stdout = String::new();
    let mut exit_code = None;
    while let Some(event) = timeout(Duration::from_secs(3), output.next()).await.unwrap() {
        let bytes = event.unwrap();
        let text = String::from_utf8(bytes.to_vec()).unwrap();
        for line in text.lines() {
            if let Some(payload) = line.strip_prefix("data: ") {
                let value: Value = serde_json::from_str(payload).unwrap();
                match value["stream"].as_str() {
                    Some("stdout") => stdout.push_str(value["data"].as_str().unwrap()),
                    Some("exit") => exit_code = value["exit_code"].as_i64(),
                    _ => {}
                }
            }
        }
    }
    assert_eq!(stdout, "legacy\rno-nl");
    assert_eq!(exit_code, Some(0));
}

struct SerialTest {
    peer: Arc<SerialChannel>,
    server: tokio::task::JoinHandle<()>,
    executions: StdinExecutions,
    busy: Arc<AtomicBool>,
}

impl SerialTest {
    fn new() -> Self {
        let (server, peer) = std::os::unix::net::UnixStream::pair().unwrap();
        server.set_nonblocking(true).unwrap();
        peer.set_nonblocking(true).unwrap();
        let channel = |socket: std::os::unix::net::UnixStream| {
            Arc::new(SerialChannel {
                fd: tokio::io::unix::AsyncFd::new(std::os::fd::OwnedFd::from(socket)).unwrap(),
            })
        };
        let executions = StdinExecutions::default();
        let busy = Arc::new(AtomicBool::new(false));
        let server = tokio::spawn(serve_virtio_serial(
            channel(server),
            TOKEN.into(),
            Arc::clone(&busy),
            executions.clone(),
        ));
        Self {
            peer: channel(peer),
            server,
            executions,
            busy,
        }
    }

    async fn send(&self, id: u64, method: &str, params: Value) {
        write_frame_serial(
            &self.peer,
            &json!({"id": id, "method": method, "params": params}),
        )
        .await
        .unwrap();
    }

    async fn recv(&self) -> Value {
        timeout(Duration::from_secs(3), read_frame_serial(&self.peer))
            .await
            .expect("serial response timed out")
            .unwrap()
    }

    async fn authenticate(&self) {
        self.send(1, "authenticate", json!({"token": TOKEN})).await;
        assert_eq!(
            self.recv().await,
            json!({"id": 1, "result": {"authenticated": true, "capabilities": ["stdin_streaming", "argv", "shell", "mount", "resize_fs", "sync", "env"]}})
        );
    }

    async fn disconnect(self) {
        drop(self.peer);
        timeout(Duration::from_secs(3), self.server)
            .await
            .expect("serial server did not shut down")
            .unwrap();
        assert!(!self.busy.load(Ordering::SeqCst));
        assert!(!self.executions.cancel(ID).await);
    }
}

#[tokio::test]
async fn serial_controls_require_authentication_and_legacy_execution_still_works() {
    let serial = SerialTest::new();
    for (id, method, params) in [
        (10, "stdin", json!({"stdin_id": ID, "data": ""})),
        (11, "cancel", json!({"stdin_id": ID})),
        (15, "create_user", json!({"name": "invalid:name"})),
        (16, "delete_user", json!({"name": "invalid:name"})),
    ] {
        serial.send(id, method, params).await;
        assert_eq!(
            serial.recv().await,
            json!({"id": id, "error": {"message": "Not authenticated"}})
        );
    }
    serial
        .send(12, "authenticate", json!({"token": "wrong"}))
        .await;
    assert_eq!(
        serial.recv().await,
        json!({"id": 12, "result": {"authenticated": false}})
    );
    serial.authenticate().await;
    serial
        .send(13, "execute", json!({"command": "printf legacy"}))
        .await;
    assert_eq!(
        serial.recv().await,
        json!({"id": 13, "result": {"stdout": "legacy", "stderr": "", "exit_code": 0}})
    );
    serial
        .send(14, "execute_stream", json!({"command": "printf 'legacy\\rno-nl'"}))
        .await;
    let mut stdout = String::new();
    let exit_code = loop {
        let frame = serial.recv().await;
        assert_eq!(frame["id"], 14);
        match frame["stream"].as_str() {
            Some("stdout") => stdout.push_str(frame["data"].as_str().unwrap()),
            Some("exit") => break frame["exit_code"].as_i64().unwrap(),
            other => panic!("unexpected frame: {other:?} ({frame})"),
        }
    };
    assert_eq!(stdout, "legacy\rno-nl");
    assert_eq!(exit_code, 0);
    serial.disconnect().await;
}

#[tokio::test]
async fn serial_stdin_execution_requires_authentication_before_start() {
    let serial = SerialTest::new();
    let denied = CommandSideEffect::new("serial-denied");
    let allowed = CommandSideEffect::new("serial-allowed");
    for (id, token) in [(2, None), (4, Some("wrong-token"))] {
        if let Some(token) = token {
            serial.send(3, "authenticate", json!({"token": token})).await;
            assert_eq!(
                serial.recv().await,
                json!({"id": 3, "result": {"authenticated": false}})
            );
        }
        serial
            .send(
                id,
                "execute_stream",
                json!({"stdin_id": ID, "command": denied.command(), "exclusive": true}),
            )
            .await;
        assert_eq!(
            serial.recv().await,
            json!({"id": id, "error": {"message": "Not authenticated"}})
        );
        assert!(!serial.busy.load(Ordering::SeqCst));
        serial.executions.assert_no_registrations();
        assert!(!denied.path.exists());
    }

    serial.authenticate().await;
    serial
        .send(
            5,
            "execute_stream",
            json!({"stdin_id": ID, "command": allowed.command(), "exclusive": true}),
        )
        .await;
    assert_eq!(serial.recv().await, json!({"id": 5, "stream": "ready"}));
    assert!(serial.busy.load(Ordering::SeqCst));
    serial
        .send(
            6,
            "stdin",
            json!({"stdin_id": ID, "data": STANDARD.encode(b"authenticated input")}),
        )
        .await;
    assert_eq!(
        serial.recv().await,
        json!({"id": 6, "result": {"closed": false}})
    );
    serial
        .send(7, "stdin", json!({"stdin_id": ID, "eof": true}))
        .await;
    let mut eof_ack = false;
    let mut exited = false;
    let mut stdout = String::new();
    while !eof_ack || !exited {
        let frame = serial.recv().await;
        if frame["id"] == 7 {
            assert_eq!(frame, json!({"id": 7, "result": {"closed": true}}));
            eof_ack = true;
        } else {
            assert_eq!(frame["id"], 5);
            match frame["stream"].as_str().unwrap() {
                "stdout" => stdout.push_str(frame["data"].as_str().unwrap()),
                "exit" => {
                    assert_eq!(frame["exit_code"], 0);
                    exited = true;
                }
                stream => panic!("unexpected stream {stream}: {frame}"),
            }
        }
    }
    assert_eq!(stdout, "done");
    assert_eq!(fs::read_to_string(&allowed.path).unwrap(), "started");
    assert!(!denied.path.exists());
    assert!(!serial.busy.load(Ordering::SeqCst));
    serial.executions.assert_no_registrations();
    serial.disconnect().await;
}

#[tokio::test]
async fn serial_account_management_methods_remain_available() {
    let serial = SerialTest::new();
    serial.authenticate().await;
    for (id, method) in [(2, "create_user"), (3, "delete_user")] {
        serial.send(id, method, json!({"name": "invalid:name"})).await;
        assert_eq!(
            serial.recv().await,
            json!({"id": id, "error": {"message": "Invalid username: invalid:name"}})
        );
    }
    serial.disconnect().await;
}

#[tokio::test]
async fn serial_unknown_users_are_rejected_before_exclusive_state_changes() {
    assert!(lookup_user(MISSING_USER).is_none());
    let serial = SerialTest::new();
    serial.authenticate().await;
    for already_busy in [false, true] {
        serial.busy.store(already_busy, Ordering::SeqCst);
        for (id, method, piped) in [
            (2, "execute", false),
            (3, "execute_stream", false),
            (4, "execute_stream", true),
        ] {
            let mut params = json!({
                "command": "printf should-not-run",
                "user": MISSING_USER,
                "exclusive": true
            });
            if piped {
                params["stdin_id"] = json!(ID);
            }
            serial.send(id, method, params).await;
            let message = format!("No such user: {MISSING_USER}");
            let expected = if method == "execute" {
                json!({"id": id, "result": {"stdout": "", "stderr": message, "exit_code": -1}})
            } else if piped {
                json!({"id": id, "error": {"message": message}})
            } else {
                json!({"id": id, "stream": "stderr", "data": format!("{message}\n")})
            };
            assert_eq!(serial.recv().await, expected);
            if method == "execute_stream" {
                assert_eq!(
                    serial.recv().await,
                    json!({"id": id, "stream": "exit", "exit_code": -1})
                );
            }
            assert_eq!(serial.busy.load(Ordering::SeqCst), already_busy);
            assert!(!serial.executions.cancel(ID).await);
        }
    }
    serial.busy.store(false, Ordering::SeqCst);
    serial.disconnect().await;
}

#[tokio::test]
async fn serial_ready_incremental_output_shell_and_control_ack_ids() {
    let serial = SerialTest::new();
    serial.authenticate().await;
    serial
        .send(
            2,
            "execute_stream",
            json!({
                "stdin_id": ID,
                "command": "test -n \"$BASH_VERSION\" || exit 42; printf 'prompt:'; IFS= read -r line; printf '<%s>' \"$line\"; printf err >&2",
                "shell": "/bin/bash",
                "exclusive": true
            }),
        )
        .await;
    assert_eq!(serial.recv().await, json!({"id": 2, "stream": "ready"}));
    assert_eq!(
        serial.recv().await,
        json!({"id": 2, "stream": "stdout", "data": "prompt:"})
    );
    serial
        .send(
            3,
            "stdin",
            json!({"stdin_id": ID, "data": STANDARD.encode(b"hello\n")}),
        )
        .await;
    let mut events = Vec::new();
    loop {
        let frame = serial.recv().await;
        if frame["id"] == 3 {
            assert_eq!(frame, json!({"id": 3, "result": {"closed": false}}));
            break;
        }
        events.push(frame);
    }
    serial
        .send(4, "stdin", json!({"stdin_id": ID, "eof": true}))
        .await;
    let mut eof_ack = false;
    while !eof_ack || !events.iter().any(|event| event["stream"] == "exit") {
        let frame = serial.recv().await;
        if frame["id"] == 4 {
            assert_eq!(frame, json!({"id": 4, "result": {"closed": true}}));
            eof_ack = true;
        } else {
            events.push(frame);
        }
    }
    let mut stdout = String::new();
    let mut stderr = String::new();
    for event in events {
        assert_eq!(event["id"], 2);
        match event["stream"].as_str().unwrap() {
            "stdout" => stdout.push_str(event["data"].as_str().unwrap()),
            "stderr" => stderr.push_str(event["data"].as_str().unwrap()),
            "exit" => assert_eq!(event["exit_code"], 0),
            stream => panic!("unexpected stream {stream}"),
        }
    }
    assert_eq!((stdout.as_str(), stderr.as_str()), ("<hello>", "err"));
    serial.disconnect().await;
}

#[tokio::test]
async fn serial_cancel_before_ready_observation_finds_registered_execution() {
    let serial = SerialTest::new();
    serial.authenticate().await;
    let mut frames = Vec::new();
    for frame in [
        json!({
            "id": 2,
            "method": "execute_stream",
            "params": {"stdin_id": ID, "command": "sleep 30", "exclusive": true}
        }),
        json!({"id": 3, "method": "cancel", "params": {"stdin_id": ID}}),
    ] {
        let payload = serde_json::to_vec(&frame).unwrap();
        frames.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        frames.extend_from_slice(&payload);
    }
    // Queue both frames in order, without waiting for or reading ready.
    serial.peer.write_all(&frames).await.unwrap();
    let mut cancelled = false;
    let mut exited = false;
    while !cancelled || !exited {
        let response = serial.recv().await;
        if response["id"] == 3 {
            assert_eq!(response, json!({"id": 3, "result": {"cancelled": true}}));
            cancelled = true;
        } else {
            assert_eq!(response["id"], 2);
            match response["stream"].as_str().unwrap() {
                "ready" => {}
                "stderr" => assert!(response["data"].as_str().unwrap().contains("cancelled")),
                "exit" => {
                    assert_eq!(response["exit_code"], -1);
                    exited = true;
                }
                stream => panic!("unexpected stream {stream}"),
            }
        }
    }
    assert!(!serial.busy.load(Ordering::SeqCst));
    serial
        .send(4, "stdin", json!({"stdin_id": ID, "eof": true}))
        .await;
    assert_eq!(
        serial.recv().await,
        json!({"id": 4, "result": {"closed": true}})
    );
    serial.disconnect().await;
}

#[tokio::test]
async fn serial_cancel_is_dispatched_while_a_pipe_write_is_blocked() {
    let serial = SerialTest::new();
    serial.authenticate().await;
    serial
        .send(
            2,
            "execute_stream",
            json!({"stdin_id": ID, "command": "sleep 30", "exclusive": true}),
        )
        .await;
    assert_eq!(serial.recv().await, json!({"id": 2, "stream": "ready"}));
    let mut blocked_id = None;
    let mut events = Vec::new();
    for id in 10..42 {
        serial
            .send(
                id,
                "stdin",
                json!({"stdin_id": ID, "data": STANDARD.encode(vec![0; 65536])}),
            )
            .await;
        let response = read_frame_serial(&serial.peer);
        tokio::pin!(response);
        match timeout(Duration::from_millis(50), &mut response).await {
            Ok(frame) => assert_eq!(
                frame.unwrap(),
                json!({"id": id, "result": {"closed": false}})
            ),
            Err(_) => {
                serial.send(100, "cancel", json!({"stdin_id": ID})).await;
                events.push(
                    timeout(Duration::from_secs(3), &mut response)
                        .await
                        .unwrap()
                        .unwrap(),
                );
                blocked_id = Some(id);
                break;
            }
        }
    }
    let blocked_id = blocked_id.expect("non-reading child did not backpressure stdin");
    while !events.iter().any(|event| event["id"] == 100)
        || !events.iter().any(|event| event["id"] == blocked_id)
        || !events.iter().any(|event| event["stream"] == "exit")
    {
        events.push(serial.recv().await);
    }
    assert!(events.contains(&json!({"id": 100, "result": {"cancelled": true}})));
    assert!(events.contains(&json!({"id": blocked_id, "result": {"closed": true}})));
    assert!(events.contains(&json!({"id": 2, "stream": "exit", "exit_code": -1})));
    assert!(!serial.busy.load(Ordering::SeqCst));
    serial.send(101, "ping", json!({})).await;
    let ping = serial.recv().await;
    assert_eq!(ping["id"], 101);
    assert_eq!(ping["result"]["pong"], true);
    serial.disconnect().await;
}

#[tokio::test]
async fn serial_rejects_malformed_argv_and_env_instead_of_running_empty_command() {
    let serial = SerialTest::new();
    serial.authenticate().await;

    serial
        .send(20, "execute", json!({"argv": [1, 2]}))
        .await;
    let resp = serial.recv().await;
    assert_eq!(resp["id"], 20);
    assert!(resp["error"]["message"].as_str().unwrap().contains("argv"));

    serial
        .send(21, "execute", json!({"command": "true", "env": "not-an-object"}))
        .await;
    let resp2 = serial.recv().await;
    assert_eq!(resp2["id"], 21);
    assert!(resp2["error"]["message"].as_str().unwrap().contains("env"));

    serial
        .send(22, "execute_stream", json!({"argv": [1, 2]}))
        .await;
    let err_frame = serial.recv().await;
    let exit_frame = serial.recv().await;
    assert_eq!(err_frame["id"], 22);
    assert!(err_frame["error"]["message"].as_str().unwrap().contains("argv"));
    assert_eq!(exit_frame["exit_code"], -1);

    serial.disconnect().await;
}

#[tokio::test]
async fn serial_validation_duplicate_ids_and_startup_errors_are_terminal() {
    let serial = SerialTest::new();
    serial.authenticate().await;
    for (id, method, params) in [
        (10, "stdin", json!({"stdin_id": ID, "eof": false})),
        (11, "cancel", json!({"stdin_id": ID, "data": ""})),
    ] {
        serial.send(id, method, params).await;
        let response = serial.recv().await;
        assert_eq!(response["id"], id);
        assert!(response["error"]["message"].is_string());
    }
    serial
        .send(
            20,
            "execute_stream",
            json!({"stdin_id": ID, "command": "cat >/dev/null"}),
        )
        .await;
    assert_eq!(serial.recv().await, json!({"id": 20, "stream": "ready"}));
    serial
        .send(
            21,
            "execute_stream",
            json!({"stdin_id": ID, "command": "printf wrong"}),
        )
        .await;
    assert_eq!(
        serial.recv().await,
        json!({"id": 21, "error": {"message": "stdin_id is already active"}})
    );
    assert_eq!(
        serial.recv().await,
        json!({"id": 21, "stream": "exit", "exit_code": -1})
    );
    serial
        .send(22, "stdin", json!({"stdin_id": ID, "eof": true}))
        .await;
    let mut completed = false;
    let mut acknowledged = false;
    while !completed || !acknowledged {
        let response = serial.recv().await;
        if response["id"] == 20 {
            assert_eq!(
                response,
                json!({"id": 20, "stream": "exit", "exit_code": 0})
            );
            completed = true;
        } else {
            assert_eq!(response, json!({"id": 22, "result": {"closed": true}}));
            acknowledged = true;
        }
    }
    serial
        .send(
            30,
            "execute_stream",
            json!({"stdin_id": ID, "command": "cat", "shell": "./quicksand-no-such-shell", "exclusive": true}),
        )
        .await;
    let error = serial.recv().await;
    assert_eq!(error["id"], 30);
    assert_eq!(error["stream"], "stderr");
    assert!(error["data"]
        .as_str()
        .unwrap()
        .contains("Failed to start command"));
    assert_eq!(
        serial.recv().await,
        json!({"id": 30, "stream": "exit", "exit_code": -1})
    );
    assert!(!serial.busy.load(Ordering::SeqCst));
    serial.disconnect().await;
}

#[tokio::test]
async fn serial_disconnect_cancels_active_stdin_executions() {
    let serial = SerialTest::new();
    serial.authenticate().await;
    serial
        .send(
            2,
            "execute_stream",
            json!({"stdin_id": ID, "command": "sleep 30", "exclusive": true}),
        )
        .await;
    assert_eq!(serial.recv().await, json!({"id": 2, "stream": "ready"}));
    assert!(serial.busy.load(Ordering::SeqCst));
    serial.disconnect().await;
}

#[tokio::test]
async fn serial_disconnect_cancels_silent_legacy_stream_execution() {
    let serial = SerialTest::new();
    let busy = Arc::clone(&serial.busy);
    serial.authenticate().await;
    serial
        .send(
            2,
            "execute_stream",
            json!({"command": "sleep 30", "exclusive": true}),
        )
        .await;
    let wait_busy = timeout(Duration::from_secs(2), async {
        while !busy.load(Ordering::SeqCst) {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(wait_busy.is_ok(), "legacy exclusive command did not acquire lock");

    serial.disconnect().await;

    let wait_released = timeout(Duration::from_secs(3), async {
        while busy.load(Ordering::SeqCst) {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(
        wait_released.is_ok(),
        "silent legacy execute_stream did not release exclusive lock on disconnect"
    );
}


#[tokio::test]
async fn http_argv_runs_without_a_shell_and_shell_field_is_honored() {
    let app = http_router(state());
    // Capabilities advertise the new behavior.
    let response = post_json(&app, "/authenticate", json!({"token": TOKEN}), false).await;
    let caps = response_json(response).await["capabilities"].clone();
    for cap in ["stdin_streaming", "argv", "shell", "mount", "resize_fs", "sync", "env"] {
        assert!(caps.as_array().unwrap().contains(&json!(cap)), "missing {cap}");
    }

    // argv: no shell expansion happens, the literal $x reaches printf.
    let response = post_json(
        &app,
        "/execute",
        json!({"argv": ["printf", "%s-%s", "a$x", "b"]}),
        true,
    )
    .await;
    assert_eq!(
        response_json(response).await,
        json!({"stdout": "a$x-b", "stderr": "", "exit_code": 0})
    );

    // An empty argv is rejected before anything runs.
    let response = post_json(&app, "/execute", json!({"argv": []}), true).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // A missing program reports a spawn failure, not a shell error.
    let response = post_json(
        &app,
        "/execute",
        json!({"argv": ["/nonexistent/program"]}),
        true,
    )
    .await;
    let body = response_json(response).await;
    assert_eq!(body["exit_code"], -1);
    assert!(body["stderr"].as_str().unwrap().contains("No such file"));

    // The shell field selects the interpreter for command strings.
    let response = post_json(
        &app,
        "/execute",
        json!({"command": "printf via-shell", "shell": "/bin/sh"}),
        true,
    )
    .await;
    assert_eq!(response_json(response).await["stdout"], "via-shell");

    // Streaming honors argv too.
    let response = post_json(
        &app,
        "/execute_stream",
        json!({"argv": ["printf", "streamed\\n"]}),
        true,
    )
    .await;
    let mut output = response.into_body().into_data_stream();
    assert_eq!(
        sse_next(&mut output).await,
        json!({"stream": "stdout", "data": "streamed\n"})
    );
    assert_eq!(
        sse_next(&mut output).await,
        json!({"stream": "exit", "exit_code": 0})
    );
}

#[tokio::test]
async fn http_native_ops_are_authenticated_and_report_errors() {
    let app = http_router(state());
    let response = post_json(&app, "/sync", json!({}), false).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    let response = post_json(&app, "/sync", json!({}), true).await;
    assert_eq!(response_json(response).await, json!({"synced": true}));

    // Unmounting a path that is not a mount point fails with a message, not a panic.
    let response = post_json(
        &app,
        "/unmount",
        json!({"target": "/definitely/not/mounted"}),
        true,
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(response_json(response).await["detail"].is_string());

    // Malformed requests are rejected by deserialization.
    let response = post_json(&app, "/mount", json!({"source": "x"}), true).await;
    assert_ne!(response.status(), StatusCode::OK);

    // Sync and fstrim return 503 + ErrorResponse { detail } while an exclusive command is active.
    let busy_state = state();
    busy_state.exclusive_busy.store(true, Ordering::SeqCst);
    let busy_app = http_router(busy_state);
    for path in ["/sync", "/fstrim"] {
        let response = post_json(&busy_app, path, json!({}), true).await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(response_json(response).await["detail"].is_string());
    }
}

#[tokio::test]
async fn serial_argv_execution_and_native_ops() {
    let serial = SerialTest::new();
    serial.authenticate().await;

    serial
        .send(30, "execute", json!({"argv": ["printf", "%s", "no-shell"]}))
        .await;
    assert_eq!(
        serial.recv().await,
        json!({"id": 30, "result": {"stdout": "no-shell", "stderr": "", "exit_code": 0}})
    );

    serial.send(31, "execute", json!({"argv": []})).await;
    let reply = serial.recv().await;
    assert_eq!(reply["id"], 31);
    assert_eq!(reply["result"]["exit_code"], -1);

    serial
        .send(32, "execute_stream", json!({"argv": ["printf", "line\\n"]}))
        .await;
    assert_eq!(
        serial.recv().await,
        json!({"id": 32, "stream": "stdout", "data": "line\n"})
    );
    assert_eq!(
        serial.recv().await,
        json!({"id": 32, "stream": "exit", "exit_code": 0})
    );

    serial.send(33, "sync", json!({})).await;
    assert_eq!(
        serial.recv().await,
        json!({"id": 33, "result": {"synced": true}})
    );

    serial
        .send(34, "unmount", json!({"target": "/definitely/not/mounted"}))
        .await;
    let reply = serial.recv().await;
    assert_eq!(reply["id"], 34);
    assert!(reply["error"]["message"].is_string());

    serial.disconnect().await;
}


#[tokio::test]
async fn http_and_serial_execute_apply_env() {
    let app = http_router(state());
    let response = post_json(
        &app,
        "/execute",
        json!({"command": "printf %s \"$QS_TEST_VAR\"", "env": {"QS_TEST_VAR": "from-env"}}),
        true,
    )
    .await;
    assert_eq!(response_json(response).await["stdout"], "from-env");

    // argv form sees it too, with no shell involved.
    let response = post_json(
        &app,
        "/execute",
        json!({"argv": ["/bin/sh", "-c", "printf %s \"$QS_TEST_VAR\""], "env": {"QS_TEST_VAR": "argv-env"}}),
        true,
    )
    .await;
    assert_eq!(response_json(response).await["stdout"], "argv-env");

    let serial = SerialTest::new();
    serial.authenticate().await;
    serial
        .send(40, "execute", json!({"command": "printf %s \"$QS_TEST_VAR\"", "env": {"QS_TEST_VAR": "serial-env"}}))
        .await;
    assert_eq!(
        serial.recv().await,
        json!({"id": 40, "result": {"stdout": "serial-env", "stderr": "", "exit_code": 0}})
    );
    serial.disconnect().await;
}

fn is_process_alive(pid: i32) -> bool {
    if unsafe { libc::kill(pid, 0) } < 0 {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) {
            if let Some((_, rest)) = stat.rsplit_once(')') {
                if let Some(state) = rest.trim_start().chars().next() {
                    return !matches!(state, 'Z' | 'X');
                }
            }
        } else {
            return false;
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        if let Ok(output) = std::process::Command::new("ps")
            .args(["-o", "stat=", "-p", &pid.to_string()])
            .output()
        {
            let state = String::from_utf8_lossy(&output.stdout);
            let trimmed = state.trim_start();
            if trimmed.is_empty() || trimmed.starts_with('Z') {
                return false;
            }
        }
    }
    true
}

async fn assert_process_exited(pid: i32, desc: &str) {
    let exited = timeout(Duration::from_secs(2), async {
        while is_process_alive(pid) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(exited.is_ok(), "{desc} (pid {pid})");
}

#[tokio::test]
async fn non_stdin_timeout_kills_process_group_and_releases_exclusivity() {
    let app_state = state();
    let app = http_router(app_state.clone());

    // /execute must enforce timeout asynchronously and kill the child's process group.
    let pid_file = CommandSideEffect::new("http-exec-timeout-pid");
    let pid_path = pid_file.path.display().to_string();
    let response = post_json(
        &app,
        "/execute",
        json!({
            "command": format!("sleep 30 & echo $! > \"{pid_path}\"; wait"),
            "timeout": 0.2,
            "exclusive": true
        }),
        true,
    )
    .await;
    let body = response_json(response).await;
    assert_eq!(body["exit_code"], -1);
    assert!(body["stderr"].as_str().unwrap().contains("timed out"));
    wait_until_idle(&app_state.exclusive_busy).await;
    let pid: i32 = std::fs::read_to_string(&pid_file.path)
        .expect("descendant pid file should exist")
        .trim()
        .parse()
        .expect("valid descendant pid");
    assert_process_exited(pid, "timed-out descendant should be killed").await;

    // /execute_stream must also kill the timed-out child process group.
    let stream_pid_file = CommandSideEffect::new("http-stream-timeout-pid");
    let stream_pid_path = stream_pid_file.path.display().to_string();
    let response = post_json(
        &app,
        "/execute_stream",
        json!({
            "command": format!("sleep 30 & echo $! > \"{stream_pid_path}\"; wait"),
            "timeout": 0.2,
            "exclusive": true
        }),
        true,
    )
    .await;
    let mut output = response.into_body().into_data_stream();
    let mut stderr = String::new();
    let mut exit_code = None;
    while let Some(chunk) = timeout(Duration::from_secs(3), output.next()).await.unwrap() {
        let text = String::from_utf8(chunk.unwrap().to_vec()).unwrap();
        for line in text.lines() {
            if let Some(payload) = line.strip_prefix("data: ") {
                let value: Value = serde_json::from_str(payload).unwrap();
                match value["stream"].as_str() {
                    Some("stderr") => stderr.push_str(value["data"].as_str().unwrap()),
                    Some("exit") => exit_code = value["exit_code"].as_i64(),
                    _ => {}
                }
            }
        }
    }
    assert_eq!(exit_code, Some(-1));
    assert!(stderr.contains("timed out"));
    wait_until_idle(&app_state.exclusive_busy).await;
    let pid: i32 = std::fs::read_to_string(&stream_pid_file.path)
        .expect("stream descendant pid file should exist")
        .trim()
        .parse()
        .expect("valid stream descendant pid");
    assert_process_exited(pid, "timed-out stream descendant should be killed").await;
}

#[tokio::test]
async fn signal_exit_codes_follow_posix_convention() {
    let app = http_router(state());
    let expected = 128 + libc::SIGKILL;

    let response = post_json(&app, "/execute", json!({"command": "kill -9 $$"}), true).await;
    assert_eq!(response_json(response).await["exit_code"], expected);

    let response = post_json(
        &app,
        "/execute_stream",
        json!({"command": "kill -9 $$"}),
        true,
    )
    .await;
    let mut output = response.into_body().into_data_stream();
    let mut exit_code = None;
    while let Some(chunk) = timeout(Duration::from_secs(3), output.next()).await.unwrap() {
        let text = String::from_utf8(chunk.unwrap().to_vec()).unwrap();
        for line in text.lines() {
            if let Some(payload) = line.strip_prefix("data: ") {
                let value: Value = serde_json::from_str(payload).unwrap();
                if value["stream"] == "exit" {
                    exit_code = value["exit_code"].as_i64();
                }
            }
        }
    }
    assert_eq!(exit_code, Some(i64::from(expected)));

    // Stdin execution path also reports 128 + signal.
    let response = post_json(
        &app,
        "/execute_stream",
        json!({"command": "kill -9 $$", "stdin_id": ID}),
        true,
    )
    .await;
    let mut output = response.into_body().into_data_stream();
    let mut stdin_exit = None;
    while let Some(chunk) = timeout(Duration::from_secs(3), output.next()).await.unwrap() {
        let text = String::from_utf8(chunk.unwrap().to_vec()).unwrap();
        for line in text.lines() {
            if let Some(payload) = line.strip_prefix("data: ") {
                let value: Value = serde_json::from_str(payload).unwrap();
                if value["stream"] == "exit" {
                    stdin_exit = value["exit_code"].as_i64();
                }
            }
        }
    }
    assert_eq!(stdin_exit, Some(i64::from(expected)));
}

#[tokio::test]
async fn non_stdin_endpoints_reject_invalid_timeouts() {
    for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -1.0, f64::MAX] {
        assert!(parse_timeout(bad).is_err(), "expected error for {bad}");
    }

    let app = http_router(state());
    for bad in [-1.0, 1e300] {
        for path in ["/execute", "/execute_stream"] {
            let response = post_json(
                &app,
                path,
                json!({"command": "echo hi", "timeout": bad}),
                true,
            )
            .await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{path} {bad}");
        }
    }

    let serial = SerialTest::new();
    serial.authenticate().await;
    serial
        .send(50, "execute", json!({"command": "echo hi", "timeout": -5.0}))
        .await;
    let reply = serial.recv().await;
    assert_eq!(reply["id"], 50);
    assert!(reply["error"]["message"].is_string());

    serial
        .send(
            51,
            "execute_stream",
            json!({"command": "echo hi", "timeout": -5.0}),
        )
        .await;
    let err = serial.recv().await;
    assert_eq!(err["id"], 51);
    assert!(err["error"]["message"].is_string());
    let exit = serial.recv().await;
    assert_eq!(exit, json!({"id": 51, "stream": "exit", "exit_code": -1}));
    serial.disconnect().await;
}

#[tokio::test]
async fn http_non_stdin_sse_disconnect_kills_child_and_releases_exclusivity() {
    let app_state = state();
    let app = http_router(app_state.clone());
    let pid_file = CommandSideEffect::new("http-stream-disconnect-pid");
    let pid_path = pid_file.path.display().to_string();

    let response = post_json(
        &app,
        "/execute_stream",
        json!({
            "command": format!("echo $$ > \"{pid_path}\"; printf ready; exec sleep 30"),
            "timeout": 10.0,
            "exclusive": true
        }),
        true,
    )
    .await;
    let mut output = response.into_body().into_data_stream();
    let first = sse_next(&mut output).await;
    assert_eq!(first, json!({"stream": "stdout", "data": "ready"}));
    drop(output);

    wait_until_idle(&app_state.exclusive_busy).await;
    let pid: i32 = std::fs::read_to_string(&pid_file.path)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert_process_exited(pid, "disconnected stream process should be killed").await;
}

#[tokio::test]
async fn http_non_stdin_backpressured_timeout_releases_exclusivity_before_drain() {
    let app_state = state();
    let app = http_router(app_state.clone());

    let response = post_json(
        &app,
        "/execute_stream",
        json!({
            "command": "yes 1234567890123456789012345678901234567890",
            "timeout": 0.25,
            "exclusive": true
        }),
        true,
    )
    .await;
    // Hold the response stream open without draining so the 64-item channel fills.
    let _undrained_body = response.into_body();
    wait_until_idle(&app_state.exclusive_busy).await;
}

#[tokio::test]
async fn http_non_stdin_stream_polls_stderr_without_stdout_starvation() {
    let app = http_router(state());
    let response = post_json(
        &app,
        "/execute_stream",
        json!({
            "command": "(yes out_line_0123456789 >&1) & p=$!; sleep 0.05; echo ERR_MARKER >&2; sleep 0.1; kill $p 2>/dev/null || true; wait $p 2>/dev/null || true",
            "timeout": 5.0
        }),
        true,
    )
    .await;
    let mut output = response.into_body().into_data_stream();
    let mut saw_stderr_before_exit = false;
    let mut saw_exit = false;
    while let Some(chunk) = timeout(Duration::from_secs(5), output.next())
        .await
        .expect("stream should finish without starving")
    {
        let text = String::from_utf8(chunk.unwrap().to_vec()).unwrap();
        for line in text.lines() {
            if let Some(payload) = line.strip_prefix("data: ") {
                let value: Value = serde_json::from_str(payload).unwrap();
                match value["stream"].as_str() {
                    Some("stderr") if value["data"].as_str().unwrap_or("").contains("ERR_MARKER") => {
                        saw_stderr_before_exit = true;
                    }
                    Some("exit") => saw_exit = true,
                    _ => {}
                }
            }
        }
    }
    assert!(saw_stderr_before_exit, "expected stderr marker while stdout was active");
    assert!(saw_exit, "expected exit event");
}

#[tokio::test]
async fn http_non_stdin_stream_returns_promptly_and_background_job_can_write_later() {
    let app = http_router(state());
    let marker = std::env::temp_dir().join(format!(
        "quicksand-bg-write-{}.done",
        std::process::id()
    ));
    let _ = fs::remove_file(&marker);
    let cmd = format!(
        "(sleep 0.6; echo late-out; echo late-err >&2; printf ok > '{}') & printf '%s' $!",
        marker.display()
    );
    let response = post_json(
        &app,
        "/execute_stream",
        json!({
            "command": cmd,
            "timeout": 10.0
        }),
        true,
    )
    .await;
    let mut output = response.into_body().into_data_stream();
    let mut stdout = String::new();
    let mut exit_code = None;
    while let Some(chunk) = timeout(Duration::from_secs(3), output.next())
        .await
        .expect("interactive background job should not strand stream")
    {
        let text = String::from_utf8(chunk.unwrap().to_vec()).unwrap();
        for line in text.lines() {
            if let Some(payload) = line.strip_prefix("data: ") {
                let value: Value = serde_json::from_str(payload).unwrap();
                match value["stream"].as_str() {
                    Some("stdout") => stdout.push_str(value["data"].as_str().unwrap()),
                    Some("exit") => exit_code = value["exit_code"].as_i64(),
                    _ => {}
                }
            }
        }
    }
    assert_eq!(exit_code, Some(0));
    let _pid: i32 = stdout.trim().parse().expect("background pid");
    // Background job writes to inherited stdout/stderr AFTER the stream completes
    // and must not be killed by SIGPIPE/EPIPE before writing the marker file.
    timeout(Duration::from_secs(3), async {
        while !marker.exists() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("background job should survive writing to stdout/stderr after prompt returns");
    assert_eq!(fs::read_to_string(&marker).unwrap(), "ok");
    let _ = fs::remove_file(&marker);
}

#[tokio::test]
async fn http_non_stdin_stream_returns_promptly_for_chatty_background_job() {
    let app = http_router(state());
    let response = post_json(
        &app,
        "/execute_stream",
        json!({
            "command": "(i=0; while [ $i -lt 40 ]; do echo tick; sleep 0.05; i=$((i+1)); done) & printf '%s\\n' $!",
            "timeout": 10.0
        }),
        true,
    )
    .await;
    let mut output = response.into_body().into_data_stream();
    let mut stdout = String::new();
    let mut exit_code = None;
    while let Some(chunk) = timeout(Duration::from_secs(3), output.next())
        .await
        .expect("chatty background job should not strand stream")
    {
        let text = String::from_utf8(chunk.unwrap().to_vec()).unwrap();
        for line in text.lines() {
            if let Some(payload) = line.strip_prefix("data: ") {
                let value: Value = serde_json::from_str(payload).unwrap();
                match value["stream"].as_str() {
                    Some("stdout") => stdout.push_str(value["data"].as_str().unwrap()),
                    Some("exit") => exit_code = value["exit_code"].as_i64(),
                    _ => {}
                }
            }
        }
    }
    assert_eq!(exit_code, Some(0));
    let pid: i32 = stdout
        .lines()
        .find_map(|line| line.trim().parse::<i32>().ok())
        .expect("background pid");
    // Give the background loop another tick to verify it keeps running without SIGPIPE.
    tokio::time::sleep(Duration::from_millis(120)).await;
    let alive = is_process_alive(pid);
    if alive {
        unsafe {
            libc::kill(pid, libc::SIGKILL);
        }
    }
    assert!(alive, "expected chatty background job pid {pid} to keep running");
}

#[tokio::test]
async fn http_non_stdin_stream_disconnect_during_post_exit_drain_kills_descendant() {
    let app = http_router(state());
    let response = post_json(
        &app,
        "/execute_stream",
        json!({
            "command": "(sleep 0.05; i=0; while [ $i -lt 60 ]; do echo tick; sleep 0.05; i=$((i+1)); done) & printf '%s\\n' $!; exit 0",
            "timeout": 10.0
        }),
        true,
    )
    .await;
    let mut output = response.into_body().into_data_stream();
    let mut stdout = String::new();
    let mut bg_pid: Option<i32> = None;
    let mut saw_tick = false;
    while let Some(chunk) = timeout(Duration::from_secs(3), output.next())
        .await
        .expect("stream should emit background pid and tick")
    {
        let text = String::from_utf8(chunk.unwrap().to_vec()).unwrap();
        for line in text.lines() {
            if let Some(payload) = line.strip_prefix("data: ") {
                let value: Value = serde_json::from_str(payload).unwrap();
                if value["stream"].as_str() == Some("stdout") {
                    stdout.push_str(value["data"].as_str().unwrap());
                }
            }
        }
        if bg_pid.is_none() {
            bg_pid = stdout
                .lines()
                .find_map(|line| line.trim().parse::<i32>().ok());
        }
        if stdout.contains("tick") {
            saw_tick = true;
        }
        if bg_pid.is_some() && saw_tick {
            break;
        }
    }
    let pid = bg_pid.expect("background pid");
    assert!(saw_tick, "expected post-exit tick before disconnect");

    // Disconnect while draining post-exit output: descendants must be killed.
    drop(output);
    assert_process_exited(
        pid,
        "expected background descendant to be killed on disconnect during post-exit drain",
    )
    .await;
}
