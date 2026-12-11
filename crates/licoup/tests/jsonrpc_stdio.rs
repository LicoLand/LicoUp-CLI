//! Desktop contract through the shipped executable, not a dispatcher mock.
use rusqlite::Connection;
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    path::PathBuf,
    process::{Child, ChildStdin, Command, Stdio},
    sync::mpsc,
    time::Duration,
};

struct Home(PathBuf);

impl Home {
    fn new() -> Self {
        let home = std::env::temp_dir().join(format!("licoup-test-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&home).unwrap();
        Self(home)
    }
    fn command(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_licoup"));
        cmd.env("HOME", &self.0)
            .env("USERPROFILE", &self.0)
            .env("LICOUP_HOME", self.0.join("selected"))
            .env("LICOUP_PORTABLE_DIR", self.0.join("unused"))
            .env_remove("LICOUP_CLIENT_PID")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        cmd
    }
    fn cli(&self, args: &[&str], input: Option<&Value>) -> Value {
        let mut child = self.command().args(args).spawn().unwrap();
        if let Some(value) = input {
            writeln!(child.stdin.take().unwrap(), "{value}").unwrap();
        }
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "CLI failed for {args:?}");
        serde_json::from_slice(&output.stdout).unwrap()
    }
}
impl Drop for Home {
    fn drop(&mut self) {
        let _ = self
            .command()
            .args(["rpc", "conversation-host", "--stop"])
            .output();
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Session {
    child: Child,
    input: ChildStdin,
    output: mpsc::Receiver<Value>,
}
impl Session {
    fn new(home: &Home) -> Self {
        let mut child = home.command().args(["serve", "--stdio"]).spawn().unwrap();
        let input = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let (tx, output) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let frame = serde_json::from_str(&line.unwrap()).expect("stdout is NDJSON");
                if tx.send(frame).is_err() {
                    break;
                }
            }
        });
        Self {
            child,
            input,
            output,
        }
    }
    fn call(&mut self, id: Value, method: &str, params: Value) {
        writeln!(
            self.input,
            "{}",
            json!({"jsonrpc":"2.0","id":id,"method":method,"params":params})
        )
        .unwrap();
    }
    fn next(&self) -> Value {
        let frame = self
            .output
            .recv_timeout(Duration::from_secs(15))
            .expect("response on open pipes");
        assert_eq!(frame["jsonrpc"], "2.0");
        frame
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn cold_boot_and_future_state_round_trip_on_both_interfaces() {
    let home = Home::new();
    let root = home.0.join("selected");
    let first = home.cli(
        &["state", "get", "--collection", "settings", "--json"],
        None,
    );
    assert_eq!(first["document"]["items"], json!([]));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&root).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }
    let document = json!({"schemaVersion":"99.99.99","collection":"settings","extra":{"nested":true},"items":[]});
    let saved = home.cli(
        &[
            "state",
            "set",
            "--collection",
            "settings",
            "--stdin",
            "--json",
        ],
        Some(&document),
    );
    assert_eq!(saved["document"], document);
    let state = root.join("client-state");
    fs::write(state.join("pins.json"), "{broken").unwrap();
    let db = state.join("conversations/conversations.sqlite3");
    fs::create_dir_all(db.parent().unwrap()).unwrap();
    Connection::open(&db)
        .unwrap()
        .execute_batch(
            "CREATE TABLE schema_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
         INSERT INTO schema_meta VALUES ('version','99.99.99');
         CREATE TABLE retained(value TEXT); INSERT INTO retained VALUES('keep');",
        )
        .unwrap();
    let mut rpc = Session::new(&home);
    rpc.call(json!(12), "state.get", json!({"collection":"settings"}));
    assert_eq!(
        rpc.next(),
        json!({"jsonrpc":"2.0","id":12,"result":{"ok":true,"collection":"settings","document":document}})
    );
    rpc.call(
        json!("set"),
        "state.set",
        json!({"collection":"settings","document":{"extension":[7]}}),
    );
    assert_eq!(rpc.next()["result"]["document"]["extension"], json!([7]));
    assert_eq!(
        home.cli(&["state", "get", "settings", "--json"], None)["document"]["extension"],
        json!([7])
    );
    rpc.call(
        json!("command"),
        "cli.execute",
        json!({"args":["state","get","--collection","settings","--json"]}),
    );
    let response = rpc.next();
    assert_eq!(response["result"]["exitCode"], 0);
    assert_eq!(
        response["result"]["json"]["document"]["extension"],
        json!([7])
    );
    let connection = Connection::open(db).unwrap();
    for (sql, expected) in [
        (
            "SELECT value FROM schema_meta WHERE key='version'",
            "99.99.99",
        ),
        ("SELECT value FROM retained", "keep"),
        (
            "SELECT name FROM sqlite_schema WHERE type='table' AND name='events'",
            "events",
        ),
    ] {
        assert_eq!(
            connection
                .query_row(sql, [], |r| r.get::<_, String>(0))
                .unwrap(),
            expected
        );
    }
    assert!(!home.0.join("unused").exists());
    assert!(!home.0.join(".lico-up").exists());
    assert_eq!(
        fs::read_to_string(state.join("pins.json")).unwrap(),
        "{broken"
    );
}

#[test]
fn malformed_frames_notifications_and_live_subscription_control() {
    let home = Home::new();
    let mut rpc = Session::new(&home);
    for (line, id, code) in [
        ("{", Value::Null, -32700),
        (r#"{"method":"rpc.ping"}"#, Value::Null, -32600),
        (
            r#"{"jsonrpc":"2.0","method":"not.known","id":2}"#,
            json!(2),
            -32601,
        ),
        (
            r#"{"jsonrpc":"2.0","method":"state.get","params":false,"id":"bad"}"#,
            json!("bad"),
            -32602,
        ),
    ] {
        writeln!(rpc.input, "{line}").unwrap();
        let frame = rpc.next();
        assert_eq!(frame["id"], id);
        assert_eq!(frame["error"]["code"], code);
    }
    writeln!(rpc.input, r#"{{"jsonrpc":"2.0","method":"rpc.ping"}}"#).unwrap();
    rpc.call(
        json!("obs"),
        "catalog.observe",
        json!({"partitionKey":"fixture","subscribe":true}),
    );
    assert_eq!(
        rpc.next(),
        json!({"jsonrpc":"2.0","method":"licoup.stream.event","params":{"requestId":"obs","sequence":1,"topic":"catalog","event":{"observed":false,"uiObservedRevision":-1}}})
    );
    rpc.call(json!(3), "rpc.ping", json!({}));
    assert_eq!(
        rpc.next(),
        json!({"jsonrpc":"2.0","id":3,"result":{"ok":true,"protocol":"jsonrpc-2.0"}})
    );
    let refreshed = home.cli(&["catalog","refresh","--params",r#"{"partitionKey":"fixture","sourceRevision":1,"catalogRevision":"rev","audienceRevision":1,"tools":[{"name":"sample"}]}"#,"--json"],None);
    assert_eq!(refreshed["outcome"], "replaced");
    let change = rpc.next();
    assert_eq!(change["params"]["requestId"], "obs");
    assert_eq!(change["params"]["sequence"], 2);
    assert_eq!(change["params"]["event"]["changed"], true);
    let list = home.cli(
        &[
            "catalog",
            "list",
            "--params",
            r#"{"partitionKey":"fixture"}"#,
            "--json",
        ],
        None,
    );
    assert!(list.to_string().contains("sample"), "{list}");
    rpc.call(json!(5), "rpc.cancel", json!({"id":"obs"}));
    let done = [rpc.next(), rpc.next()];
    for id in [json!(5), json!("obs")] {
        assert!(
            done.iter()
                .any(|f| f["id"] == id && f["result"]["cancelled"] == true)
        );
    }
}

#[test]
fn unreadable_conversation_data_does_not_gate_independent_rpc() {
    let home = Home::new();
    let root = home.0.join("selected");
    let db = root.join("client-state/conversations/conversations.sqlite3");
    fs::create_dir_all(db.parent().unwrap()).unwrap();
    fs::write(&db, b"invalid SQLite fixture").unwrap();
    let mut rpc = Session::new(&home);
    rpc.call(json!(1), "state.get", json!({"collection":"settings"}));
    assert_eq!(rpc.next()["result"]["document"]["items"], json!([]));
    rpc.call(
        json!(2),
        "state.get",
        json!({"collection":"settings","portableDataDir":home.0.join("foreign")}),
    );
    assert_eq!(rpc.next()["error"]["code"], -32602);
    rpc.call(
        json!(3),
        "client.conversation.execute",
        json!({"action":"conversation.list"}),
    );
    assert!(rpc.next().get("error").is_some());
    rpc.call(json!(4), "rpc.ping", json!({}));
    assert_eq!(rpc.next()["result"]["ok"], true);
    assert!(!home.0.join("foreign").exists());
    assert_eq!(fs::read(&db).unwrap(), b"invalid SQLite fixture");
}

#[test]
fn builtin_agent_send_reaches_the_bundled_child_without_an_installed_profile() {
    let home = Home::new();
    let project = home.0.join("project");
    fs::create_dir(&project).unwrap();
    let mut rpc = Session::new(&home);
    // No server can listen on destination port zero. A protocol error from
    // the child proves the real launch, handshake and prompt all succeeded.
    rpc.call(
        json!(1),
        "agent.conversation.send",
        json!({"agent":"lico-agent","text":"hello","model":"offline-model","cwd":project,"gatewayPort":0}),
    );
    let reply = loop {
        let frame = rpc.next();
        if frame["id"] == 1 {
            break frame;
        }
    };
    let result = &reply["result"];
    assert_eq!(result["driverId"], "lico-agent-rpc", "{reply}");
    assert_eq!(result["ok"], false);
    assert_eq!(result["error"]["stage"], "protocol/error");
    assert_eq!(result["error"]["code"], "lico_agent_turn_failed");
}

#[test]
fn execution_observer_detaches_without_cancelling_the_synthetic_turn() {
    let home = Home::new();
    let executable = home
        .0
        .join(format!("codex{}", std::env::consts::EXE_SUFFIX));
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/fake_codex_app_server.rs");
    assert!(
        Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
            .arg("--edition=2024")
            .arg(source)
            .arg("-o")
            .arg(&executable)
            .status()
            .unwrap()
            .success()
    );
    for marker in ["steer-mode", "cancel-mode"] {
        fs::write(executable.with_extension(marker), "1").unwrap();
    }
    let mut rpc = Session::new(&home);
    rpc.call(json!("synthetic-send"),"agent.conversation.send",json!({"agent":"codex","text":"fake-codex-steer-prompt","executable":executable,"binary":executable,"binaryPath":executable,"workingDirectory":home.0,"streamEvents":true}));
    let mut scope = loop {
        let next = rpc.next();
        assert_ne!(
            next["id"], "synthetic-send",
            "synthetic turn ended before binding"
        );
        let event = &next["params"]["event"];
        if event["event"] == "dispatch.turn.bound" {
            break json!({"turnHandle":event["turnHandle"],"membershipId":event["membershipId"],"conversationId":event["conversationId"]});
        }
    };
    let observer = r#"watch."exec""#;
    rpc.call(
        json!(observer),
        "agent.conversation.execution",
        scope.clone(),
    );
    while rpc.next()["params"]["requestId"] != observer {}
    rpc.call(json!(22), "rpc.ping", json!({}));
    loop {
        let next = rpc.next();
        if next["id"] == 22 {
            assert_eq!(next["result"]["ok"], true);
            break;
        }
    }
    scope["requestId"] = json!(observer);
    rpc.call(json!(23), "agent.conversation.execution.detach", scope);
    let (mut acknowledged, mut detached) = (false, false);
    while !(acknowledged && detached) {
        let next = rpc.next();
        if next["id"] == 23 {
            assert_eq!(next["result"]["detached"], true);
            acknowledged = true;
        }
        if next["id"] == observer {
            assert_eq!(next["result"]["detached"], true);
            detached = true;
        }
    }
    rpc.call(json!(24), "rpc.cancel", json!({"id":"synthetic-send"}));
    let (mut cancelled, mut terminal) = (false, false);
    while !(cancelled && terminal) {
        let next = rpc.next();
        if next["id"] == 24 {
            assert_eq!(next["result"]["cancelled"], true);
            cancelled = true;
        }
        if next["id"] == "synthetic-send" {
            assert!(next.get("result").is_some() ^ next.get("error").is_some());
            terminal = true;
        }
    }
}
