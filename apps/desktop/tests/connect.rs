//! Tests of the connected-app socket server (`connect`; design 2026-11-19 §4.2, §5, §7.1) over a
//! real unix socket, with a fake UI.
//!
//! Each test has its own core (`KeyStore::Memory`, `KdfParams::TEST`, a temp dir, `Clock::System`,
//! as `tests/controller.rs` builds one), set up and unlocked with the vaults "Work" (A) and "Home"
//! (B), and a server on the test's runtime. The fake UI sends each call into a channel; the test
//! keeps the `PairingReply` of a pairing dialog and answers it. The client speaks the framing
//! over `tokio::net::UnixStream` and sorts what it reads: answers by `request_id`, pushes on the
//! side.
//!
//! `p2pass_core` is named here only for the test key store (`MemoryKeyStore`), which the desktop
//! allowlist keeps out; every other name comes from `p2pass_desktop::core_api`.

use std::collections::{BTreeSet, VecDeque};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use p2pass_core::keystore::MemoryKeyStore;
use p2pass_desktop::connect::{
    self, ConnectServer, ConnectUi, MAX_CONNECTIONS, MAX_OPEN_REQUESTS, PAIRING_TIMEOUT, PairingId,
    PairingReply,
};
use p2pass_desktop::core_api::{
    ClientId, ClientKind, ClientToken, Clock, Core, CoreConfig, EntryId, KdfParams, KeyStore,
    LABEL_LIMIT, MAX_FRAME, VaultId, read_frame, write_frame,
};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::UnixStream;
use tokio::sync::mpsc;
use tokio::time::Instant;

const PASSWORD: &str = "correct horse battery staple";
/// The bound of every wait (real time; virtual time after `tokio::time::pause`).
const WAIT: Duration = Duration::from_secs(10);
const ORIGIN: &str = "https://example.com";

/// One call of the server to the UI.
enum UiCall {
    Ask(PairingId, String, PairingReply),
    Close(PairingId),
    ShowApp,
    OpenEntry(VaultId, EntryId),
}

impl std::fmt::Debug for UiCall {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UiCall::Ask(id, label, _) => write!(f, "Ask({id:?}, {label:?})"),
            UiCall::Close(id) => write!(f, "Close({id:?})"),
            UiCall::ShowApp => f.write_str("ShowApp"),
            UiCall::OpenEntry(v, e) => write!(f, "OpenEntry({v:?}, {e:?})"),
        }
    }
}

/// The UI of the tests: every call goes into a channel that the test reads.
struct FakeUi(mpsc::UnboundedSender<UiCall>);

impl ConnectUi for FakeUi {
    fn ask_pairing(&self, id: PairingId, label: String, reply: PairingReply) {
        let _ = self.0.send(UiCall::Ask(id, label, reply));
    }

    fn close_pairing(&self, id: PairingId) {
        let _ = self.0.send(UiCall::Close(id));
    }

    fn show_app(&self) {
        let _ = self.0.send(UiCall::ShowApp);
    }

    fn open_entry(&self, vault: VaultId, entry: EntryId) {
        let _ = self.0.send(UiCall::OpenEntry(vault, entry));
    }
}

fn fake_ui() -> (Arc<FakeUi>, mpsc::UnboundedReceiver<UiCall>) {
    let (tx, rx) = mpsc::unbounded_channel();
    (Arc::new(FakeUi(tx)), rx)
}

/// A core in `dir`, set up and unlocked, with the vaults "Work" and "Home".
fn test_core(dir: &Path) -> (Core, VaultId, VaultId) {
    let core = Core::open(CoreConfig {
        db_path: dir.join("p2pass.sqlite3"),
        keystore: KeyStore::Memory(MemoryKeyStore::default()),
        kdf: KdfParams::TEST,
        clock: Clock::System,
        device_name: "Mac A".into(),
    })
    .expect("core opens");
    core.setup(PASSWORD).expect("setup");
    let a = core.vault().create("Work").expect("vault A");
    let b = core.vault().create("Home").expect("vault B");
    (core, a, b)
}

/// Fields drop in declaration order: the server first.
struct Rig {
    server: Option<ConnectServer>,
    core: Core,
    a: VaultId,
    b: VaultId,
    socket: PathBuf,
    ui: mpsc::UnboundedReceiver<UiCall>,
    ui_handle: Arc<FakeUi>,
    _dir: TempDir,
}

impl Rig {
    /// A rig whose server is not started yet.
    fn unstarted() -> Rig {
        let dir = tempfile::tempdir().expect("temp dir");
        let (core, a, b) = test_core(dir.path());
        let (ui_handle, ui) = fake_ui();
        Rig {
            server: None,
            core,
            a,
            b,
            socket: dir.path().join("ext.sock"),
            ui,
            ui_handle,
            _dir: dir,
        }
    }

    /// A rig with its server on the current runtime.
    fn new() -> Rig {
        let mut rig = Rig::unstarted();
        rig.start();
        rig
    }

    fn start(&mut self) {
        let server = connect::start(
            self.core.clone(),
            self.ui_handle.clone(),
            &tokio::runtime::Handle::current(),
            &self.socket,
        )
        .expect("the server starts");
        self.server = Some(server);
    }

    async fn client(&self) -> Client {
        Client::connect(&self.socket).await
    }

    /// A paired browser with `vaults`, made through core, and its token.
    fn browser(&self, vaults: &[VaultId]) -> (ClientId, String) {
        let (id, token) = self
            .core
            .clients()
            .create(ClientKind::Browser, "Chrome", vaults)
            .expect("create a client");
        (id, token.to_hex().to_string())
    }

    async fn next_ui(&mut self) -> UiCall {
        tokio::time::timeout(WAIT, self.ui.recv())
            .await
            .expect("a UI call in time")
            .expect("the UI channel is open")
    }

    /// The next UI call is a pairing dialog.
    async fn pairing(&mut self) -> (PairingId, String, PairingReply) {
        match self.next_ui().await {
            UiCall::Ask(id, label, reply) => (id, label, reply),
            other => panic!("expected a pairing dialog, got {other:?}"),
        }
    }

    /// The next UI call closes the dialog `id`.
    async fn expect_close(&mut self, id: PairingId) {
        match self.next_ui().await {
            UiCall::Close(closed) => assert_eq!(closed, id),
            other => panic!("expected the close of {id:?}, got {other:?}"),
        }
    }

    /// No UI call is waiting.
    fn no_ui_call(&mut self) {
        if let Ok(call) = self.ui.try_recv() {
            panic!("unexpected UI call {call:?}");
        }
    }
}

/// A client of the socket. It keeps the frames that a wait passed over: `answer` waits for one
/// `request_id`, `push` for a frame without one.
struct Client {
    stream: UnixStream,
    stash: VecDeque<Value>,
    wait: Duration,
}

impl Client {
    async fn connect(socket: &Path) -> Client {
        Client {
            stream: UnixStream::connect(socket).await.expect("connect"),
            stash: VecDeque::new(),
            wait: WAIT,
        }
    }

    /// Sends one frame. A write error is ignored: a closed server shows as the end of the stream.
    async fn send_raw(&mut self, body: &[u8]) {
        let _ = write_frame(&mut self.stream, body).await;
    }

    async fn send(&mut self, msg: Value) {
        self.send_raw(&serde_json::to_vec(&msg).unwrap()).await;
    }

    /// The next frame from the socket; `None` at the end of the stream.
    async fn frame(&mut self) -> Option<Value> {
        let read = tokio::time::timeout(self.wait, read_frame(&mut self.stream))
            .await
            .expect("a frame or the end of the stream in time");
        match read {
            Ok(Some(body)) => Some(serde_json::from_slice(&body).expect("a JSON frame")),
            Ok(None) | Err(_) => None,
        }
    }

    /// The next frame, the kept ones first.
    async fn next(&mut self) -> Option<Value> {
        match self.stash.pop_front() {
            Some(v) => Some(v),
            None => self.frame().await,
        }
    }

    /// The answer to `request_id`.
    async fn answer(&mut self, request_id: u64) -> Value {
        if let Some(i) = self
            .stash
            .iter()
            .position(|v| v.get("request_id") == Some(&json!(request_id)))
        {
            return self.stash.remove(i).unwrap();
        }
        loop {
            let v = self
                .frame()
                .await
                .unwrap_or_else(|| panic!("the stream ended before the answer to {request_id}"));
            if v.get("request_id") == Some(&json!(request_id)) {
                return v;
            }
            self.stash.push_back(v);
        }
    }

    /// The next frame without a `request_id` (a push).
    async fn push(&mut self) -> Value {
        if let Some(i) = self
            .stash
            .iter()
            .position(|v| v.get("request_id").is_none())
        {
            return self.stash.remove(i).unwrap();
        }
        loop {
            let v = self.frame().await.expect("the stream ended before a push");
            if v.get("request_id").is_none() {
                return v;
            }
            self.stash.push_back(v);
        }
    }

    /// The stream ends, with nothing else before it.
    async fn eof(&mut self) {
        assert!(
            self.stash.is_empty(),
            "frames before the end: {:?}",
            self.stash
        );
        if let Some(v) = self.frame().await {
            panic!("expected the end of the stream, got {v}");
        }
    }
}

fn pair(request_id: u64, label: &str) -> Value {
    json!({"type": "Pair", "request_id": request_id, "kind": "Browser", "label": label})
}

fn status(request_id: u64, token: &str) -> Value {
    json!({"type": "Status", "request_id": request_id, "token": token})
}

fn show_app(request_id: u64) -> Value {
    json!({"type": "ShowApp", "request_id": request_id})
}

fn answer(kind: &str, request_id: u64) -> Value {
    json!({"type": kind, "request_id": request_id})
}

/// A token that no client has.
fn unknown_token() -> String {
    ClientToken::random().to_hex().to_string()
}

/// Sets `connect::testing::delay_handlers` and resets it on drop. The setting is for the whole
/// process: the tests that use it take this lock, and every other test waits longer than it.
struct Delay(#[allow(dead_code)] tokio::sync::MutexGuard<'static, ()>);

static DELAY: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
const HANDLER_DELAY: Duration = Duration::from_millis(300);

impl Delay {
    async fn set(delay: Duration) -> Delay {
        let guard = DELAY.lock().await;
        connect::testing::delay_handlers(delay);
        Delay(guard)
    }
}

impl Drop for Delay {
    fn drop(&mut self) {
        connect::testing::delay_handlers(Duration::ZERO);
    }
}

// --- Start ---

/// `start` from a thread outside the runtime, as `main` calls it.
#[test]
fn socket_mode_is_0600() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let (core, _, _) = test_core(dir.path());
    let (ui, mut calls) = fake_ui();
    let socket = dir.path().join("ext.sock");
    let server = connect::start(core, ui, rt.handle(), &socket).expect("the server starts");
    let meta = std::fs::symlink_metadata(&socket).unwrap();
    assert!(meta.file_type().is_socket());
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    // It serves.
    let mut client = rt.block_on(async {
        let mut c = Client::connect(&socket).await;
        c.send(show_app(1)).await;
        assert_eq!(c.answer(1).await, answer("Done", 1));
        c
    });
    assert!(matches!(calls.try_recv(), Ok(UiCall::ShowApp)));
    // The drop stops the listener and closes the open connections.
    drop(server);
    assert!(!socket.exists(), "the drop removes the socket");
    rt.block_on(async {
        client.eof().await;
        assert!(UnixStream::connect(&socket).await.is_err());
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stale_socket_is_replaced() {
    let mut rig = Rig::unstarted();
    // A socket file that nobody listens on (an app that crashed).
    drop(std::os::unix::net::UnixListener::bind(&rig.socket).unwrap());
    assert!(std::os::unix::net::UnixStream::connect(&rig.socket).is_err());
    rig.start();
    let mut c = rig.client().await;
    c.send(show_app(1)).await;
    assert_eq!(c.answer(1).await, answer("Done", 1));
}

// --- Pairing ---

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pair_allow_returns_token_and_creates_client() {
    let mut rig = Rig::new();
    let mut c = rig.client().await;
    c.send(pair(1, "Work laptop")).await;
    let (_, label, reply) = rig.pairing().await;
    assert_eq!(label, "Work laptop");
    reply.allow(vec![rig.a]);
    let paired = c.answer(1).await;
    let keys: BTreeSet<&str> = paired
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        keys,
        BTreeSet::from(["type", "request_id", "client_id", "token"])
    );
    assert_eq!(paired["type"], "Paired");
    let client_id = paired["client_id"].as_str().unwrap();
    let token = paired["token"].as_str().unwrap();
    let clients = rig.core.clients().list().unwrap();
    assert_eq!(clients.len(), 1);
    let client = &clients[0];
    assert_eq!(client.kind, ClientKind::Browser);
    assert_eq!(client.label, "Work laptop");
    assert_eq!(client.vaults, BTreeSet::from([rig.a]));
    assert_eq!(client.id.to_hex(), client_id);
    let token_of = ClientToken::from_hex(token).expect("64 lower-case hex characters");
    let found = rig
        .core
        .clients()
        .find(&token_of)
        .unwrap()
        .expect("the token is the client's");
    assert_eq!(found.id, client.id);
    // The token works on the same connection.
    c.send(status(2, token)).await;
    assert_eq!(
        c.answer(2).await,
        json!({"type": "Status", "request_id": 2, "locked": false,
            "vaults": [{"vault_id": rig.a.to_hex(), "name": "Work"}]})
    );
    rig.no_ui_call();
}

/// The pairing timeout runs on the paused clock (a current-thread runtime).
#[tokio::test]
async fn pair_deny_and_timeout() {
    let mut rig = Rig::new();
    let mut c = rig.client().await;
    c.send(pair(1, "Chrome")).await;
    let (_, _, reply) = rig.pairing().await;
    reply.deny();
    assert_eq!(c.answer(1).await, answer("Denied", 1));
    rig.no_ui_call();
    // The timeout: the reply is kept and never answered.
    let sent = Instant::now();
    c.send(pair(2, "Chrome")).await;
    let (id, _, _reply) = rig.pairing().await;
    tokio::time::pause();
    c.wait = PAIRING_TIMEOUT * 2;
    assert_eq!(c.answer(2).await, answer("Denied", 2));
    let took = sent.elapsed();
    assert!(took >= PAIRING_TIMEOUT, "Denied after {took:?}");
    assert!(took < PAIRING_TIMEOUT + WAIT, "Denied after {took:?}");
    rig.expect_close(id).await;
    assert!(rig.core.clients().list().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pair_while_locked_is_locked() {
    let mut rig = Rig::new();
    let mut c = rig.client().await;
    rig.core.lock();
    c.send(pair(1, "Chrome")).await;
    assert_eq!(c.answer(1).await, answer("Locked", 1));
    rig.no_ui_call();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn second_pair_is_busy() {
    let mut rig = Rig::new();
    let mut first = rig.client().await;
    first.send(pair(1, "Chrome")).await;
    let (_, _, reply) = rig.pairing().await;
    // Another connection, and the same one.
    let mut second = rig.client().await;
    second.send(pair(1, "Chrome")).await;
    assert_eq!(second.answer(1).await, answer("Busy", 1));
    first.send(pair(2, "Chrome")).await;
    assert_eq!(first.answer(2).await, answer("Busy", 2));
    rig.no_ui_call();
    reply.deny();
    assert_eq!(first.answer(1).await, answer("Denied", 1));
    // The desk is free again.
    second.send(pair(3, "Chrome")).await;
    let (_, _, reply) = rig.pairing().await;
    reply.deny();
    assert_eq!(second.answer(3).await, answer("Denied", 3));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closed_connection_closes_dialog_and_late_allow_adds_nothing() {
    let mut rig = Rig::new();
    let mut c = rig.client().await;
    c.send(pair(1, "Chrome")).await;
    let (id, _, reply) = rig.pairing().await;
    drop(c);
    rig.expect_close(id).await;
    reply.allow(vec![rig.a]);
    // The desk is free, and the late Allow added no client.
    let mut other = rig.client().await;
    other.send(pair(1, "Chrome")).await;
    let (_, _, reply) = rig.pairing().await;
    assert!(rig.core.clients().list().unwrap().is_empty());
    reply.deny();
    assert_eq!(other.answer(1).await, answer("Denied", 1));
    assert!(rig.core.clients().list().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pair_label_is_checked() {
    let mut rig = Rig::new();
    let longest = "é".repeat(LABEL_LIMIT / 2);
    assert_eq!(longest.len(), LABEL_LIMIT);
    for label in [String::new(), format!("{longest}a")] {
        let mut c = rig.client().await;
        c.send(pair(1, &label)).await;
        assert_eq!(c.next().await, Some(answer("ProtocolError", 1)));
        c.eof().await;
    }
    rig.no_ui_call();
    let mut c = rig.client().await;
    c.send(pair(1, &longest)).await;
    let (_, label, reply) = rig.pairing().await;
    assert_eq!(label, longest);
    reply.deny();
    assert_eq!(c.answer(1).await, answer("Denied", 1));
}

#[test]
fn pairing_reply_for_test_reports_the_answer() {
    let vault = VaultId([7; 32]);
    let (reply, rx) = PairingReply::for_test();
    reply.allow(vec![vault]);
    assert_eq!(rx.blocking_recv().unwrap(), Some(vec![vault]));
    let (reply, rx) = PairingReply::for_test();
    reply.deny();
    assert_eq!(rx.blocking_recv().unwrap(), None);
    let (reply, rx) = PairingReply::for_test();
    drop(reply);
    assert!(rx.blocking_recv().is_err());
    // A reply whose request is gone does nothing.
    let (reply, rx) = PairingReply::for_test();
    drop(rx);
    reply.allow(vec![vault]);
}

// --- Tokens ---

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_token_is_unpaired() {
    let rig = Rig::new();
    let mut c = rig.client().await;
    let token = unknown_token();
    c.send(status(1, &token)).await;
    assert_eq!(c.answer(1).await, answer("Unpaired", 1));
    c.send(json!({"type": "ListMatching", "request_id": 2, "token": token, "origin": ORIGIN}))
        .await;
    assert_eq!(c.answer(2).await, answer("Unpaired", 2));
    // The connection stays open.
    c.send(show_app(3)).await;
    assert_eq!(c.answer(3).await, answer("Done", 3));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_token_is_refused() {
    let rig = Rig::new();
    let (_, token) = rig
        .core
        .clients()
        .create(ClientKind::Cli, "terminal", &[rig.a])
        .unwrap();
    let mut c = rig.client().await;
    c.send(status(1, &token.to_hex())).await;
    assert_eq!(c.next().await, Some(answer("ProtocolError", 1)));
    c.eof().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn status_unlocked_and_locked() {
    let rig = Rig::new();
    let (_, token) = rig.browser(&[rig.a, rig.b]);
    let mut c = rig.client().await;
    c.send(status(1, &token)).await;
    // Sorted by name.
    assert_eq!(
        c.answer(1).await,
        json!({"type": "Status", "request_id": 1, "locked": false, "vaults": [
            {"vault_id": rig.b.to_hex(), "name": "Home"},
            {"vault_id": rig.a.to_hex(), "name": "Work"},
        ]})
    );
    rig.core.lock();
    assert_eq!(c.push().await, json!({"type": "Locked"}));
    c.send(status(2, &token)).await;
    assert_eq!(
        c.answer(2).await,
        json!({"type": "Status", "request_id": 2, "locked": true, "vaults": []})
    );
}

// --- The schema ---

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn malformed_oversize_unknown_field_and_unknown_type_close() {
    let rig = Rig::new();
    let (_, token) = rig.browser(&[rig.a]);
    let entry = EntryId([1; 16]).to_hex();
    let bodies: Vec<Vec<u8>> = vec![
        // Not JSON, not UTF-8, not an object.
        br#"{"type":"Status","#.to_vec(),
        b"\xff\xfe".to_vec(),
        b"[]".to_vec(),
        // An array with the tag first: not an object (design §5).
        br#"["ShowApp",1,null]"#.to_vec(),
        br#"["Cancel",1,2]"#.to_vec(),
        b"".to_vec(),
        // An unknown field, an unknown type, no type, no request_id.
        serde_json::to_vec(&json!({"type": "ShowApp", "request_id": 1, "extra": true})).unwrap(),
        serde_json::to_vec(&json!({"type": "Nope", "request_id": 1})).unwrap(),
        serde_json::to_vec(&json!({"request_id": 1})).unwrap(),
        serde_json::to_vec(&json!({"type": "ShowApp"})).unwrap(),
        // A token or an id that is not lower-case hex of the right length; a token in a Pair.
        serde_json::to_vec(&status(1, &token.to_uppercase())).unwrap(),
        serde_json::to_vec(&status(1, &token[..62])).unwrap(),
        serde_json::to_vec(
            &json!({"type": "OpenEntry", "request_id": 1, "token": token,
            "vault_id": "zz", "entry_id": entry}),
        )
        .unwrap(),
        serde_json::to_vec(&json!({"type": "Pair", "request_id": 1, "kind": "Browser",
            "label": "Chrome", "token": token}))
        .unwrap(),
        // A Pair for another kind.
        serde_json::to_vec(&json!({"type": "Pair", "request_id": 1, "kind": "Cli", "label": "x"}))
            .unwrap(),
        // A password as a JSON string that is not text.
        serde_json::to_vec(
            &json!({"type": "SaveCredential", "request_id": 1, "token": token,
            "origin": ORIGIN, "vault_id": rig.a.to_hex(), "username": "me", "password": 7}),
        )
        .unwrap(),
    ];
    for body in bodies {
        let mut c = rig.client().await;
        c.send_raw(&body).await;
        assert_eq!(
            c.next().await,
            Some(json!({"type": "ProtocolError"})),
            "{}",
            String::from_utf8_lossy(&body)
        );
        c.eof().await;
    }
    // Oversize: only the length goes out; the server reads no body.
    let mut c = rig.client().await;
    let len = u32::try_from(MAX_FRAME + 1).unwrap().to_ne_bytes();
    tokio::io::AsyncWriteExt::write_all(&mut c.stream, &len)
        .await
        .unwrap();
    match c.next().await {
        None => {}
        Some(v) => {
            assert_eq!(v, json!({"type": "ProtocolError"}));
            c.eof().await;
        }
    }
}

/// `61`, the hex of "a", with each digit written as a JSON escape (a backslash, `u` and four hex
/// digits). After the unescape it is a valid password; the escape alone refuses it.
const ESCAPED_61: &str = concat!('\\', "u0036", '\\', "u0031");

/// The brief's `"a"` is read as a password with a JSON escape ([`ESCAPED_61`]): serde_json would
/// unescape it into a buffer that nothing zeroizes, so the frame is refused. A password that is
/// not lower-case hex of UTF-8 (the literal `"a"`) is refused too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn password_with_json_escape_is_refused() {
    let rig = Rig::new();
    let (_, token) = rig.browser(&[rig.a]);
    let escaped = [
        format!(
            r#"{{"type":"CheckLogin","request_id":1,"token":"{token}","origin":"{ORIGIN}","username":"me","password":"{ESCAPED_61}","current_password":null}}"#
        ),
        format!(
            r#"{{"type":"CheckLogin","request_id":1,"token":"{token}","origin":"{ORIGIN}","username":"me","password":"61","current_password":"{ESCAPED_61}"}}"#
        ),
        format!(
            r#"{{"type":"SaveCredential","request_id":1,"token":"{token}","origin":"{ORIGIN}","vault_id":"{}","username":"me","password":"{ESCAPED_61}"}}"#,
            rig.a.to_hex()
        ),
    ];
    for body in escaped {
        assert!(body.as_bytes().contains(&b'\\'), "{body}");
        let mut c = rig.client().await;
        c.send_raw(body.as_bytes()).await;
        assert_eq!(
            c.next().await,
            Some(json!({"type": "ProtocolError"})),
            "{body}"
        );
        c.eof().await;
    }
    let check = |id: u64, password: &str| {
        json!({"type": "CheckLogin", "request_id": id, "token": token, "origin": ORIGIN,
            "username": "me", "password": password, "current_password": null})
    };
    // Not hex of UTF-8: an odd length, upper case, invalid UTF-8.
    for password in ["a", "6A", "ff"] {
        let mut c = rig.client().await;
        c.send(check(1, password)).await;
        assert_eq!(
            c.next().await,
            Some(answer("ProtocolError", 1)),
            "{password}"
        );
        c.eof().await;
    }
    // The same request with a good hex password is taken.
    let mut c = rig.client().await;
    c.send(check(1, "61")).await;
    assert_ne!(c.answer(1).await["type"], "ProtocolError");
}

/// Every request type of design §5 parses with a valid token and gets an answer; the connection
/// stays open. A `Cancel` of an unknown request gets no answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_request_type_is_accepted() {
    let rig = Rig::new();
    let (_, token) = rig.browser(&[rig.a]);
    let vault = rig.a.to_hex();
    let entry = EntryId([1; 16]).to_hex();
    let pw = "7077";
    let requests = [
        json!({"type": "Status", "request_id": 1, "token": token}),
        json!({"type": "ListMatching", "request_id": 2, "token": token, "origin": ORIGIN}),
        json!({"type": "GetCredential", "request_id": 3, "token": token, "vault_id": vault,
            "entry_id": entry, "origin": ORIGIN}),
        json!({"type": "PopupSearch", "request_id": 4, "token": token, "query": "exa"}),
        json!({"type": "CheckLogin", "request_id": 5, "token": token, "origin": ORIGIN,
            "username": "me", "password": pw, "current_password": pw}),
        json!({"type": "CheckLogin", "request_id": 6, "token": token, "origin": ORIGIN,
            "username": "", "password": pw}),
        json!({"type": "SaveCredential", "request_id": 7, "token": token, "origin": ORIGIN,
            "vault_id": vault, "username": "me", "password": pw}),
        json!({"type": "UpdatePassword", "request_id": 8, "token": token, "vault_id": vault,
            "entry_id": entry, "origin": ORIGIN, "username": "me", "password": pw}),
        json!({"type": "OpenEntry", "request_id": 9, "token": token, "vault_id": vault,
            "entry_id": entry}),
        json!({"type": "ShowApp", "request_id": 10, "token": token}),
        json!({"type": "ShowApp", "request_id": 11, "token": null}),
    ];
    let mut c = rig.client().await;
    for req in requests {
        let id = req["request_id"].as_u64().unwrap();
        c.send(req).await;
        let got = c.answer(id).await;
        assert_ne!(got["type"], "ProtocolError", "{got}");
    }
    c.send(json!({"type": "Cancel", "request_id": 12, "target_request_id": 99}))
        .await;
    c.send(show_app(13)).await;
    assert_eq!(c.next().await, Some(answer("Done", 13)));
}

// --- Limits ---

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ninth_open_request_is_busy() {
    let _delay = Delay::set(HANDLER_DELAY).await;
    let rig = Rig::new();
    let (_, token) = rig.browser(&[rig.a]);
    let mut c = rig.client().await;
    let busy = MAX_OPEN_REQUESTS as u64 + 1;
    for id in 1..=busy {
        c.send(status(id, &token)).await;
    }
    // The 9th is answered at once; the 8 open ones after the delay.
    assert_eq!(c.next().await, Some(answer("Busy", busy)));
    for id in 1..busy {
        assert_eq!(c.answer(id).await["type"], "Status");
    }
    // The slots are free again.
    c.send(status(busy + 1, &token)).await;
    assert_eq!(c.answer(busy + 1).await["type"], "Status");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_drops_the_answer() {
    let _delay = Delay::set(HANDLER_DELAY).await;
    let mut rig = Rig::new();
    let (_, token) = rig.browser(&[rig.a]);
    let mut c = rig.client().await;
    c.send(status(1, &token)).await;
    c.send(json!({"type": "Cancel", "request_id": 2, "target_request_id": 1}))
        .await;
    // The answer to 1 would have come by now.
    tokio::time::sleep(HANDLER_DELAY * 2).await;
    c.send(show_app(3)).await;
    assert_eq!(c.next().await, Some(answer("Done", 3)));
    assert!(matches!(rig.next_ui().await, UiCall::ShowApp));
    // A cancelled Pair closes its dialog and gets no answer.
    c.send(pair(4, "Chrome")).await;
    let (id, _, _reply) = rig.pairing().await;
    c.send(json!({"type": "Cancel", "request_id": 5, "target_request_id": 4}))
        .await;
    rig.expect_close(id).await;
    c.send(show_app(6)).await;
    assert_eq!(c.next().await, Some(answer("Done", 6)));
}

/// A cancelled request no longer runs: its id is free again at once, and the answer under that
/// id is the new request's. (The cancelled `ShowApp` would answer first: the new `Status` makes
/// two core calls after the same delay.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_id_can_be_used_again() {
    let _delay = Delay::set(HANDLER_DELAY).await;
    let mut rig = Rig::new();
    let (_, token) = rig.browser(&[rig.a]);
    let mut c = rig.client().await;
    c.send(show_app(1)).await;
    c.send(json!({"type": "Cancel", "request_id": 2, "target_request_id": 1}))
        .await;
    c.send(status(1, &token)).await;
    assert_eq!(c.answer(1).await["type"], "Status");
    // Nothing else comes for id 1, and the cancelled ShowApp did not run.
    tokio::time::sleep(HANDLER_DELAY * 2).await;
    rig.no_ui_call();
    c.send(show_app(3)).await;
    assert_eq!(c.next().await, Some(answer("Done", 3)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn seventeenth_connection_is_closed() {
    let rig = Rig::new();
    let mut open = Vec::new();
    for _ in 0..MAX_CONNECTIONS {
        let mut c = rig.client().await;
        c.send(show_app(1)).await;
        assert_eq!(c.answer(1).await, answer("Done", 1));
        open.push(c);
    }
    let mut extra = rig.client().await;
    extra.send(show_app(1)).await;
    extra.eof().await;
    // A closed connection frees its slot.
    drop(open.pop());
    let started = Instant::now();
    loop {
        let mut c = rig.client().await;
        c.send(show_app(1)).await;
        if c.next().await == Some(answer("Done", 1)) {
            break;
        }
        assert!(started.elapsed() < WAIT, "no slot became free");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

// --- Pushes ---

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pushes_locked_unlocked_aclchanged_unpaired() {
    let rig = Rig::new();
    let (x, token_x) = rig.browser(&[rig.a]);
    let (_, token_y) = rig.browser(&[rig.a]);
    // c1 is client x, c2 client y, c3 has no client.
    let mut c1 = rig.client().await;
    c1.send(status(1, &token_x)).await;
    assert_eq!(c1.answer(1).await["type"], "Status");
    let mut c2 = rig.client().await;
    c2.send(status(1, &token_y)).await;
    assert_eq!(c2.answer(1).await["type"], "Status");
    let mut c3 = rig.client().await;
    c3.send(show_app(1)).await;
    assert_eq!(c3.answer(1).await, answer("Done", 1));

    rig.core.lock();
    for c in [&mut c1, &mut c2, &mut c3] {
        assert_eq!(c.push().await, json!({"type": "Locked"}));
    }
    rig.core.unlock(PASSWORD).unwrap();
    for c in [&mut c1, &mut c2, &mut c3] {
        assert_eq!(c.push().await, json!({"type": "Unlocked"}));
    }
    rig.core.clients().set_vaults(x, &[rig.a, rig.b]).unwrap();
    assert_eq!(c1.push().await, json!({"type": "AclChanged"}));
    rig.core.clients().remove(x).unwrap();
    assert_eq!(c1.push().await, json!({"type": "Unpaired"}));
    c1.eof().await;
    // The vault set of y did not change, and c3 has no client: neither got a push.
    for c in [&mut c2, &mut c3] {
        c.send(show_app(2)).await;
        assert_eq!(c.next().await, Some(answer("Done", 2)));
    }
}

/// A connection keeps its first client: a valid token of another client on it is a protocol
/// error, and the connection closes. The other client is not touched.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn second_client_token_on_bound_connection_closes() {
    let rig = Rig::new();
    let (_, token_a) = rig.browser(&[rig.a]);
    let (b, token_b) = rig.browser(&[rig.b]);
    let mut c = rig.client().await;
    c.send(status(1, &token_a)).await;
    assert_eq!(c.answer(1).await["type"], "Status");
    // An unknown token still gets Unpaired and keeps the connection.
    c.send(status(2, &unknown_token())).await;
    assert_eq!(c.answer(2).await, answer("Unpaired", 2));
    c.send(json!({"type": "ShowApp", "request_id": 3, "token": token_b}))
        .await;
    assert_eq!(c.next().await, Some(answer("ProtocolError", 3)));
    c.eof().await;
    let clients = rig.core.clients().list().unwrap();
    assert!(clients.iter().any(|info| info.id == b));
    // B's token works on a connection of its own.
    let mut other = rig.client().await;
    other.send(status(1, &token_b)).await;
    assert_eq!(other.answer(1).await["type"], "Status");
}

/// Removing client A sends `Unpaired` to A's connections only, never to a connection of B, also
/// after B's connection was offered A's token.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn removed_client_unpairs_only_its_connections() {
    let rig = Rig::new();
    let (a, token_a) = rig.browser(&[rig.a]);
    let (_, token_b) = rig.browser(&[rig.a]);
    let mut a1 = rig.client().await;
    let mut a2 = rig.client().await;
    let mut b1 = rig.client().await;
    for (c, token) in [
        (&mut a1, &token_a),
        (&mut a2, &token_a),
        (&mut b1, &token_b),
    ] {
        c.send(status(1, token)).await;
        assert_eq!(c.answer(1).await["type"], "Status");
    }
    // A second connection of B tries A's token: it closes, and stays B's to the end.
    let mut b2 = rig.client().await;
    b2.send(status(1, &token_b)).await;
    assert_eq!(b2.answer(1).await["type"], "Status");
    b2.send(status(2, &token_a)).await;
    assert_eq!(b2.next().await, Some(answer("ProtocolError", 2)));
    b2.eof().await;
    rig.core.clients().remove(a).unwrap();
    for c in [&mut a1, &mut a2] {
        assert_eq!(c.push().await, json!({"type": "Unpaired"}));
        c.eof().await;
    }
    b1.send(show_app(2)).await;
    assert_eq!(b1.next().await, Some(answer("Done", 2)));
    b1.send(status(3, &token_b)).await;
    assert_eq!(b1.answer(3).await["type"], "Status");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn show_app_without_token_works() {
    let mut rig = Rig::new();
    let (_, token) = rig.browser(&[rig.a]);
    let mut c = rig.client().await;
    c.send(show_app(1)).await;
    assert_eq!(c.answer(1).await, answer("Done", 1));
    c.send(json!({"type": "ShowApp", "request_id": 2, "token": null}))
        .await;
    assert_eq!(c.answer(2).await, answer("Done", 2));
    // While locked.
    rig.core.lock();
    assert_eq!(c.push().await, json!({"type": "Locked"}));
    c.send(show_app(3)).await;
    assert_eq!(c.answer(3).await, answer("Done", 3));
    // A token that is sent and unknown gets Unpaired and shows nothing.
    c.send(json!({"type": "ShowApp", "request_id": 4, "token": unknown_token()}))
        .await;
    assert_eq!(c.answer(4).await, answer("Unpaired", 4));
    c.send(json!({"type": "ShowApp", "request_id": 5, "token": token}))
        .await;
    assert_eq!(c.answer(5).await, answer("Done", 5));
    for _ in 0..4 {
        assert!(matches!(rig.next_ui().await, UiCall::ShowApp));
    }
    rig.no_ui_call();
}
