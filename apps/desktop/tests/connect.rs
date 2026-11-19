//! Tests of the connected-app socket server (`connect`; design 2026-11-19 §4.2, §5, §7.1, §7.3,
//! §7.4) over a real unix socket, with a fake UI.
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
    PairingReply, SEARCH_LIMIT,
};
use p2pass_desktop::core_api::{
    ClientId, ClientKind, ClientToken, Clock, Core, CoreConfig, Entry, EntryBody, EntryId,
    KdfParams, KeyStore, LABEL_LIMIT, Login, MAX_FRAME, NAME_LIMIT, VaultId, read_frame,
    write_frame,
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

    /// Saves a Login with `urls` in `vault`, through core.
    fn save(
        &self,
        vault: VaultId,
        title: &str,
        username: &str,
        password: &str,
        urls: &[&str],
    ) -> EntryId {
        let entry = Entry::new(EntryBody::Login(Login {
            title: title.into(),
            username: username.into(),
            password: password.into(),
            urls: urls.iter().map(|u| (*u).to_owned()).collect(),
            totp_secret: None,
            notes: String::new(),
        }));
        self.core.entry().save(vault, &entry).expect("save a Login")
    }

    /// The stored Login `entry` of `vault`.
    fn login(&self, vault: VaultId, entry: EntryId) -> Login {
        match self.core.entry().get(vault, entry).expect("the entry").body {
            EntryBody::Login(login) => login,
            _ => panic!("not a Login"),
        }
    }

    /// `connect::testing::after_core_call` on this rig's server.
    fn after_core_call(&self, hook: impl FnOnce(&Core) + Send + 'static) {
        connect::testing::after_core_call(self.server.as_ref().expect("started"), hook);
    }

    /// `connect::testing::after_final_check` on this rig's server.
    fn after_final_check(&self, hook: impl FnOnce(&Core) + Send + 'static) {
        connect::testing::after_final_check(self.server.as_ref().expect("started"), hook);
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

/// The lower-case hex of the UTF-8 bytes of `text`: a password on the wire.
fn hex(text: &str) -> String {
    text.bytes().map(|b| format!("{b:02x}")).collect()
}

/// The text of a password on the wire; it must be lower-case hex of UTF-8 bytes.
fn unhex(wire: &Value) -> String {
    let text = wire.as_str().expect("a password is a string");
    assert!(
        text.len().is_multiple_of(2)
            && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "not lower-case hex: {text}"
    );
    let bytes = (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect();
    String::from_utf8(bytes).expect("UTF-8")
}

fn list_matching(request_id: u64, token: &str, origin: &str) -> Value {
    json!({"type": "ListMatching", "request_id": request_id, "token": token, "origin": origin})
}

fn get_credential(
    request_id: u64,
    token: &str,
    vault: VaultId,
    entry: EntryId,
    origin: &str,
) -> Value {
    json!({"type": "GetCredential", "request_id": request_id, "token": token,
        "vault_id": vault.to_hex(), "entry_id": entry.to_hex(), "origin": origin})
}

fn popup_search(request_id: u64, token: &str, query: &str) -> Value {
    json!({"type": "PopupSearch", "request_id": request_id, "token": token, "query": query})
}

/// `password` and `current_password` in plain text; they go out as hex.
fn check_login(
    request_id: u64,
    token: &str,
    origin: &str,
    username: &str,
    password: &str,
    current_password: Option<&str>,
) -> Value {
    json!({"type": "CheckLogin", "request_id": request_id, "token": token, "origin": origin,
        "username": username, "password": hex(password),
        "current_password": current_password.map(hex)})
}

fn save_credential(
    request_id: u64,
    token: &str,
    origin: &str,
    vault: VaultId,
    username: &str,
    password: &str,
) -> Value {
    json!({"type": "SaveCredential", "request_id": request_id, "token": token, "origin": origin,
        "vault_id": vault.to_hex(), "username": username, "password": hex(password)})
}

fn update_password(
    request_id: u64,
    token: &str,
    (vault, entry): (VaultId, EntryId),
    origin: &str,
    username: &str,
    password: &str,
) -> Value {
    json!({"type": "UpdatePassword", "request_id": request_id, "token": token,
        "vault_id": vault.to_hex(), "entry_id": entry.to_hex(), "origin": origin,
        "username": username, "password": hex(password)})
}

fn open_entry(request_id: u64, token: &str, vault: VaultId, entry: EntryId) -> Value {
    json!({"type": "OpenEntry", "request_id": request_id, "token": token,
        "vault_id": vault.to_hex(), "entry_id": entry.to_hex()})
}

/// `request` with another `request_id`.
fn with_id(mut request: Value, request_id: u64) -> Value {
    request["request_id"] = json!(request_id);
    request
}

/// One item of `Matches`, `SearchResults` or `LoginCheck`; `secure: None` leaves the key out.
fn item(
    (vault, vault_name): (VaultId, &str),
    entry: EntryId,
    title: &str,
    username: &str,
    secure: Option<bool>,
) -> Value {
    let mut item = json!({"vault_id": vault.to_hex(), "vault_name": vault_name,
        "entry_id": entry.to_hex(), "title": title, "username": username});
    if let Some(secure) = secure {
        item["secure"] = json!(secure);
    }
    item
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

// --- Entry messages ---

/// A password with a quote, a backslash, an accent and an emoji: none may reach the wire as a
/// JSON escape.
const TRICKY: &str = "q\"uo\\te é 🔑";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn list_matching_answers_items_with_secure() {
    let rig = Rig::new();
    let (_, token) = rig.browser(&[rig.a]);
    let secure = rig.save(
        rig.a,
        "Secure",
        "alice",
        "pw-1",
        &["https://example.com/login"],
    );
    let plain = rig.save(rig.a, "Plain", "bob", "pw-2", &["http://example.com"]);
    // B is not in the client's set.
    rig.save(rig.b, "Other", "carol", "pw-3", &["https://example.com"]);
    let mut c = rig.client().await;
    c.send(list_matching(1, &token, "https://example.com"))
        .await;
    assert_eq!(
        c.answer(1).await,
        json!({"type": "Matches", "request_id": 1, "items": [
            item((rig.a, "Work"), secure, "Secure", "alice", Some(true)),
        ]})
    );
    c.send(list_matching(2, &token, "http://example.com")).await;
    assert_eq!(
        c.answer(2).await,
        json!({"type": "Matches", "request_id": 2, "items": [
            item((rig.a, "Work"), plain, "Plain", "bob", Some(false)),
        ]})
    );
    // An origin that does not parse is refused; the connection stays open.
    let bad = [
        "ftp://example.com",
        "example.com",
        "https://example.com/",
        "HTTPS://example.com",
        "null",
    ];
    for (id, origin) in (3..).zip(bad) {
        c.send(list_matching(id, &token, origin)).await;
        assert_eq!(c.answer(id).await, answer("Refused", id), "{origin}");
    }
    c.send(show_app(9)).await;
    assert_eq!(c.answer(9).await, answer("Done", 9));
}

/// Base spec §12: a credential listed for `a.example` is refused for `b.example`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn credential_listed_for_a_refused_for_b() {
    let rig = Rig::new();
    let (_, token) = rig.browser(&[rig.a]);
    let e = rig.save(rig.a, "A site", "alice", "secret-a", &["https://a.example"]);
    let mut c = rig.client().await;
    c.send(list_matching(1, &token, "https://a.example")).await;
    assert_eq!(
        c.answer(1).await,
        json!({"type": "Matches", "request_id": 1, "items": [
            item((rig.a, "Work"), e, "A site", "alice", Some(true)),
        ]})
    );
    c.send(list_matching(2, &token, "https://b.example")).await;
    assert_eq!(
        c.answer(2).await,
        json!({"type": "Matches", "request_id": 2, "items": []})
    );
    c.send(get_credential(3, &token, rig.a, e, "https://a.example"))
        .await;
    assert_eq!(
        c.answer(3).await,
        json!({"type": "Credential", "request_id": 3, "username": "alice",
            "password": hex("secret-a")})
    );
    c.send(get_credential(4, &token, rig.a, e, "https://b.example"))
        .await;
    assert_eq!(c.answer(4).await, answer("Refused", 4));
    // An origin that does not parse is refused too.
    c.send(get_credential(5, &token, rig.a, e, "a.example"))
        .await;
    assert_eq!(c.answer(5).await, answer("Refused", 5));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn credential_hex_roundtrip() {
    let rig = Rig::new();
    let (_, token) = rig.browser(&[rig.a]);
    let e = rig.save(rig.a, "Tricky", "ünï \"user\"", TRICKY, &[ORIGIN]);
    let mut c = rig.client().await;
    c.send(get_credential(1, &token, rig.a, e, ORIGIN)).await;
    let got = c.answer(1).await;
    assert_eq!(got["type"], "Credential", "{got}");
    assert_eq!(got["username"], "ünï \"user\"");
    assert_eq!(unhex(&got["password"]), TRICKY);
    // The other way: the hex of a SaveCredential is stored as the password itself.
    c.send(save_credential(2, &token, ORIGIN, rig.a, "me", TRICKY))
        .await;
    let saved = c.answer(2).await;
    assert_eq!(saved["type"], "Saved", "{saved}");
    let saved = EntryId::from_hex(saved["entry_id"].as_str().unwrap()).unwrap();
    assert_eq!(rig.login(rig.a, saved).password, TRICKY);
    c.send(get_credential(3, &token, rig.a, saved, ORIGIN))
        .await;
    assert_eq!(unhex(&c.answer(3).await["password"]), TRICKY);
}

/// A request for a vault outside the client's set gets `NotFound`, the answer for an entry that
/// does not exist (design §5). The same requests in vault A are the control.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn entry_of_other_vault_is_not_found() {
    let mut rig = Rig::new();
    let (_, token) = rig.browser(&[rig.a]);
    let mine = rig.save(rig.a, "Mine", "alice", "pw-a", &[ORIGIN]);
    let theirs = rig.save(rig.b, "Theirs", "alice", "pw-b", &[ORIGIN]);
    let mut c = rig.client().await;
    c.send(get_credential(1, &token, rig.a, mine, ORIGIN)).await;
    assert_eq!(c.answer(1).await["type"], "Credential");
    c.send(open_entry(2, &token, rig.a, mine)).await;
    assert_eq!(c.answer(2).await, answer("Done", 2));
    match rig.next_ui().await {
        UiCall::OpenEntry(v, e) => assert_eq!((v, e), (rig.a, mine)),
        other => panic!("expected OpenEntry, got {other:?}"),
    }
    c.send(update_password(
        3,
        &token,
        (rig.a, mine),
        ORIGIN,
        "alice",
        "new-a",
    ))
    .await;
    assert_eq!(c.answer(3).await, answer("Updated", 3));
    // Vault B.
    c.send(get_credential(4, &token, rig.b, theirs, ORIGIN))
        .await;
    assert_eq!(c.answer(4).await, answer("NotFound", 4));
    c.send(open_entry(5, &token, rig.b, theirs)).await;
    assert_eq!(c.answer(5).await, answer("NotFound", 5));
    c.send(update_password(
        6,
        &token,
        (rig.b, theirs),
        ORIGIN,
        "alice",
        "new-b",
    ))
    .await;
    assert_eq!(c.answer(6).await, answer("NotFound", 6));
    assert_eq!(rig.login(rig.b, theirs).password, "pw-b");
    // B's entry asked in vault A, and an entry that does not exist.
    let missing = EntryId([9; 16]);
    c.send(get_credential(7, &token, rig.a, theirs, ORIGIN))
        .await;
    assert_eq!(c.answer(7).await, answer("NotFound", 7));
    c.send(get_credential(8, &token, rig.a, missing, ORIGIN))
        .await;
    assert_eq!(c.answer(8).await, answer("NotFound", 8));
    c.send(open_entry(9, &token, rig.a, missing)).await;
    assert_eq!(c.answer(9).await, answer("NotFound", 9));
    rig.no_ui_call();
}

/// `PopupSearch` sends at most `SEARCH_LIMIT` items and drops items from the end while the frame
/// would pass 1 MiB. Titles are at most `NAME_LIMIT` bytes, so long usernames (ruling R2) push
/// the frame over the limit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn search_truncates_at_one_mib() {
    let rig = Rig::new();
    let (_, token) = rig.browser(&[rig.a]);
    // 50 that fit: 512-byte titles and 512-byte usernames.
    let name = "u".repeat(NAME_LIMIT);
    for i in 0..SEARCH_LIMIT {
        let mut title = format!("fit {i:02} ");
        title.push_str(&"x".repeat(NAME_LIMIT - title.len()));
        rig.save(rig.a, &title, &name, "pw", &[ORIGIN]);
    }
    // 50 that do not: 40,000-byte usernames, about 2 MB together.
    let long = "v".repeat(40_000);
    for i in 0..SEARCH_LIMIT {
        rig.save(rig.a, &format!("big {i:02}"), &long, "pw", &[ORIGIN]);
    }
    let mut c = rig.client().await;
    c.send(popup_search(1, &token, "fit")).await;
    let fit = c.answer(1).await;
    assert_eq!(fit["type"], "SearchResults", "{}", fit["type"]);
    assert_eq!(fit["truncated"], false);
    let items = fit["items"].as_array().unwrap();
    assert_eq!(items.len(), SEARCH_LIMIT);
    // Search results have no origin, so no `secure`.
    assert!(items.iter().all(|i| i.get("secure").is_none()));
    assert!(
        items
            .iter()
            .all(|i| i["title"].as_str().unwrap().len() == NAME_LIMIT)
    );

    c.send(popup_search(2, &token, "big")).await;
    let big = c.answer(2).await;
    assert_eq!(big["type"], "SearchResults", "{}", big["type"]);
    assert_eq!(big["truncated"], true);
    let items = big["items"].as_array().unwrap();
    let kept = items.len();
    assert!(kept > 0 && kept < SEARCH_LIMIT, "{kept} items");
    // The first items of the sorted list.
    let titles: Vec<&str> = items.iter().map(|i| i["title"].as_str().unwrap()).collect();
    let expected: Vec<String> = (0..kept).map(|i| format!("big {i:02}")).collect();
    assert_eq!(titles, expected);
    // The frame fits, and one more item (they all have one size) would not.
    let frame = serde_json::to_vec(&big).unwrap().len();
    let one = serde_json::to_vec(&items[0]).unwrap().len();
    assert!(frame <= MAX_FRAME, "{frame} bytes");
    assert!(
        frame + 1 + one > MAX_FRAME,
        "{frame} bytes, one more item {one}"
    );
}

/// The cases a, b, d and f of `ConnectedApi::check_login` (Task 4) through the socket.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn check_login_each_status() {
    let rig = Rig::new();
    let (_, token) = rig.browser(&[rig.a]);
    let x = rig.save(rig.a, "X", "alice", "old-x", &[ORIGIN]);
    rig.save(rig.a, "Y", "bob", "pw-y", &[ORIGIN]);
    // B is not in the client's set: its Login never counts.
    rig.save(rig.b, "Z", "alice", "pw-b", &[ORIGIN]);
    let x_item = item((rig.a, "Work"), x, "X", "alice", Some(true));
    let mut c = rig.client().await;
    let cases = [
        // (a) the username and its password
        (
            check_login(1, &token, ORIGIN, "alice", "old-x", None),
            "Known",
            json!([]),
        ),
        // (b) the username with another password
        (
            check_login(2, &token, ORIGIN, "alice", "other", None),
            "Changed",
            json!([x_item]),
        ),
        // (d) no username; the current password is X's, the new one is already Y's
        (
            check_login(3, &token, ORIGIN, "", "pw-y", Some("old-x")),
            "Changed",
            json!([x_item]),
        ),
        // (f) no username, an unknown password
        (
            check_login(4, &token, ORIGIN, "", "unknown", None),
            "New",
            json!([]),
        ),
    ];
    for (request, status, items) in cases {
        let id = request["request_id"].as_u64().unwrap();
        c.send(request).await;
        assert_eq!(
            c.answer(id).await,
            json!({"type": "LoginCheck", "request_id": id, "status": status, "items": items})
        );
    }
    c.send(check_login(
        5,
        &token,
        "ftp://example.com",
        "alice",
        "old-x",
        None,
    ))
    .await;
    assert_eq!(c.answer(5).await, answer("Refused", 5));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn save_then_list() {
    let rig = Rig::new();
    let (_, token) = rig.browser(&[rig.a]);
    let mut c = rig.client().await;
    c.send(save_credential(1, &token, ORIGIN, rig.a, "me", "pw"))
        .await;
    let saved = c.answer(1).await;
    assert_eq!(saved["type"], "Saved", "{saved}");
    let entry = EntryId::from_hex(saved["entry_id"].as_str().unwrap()).unwrap();
    c.send(list_matching(2, &token, ORIGIN)).await;
    assert_eq!(
        c.answer(2).await,
        json!({"type": "Matches", "request_id": 2, "items": [
            item((rig.a, "Work"), entry, "example.com", "me", Some(true)),
        ]})
    );
    assert_eq!(
        rig.login(rig.a, entry),
        Login {
            title: "example.com".into(),
            username: "me".into(),
            password: "pw".into(),
            urls: vec![ORIGIN.into()],
            totp_secret: None,
            notes: String::new(),
        }
    );
    // A vault outside the set, an origin that does not parse.
    c.send(save_credential(3, &token, ORIGIN, rig.b, "me", "pw"))
        .await;
    assert_eq!(c.answer(3).await, answer("NotFound", 3));
    c.send(save_credential(
        4,
        &token,
        "https://example.com/",
        rig.a,
        "me",
        "pw",
    ))
    .await;
    assert_eq!(c.answer(4).await, answer("Refused", 4));
    // Neither wrote a Login.
    c.send(popup_search(5, &token, "example")).await;
    assert_eq!(c.answer(5).await["items"].as_array().map(Vec::len), Some(1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn update_then_previous_password() {
    let rig = Rig::new();
    let (_, token) = rig.browser(&[rig.a]);
    let e = rig.save(rig.a, "Site", "alice", "old", &[ORIGIN]);
    let mut c = rig.client().await;
    c.send(update_password(
        1,
        &token,
        (rig.a, e),
        ORIGIN,
        "alice",
        "new",
    ))
    .await;
    assert_eq!(c.answer(1).await, answer("Updated", 1));
    c.send(get_credential(2, &token, rig.a, e, ORIGIN)).await;
    assert_eq!(unhex(&c.answer(2).await["password"]), "new");
    let previous = rig
        .core
        .entry()
        .previous_password(rig.a, e)
        .unwrap()
        .expect("a previous password");
    assert_eq!(previous.password.as_str(), "old");
    // The checks of the password patch: another username, another site, a bad origin.
    c.send(update_password(
        3,
        &token,
        (rig.a, e),
        ORIGIN,
        "bob",
        "newer",
    ))
    .await;
    assert_eq!(c.answer(3).await, answer("Changed", 3));
    let other = "https://other.example";
    c.send(update_password(
        4,
        &token,
        (rig.a, e),
        other,
        "alice",
        "newer",
    ))
    .await;
    assert_eq!(c.answer(4).await, answer("Refused", 4));
    c.send(update_password(
        5,
        &token,
        (rig.a, e),
        "other",
        "alice",
        "newer",
    ))
    .await;
    assert_eq!(c.answer(5).await, answer("Refused", 5));
    assert_eq!(rig.login(rig.a, e).password, "new");
    // A deleted entry.
    rig.core.entry().delete(rig.a, e).unwrap();
    c.send(update_password(
        6,
        &token,
        (rig.a, e),
        ORIGIN,
        "alice",
        "newer",
    ))
    .await;
    assert_eq!(c.answer(6).await, answer("NotFound", 6));
}

/// The requests whose answers carry vault data, each with its answer type: a Login of vault A
/// for each.
fn data_requests(token: &str, vault: VaultId, entry: EntryId) -> Vec<(&'static str, Value)> {
    vec![
        ("Matches", list_matching(0, token, ORIGIN)),
        ("Credential", get_credential(0, token, vault, entry, ORIGIN)),
        ("SearchResults", popup_search(0, token, "site")),
        // `Changed`, so the answer has an item of A.
        (
            "LoginCheck",
            check_login(0, token, ORIGIN, "alice", "other", None),
        ),
    ]
}

/// The answer of `kind` with data: `Credential`, `Status` with vaults, or an answer with a
/// non-empty item list.
fn has_data(got: &Value, kind: &str) {
    assert_eq!(got["type"], kind, "{got}");
    match kind {
        "Credential" => {}
        "Status" => assert!(!got["vaults"].as_array().unwrap().is_empty(), "{got}"),
        _ => assert!(!got["items"].as_array().unwrap().is_empty(), "{got}"),
    }
}

/// A hook that runs `change`, then waits until the test sends on the returned channel (at most
/// `WAIT`).
fn paused(
    change: impl FnOnce(&Core) + Send + 'static,
) -> (
    impl FnOnce(&Core) + Send + 'static,
    std::sync::mpsc::Sender<()>,
) {
    let (resume, wait) = std::sync::mpsc::channel();
    let hook = move |core: &Core| {
        change(core);
        let _ = wait.recv_timeout(WAIT);
    };
    (hook, resume)
}

/// Vault A leaves the client's set after the core call and before the final check: the answer
/// is `NotFound`, not the data of A (design §4.2).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn answer_after_acl_change_is_not_found() {
    let rig = Rig::new();
    let (client, token) = rig.browser(&[rig.a]);
    let e = rig.save(rig.a, "Site", "alice", "pw", &[ORIGIN]);
    let mut c = rig.client().await;
    let mut id = 0;
    for (kind, request) in data_requests(&token, rig.a, e) {
        // The control: without the hook, the data comes.
        id += 1;
        c.send(with_id(request.clone(), id)).await;
        has_data(&c.answer(id).await, kind);
        let b = rig.b;
        rig.after_core_call(move |core| core.clients().set_vaults(client, &[b]).unwrap());
        id += 1;
        c.send(with_id(request, id)).await;
        assert_eq!(c.answer(id).await, answer("NotFound", id), "{kind}");
        assert_eq!(c.push().await, json!({"type": "AclChanged"}));
        rig.core.clients().set_vaults(client, &[rig.a]).unwrap();
        assert_eq!(c.push().await, json!({"type": "AclChanged"}));
    }
}

/// The core locks after the core call and before the final check: the answer is `Locked`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn answer_after_lock_is_locked() {
    let rig = Rig::new();
    let (_, token) = rig.browser(&[rig.a]);
    let e = rig.save(rig.a, "Site", "alice", "pw", &[ORIGIN]);
    let mut c = rig.client().await;
    let mut id = 0;
    for (kind, request) in data_requests(&token, rig.a, e) {
        id += 1;
        c.send(with_id(request.clone(), id)).await;
        has_data(&c.answer(id).await, kind);
        rig.after_core_call(Core::lock);
        id += 1;
        c.send(with_id(request, id)).await;
        assert_eq!(c.answer(id).await, answer("Locked", id), "{kind}");
        assert_eq!(c.push().await, json!({"type": "Locked"}));
        rig.core.unlock(PASSWORD).unwrap();
        assert_eq!(c.push().await, json!({"type": "Unlocked"}));
    }
}

/// A vault leaves the set after the read of `Status`: the answer has only the vaults that are
/// still in the set (design §4.2 gives `Status` no `NotFound`), and `AclChanged` follows.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn status_after_acl_change() {
    let rig = Rig::new();
    let (client, token) = rig.browser(&[rig.a, rig.b]);
    let mut c = rig.client().await;
    c.send(status(1, &token)).await;
    assert_eq!(
        c.answer(1).await,
        json!({"type": "Status", "request_id": 1, "locked": false, "vaults": [
            {"vault_id": rig.b.to_hex(), "name": "Home"},
            {"vault_id": rig.a.to_hex(), "name": "Work"},
        ]})
    );
    let b = rig.b;
    rig.after_core_call(move |core| core.clients().set_vaults(client, &[b]).unwrap());
    c.send(status(2, &token)).await;
    assert_eq!(
        c.answer(2).await,
        json!({"type": "Status", "request_id": 2, "locked": false, "vaults": [
            {"vault_id": rig.b.to_hex(), "name": "Home"},
        ]})
    );
    assert_eq!(c.push().await, json!({"type": "AclChanged"}));
}

/// The core locks after the read of `Status`: the locked answer, with no vaults.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn status_after_lock() {
    let rig = Rig::new();
    let (_, token) = rig.browser(&[rig.a]);
    let mut c = rig.client().await;
    rig.after_core_call(Core::lock);
    c.send(status(1, &token)).await;
    assert_eq!(
        c.answer(1).await,
        json!({"type": "Status", "request_id": 1, "locked": true, "vaults": []})
    );
    assert_eq!(c.push().await, json!({"type": "Locked"}));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn open_entry_calls_ui() {
    let mut rig = Rig::new();
    let (_, token) = rig.browser(&[rig.a]);
    let e = rig.save(rig.a, "Site", "alice", "pw", &[ORIGIN]);
    let mut c = rig.client().await;
    c.send(open_entry(1, &token, rig.a, e)).await;
    assert_eq!(c.answer(1).await, answer("Done", 1));
    match rig.next_ui().await {
        UiCall::OpenEntry(v, opened) => assert_eq!((v, opened), (rig.a, e)),
        other => panic!("expected OpenEntry, got {other:?}"),
    }
    // While locked: no window.
    rig.core.lock();
    assert_eq!(c.push().await, json!({"type": "Locked"}));
    c.send(open_entry(2, &token, rig.a, e)).await;
    assert_eq!(c.answer(2).await, answer("Locked", 2));
    rig.no_ui_call();
}

/// The "Locked" column of design §5: every entry message gets `Locked` while the core is locked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn entry_messages_while_locked_are_locked() {
    let rig = Rig::new();
    let (_, token) = rig.browser(&[rig.a]);
    let e = rig.save(rig.a, "Site", "alice", "pw", &[ORIGIN]);
    let mut c = rig.client().await;
    // An answer first: then the server has the connection, and the lock push reaches it.
    c.send(show_app(8)).await;
    assert_eq!(c.answer(8).await, answer("Done", 8));
    rig.core.lock();
    assert_eq!(c.push().await, json!({"type": "Locked"}));
    let requests = [
        list_matching(1, &token, ORIGIN),
        get_credential(2, &token, rig.a, e, ORIGIN),
        popup_search(3, &token, "site"),
        check_login(4, &token, ORIGIN, "alice", "pw", None),
        save_credential(5, &token, ORIGIN, rig.a, "me", "pw"),
        update_password(6, &token, (rig.a, e), ORIGIN, "alice", "new"),
        open_entry(7, &token, rig.a, e),
    ];
    for request in requests {
        let id = request["request_id"].as_u64().unwrap();
        let kind = request["type"].clone();
        c.send(request).await;
        assert_eq!(c.answer(id).await, answer("Locked", id), "{kind}");
    }
}

/// The core locks after the final check of a data answer, and the `Locked` push goes out while
/// the answer waits: the answer after the push has no data (design §4.2, review F1).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_data_after_lock_push() {
    let rig = Rig::new();
    let (_, token) = rig.browser(&[rig.a]);
    let e = rig.save(rig.a, "Site", "alice", "pw", &[ORIGIN]);
    let mut requests = data_requests(&token, rig.a, e);
    requests.push(("Status", status(0, &token)));
    let mut c = rig.client().await;
    let mut id = 0;
    for (kind, request) in requests {
        id += 1;
        c.send(with_id(request.clone(), id)).await;
        has_data(&c.answer(id).await, kind);
        let (hook, resume) = paused(Core::lock);
        rig.after_final_check(hook);
        id += 1;
        c.send(with_id(request, id)).await;
        // The push comes first: the answer waits in the hook.
        assert_eq!(c.next().await, Some(json!({"type": "Locked"})), "{kind}");
        resume.send(()).unwrap();
        let expected = if kind == "Status" {
            json!({"type": "Status", "request_id": id, "locked": true, "vaults": []})
        } else {
            answer("Locked", id)
        };
        assert_eq!(c.next().await, Some(expected), "{kind}");
        rig.core.unlock(PASSWORD).unwrap();
        assert_eq!(c.next().await, Some(json!({"type": "Unlocked"})));
    }
}

/// Vault A leaves the client's set after the final check of a data answer, and the
/// `AclChanged` push goes out while the answer waits: the answer after the push has no data of
/// A (for `Status`: the set without A).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_data_after_acl_push() {
    let rig = Rig::new();
    let (client, token) = rig.browser(&[rig.a]);
    let e = rig.save(rig.a, "Site", "alice", "pw", &[ORIGIN]);
    let mut requests = data_requests(&token, rig.a, e);
    requests.push(("Status", status(0, &token)));
    let mut c = rig.client().await;
    let mut id = 0;
    for (kind, request) in requests {
        id += 1;
        c.send(with_id(request.clone(), id)).await;
        has_data(&c.answer(id).await, kind);
        let b = rig.b;
        let (hook, resume) = paused(move |core| core.clients().set_vaults(client, &[b]).unwrap());
        rig.after_final_check(hook);
        id += 1;
        c.send(with_id(request, id)).await;
        assert_eq!(
            c.next().await,
            Some(json!({"type": "AclChanged"})),
            "{kind}"
        );
        resume.send(()).unwrap();
        let expected = if kind == "Status" {
            json!({"type": "Status", "request_id": id, "locked": false, "vaults": []})
        } else {
            answer("NotFound", id)
        };
        assert_eq!(c.next().await, Some(expected), "{kind}");
        rig.core.clients().set_vaults(client, &[rig.a]).unwrap();
        assert_eq!(c.next().await, Some(json!({"type": "AclChanged"})));
    }
}

/// A lock and an unlock after the final check: the answer is checked again after the pushes,
/// that check passes, and the data goes out after them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn data_after_a_new_check_passes() {
    let rig = Rig::new();
    let (_, token) = rig.browser(&[rig.a]);
    let e = rig.save(rig.a, "Site", "alice", "pw", &[ORIGIN]);
    let mut c = rig.client().await;
    let (hook, resume) = paused(Core::lock);
    rig.after_final_check(hook);
    c.send(list_matching(1, &token, ORIGIN)).await;
    assert_eq!(c.next().await, Some(json!({"type": "Locked"})));
    rig.core.unlock(PASSWORD).unwrap();
    assert_eq!(c.next().await, Some(json!({"type": "Unlocked"})));
    resume.send(()).unwrap();
    assert_eq!(
        c.next().await,
        Some(json!({"type": "Matches", "request_id": 1, "items": [
            item((rig.a, "Work"), e, "Site", "alice", Some(true)),
        ]}))
    );
}
