//! Phase-1B acceptance: two cores pair through an invite and converge, through the public API
//! and the in-memory transport only (plan 1B Task 9).
//!
//! Time. The test runs on tokio's paused clock (`start_paused`, the default current-thread
//! runtime). The runtime moves the clock only when every task waits, and then only to the next
//! timer. So every frame exchange, which needs no timer, is over before a sleep or a backoff
//! timer ends. After a heal the backoff timer of the scheduler drives the retry (a heal sends no
//! event, and the test does not call `sync_now`, which would dial at once); the paused clock
//! makes that wait, and each "nothing happens" sleep, cost no real time. Every wait is bounded
//! by `WAIT` of tokio time, so a broken node fails the test instead of hanging it.

use std::collections::BTreeSet;
use std::future::Future;
use std::path::Path;
use std::time::Duration;

use p2pass_core::keystore::{KeyStore, MemoryKeyStore};
use p2pass_core::model::{
    Card, Entry, EntryBody, Folder, Identity, Login, Passkey, Secret, SecretField, SecretValue,
    SshKey,
};
use p2pass_core::transport::mem::{MemNetwork, MemTransport};
use p2pass_core::{
    Clock, Core, CoreConfig, CoreEvent, EntryId, Error, FolderFilter, KdfParams, MemberInfo, Node,
    PathKind, PeerId, SyncStatus, VaultId,
};
use tokio::sync::broadcast::{self, error::RecvError};

const NOW_MS: u64 = 1_800_000_000_000;
const PASSWORD: &str = "correct horse battery staple";
/// Bound on every wait, in tokio time. The longest wait the test expects is a few seconds of
/// backoff after a heal.
const WAIT: Duration = Duration::from_secs(60);
/// Longer than the highest retry base (5 min): what has not happened after it does not happen.
const QUIET: Duration = Duration::from_secs(600);

/// A new device: its own database, key store and clock, set up with `PASSWORD`.
fn set_up(dir: &Path, device_name: &str) -> Core {
    let (clock, _) = Clock::manual(NOW_MS);
    let core = Core::open(CoreConfig {
        db_path: dir.join("p2pass.db"),
        keystore: KeyStore::Memory(MemoryKeyStore::default()),
        kdf: KdfParams::TEST,
        clock,
        device_name: device_name.into(),
    })
    .expect("core opens");
    core.setup(PASSWORD).expect("setup");
    core
}

fn start(net: &MemNetwork, core: &Core) -> Node<MemTransport> {
    Node::start(core.clone(), net.transport(core.peer_id()))
}

async fn bounded<T>(what: &str, f: impl Future<Output = T>) -> T {
    tokio::time::timeout(WAIT, f)
        .await
        .unwrap_or_else(|_| panic!("timed out: {what}"))
}

/// Waits until `pred` holds for the sync status of `vault`, woken by core events.
async fn wait_status(
    node: &Node<MemTransport>,
    vault: VaultId,
    what: &str,
    pred: impl Fn(&SyncStatus) -> bool,
) {
    let mut events = node.core().events();
    bounded(what, async {
        while !pred(&node.sync_status(vault)) {
            match events.recv().await {
                Ok(_) | Err(RecvError::Lagged(_)) => {}
                Err(RecvError::Closed) => panic!("core events closed"),
            }
        }
    })
    .await;
}

async fn in_sync(node: &Node<MemTransport>, vault: VaultId, who: &str) {
    wait_status(node, vault, &format!("{who} in sync"), |s| {
        *s == SyncStatus::InSync
    })
    .await;
}

async fn no_peers(node: &Node<MemTransport>, vault: VaultId, who: &str) {
    wait_status(node, vault, &format!("{who} sees no peer"), |s| {
        *s == SyncStatus::NoPeers
    })
    .await;
}

/// Waits until `vault` on `node` is paused with `peer` as its one relay-only member.
async fn paused(node: &Node<MemTransport>, vault: VaultId, peer: PeerId, who: &str) {
    wait_status(node, vault, &format!("{who} paused"), |s| {
        paused_peers(s) == Some(vec![peer])
    })
    .await;
}

fn paused_peers(s: &SyncStatus) -> Option<Vec<PeerId>> {
    match s {
        SyncStatus::Paused { relay_only } => Some(relay_only.iter().map(|m| m.peer).collect()),
        _ => None,
    }
}

/// `Paused` with `peer` (named `name`) as the one relay-only member.
fn paused_by(peer: PeerId, name: &str) -> SyncStatus {
    SyncStatus::Paused {
        relay_only: vec![MemberInfo {
            peer,
            name: Some(name.into()),
            is_self: false,
        }],
    }
}

/// Polls `cond` every 5 ms of tokio time.
async fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
    bounded(what, async {
        while !cond() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
}

/// The next `JoinConfirm` in `events`.
async fn next_join_confirm(events: &mut broadcast::Receiver<CoreEvent>) -> CoreEvent {
    loop {
        match events.recv().await {
            Ok(e @ CoreEvent::JoinConfirm { .. }) => return e,
            Ok(_) => {}
            Err(e) => panic!("core events of the inviter: {e}"),
        }
    }
}

fn login(title: &str, password: &str) -> Entry {
    Entry::new(EntryBody::Login(Login {
        title: title.into(),
        username: "ala".into(),
        password: password.into(),
        urls: vec![format!("https://{title}.example")],
        totp_secret: None,
        notes: String::new(),
    }))
}

/// Reads `id`, changes its body with `change`, saves it, and returns the saved body.
fn edit(
    core: &Core,
    vault: VaultId,
    id: EntryId,
    change: impl FnOnce(&mut EntryBody),
) -> EntryBody {
    let mut entry = core.entry().get(vault, id).expect("get before the edit");
    change(&mut entry.body);
    core.entry().save(vault, &entry).expect("save the edit");
    entry.body
}

fn set_password(body: &mut EntryBody, password: &str) {
    let EntryBody::Login(l) = body else {
        panic!("not a login");
    };
    l.password = password.into();
}

fn set_env_text(body: &mut EntryBody, text: &str) {
    let EntryBody::Secret(s) = body else {
        panic!("not a secret");
    };
    s.fields[0].value = SecretValue::Text(text.into());
}

fn get(core: &Core, vault: VaultId, id: EntryId) -> Entry {
    core.entry().get(vault, id).expect("get")
}

fn gone(core: &Core, vault: VaultId, id: EntryId) -> bool {
    matches!(core.entry().get(vault, id), Err(Error::NotFound))
}

/// The lost-version warning of `id` in the entry list (§4.4).
fn lost_version(core: &Core, vault: VaultId, id: EntryId) -> bool {
    core.entry()
        .list(vault, FolderFilter::All)
        .expect("list")
        .into_iter()
        .find(|s| s.id == id)
        .expect("the entry is listed")
        .lost_version
}

fn member_ids(core: &Core, vault: VaultId) -> BTreeSet<PeerId> {
    core.vault()
        .members(vault)
        .expect("members")
        .into_iter()
        .map(|m| m.peer)
        .collect()
}

/// Both devices hold the same vault: summary, entry list, folders, and every entry in `ids`
/// field for field.
fn assert_same_vault(a: &Core, b: &Core, vault: VaultId, ids: &[EntryId]) {
    let summary = |core: &Core| {
        core.vault()
            .list()
            .expect("vault list")
            .into_iter()
            .find(|v| v.id == vault)
            .expect("the vault is listed")
    };
    assert_eq!(summary(b), summary(a), "vault summary");
    assert_eq!(
        b.entry().list(vault, FolderFilter::All).expect("list on B"),
        a.entry().list(vault, FolderFilter::All).expect("list on A"),
        "entry list"
    );
    assert_eq!(
        b.entry().folders(vault).expect("folders on B"),
        a.entry().folders(vault).expect("folders on A"),
        "folders"
    );
    for id in ids {
        assert_eq!(get(b, vault, *id), get(a, vault, *id), "entry {id:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn two_cores_pair_and_converge() {
    let (dir_a, dir_b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());

    // --- 1. A sets up and fills "Shared"; B sets up; they pair. ---

    let a = set_up(dir_a.path(), "A device");
    let vault = a.vault().create("Shared").expect("create Shared");
    let big: Vec<u8> = (0..20 * 1024).map(|i| (i * 31 % 251) as u8).collect();
    let folder = Entry::new(EntryBody::Folder(Folder { name: "Dev".into() }));
    let mut bank = login("bank", "s3cret");
    bank.folder = Some(folder.entry_id);
    let ssh = Entry::new(EntryBody::SshKey(SshKey {
        title: "Server key".into(),
        private_key_pem:
            "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n".into(),
        public_key: "ssh-ed25519 AAAA test".into(),
        comment: "test@host".into(),
        confirm_on_use: true,
    }));
    let card = Entry::new(EntryBody::Card(Card {
        title: "Visa".into(),
        holder: "A Lapytskyi".into(),
        number: "4111111111111111".into(),
        expiry: "12/30".into(),
        cvv: "123".into(),
        notes: "n".into(),
    }));
    let identity = Entry::new(EntryBody::Identity(Identity {
        title: "Me".into(),
        first_name: "Anatolii".into(),
        middle_name: String::new(),
        last_name: "Lapytskyi".into(),
        company: "Co".into(),
        address_line1: "Street 1".into(),
        address_line2: String::new(),
        city: "Aarhus".into(),
        region: String::new(),
        postal_code: "8000".into(),
        country: "DK".into(),
        phone: "+45 1".into(),
        email: "a@example.org".into(),
        notes: String::new(),
    }));
    let passkey = Entry::new(EntryBody::Passkey(Passkey {
        rp_id: "example.org".into(),
        rp_name: "Example".into(),
        user_handle: vec![1, 2, 3, 4],
        user_name: "ala".into(),
        credential_id: vec![9; 16],
        private_key: vec![7; 48],
        created_at: NOW_MS - 1000,
    }));
    let secret = Entry::new(EntryBody::Secret(Secret {
        title: "Deploy secrets".into(),
        fields: vec![
            SecretField {
                name: "env file".into(),
                value: SecretValue::Text("API_KEY=first\nline two with ж\n".into()),
                concealed: true,
            },
            SecretField {
                name: "keystore".into(),
                value: SecretValue::Bytes(big.clone()),
                concealed: true,
            },
        ],
        notes: "rotate yearly".into(),
        confirm_on_use: true,
    }));
    let saved = [&folder, &bank, &ssh, &card, &identity, &passkey, &secret];
    for e in saved {
        assert_eq!(a.entry().save(vault, e).expect("save"), e.entry_id);
    }
    let ids: Vec<EntryId> = saved.iter().map(|e| e.entry_id).collect();

    let b = set_up(dir_b.path(), "B device");
    assert!(b.vault().list().expect("vault list").is_empty());
    let (pa, pb) = (a.peer_id(), b.peer_id());
    let net = MemNetwork::new();
    let (na, nb) = (start(&net, &a), start(&net, &b));

    // Invite → accept → both screens show one code → confirm → finish.
    let mut a_events = a.events();
    let ticket = na.invite().create(vault).expect("create the invite");
    let join = bounded("accept", nb.invite().accept(&ticket.code))
        .await
        .expect("accept");
    assert_eq!(join.vault_id(), vault);
    let CoreEvent::JoinConfirm {
        request,
        vault: confirm_vault,
        peer,
        device_name,
        vault_name,
        sas,
        relayed,
    } = bounded("JoinConfirm on A", next_join_confirm(&mut a_events)).await
    else {
        unreachable!("next_join_confirm returns a JoinConfirm");
    };
    assert_eq!(sas, join.sas(), "both screens show one code");
    assert_eq!(device_name, "B device");
    assert_eq!(vault_name, "Shared");
    assert_eq!(confirm_vault, vault);
    assert_eq!(peer, pb, "the joiner as the transport authenticated it");
    assert!(!relayed, "a direct join");
    na.invite().confirm(request, true);
    assert_eq!(
        bounded("finish", join.finish()).await.expect("finish"),
        vault
    );

    // B syncs at once: it lists "Shared" with every entry equal to A's.
    in_sync(&na, vault, "A").await;
    in_sync(&nb, vault, "B").await;
    for e in saved {
        let got = get(&a, vault, e.entry_id);
        assert_eq!(
            (got.body, got.folder),
            (e.body.clone(), e.folder),
            "A stores what it saved"
        );
    }
    assert_eq!(
        b.vault()
            .list()
            .expect("vault list")
            .iter()
            .map(|v| v.name.as_str())
            .collect::<Vec<_>>(),
        ["Shared"]
    );
    assert_same_vault(&a, &b, vault, &ids);
    assert_eq!(
        b.entry().list(vault, FolderFilter::All).unwrap().len(),
        6,
        "one entry of each user kind"
    );
    assert_eq!(
        b.entry()
            .list(vault, FolderFilter::Folder(folder.entry_id))
            .unwrap()
            .iter()
            .map(|s| s.id)
            .collect::<Vec<_>>(),
        [bank.entry_id]
    );
    let both = BTreeSet::from([pa, pb]);
    assert_eq!(member_ids(&a, vault), both);
    assert_eq!(member_ids(&b, vault), both);

    // --- 2. Edits in both directions, then a parallel offline edit of the Secret. ---

    // The live sessions carry B's edit of the Login to A and A's delete of the Card to B.
    let bank_on_b = edit(&b, vault, bank.entry_id, |body| {
        set_password(body, "changed on B");
    });
    a.entry()
        .delete(vault, card.entry_id)
        .expect("delete the card");
    wait_until("B's edit reaches A and A's delete reaches B", || {
        get(&a, vault, bank.entry_id).body == bank_on_b && gone(&b, vault, card.entry_id)
    })
    .await;

    net.set_reachable(pa, pb, false);
    // The sessions end and the next dial fails: neither side reaches the other.
    no_peers(&na, vault, "A").await;
    no_peers(&nb, vault, "B").await;
    let secret_on_a = edit(&a, vault, secret.entry_id, |body| {
        set_env_text(body, "API_KEY=from-a\n");
    });
    let secret_on_b = edit(&b, vault, secret.entry_id, |body| {
        set_env_text(body, "API_KEY=from-b\n");
    });
    net.set_reachable(pa, pb, true);
    in_sync(&na, vault, "A").await;
    in_sync(&nb, vault, "B").await;
    // One last-writer-wins result on both sides, and the other edit is a lost version.
    let winner = get(&a, vault, secret.entry_id);
    assert_eq!(
        get(&b, vault, secret.entry_id),
        winner,
        "same Secret on both"
    );
    assert!(
        winner.body == secret_on_a || winner.body == secret_on_b,
        "the winner is one of the two edits"
    );
    let EntryBody::Secret(s) = &winner.body else {
        panic!("not a secret");
    };
    assert_eq!(
        s.fields[1].value,
        SecretValue::Bytes(big.clone()),
        "20 KiB intact"
    );
    assert!(lost_version(&a, vault, secret.entry_id), "A warns");
    assert!(lost_version(&b, vault, secret.entry_id), "B warns");
    assert_eq!(na.sync_status(vault), SyncStatus::InSync);
    assert_eq!(nb.sync_status(vault), SyncStatus::InSync);
    assert!(gone(&a, vault, card.entry_id) && gone(&b, vault, card.entry_id));
    let ids: Vec<EntryId> = ids.into_iter().filter(|id| *id != card.entry_id).collect();
    assert_same_vault(&a, &b, vault, &ids);

    // --- 3. Only a relay connects them: relayed sync needs the opt-in of both (SQ5, SQ39). ---

    // Both vaults are direct only (the default): the direct-only sessions stop.
    net.set_path(pa, pb, PathKind::Relayed);
    paused(&na, vault, pb, "A").await;
    paused(&nb, vault, pa, "B").await;
    assert_eq!(na.sync_status(vault), paused_by(pb, "B device"));
    assert_eq!(nb.sync_status(vault), paused_by(pa, "A device"));
    let while_paused = login("while-paused", "pw");
    a.entry().save(vault, &while_paused).expect("save");

    // A allows relayed sync, B does not. A dials over the relay; B answers as to a stranger
    // (`Hello { vaults: [] }`), and A reads that as a relay refusal. Both stay paused.
    a.vault()
        .set_allow_relay(vault, true)
        .expect("A allows relays");
    tokio::time::sleep(QUIET).await;
    assert_eq!(na.sync_status(vault), paused_by(pb, "B device"));
    assert_eq!(nb.sync_status(vault), paused_by(pa, "A device"));
    assert!(gone(&b, vault, while_paused.entry_id), "nothing crossed");

    // B allows it too: the sync resumes over the relay, and a new edit crosses.
    b.vault()
        .set_allow_relay(vault, true)
        .expect("B allows relays");
    in_sync(&na, vault, "A").await;
    in_sync(&nb, vault, "B").await;
    assert_eq!(
        get(&b, vault, while_paused.entry_id),
        get(&a, vault, while_paused.entry_id)
    );
    let ssh_on_a = edit(&a, vault, ssh.entry_id, |body| {
        let EntryBody::SshKey(k) = body else {
            panic!("not an ssh key");
        };
        k.comment = "edited over the relay".into();
    });
    wait_until("the edit crosses the relay", || {
        get(&b, vault, ssh.entry_id).body == ssh_on_a
    })
    .await;

    // --- 4. A parallel offline edit of one Login: both warn of the lost version (§4.4). ---

    net.set_reachable(pa, pb, false);
    no_peers(&na, vault, "A").await;
    no_peers(&nb, vault, "B").await;
    let bank_on_a = edit(&a, vault, bank.entry_id, |body| {
        set_password(body, "conflict from A");
    });
    let bank_on_b = edit(&b, vault, bank.entry_id, |body| {
        set_password(body, "conflict from B");
    });
    assert!(!lost_version(&a, vault, bank.entry_id) && !lost_version(&b, vault, bank.entry_id));
    net.set_reachable(pa, pb, true);
    in_sync(&na, vault, "A").await;
    in_sync(&nb, vault, "B").await;
    let winner = get(&a, vault, bank.entry_id);
    assert_eq!(get(&b, vault, bank.entry_id), winner, "same Login on both");
    assert!(
        winner.body == bank_on_a || winner.body == bank_on_b,
        "the winner is one of the two edits"
    );
    assert!(lost_version(&a, vault, bank.entry_id), "A warns");
    assert!(lost_version(&b, vault, bank.entry_id), "B warns");
    assert_same_vault(&a, &b, vault, &ids);

    // --- 5. B leaves: A's edits no longer reach B. ---

    // A direct path again, so a refusal from B reads as "not a member any more", not as a
    // relay refusal (SQ39).
    net.set_path(pa, pb, PathKind::Direct);
    bounded("B leaves", nb.leave(vault)).await.expect("leave");
    assert!(b.vault().list().expect("vault list").is_empty());
    // A still lists B (§6 Leave) and dials it; B answers as a stranger, so A sees no peer.
    assert!(member_ids(&a, vault).contains(&pb));
    no_peers(&na, vault, "A after the leave").await;
    let after_leave = login("after-leave", "pw");
    a.entry().save(vault, &after_leave).expect("save");
    edit(&a, vault, identity.entry_id, |body| {
        let EntryBody::Identity(i) = body else {
            panic!("not an identity");
        };
        i.city = "Copenhagen".into();
    });
    tokio::time::sleep(QUIET).await;
    assert!(
        b.vault().list().expect("vault list").is_empty(),
        "B does not get the vault back"
    );
    assert!(gone(&b, vault, after_leave.entry_id));
    assert!(gone(&b, vault, identity.entry_id));
    assert!(matches!(
        b.entry().list(vault, FolderFilter::All),
        Err(Error::NotFound)
    ));
    assert_eq!(nb.sync_status(vault), SyncStatus::NoPeers);
    assert_eq!(na.sync_status(vault), SyncStatus::NoPeers);

    na.shutdown().await;
    nb.shutdown().await;
}
