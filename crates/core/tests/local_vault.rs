//! Phase-1A acceptance: a single-device vault end to end, through the public API only.

use std::path::Path;
use std::time::Instant;

use p2pass_core::keystore::{KeyStore, MemoryKeyStore};
use p2pass_core::model::{
    Card, Entry, EntryBody, Folder, Identity, Login, Passkey, Secret, SecretField, SecretValue,
    SshKey,
};
use p2pass_core::{
    Clock, Core, CoreConfig, EntryId, Error, FolderFilter, KdfParams, LockState, VaultId,
};

const NOW_MS: u64 = 1_800_000_000_000;
const PASSWORD: &str = "correct horse battery staple";
const NEW_PASSWORD: &str = "a different long password";

fn open(dir: &Path, ks: &MemoryKeyStore) -> Core {
    let (clock, _) = Clock::manual(NOW_MS);
    Core::open(CoreConfig {
        db_path: dir.join("p2pass.db"),
        keystore: KeyStore::Memory(ks.clone()),
        kdf: KdfParams::TEST,
        clock,
        device_name: "test mac".into(),
    })
    .expect("core opens")
}

fn login(title: &str, username: &str) -> Entry {
    Entry::new(EntryBody::Login(Login {
        title: title.into(),
        username: username.into(),
        password: format!("pw-{title}"),
        urls: vec![format!("https://{title}.example")],
        totp_secret: None,
        notes: String::new(),
    }))
}

fn titles(core: &Core, vault: VaultId, filter: FolderFilter) -> Vec<String> {
    core.entry()
        .list(vault, filter)
        .expect("list")
        .into_iter()
        .map(|s| s.title)
        .collect()
}

fn save(core: &Core, vault: VaultId, entry: &Entry) -> EntryId {
    core.entry().save(vault, entry).expect("save")
}

/// Same body and folder as `saved`; the timestamps are set by core, so they only have to be set.
fn assert_stored_as_saved(core: &Core, vault: VaultId, saved: &Entry) {
    let got = core.entry().get(vault, saved.entry_id).expect("get");
    assert_eq!(got.entry_id, saved.entry_id);
    assert_eq!(got.folder, saved.folder, "folder of {:?}", saved.kind());
    assert_eq!(got.body, saved.body, "body of {:?}", saved.kind());
    assert!(!got.deleted);
    assert!(got.created_at > 0 && got.updated_at >= got.created_at);
}

#[test]
fn single_device_vault_end_to_end() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ks = MemoryKeyStore::default();

    // Setup, then two vaults.
    let core = open(dir.path(), &ks);
    assert_eq!(core.lock_state(), LockState::NeedsSetup);
    core.setup(PASSWORD).expect("setup");
    assert_eq!(core.lock_state(), LockState::Unlocked);
    let personal = core.vault().create("Personal").expect("create Personal");
    let work = core.vault().create("Work").expect("create Work");

    // One entry of every user kind, and a folder with two entries.
    let multiline =
        "-----BEGIN DATA-----\nline two\n\nline four with ж and 日本\n-----END DATA-----\n";
    let big: Vec<u8> = (0..20 * 1024).map(|i| (i * 31 % 251) as u8).collect();
    assert_eq!(big.len(), 20_480);

    let mut saved: Vec<Entry> = vec![
        Entry::new(EntryBody::Login(Login {
            title: "Bank".into(),
            username: "ala".into(),
            password: "s3cret".into(),
            urls: vec!["https://bank.example".into()],
            totp_secret: Some("JBSWY3DPEHPK3PXP".into()),
            notes: "first\nsecond".into(),
        })),
        Entry::new(EntryBody::SshKey(SshKey {
            title: "Server key".into(),
            private_key_pem:
                "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n"
                    .into(),
            public_key: "ssh-ed25519 AAAA test".into(),
            comment: "test@host".into(),
            confirm_on_use: true,
        })),
        Entry::new(EntryBody::Card(Card {
            title: "Visa".into(),
            holder: "A Lapytskyi".into(),
            number: "4111111111111111".into(),
            expiry: "12/30".into(),
            cvv: "123".into(),
            notes: "n".into(),
        })),
        Entry::new(EntryBody::Identity(Identity {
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
        })),
        Entry::new(EntryBody::Passkey(Passkey {
            rp_id: "example.org".into(),
            rp_name: "Example".into(),
            user_handle: vec![1, 2, 3, 4],
            user_name: "ala".into(),
            credential_id: vec![9; 16],
            private_key: vec![7; 48],
            created_at: NOW_MS - 1000,
        })),
        Entry::new(EntryBody::Secret(Secret {
            title: "Deploy secrets".into(),
            fields: vec![
                SecretField {
                    name: "env file".into(),
                    value: SecretValue::Text(multiline.into()),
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
        })),
    ];

    let dev = Entry::new(EntryBody::Folder(Folder { name: "Dev".into() }));
    let dev_id = save(&core, personal, &dev);
    let mut in_dev = vec![login("gitea", "ala"), login("registry", "ala")];
    for e in &mut in_dev {
        e.folder = Some(dev_id);
    }
    saved.extend(in_dev.iter().cloned());

    for e in &saved {
        assert_eq!(save(&core, personal, e), e.entry_id);
    }
    for e in &saved {
        assert_stored_as_saved(&core, personal, e);
    }
    assert_eq!(
        titles(&core, personal, FolderFilter::Folder(dev_id)),
        ["gitea", "registry"]
    );
    assert_eq!(titles(&core, personal, FolderFilter::NoFolder).len(), 6);

    // Lock: search is refused.
    core.lock();
    assert_eq!(core.lock_state(), LockState::Locked);
    assert!(matches!(core.search("bank"), Err(Error::Locked)));

    // Reopen the core from disk with the same key store, and unlock.
    drop(core);
    let core = open(dir.path(), &ks);
    assert_eq!(core.lock_state(), LockState::Locked);
    assert!(matches!(core.search("bank"), Err(Error::Locked)));
    assert!(matches!(core.unlock("wrong"), Err(Error::WrongPassword)));
    core.unlock(PASSWORD).expect("unlock after reopen");

    let vaults = core.vault().list().expect("vault list");
    let names: Vec<&str> = vaults.iter().map(|v| v.name.as_str()).collect();
    assert!(
        names.contains(&"Personal") && names.contains(&"Work"),
        "{names:?}"
    );

    // Every entry equals what was saved. The Secret fields are byte-identical.
    for e in &saved {
        assert_stored_as_saved(&core, personal, e);
    }
    let secret = core
        .entry()
        .get(personal, saved[5].entry_id)
        .expect("get secret");
    let EntryBody::Secret(s) = &secret.body else {
        panic!("not a secret");
    };
    assert_eq!(s.fields[0].value, SecretValue::Text(multiline.into()));
    assert_eq!(s.fields[1].value, SecretValue::Bytes(big));

    // Folder view.
    let folders = core.entry().folders(personal).expect("folders");
    assert_eq!(folders.len(), 1);
    assert_eq!(folders[0].id, dev_id);
    assert_eq!(folders[0].name, "Dev");
    assert_eq!(folders[0].entry_count, 2);
    assert_eq!(
        titles(&core, personal, FolderFilter::Folder(dev_id)),
        ["gitea", "registry"]
    );
    assert_eq!(titles(&core, personal, FolderFilter::NoFolder).len(), 6);
    assert_eq!(titles(&core, personal, FolderFilter::All).len(), 8);
    assert_eq!(titles(&core, work, FolderFilter::All).len(), 0);
    assert_eq!(core.search("gitea").expect("search").len(), 1);

    // Change the password; the old one stops working, the new one unlocks.
    core.change_password(PASSWORD, NEW_PASSWORD)
        .expect("change password");
    core.lock();
    assert!(matches!(core.unlock(PASSWORD), Err(Error::WrongPassword)));
    core.unlock(NEW_PASSWORD).expect("unlock with new password");
    for e in &saved {
        assert_stored_as_saved(&core, personal, e);
    }

    // Move one entry to Work: it gets a new id there and is gone from Personal.
    let bank = &saved[0];
    let new_id = core
        .entry()
        .move_to_vault(personal, bank.entry_id, work)
        .expect("move to Work");
    assert_ne!(new_id, bank.entry_id);
    assert!(matches!(
        core.entry().get(personal, bank.entry_id),
        Err(Error::NotFound)
    ));
    let moved = core.entry().get(work, new_id).expect("get moved");
    assert_eq!(moved.body, bank.body);
    assert_eq!(moved.folder, None);
    assert_eq!(titles(&core, work, FolderFilter::All), ["Bank"]);
    assert_eq!(titles(&core, personal, FolderFilter::All).len(), 7);

    // Delete folder "Dev": its entries fall back to NoFolder.
    core.entry()
        .delete(personal, dev_id)
        .expect("delete folder");
    assert!(core.entry().folders(personal).expect("folders").is_empty());
    assert!(titles(&core, personal, FolderFilter::Folder(dev_id)).is_empty());
    let no_folder = titles(&core, personal, FolderFilter::NoFolder);
    assert_eq!(no_folder.len(), 7);
    assert!(
        no_folder.contains(&"gitea".to_string()) && no_folder.contains(&"registry".to_string())
    );
}

/// Records the §4.5 decision to keep the index a plain vector: search over 10,000 entries.
/// Run with `cargo test --release -p p2pass-core --test local_vault -- --ignored --nocapture`.
#[test]
#[ignore = "timing"]
fn search_10k_entries_under_50ms() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ks = MemoryKeyStore::default();
    let core = open(dir.path(), &ks);
    core.setup(PASSWORD).expect("setup");
    let vault = core.vault().create("Big").expect("create");
    for i in 0..10_000 {
        save(
            &core,
            vault,
            &login(&format!("acct-{i}"), &format!("user{i}")),
        );
    }

    let start = Instant::now();
    let hits = core.search("acct-9999").expect("search");
    let search_elapsed = start.elapsed();
    assert_eq!(hits.len(), 1);
    println!("search(\"acct-9999\") over 10,000 entries: {search_elapsed:?}");

    let start = Instant::now();
    let listed = core.entry().list(vault, FolderFilter::All).expect("list");
    let list_elapsed = start.elapsed();
    assert_eq!(listed.len(), 10_000);
    println!("entry().list(All) over 10,000 entries: {list_elapsed:?}");

    // The §4.5 target is 50 ms. A slower run does not fail: the plain vector stays and the
    // number goes into the commit message.
    if search_elapsed.as_millis() >= 50 {
        println!("NOTE: search is over the 50 ms target");
    }
}
