use sovra_types::{KeyShare, PubkeySec1, SignerId, SignerMetadata};

use crate::{
    METADATA_FILE, SHARD_FILE, SignerStore,
    types::{ShardSealer, StateError, XChaChaSealer},
};

fn pubkey(byte: u8) -> PubkeySec1 {
    let mut b = [byte; 33];
    b[0] = 0x02;
    PubkeySec1::from_slice(&b).unwrap()
}

fn signer(id: &str, byte: u8) -> SignerMetadata {
    SignerMetadata {
        signer_id: SignerId::new(id),
        public_key: pubkey(byte),
    }
}

fn shard(bytes: &[u8]) -> KeyShare {
    KeyShare::from(bytes.to_vec())
}

#[test]
fn round_trip() {
    let tmp = tempfile::tempdir().unwrap();
    let store = SignerStore::open(tmp.path()).unwrap();
    let meta = signer("signer-1", 0x11);
    let sh = shard(b"party-0-share-bytes");

    store.save_shard(&meta, &sh).unwrap();

    assert_eq!(store.load_shard(&meta.signer_id).unwrap(), sh);
    assert_eq!(store.load_metadata(&meta.signer_id).unwrap(), meta);
}

#[test]
fn public_key_lookup() {
    let tmp = tempfile::tempdir().unwrap();
    let store = SignerStore::open(tmp.path()).unwrap();
    let meta = signer("signer-1", 0x11);
    store.save_shard(&meta, &shard(b"x")).unwrap();

    assert_eq!(
        store.find_by_public_key(&meta.public_key).unwrap(),
        meta.signer_id
    );

    assert!(matches!(
        store.find_by_public_key(&pubkey(0xAB)),
        Err(StateError::PubkeyNotFound(_))
    ));
}

#[test]
fn not_found() {
    let tmp = tempfile::tempdir().unwrap();
    let store = SignerStore::open(tmp.path()).unwrap();
    let unknown = SignerId::new("nope");

    assert!(matches!(
        store.load_shard(&unknown),
        Err(StateError::NotFound(_))
    ));
    assert!(matches!(
        store.load_metadata(&unknown),
        Err(StateError::NotFound(_))
    ));
}

#[cfg(unix)]
#[test]
fn shard_is_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let store = SignerStore::open(tmp.path()).unwrap();
    let meta = signer("signer-1", 0x11);
    store.save_shard(&meta, &shard(b"secret")).unwrap();

    let shard_path = tmp.path().join("signer-1").join(SHARD_FILE);
    let mode = std::fs::metadata(&shard_path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn xchacha_sealer_round_trips_and_hides_plaintext() {
    let tmp = tempfile::tempdir().unwrap();
    let store = SignerStore::open_with_sealer(tmp.path(), Box::new(XChaChaSealer::new(&[7u8; 32])))
        .unwrap();
    let meta = signer("signer-1", 0x11);
    let sh = shard(b"party-2-share-bytes");

    store.save_shard(&meta, &sh).unwrap();
    assert_eq!(store.load_shard(&meta.signer_id).unwrap(), sh);

    let raw = std::fs::read(tmp.path().join("signer-1").join(SHARD_FILE)).unwrap();
    assert!(raw.starts_with(b"SVR1"));
    assert!(
        !raw.windows(sh.as_bytes().len()).any(|w| w == sh.as_bytes()),
        "shard plaintext must not appear in the sealed file"
    );
}

#[test]
fn xchacha_sealer_fails_closed() {
    let tmp = tempfile::tempdir().unwrap();
    let meta = signer("signer-1", 0x11);
    let sh = shard(b"secret-share");

    // Written sealed, then attacked three ways — every open must error.
    let store = SignerStore::open_with_sealer(tmp.path(), Box::new(XChaChaSealer::new(&[7u8; 32])))
        .unwrap();
    store.save_shard(&meta, &sh).unwrap();
    let shard_path = tmp.path().join("signer-1").join(SHARD_FILE);

    // 1. Wrong key.
    let wrong = SignerStore::open_with_sealer(tmp.path(), Box::new(XChaChaSealer::new(&[8u8; 32])))
        .unwrap();
    assert!(matches!(
        wrong.load_shard(&meta.signer_id),
        Err(StateError::Seal)
    ));

    // 2. Tampered ciphertext (AEAD tag must catch it).
    let mut raw = std::fs::read(&shard_path).unwrap();
    *raw.last_mut().unwrap() ^= 1;
    std::fs::write(&shard_path, &raw).unwrap();
    assert!(matches!(
        store.load_shard(&meta.signer_id),
        Err(StateError::Seal)
    ));

    // 3. A pre-sealing plaintext shard: no magic -> hard error, never a
    //    silent plaintext fallback.
    std::fs::write(&shard_path, sh.as_bytes()).unwrap();
    assert!(matches!(
        store.load_shard(&meta.signer_id),
        Err(StateError::Seal)
    ));
}

#[test]
fn signer_ids_cannot_escape_the_root() {
    let tmp = tempfile::tempdir().unwrap();
    let store = SignerStore::open(tmp.path().join("store")).unwrap();
    for id in ["", ".", "..", "../evil", "a/b", "/etc", "a\\b", "a\0b"] {
        let meta = signer(id, 0x11);
        assert!(
            matches!(
                store.save_shard(&meta, &shard(b"x")),
                Err(StateError::InvalidSignerId(_))
            ),
            "{id:?} must be refused"
        );
        assert!(matches!(
            store.load_shard(&meta.signer_id),
            Err(StateError::InvalidSignerId(_))
        ));
    }
    let created: Vec<_> = std::fs::read_dir(tmp.path()).unwrap().collect();
    assert_eq!(created.len(), 1, "only the store root exists");
}

/// `load_active` tells apart: never provisioned, complete, and a crash
/// between the metadata write and the shard write.
#[test]
fn load_active_distinguishes_absent_complete_and_partial() {
    let tmp = tempfile::tempdir().unwrap();
    let store = SignerStore::open(tmp.path()).unwrap();
    let meta = signer("signer-1", 0x11);
    let id = &meta.signer_id;
    assert!(store.load_active(id).unwrap().is_none());

    store.save_shard(&meta, &shard(b"x")).unwrap();
    assert_eq!(store.load_active(id).unwrap(), Some(meta.public_key));

    std::fs::remove_file(tmp.path().join("signer-1").join(SHARD_FILE)).unwrap();
    assert!(matches!(
        store.load_active(id),
        Err(StateError::PartialState(pk)) if pk == meta.public_key
    ));

    std::fs::write(tmp.path().join("signer-1").join(METADATA_FILE), b"{oops").unwrap();
    assert!(matches!(store.load_active(id), Err(StateError::Serde(_))));
}

/// Refresh re-saves under the same id: the old shard must be gone, and no
/// temp file may keep a copy.
#[test]
fn resaving_replaces_the_shard_and_leaves_no_temp_file() {
    let tmp = tempfile::tempdir().unwrap();
    let store = SignerStore::open(tmp.path()).unwrap();
    let meta = signer("signer-1", 0x11);
    store.save_shard(&meta, &shard(b"old-and-longer")).unwrap();
    store.save_shard(&meta, &shard(b"new")).unwrap();
    assert_eq!(store.load_shard(&meta.signer_id).unwrap(), shard(b"new"));

    let mut files: Vec<_> = std::fs::read_dir(tmp.path().join("signer-1"))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    files.sort();
    assert_eq!(files, [METADATA_FILE, SHARD_FILE]);
}

/// A crash can leave a world-readable temp file; reusing it must tighten its
/// mode, or the next shard would inherit it.
#[cfg(unix)]
#[test]
fn a_stale_temp_file_does_not_loosen_the_shard_mode() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let stale = tmp.path().join(".tmp-key");
    std::fs::write(&stale, b"leftover from a crash").unwrap();
    std::fs::set_permissions(&stale, std::fs::Permissions::from_mode(0o666)).unwrap();

    let path = tmp.path().join("key");
    crate::write_atomic(&path, b"secret").unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"secret");
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn truncated_sealed_shards_fail_closed() {
    let sealer = XChaChaSealer::new(&[7u8; 32]);
    let sealed = sealer.seal(b"secret").unwrap();
    for len in [0, 3, 4, 27, 28, sealed.len() - 1] {
        assert!(
            matches!(sealer.open(&sealed[..len]), Err(StateError::Seal)),
            "{len} bytes"
        );
    }
    assert_ne!(sealed, sealer.seal(b"secret").unwrap(), "nonce is fresh");
}

#[test]
fn public_key_lookup_skips_foreign_dirs_but_not_corrupt_metadata() {
    let tmp = tempfile::tempdir().unwrap();
    let store = SignerStore::open(tmp.path()).unwrap();
    std::fs::create_dir(tmp.path().join("lost+found")).unwrap();
    assert!(matches!(
        store.find_by_public_key(&pubkey(0x11)),
        Err(StateError::PubkeyNotFound(_))
    ));
    std::fs::write(
        tmp.path().join("lost+found").join(METADATA_FILE),
        b"not json",
    )
    .unwrap();
    assert!(matches!(
        store.find_by_public_key(&pubkey(0x11)),
        Err(StateError::Serde(_))
    ));
}
