//! Persistent encrypted custody for post-quantum (ML-DSA-65) wallets.
//!
//! The shipped MAINNET migration workflow needs a durable home for the PQ keys
//! that will receive migrated funds. This module stores exactly the bytes
//! produced by [`PqWallet::export_encrypted_backup`]: a passphrase-encrypted,
//! network-and-magic-bound **V3** AEAD payload using a fixed, version-indexed
//! Argon2id profile. Historical V1 (unauthenticated network identifier) and V2
//! (network identifier + signing magic as AEAD AAD) payloads remain readable
//! for recovery, and an explicit, atomic upgrade path re-encrypts them into V3.
//! No plaintext key material, key commitment, or address metadata is ever
//! written by this store.
//!
//! The store is deliberately small and local. It does not integrate with node
//! RPC, does not expose keys over any interface, and does not make wallet
//! policy part of consensus.
//!
//! Operational safety properties:
//!
//! * only the authenticated encrypted payload is stored in `pq-wallet.dat`;
//! * the file is bounded in size before any parse or copy;
//! * replacements are atomic and durable: a private temporary file in the same
//!   directory is written, `sync_all`ed, then installed by an atomic replace
//!   (or an atomic no-replace link for first creation);
//! * a persistent `pq-wallet.dat.lock` OS file excludes concurrent mutation by
//!   cooperating processes, including from another process of this binary;
//! * new files use owner-only permissions (`0600` on Unix, a protected
//!   current-user-only DACL on Windows) via [`crate::platform_fs`];
//! * wrong passphrases, wrong-network payloads, tampered payloads, malformed
//!   envelopes, symbolic-link files, and oversized files all fail closed.
//!
//! The store owns no unlocked session. Every operation that needs keys decrypts
//! the payload, uses the wallet, and drops it when the operation returns.

use core::fmt;
use std::{
    fs,
    io::{Read, Seek, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use crate::{
    NetworkParams, PqAddress, PqWallet, WalletError,
    platform_fs::{create_new_private, replace_file},
    wallet::{PQ_BACKUP_CURRENT_FORMAT_VERSION, pq_backup_kdf_profile},
};

/// File name used for the encrypted PQ wallet inside a data directory.
pub const PQ_WALLET_FILE_NAME: &str = "pq-wallet.dat";
/// Hard ceiling for any PQ wallet payload read or copied by this module.
///
/// This matches the ceiling enforced by
/// [`PqWallet::restore_encrypted_backup`]; a valid 1,024-key payload is
/// smaller than this bound, so the limit only rejects malformed or adversarial
/// files before they are parsed, copied, or installed. It is also a floor:
/// callers should never need to raise it without a versioned format change.
pub const MAX_PQ_WALLET_BYTES: usize = 5 * 1024 * 1024;

/// Envelope magic written by `PqWallet::export_encrypted_backup`. Kept here
/// only to produce precise status and operator errors before a passphrase is
/// available; authentication of the payload remains the wallet's job.
const BACKUP_MAGIC_V1: &[u8; 8] = b"GSYPQB01";
const BACKUP_MAGIC_V2: &[u8; 8] = b"GSYPQB02";
const BACKUP_MAGIC_V3: &[u8; 8] = b"GSYPQB03";
const MAGIC_LEN: usize = 8;
const NETWORK_LENGTH_LEN: usize = 2;
/// Minimum fixed envelope without a network magic or KDF profile selector:
/// magic + network length + salt + nonce + AEAD tag.  V2 adds the four-byte
/// network magic and V3 adds one authenticated KDF-profile byte;
/// `inspect_envelope` bounds-checks each version's exact prefix.
const MIN_ENVELOPE_BYTES: usize = MAGIC_LEN + NETWORK_LENGTH_LEN + 16 + 24 + 16;
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[cfg(test)]
thread_local! {
    /// Test-only fault injection for the atomic install step. Thread-local so
    /// concurrently running tests cannot consume another test's injected
    /// failure.
    static FAIL_NEXT_INSTALL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// A passphrase-free view of the encrypted PQ wallet file.
///
/// `format_version` and `network_id` are read from the envelope header. They
/// are authenticated by the AEAD when [`EncryptedPqWalletStore::open_unlocked`]
/// succeeds, but `status` alone must not be treated as proof that the payload
/// is intact or that a passphrase is correct.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PqWalletStatus {
    pub exists: bool,
    pub file_bytes: u64,
    pub format_version: Option<u8>,
    /// Fixed KDF-profile index for a V3 envelope; `None` for legacy V1/V2 and
    /// for a missing file. The index is authenticated when the file is opened.
    pub kdf_profile_version: Option<u8>,
    pub network_id: Option<String>,
}

/// Result of an explicit PQ wallet format upgrade.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PqWalletMigration {
    /// Envelope version found on disk before the operation.
    pub from_version: u8,
    /// Envelope version on disk after the operation.
    pub to_version: u8,
    /// True when the file already used the current format. No bytes were
    /// rewritten; the passphrase was still verified and custody re-derived.
    pub already_current: bool,
    pub addresses: Vec<PqAddress>,
}

/// Result of re-encrypting a standalone PQ backup file into the current
/// envelope format.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PqBackupUpgrade {
    /// Envelope version of the source backup.
    pub from_version: u8,
    /// Envelope version of the destination backup (the current format).
    pub to_version: u8,
    pub addresses: Vec<PqAddress>,
}

/// An encrypted PQ wallet file under a data directory.
#[derive(Clone)]
pub struct EncryptedPqWalletStore {
    path: PathBuf,
    params: NetworkParams,
}

impl fmt::Debug for EncryptedPqWalletStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedPqWalletStore")
            .field("path", &self.path)
            .field("network_id", &self.params.network_id)
            .finish()
    }
}

impl EncryptedPqWalletStore {
    /// Creates a handle for `data_dir/pq-wallet.dat`. Nothing is read or
    /// written until an operation is invoked.
    pub fn new(data_dir: impl AsRef<Path>, params: NetworkParams) -> Self {
        Self {
            path: data_dir.as_ref().join(PQ_WALLET_FILE_NAME),
            params,
        }
    }

    /// Full path of the encrypted PQ wallet file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Network parameters every operation is bound to.
    pub fn params(&self) -> &NetworkParams {
        &self.params
    }

    /// Whether an encrypted PQ wallet file currently exists at this path.
    pub fn exists(&self) -> bool {
        self.path.exists()
    }

    /// Reads only the envelope metadata. Private keys and public addresses
    /// remain encrypted; use [`Self::open_unlocked`] when authenticated access
    /// is required.
    pub fn status(&self) -> Result<PqWalletStatus, PqWalletStoreError> {
        if !self.exists() {
            return Ok(PqWalletStatus {
                exists: false,
                file_bytes: 0,
                format_version: None,
                kdf_profile_version: None,
                network_id: None,
            });
        }
        let bytes = read_bounded(&self.path)?;
        let envelope = inspect_envelope(&bytes, &self.params)?;
        Ok(PqWalletStatus {
            exists: true,
            file_bytes: bytes.len() as u64,
            format_version: Some(envelope.version),
            kdf_profile_version: envelope.kdf_profile_version,
            network_id: Some(envelope.network_id),
        })
    }

    /// Generates a fresh PQ wallet, encrypts it under `passphrase`, durably
    /// writes `pq-wallet.dat`, and returns the first (primary) PQ address.
    ///
    /// Fails with [`PqWalletStoreError::AlreadyExists`] rather than replacing
    /// an existing custody file. Use [`Self::restore_verified`] for an explicit
    /// replacement.
    pub fn create(&self, passphrase: &str) -> Result<PqAddress, PqWalletStoreError> {
        let _operation = lock_wallet_operation(&self.path)?;
        if self.exists() {
            return Err(PqWalletStoreError::AlreadyExists);
        }
        let wallet = PqWallet::create(&self.params)?;
        let address = wallet.primary_address()?.clone();
        self.write_locked(&wallet, passphrase, Install::CreateNew)?;
        Ok(address)
    }

    /// Decrypts and authenticates the on-disk payload for the configured
    /// network. The returned wallet has
    /// [`PqWallet::backup_recovery_verified`] set because it was reconstructed
    /// from an authenticated encrypted payload.
    pub fn open_unlocked(&self, passphrase: &str) -> Result<PqWallet, PqWalletStoreError> {
        if !self.exists() {
            return Err(PqWalletStoreError::NotFound);
        }
        let bytes = read_bounded(&self.path)?;
        restore_wallet(&bytes, &self.params, passphrase)
    }

    /// Appends a newly generated PQ key to the encrypted wallet and prints the
    /// new address. The full read-modify-write executes under the operation
    /// lock, so two concurrent callers cannot lose a returned key.
    pub fn new_address(&self, passphrase: &str) -> Result<PqAddress, PqWalletStoreError> {
        let _operation = lock_wallet_operation(&self.path)?;
        let mut wallet = self.open_unlocked(passphrase)?;
        let address = wallet.new_address()?;
        self.write_locked(&wallet, passphrase, Install::Replace)?;
        Ok(address)
    }

    /// Re-encrypts `wallet` into the store.
    ///
    /// When a wallet already exists, the passphrase must open it and every key
    /// it currently holds must also be present in `wallet`; an accidental save
    /// can never silently discard custody of an address. Replacing a wallet
    /// with an unrelated key set requires [`Self::restore_verified`].
    pub fn save(&self, wallet: &PqWallet, passphrase: &str) -> Result<(), PqWalletStoreError> {
        let _operation = lock_wallet_operation(&self.path)?;
        let install = if self.exists() {
            let current = self.open_unlocked(passphrase)?;
            if !current
                .addresses()
                .all(|existing| wallet.owns_address(existing))
            {
                return Err(PqWalletStoreError::Format(
                    "PQ wallet save would discard existing keys; use explicit restore for replacement",
                ));
            }
            Install::Replace
        } else {
            Install::CreateNew
        };
        self.write_locked(wallet, passphrase, install)
    }

    /// Copies the encrypted file to `destination` without overwriting an
    /// existing path. The copy is encrypted and owner-only; it is not decrypted.
    pub fn backup(&self, destination: impl AsRef<Path>) -> Result<(), PqWalletStoreError> {
        let _operation = lock_wallet_operation(&self.path)?;
        self.backup_locked(destination.as_ref(), None)
    }

    /// Creates an encrypted backup and proves the copy decrypts to the same
    /// address set. The destination must not already exist. On any failure the
    /// partial destination is removed.
    pub fn backup_verified(
        &self,
        destination: impl AsRef<Path>,
        passphrase: &str,
    ) -> Result<(), PqWalletStoreError> {
        let _operation = lock_wallet_operation(&self.path)?;
        let source = self
            .open_unlocked(passphrase)?
            .addresses()
            .cloned()
            .collect::<Vec<_>>();
        self.backup_locked(destination.as_ref(), Some((passphrase, &source)))
    }

    fn backup_locked(
        &self,
        destination: &Path,
        verification: Option<(&str, &[PqAddress])>,
    ) -> Result<(), PqWalletStoreError> {
        if !self.exists() {
            return Err(PqWalletStoreError::NotFound);
        }
        let bytes = read_bounded(&self.path)?;
        // The destination is created exclusively. An already-existing path is
        // never truncated and never removed by a failed backup attempt.
        if fs::symlink_metadata(destination).is_ok() {
            return Err(PqWalletStoreError::AlreadyExists);
        }
        if let Err(error) = write_new_private(destination, &bytes) {
            if matches!(
                &error,
                PqWalletStoreError::Io(io_error)
                    if io_error.kind() == std::io::ErrorKind::AlreadyExists
            ) {
                return Err(PqWalletStoreError::AlreadyExists);
            }
            let _ = fs::remove_file(destination);
            return Err(error);
        }
        let Some((passphrase, expected)) = verification else {
            return Ok(());
        };
        let copy = Self {
            path: destination.to_path_buf(),
            params: self.params.clone(),
        };
        let result = match copy.open_unlocked(passphrase) {
            Ok(restored) if restored.addresses().eq(expected.iter()) => Ok(()),
            Ok(_) => Err(PqWalletStoreError::Format("PQ backup identity mismatch")),
            Err(error) => Err(error),
        };
        if result.is_err() {
            let _ = fs::remove_file(destination);
        }
        result
    }

    /// Restores an encrypted PQ wallet backup after fully authenticating it
    /// with `passphrase` for the configured network.
    ///
    /// The candidate is copied to a uniquely named private temporary file
    /// beside the destination, validated (size, envelope, network binding, and
    /// AEAD decryption), and only then installed atomically. `force` is
    /// required to replace an existing wallet. Any failure leaves the previous
    /// `pq-wallet.dat` untouched and removes the temporary candidate.
    pub fn restore_verified(
        &self,
        backup: impl AsRef<Path>,
        force: bool,
        passphrase: &str,
    ) -> Result<(), PqWalletStoreError> {
        let _operation = lock_wallet_operation(&self.path)?;
        let backup = backup.as_ref();
        if self.exists() && !force {
            return Err(PqWalletStoreError::AlreadyExists);
        }
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent).map_err(PqWalletStoreError::Io)?;
        }
        let temporary = unique_candidate_path(&self.path);
        let result = (|| -> Result<(), PqWalletStoreError> {
            let bytes = read_bounded(backup)?;
            write_new_private(&temporary, &bytes)?;
            // Validate the copied bytes, not the caller's source path: this is
            // the exact payload that could be installed.
            let candidate = read_bounded(&temporary)?;
            inspect_envelope(&candidate, &self.params)?;
            restore_wallet(&candidate, &self.params, passphrase)?;
            install_candidate(
                &temporary,
                &self.path,
                if force {
                    Install::Replace
                } else {
                    Install::CreateNew
                },
            )
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result
    }

    /// Re-encrypts the active `pq-wallet.dat` into the current V3 envelope
    /// after authenticating it and proving the candidate reopens to the exact
    /// same address set.
    ///
    /// V1 and V2 wallets are upgraded by decrypting under the supplied
    /// passphrase, exporting a fresh V3 payload with the current fixed KDF
    /// profile (stronger Argon2id parameters), verifying that candidate, and
    /// then atomically replacing the file. A V3 wallet is left byte-identical:
    /// the passphrase is still verified and the derived custody is returned,
    /// but nothing is rewritten. Any failure (wrong passphrase, wrong network,
    /// tamper, candidate verification mismatch, install failure) preserves the
    /// previous file; a valid wallet is never replaced by an unverified payload
    /// and the format is never silently downgraded.
    ///
    /// This is an explicit operation. Ordinary `save`, `new_address` and
    /// `restore_verified` keep their existing semantics; new exports already
    /// use V3.
    pub fn migrate_to_current_format(
        &self,
        passphrase: &str,
    ) -> Result<PqWalletMigration, PqWalletStoreError> {
        let _operation = lock_wallet_operation(&self.path)?;
        if !self.exists() {
            return Err(PqWalletStoreError::NotFound);
        }
        let bytes = read_bounded(&self.path)?;
        let envelope = inspect_envelope(&bytes, &self.params)?;
        let from_version = envelope.version;
        let wallet = restore_wallet(&bytes, &self.params, passphrase)?;
        let addresses = wallet.addresses().cloned().collect::<Vec<_>>();
        if from_version >= PQ_BACKUP_CURRENT_FORMAT_VERSION {
            return Ok(PqWalletMigration {
                from_version,
                to_version: from_version,
                already_current: true,
                addresses,
            });
        }
        let encoded = wallet.export_encrypted_backup(&self.params, passphrase)?;
        if encoded.len() > MAX_PQ_WALLET_BYTES {
            return Err(PqWalletStoreError::Format(
                "PQ wallet payload exceeds size limit",
            ));
        }
        // Prove the candidate payload, not just the in-memory wallet, opens
        // under the same passphrase to the same custody before installing it.
        let candidate = inspect_envelope(&encoded, &self.params)?;
        if candidate.version != PQ_BACKUP_CURRENT_FORMAT_VERSION {
            return Err(PqWalletStoreError::Format(
                "PQ wallet format upgrade produced an unexpected format version",
            ));
        }
        let verified = restore_wallet(&encoded, &self.params, passphrase)?;
        if !verified.addresses().eq(addresses.iter()) {
            return Err(PqWalletStoreError::Format(
                "upgraded PQ wallet identity mismatch",
            ));
        }
        let temporary = unique_candidate_path(&self.path);
        let result = (|| -> Result<(), PqWalletStoreError> {
            write_new_private(&temporary, &encoded)?;
            install_candidate(&temporary, &self.path, Install::Replace)
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result?;
        Ok(PqWalletMigration {
            from_version,
            to_version: PQ_BACKUP_CURRENT_FORMAT_VERSION,
            already_current: false,
            addresses,
        })
    }

    fn write_locked(
        &self,
        wallet: &PqWallet,
        passphrase: &str,
        install: Install,
    ) -> Result<(), PqWalletStoreError> {
        let encoded = wallet.export_encrypted_backup(&self.params, passphrase)?;
        if encoded.len() > MAX_PQ_WALLET_BYTES {
            return Err(PqWalletStoreError::Format(
                "PQ wallet payload exceeds size limit",
            ));
        }
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent).map_err(PqWalletStoreError::Io)?;
        }
        let temporary = unique_candidate_path(&self.path);
        let result = (|| -> Result<(), PqWalletStoreError> {
            write_new_private(&temporary, &encoded)?;
            install_candidate(&temporary, &self.path, install)
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result
    }
}

/// Re-encrypts a standalone encrypted PQ backup file into the current V3
/// envelope, authenticated and verified end to end.
///
/// The source is bounded, envelope-checked for the supplied network, and
/// decrypted with `passphrase`. A fresh V3 payload is then written to
/// `destination` (never overwriting an existing path), read back, authenticated
/// with the same passphrase, and required to re-derive the exact same address
/// set. On any failure the partial destination is removed and the source is
/// never modified. This is the file-level companion to
/// [`EncryptedPqWalletStore::migrate_to_current_format`]; neither silently
/// downgrades a format.
pub fn reencrypt_pq_backup_to_current(
    source: impl AsRef<Path>,
    destination: impl AsRef<Path>,
    params: &NetworkParams,
    passphrase: &str,
) -> Result<PqBackupUpgrade, PqWalletStoreError> {
    let source = source.as_ref();
    let destination = destination.as_ref();
    if fs::symlink_metadata(destination).is_ok() {
        return Err(PqWalletStoreError::AlreadyExists);
    }
    let bytes = read_bounded(source)?;
    let envelope = inspect_envelope(&bytes, params)?;
    let wallet = restore_wallet(&bytes, params, passphrase)?;
    let addresses = wallet.addresses().cloned().collect::<Vec<_>>();
    let encoded = wallet.export_encrypted_backup(params, passphrase)?;
    if encoded.len() > MAX_PQ_WALLET_BYTES {
        return Err(PqWalletStoreError::Format(
            "PQ wallet payload exceeds size limit",
        ));
    }
    inspect_envelope(&encoded, params)?;
    if let Some(parent) = destination.parent() {
        fs::create_dir_all(parent).map_err(PqWalletStoreError::Io)?;
    }
    write_verified_upgrade(destination, &encoded, params, passphrase, &addresses)?;
    Ok(PqBackupUpgrade {
        from_version: envelope.version,
        to_version: PQ_BACKUP_CURRENT_FORMAT_VERSION,
        addresses,
    })
}

fn write_verified_upgrade(
    destination: &Path,
    encoded: &[u8],
    params: &NetworkParams,
    passphrase: &str,
    addresses: &[PqAddress],
) -> Result<(), PqWalletStoreError> {
    let mut file = create_new_private(destination).map_err(|error| {
        if error.kind() == std::io::ErrorKind::AlreadyExists {
            PqWalletStoreError::AlreadyExists
        } else {
            PqWalletStoreError::Io(error)
        }
    })?;
    let result = (|| -> Result<(), PqWalletStoreError> {
        file.write_all(encoded)?;
        file.sync_all()?;
        file.rewind()?;
        let mut written = Vec::with_capacity(encoded.len());
        (&mut file)
            .take(MAX_PQ_WALLET_BYTES as u64 + 1)
            .read_to_end(&mut written)?;
        if written.len() > MAX_PQ_WALLET_BYTES {
            return Err(PqWalletStoreError::Format(
                "PQ wallet payload exceeds size limit",
            ));
        }
        inspect_envelope(&written, params)?;
        let restored = restore_wallet(&written, params, passphrase)?;
        if !restored.addresses().eq(addresses.iter()) {
            return Err(PqWalletStoreError::Format(
                "upgraded PQ backup identity mismatch",
            ));
        }
        Ok(())
    })();
    drop(file);
    if result.is_ok() {
        sync_parent_directory(destination);
    } else {
        let _ = fs::remove_file(destination);
    }
    result
}

/// How a validated temporary payload becomes the live wallet file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Install {
    /// Atomic no-replace install. Refuses to clobber a path that appeared
    /// between the caller's existence check and installation.
    CreateNew,
    /// Atomic replace. On Windows this is `MoveFileExW` with
    /// replace-existing/write-through and it refuses a symbolic-link
    /// destination; on Unix it is `rename`.
    Replace,
}

fn install_candidate(
    temporary: &Path,
    path: &Path,
    install: Install,
) -> Result<(), PqWalletStoreError> {
    #[cfg(test)]
    if FAIL_NEXT_INSTALL.with(|fail| fail.replace(false)) {
        return Err(PqWalletStoreError::Io(std::io::Error::other(
            "injected PQ wallet install failure",
        )));
    }
    match install {
        Install::Replace => replace_file(temporary, path).map_err(PqWalletStoreError::Io),
        Install::CreateNew => {
            fs::hard_link(temporary, path).map_err(PqWalletStoreError::Io)?;
            // The installed link is authoritative; an unreferenced temporary
            // file is harmless and is retried by the next cleanup.
            let _ = fs::remove_file(temporary);
            Ok(())
        }
    }
}

/// Decrypts a bounded payload and classifies failures for the operator.
///
/// The classification never accepts a payload; it only distinguishes a wrong
/// passphrase or tampered ciphertext (envelope intact) from a wrong-network or
/// malformed envelope so the CLI can print an actionable error.
fn restore_wallet(
    encoded: &[u8],
    params: &NetworkParams,
    passphrase: &str,
) -> Result<PqWallet, PqWalletStoreError> {
    match PqWallet::restore_encrypted_backup(params, passphrase, encoded) {
        Ok(wallet) => Ok(wallet),
        Err(WalletError::InvalidBackup) => match inspect_envelope(encoded, params) {
            Ok(_) => Err(PqWalletStoreError::WrongPassphrase),
            Err(error) => Err(error),
        },
        Err(error) => Err(PqWalletStoreError::Wallet(error)),
    }
}

struct Envelope {
    version: u8,
    network_id: String,
    kdf_profile_version: Option<u8>,
}

/// Parses the unencrypted outer header of a PQ backup payload.
///
/// This intentionally mirrors only the envelope, not key material. It exists so
/// `status` can describe the file without a passphrase and so wrong-network or
/// unsupported-format failures are reported precisely. A successful parse
/// proves nothing about payload integrity or passphrase correctness.
fn inspect_envelope(
    encoded: &[u8],
    params: &NetworkParams,
) -> Result<Envelope, PqWalletStoreError> {
    if encoded.len() > MAX_PQ_WALLET_BYTES {
        return Err(PqWalletStoreError::Format(
            "PQ wallet payload exceeds size limit",
        ));
    }
    if encoded.len() < MIN_ENVELOPE_BYTES {
        return Err(PqWalletStoreError::Format("truncated PQ wallet payload"));
    }
    let version = match &encoded[..MAGIC_LEN] {
        magic if magic == BACKUP_MAGIC_V1 => 1,
        magic if magic == BACKUP_MAGIC_V2 => 2,
        magic if magic == BACKUP_MAGIC_V3 => 3,
        _ => return Err(PqWalletStoreError::Format("bad PQ wallet magic")),
    };
    let network_length = usize::from(u16::from_le_bytes(
        encoded[MAGIC_LEN..MAGIC_LEN + NETWORK_LENGTH_LEN]
            .try_into()
            .map_err(|_| PqWalletStoreError::Format("truncated PQ wallet payload"))?,
    ));
    let network_start = MAGIC_LEN + NETWORK_LENGTH_LEN;
    let network_end = network_start
        .checked_add(network_length)
        .ok_or(PqWalletStoreError::Format("bad PQ wallet network length"))?;
    let network = encoded
        .get(network_start..network_end)
        .ok_or(PqWalletStoreError::Format("truncated PQ wallet payload"))?;
    if network != params.network_id.as_bytes() {
        return Err(PqWalletStoreError::WrongNetwork);
    }
    let network_id = String::from_utf8(network.to_vec())
        .map_err(|_| PqWalletStoreError::Format("bad PQ wallet network identifier"))?;
    let mut cursor = network_end;
    if version >= 2 {
        // V2 and V3 bind the complete signing domain: the network magic
        // immediately follows the network identifier and is authenticated as
        // AEAD AAD.
        let magic_end = cursor
            .checked_add(params.magic.len())
            .ok_or(PqWalletStoreError::Format("truncated PQ wallet payload"))?;
        if encoded.get(cursor..magic_end) != Some(params.magic.as_slice()) {
            return Err(PqWalletStoreError::WrongNetwork);
        }
        cursor = magic_end;
    }
    let mut kdf_profile_version = None;
    if version >= 3 {
        // V3 selects a fixed, compiled-in KDF profile by small index. Any
        // out-of-table index is rejected here, before a passphrase or
        // allocation is involved. The index itself is authenticated as AAD.
        let profile_version = *encoded
            .get(cursor)
            .ok_or(PqWalletStoreError::Format("truncated PQ wallet payload"))?;
        if pq_backup_kdf_profile(profile_version).is_none() {
            return Err(PqWalletStoreError::Format(
                "unsupported PQ wallet KDF profile",
            ));
        }
        kdf_profile_version = Some(profile_version);
        cursor = cursor
            .checked_add(1)
            .ok_or(PqWalletStoreError::Format("truncated PQ wallet payload"))?;
    }
    let fixed_end = cursor
        .checked_add(16 + 24)
        .ok_or(PqWalletStoreError::Format("truncated PQ wallet payload"))?;
    if fixed_end >= encoded.len() {
        return Err(PqWalletStoreError::Format("truncated PQ wallet payload"));
    }
    Ok(Envelope {
        version,
        network_id,
        kdf_profile_version,
    })
}

/// Reads a regular file with a hard byte ceiling before any parsing.
///
/// Symbolic links are rejected so a local attacker cannot redirect wallet
/// operations to a file outside the selected data directory. The `take` limit
/// keeps the read bounded even if the file grows after the metadata check.
fn read_bounded(path: &Path) -> Result<Vec<u8>, PqWalletStoreError> {
    let metadata = fs::symlink_metadata(path).map_err(PqWalletStoreError::Io)?;
    if !metadata.file_type().is_file() {
        return Err(PqWalletStoreError::Format(
            "PQ wallet path is not a regular file",
        ));
    }
    if metadata.len() > MAX_PQ_WALLET_BYTES as u64 {
        return Err(PqWalletStoreError::Format(
            "PQ wallet file exceeds size limit",
        ));
    }
    let file = fs::File::open(path).map_err(PqWalletStoreError::Io)?;
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    let mut limited = file.take(MAX_PQ_WALLET_BYTES as u64 + 1);
    limited
        .read_to_end(&mut bytes)
        .map_err(PqWalletStoreError::Io)?;
    if bytes.len() > MAX_PQ_WALLET_BYTES {
        return Err(PqWalletStoreError::Format(
            "PQ wallet file exceeds size limit",
        ));
    }
    Ok(bytes)
}

/// Creates a new owner-only file with `bytes`, syncs it, then syncs its parent
/// directory where the platform supports directory handles.
fn write_new_private(path: &Path, bytes: &[u8]) -> Result<(), PqWalletStoreError> {
    let mut file = create_new_private(path).map_err(PqWalletStoreError::Io)?;
    let result = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    result.map_err(PqWalletStoreError::Io)?;
    sync_parent_directory(path);
    Ok(())
}

/// Best-effort directory fsync so a crash cannot leave a renamed file whose
/// directory entry is not yet durable. Windows replaces with write-through
/// (`MOVEFILE_WRITE_THROUGH`), so no directory handle is needed there.
fn sync_parent_directory(path: &Path) {
    #[cfg(unix)]
    if let Some(parent) = path.parent()
        && let Ok(directory) = fs::File::open(parent)
    {
        let _ = directory.sync_all();
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// A stable lock file serializes mutation, restore, and backup.
///
/// The lock inode is deliberately retained after the operation: deleting it
/// would let two callers lock different inodes at the same path. OS ownership
/// ends when the process exits. `symlink_metadata` plus the regular-file check
/// rejects a symbolic link planted at the lock path on every platform.
fn lock_wallet_operation(path: &Path) -> Result<fs::File, PqWalletStoreError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(PqWalletStoreError::Io)?;
    }
    let lock_path = path.with_extension("dat.lock");
    match create_new_private(&lock_path) {
        // Windows private creation uses FILE_SHARE_NONE. Reopen uniformly so
        // the persistent OS lock, rather than the creation handle, owns access.
        Ok(file) => drop(file),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => (),
        Err(error) => return Err(PqWalletStoreError::Io(error)),
    }
    let metadata = fs::symlink_metadata(&lock_path).map_err(PqWalletStoreError::Io)?;
    if !metadata.file_type().is_file() {
        return Err(PqWalletStoreError::Format(
            "PQ wallet lock is not a regular file",
        ));
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_path)
        .map_err(PqWalletStoreError::Io)?;
    file.try_lock()
        .map_err(|error| PqWalletStoreError::Io(error.into()))?;
    Ok(file)
}

fn unique_candidate_path(path: &Path) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    path.with_extension(format!(
        "dat.{}.{}.{}.tmp",
        std::process::id(),
        nonce,
        sequence
    ))
}

#[derive(Debug)]
pub enum PqWalletStoreError {
    Io(std::io::Error),
    AlreadyExists,
    NotFound,
    WrongPassphrase,
    WrongNetwork,
    Format(&'static str),
    Wallet(WalletError),
}

impl fmt::Display for PqWalletStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "PQ wallet I/O failed: {error}"),
            Self::AlreadyExists => f.write_str("PQ wallet already exists"),
            Self::NotFound => f.write_str("PQ wallet not found"),
            Self::WrongPassphrase => f.write_str(
                "wrong PQ wallet passphrase, or the encrypted PQ wallet payload was tampered with",
            ),
            Self::WrongNetwork => f.write_str(
                "PQ wallet belongs to another network; check the --mainnet/--dev/--pq-dev selector or the backup's origin",
            ),
            Self::Format(reason) => write!(f, "PQ wallet format error: {reason}"),
            Self::Wallet(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for PqWalletStoreError {}

impl From<std::io::Error> for PqWalletStoreError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<WalletError> for PqWalletStoreError {
    fn from(error: WalletError) -> Self {
        Self::Wallet(error)
    }
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
        time::{SystemTime, UNIX_EPOCH},
    };

    use super::*;

    static TEMP_DIR_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(name: &str) -> PathBuf {
        for _ in 0..100 {
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let sequence = TEMP_DIR_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "gensye-pq-wallet-test-{name}-{}-{nonce}-{sequence}",
                std::process::id()
            ));
            match fs::create_dir(&path) {
                Ok(()) => return path,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("failed to reserve PQ wallet test temp dir {path:?}: {error}"),
            }
        }
        panic!("failed to reserve a unique PQ wallet test temp dir for {name}");
    }

    fn pq_params() -> NetworkParams {
        NetworkParams::post_quantum_devnet()
    }

    #[test]
    fn create_open_reopen_and_status_round_trip() {
        let dir = temp_dir("round-trip");
        let params = pq_params();
        let store = EncryptedPqWalletStore::new(&dir, params.clone());
        assert!(!store.exists());
        assert!(!store.status().unwrap().exists);

        let address = store.create("correct horse battery staple").unwrap();
        assert!(store.exists());
        assert_eq!(address.network_prefix(), params.address_prefix);

        let status = store.status().unwrap();
        assert!(status.exists);
        assert!(status.file_bytes > 0);
        assert_eq!(
            status.format_version,
            Some(PQ_BACKUP_CURRENT_FORMAT_VERSION)
        );
        assert_eq!(
            status.kdf_profile_version,
            Some(crate::wallet::PQ_BACKUP_CURRENT_KDF_PROFILE_VERSION)
        );
        assert_eq!(status.network_id.as_deref(), Some(params.network_id));

        let wallet = store.open_unlocked("correct horse battery staple").unwrap();
        assert_eq!(wallet.primary_address().unwrap(), &address);
        assert!(wallet.backup_recovery_verified());

        // A second store handle reading from disk observes the same custody.
        let reopened = EncryptedPqWalletStore::new(&dir, params);
        assert_eq!(
            reopened
                .open_unlocked("correct horse battery staple")
                .unwrap()
                .primary_address()
                .unwrap(),
            &address
        );

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn wrong_passphrase_is_rejected_without_mutation() {
        let dir = temp_dir("wrong-passphrase");
        let store = EncryptedPqWalletStore::new(&dir, pq_params());
        let address = store.create("right passphrase").unwrap();
        let before = fs::read(store.path()).unwrap();

        assert!(matches!(
            store.open_unlocked("wrong passphrase"),
            Err(PqWalletStoreError::WrongPassphrase)
        ));
        assert!(matches!(
            store.save(
                &store.open_unlocked("right passphrase").unwrap(),
                "wrong passphrase"
            ),
            Err(PqWalletStoreError::WrongPassphrase)
        ));
        assert_eq!(fs::read(store.path()).unwrap(), before);
        assert_eq!(
            store
                .open_unlocked("right passphrase")
                .unwrap()
                .primary_address()
                .unwrap(),
            &address
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn wrong_network_fails_closed_for_open_status_and_save() {
        let dir = temp_dir("wrong-network");
        let wallet = PqWallet::create(&pq_params()).unwrap();
        let store = EncryptedPqWalletStore::new(&dir, pq_params());
        store.save(&wallet, "passphrase").unwrap();

        let devnet = EncryptedPqWalletStore::new(&dir, NetworkParams::devnet());
        assert!(matches!(
            devnet.status(),
            Err(PqWalletStoreError::WrongNetwork)
        ));
        assert!(matches!(
            devnet.open_unlocked("passphrase"),
            Err(PqWalletStoreError::WrongNetwork)
        ));
        let mainnet = EncryptedPqWalletStore::new(&dir, NetworkParams::mainnet_candidate());
        assert!(matches!(
            mainnet.open_unlocked("passphrase"),
            Err(PqWalletStoreError::WrongNetwork)
        ));

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn tampered_payload_and_envelope_fail_closed() {
        let dir = temp_dir("tamper");
        let store = EncryptedPqWalletStore::new(&dir, pq_params());
        store.create("passphrase").unwrap();
        let original = fs::read(store.path()).unwrap();

        // Flip one ciphertext byte: authenticated decryption must fail.
        let mut tampered = original.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        fs::write(store.path(), &tampered).unwrap();
        assert!(matches!(
            store.open_unlocked("passphrase"),
            Err(PqWalletStoreError::WrongPassphrase)
        ));

        // Damage the cleartext network identifier: the envelope check must
        // report a wrong-network failure rather than silently retrying.
        let mut hostile = original.clone();
        hostile[MAGIC_LEN + NETWORK_LENGTH_LEN] ^= 0x01;
        fs::write(store.path(), &hostile).unwrap();
        assert!(matches!(
            store.status(),
            Err(PqWalletStoreError::WrongNetwork)
        ));
        assert!(matches!(
            store.open_unlocked("passphrase"),
            Err(PqWalletStoreError::WrongNetwork)
        ));

        // Bad magic is a format error, not a passphrase failure.
        let mut bad_magic = original;
        bad_magic[0] ^= 0x01;
        fs::write(store.path(), &bad_magic).unwrap();
        assert!(matches!(
            store.open_unlocked("passphrase"),
            Err(PqWalletStoreError::Format(_))
        ));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn oversized_file_is_rejected_before_parse_or_copy() {
        let dir = temp_dir("oversize");
        let store = EncryptedPqWalletStore::new(&dir, pq_params());
        fs::write(store.path(), b"").unwrap();
        let file = fs::OpenOptions::new()
            .write(true)
            .open(store.path())
            .unwrap();
        file.set_len(MAX_PQ_WALLET_BYTES as u64 + 1).unwrap();
        drop(file);

        assert!(matches!(
            store.status(),
            Err(PqWalletStoreError::Format(
                "PQ wallet file exceeds size limit"
            ))
        ));
        assert!(matches!(
            store.open_unlocked("passphrase"),
            Err(PqWalletStoreError::Format(
                "PQ wallet file exceeds size limit"
            ))
        ));
        let backup = dir.join("oversized-copy.dat");
        assert!(matches!(
            store.backup(&backup),
            Err(PqWalletStoreError::Format(
                "PQ wallet file exceeds size limit"
            ))
        ));
        assert!(!backup.exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn failed_install_preserves_previous_wallet_and_cleans_candidate() {
        let dir = temp_dir("atomic-failure");
        let store = EncryptedPqWalletStore::new(&dir, pq_params());
        let original = store.create("passphrase").unwrap();
        let mut replacement = store.open_unlocked("passphrase").unwrap();
        replacement.new_address().unwrap();

        FAIL_NEXT_INSTALL.with(|fail| fail.set(true));
        assert!(store.save(&replacement, "passphrase").is_err());

        let reopened = store.open_unlocked("passphrase").unwrap();
        assert_eq!(reopened.addresses().count(), 1);
        assert_eq!(reopened.primary_address().unwrap(), &original);
        assert!(
            fs::read_dir(&dir).unwrap().all(|entry| {
                !entry
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .contains(".tmp")
            }),
            "failed install must not leave candidate files behind"
        );
        // The store remains fully usable after a failed mutation.
        let added = store.new_address("passphrase").unwrap();
        assert_eq!(
            store
                .open_unlocked("passphrase")
                .unwrap()
                .addresses()
                .count(),
            2
        );
        assert!(
            store
                .open_unlocked("passphrase")
                .unwrap()
                .owns_address(&added)
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn new_address_persists_across_reopen_and_stale_save_is_rejected() {
        let dir = temp_dir("new-address");
        let store = EncryptedPqWalletStore::new(&dir, pq_params());
        let first = store.create("passphrase").unwrap();
        let stale = store.open_unlocked("passphrase").unwrap();
        let second = store.new_address("passphrase").unwrap();
        assert_ne!(first, second);
        assert!(matches!(
            store.save(&stale, "passphrase"),
            Err(PqWalletStoreError::Format(_))
        ));

        let reopened = EncryptedPqWalletStore::new(&dir, pq_params());
        let wallet = reopened.open_unlocked("passphrase").unwrap();
        assert_eq!(
            wallet.addresses().cloned().collect::<Vec<_>>(),
            vec![first, second]
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn create_never_stores_plaintext_private_keys() {
        let dir = temp_dir("no-plaintext");
        let params = pq_params();
        let key_pair = crate::PqKeyPair::generate().unwrap();
        let secret = key_pair.secret_key_bytes();
        let secret_bytes: &[u8] = secret.as_ref();
        let wallet = PqWallet::from_key_pair(&params, key_pair);
        let store = EncryptedPqWalletStore::new(&dir, params);
        store.save(&wallet, "passphrase").unwrap();

        let bytes = fs::read(store.path()).unwrap();
        assert!(
            !bytes
                .windows(secret_bytes.len())
                .any(|window| window == secret_bytes),
            "encrypted PQ wallet file must not contain plaintext private key bytes"
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn create_refuses_to_overwrite_existing_custody() {
        let dir = temp_dir("already-exists");
        let store = EncryptedPqWalletStore::new(&dir, pq_params());
        let original = store.create("passphrase").unwrap();
        assert!(matches!(
            store.create("other passphrase"),
            Err(PqWalletStoreError::AlreadyExists)
        ));
        assert_eq!(
            store
                .open_unlocked("passphrase")
                .unwrap()
                .primary_address()
                .unwrap(),
            &original
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn backup_and_verified_restore_recover_the_same_custody() {
        let source_dir = temp_dir("backup-source");
        let backup_dir = temp_dir("backup-file");
        let restore_dir = temp_dir("backup-restore");
        let params = pq_params();
        let source = EncryptedPqWalletStore::new(&source_dir, params.clone());
        let address = source.create("passphrase").unwrap();
        let backup = backup_dir.join("pq-wallet.backup");

        assert!(matches!(
            source.backup_verified(&backup, "wrong passphrase"),
            Err(PqWalletStoreError::WrongPassphrase)
        ));
        assert!(!backup.exists());
        source.backup_verified(&backup, "passphrase").unwrap();
        let original = fs::read(&backup).unwrap();
        assert!(source.backup_verified(&backup, "passphrase").is_err());
        assert_eq!(
            fs::read(&backup).unwrap(),
            original,
            "backup never overwrites"
        );

        let restored = EncryptedPqWalletStore::new(&restore_dir, params.clone());
        restored
            .restore_verified(&backup, false, "passphrase")
            .unwrap();
        assert_eq!(
            restored
                .open_unlocked("passphrase")
                .unwrap()
                .primary_address()
                .unwrap(),
            &address
        );
        let _ = fs::remove_dir_all(source_dir);
        let _ = fs::remove_dir_all(backup_dir);
        let _ = fs::remove_dir_all(restore_dir);
    }

    #[test]
    fn failed_restore_never_replaces_the_existing_wallet() {
        let dir = temp_dir("restore-preserve");
        let backup_dir = temp_dir("restore-preserve-backup");
        let params = pq_params();
        let store = EncryptedPqWalletStore::new(&dir, params.clone());
        let original = store.create("original passphrase").unwrap();

        let other_dir = temp_dir("restore-preserve-other");
        let other = EncryptedPqWalletStore::new(&other_dir, params.clone());
        other.create("backup passphrase").unwrap();
        let good_backup = backup_dir.join("other.backup");
        other.backup(&good_backup).unwrap();
        let corrupt_backup = backup_dir.join("corrupt.backup");
        fs::write(&corrupt_backup, b"not a PQ wallet payload").unwrap();

        // Corrupt candidate: rejected before install.
        assert!(
            store
                .restore_verified(&corrupt_backup, true, "backup passphrase")
                .is_err()
        );
        // Authentic candidate but wrong passphrase: rejected before install.
        assert!(matches!(
            store.restore_verified(&good_backup, true, "wrong passphrase"),
            Err(PqWalletStoreError::WrongPassphrase)
        ));
        // Existing custody is still intact and openable.
        assert_eq!(
            store
                .open_unlocked("original passphrase")
                .unwrap()
                .primary_address()
                .unwrap(),
            &original
        );

        // Without force the destination is protected even for a valid backup.
        assert!(matches!(
            store.restore_verified(&good_backup, false, "backup passphrase"),
            Err(PqWalletStoreError::AlreadyExists)
        ));
        // With force the validated backup replaces the file.
        store
            .restore_verified(&good_backup, true, "backup passphrase")
            .unwrap();
        assert!(
            store.open_unlocked("original passphrase").is_err(),
            "replaced wallet must no longer authenticate"
        );
        assert!(store.open_unlocked("backup passphrase").is_ok());

        let _ = fs::remove_dir_all(dir);
        let _ = fs::remove_dir_all(backup_dir);
        let _ = fs::remove_dir_all(other_dir);
    }

    #[test]
    fn wrong_network_backup_is_rejected_without_installing() {
        let source_dir = temp_dir("restore-wrong-network-source");
        let backup_dir = temp_dir("restore-wrong-network-file");
        let destination_dir = temp_dir("restore-wrong-network-destination");
        let backup = backup_dir.join("pq-wallet.backup");
        let source = EncryptedPqWalletStore::new(&source_dir, pq_params());
        source.create("passphrase").unwrap();
        source.backup(&backup).unwrap();

        let destination =
            EncryptedPqWalletStore::new(&destination_dir, NetworkParams::mainnet_candidate());
        assert!(matches!(
            destination.restore_verified(&backup, true, "passphrase"),
            Err(PqWalletStoreError::WrongNetwork)
        ));
        assert!(!destination.exists());
        let _ = fs::remove_dir_all(source_dir);
        let _ = fs::remove_dir_all(backup_dir);
        let _ = fs::remove_dir_all(destination_dir);
    }

    #[test]
    fn operation_lock_excludes_concurrent_mutation_restore_and_backup() {
        let dir = temp_dir("operation-lock");
        let params = pq_params();
        let store = EncryptedPqWalletStore::new(&dir, params.clone());
        let passphrase = "passphrase";
        let original = store.create(passphrase).unwrap();
        let backup = dir.join("verified.backup");
        store.backup_verified(&backup, passphrase).unwrap();
        let wallet = store.open_unlocked(passphrase).unwrap();

        let held = lock_wallet_operation(store.path()).unwrap();
        let assert_busy = |result: Result<(), PqWalletStoreError>| {
            assert!(
                matches!(result, Err(PqWalletStoreError::Io(error))
                    if error.kind() == std::io::ErrorKind::WouldBlock),
                "a second mutator must observe a busy operation lock"
            );
        };
        assert_busy(store.new_address(passphrase).map(|_| ()));
        assert_busy(store.save(&wallet, passphrase));
        assert_busy(store.create(passphrase).map(|_| ()));
        assert_busy(store.backup(dir.join("racing.backup")));
        assert_busy(store.restore_verified(&backup, true, passphrase));
        assert!(!dir.join("racing.backup").exists());
        drop(held);

        // Read-only operations do not need the mutation lock.
        assert!(store.open_unlocked(passphrase).is_ok());
        let added = store.new_address(passphrase).unwrap();
        let reopened = store.open_unlocked(passphrase).unwrap();
        assert!(reopened.owns_address(&original));
        assert!(reopened.owns_address(&added));
        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn wallet_file_and_lock_are_owner_only_on_unix() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_dir("unix-permissions");
        let store = EncryptedPqWalletStore::new(&dir, pq_params());
        store.create("passphrase").unwrap();
        assert_eq!(
            fs::metadata(store.path()).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // Exercise the lock path, then inspect its mode too.
        let _ = store.status();
        assert_eq!(
            fs::metadata(dir.join("pq-wallet.dat.lock"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn wallet_operation_lock_rejects_a_symbolic_link() {
        let dir = temp_dir("unix-lock-symlink");
        let store = EncryptedPqWalletStore::new(&dir, pq_params());
        let target = dir.join("unrelated");
        fs::write(&target, b"unchanged").unwrap();
        std::os::unix::fs::symlink(&target, dir.join("pq-wallet.dat.lock")).unwrap();
        assert!(matches!(
            lock_wallet_operation(store.path()),
            Err(PqWalletStoreError::Format(
                "PQ wallet lock is not a regular file"
            ))
        ));
        assert_eq!(fs::read(&target).unwrap(), b"unchanged");
        let _ = fs::remove_dir_all(dir);
    }

    /// Writes a genuine historical V1/V2 envelope directly to the store path.
    /// The payload is produced by the wallet's own legacy-export test hook, so
    /// the upgrade tests exercise real historic layouts.
    fn write_legacy_store(
        store: &EncryptedPqWalletStore,
        wallet: &PqWallet,
        passphrase: &str,
        version: u8,
    ) {
        let encoded = wallet
            .export_encrypted_backup_for_test(&store.params, passphrase, version)
            .unwrap();
        if let Some(parent) = store.path().parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(store.path(), &encoded).unwrap();
    }

    fn kdf_profile_byte_index(params: &NetworkParams) -> usize {
        MAGIC_LEN + NETWORK_LENGTH_LEN + params.network_id.len() + params.magic.len()
    }

    #[test]
    fn legacy_v1_and_v2_files_migrate_to_v3_with_identical_custody() {
        let params = pq_params();
        for from_version in [1u8, 2u8] {
            let dir = temp_dir(&format!("migrate-v{from_version}"));
            let store = EncryptedPqWalletStore::new(&dir, params.clone());
            let wallet = PqWallet::create(&params).unwrap();
            write_legacy_store(&store, &wallet, "passphrase", from_version);
            let before = fs::read(store.path()).unwrap();
            let status = store.status().unwrap();
            assert_eq!(status.format_version, Some(from_version));
            assert_eq!(status.kdf_profile_version, None);

            let migration = store.migrate_to_current_format("passphrase").unwrap();
            assert_eq!(migration.from_version, from_version);
            assert_eq!(migration.to_version, PQ_BACKUP_CURRENT_FORMAT_VERSION);
            assert!(!migration.already_current);
            assert_eq!(
                migration.addresses,
                wallet.addresses().cloned().collect::<Vec<_>>()
            );
            let after = fs::read(store.path()).unwrap();
            assert_ne!(before, after, "migration must write a fresh V3 envelope");
            let status = store.status().unwrap();
            assert_eq!(
                status.format_version,
                Some(PQ_BACKUP_CURRENT_FORMAT_VERSION)
            );
            assert_eq!(
                status.kdf_profile_version,
                Some(crate::wallet::PQ_BACKUP_CURRENT_KDF_PROFILE_VERSION)
            );
            let reopened = store.open_unlocked("passphrase").unwrap();
            assert!(reopened.addresses().eq(migration.addresses.iter()));
            assert!(reopened.backup_recovery_verified());
            let _ = fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn migrate_to_current_format_is_idempotent_and_fails_closed() {
        let params = pq_params();
        let dir = temp_dir("migrate-current");
        let store = EncryptedPqWalletStore::new(&dir, params.clone());
        store.create("passphrase").unwrap();
        let before = fs::read(store.path()).unwrap();
        let migration = store.migrate_to_current_format("passphrase").unwrap();
        assert!(migration.already_current);
        assert_eq!(migration.from_version, PQ_BACKUP_CURRENT_FORMAT_VERSION);
        assert_eq!(migration.to_version, PQ_BACKUP_CURRENT_FORMAT_VERSION);
        assert_eq!(
            fs::read(store.path()).unwrap(),
            before,
            "a current wallet must not be rewritten"
        );
        assert!(matches!(
            store.migrate_to_current_format("wrong passphrase"),
            Err(PqWalletStoreError::WrongPassphrase)
        ));
        assert_eq!(fs::read(store.path()).unwrap(), before);
        let mainnet = EncryptedPqWalletStore::new(&dir, NetworkParams::mainnet_candidate());
        assert!(matches!(
            mainnet.migrate_to_current_format("passphrase"),
            Err(PqWalletStoreError::WrongNetwork)
        ));
        let missing_dir = temp_dir("migrate-missing");
        let missing = EncryptedPqWalletStore::new(&missing_dir, params);
        assert!(matches!(
            missing.migrate_to_current_format("passphrase"),
            Err(PqWalletStoreError::NotFound)
        ));
        let _ = fs::remove_dir_all(dir);
        let _ = fs::remove_dir_all(missing_dir);
    }

    #[test]
    fn failed_format_upgrade_preserves_the_legacy_wallet() {
        let dir = temp_dir("migrate-failure");
        let store = EncryptedPqWalletStore::new(&dir, pq_params());
        let wallet = PqWallet::create(&store.params).unwrap();
        write_legacy_store(&store, &wallet, "passphrase", 2);
        let before = fs::read(store.path()).unwrap();

        FAIL_NEXT_INSTALL.with(|fail| fail.set(true));
        assert!(store.migrate_to_current_format("passphrase").is_err());
        assert_eq!(fs::read(store.path()).unwrap(), before);
        assert_eq!(store.status().unwrap().format_version, Some(2));
        assert!(
            fs::read_dir(&dir).unwrap().all(|entry| {
                !entry
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .contains(".tmp")
            }),
            "failed upgrade must not leave candidate files behind"
        );

        // The legacy wallet is still openable and a later upgrade succeeds.
        assert!(store.open_unlocked("passphrase").is_ok());
        let migration = store.migrate_to_current_format("passphrase").unwrap();
        assert_eq!(migration.from_version, 2);
        assert!(store.open_unlocked("passphrase").is_ok());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn unknown_kdf_profile_is_rejected_before_a_passphrase_is_used() {
        let params = pq_params();
        let dir = temp_dir("bad-profile");
        let store = EncryptedPqWalletStore::new(&dir, params.clone());
        store.create("passphrase").unwrap();
        let mut bytes = fs::read(store.path()).unwrap();
        bytes[kdf_profile_byte_index(&params)] = 0xAA;
        fs::write(store.path(), &bytes).unwrap();

        // The format gate fires before any KDF allocation or passphrase use.
        assert!(matches!(
            store.status(),
            Err(PqWalletStoreError::Format(
                "unsupported PQ wallet KDF profile"
            ))
        ));
        assert!(matches!(
            store.migrate_to_current_format("passphrase"),
            Err(PqWalletStoreError::Format(
                "unsupported PQ wallet KDF profile"
            ))
        ));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn verified_upgrade_preserves_a_destination_when_exclusive_create_fails() {
        let dir = temp_dir("backup-upgrade-existing-destination");
        let destination = dir.join("existing.backup");
        let original = b"existing backup";
        fs::write(&destination, original).unwrap();

        assert!(matches!(
            write_verified_upgrade(&destination, b"new", &pq_params(), "passphrase", &[]),
            Err(PqWalletStoreError::AlreadyExists)
        ));
        assert_eq!(fs::read(&destination).unwrap(), original);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn legacy_backup_file_reencrypts_to_v3_and_verifies_identity() {
        let params = pq_params();
        let backup_dir = temp_dir("upgrade-backup-files");
        let wallet = PqWallet::create(&params).unwrap();
        let source = backup_dir.join("legacy-v2.backup");
        let legacy = wallet
            .export_encrypted_backup_for_test(&params, "passphrase", 2)
            .unwrap();
        fs::write(&source, &legacy).unwrap();

        let destination = backup_dir.join("current-v3.backup");
        let upgrade =
            reencrypt_pq_backup_to_current(&source, &destination, &params, "passphrase").unwrap();
        assert_eq!(upgrade.from_version, 2);
        assert_eq!(upgrade.to_version, PQ_BACKUP_CURRENT_FORMAT_VERSION);
        assert_eq!(
            upgrade.addresses,
            wallet.addresses().cloned().collect::<Vec<_>>()
        );
        assert_eq!(
            fs::read(&source).unwrap(),
            legacy,
            "the source backup is never modified"
        );
        let restored = PqWallet::restore_encrypted_backup(
            &params,
            "passphrase",
            &fs::read(&destination).unwrap(),
        )
        .unwrap();
        assert_eq!(
            restored.primary_address().unwrap(),
            wallet.primary_address().unwrap()
        );

        // Existing destinations are never overwritten.
        assert!(matches!(
            reencrypt_pq_backup_to_current(&source, &destination, &params, "passphrase"),
            Err(PqWalletStoreError::AlreadyExists)
        ));

        // Authentication, network and identity failures leave no destination.
        let failed_destination = backup_dir.join("failed.backup");
        assert!(matches!(
            reencrypt_pq_backup_to_current(
                &source,
                &failed_destination,
                &params,
                "wrong passphrase"
            ),
            Err(PqWalletStoreError::WrongPassphrase)
        ));
        assert!(!failed_destination.exists());
        let mainnet = NetworkParams::mainnet_candidate();
        assert!(matches!(
            reencrypt_pq_backup_to_current(&source, &failed_destination, &mainnet, "passphrase"),
            Err(PqWalletStoreError::WrongNetwork)
        ));
        assert!(!failed_destination.exists());
        assert_eq!(fs::read(&source).unwrap(), legacy);
        let _ = fs::remove_dir_all(backup_dir);
    }
}
