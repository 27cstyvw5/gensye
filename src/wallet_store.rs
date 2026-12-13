#![allow(deprecated)]

use core::fmt;
use std::{
    fs,
    io::Read,
    panic,
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use redb::{Database, TableDefinition};
use zeroize::Zeroizing;

use crate::{
    Address, KeyPair, NetworkParams, Wallet,
    platform_fs::{create_new_private, replace_file},
};

const TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("wallet");
const KEY_RECORD: &str = "record";
/// Historical v1 wallet record: network identity is cleartext metadata that is
/// not cryptographically bound to the ciphertext.
const MAGIC_V1: &[u8; 8] = b"GSYWAL01";
/// Current v2 wallet record: the complete records domain, network identifier,
/// signing magic, KDF/cipher metadata, salt, nonce and public address metadata
/// are authenticated as AEAD associated data.
const MAGIC_V2: &[u8; 8] = b"GSYWAL02";
/// Domain label authenticated inside every v2 record.
const RECORD_DOMAIN_V2: &str = "gensye-wallet-record-v2";
const KDF: &str = "argon2id-v1";
const CIPHER: &str = "xchacha20poly1305-v1";
const CIPHER_V2: &str = "xchacha20poly1305-v2";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const KEY_LEN: usize = 32;
const ARGON_M_COST: u32 = 19_456;
const ARGON_T_COST: u32 = 2;
const ARGON_P_COST: u32 = 1;
const MAX_WALLET_RECORD_BYTES: usize = 4 * 1024 * 1024;
// redb adds page and allocator overhead around the encrypted record. This cap
// deliberately leaves headroom over the maximum accepted record while keeping
// an operator-supplied backup from consuming unbounded disk space before it is
// authenticated and installed.
const MAX_WALLET_DATABASE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_WALLET_KEYS: usize = 10_000;
static WALLET_DB_OPEN_PANIC_HOOK_LOCK: Mutex<()> = Mutex::new(());
static CANDIDATE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[cfg(test)]
thread_local! {
    /// Test-only fault injection for an interrupted record write. The next
    /// `save_to_database` fails before committing; the previous record and
    /// database file remain untouched.
    static FAIL_NEXT_RECORD_WRITE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

pub struct EncryptedWalletStore {
    path: PathBuf,
    params: NetworkParams,
}

#[derive(Clone, Debug)]
pub struct WalletStatus {
    pub exists: bool,
    pub addresses: Vec<Address>,
}

/// Result of an explicit classical wallet-record format upgrade.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WalletRecordMigration {
    /// Record format version found before the operation (1 or 2).
    pub from_version: u8,
    /// Record format version after the operation.
    pub to_version: u8,
    /// True when the wallet already used the authenticated v2 record. No bytes
    /// were rewritten; the passphrase was still verified.
    pub already_current: bool,
    pub addresses: Vec<Address>,
}

impl EncryptedWalletStore {
    pub fn new(data_dir: impl AsRef<Path>, params: NetworkParams) -> Self {
        Self {
            path: data_dir.as_ref().join("wallet.redb"),
            params,
        }
    }

    pub fn exists(&self) -> bool {
        self.path.exists()
    }

    pub fn create(&self, passphrase: &str) -> Result<Address, WalletStoreError> {
        let _operation = lock_wallet_operation(&self.path)?;
        if self.exists() {
            return Err(WalletStoreError::AlreadyExists);
        }
        let wallet = Wallet::create(&self.params)?;
        let address = wallet.primary_address()?.clone();
        self.install_new_wallet(&wallet, passphrase)?;
        Ok(address)
    }

    /// Re-encrypt the same founder classical key into a separate JANUS wallet.
    /// Original custody is only read. Destination reservation is exclusive and
    /// all secrets stay in zeroizing key objects; no plaintext export exists.
    pub fn import_founder_custody(
        &self,
        source: &Self,
        source_passphrase: &str,
        new_passphrase: &str,
    ) -> Result<Address, WalletStoreError> {
        let rule = self
            .params
            .founder_migration
            .as_ref()
            .ok_or(WalletStoreError::Format("founder transition unavailable"))?;
        if source.params.address_prefix != self.params.address_prefix
            || (self.params.network == crate::Network::Mainnet
                && (self.params != NetworkParams::mainnet_candidate()
                    || source.params.network_id != "gensye-mainnet-v1"
                    || source.params.magic != *b"GMAN"))
        {
            return Err(WalletStoreError::Format(
                "historical founder network mismatch",
            ));
        }
        let original = source.open_unlocked(source_passphrase)?;
        let keys = original
            .classical_key_pairs()
            .into_iter()
            .filter(|key| {
                crate::PublicKeyHash::from_compressed_public_key(&key.public_key_bytes()).as_bytes()
                    == &rule.classical_public_key_hash
            })
            .collect::<Vec<_>>();
        if keys.len() != 1 {
            return Err(WalletStoreError::Format(
                "historical custody does not contain original founder key",
            ));
        }
        let wallet = Wallet::from_key_pairs(&self.params, keys);
        let address = wallet.primary_address()?.clone();
        let _operation = lock_wallet_operation(&self.path)?;
        if self.exists() {
            return Err(WalletStoreError::AlreadyExists);
        }
        self.install_new_wallet(&wallet, new_passphrase)?;
        Ok(address)
    }

    pub fn open_unlocked(&self, passphrase: &str) -> Result<Wallet, WalletStoreError> {
        let record = self.read_record()?;
        self.unlock_record(record, passphrase)
    }

    fn unlock_record(
        &self,
        record: WalletRecord,
        passphrase: &str,
    ) -> Result<Wallet, WalletStoreError> {
        let key = derive_key(passphrase, &record.salt)?;
        let cipher = XChaCha20Poly1305::new_from_slice(&key[..])
            .map_err(|_| WalletStoreError::Crypto("invalid key length"))?;
        let plaintext = Zeroizing::new(
            match record.format {
                // Historical v1 records were encrypted without associated data.
                WalletRecordFormat::V1 => cipher.decrypt(
                    XNonce::from_slice(&record.nonce),
                    record.ciphertext.as_ref(),
                ),
                // v2 authenticates the complete record header, including the
                // network identity and signing magic.
                WalletRecordFormat::V2 => cipher.decrypt(
                    XNonce::from_slice(&record.nonce),
                    Payload {
                        msg: record.ciphertext.as_ref(),
                        aad: &record.aad,
                    },
                ),
            }
            .map_err(|_| WalletStoreError::WrongPassphrase)?,
        );
        let wallet = decode_payload(plaintext.as_slice(), &self.params)?;
        if wallet.addresses().ne(record.addresses.iter()) {
            return Err(WalletStoreError::Format(
                "wallet address metadata disagrees with encrypted keys",
            ));
        }
        Ok(wallet)
    }

    pub fn status(&self) -> Result<WalletStatus, WalletStoreError> {
        if !self.exists() {
            return Ok(WalletStatus {
                exists: false,
                addresses: Vec::new(),
            });
        }
        Ok(WalletStatus {
            exists: true,
            addresses: self.read_record()?.addresses,
        })
    }

    pub fn new_address(&self, passphrase: &str) -> Result<Address, WalletStoreError> {
        let _operation = lock_wallet_operation(&self.path)?;
        // Keep both lifecycle ownership and the database lock across the entire
        // read-modify-write. A second process must not save a stale key set.
        let db = open_existing_wallet_db(&self.path)?;
        let record = read_record_from_database(&db, &self.params)?;
        let mut wallet = self.unlock_record(record, passphrase)?;
        let address = wallet.new_address()?;
        self.save_to_database(&db, &wallet, passphrase)?;
        Ok(address)
    }

    pub fn save(&self, wallet: &Wallet, passphrase: &str) -> Result<(), WalletStoreError> {
        let _operation = lock_wallet_operation(&self.path)?;
        if !self.exists() {
            return self.install_new_wallet(wallet, passphrase);
        }
        let db = open_existing_wallet_db(&self.path)?;
        let record = read_record_from_database(&db, &self.params)?;
        let current = self.unlock_record(record, passphrase)?;
        if !current
            .addresses()
            .all(|existing| wallet.addresses().any(|address| address == existing))
        {
            return Err(WalletStoreError::Format(
                "wallet save would discard existing keys; use explicit restore for replacement",
            ));
        }
        self.save_to_database(&db, wallet, passphrase)
    }

    /// The caller holds the lifecycle lock. An interrupted or invalid first
    /// write must leave the canonical path free for a safe retry.
    fn install_new_wallet(&self, wallet: &Wallet, passphrase: &str) -> Result<(), WalletStoreError> {
        let temporary = unique_candidate_path(&self.path);
        drop(create_new_private(&temporary)?);
        let result = (|| {
            let db = Database::create(&temporary).map_err(redb_error)?;
            self.save_to_database(&db, wallet, passphrase)?;
            drop(db);

            let candidate = Self {
                path: temporary.clone(),
                params: self.params.clone(),
            };
            if !candidate
                .open_unlocked(passphrase)?
                .addresses()
                .eq(wallet.addresses())
            {
                return Err(WalletStoreError::Format("new wallet identity mismatch"));
            }
            install_wallet_candidate(&temporary, &self.path, false).map_err(WalletStoreError::Io)
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result
    }

    /// Rewrites a legacy v1 wallet record as the authenticated v2 record while
    /// preserving the exact same keys, addresses and balances.
    ///
    /// The existing record is decrypted and validated first, then replaced
    /// inside a single redb write transaction. An interruption (wrong
    /// passphrase, format failure, injected write failure, process crash before
    /// commit) therefore leaves the previous v1 record intact and openable. A
    /// wallet that already uses v2 is not rewritten: the passphrase is still
    /// verified so an operator gets a real answer about the file.
    ///
    /// Ordinary saves (`create`, `new_address`, `save`) already write v2. This
    /// method exists so an operator can upgrade an untouched legacy wallet
    /// deliberately and prove the result.
    pub fn migrate_record_to_current_format(
        &self,
        passphrase: &str,
    ) -> Result<WalletRecordMigration, WalletStoreError> {
        let _operation = lock_wallet_operation(&self.path)?;
        if !self.exists() {
            return Err(WalletStoreError::NotFound);
        }
        let db = open_existing_wallet_db(&self.path)?;
        let record = read_record_from_database(&db, &self.params)?;
        let from_version = record.format.version();
        let wallet = self.unlock_record(record, passphrase)?;
        let addresses = wallet.addresses().cloned().collect::<Vec<_>>();
        if from_version >= WalletRecordFormat::V2.version() {
            return Ok(WalletRecordMigration {
                from_version,
                to_version: from_version,
                already_current: true,
                addresses,
            });
        }
        self.save_to_database(&db, &wallet, passphrase)?;
        Ok(WalletRecordMigration {
            from_version,
            to_version: WalletRecordFormat::V2.version(),
            already_current: false,
            addresses,
        })
    }

    fn save_to_database(
        &self,
        db: &Database,
        wallet: &Wallet,
        passphrase: &str,
    ) -> Result<(), WalletStoreError> {
        let record = WalletRecord::encrypt(wallet, &self.params, passphrase)?;
        let write = db.begin_write().map_err(redb_error)?;
        #[cfg(test)]
        if FAIL_NEXT_RECORD_WRITE.with(|fail| fail.replace(false)) {
            // Returning with the uncommitted write transaction aborts it: the
            // previous record stays authoritative.
            return Err(WalletStoreError::Io(std::io::Error::other(
                "injected wallet record write failure",
            )));
        }
        {
            let mut table = write.open_table(TABLE).map_err(redb_error)?;
            let encoded = record.encode(&self.params)?;
            table
                .insert(KEY_RECORD, encoded.as_slice())
                .map_err(redb_error)?;
        }
        write.commit().map_err(redb_error)
    }

    pub fn backup(&self, destination: impl AsRef<Path>) -> Result<(), WalletStoreError> {
        let _operation = lock_wallet_operation(&self.path)?;
        self.backup_locked(destination.as_ref())
    }

    fn backup_locked(&self, destination: &Path) -> Result<(), WalletStoreError> {
        if !self.exists() {
            return Err(WalletStoreError::NotFound);
        }
        copy_new(&self.path, destination)
    }

    /// Verifies both the source and copied encrypted payload using the passphrase.
    /// A backup remains encrypted and is never replaced when the path exists.
    pub fn backup_verified(
        &self,
        destination: impl AsRef<Path>,
        passphrase: &str,
    ) -> Result<(), WalletStoreError> {
        let _operation = lock_wallet_operation(&self.path)?;
        let source_addresses = self
            .open_unlocked(passphrase)?
            .addresses()
            .cloned()
            .collect::<Vec<_>>();
        let destination = destination.as_ref();
        self.backup_locked(destination)?;
        let copy = Self {
            path: destination.to_path_buf(),
            params: self.params.clone(),
        };
        let result = match copy.open_unlocked(passphrase) {
            Ok(restored) if restored.addresses().eq(source_addresses.iter()) => Ok(()),
            Ok(_) => Err(WalletStoreError::Format("backup identity mismatch")),
            Err(error) => Err(error),
        };
        if result.is_err() {
            let _ = fs::remove_file(destination);
        }
        result
    }

    pub fn restore_verified(
        data_dir: impl AsRef<Path>,
        backup: impl AsRef<Path>,
        params: NetworkParams,
        overwrite: bool,
        passphrase: &str,
    ) -> Result<(), WalletStoreError> {
        Self::restore_checked(data_dir, backup, params, overwrite, Some(passphrase))
    }

    pub fn restore(
        data_dir: impl AsRef<Path>,
        backup: impl AsRef<Path>,
        params: NetworkParams,
        overwrite: bool,
    ) -> Result<(), WalletStoreError> {
        Self::restore_checked(data_dir, backup, params, overwrite, None)
    }

    fn restore_checked(
        data_dir: impl AsRef<Path>,
        backup: impl AsRef<Path>,
        params: NetworkParams,
        overwrite: bool,
        passphrase: Option<&str>,
    ) -> Result<(), WalletStoreError> {
        let path = data_dir.as_ref().join("wallet.redb");
        let _operation = lock_wallet_operation(&path)?;
        if path.exists() && !overwrite {
            return Err(WalletStoreError::AlreadyExists);
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(WalletStoreError::Io)?;
        }
        let temporary = unique_candidate_path(&path);
        copy_new(backup.as_ref(), &temporary)?;
        let candidate = Self {
            path: temporary.clone(),
            params,
        };
        if let Err(error) = candidate.read_record() {
            let _ = fs::remove_file(&temporary);
            return Err(error);
        }
        if let Some(passphrase) = passphrase
            && let Err(error) = candidate.open_unlocked(passphrase)
        {
            let _ = fs::remove_file(&temporary);
            return Err(error);
        }
        let installed = install_wallet_candidate(&temporary, &path, overwrite);
        if let Err(error) = installed {
            let _ = fs::remove_file(&temporary);
            return Err(WalletStoreError::Io(error));
        }
        Ok(())
    }

    fn read_record(&self) -> Result<WalletRecord, WalletStoreError> {
        if !self.exists() {
            return Err(WalletStoreError::NotFound);
        }
        let db = open_existing_wallet_db(&self.path)?;
        read_record_from_database(&db, &self.params)
    }
}

fn install_wallet_candidate(temporary: &Path, path: &Path, overwrite: bool) -> std::io::Result<()> {
    if overwrite {
        replace_file(temporary, path)
    } else {
        // Linking is an atomic no-replace install on the same filesystem.
        // A concurrent creator (including an older client) cannot be
        // overwritten between the initial check and final installation.
        fs::hard_link(temporary, path)?;
        // The destination is authoritative after the no-replace link succeeds.
        let _ = fs::remove_file(temporary);
        Ok(())
    }
}

fn read_record_from_database(
    db: &Database,
    params: &NetworkParams,
) -> Result<WalletRecord, WalletStoreError> {
    let read = db.begin_read().map_err(redb_error)?;
    let table = read.open_table(TABLE).map_err(redb_error)?;
    let bytes = table
        .get(KEY_RECORD)
        .map_err(redb_error)?
        .ok_or(WalletStoreError::NotFound)?;
    WalletRecord::decode(bytes.value(), params)
}

/// A stable lock inode serializes wallet mutations, replacement and backup.
/// It is deliberately retained after unlock: deleting it permits two callers
/// to lock different inodes at the same path. OS ownership ends on process exit.
fn lock_wallet_operation(path: &Path) -> Result<fs::File, WalletStoreError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(WalletStoreError::Io)?;
    }
    let lock_path = path.with_extension("redb.lock");
    match create_new_private(&lock_path) {
        // Windows private creation uses FILE_SHARE_NONE. Reopen uniformly so
        // the persistent OS lock, rather than the creation handle, owns access.
        Ok(file) => drop(file),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => (),
        Err(error) => return Err(WalletStoreError::Io(error)),
    }
    let metadata = fs::symlink_metadata(&lock_path).map_err(WalletStoreError::Io)?;
    if !metadata.file_type().is_file() {
        return Err(WalletStoreError::Format(
            "wallet lock is not a regular file",
        ));
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_path)
        .map_err(WalletStoreError::Io)?;
    file.try_lock()
        .map_err(|error| WalletStoreError::Io(error.into()))?;
    Ok(file)
}

fn copy_new(source: &Path, destination: &Path) -> Result<(), WalletStoreError> {
    let metadata = fs::symlink_metadata(source).map_err(WalletStoreError::Io)?;
    if !metadata.file_type().is_file() {
        return Err(WalletStoreError::Format(
            "wallet backup is not a regular file",
        ));
    }
    if metadata.len() > MAX_WALLET_DATABASE_BYTES {
        return Err(WalletStoreError::Format("wallet backup exceeds size limit"));
    }

    let source = fs::File::open(source).map_err(WalletStoreError::Io)?;
    let mut target = create_new_private(destination).map_err(WalletStoreError::Io)?;
    // Metadata may become stale after the check above. Copy at most one byte
    // beyond the ceiling so a concurrently enlarged file remains bounded too.
    let mut bounded_source = source.take(MAX_WALLET_DATABASE_BYTES + 1);
    let result = match std::io::copy(&mut bounded_source, &mut target) {
        Ok(copied) if copied > MAX_WALLET_DATABASE_BYTES => {
            drop(target);
            let _ = fs::remove_file(destination);
            return Err(WalletStoreError::Format("wallet backup exceeds size limit"));
        }
        Ok(_) => target.sync_all(),
        Err(error) => Err(error),
    };
    if let Err(error) = result {
        drop(target);
        let _ = fs::remove_file(destination);
        return Err(WalletStoreError::Io(error));
    }
    Ok(())
}

fn unique_candidate_path(path: &Path) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let sequence = CANDIDATE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    path.with_extension(format!(
        "redb.candidate.{}.{}.{}.tmp",
        std::process::id(),
        nonce,
        sequence
    ))
}

/// Versioned encrypted wallet-record format.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum WalletRecordFormat {
    /// Historical record: network identity and all metadata are cleartext and
    /// not bound to the ciphertext.
    V1,
    /// Current record: the complete header is AEAD associated data.
    V2,
}

impl WalletRecordFormat {
    const fn version(self) -> u8 {
        match self {
            Self::V1 => 1,
            Self::V2 => 2,
        }
    }
}

struct WalletRecord {
    format: WalletRecordFormat,
    salt: [u8; SALT_LEN],
    nonce: [u8; NONCE_LEN],
    addresses: Vec<Address>,
    ciphertext: Vec<u8>,
    /// Exact authenticated header bytes for v2; empty for historical v1.
    aad: Vec<u8>,
}

impl WalletRecord {
    /// Encrypts a wallet as the current authenticated v2 record.
    fn encrypt(
        wallet: &Wallet,
        params: &NetworkParams,
        passphrase: &str,
    ) -> Result<Self, WalletStoreError> {
        Self::encrypt_for_format(wallet, params, passphrase, WalletRecordFormat::V2)
    }

    /// Test-only construction of a historical v1 record.
    #[cfg(test)]
    fn encrypt_v1(
        wallet: &Wallet,
        params: &NetworkParams,
        passphrase: &str,
    ) -> Result<Self, WalletStoreError> {
        Self::encrypt_for_format(wallet, params, passphrase, WalletRecordFormat::V1)
    }

    fn encrypt_for_format(
        wallet: &Wallet,
        params: &NetworkParams,
        passphrase: &str,
        format: WalletRecordFormat,
    ) -> Result<Self, WalletStoreError> {
        let mut salt = [0_u8; SALT_LEN];
        let mut nonce = [0_u8; NONCE_LEN];
        getrandom::fill(&mut salt).map_err(|error| WalletStoreError::Entropy(error.to_string()))?;
        getrandom::fill(&mut nonce)
            .map_err(|error| WalletStoreError::Entropy(error.to_string()))?;
        let key = derive_key(passphrase, &salt)?;
        let cipher = XChaCha20Poly1305::new_from_slice(&key[..])
            .map_err(|_| WalletStoreError::Crypto("invalid key length"))?;
        let payload = encode_payload(wallet)?;
        let addresses = wallet.addresses().cloned().collect::<Vec<_>>();
        if addresses.len() > MAX_WALLET_KEYS {
            return Err(WalletStoreError::Format("too many wallet keys"));
        }
        if addresses
            .iter()
            .any(|address| address.version() != params.address_prefix)
        {
            return Err(WalletStoreError::WrongNetwork);
        }
        let mut record = Self {
            format,
            salt,
            nonce,
            addresses,
            ciphertext: Vec::new(),
            aad: Vec::new(),
        };
        // The encoded header is exactly what v2 authenticates. Build it before
        // encryption so the AEAD covers every cleartext field.
        let header = record.encode_header(params)?;
        let nonce_ref = XNonce::from_slice(&record.nonce);
        let ciphertext = match format {
            WalletRecordFormat::V1 => cipher.encrypt(nonce_ref, payload.as_slice()),
            WalletRecordFormat::V2 => cipher.encrypt(
                nonce_ref,
                Payload {
                    msg: payload.as_slice(),
                    aad: &header,
                },
            ),
        }
        .map_err(|_| WalletStoreError::Crypto("encryption failed"))?;
        record.ciphertext = ciphertext;
        if format == WalletRecordFormat::V2 {
            record.aad = header;
        }
        Ok(record)
    }

    fn encode_header(&self, params: &NetworkParams) -> Result<Vec<u8>, WalletStoreError> {
        let mut out = Vec::new();
        match self.format {
            WalletRecordFormat::V1 => {
                out.extend_from_slice(MAGIC_V1);
                put_str(&mut out, params.network_id)?;
                put_str(&mut out, KDF)?;
                out.extend_from_slice(&ARGON_M_COST.to_le_bytes());
                out.extend_from_slice(&ARGON_T_COST.to_le_bytes());
                out.extend_from_slice(&ARGON_P_COST.to_le_bytes());
                put_bytes(&mut out, &self.salt)?;
                put_str(&mut out, CIPHER)?;
                put_bytes(&mut out, &self.nonce)?;
            }
            WalletRecordFormat::V2 => {
                out.extend_from_slice(MAGIC_V2);
                // Explicit record-domain label: separates this AEAD use from
                // every other Gensye wallet/payload domain.
                put_str(&mut out, RECORD_DOMAIN_V2)?;
                put_str(&mut out, params.network_id)?;
                out.extend_from_slice(&params.magic);
                put_str(&mut out, KDF)?;
                out.extend_from_slice(&ARGON_M_COST.to_le_bytes());
                out.extend_from_slice(&ARGON_T_COST.to_le_bytes());
                out.extend_from_slice(&ARGON_P_COST.to_le_bytes());
                put_bytes(&mut out, &self.salt)?;
                put_str(&mut out, CIPHER_V2)?;
                put_bytes(&mut out, &self.nonce)?;
            }
        }
        put_u32(&mut out, self.addresses.len())?;
        for address in &self.addresses {
            put_str(&mut out, &address.encode())?;
        }
        Ok(out)
    }

    fn encode(&self, params: &NetworkParams) -> Result<Vec<u8>, WalletStoreError> {
        let mut out = self.encode_header(params)?;
        put_bytes(&mut out, &self.ciphertext)?;
        Ok(out)
    }

    fn decode(bytes: &[u8], params: &NetworkParams) -> Result<Self, WalletStoreError> {
        if bytes.len() > MAX_WALLET_RECORD_BYTES {
            return Err(WalletStoreError::Format("wallet record too large"));
        }
        let magic = bytes
            .get(..MAGIC_V1.len())
            .ok_or(WalletStoreError::Format("bad wallet magic"))?;
        let format = if magic == MAGIC_V1 {
            WalletRecordFormat::V1
        } else if magic == MAGIC_V2 {
            WalletRecordFormat::V2
        } else {
            return Err(WalletStoreError::Format("bad wallet magic"));
        };
        let mut reader = WalletReader::new(bytes);
        reader.take(MAGIC_V1.len())?;
        let salt: [u8; SALT_LEN];
        let nonce: [u8; NONCE_LEN];
        let addresses: Vec<Address>;
        let aad: Vec<u8>;
        match format {
            WalletRecordFormat::V1 => {
                // Byte-layout compatibility: the historical record carried an
                // unauthenticated network identifier as cleartext metadata.
                if reader.string()? != params.network_id {
                    return Err(WalletStoreError::WrongNetwork);
                }
                if reader.string()? != KDF {
                    return Err(WalletStoreError::Format("unsupported KDF"));
                }
                if reader.u32()? != ARGON_M_COST
                    || reader.u32()? != ARGON_T_COST
                    || reader.u32()? != ARGON_P_COST
                {
                    return Err(WalletStoreError::Format("unsupported KDF parameters"));
                }
                salt = reader
                    .bytes()?
                    .try_into()
                    .map_err(|_| WalletStoreError::Format("salt length"))?;
                if reader.string()? != CIPHER {
                    return Err(WalletStoreError::Format("unsupported cipher"));
                }
                nonce = reader
                    .bytes()?
                    .try_into()
                    .map_err(|_| WalletStoreError::Format("nonce length"))?;
                addresses = read_record_addresses(&mut reader, params)?;
                aad = Vec::new();
            }
            WalletRecordFormat::V2 => {
                if reader.string()? != RECORD_DOMAIN_V2 {
                    return Err(WalletStoreError::Format("unsupported wallet record domain"));
                }
                if reader.string()? != params.network_id {
                    return Err(WalletStoreError::WrongNetwork);
                }
                if reader.take(params.magic.len())? != params.magic.as_slice() {
                    return Err(WalletStoreError::WrongNetwork);
                }
                if reader.string()? != KDF {
                    return Err(WalletStoreError::Format("unsupported KDF"));
                }
                if reader.u32()? != ARGON_M_COST
                    || reader.u32()? != ARGON_T_COST
                    || reader.u32()? != ARGON_P_COST
                {
                    return Err(WalletStoreError::Format("unsupported KDF parameters"));
                }
                salt = reader
                    .bytes()?
                    .try_into()
                    .map_err(|_| WalletStoreError::Format("salt length"))?;
                if reader.string()? != CIPHER_V2 {
                    return Err(WalletStoreError::Format("unsupported cipher"));
                }
                nonce = reader
                    .bytes()?
                    .try_into()
                    .map_err(|_| WalletStoreError::Format("nonce length"))?;
                addresses = read_record_addresses(&mut reader, params)?;
                let header_len = reader.offset();
                aad = bytes
                    .get(..header_len)
                    .ok_or(WalletStoreError::Format("truncated wallet record"))?
                    .to_vec();
            }
        }
        let ciphertext = reader.bytes()?.to_vec();
        reader.finish()?;
        Ok(Self {
            format,
            salt,
            nonce,
            addresses,
            ciphertext,
            aad,
        })
    }
}

fn read_record_addresses(
    reader: &mut WalletReader<'_>,
    params: &NetworkParams,
) -> Result<Vec<Address>, WalletStoreError> {
    let count = checked_count(reader.u32()?)?;
    if count > MAX_WALLET_KEYS {
        return Err(WalletStoreError::Format("too many wallet addresses"));
    }
    let mut addresses = Vec::with_capacity(count);
    for _ in 0..count {
        addresses.push(Address::decode(&reader.string()?, params.address_prefix)?);
    }
    Ok(addresses)
}

fn encode_payload(wallet: &Wallet) -> Result<Zeroizing<Vec<u8>>, WalletStoreError> {
    let keys = wallet.secret_key_bytes();
    if keys.len() > MAX_WALLET_KEYS {
        return Err(WalletStoreError::Format("too many wallet keys"));
    }
    // Reserve the complete plaintext before appending any secret material.
    let mut out = Zeroizing::new(Vec::with_capacity(4 + keys.len() * 32));
    put_u32(&mut out, keys.len())?;
    for key in keys {
        out.extend_from_slice(key.as_ref());
    }
    Ok(out)
}

fn decode_payload(bytes: &[u8], params: &NetworkParams) -> Result<Wallet, WalletStoreError> {
    if bytes.len() > MAX_WALLET_RECORD_BYTES {
        return Err(WalletStoreError::Format("wallet payload too large"));
    }
    let mut reader = WalletReader::new(bytes);
    let count = checked_count(reader.u32()?)?;
    if count > MAX_WALLET_KEYS {
        return Err(WalletStoreError::Format("too many wallet keys"));
    }
    let mut keys = Vec::with_capacity(count);
    for _ in 0..count {
        let secret = Zeroizing::new(
            reader
                .take(32)?
                .try_into()
                .map_err(|_| WalletStoreError::Format("secret length"))?,
        );
        keys.push(KeyPair::from_secret_bytes(*secret)?);
    }
    reader.finish()?;
    Ok(Wallet::from_key_pairs(params, keys))
}

fn derive_key(
    passphrase: &str,
    salt: &[u8; SALT_LEN],
) -> Result<Zeroizing<[u8; KEY_LEN]>, WalletStoreError> {
    let params = Params::new(ARGON_M_COST, ARGON_T_COST, ARGON_P_COST, Some(KEY_LEN))
        .map_err(|_| WalletStoreError::Crypto("invalid KDF parameters"))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0_u8; KEY_LEN]);
    argon
        .hash_password_into(passphrase.as_bytes(), salt, key.as_mut())
        .map_err(|_| WalletStoreError::Crypto("KDF failed"))?;
    Ok(key)
}

/// Opens an operator-supplied wallet database without permitting malformed
/// on-disk state in the storage backend to terminate the CLI process.
fn open_existing_wallet_db(path: &Path) -> Result<Database, WalletStoreError> {
    let hook_lock = WALLET_DB_OPEN_PANIC_HOOK_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let previous_hook = panic::take_hook();
    panic::set_hook(Box::new(|_| {}));
    let result = panic::catch_unwind(panic::AssertUnwindSafe(|| Database::open(path)));
    panic::set_hook(previous_hook);
    drop(hook_lock);
    result
        .map_err(|_| WalletStoreError::Database("wallet database is corrupt".to_owned()))?
        .map_err(redb_error)
}

struct WalletReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> WalletReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }
    fn take(&mut self, len: usize) -> Result<&'a [u8], WalletStoreError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(WalletStoreError::Format("length overflow"))?;
        let value = self
            .bytes
            .get(self.pos..end)
            .ok_or(WalletStoreError::Format("truncated wallet"))?;
        self.pos = end;
        Ok(value)
    }
    fn u32(&mut self) -> Result<u32, WalletStoreError> {
        Ok(u32::from_le_bytes(
            self.take(4)?
                .try_into()
                .map_err(|_| WalletStoreError::Format("u32 length"))?,
        ))
    }
    fn bytes(&mut self) -> Result<&'a [u8], WalletStoreError> {
        let len = checked_count(self.u32()?)?;
        self.take(len)
    }
    fn string(&mut self) -> Result<String, WalletStoreError> {
        String::from_utf8(self.bytes()?.to_vec())
            .map_err(|_| WalletStoreError::Format("invalid utf8"))
    }
    fn finish(self) -> Result<(), WalletStoreError> {
        if self.pos == self.bytes.len() {
            Ok(())
        } else {
            Err(WalletStoreError::Format("trailing bytes"))
        }
    }
    /// Number of bytes consumed so far; used to delimit the authenticated v2
    /// record header from the ciphertext field.
    fn offset(&self) -> usize {
        self.pos
    }
}

fn checked_count(value: u32) -> Result<usize, WalletStoreError> {
    usize::try_from(value).map_err(|_| WalletStoreError::Format("length overflow"))
}

fn put_u32(out: &mut Vec<u8>, value: usize) -> Result<(), WalletStoreError> {
    let value = u32::try_from(value).map_err(|_| WalletStoreError::Format("length overflow"))?;
    out.extend_from_slice(&value.to_le_bytes());
    Ok(())
}
fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), WalletStoreError> {
    put_u32(out, bytes.len())?;
    out.extend_from_slice(bytes);
    Ok(())
}
fn put_str(out: &mut Vec<u8>, value: &str) -> Result<(), WalletStoreError> {
    put_bytes(out, value.as_bytes())
}

fn redb_error(error: impl std::error::Error) -> WalletStoreError {
    WalletStoreError::Database(error.to_string())
}

#[derive(Debug)]
pub enum WalletStoreError {
    Io(std::io::Error),
    Database(String),
    AlreadyExists,
    NotFound,
    WrongPassphrase,
    WrongNetwork,
    Format(&'static str),
    Crypto(&'static str),
    Entropy(String),
    Wallet(crate::WalletError),
    Address(crate::AddressError),
    Key(crate::CryptoError),
}

impl fmt::Display for WalletStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "wallet I/O failed: {error}"),
            Self::Database(error) => write!(f, "wallet database failed: {error}"),
            Self::AlreadyExists => f.write_str("wallet already exists"),
            Self::NotFound => f.write_str("wallet not found"),
            Self::WrongPassphrase => f.write_str("wrong wallet passphrase or tampered wallet"),
            Self::WrongNetwork => f.write_str("wallet belongs to another network"),
            Self::Format(reason) => write!(f, "wallet format error: {reason}"),
            Self::Crypto(reason) => write!(f, "wallet cryptography failed: {reason}"),
            Self::Entropy(error) => write!(f, "wallet entropy failed: {error}"),
            Self::Wallet(error) => write!(f, "{error}"),
            Self::Address(error) => write!(f, "{error}"),
            Self::Key(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for WalletStoreError {}

impl From<std::io::Error> for WalletStoreError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}
impl From<crate::WalletError> for WalletStoreError {
    fn from(error: crate::WalletError) -> Self {
        Self::Wallet(error)
    }
}
impl From<crate::AddressError> for WalletStoreError {
    fn from(error: crate::AddressError) -> Self {
        Self::Address(error)
    }
}
impl From<crate::CryptoError> for WalletStoreError {
    fn from(error: crate::CryptoError) -> Self {
        Self::Key(error)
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

    use redb::ReadableTable;

    use super::*;
    use crate::{Amount, Blockchain};

    static TEMP_DIR_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn failed_first_write_keeps_classical_wallet_creation_retryable() {
        let dir = temp_dir("create-retry");
        let store = EncryptedWalletStore::new(&dir, NetworkParams::devnet());
        let passphrase = "disposable-wallet-create-retry-passphrase";
        FAIL_NEXT_RECORD_WRITE.with(|fail| fail.set(true));
        assert!(matches!(
            store.create(passphrase),
            Err(WalletStoreError::Io(_))
        ));
        assert!(!store.exists());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1); // Lifecycle lock only.
        let address = store.create(passphrase).unwrap();
        assert!(store.open_unlocked(passphrase).unwrap().addresses().eq([&address]));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn stale_wallet_snapshot_cannot_discard_a_successful_new_address() {
        let dir = temp_dir("stale-snapshot");
        let store = EncryptedWalletStore::new(&dir, NetworkParams::devnet());
        let passphrase = "disposable-stale-wallet-passphrase";
        let original = store.create(passphrase).unwrap();
        let stale = store.open_unlocked(passphrase).unwrap();
        let added = store.new_address(passphrase).unwrap();
        assert!(matches!(
            store.save(&stale, passphrase),
            Err(WalletStoreError::Format(_))
        ));
        let reopened = store.open_unlocked(passphrase).unwrap();
        assert!(reopened.addresses().any(|address| address == &original));
        assert!(reopened.addresses().any(|address| address == &added));
        assert_eq!(reopened.addresses().count(), 2);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn concurrent_new_address_never_loses_a_successfully_returned_key() {
        let dir = temp_dir("concurrent-address");
        let params = NetworkParams::devnet();
        let store = EncryptedWalletStore::new(&dir, params.clone());
        let passphrase = "disposable-concurrent-wallet-passphrase";
        let original = store.create(passphrase).unwrap();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(4));
        let mut workers = Vec::new();
        for _ in 0..4 {
            let dir = dir.clone();
            let params = params.clone();
            let barrier = barrier.clone();
            workers.push(std::thread::spawn(move || {
                let store = EncryptedWalletStore::new(dir, params);
                barrier.wait();
                store.new_address(passphrase)
            }));
        }
        let successful = workers
            .into_iter()
            .filter_map(|worker| worker.join().unwrap().ok())
            .collect::<Vec<_>>();
        assert!(!successful.is_empty(), "at least one caller must progress");
        let wallet = store.open_unlocked(passphrase).unwrap();
        assert!(wallet.addresses().any(|address| address == &original));
        for address in &successful {
            assert!(
                wallet.addresses().any(|stored| stored == address),
                "a successfully returned key was overwritten: {address}"
            );
        }
        assert_eq!(wallet.addresses().count(), 1 + successful.len());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn wallet_lifecycle_lock_excludes_mutation_restore_and_backup() {
        let dir = temp_dir("operation-lock");
        let params = NetworkParams::devnet();
        let store = EncryptedWalletStore::new(&dir, params.clone());
        let passphrase = "disposable-operation-lock-passphrase";
        let original = store.create(passphrase).unwrap();
        let backup = dir.join("verified-backup.redb");
        store.backup_verified(&backup, passphrase).unwrap();
        let wallet = store.open_unlocked(passphrase).unwrap();
        let held = lock_wallet_operation(&store.path).unwrap();
        let assert_busy = |result: Result<(), WalletStoreError>| {
            assert!(matches!(result, Err(WalletStoreError::Io(error))
                if error.kind() == std::io::ErrorKind::WouldBlock));
        };
        assert_busy(store.new_address(passphrase).map(|_| ()));
        assert_busy(store.save(&wallet, passphrase));
        assert_busy(store.create(passphrase).map(|_| ()));
        assert_busy(store.backup(dir.join("racing-backup.redb")));
        assert_busy(EncryptedWalletStore::restore_verified(
            &dir, &backup, params, true, passphrase,
        ));
        assert!(!dir.join("racing-backup.redb").exists());
        assert_eq!(store.status().unwrap().addresses, vec![original.clone()]);
        drop(held);
        let added = store.new_address(passphrase).unwrap();
        let reopened = store.open_unlocked(passphrase).unwrap();
        assert!(reopened.addresses().any(|address| address == &original));
        assert!(reopened.addresses().any(|address| address == &added));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn no_replace_restore_install_preserves_a_late_created_destination() {
        let dir = temp_dir("restore-no-clobber");
        let temporary = dir.join("validated-restore.tmp");
        let destination = dir.join("wallet.redb");
        fs::write(&temporary, b"validated backup fixture").unwrap();
        // The destination appears after the caller's initial absence check.
        fs::write(&destination, b"concurrently created wallet fixture").unwrap();
        let error = install_wallet_candidate(&temporary, &destination, false).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(
            fs::read(&destination).unwrap(),
            b"concurrently created wallet fixture"
        );
        assert_eq!(fs::read(&temporary).unwrap(), b"validated backup fixture");
        fs::remove_file(&destination).unwrap();
        install_wallet_candidate(&temporary, &destination, false).unwrap();
        assert_eq!(fs::read(&destination).unwrap(), b"validated backup fixture");
        assert!(!temporary.exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn wallet_operation_lock_rejects_a_symbolic_link() {
        let dir = temp_dir("lock-symlink");
        let path = dir.join("wallet.redb");
        let target = dir.join("unrelated");
        fs::write(&target, b"unchanged").unwrap();
        std::os::unix::fs::symlink(&target, path.with_extension("redb.lock")).unwrap();
        assert!(matches!(
            lock_wallet_operation(&path),
            Err(WalletStoreError::Format(
                "wallet lock is not a regular file"
            ))
        ));
        assert_eq!(fs::read(target).unwrap(), b"unchanged");
        fs::remove_dir_all(dir).unwrap();
    }

    fn temp_dir(name: &str) -> PathBuf {
        for _ in 0..100 {
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let sequence = TEMP_DIR_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "gensye-wallet-test-{name}-{}-{nonce}-{sequence}",
                std::process::id()
            ));
            match fs::create_dir(&path) {
                Ok(()) => return path,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("failed to reserve wallet test temp dir {path:?}: {error}"),
            }
        }
        panic!("failed to reserve a unique wallet test temp dir for {name}");
    }

    #[test]
    fn wallet_test_temp_dirs_are_unique_and_reserved() {
        let first = temp_dir("reserved");
        let second = temp_dir("reserved");
        assert_ne!(first, second);
        assert!(first.is_dir());
        assert!(second.is_dir());
        let _ = fs::remove_dir_all(first);
        let _ = fs::remove_dir_all(second);
    }

    #[test]
    fn wallet_create_open_wrong_password_and_new_address_persistence() {
        let dir = temp_dir("open");
        let params = NetworkParams::devnet();
        let store = EncryptedWalletStore::new(&dir, params);
        let first = store.create("correct horse").unwrap();
        assert_eq!(store.status().unwrap().addresses, vec![first.clone()]);
        let wallet = store.open_unlocked("correct horse").unwrap();
        assert_eq!(wallet.primary_address().unwrap(), &first);
        assert!(matches!(
            store.open_unlocked("wrong"),
            Err(WalletStoreError::WrongPassphrase)
        ));
        let second = store.new_address("correct horse").unwrap();
        let reopened = store.open_unlocked("correct horse").unwrap();
        assert_eq!(
            reopened.addresses().cloned().collect::<Vec<_>>(),
            vec![first, second]
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn mainnet_wallet_round_trip_uses_mainnet_network_tag() {
        let dir = temp_dir("mainnet");
        let params = NetworkParams::mainnet_candidate();
        let store = EncryptedWalletStore::new(&dir, params.clone());
        let address = store.create("mainnet pass").unwrap();

        assert_eq!(address.version(), params.address_prefix);
        assert_eq!(store.status().unwrap().addresses, vec![address.clone()]);
        assert_eq!(
            store
                .open_unlocked("mainnet pass")
                .unwrap()
                .primary_address()
                .unwrap(),
            &address
        );
        assert!(matches!(
            EncryptedWalletStore::new(&dir, NetworkParams::devnet()).status(),
            Err(WalletStoreError::WrongNetwork)
        ));

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn wallet_file_does_not_contain_raw_secret_and_tampering_fails() {
        let dir = temp_dir("tamper");
        let params = NetworkParams::devnet();
        let store = EncryptedWalletStore::new(&dir, params);
        store.create("pass").unwrap();
        let wallet = store.open_unlocked("pass").unwrap();
        let secrets = wallet.secret_key_bytes();
        let secret = secrets[0].as_ref();
        let path = dir.join("wallet.redb");
        let bytes = fs::read(&path).unwrap();
        assert!(!bytes.windows(secret.len()).any(|window| window == secret));
        let db = Database::open(&path).unwrap();
        let write = db.begin_write().unwrap();
        {
            let mut table = write.open_table(TABLE).unwrap();
            let mut record = table.get(KEY_RECORD).unwrap().unwrap().value().to_vec();
            let last = record.len() - 1;
            record[last] ^= 1;
            table.insert(KEY_RECORD, record.as_slice()).unwrap();
        }
        write.commit().unwrap();
        assert!(store.open_unlocked("pass").is_err());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn corrupted_wallet_database_header_fails_closed_without_panicking() {
        let dir = temp_dir("database-header-corruption");
        let store = EncryptedWalletStore::new(&dir, NetworkParams::devnet());
        store.create("pass").unwrap();
        let path = dir.join("wallet.redb");
        let mut bytes = fs::read(&path).unwrap();
        bytes[16] ^= 1;
        fs::write(&path, bytes).unwrap();

        let result =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| store.open_unlocked("pass")));
        assert!(matches!(
            result,
            Ok(Err(WalletStoreError::Database(reason))) if reason == "wallet database is corrupt"
        ));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn backup_restore_preserves_address_and_signing_identity() {
        let params = NetworkParams::devnet();
        let dir = temp_dir("backup");
        let restored_dir = temp_dir("restore");
        let backup = temp_dir("backup-file").with_extension("redb");
        let store = EncryptedWalletStore::new(&dir, params.clone());
        let address = store.create("pass").unwrap();
        store.backup(&backup).unwrap();
        EncryptedWalletStore::restore(&restored_dir, &backup, params.clone(), false).unwrap();
        let restored = EncryptedWalletStore::new(&restored_dir, params.clone())
            .open_unlocked("pass")
            .unwrap();
        assert_eq!(restored.primary_address().unwrap(), &address);

        let mut chain = Blockchain::new(params.clone());
        chain.mine_to(address.public_key_hash()).unwrap();
        chain.mine_to(address.public_key_hash()).unwrap();
        let destination = Wallet::create(&params)
            .unwrap()
            .primary_address()
            .unwrap()
            .clone();
        let created = restored
            .create_transaction(
                &destination,
                Amount::from_base_units(1_000),
                crate::DEFAULT_DEVNET_FEE,
                chain.utxos(),
                chain.height() + 1,
                &params,
            )
            .unwrap();
        assert!(!created.transaction.inputs[0].unlocking_data.is_empty());
        let _ = fs::remove_dir_all(dir);
        let _ = fs::remove_dir_all(restored_dir);
        let _ = fs::remove_file(backup);
    }

    #[test]
    fn verified_backup_is_encrypted_and_never_overwrites_existing_file() {
        let dir = temp_dir("verified-backup");
        let backup_dir = temp_dir("verified-backup-output");
        let backup = backup_dir.join("wallet-copy.redb");
        let store = EncryptedWalletStore::new(&dir, NetworkParams::devnet());
        let address = store.create("pass").unwrap();
        assert!(matches!(
            store.backup_verified(&backup, "wrong"),
            Err(WalletStoreError::WrongPassphrase)
        ));
        assert!(!backup.exists());
        store.backup_verified(&backup, "pass").unwrap();
        let original = fs::read(&backup).unwrap();
        assert!(store.backup_verified(&backup, "pass").is_err());
        assert_eq!(fs::read(&backup).unwrap(), original);
        assert_eq!(
            EncryptedWalletStore {
                path: backup.clone(),
                params: NetworkParams::devnet(),
            }
            .open_unlocked("pass")
            .unwrap()
            .primary_address()
            .unwrap(),
            &address
        );
        let _ = fs::remove_dir_all(dir);
        let _ = fs::remove_dir_all(backup_dir);
    }

    #[test]
    fn oversized_wallet_database_is_rejected_before_backup_or_restore_copy() {
        let source_dir = temp_dir("oversized-source");
        let backup_dir = temp_dir("oversized-backup");
        let restore_dir = temp_dir("oversized-restore");
        let source = EncryptedWalletStore::new(&source_dir, NetworkParams::devnet());
        let destination = backup_dir.join("wallet-copy.redb");
        let source_file = source_dir.join("wallet.redb");
        fs::File::create(&source_file)
            .unwrap()
            .set_len(MAX_WALLET_DATABASE_BYTES + 1)
            .unwrap();

        assert!(matches!(
            source.backup(&destination),
            Err(WalletStoreError::Format("wallet backup exceeds size limit"))
        ));
        assert!(!destination.exists());

        assert!(matches!(
            EncryptedWalletStore::restore(
                &restore_dir,
                &source_file,
                NetworkParams::devnet(),
                false,
            ),
            Err(WalletStoreError::Format("wallet backup exceeds size limit"))
        ));
        assert!(!restore_dir.join("wallet.redb").exists());
        assert!(fs::read_dir(&restore_dir).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .contains(".restore.")
        }));

        let _ = fs::remove_dir_all(source_dir);
        let _ = fs::remove_dir_all(backup_dir);
        let _ = fs::remove_dir_all(restore_dir);
    }

    #[test]
    fn encrypted_keys_must_match_public_address_metadata() {
        let dir = temp_dir("address-metadata");
        let params = NetworkParams::devnet();
        let store = EncryptedWalletStore::new(&dir, params.clone());
        store.create("pass").unwrap();
        // Build a historical v1 record whose cleartext address metadata does not
        // match its encrypted keys. v1 has no AEAD, so this reaches - and must
        // fail - the post-decryption metadata agreement check. The current v2
        // format rejects the same rewrite earlier, as an AEAD failure.
        let wallet = store.open_unlocked("pass").unwrap();
        let mut record = WalletRecord::encrypt_v1(&wallet, &params, "pass").unwrap();
        record.addresses[0] = Wallet::create(&params)
            .unwrap()
            .primary_address()
            .unwrap()
            .clone();
        write_raw_record(&dir.join("wallet.redb"), &record.encode(&params).unwrap());
        assert!(matches!(
            store.open_unlocked("pass"),
            Err(WalletStoreError::Format(
                "wallet address metadata disagrees with encrypted keys"
            ))
        ));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn verified_restore_rejects_wrong_passphrase_without_replacing_wallet() {
        let params = NetworkParams::devnet();
        let source_dir = temp_dir("verified-restore-source");
        let destination_dir = temp_dir("verified-restore-destination");
        let backup_dir = temp_dir("verified-restore-file");
        let backup = backup_dir.join("wallet.redb");
        let source = EncryptedWalletStore::new(&source_dir, params.clone());
        source.create("source-pass").unwrap();
        source.backup_verified(&backup, "source-pass").unwrap();
        let destination = EncryptedWalletStore::new(&destination_dir, params.clone());
        let original = destination.create("destination-pass").unwrap();
        assert!(
            EncryptedWalletStore::restore_verified(
                &destination_dir,
                &backup,
                params,
                true,
                "wrong"
            )
            .is_err()
        );
        assert_eq!(
            destination
                .open_unlocked("destination-pass")
                .unwrap()
                .primary_address()
                .unwrap(),
            &original
        );
        let _ = fs::remove_dir_all(source_dir);
        let _ = fs::remove_dir_all(destination_dir);
        let _ = fs::remove_dir_all(backup_dir);
    }

    #[test]
    fn restore_validates_backup_before_replacing_existing_wallet() {
        let params = NetworkParams::devnet();
        let dir = temp_dir("restore-validates-current");
        let backup_dir = temp_dir("restore-validates-backup");
        let backup = temp_dir("restore-validates-file").with_extension("redb");
        let corrupt = temp_dir("restore-validates-corrupt").with_extension("redb");
        let store = EncryptedWalletStore::new(&dir, params.clone());
        let original = store.create("pass").unwrap();
        let backup_store = EncryptedWalletStore::new(&backup_dir, params.clone());
        let replacement = backup_store.create("backup pass").unwrap();
        backup_store.backup(&backup).unwrap();
        fs::write(&corrupt, b"not a redb wallet").unwrap();

        assert!(EncryptedWalletStore::restore(&dir, &corrupt, params.clone(), true).is_err());
        assert_eq!(
            store
                .open_unlocked("pass")
                .unwrap()
                .primary_address()
                .unwrap(),
            &original
        );

        EncryptedWalletStore::restore(&dir, &backup, params.clone(), true).unwrap();
        assert_eq!(
            store
                .open_unlocked("backup pass")
                .unwrap()
                .primary_address()
                .unwrap(),
            &replacement
        );

        let _ = fs::remove_dir_all(dir);
        let _ = fs::remove_dir_all(backup_dir);
        let _ = fs::remove_file(backup);
        let _ = fs::remove_file(corrupt);
    }

    #[test]
    fn wallet_decode_rejects_unbounded_counts_before_allocation() {
        let params = NetworkParams::devnet();
        let mut bytes = Vec::new();
        bytes.extend_from_slice(MAGIC_V1);
        put_str(&mut bytes, params.network_id).unwrap();
        put_str(&mut bytes, KDF).unwrap();
        bytes.extend_from_slice(&ARGON_M_COST.to_le_bytes());
        bytes.extend_from_slice(&ARGON_T_COST.to_le_bytes());
        bytes.extend_from_slice(&ARGON_P_COST.to_le_bytes());
        put_bytes(&mut bytes, &[1; SALT_LEN]).unwrap();
        put_str(&mut bytes, CIPHER).unwrap();
        put_bytes(&mut bytes, &[2; NONCE_LEN]).unwrap();
        bytes.extend_from_slice(&((MAX_WALLET_KEYS as u32) + 1).to_le_bytes());

        assert!(matches!(
            WalletRecord::decode(&bytes, &params),
            Err(WalletStoreError::Format("too many wallet addresses"))
        ));
    }

    #[test]
    fn wallet_record_decode_rejects_empty_truncated_future_and_trailing_data() {
        let params = NetworkParams::devnet();
        // An empty record cannot carry a magic, so it is rejected as a bad
        // magic rather than as a truncated body.
        assert!(matches!(
            WalletRecord::decode(&[], &params),
            Err(WalletStoreError::Format("bad wallet magic"))
        ));

        let mut bytes = Vec::new();
        bytes.extend_from_slice(MAGIC_V1);
        put_str(&mut bytes, params.network_id).unwrap();
        put_str(&mut bytes, KDF).unwrap();
        bytes.extend_from_slice(&ARGON_M_COST.to_le_bytes());
        bytes.extend_from_slice(&ARGON_T_COST.to_le_bytes());
        bytes.extend_from_slice(&ARGON_P_COST.to_le_bytes());
        put_bytes(&mut bytes, &[1; SALT_LEN]).unwrap();
        put_str(&mut bytes, CIPHER).unwrap();
        put_bytes(&mut bytes, &[2; NONCE_LEN]).unwrap();
        put_u32(&mut bytes, 0).unwrap();
        put_bytes(&mut bytes, &[3, 4, 5]).unwrap();

        let truncated = &bytes[..bytes.len() - 1];
        assert!(matches!(
            WalletRecord::decode(truncated, &params),
            Err(WalletStoreError::Format("truncated wallet"))
        ));

        let mut future = bytes.clone();
        future[7] = b'X';
        assert!(matches!(
            WalletRecord::decode(&future, &params),
            Err(WalletStoreError::Format("bad wallet magic"))
        ));

        let mut trailing = bytes;
        trailing.push(0);
        assert!(matches!(
            WalletRecord::decode(&trailing, &params),
            Err(WalletStoreError::Format("trailing bytes"))
        ));
    }

    #[test]
    fn wallet_payload_decode_rejects_malformed_secret_key_and_trailing_data() {
        let params = NetworkParams::devnet();
        let mut zero_secret = Vec::new();
        put_u32(&mut zero_secret, 1).unwrap();
        zero_secret.extend_from_slice(&[0_u8; 32]);
        assert!(matches!(
            decode_payload(&zero_secret, &params),
            Err(WalletStoreError::Key(crate::CryptoError::InvalidSecretKey))
        ));

        let wallet = Wallet::create(&params).unwrap();
        let mut payload = encode_payload(&wallet).unwrap().to_vec();
        payload.push(0);
        assert!(matches!(
            decode_payload(&payload, &params),
            Err(WalletStoreError::Format("trailing bytes"))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn wallet_file_is_owner_only_on_unix_creation() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_dir("permissions");
        let store = EncryptedWalletStore::new(&dir, NetworkParams::devnet());
        store.create("pass").unwrap();

        let mode = fs::metadata(dir.join("wallet.redb"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);

        let _ = fs::remove_dir_all(dir);
    }

    fn write_raw_record(path: &std::path::Path, bytes: &[u8]) {
        let db = Database::open(path).unwrap();
        let write = db.begin_write().unwrap();
        {
            let mut table = write.open_table(TABLE).unwrap();
            table.insert(KEY_RECORD, bytes).unwrap();
        }
        write.commit().unwrap();
    }

    fn stored_record(store: &EncryptedWalletStore) -> WalletRecord {
        store.read_record().unwrap()
    }

    /// Start of the cleartext network-identifier bytes in an encoded record.
    fn network_id_offset(bytes: &[u8], v2: bool) -> usize {
        let mut offset = 8;
        if v2 {
            let domain_len =
                u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
            offset += 4 + domain_len;
        }
        offset + 4 // skip the network identifier's length prefix
    }

    #[test]
    fn new_and_updated_records_use_authenticated_v2_format() {
        let params = NetworkParams::devnet();
        let dir = temp_dir("record-v2-default");
        let store = EncryptedWalletStore::new(&dir, params.clone());
        store.create("pass").unwrap();
        let record = stored_record(&store);
        assert_eq!(record.format, WalletRecordFormat::V2);
        let encoded = record.encode(&params).unwrap();
        assert_eq!(&encoded[..8], MAGIC_V2);
        assert!(
            !record.aad.is_empty(),
            "v2 must authenticate its complete record header"
        );
        // The authenticated header covers the network magic and identity.
        assert!(
            record
                .aad
                .windows(params.magic.len())
                .any(|window| window == params.magic)
        );
        let decoded = WalletRecord::decode(&encoded, &params).unwrap();
        assert_eq!(decoded.aad, record.aad);
        // Updates keep writing the authenticated v2 record.
        store.new_address("pass").unwrap();
        assert_eq!(stored_record(&store).format, WalletRecordFormat::V2);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn legacy_v1_record_opens_and_explicitly_migrates_to_v2() {
        let params = NetworkParams::devnet();
        let dir = temp_dir("record-v1-migrate");
        let store = EncryptedWalletStore::new(&dir, params.clone());
        let address = store.create("pass").unwrap();
        // Replace the freshly created v2 record with a genuine historical v1
        // record built by the retained v1 encoder.
        let wallet = store.open_unlocked("pass").unwrap();
        let v1 = WalletRecord::encrypt_v1(&wallet, &params, "pass").unwrap();
        write_raw_record(&dir.join("wallet.redb"), &v1.encode(&params).unwrap());
        assert_eq!(stored_record(&store).format, WalletRecordFormat::V1);
        assert_eq!(
            store
                .open_unlocked("pass")
                .unwrap()
                .primary_address()
                .unwrap(),
            &address,
            "legacy v1 records remain readable"
        );

        let migration = store.migrate_record_to_current_format("pass").unwrap();
        assert_eq!(migration.from_version, 1);
        assert_eq!(migration.to_version, 2);
        assert!(!migration.already_current);
        assert_eq!(migration.addresses, vec![address.clone()]);
        assert_eq!(stored_record(&store).format, WalletRecordFormat::V2);
        assert_eq!(
            store
                .open_unlocked("pass")
                .unwrap()
                .primary_address()
                .unwrap(),
            &address
        );

        // A current record is verified but never rewritten.
        let before = fs::read(dir.join("wallet.redb")).unwrap();
        let again = store.migrate_record_to_current_format("pass").unwrap();
        assert!(again.already_current);
        assert_eq!(again.from_version, 2);
        assert_eq!(fs::read(dir.join("wallet.redb")).unwrap(), before);
        assert!(matches!(
            store.migrate_record_to_current_format("wrong"),
            Err(WalletStoreError::WrongPassphrase)
        ));
        assert_eq!(stored_record(&store).format, WalletRecordFormat::V2);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn v2_record_rejects_cross_network_transplants_and_metadata_edits() {
        let params = NetworkParams::devnet();
        let dir = temp_dir("record-network-binding");
        let store = EncryptedWalletStore::new(&dir, params.clone());
        store.create("pass").unwrap();
        let record = stored_record(&store);
        let encoded = record.encode(&params).unwrap();

        // Same address prefix, different network identity and signing magic.
        let mut other = NetworkParams::devnet();
        other.network_id = "gensye-devnet-v0.2";
        assert_eq!(other.network_id.len(), params.network_id.len());

        // (a) Historical v1 has no AEAD binding: patching the cleartext network
        // identifier makes the record parse as the other network. This is the
        // reproduced PQ-06 weakness, retained only for legacy read support.
        let v1 = WalletRecord::encrypt_v1(&store.open_unlocked("pass").unwrap(), &params, "pass")
            .unwrap();
        let mut v1_bytes = v1.encode(&params).unwrap();
        let v1_offset = network_id_offset(&v1_bytes, false);
        v1_bytes[v1_offset..v1_offset + other.network_id.len()]
            .copy_from_slice(other.network_id.as_bytes());
        assert!(WalletRecord::decode(&v1_bytes, &other).is_ok());

        // (b) v2 authenticates the same metadata: the patched header parses,
        // but the payload cannot be decrypted under the substituted network.
        let mut v2_bytes = encoded.clone();
        let v2_offset = network_id_offset(&v2_bytes, true);
        v2_bytes[v2_offset..v2_offset + other.network_id.len()]
            .copy_from_slice(other.network_id.as_bytes());
        let patched = WalletRecord::decode(&v2_bytes, &other).unwrap();
        let other_store = EncryptedWalletStore {
            path: dir.join("wallet.redb"),
            params: other.clone(),
        };
        assert!(matches!(
            other_store.unlock_record(patched, "pass"),
            Err(WalletStoreError::WrongPassphrase)
        ));
        // The unmodified record is rejected at the network check.
        assert!(matches!(
            WalletRecord::decode(&encoded, &other),
            Err(WalletStoreError::WrongNetwork)
        ));

        // (c) Editing authenticated cleartext (the salt) breaks decryption.
        let salt = record.salt;
        let salt_pos = encoded
            .windows(salt.len())
            .position(|window| window == salt)
            .expect("salt bytes are present in the encoded record");
        let mut salt_flipped = encoded;
        salt_flipped[salt_pos] ^= 0x01;
        let tampered = WalletRecord::decode(&salt_flipped, &params).unwrap();
        assert!(matches!(
            store.unlock_record(tampered, "pass"),
            Err(WalletStoreError::WrongPassphrase)
        ));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn interrupted_record_migration_preserves_legacy_record_and_lock_contention() {
        let params = NetworkParams::devnet();
        let dir = temp_dir("record-migrate-failure");
        let store = EncryptedWalletStore::new(&dir, params.clone());
        let address = store.create("pass").unwrap();
        let wallet = store.open_unlocked("pass").unwrap();
        let v1 = WalletRecord::encrypt_v1(&wallet, &params, "pass").unwrap();
        write_raw_record(&dir.join("wallet.redb"), &v1.encode(&params).unwrap());

        // Injected write failure: the previous v1 record stays authoritative.
        FAIL_NEXT_RECORD_WRITE.with(|fail| fail.set(true));
        let error = store.migrate_record_to_current_format("pass").unwrap_err();
        assert!(matches!(
            error,
            WalletStoreError::Io(error)
                if error.to_string() == "injected wallet record write failure"
        ));
        // The write path must consume the fault exactly once. If an earlier
        // branch returns or clears the injected state, this assertion fires.
        assert!(!FAIL_NEXT_RECORD_WRITE.with(|fail| fail.get()));
        assert_eq!(stored_record(&store).format, WalletRecordFormat::V1);
        assert_eq!(
            store
                .open_unlocked("pass")
                .unwrap()
                .primary_address()
                .unwrap(),
            &address
        );

        // A concurrent mutator observes the busy operation lock.
        let held = lock_wallet_operation(&dir.join("wallet.redb")).unwrap();
        assert!(matches!(
            store.migrate_record_to_current_format("pass"),
            Err(WalletStoreError::Io(error))
                if error.kind() == std::io::ErrorKind::WouldBlock
        ));
        drop(held);

        // A retry succeeds, preserves the address, and writes v2.
        let migration = store.migrate_record_to_current_format("pass").unwrap();
        assert_eq!(migration.from_version, 1);
        assert_eq!(migration.addresses, vec![address]);
        assert_eq!(stored_record(&store).format, WalletRecordFormat::V2);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn interrupted_record_migration_clears_injected_failure_on_early_return() {
        let params = NetworkParams::devnet();
        let dir = temp_dir("record-migrate-early-return");
        let store = EncryptedWalletStore::new(&dir, params.clone());
        let address = store.create("pass").unwrap();
        let wallet = store.open_unlocked("pass").unwrap();
        let v1 = WalletRecord::encrypt_v1(&wallet, &params, "pass").unwrap();
        write_raw_record(&dir.join("wallet.redb"), &v1.encode(&params).unwrap());

        // Hold the operation lock so migrate_record_to_current_format returns
        // before reaching save_to_database. The injected flag must not leak
        // past this early return.
        let held = lock_wallet_operation(&dir.join("wallet.redb")).unwrap();
        FAIL_NEXT_RECORD_WRITE.with(|fail| fail.set(true));
        assert!(matches!(
            store.migrate_record_to_current_format("pass"),
            Err(WalletStoreError::Io(error))
                if error.kind() == std::io::ErrorKind::WouldBlock
        ));
        // Hazard condition: the flag was NOT consumed by save_to_database and
        // is still armed. Clear it explicitly so the retry is unaffected.
        assert!(FAIL_NEXT_RECORD_WRITE.with(|fail| fail.get()));
        FAIL_NEXT_RECORD_WRITE.with(|fail| fail.set(false));
        drop(held);

        // Retry succeeds with no residual injected state.
        let migration = store.migrate_record_to_current_format("pass").unwrap();
        assert_eq!(migration.from_version, 1);
        assert_eq!(migration.addresses, vec![address]);
        assert_eq!(stored_record(&store).format, WalletRecordFormat::V2);
        let _ = fs::remove_dir_all(dir);
    }
}
