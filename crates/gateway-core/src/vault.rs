//! Write-only encrypted `0600` broker credential vault.
//!
//! ## Zero-Leak Guarantees
//! 1. Credentials saved via [`WriteOnlyCredentialVault::save_credentials`] are encrypted
//!    immediately using pure-Rust Encrypt-then-MAC (`AES-128-CBC` + PKCS#7 + `HMAC-SHA256`,
//!    Fernet v0x80 format) with a domain-separated HMAC-SHA256 KDF and fresh 128-bit CSPRNG IV.
//! 2. Vault files are persisted atomically via [`tempfile::NamedTempFile`] with POSIX mode `0600`
//!    (inside a `0700` directory) and strictly refuse symlinks.
//! 3. Live credentials (`environment == ExecutionEnvironment::Live`) strictly require an explicit
//!    master key via environment/secret (`QUANT_GATEWAY_VAULT_KEY`) and refuse disk-key fallback.
//! 4. **NO** status, listing, HTTP, UI, `Debug`, or error API ever returns saved secrets — not
//!    even prefixes or trailing characters. [`CredentialStatus`] exposes metadata only.

use crate::dlp::SecretString;
use crate::error::GatewayError;
use crate::types::ExecutionEnvironment;
use aes::Aes128;
use base64::engine::general_purpose::URL_SAFE;
use base64::Engine;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockDecryptMut, KeyIvInit};
#[cfg(feature = "native")]
use cbc::cipher::BlockEncryptMut;
#[cfg(feature = "native")]
use chrono::Utc;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
#[cfg(feature = "native")]
use std::collections::HashSet;
use std::fmt;
#[cfg(feature = "native")]
use std::fs;
#[cfg(feature = "native")]
use std::io::Write;
#[cfg(feature = "native")]
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{compiler_fence, Ordering};
#[cfg(feature = "native")]
use std::sync::RwLock;
#[cfg(feature = "native")]
use std::time::{SystemTime, UNIX_EPOCH};
#[cfg(feature = "native")]
use tempfile::NamedTempFile;

type HmacSha256 = Hmac<sha2::Sha256>;
#[cfg(feature = "native")]
type Aes128CbcEnc = cbc::Encryptor<Aes128>;
type Aes128CbcDec = cbc::Decryptor<Aes128>;

const VAULT_KDF_DOMAIN: &[u8] = b"quantvibe:trade-gateway-vault:v1";
const FERNET_VERSION: u8 = 0x80;
const FERNET_MIN_LEN: usize = 1 + 8 + 16 + 16 + 32;
const MIN_MASTER_KEY_LEN: usize = 16;
#[cfg(feature = "native")]
const VAULT_FILE_NAME: &str = "credentials.vault.json";
#[cfg(feature = "native")]
const PAPER_KEY_FILE_NAME: &str = ".gateway_vault.key";

/// Request payload accepted by write-only `POST /v1/credentials`.
///
/// Intentionally does NOT implement [`Serialize`], preventing accidental echo in responses.
#[derive(Clone, Deserialize)]
pub struct SaveCredentialsRequest {
    pub profile_id: String,
    pub plugin_id: String,
    pub environment: ExecutionEnvironment,
    pub fields: BTreeMap<String, SecretString>,
}

impl fmt::Debug for SaveCredentialsRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let field_names: Vec<&String> = self.fields.keys().collect();
        f.debug_struct("SaveCredentialsRequest")
            .field("profile_id", &self.profile_id)
            .field("plugin_id", &self.plugin_id)
            .field("environment", &self.environment)
            .field("field_names", &field_names)
            .field("fields", &"[REDACTED]")
            .finish()
    }
}

/// Public, non-secret metadata returned by write-only credential status endpoints.
///
/// INVARIANT: Contains ZERO bytes, substrings, prefixes, or suffixes of any saved secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialStatus {
    pub profile_id: String,
    pub plugin_id: String,
    pub environment: ExecutionEnvironment,
    pub configured: bool,
    pub field_names: Vec<String>,
    pub updated_at_utc: String,
    pub revision: u64,
    pub write_only: bool,
    pub revealable: bool,
}

/// Decrypted credentials returned strictly to in-process broker plugins for outbound auth.
///
/// Intentionally does NOT implement [`Serialize`] or [`fmt::Display`].
#[derive(Clone)]
pub struct VaultSecrets {
    pub profile_id: String,
    pub plugin_id: String,
    pub environment: ExecutionEnvironment,
    fields: BTreeMap<String, SecretString>,
}

impl VaultSecrets {
    pub fn get(&self, key: &str) -> Option<&SecretString> {
        self.fields.get(key)
    }

    pub fn field_names(&self) -> Vec<String> {
        self.fields.keys().cloned().collect()
    }

    /// Borrow all non-empty raw secret values strictly for internal DLP scrubbing.
    pub fn secret_values_for_dlp(&self) -> Vec<SecretString> {
        self.fields
            .values()
            .filter(|v| !v.is_empty())
            .cloned()
            .collect()
    }
}

impl fmt::Debug for VaultSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let field_names: Vec<&String> = self.fields.keys().collect();
        f.debug_struct("VaultSecrets")
            .field("profile_id", &self.profile_id)
            .field("plugin_id", &self.plugin_id)
            .field("environment", &self.environment)
            .field("field_names", &field_names)
            .field("fields", &"[REDACTED]")
            .finish()
    }
}

#[cfg(feature = "native")]
#[derive(Clone, Serialize, Deserialize)]
struct StoredVaultRecord {
    profile_id: String,
    plugin_id: String,
    environment: ExecutionEnvironment,
    field_names: Vec<String>,
    updated_at_utc: String,
    revision: u64,
    credentials_enc: String,
}

#[cfg(feature = "native")]
impl StoredVaultRecord {
    fn to_status(&self) -> CredentialStatus {
        CredentialStatus {
            profile_id: self.profile_id.clone(),
            plugin_id: self.plugin_id.clone(),
            environment: self.environment,
            configured: !self.credentials_enc.is_empty(),
            field_names: self.field_names.clone(),
            updated_at_utc: self.updated_at_utc.clone(),
            revision: self.revision,
            write_only: true,
            revealable: false,
        }
    }
}

#[cfg(feature = "native")]
#[derive(Default, Serialize, Deserialize)]
struct VaultDiskFile {
    version: u32,
    profiles: BTreeMap<String, StoredVaultRecord>,
}

/// Validate a profile or plugin slug (`2..=48` lowercase ASCII letters, digits, `-` or `_`).
pub fn validate_profile_id(raw: &str) -> Result<String, GatewayError> {
    let clean = raw.trim().to_ascii_lowercase();
    if !(2..=48).contains(&clean.len()) {
        return Err(GatewayError::Validation(
            "profile_id must be 2..=48 characters ([a-z0-9_-])".to_string(),
        ));
    }
    let bytes = clean.as_bytes();
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        return Err(GatewayError::Validation(
            "profile_id must start with an ASCII letter or digit".to_string(),
        ));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
    {
        return Err(GatewayError::Validation(
            "profile_id may contain only lowercase ASCII letters, digits, '-' or '_'".to_string(),
        ));
    }
    Ok(clean)
}

#[cfg(feature = "native")]
fn validate_field_name(raw: &str) -> Result<String, GatewayError> {
    let clean = raw.trim().to_ascii_lowercase();
    if !(1..=48).contains(&clean.len())
        || !clean
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err(GatewayError::Validation(format!(
            "invalid credential field name {raw:?}; use lowercase alphanumeric and '_'"
        )));
    }
    Ok(clean)
}

#[cfg(feature = "native")]
fn reject_symlink(path: &Path, label: &str) -> Result<(), GatewayError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(GatewayError::Vault(format!(
            "refusing symlinked {label}"
        ))),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(GatewayError::Vault(format!(
            "failed inspecting {label}: {e}"
        ))),
    }
}

#[cfg(feature = "native")]
fn ensure_dir_0700(dir: &Path) -> Result<(), GatewayError> {
    reject_symlink(dir, "vault directory")?;
    if !dir.exists() {
        fs::create_dir_all(dir)
            .map_err(|e| GatewayError::Vault(format!("failed creating vault directory: {e}")))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| GatewayError::Vault(format!("failed setting 0700 on vault dir: {e}")))?;
    }
    Ok(())
}

#[cfg(feature = "native")]
fn atomic_write_0600(path: &Path, bytes: &[u8]) -> Result<(), GatewayError> {
    reject_symlink(path, "vault file")?;
    let parent = path
        .parent()
        .ok_or_else(|| GatewayError::Vault("vault path missing parent directory".to_string()))?;
    ensure_dir_0700(parent)?;

    let mut tmp = NamedTempFile::new_in(parent)
        .map_err(|e| GatewayError::Vault(format!("failed creating temporary vault file: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o600)).map_err(|e| {
            GatewayError::Vault(format!("failed setting 0600 on temporary vault file: {e}"))
        })?;
    }
    tmp.write_all(bytes)
        .and_then(|_| tmp.as_file().sync_all())
        .map_err(|e| GatewayError::Vault(format!("failed writing vault data: {e}")))?;
    tmp.persist(path)
        .map_err(|e| GatewayError::Vault(format!("failed persisting vault file: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|e| GatewayError::Vault(format!("failed enforcing 0600 on vault file: {e}")))?;
        let sync_dir = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        fs::File::open(sync_dir)
            .and_then(|dir| dir.sync_all())
            .map_err(|e| GatewayError::Vault(format!("failed syncing vault directory: {e}")))?;
    }
    Ok(())
}

/// Atomically persist state bytes with POSIX `0600` permissions inside a `0700` directory,
/// strictly refusing symlinks.
#[cfg(feature = "native")]
pub fn atomic_write_0600_file(path: &Path, bytes: &[u8]) -> Result<(), GatewayError> {
    atomic_write_0600(path, bytes)
}

/// Read a non-symlink file from disk (`Ok(None)` if absent).
#[cfg(feature = "native")]
pub fn read_non_symlink_file(path: &Path, label: &str) -> Result<Option<String>, GatewayError> {
    reject_symlink(path, label)?;
    match fs::read_to_string(path) {
        Ok(s) => Ok(Some(s)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(GatewayError::Vault(format!("failed reading {label}: {e}"))),
    }
}

fn zeroize_bytes(bytes: &mut [u8]) {
    for b in bytes.iter_mut() {
        // SAFETY: exclusive mutable reference to initialized byte.
        unsafe {
            ptr::write_volatile(b, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

pub fn derive_fernet_key(master_secret: &str) -> Result<[u8; 32], GatewayError> {
    let clean = master_secret.trim();
    if clean.len() < MIN_MASTER_KEY_LEN {
        return Err(GatewayError::Vault(format!(
            "vault master key must be at least {MIN_MASTER_KEY_LEN} characters"
        )));
    }
    let mut mac = HmacSha256::new_from_slice(clean.as_bytes())
        .map_err(|_| GatewayError::Vault("invalid HMAC master key material".to_string()))?;
    mac.update(VAULT_KDF_DOMAIN);
    let digest = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest[..32]);
    Ok(out)
}

#[cfg(feature = "native")]
fn fernet_encrypt(key: &[u8; 32], plaintext: &[u8]) -> Result<String, GatewayError> {
    let mut iv = [0u8; 16];
    getrandom::getrandom(&mut iv)
        .map_err(|e| GatewayError::Vault(format!("CSPRNG IV generation failed: {e}")))?;

    let signing_key = &key[..16];
    let encryption_key = &key[16..32];

    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let pad_len = 16 - (plaintext.len() % 16);
    let mut buf = vec![0u8; plaintext.len() + pad_len];
    buf[..plaintext.len()].copy_from_slice(plaintext);

    let encryptor = Aes128CbcEnc::new_from_slices(encryption_key, &iv)
        .map_err(|_| GatewayError::Vault("AES-128-CBC initialization failed".to_string()))?;
    let ciphertext = encryptor
        .encrypt_padded_mut::<Pkcs7>(&mut buf, plaintext.len())
        .map_err(|_| GatewayError::Vault("AES-128-CBC encryption failed".to_string()))?;

    let mut payload = Vec::with_capacity(1 + 8 + 16 + ciphertext.len() + 32);
    payload.push(FERNET_VERSION);
    payload.extend_from_slice(&ts.to_be_bytes());
    payload.extend_from_slice(&iv);
    payload.extend_from_slice(ciphertext);

    let mut mac = HmacSha256::new_from_slice(signing_key)
        .map_err(|_| GatewayError::Vault("HMAC initialization failed".to_string()))?;
    mac.update(&payload);
    let tag = mac.finalize().into_bytes();
    payload.extend_from_slice(&tag);

    Ok(URL_SAFE.encode(payload))
}

pub fn fernet_decrypt_single(key: &[u8; 32], token: &str) -> Result<Vec<u8>, GatewayError> {
    let decoded = URL_SAFE
        .decode(token.trim().as_bytes())
        .map_err(|_| GatewayError::Vault("invalid base64 in vault token".to_string()))?;
    if decoded.len() < FERNET_MIN_LEN || decoded[0] != FERNET_VERSION {
        return Err(GatewayError::Vault(
            "invalid vault token version or length".to_string(),
        ));
    }

    let mac_offset = decoded.len() - 32;
    let signed_part = &decoded[..mac_offset];
    let token_mac = &decoded[mac_offset..];
    let signing_key = &key[..16];
    let encryption_key = &key[16..32];

    // Constant-time Encrypt-then-MAC verification before decryption.
    let mut mac = HmacSha256::new_from_slice(signing_key)
        .map_err(|_| GatewayError::Vault("HMAC initialization failed".to_string()))?;
    mac.update(signed_part);
    mac.verify_slice(token_mac)
        .map_err(|_| GatewayError::Vault("vault HMAC authentication failed".to_string()))?;

    let iv = &decoded[9..25];
    let ciphertext = &decoded[25..mac_offset];
    if ciphertext.is_empty() || ciphertext.len() % 16 != 0 {
        return Err(GatewayError::Vault(
            "invalid ciphertext block alignment".to_string(),
        ));
    }

    let decryptor = Aes128CbcDec::new_from_slices(encryption_key, iv)
        .map_err(|_| GatewayError::Vault("AES-128-CBC decrypt init failed".to_string()))?;
    let mut buf = ciphertext.to_vec();
    let plain = decryptor
        .decrypt_padded_mut::<Pkcs7>(&mut buf)
        .map_err(|_| GatewayError::Vault("vault padding decryption failed".to_string()))?;
    let out = plain.to_vec();
    zeroize_bytes(&mut buf);
    Ok(out)
}

/// Thread-safe, write-only encrypted `0600` broker credential vault.
#[cfg(feature = "native")]
pub struct WriteOnlyCredentialVault {
    vault_dir: PathBuf,
    vault_file: PathBuf,
    /// Primary key from explicit environment/secret (required for Live credentials).
    explicit_primary_key: Option<SecretString>,
    /// Previous keys for transparent rotation.
    previous_keys: Vec<SecretString>,
    records: RwLock<BTreeMap<String, StoredVaultRecord>>,
    /// In-memory cache of active secret values strictly for DLP egress scrubbing.
    dlp_scrub_cache: RwLock<Vec<SecretString>>,
}

#[cfg(feature = "native")]
impl fmt::Debug for WriteOnlyCredentialVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WriteOnlyCredentialVault")
            .field("vault_dir", &self.vault_dir)
            .field("has_explicit_primary_key", &self.explicit_primary_key.is_some())
            .field("previous_key_count", &self.previous_keys.len())
            .finish()
    }
}

#[cfg(feature = "native")]
impl WriteOnlyCredentialVault {
    /// Open or initialize a write-only encrypted credential vault at `vault_dir`.
    pub fn open(
        vault_dir: impl AsRef<Path>,
        explicit_primary_key: Option<SecretString>,
        previous_keys: Vec<SecretString>,
    ) -> Result<Self, GatewayError> {
        let vault_dir = vault_dir.as_ref().to_path_buf();
        ensure_dir_0700(&vault_dir)?;
        let vault_file = vault_dir.join(VAULT_FILE_NAME);
        reject_symlink(&vault_file, "credentials vault file")?;

        if let Some(ref k) = explicit_primary_key {
            derive_fernet_key(k.expose_secret())?;
        }
        for prev in &previous_keys {
            derive_fernet_key(prev.expose_secret())?;
        }

        let records = if vault_file.exists() {
            let raw = fs::read_to_string(&vault_file)
                .map_err(|e| GatewayError::Vault(format!("failed reading vault file: {e}")))?;
            let parsed: VaultDiskFile = serde_json::from_str(&raw)
                .map_err(|_| GatewayError::Vault("corrupt encrypted vault JSON".to_string()))?;
            parsed.profiles
        } else {
            BTreeMap::new()
        };

        let vault = Self {
            vault_dir,
            vault_file,
            explicit_primary_key,
            previous_keys,
            records: RwLock::new(records),
            dlp_scrub_cache: RwLock::new(Vec::new()),
        };

        // Pre-populate DLP scrub cache from any decryptable stored credentials so error responses
        // always strip stored secrets even immediately after a restart.
        vault.refresh_dlp_scrub_cache();
        Ok(vault)
    }

    /// Resolve keyring for encrypt/decrypt. Live credentials strictly forbid disk key fallback.
    fn resolve_keyring(
        &self,
        environment: ExecutionEnvironment,
        create_paper_key_if_missing: bool,
    ) -> Result<Vec<[u8; 32]>, GatewayError> {
        let mut keys = Vec::new();
        let mut seen = HashSet::new();

        if let Some(ref primary) = self.explicit_primary_key {
            let k = derive_fernet_key(primary.expose_secret())?;
            if seen.insert(k) {
                keys.push(k);
            }
        }
        for prev in &self.previous_keys {
            let k = derive_fernet_key(prev.expose_secret())?;
            if seen.insert(k) {
                keys.push(k);
            }
        }

        if environment.is_live() {
            if self.explicit_primary_key.is_none() {
                return Err(GatewayError::Vault(
                    "live credential vault refuses disk key fallback; set QUANT_GATEWAY_VAULT_KEY"
                        .to_string(),
                ));
            }
            return Ok(keys);
        }

        if !keys.is_empty() {
            return Ok(keys);
        }

        // Paper-only local key file fallback (0600, non-symlink).
        let key_path = self.vault_dir.join(PAPER_KEY_FILE_NAME);
        reject_symlink(&key_path, "paper vault key file")?;
        let raw_key = if key_path.exists() {
            fs::read_to_string(&key_path)
                .map_err(|e| GatewayError::Vault(format!("failed reading paper vault key: {e}")))?
                .trim()
                .to_string()
        } else if create_paper_key_if_missing {
            let mut rnd = [0u8; 32];
            getrandom::getrandom(&mut rnd)
                .map_err(|e| GatewayError::Vault(format!("CSPRNG failed: {e}")))?;
            let encoded = URL_SAFE.encode(rnd);
            atomic_write_0600(&key_path, encoded.as_bytes())?;
            encoded
        } else {
            return Err(GatewayError::Vault(
                "vault key not initialized (set QUANT_GATEWAY_VAULT_KEY)".to_string(),
            ));
        };

        let dk = derive_fernet_key(&raw_key)?;
        keys.push(dk);
        Ok(keys)
    }

    fn persist_locked(&self, map: &BTreeMap<String, StoredVaultRecord>) -> Result<(), GatewayError> {
        let disk = VaultDiskFile {
            version: 1,
            profiles: map.clone(),
        };
        let json = serde_json::to_vec_pretty(&disk)
            .map_err(|e| GatewayError::Vault(format!("failed serializing vault: {e}")))?;
        atomic_write_0600(&self.vault_file, &json)
    }

    fn refresh_dlp_scrub_cache(&self) {
        let records_snapshot: Vec<StoredVaultRecord> = self
            .records
            .read()
            .map(|g| g.values().cloned().collect())
            .unwrap_or_default();

        let mut collected = Vec::new();
        for rec in records_snapshot {
            if let Ok(keyring) = self.resolve_keyring(rec.environment, false) {
                for key in &keyring {
                    if let Ok(plain) = fernet_decrypt_single(key, &rec.credentials_enc) {
                        if let Ok(map) = serde_json::from_slice::<BTreeMap<String, String>>(&plain) {
                            for val in map.into_values() {
                                let trimmed = val.trim();
                                if trimmed.len() >= 4 {
                                    collected.push(SecretString::new(trimmed.to_string()));
                                }
                            }
                        }
                        break;
                    }
                }
            }
        }
        if let Ok(mut cache) = self.dlp_scrub_cache.write() {
            *cache = collected;
        }
    }

    /// Save (or overwrite) broker credentials in write-only encrypted storage.
    ///
    /// Returns ONLY non-secret [`CredentialStatus`] metadata.
    pub fn save_credentials(
        &self,
        req: SaveCredentialsRequest,
    ) -> Result<CredentialStatus, GatewayError> {
        let profile_id = validate_profile_id(&req.profile_id)?;
        let plugin_id = validate_profile_id(&req.plugin_id)?;
        if req.fields.is_empty() {
            return Err(GatewayError::Validation(
                "at least one credential field must be supplied".to_string(),
            ));
        }

        let mut clean_map: BTreeMap<String, String> = BTreeMap::new();
        for (raw_k, raw_v) in &req.fields {
            let k = validate_field_name(raw_k)?;
            let v = raw_v.expose_secret().trim();
            if v.is_empty() {
                return Err(GatewayError::Validation(format!(
                    "credential field {k:?} must not be empty"
                )));
            }
            clean_map.insert(k, v.to_string());
        }

        // Enforce Alpaca paper/live key prefix separation even at write time!
        if plugin_id == "alpaca" {
            if let Some(api_key) = clean_map.get("api_key") {
                let up = api_key.to_ascii_uppercase();
                if req.environment.is_paper() && up.starts_with("AK") {
                    return Err(GatewayError::Auth(
                        "refusing live Alpaca key (AK...) in paper credential profile".to_string(),
                    ));
                }
                if req.environment.is_live() && up.starts_with("PK") {
                    return Err(GatewayError::Auth(
                        "refusing paper Alpaca key (PK...) in live credential profile".to_string(),
                    ));
                }
            }
        }

        let keyring = self.resolve_keyring(req.environment, true)?;
        let primary_key = keyring[0];
        let mut payload_bytes = serde_json::to_vec(&clean_map)
            .map_err(|_| GatewayError::Vault("failed serializing credential payload".to_string()))?;
        let token_res = fernet_encrypt(&primary_key, &payload_bytes);
        zeroize_bytes(&mut payload_bytes);
        let token = token_res?;
        let field_names: Vec<String> = clean_map.keys().cloned().collect();

        let status = {
            let mut guard = self
                .records
                .write()
                .map_err(|_| GatewayError::Vault("vault lock poisoned".to_string()))?;
            let next_rev = guard
                .get(&profile_id)
                .map(|r| r.revision.saturating_add(1))
                .unwrap_or(1);
            let rec = StoredVaultRecord {
                profile_id: profile_id.clone(),
                plugin_id,
                environment: req.environment,
                field_names,
                updated_at_utc: Utc::now().to_rfc3339(),
                revision: next_rev,
                credentials_enc: token,
            };
            let st = rec.to_status();
            guard.insert(profile_id, rec);
            self.persist_locked(&guard)?;
            st
        };

        self.refresh_dlp_scrub_cache();
        Ok(status)
    }

    /// Return metadata-only status for a single credential profile (ZERO secret bytes).
    pub fn get_status(&self, profile_id: &str) -> Option<CredentialStatus> {
        let clean = validate_profile_id(profile_id).ok()?;
        let guard = self.records.read().ok()?;
        guard.get(&clean).map(StoredVaultRecord::to_status)
    }

    /// Return metadata-only status for all configured credential profiles (ZERO secret bytes).
    pub fn list_statuses(&self) -> Vec<CredentialStatus> {
        let Ok(guard) = self.records.read() else {
            return Vec::new();
        };
        guard.values().map(StoredVaultRecord::to_status).collect()
    }

    /// Delete a saved credential profile from the vault.
    pub fn delete_profile(&self, profile_id: &str) -> Result<bool, GatewayError> {
        let clean = validate_profile_id(profile_id)?;
        let removed = {
            let mut guard = self
                .records
                .write()
                .map_err(|_| GatewayError::Vault("vault lock poisoned".to_string()))?;
            let existed = guard.remove(&clean).is_some();
            if existed {
                self.persist_locked(&guard)?;
            }
            existed
        };
        if removed {
            self.refresh_dlp_scrub_cache();
        }
        Ok(removed)
    }

    /// Decrypt credentials STRICTLY for in-process broker execution.
    ///
    /// Enforces `plugin_id` and `environment` match fail-closed so paper credentials can never
    /// be loaded into a live broker plugin or vice versa.
    pub fn load_for_execution(
        &self,
        profile_id: &str,
        expected_plugin_id: &str,
        expected_env: ExecutionEnvironment,
    ) -> Result<VaultSecrets, GatewayError> {
        let clean_id = validate_profile_id(profile_id)?;
        let clean_plugin = validate_profile_id(expected_plugin_id)?;
        let rec = {
            let guard = self
                .records
                .read()
                .map_err(|_| GatewayError::Vault("vault lock poisoned".to_string()))?;
            guard.get(&clean_id).cloned().ok_or_else(|| {
                GatewayError::NotFound(format!("credential profile {clean_id:?} not configured"))
            })?
        };

        if rec.plugin_id != clean_plugin || rec.environment != expected_env {
            return Err(GatewayError::Auth(format!(
                "credential profile {clean_id:?} belongs to {}/{}, refusing use with {}/{}",
                rec.plugin_id,
                rec.environment.as_str(),
                clean_plugin,
                expected_env.as_str()
            )));
        }

        let keyring = self.resolve_keyring(expected_env, false)?;
        let mut decrypted = None;
        for key in &keyring {
            if let Ok(plain) = fernet_decrypt_single(key, &rec.credentials_enc) {
                decrypted = Some(plain);
                break;
            }
        }
        let mut plain = decrypted.ok_or_else(|| {
            GatewayError::Vault(
                "failed to decrypt credential profile (vault key mismatch or tampered data)"
                    .to_string(),
            )
        })?;

        let raw_map_res: Result<BTreeMap<String, String>, _> = serde_json::from_slice(&plain);
        zeroize_bytes(&mut plain);
        let raw_map = raw_map_res
            .map_err(|_| GatewayError::Vault("corrupt decrypted credential payload".to_string()))?;
        let fields = raw_map
            .into_iter()
            .map(|(k, v)| (k, SecretString::new(v)))
            .collect();

        Ok(VaultSecrets {
            profile_id: rec.profile_id,
            plugin_id: rec.plugin_id,
            environment: rec.environment,
            fields,
        })
    }

    /// Snapshot active secret strings strictly for outbound DLP redaction scrubbing.
    pub fn dlp_scrub_secrets(&self) -> Vec<SecretString> {
        self.dlp_scrub_cache
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }
}

#[cfg(all(test, feature = "native"))]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn write_only_vault_encrypts_enforces_0600_and_never_reveals_secrets() {
        let dir = tempdir().unwrap();
        let vault = WriteOnlyCredentialVault::open(
            dir.path(),
            Some(SecretString::new("master-vault-key-0123456789abcdef")),
            vec![],
        )
        .unwrap();

        let mut fields = BTreeMap::new();
        fields.insert(
            "api_key".to_string(),
            SecretString::new("PKCANARYKEY9988776655"),
        );
        fields.insert(
            "api_secret".to_string(),
            SecretString::new("SUPER_SECRET_ALPACA_CANARY_XYZ"),
        );

        let status = vault
            .save_credentials(SaveCredentialsRequest {
                profile_id: "alpaca-paper".to_string(),
                plugin_id: "alpaca".to_string(),
                environment: ExecutionEnvironment::Paper,
                fields,
            })
            .unwrap();

        assert!(status.configured);
        assert!(status.write_only);
        assert!(!status.revealable);
        assert_eq!(status.revision, 1);

        // Status JSON and Debug must contain ZERO secret bytes — not even trailing characters!
        let status_json = serde_json::to_string(&status).unwrap();
        assert!(!status_json.contains("PKCANARYKEY"));
        assert!(!status_json.contains("6655"));
        assert!(!status_json.contains("SUPER_SECRET"));
        assert!(!status_json.contains("XYZ"));

        // On-disk vault file must NOT contain plaintext secrets and MUST be 0600 on Unix.
        let disk_path = dir.path().join(VAULT_FILE_NAME);
        let disk_raw = fs::read_to_string(&disk_path).unwrap();
        assert!(!disk_raw.contains("PKCANARYKEY9988776655"));
        assert!(!disk_raw.contains("SUPER_SECRET_ALPACA_CANARY_XYZ"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&disk_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Cross-environment load fails closed.
        assert!(vault
            .load_for_execution("alpaca-paper", "alpaca", ExecutionEnvironment::Live)
            .is_err());

        // Matching execution load decrypts internally with redacted Debug.
        let loaded = vault
            .load_for_execution("alpaca-paper", "alpaca", ExecutionEnvironment::Paper)
            .unwrap();
        assert_eq!(
            loaded.get("api_key").unwrap().expose_secret(),
            "PKCANARYKEY9988776655"
        );
        let dbg = format!("{loaded:?}");
        assert!(!dbg.contains("PKCANARYKEY9988776655"));
        assert!(!dbg.contains("SUPER_SECRET_ALPACA_CANARY_XYZ"));
    }

    #[test]
    fn live_vault_refuses_disk_key_fallback() {
        let dir = tempdir().unwrap();
        let vault = WriteOnlyCredentialVault::open(dir.path(), None, vec![]).unwrap();
        let mut fields = BTreeMap::new();
        fields.insert("api_key".to_string(), SecretString::new("AKLIVEKEY1234567890"));
        fields.insert(
            "api_secret".to_string(),
            SecretString::new("LIVE_SECRET_VALUE"),
        );

        let err = vault
            .save_credentials(SaveCredentialsRequest {
                profile_id: "alpaca-live".to_string(),
                plugin_id: "alpaca".to_string(),
                environment: ExecutionEnvironment::Live,
                fields,
            })
            .unwrap_err();
        assert!(matches!(err, GatewayError::Vault(_)));
    }

    #[test]
    fn key_rotation_decrypts_with_previous_key() {
        let dir = tempdir().unwrap();
        let old_key = SecretString::new("old-master-vault-key-0123456789");
        let new_key = SecretString::new("new-master-vault-key-abcdef9876");

        let v1 = WriteOnlyCredentialVault::open(dir.path(), Some(old_key.clone()), vec![]).unwrap();
        let mut fields = BTreeMap::new();
        fields.insert("access_token".to_string(), SecretString::new("rh_tok_secret_rotation"));
        v1.save_credentials(SaveCredentialsRequest {
            profile_id: "rh-live".to_string(),
            plugin_id: "robinhood".to_string(),
            environment: ExecutionEnvironment::Live,
            fields,
        })
        .unwrap();

        let v2 =
            WriteOnlyCredentialVault::open(dir.path(), Some(new_key), vec![old_key]).unwrap();
        let loaded = v2
            .load_for_execution("rh-live", "robinhood", ExecutionEnvironment::Live)
            .unwrap();
        assert_eq!(
            loaded.get("access_token").unwrap().expose_secret(),
            "rh_tok_secret_rotation"
        );
    }
}
