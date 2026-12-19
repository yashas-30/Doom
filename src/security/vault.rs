use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use rand::RngCore;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use zeroize::Zeroizing;

#[cfg(target_os = "windows")]
use windows::Win32::Foundation::{LocalFree, HLOCAL};
#[cfg(target_os = "windows")]
use windows::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub id: i64,
    pub url: String,
    pub title: String,
    pub visited_at_unix: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReadingListEntry {
    pub id: i64,
    pub url: String,
    pub title: String,
    pub added_at_unix: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultStatus {
    pub has_passphrase: bool,
    pub unlocked: bool,
    pub encrypted_records: usize,
    pub zero_history_mode: bool,
}

pub struct EncryptedVault {
    db_path: PathBuf,
    key_blob_path: PathBuf,
    conn: Mutex<Connection>,
    active_key: Mutex<Option<Zeroizing<[u8; 32]>>>,
    ram_history: Mutex<Vec<HistoryEntry>>,
    cached_history: Mutex<Option<Vec<HistoryEntry>>>,
    zero_history_mode: Mutex<bool>,
}

impl EncryptedVault {
    pub fn open(base_dir: &Path, zero_history_mode: bool) -> Result<Self, String> {
        fs::create_dir_all(base_dir).map_err(|e| format!("create vault dir: {e}"))?;
        let db_path = base_dir.join("sentry_vault.db");
        let key_blob_path = base_dir.join("vault_seal.bin");

        let conn = Connection::open(&db_path).map_err(|e| format!("open sqlite: {e}"))?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA secure_delete = ON;
             CREATE TABLE IF NOT EXISTS meta (
                 k TEXT PRIMARY KEY,
                 v BLOB NOT NULL
             );
             CREATE TABLE IF NOT EXISTS encrypted_history (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 ts INTEGER NOT NULL,
                 nonce BLOB NOT NULL,
                 ciphertext BLOB NOT NULL
             );
             CREATE TABLE IF NOT EXISTS encrypted_reading_list (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 ts INTEGER NOT NULL,
                 nonce BLOB NOT NULL,
                 ciphertext BLOB NOT NULL
             );",
        )
        .map_err(|e| format!("init vault schema: {e}"))?;

        let vault = Self {
            db_path,
            key_blob_path,
            conn: Mutex::new(conn),
            active_key: Mutex::new(None),
            ram_history: Mutex::new(Vec::new()),
            cached_history: Mutex::new(None),
            zero_history_mode: Mutex::new(zero_history_mode),
        };

        vault.auto_unlock_device_bound()?;
        Ok(vault)
    }

    pub fn set_zero_history_mode(&self, enabled: bool) {
        if let Ok(mut g) = self.zero_history_mode.lock() {
            *g = enabled;
        }
    }

    pub fn has_passphrase(&self) -> bool {
        let Ok(conn) = self.conn.lock() else {
            return false;
        };
        conn.query_row(
            "SELECT 1 FROM meta WHERE k = 'passphrase_salt'",
            [],
            |_| Ok(true),
        )
        .unwrap_or(false)
    }

    pub fn is_unlocked(&self) -> bool {
        self.active_key
            .lock()
            .map(|g| g.is_some())
            .unwrap_or(false)
    }

    pub fn status(&self) -> VaultStatus {
        let count = self
            .conn
            .lock()
            .ok()
            .and_then(|c| {
                c.query_row("SELECT COUNT(*) FROM encrypted_history", [], |r| {
                    r.get::<_, i64>(0)
                })
                .ok()
            })
            .unwrap_or(0) as usize;
        let zero_hist = self.zero_history_mode.lock().map(|g| *g).unwrap_or(false);
        VaultStatus {
            has_passphrase: self.has_passphrase(),
            unlocked: self.is_unlocked(),
            encrypted_records: count,
            zero_history_mode: zero_hist,
        }
    }

    fn load_or_create_device_secret(&self) -> Result<Zeroizing<[u8; 32]>, String> {
        if self.key_blob_path.exists() {
            let sealed = fs::read(&self.key_blob_path).map_err(|e| format!("read seal: {e}"))?;
            let raw = dpapi_unprotect(&sealed)?;
            if raw.len() == 32 {
                let mut key = Zeroizing::new([0u8; 32]);
                key.copy_from_slice(&raw);
                return Ok(key);
            }
            return Err("Corrupted vault seal blob (refusing to overwrite existing master secret)".to_string());
        }

        let mut secret = Zeroizing::new([0u8; 32]);
        rand::thread_rng().fill_bytes(&mut *secret);
        let sealed = dpapi_protect(&*secret)?;
        let tmp = self.key_blob_path.with_extension("bin.tmp");
        fs::write(&tmp, &sealed).map_err(|e| format!("write seal: {e}"))?;
        fs::rename(&tmp, &self.key_blob_path).map_err(|e| format!("rename seal: {e}"))?;
        Ok(secret)
    }

    fn auto_unlock_device_bound(&self) -> Result<(), String> {
        if self.has_passphrase() {
            // Requires explicit passphrase unlock so infostealers cannot read history silently.
            return Ok(());
        }
        let secret = self.load_or_create_device_secret()?;
        if let Ok(mut g) = self.active_key.lock() {
            *g = Some(secret);
        }
        Ok(())
    }

    /// Configures or updates an Argon2id Master Passphrase layered on top of the DPAPI secret.
    pub fn set_passphrase(&self, passphrase: &str) -> Result<(), String> {
        if passphrase.len() < 6 {
            return Err("Passphrase must be at least 6 characters".to_string());
        }
        if self.has_passphrase() && !self.is_unlocked() {
            return Err("Unlock vault with your current passphrase before changing it".to_string());
        }
        let device_secret = self.load_or_create_device_secret()?;
        let mut salt = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut salt);

        let m_kib = 32 * 1024u32;
        let t_cost = 3u32;
        let derived = derive_hybrid_key(passphrase, &salt, &device_secret, m_kib, t_cost)?;

        // Re-encrypt ALL existing records cleanly inside one transaction so nothing is dropped or half-written
        let old_entries = self.list_history(usize::MAX / 2).unwrap_or_default();
        let old_reading = self.list_reading_list().unwrap_or_default();

        {
            let mut conn = self.conn.lock().map_err(|_| "vault lock poisoned")?;
            let tx = conn
                .transaction()
                .map_err(|e| format!("begin rekey tx: {e}"))?;
            tx.execute(
                "INSERT OR REPLACE INTO meta (k, v) VALUES ('passphrase_salt', ?1)",
                params![salt.as_slice()],
            )
            .map_err(|e| format!("save salt: {e}"))?;
            tx.execute(
                "INSERT OR REPLACE INTO meta (k, v) VALUES ('kdf_m_kib', ?1)",
                params![m_kib.to_le_bytes().as_slice()],
            )
            .map_err(|e| format!("save kdf_m_kib: {e}"))?;
            tx.execute(
                "INSERT OR REPLACE INTO meta (k, v) VALUES ('kdf_t', ?1)",
                params![t_cost.to_le_bytes().as_slice()],
            )
            .map_err(|e| format!("save kdf_t: {e}"))?;

            let verify_token = encrypt_with_key(&derived, b"SENTRY_VAULT_OK")?;
            tx.execute(
                "INSERT OR REPLACE INTO meta (k, v) VALUES ('verify_token', ?1)",
                params![verify_token],
            )
            .map_err(|e| format!("save verify token: {e}"))?;

            tx.execute("DELETE FROM encrypted_history", [])
                .map_err(|e| format!("clear history for rekey: {e}"))?;
            tx.execute("DELETE FROM encrypted_reading_list", [])
                .map_err(|e| format!("clear reading for rekey: {e}"))?;

            #[derive(Serialize)]
            struct PlainHistory<'a> {
                url: &'a str,
                title: &'a str,
                ts: i64,
            }
            for item in old_entries.into_iter().rev() {
                let payload = serde_json::to_vec(&PlainHistory {
                    url: &item.url,
                    title: &item.title,
                    ts: item.visited_at_unix,
                })
                .map_err(|e| format!("serialize rekey history: {e}"))?;
                let (nonce, ct) = encrypt_row(&derived, &payload)?;
                tx.execute(
                    "INSERT INTO encrypted_history (ts, nonce, ciphertext) VALUES (?1, ?2, ?3)",
                    params![item.visited_at_unix, nonce.as_slice(), ct],
                )
                .map_err(|e| format!("insert rekey history: {e}"))?;
            }

            #[derive(Serialize)]
            struct PlainReading<'a> {
                url: &'a str,
                title: &'a str,
                ts: i64,
            }
            for item in old_reading.into_iter().rev() {
                let payload = serde_json::to_vec(&PlainReading {
                    url: &item.url,
                    title: &item.title,
                    ts: item.added_at_unix,
                })
                .map_err(|e| format!("serialize rekey reading: {e}"))?;
                let (nonce, ct) = encrypt_row(&derived, &payload)?;
                tx.execute(
                    "INSERT INTO encrypted_reading_list (ts, nonce, ciphertext) VALUES (?1, ?2, ?3)",
                    params![item.added_at_unix, nonce.as_slice(), ct],
                )
                .map_err(|e| format!("insert rekey reading: {e}"))?;
            }

            tx.commit().map_err(|e| format!("commit rekey tx: {e}"))?;
        }

        if let Ok(mut g) = self.active_key.lock() {
            *g = Some(derived);
        }
        if let Ok(mut ch) = self.cached_history.lock() {
            *ch = None;
        }

        Ok(())
    }

    pub fn unlock_with_passphrase(&self, passphrase: &str) -> Result<bool, String> {
        let device_secret = self.load_or_create_device_secret()?;
        let (salt, verify_blob, m_kib, t_cost): (Vec<u8>, Vec<u8>, u32, u32) = {
            let conn = self.conn.lock().map_err(|_| "vault lock poisoned")?;
            let salt: Vec<u8> = conn
                .query_row(
                    "SELECT v FROM meta WHERE k = 'passphrase_salt'",
                    [],
                    |r| r.get(0),
                )
                .map_err(|_| "No passphrase configured".to_string())?;
            if salt.len() < 16 {
                return Err("Invalid passphrase salt".to_string());
            }
            let verify_blob: Vec<u8> = conn
                .query_row("SELECT v FROM meta WHERE k = 'verify_token'", [], |r| {
                    r.get(0)
                })
                .map_err(|_| "Missing verify token".to_string())?;
            let m_kib = conn
                .query_row("SELECT v FROM meta WHERE k = 'kdf_m_kib'", [], |r| {
                    r.get::<_, Vec<u8>>(0)
                })
                .ok()
                .and_then(|b| b.try_into().ok().map(u32::from_le_bytes))
                .unwrap_or(16 * 1024);
            let t_cost = conn
                .query_row("SELECT v FROM meta WHERE k = 'kdf_t'", [], |r| {
                    r.get::<_, Vec<u8>>(0)
                })
                .ok()
                .and_then(|b| b.try_into().ok().map(u32::from_le_bytes))
                .unwrap_or(2);
            (salt, verify_blob, m_kib.clamp(16 * 1024, 256 * 1024), t_cost.clamp(2, 16))
        };

        let candidate = derive_hybrid_key(passphrase, &salt, &device_secret, m_kib, t_cost)?;
        match decrypt_blob_with_key(&candidate, &verify_blob) {
            Ok(plain) if plain.as_slice() == b"SENTRY_VAULT_OK" => {
                if let Ok(mut g) = self.active_key.lock() {
                    *g = Some(candidate);
                }
                if let Ok(mut ch) = self.cached_history.lock() {
                    *ch = None;
                }
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    pub fn lock(&self) {
        if let Ok(mut g) = self.active_key.lock() {
            *g = None;
        }
        if let Ok(mut ram) = self.ram_history.lock() {
            ram.clear();
        }
        if let Ok(mut ch) = self.cached_history.lock() {
            *ch = None;
        }
    }

    pub fn record_history(&self, url: &str, title: &str, ts: i64) -> Result<(), String> {
        if url.starts_with("doom://") || url.starts_with("sentry://") || url.is_empty() {
            return Ok(());
        }

        let zero_mode = self.zero_history_mode.lock().map(|g| *g).unwrap_or(false);
        if zero_mode {
            if let Ok(mut ram) = self.ram_history.lock() {
                let id = (ram.len() as i64) + 1;
                ram.insert(
                    0,
                    HistoryEntry {
                        id,
                        url: url.to_string(),
                        title: title.to_string(),
                        visited_at_unix: ts,
                    },
                );
                ram.truncate(200);
            }
            return Ok(());
        }

        let key_opt = self.active_key.lock().ok().and_then(|g| g.clone());
        let Some(key) = key_opt else {
            return Ok(());
        };

        #[derive(Serialize)]
        struct PlainHistory<'a> {
            url: &'a str,
            title: &'a str,
            ts: i64,
        }

        let payload = serde_json::to_vec(&PlainHistory { url, title, ts })
            .map_err(|e| format!("serialize history: {e}"))?;
        let (nonce, ct) = encrypt_row(&key, &payload)?;

        let conn = self.conn.lock().map_err(|_| "vault lock poisoned")?;
        conn.execute(
            "INSERT INTO encrypted_history (ts, nonce, ciphertext) VALUES (?1, ?2, ?3)",
            params![ts, nonce.as_slice(), ct],
        )
        .map_err(|e| format!("insert encrypted history: {e}"))?;
        if let Ok(mut ch) = self.cached_history.lock() {
            *ch = None;
        }
        Ok(())
    }

    pub fn update_latest_history_title(&self, url: &str, title: &str) -> Result<(), String> {
        let trimmed_title = title.trim();
        if url.is_empty()
            || trimmed_title.is_empty()
            || trimmed_title == url
            || url.starts_with("doom://")
            || url.starts_with("sentry://")
        {
            return Ok(());
        }
        let zero_mode = self.zero_history_mode.lock().map(|g| *g).unwrap_or(false);
        if zero_mode {
            if let Ok(mut ram) = self.ram_history.lock()
                && let Some(entry) = ram.iter_mut().find(|e| e.url == url)
            {
                entry.title = trimmed_title.to_string();
            }
            return Ok(());
        }
        let key_opt = self.active_key.lock().ok().and_then(|g| g.clone());
        let Some(key) = key_opt else {
            return Ok(());
        };
        #[derive(Serialize, Deserialize)]
        struct PlainHistory {
            url: String,
            title: String,
            ts: i64,
        }
        let conn = self.conn.lock().map_err(|_| "vault lock poisoned")?;
        let mut stmt = conn
            .prepare("SELECT id, nonce, ciphertext FROM encrypted_history ORDER BY id DESC LIMIT 12")
            .map_err(|e| format!("prepare history update: {e}"))?;
        let rows: Vec<(i64, Vec<u8>, Vec<u8>)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .map_err(|e| format!("query history update: {e}"))?
            .filter_map(|r| r.ok())
            .collect();
        drop(stmt);
        for (id, nonce, ct) in rows {
            if let Ok(plain) = decrypt_row(&key, &nonce, &ct)
                && let Ok(mut rec) = serde_json::from_slice::<PlainHistory>(&plain)
                && rec.url == url
            {
                if rec.title != trimmed_title {
                    rec.title = trimmed_title.to_string();
                    if let Ok(new_payload) = serde_json::to_vec(&rec)
                        && let Ok((new_nonce, new_ct)) = encrypt_row(&key, &new_payload)
                    {
                        let _ = conn.execute(
                            "UPDATE encrypted_history SET nonce = ?1, ciphertext = ?2 WHERE id = ?3",
                            params![new_nonce.as_slice(), new_ct, id],
                        );
                        if let Ok(mut ch) = self.cached_history.lock() {
                            *ch = None;
                        }
                    }
                }
                break;
            }
        }
        Ok(())
    }

    pub fn list_history(&self, limit: usize) -> Result<Vec<HistoryEntry>, String> {
        let zero_mode = self.zero_history_mode.lock().map(|g| *g).unwrap_or(false);
        if zero_mode {
            let ram = self.ram_history.lock().map_err(|_| "ram lock")?;
            return Ok(ram.iter().take(limit).cloned().collect());
        }

        let key_opt = self.active_key.lock().ok().and_then(|g| g.clone());
        let Some(key) = key_opt else {
            return Ok(Vec::new());
        };

        if let Ok(ch) = self.cached_history.lock()
            && let Some(ref cached) = *ch
        {
            return Ok(cached.iter().take(limit).cloned().collect());
        }

        #[derive(Deserialize)]
        struct PlainHistory {
            url: String,
            title: String,
            ts: i64,
        }

        let conn = self.conn.lock().map_err(|_| "vault lock poisoned")?;
        let mut stmt = conn
            .prepare("SELECT id, nonce, ciphertext FROM encrypted_history ORDER BY id DESC LIMIT ?1")
            .map_err(|e| format!("prepare history: {e}"))?;

        let rows = stmt
            .query_map(params![limit as i64], |r| {
                let id: i64 = r.get(0)?;
                let nonce: Vec<u8> = r.get(1)?;
                let ct: Vec<u8> = r.get(2)?;
                Ok((id, nonce, ct))
            })
            .map_err(|e| format!("query history: {e}"))?;

        let mut out = Vec::new();
        for row in rows.flatten() {
            if let Ok(plain) = decrypt_row(&key, &row.1, &row.2)
                && let Ok(parsed) = serde_json::from_slice::<PlainHistory>(&plain)
            {
                out.push(HistoryEntry {
                    id: row.0,
                    url: parsed.url,
                    title: parsed.title,
                    visited_at_unix: parsed.ts,
                });
            }
        }
        if limit >= 80
            && let Ok(mut ch) = self.cached_history.lock()
        {
            *ch = Some(out.clone());
        }
        Ok(out)
    }

    pub fn add_reading_list(&self, url: &str, title: &str) -> Result<(), String> {
        let key_opt = self.active_key.lock().ok().and_then(|g| g.clone());
        let Some(key) = key_opt else {
            return Err("Vault is locked".to_string());
        };
        let ts = now_unix();
        #[derive(Serialize)]
        struct PlainReading<'a> {
            url: &'a str,
            title: &'a str,
            ts: i64,
        }
        let payload = serde_json::to_vec(&PlainReading { url, title, ts })
            .map_err(|e| format!("serialize reading: {e}"))?;
        let (nonce, ct) = encrypt_row(&key, &payload)?;
        let conn = self.conn.lock().map_err(|_| "vault lock poisoned")?;
        conn.execute(
            "INSERT INTO encrypted_reading_list (ts, nonce, ciphertext) VALUES (?1, ?2, ?3)",
            params![ts, nonce.as_slice(), ct],
        )
        .map_err(|e| format!("insert reading list: {e}"))?;
        Ok(())
    }

    pub fn list_reading_list(&self) -> Result<Vec<ReadingListEntry>, String> {
        let key_opt = self.active_key.lock().ok().and_then(|g| g.clone());
        let Some(key) = key_opt else {
            return Ok(Vec::new());
        };
        #[derive(Deserialize)]
        struct PlainReading {
            url: String,
            title: String,
            ts: i64,
        }
        let conn = self.conn.lock().map_err(|_| "vault lock poisoned")?;
        let mut stmt = conn
            .prepare("SELECT id, nonce, ciphertext FROM encrypted_reading_list ORDER BY id DESC LIMIT 200")
            .map_err(|e| format!("prepare reading list: {e}"))?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                ))
            })
            .map_err(|e| format!("query reading list: {e}"))?;

        let mut out = Vec::new();
        for row in rows.flatten() {
            if let Ok(plain) = decrypt_row(&key, &row.1, &row.2)
                && let Ok(parsed) = serde_json::from_slice::<PlainReading>(&plain)
            {
                out.push(ReadingListEntry {
                    id: row.0,
                    url: parsed.url,
                    title: parsed.title,
                    added_at_unix: parsed.ts,
                });
            }
        }
        Ok(out)
    }

    pub fn remove_reading_list(&self, id: i64) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "vault lock poisoned")?;
        conn.execute("DELETE FROM encrypted_reading_list WHERE id = ?1", params![id])
            .map_err(|e| format!("delete reading item: {e}"))?;
        Ok(())
    }

    pub fn clear_history_and_scrub(&self) -> Result<(), String> {
        if let Ok(mut ram) = self.ram_history.lock() {
            ram.clear();
        }
        if let Ok(mut ch) = self.cached_history.lock() {
            *ch = None;
        }
        let conn = self.conn.lock().map_err(|_| "vault lock poisoned")?;
        conn.execute_batch("DELETE FROM encrypted_history; VACUUM;")
            .map_err(|e| format!("wipe history: {e}"))?;
        Ok(())
    }

    pub fn db_file_path(&self) -> &Path {
        &self.db_path
    }
}

pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn derive_hybrid_key(
    passphrase: &str,
    salt: &[u8],
    device_secret: &[u8; 32],
    m_kib: u32,
    t_cost: u32,
) -> Result<Zeroizing<[u8; 32]>, String> {
    let params = Params::new(m_kib, t_cost, 1, Some(32)).map_err(|e| format!("argon2 params: {e}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut pass_key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, &mut *pass_key)
        .map_err(|e| format!("argon2 hash: {e}"))?;

    let mut hasher = Sha256::new();
    hasher.update(b"SENTRY_HYBRID_VAULT_V1");
    hasher.update(&pass_key[..]);
    hasher.update(device_secret);
    let digest = hasher.finalize();

    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&digest);
    Ok(out)
}

fn encrypt_row(key: &[u8; 32], plaintext: &[u8]) -> Result<([u8; 12], Vec<u8>), String> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| format!("cipher init: {e}"))?;
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ct = cipher
        .encrypt(nonce, plaintext)
        .map_err(|e| format!("encrypt: {e}"))?;
    Ok((nonce_bytes, ct))
}

fn decrypt_row(key: &[u8; 32], nonce_bytes: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    if nonce_bytes.len() != 12 {
        return Err("invalid nonce".to_string());
    }
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| format!("cipher init: {e}"))?;
    let nonce = Nonce::from_slice(nonce_bytes);
    let plain = cipher
        .decrypt(nonce, ct)
        .map_err(|_| "decryption failed".to_string())?;
    Ok(Zeroizing::new(plain))
}

fn encrypt_with_key(key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, String> {
    let (nonce, mut ct) = encrypt_row(key, plaintext)?;
    let mut out = Vec::with_capacity(12 + ct.len());
    out.extend_from_slice(&nonce);
    out.append(&mut ct);
    Ok(out)
}

fn decrypt_blob_with_key(key: &[u8; 32], blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    if blob.len() < 12 {
        return Err("truncated blob".to_string());
    }
    decrypt_row(key, &blob[..12], &blob[12..])
}

#[cfg(target_os = "windows")]
fn dpapi_protect(data: &[u8]) -> Result<Vec<u8>, String> {
    unsafe {
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: data.len() as u32,
            pbData: data.as_ptr() as *mut u8,
        };
        let mut out_blob = CRYPT_INTEGER_BLOB::default();
        CryptProtectData(
            &in_blob,
            None,
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
        .map_err(|e| format!("DPAPI protect failed: {e}"))?;

        let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
        let result = slice.to_vec();
        let _ = LocalFree(Some(HLOCAL(out_blob.pbData as *mut _)));
        Ok(result)
    }
}

#[cfg(target_os = "windows")]
fn dpapi_unprotect(data: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    unsafe {
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: data.len() as u32,
            pbData: data.as_ptr() as *mut u8,
        };
        let mut out_blob = CRYPT_INTEGER_BLOB::default();
        CryptUnprotectData(
            &in_blob,
            None,
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
        .map_err(|e| format!("DPAPI unprotect failed: {e}"))?;

        let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
        let result = Zeroizing::new(slice.to_vec());
        let _ = LocalFree(Some(HLOCAL(out_blob.pbData as *mut _)));
        Ok(result)
    }
}

#[cfg(not(target_os = "windows"))]
fn dpapi_protect(data: &[u8]) -> Result<Vec<u8>, String> {
    Ok(B64.encode(data).into_bytes())
}

#[cfg(not(target_os = "windows"))]
fn dpapi_unprotect(data: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    let decoded = B64.decode(data).map_err(|e| format!("b64: {e}"))?;
    Ok(Zeroizing::new(decoded))
}

// Keep B64 imported cleanly across targets
#[allow(dead_code)]
fn _b64_smoke(input: &[u8]) -> String {
    B64.encode(input)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_encrypts_history_and_rejects_wrong_passphrase() {
        let tmp = std::env::temp_dir().join(format!("sentry_vault_test_{}", uuid::Uuid::new_v4()));
        let vault = EncryptedVault::open(&tmp, false).expect("open vault");
        vault
            .record_history("https://secret-bank.example.com/account", "My Secret Bank", 1700000000)
            .expect("record history");

        // Verify raw SQLite bytes NEVER contain plaintext URL or title
        let raw_db = fs::read(vault.db_file_path()).expect("read sqlite file");
        let raw_lossy = String::from_utf8_lossy(&raw_db);
        assert!(!raw_lossy.contains("secret-bank.example.com"));
        assert!(!raw_lossy.contains("My Secret Bank"));

        // Enable Argon2id hybrid passphrase
        vault.set_passphrase("correct-horse-battery").expect("set passphrase");
        vault.lock();
        assert!(!vault.is_unlocked());
        assert_eq!(vault.list_history(10).unwrap().len(), 0);

        assert!(!vault.unlock_with_passphrase("wrong-pass").unwrap());
        assert!(vault.unlock_with_passphrase("correct-horse-battery").unwrap());

        let items = vault.list_history(10).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].url, "https://secret-bank.example.com/account");

        drop(vault);
        let _ = fs::remove_dir_all(&tmp);
    }
}
