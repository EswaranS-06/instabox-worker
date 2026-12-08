use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{anyhow, Context, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use rand::RngCore;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::platform::{ensure_private_dir, write_private_file_atomic};
use crate::redact::{mask_key, redact};

pub fn default_vault_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(appdata) = std::env::var_os("APPDATA") {
            if !appdata.is_empty() {
                return PathBuf::from(appdata).join("ibx");
            }
        }
        if let Some(cfg) = dirs::config_dir() {
            return cfg.join("ibx");
        }
        return dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("AppData")
            .join("Roaming")
            .join("ibx");
    }
    #[cfg(not(windows))]
    {
        dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".config")
            .join("ibx")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultFile {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub active_id: Option<String>,
    #[serde(default)]
    pub accounts: Vec<AccountRecord>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

fn default_version() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountRecord {
    pub id: String,
    pub name: String,
    pub key_enc: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_last4: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_id: Option<String>,
    pub created_at: String,
    #[serde(default)]
    pub last_used: Option<String>,
    #[serde(default)]
    pub last_ok: Option<bool>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountSummary {
    pub id: String,
    pub name: String,
    pub masked_key: String,
    pub org_id: Option<String>,
    pub created_at: String,
    pub last_used: Option<String>,
    pub last_ok: Option<bool>,
}

pub struct Vault {
    dir: PathBuf,
    vault_path: PathBuf,
    master_key_path: PathBuf,
    explicit_master_key_b64: Option<String>,
    data: Option<VaultFile>,
    masked_cache: BTreeMap<String, String>,
}

fn utc_now_iso() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_unix_utc(secs)
}

pub fn format_unix_utc(secs: u64) -> String {
    // Civil date from days since 1970-01-01 (Howard Hinnant algorithm).
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

fn atomic_write_file(path: &Path, content: &str) -> Result<()> {
    write_private_file_atomic(path, content)
}

fn decode_master_key(raw_b64: &str) -> Result<Zeroizing<[u8; 32]>> {
    let bytes = B64
        .decode(raw_b64.trim())
        .map_err(|_| anyhow!("Invalid master key base64 encoding"))?;
    if bytes.len() != 32 {
        return Err(anyhow!("Master key must decode to 32 bytes"));
    }
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&bytes);
    Ok(key)
}

impl Vault {
    pub fn new(dir: PathBuf) -> Self {
        Self::with_master_key(dir, None)
    }

    pub fn with_master_key(dir: PathBuf, explicit_master_key_b64: Option<String>) -> Self {
        let vault_path = dir.join("vault.json");
        let master_key_path = dir.join("master.key");
        Self {
            dir,
            vault_path,
            master_key_path,
            explicit_master_key_b64,
            data: None,
            masked_cache: BTreeMap::new(),
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn clone_handle(&self) -> Self {
        Self::with_master_key(self.dir.clone(), self.explicit_master_key_b64.clone())
    }

    pub fn vault_path(&self) -> &Path {
        &self.vault_path
    }

    pub fn master_key_path(&self) -> &Path {
        &self.master_key_path
    }

    pub fn ensure_dir(&self) -> Result<()> {
        ensure_private_dir(&self.dir)
    }

    fn load_master_key(&self) -> Result<Zeroizing<[u8; 32]>> {
        if let Some(ref explicit) = self.explicit_master_key_b64 {
            return decode_master_key(explicit);
        }
        if let Ok(env_key) = std::env::var("IBX_MASTER_KEY") {
            let trimmed = env_key.trim();
            if !trimmed.is_empty() {
                return decode_master_key(trimmed);
            }
        }
        self.ensure_dir()?;
        if self.master_key_path.exists() {
            let raw =
                fs::read_to_string(&self.master_key_path).context("Failed to read master.key")?;
            return decode_master_key(&raw);
        }

        let mut raw_bytes = Zeroizing::new([0u8; 32]);
        rand::thread_rng().fill_bytes(&mut *raw_bytes);
        let b64 = Zeroizing::new(B64.encode(*raw_bytes));
        atomic_write_file(&self.master_key_path, &format!("{}\n", *b64))?;
        Ok(raw_bytes)
    }

    fn encrypt_key(&self, plaintext: &str) -> Result<String> {
        let master = self.load_master_key()?;
        let cipher =
            Aes256Gcm::new_from_slice(&*master).map_err(|_| anyhow!("Invalid AES-256-GCM key"))?;
        let mut iv = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut iv);
        let nonce = Nonce::from_slice(&iv);
        let ct = cipher
            .encrypt(nonce, plaintext.as_bytes())
            .map_err(|_| anyhow!("Failed to encrypt API key"))?;
        Ok(format!("{}:{}", B64.encode(iv), B64.encode(ct)))
    }

    fn decrypt_key(&self, token: &str) -> Result<Zeroizing<String>> {
        let (iv_b64, ct_b64) = token
            .split_once(':')
            .ok_or_else(|| anyhow!("Encrypted key format is invalid"))?;
        let iv = B64
            .decode(iv_b64)
            .map_err(|_| anyhow!("Encrypted key IV base64 is invalid"))?;
        if iv.len() != 12 {
            return Err(anyhow!("Encrypted key IV length is invalid"));
        }
        let ct = B64
            .decode(ct_b64)
            .map_err(|_| anyhow!("Encrypted key ciphertext base64 is invalid"))?;
        let master = self.load_master_key()?;
        let cipher =
            Aes256Gcm::new_from_slice(&*master).map_err(|_| anyhow!("Invalid AES-256-GCM key"))?;
        let nonce = Nonce::from_slice(&iv);
        let pt_bytes =
            Zeroizing::new(cipher.decrypt(nonce, ct.as_ref()).map_err(|_| {
                anyhow!("Failed to decrypt key (wrong master key or corrupted vault)")
            })?);
        let s = String::from_utf8(pt_bytes.to_vec())
            .map_err(|_| anyhow!("Decrypted key is not valid UTF-8"))?;
        Ok(Zeroizing::new(s))
    }

    pub fn load(&mut self) -> Result<()> {
        self.ensure_dir()?;
        let _ = self.load_master_key()?;
        if !self.vault_path.exists() {
            let empty = VaultFile {
                version: 1,
                active_id: None,
                accounts: Vec::new(),
                extra: BTreeMap::new(),
            };
            let json = serde_json::to_string_pretty(&empty)? + "\n";
            atomic_write_file(&self.vault_path, &json)?;
            self.data = Some(empty);
            return Ok(());
        }

        let raw = fs::read_to_string(&self.vault_path).context("Failed to read vault.json")?;
        let parsed: VaultFile = serde_json::from_str(&raw)
            .map_err(|e| anyhow!("Invalid vault.json: {}", redact(&e.to_string())))?;
        self.data = Some(parsed);
        Ok(())
    }

    fn ensure_loaded(&mut self) -> Result<&mut VaultFile> {
        if self.data.is_none() {
            self.load()?;
        }
        Ok(self.data.as_mut().expect("vault loaded"))
    }

    fn save_data(&mut self, data: VaultFile) -> Result<()> {
        self.ensure_dir()?;
        let json = serde_json::to_string_pretty(&data)? + "\n";
        atomic_write_file(&self.vault_path, &json)?;
        self.data = Some(data);
        Ok(())
    }

    pub fn validate_name(name: &str) -> Result<String> {
        let cleaned = name.trim();
        let re = Regex::new(r"^[A-Za-z0-9 _-]{1,30}$").expect("name regex");
        if !re.is_match(cleaned) {
            return Err(anyhow!("Account name must be 1-30 chars of [A-Za-z0-9 _-]"));
        }
        Ok(cleaned.to_string())
    }

    pub fn validate_org_id(org_id: &str) -> Result<String> {
        let cleaned = org_id.trim();
        let re = Regex::new(r"^org_[a-z0-9]+$").expect("org_id regex");
        if !re.is_match(cleaned) {
            return Err(anyhow!("org_id must match org_<alnum>"));
        }
        Ok(cleaned.to_string())
    }

    fn summary(&self, rec: &AccountRecord) -> AccountSummary {
        let masked = if let Some(m) = self.masked_cache.get(&rec.id) {
            m.clone()
        } else if let Some(ref last4) = rec.key_last4 {
            if last4.chars().count() == 4 {
                format!("ibk_…{last4}")
            } else {
                "ibk_…****".to_string()
            }
        } else {
            "ibk_…****".to_string()
        };

        AccountSummary {
            id: rec.id.clone(),
            name: rec.name.clone(),
            masked_key: masked,
            org_id: rec.org_id.clone(),
            created_at: rec.created_at.clone(),
            last_used: rec.last_used.clone(),
            last_ok: rec.last_ok,
        }
    }

    pub fn list(&mut self) -> Result<Vec<AccountSummary>> {
        self.ensure_loaded()?;
        let data = self.data.as_ref().expect("loaded");
        Ok(data.accounts.iter().map(|a| self.summary(a)).collect())
    }

    pub fn get_active(&mut self) -> Result<Option<AccountSummary>> {
        self.ensure_loaded()?;
        let data = self.data.as_ref().expect("loaded");
        let Some(ref active_id) = data.active_id else {
            return Ok(None);
        };
        Ok(data
            .accounts
            .iter()
            .find(|a| &a.id == active_id)
            .map(|a| self.summary(a)))
    }

    pub fn add(
        &mut self,
        name: &str,
        api_key: &str,
        org_id: Option<&str>,
        set_active: bool,
        last_ok: Option<bool>,
    ) -> Result<AccountSummary> {
        let cleaned_name = Self::validate_name(name)?;
        let cleaned_key = Zeroizing::new(api_key.trim().to_string());
        if cleaned_key.is_empty() {
            return Err(anyhow!("API key cannot be empty"));
        }
        let cleaned_org = match org_id {
            Some(o) if !o.trim().is_empty() => Some(Self::validate_org_id(o)?),
            _ => None,
        };

        let key_enc = self.encrypt_key(&cleaned_key)?;
        let masked = mask_key(&cleaned_key);
        let chars: Vec<char> = cleaned_key.chars().collect();
        let last4: String = if chars.len() >= 4 {
            chars[chars.len() - 4..].iter().collect()
        } else {
            "****".to_string()
        };

        let mut data = self.ensure_loaded()?.clone();
        let lower = cleaned_name.to_lowercase();
        if data.accounts.iter().any(|a| a.name.to_lowercase() == lower) {
            return Err(anyhow!("Account name already exists: {cleaned_name}"));
        }

        let mut id_bytes = [0u8; 6];
        rand::thread_rng().fill_bytes(&mut id_bytes);
        let acc_id = format!(
            "acc_{}",
            id_bytes
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        );
        let now = utc_now_iso();

        let rec = AccountRecord {
            id: acc_id.clone(),
            name: cleaned_name,
            key_enc,
            key_last4: Some(last4),
            org_id: cleaned_org,
            created_at: now.clone(),
            last_used: last_ok.map(|_| now),
            last_ok,
            extra: BTreeMap::new(),
        };

        data.accounts.push(rec.clone());
        if set_active || data.active_id.is_none() {
            data.active_id = Some(acc_id.clone());
        }
        self.save_data(data)?;
        self.masked_cache.insert(acc_id, masked);
        Ok(self.summary(&rec))
    }

    pub fn rotate(
        &mut self,
        account_id: &str,
        new_key: &str,
        last_ok: Option<bool>,
    ) -> Result<AccountSummary> {
        let cleaned_key = Zeroizing::new(new_key.trim().to_string());
        if cleaned_key.is_empty() {
            return Err(anyhow!("New API key cannot be empty"));
        }
        let key_enc = self.encrypt_key(&cleaned_key)?;
        let masked = mask_key(&cleaned_key);
        let chars: Vec<char> = cleaned_key.chars().collect();
        let last4: String = if chars.len() >= 4 {
            chars[chars.len() - 4..].iter().collect()
        } else {
            "****".to_string()
        };

        let mut data = self.ensure_loaded()?.clone();
        let rec = data
            .accounts
            .iter_mut()
            .find(|a| a.id == account_id)
            .ok_or_else(|| anyhow!("Unknown account id: {account_id}"))?;
        rec.key_enc = key_enc;
        rec.key_last4 = Some(last4);
        if let Some(ok) = last_ok {
            rec.last_ok = Some(ok);
            rec.last_used = Some(utc_now_iso());
        }
        let cloned = rec.clone();
        self.save_data(data)?;
        self.masked_cache.insert(account_id.to_string(), masked);
        Ok(self.summary(&cloned))
    }

    pub fn remove(&mut self, account_id: &str) -> Result<Option<String>> {
        let mut data = self.ensure_loaded()?.clone();
        let before = data.accounts.len();
        data.accounts.retain(|a| a.id != account_id);
        if data.accounts.len() == before {
            return Err(anyhow!("Unknown account id: {account_id}"));
        }
        if data.active_id.as_deref() == Some(account_id) {
            data.active_id = data.accounts.first().map(|a| a.id.clone());
        }
        let new_active = data.active_id.clone();
        self.save_data(data)?;
        self.masked_cache.remove(account_id);
        Ok(new_active)
    }

    pub fn set_active(&mut self, account_id: &str) -> Result<AccountSummary> {
        let mut data = self.ensure_loaded()?.clone();
        let rec = data
            .accounts
            .iter()
            .find(|a| a.id == account_id)
            .cloned()
            .ok_or_else(|| anyhow!("Unknown account id: {account_id}"))?;
        if data.active_id.as_deref() != Some(account_id) {
            data.active_id = Some(account_id.to_string());
            self.save_data(data)?;
        }
        Ok(self.summary(&rec))
    }

    pub fn mark_status(&mut self, account_id: &str, ok: bool) -> Result<()> {
        let mut data = self.ensure_loaded()?.clone();
        let Some(rec) = data.accounts.iter_mut().find(|a| a.id == account_id) else {
            return Err(anyhow!("Unknown account id: {account_id}"));
        };
        rec.last_used = Some(utc_now_iso());
        rec.last_ok = Some(ok);
        self.save_data(data)
    }

    pub fn set_org_id(&mut self, account_id: &str, org_id: &str) -> Result<AccountSummary> {
        let cleaned = Self::validate_org_id(org_id)?;
        let mut data = self.ensure_loaded()?.clone();
        let rec = data
            .accounts
            .iter_mut()
            .find(|a| a.id == account_id)
            .ok_or_else(|| anyhow!("Unknown account id: {account_id}"))?;
        rec.org_id = Some(cleaned);
        let cloned = rec.clone();
        self.save_data(data)?;
        Ok(self.summary(&cloned))
    }

    pub fn get_key(&mut self, account_id: &str) -> Result<Zeroizing<String>> {
        self.ensure_loaded()?;
        let token = self
            .data
            .as_ref()
            .expect("loaded")
            .accounts
            .iter()
            .find(|a| a.id == account_id)
            .map(|a| a.key_enc.clone())
            .ok_or_else(|| anyhow!("Unknown account id: {account_id}"))?;
        let key = self.decrypt_key(&token)?;
        self.masked_cache
            .insert(account_id.to_string(), mask_key(&key));
        Ok(key)
    }

    /// Atomically add or replace multiple verified accounts in one vault write.
    pub fn upsert_batch(
        &mut self,
        items: &[(String, Zeroizing<String>, String)],
        replace: bool,
    ) -> Result<()> {
        if items.is_empty() {
            return Ok(());
        }
        let mut data = self.ensure_loaded()?.clone();
        let now = utc_now_iso();
        let mut new_masks: Vec<(String, String)> = Vec::with_capacity(items.len());

        for (name, key, org_id) in items {
            let cleaned_name = Self::validate_name(name)?;
            let cleaned_org = Self::validate_org_id(org_id)?;
            let cleaned_key = Zeroizing::new(key.trim().to_string());
            if cleaned_key.is_empty() {
                return Err(anyhow!("API key cannot be empty"));
            }
            let key_enc = self.encrypt_key(&cleaned_key)?;
            let masked = mask_key(&cleaned_key);
            let chars: Vec<char> = cleaned_key.chars().collect();
            let last4: String = if chars.len() >= 4 {
                chars[chars.len() - 4..].iter().collect()
            } else {
                "****".to_string()
            };

            let lower = cleaned_name.to_lowercase();
            let existing_idx = data.accounts.iter().position(|a| {
                a.name.to_lowercase() == lower || a.org_id.as_deref() == Some(cleaned_org.as_str())
            });

            if let Some(idx) = existing_idx {
                if !replace {
                    continue;
                }
                let rec = &mut data.accounts[idx];
                rec.name = cleaned_name;
                rec.key_enc = key_enc;
                rec.key_last4 = Some(last4);
                rec.org_id = Some(cleaned_org);
                rec.last_ok = Some(true);
                rec.last_used = Some(now.clone());
                new_masks.push((rec.id.clone(), masked));
            } else {
                let mut id_bytes = [0u8; 6];
                rand::thread_rng().fill_bytes(&mut id_bytes);
                let acc_id = format!(
                    "acc_{}",
                    id_bytes
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect::<String>()
                );
                let rec = AccountRecord {
                    id: acc_id.clone(),
                    name: cleaned_name,
                    key_enc,
                    key_last4: Some(last4),
                    org_id: Some(cleaned_org),
                    created_at: now.clone(),
                    last_used: Some(now.clone()),
                    last_ok: Some(true),
                    extra: BTreeMap::new(),
                };
                data.accounts.push(rec);
                if data.active_id.is_none() {
                    data.active_id = Some(acc_id.clone());
                }
                new_masks.push((acc_id, masked));
            }
        }

        self.save_data(data)?;
        for (id, m) in new_masks {
            self.masked_cache.insert(id, m);
        }
        Ok(())
    }
}
