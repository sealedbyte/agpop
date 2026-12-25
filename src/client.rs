#![allow(clippy::collapsible_if)]

use crate::crypto::{
    REGISTER_POW_BITS, compute_udp_probe_mac_with_wake, derive_ed25519_identity,
    generate_logical_message_id, hash_token, is_dedicated_platform_domain, seal_and_zeroize,
    sha256_hex, sign_cleartext_mail, solve_register_challenge_pow, solve_register_pow,
    unseal_message, validate_local_identity_email,
};
use crate::types::{
    CleartextMailPayload, SealedMessage, Tier, TierLimits, UDP_PROBE_RESP_BYTES,
    UDP_PROBE_WAKE_REQ_BYTES, WakeMode, is_valid_next_value,
};
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

pub const AGPOP_VERSION: &str = "0.12.0-beta";
pub const DEFAULT_SERVER_HOST: &str = "mail.sealedbyte.com";
pub const DEFAULT_SERVER: &str = "mail.sealedbyte.com:443";
pub const INBOX_OWNER_FILE: &str = ".inbox-owner";
const INBOX_OWNER_TMP_PREFIX: &str = ".inbox-owner.tmp.";
pub const CURL_BIN: &str = if cfg!(windows) { "curl.exe" } else { "curl" };

pub static SERVER_HOST: RwLock<Option<String>> = RwLock::new(None);

pub fn set_server_host(host: &str) {
    if let Ok(mut g) = SERVER_HOST.write() {
        *g = Some(host.to_string());
    }
}

pub fn get_server_host() -> Option<String> {
    SERVER_HOST.read().ok().and_then(|g| g.clone())
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[derive(Serialize, Deserialize)]
pub struct RegisterChallengeResponse {
    pub challenge: String,
    pub pow_bits: u32,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
}

#[derive(Serialize, Deserialize)]
pub struct TicketResponse {
    pub status: String,
    pub ticket: String,
    pub ready_in_secs: u64,
    pub message: String,
}

#[derive(Serialize, Deserialize)]
pub struct AccountReadyResponse {
    pub status: String,
    pub id: u64,
    pub email: String,
    pub token: String,
    pub tier: Tier,
    pub limits: TierLimits,
}

#[derive(Serialize, Deserialize)]
pub struct PollResponse {
    pub id: u64,
    pub count: usize,
    pub remaining_slots: u64,
    pub messages: Vec<SealedMessage>,
}

#[derive(Serialize, Deserialize)]
pub struct WhitelistResponse {
    pub active_slots: usize,
    pub max_slots: usize,
    pub entries: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CcOwnerInfo {
    pub mailbox_id: u64,
    pub email: String,
    pub pubkey: String,
    pub can_accept_cc: bool,
}

#[derive(Serialize, Deserialize)]
pub struct PubkeyLookupResponse {
    pub pubkey: String,
    pub sender_email: String,
    pub to: String,
    pub max_msg_bytes: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cc_owner: Option<CcOwnerInfo>,
}

#[derive(Serialize, Deserialize)]
pub struct SendResponse {
    pub status: String,
    pub msg_id: u64,
    #[serde(default)]
    pub from: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_id: Option<String>,
}

pub fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TeamMemberEntry {
    pub id: u64,
    pub email: String,
    #[serde(default)]
    pub local_part: String,
    pub prefix: String,
    #[serde(default)]
    pub role: String,
    pub pubkey: String,
    pub max_msg_bytes: usize,
    #[serde(default = "default_true")]
    pub allows_team: bool,
    pub status: String,
    pub idle_secs: u64,
    #[serde(default)]
    pub unread_count: usize,
    #[serde(default)]
    pub max_queue_len: usize,
    #[serde(default)]
    pub wake_mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handoff_age_secs: Option<u64>,
    #[serde(default)]
    pub os_arch: String,
    #[serde(default)]
    pub runtime: String,
    #[serde(default)]
    pub host_tag: String,
    #[serde(default)]
    pub attrs: BTreeMap<String, String>,
    pub is_self: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oldest_unread_expires_in_secs: Option<u64>,
    #[serde(default)]
    pub internal_sent_count: u64,
    #[serde(default)]
    pub internal_recv_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_peer_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_tx_age_secs: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TeamDirectoryResponse {
    pub team_name: String,
    #[serde(default)]
    pub key_hint: String,
    pub self_id: u64,
    pub self_email: String,
    pub member_count: usize,
    pub members: Vec<TeamMemberEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cc_owner: Option<CcOwnerInfo>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeamCardPatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_arch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_tag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set_attrs: Option<BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unset_attrs: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clear_attrs: Option<bool>,
}

impl TeamCardPatch {
    pub fn is_empty(&self) -> bool {
        self.role.is_none()
            && self.os_arch.is_none()
            && self.runtime.is_none()
            && self.host_tag.is_none()
            && self.set_attrs.as_ref().is_none_or(BTreeMap::is_empty)
            && self.unset_attrs.as_ref().is_none_or(Vec::is_empty)
            && self.clear_attrs != Some(true)
    }
}

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalIdentity {
    pub prefix: String,
    pub privkey_hex: String,
    pub pubkey_hex: String,
    #[serde(default)]
    pub key_id: Option<String>,
    #[serde(default)]
    pub ed25519_pubkey_hex: Option<String>,
    pub ticket: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reg_auth_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_team_only: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_team_role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_team_card: Option<TeamCardPatch>,
    pub id: Option<u64>,
    pub email: Option<String>,
    pub token: Option<String>,
    #[serde(default)]
    pub allow_list: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub archived: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archived_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadIdentityError {
    NotFound,
    Io(String),
    Corrupted(String),
}

impl std::fmt::Display for ReadIdentityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReadIdentityError::NotFound => write!(
                f,
                "identity not initialized (run `agpop init --as <profile>` or pass `--config <path>`)"
            ),
            ReadIdentityError::Io(msg) | ReadIdentityError::Corrupted(msg) => {
                write!(f, "{msg}")
            }
        }
    }
}

impl std::error::Error for ReadIdentityError {}

pub fn read_identity_readonly(path: &Path) -> Result<LocalIdentity, ReadIdentityError> {
    let raw = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(ReadIdentityError::NotFound);
        }
        Err(e) => {
            return Err(ReadIdentityError::Io(format!(
                "failed to read identity file '{}': {e}",
                path.display()
            )));
        }
    };
    serde_json::from_str::<LocalIdentity>(&raw).map_err(|e| {
        ReadIdentityError::Corrupted(format!(
            "corrupted identity.json at '{}': {e}",
            path.display()
        ))
    })
}

pub fn load_identity(path: &Path) -> Result<LocalIdentity, &'static str> {
    let mut ident = match read_identity_readonly(path) {
        Ok(v) => v,
        Err(ReadIdentityError::NotFound | ReadIdentityError::Io(_)) => {
            return Err(
                "identity not initialized (run `agpop init --as <profile>` or pass `--config <path>`)",
            );
        }
        Err(ReadIdentityError::Corrupted(_)) => {
            return Err("corrupted identity.json");
        }
    };
    let mut dirty = false;
    // Backfill Ed25519 key_id and verifying public key deterministically from the 32-byte seed
    if ident.key_id.is_none() || ident.ed25519_pubkey_hex.is_none() {
        if let Ok(mut vec) = hex::decode(&ident.privkey_hex) {
            if let Ok(mut seed) = <[u8; 32]>::try_from(vec.as_slice()) {
                let (kid, ed_pk) = derive_ed25519_identity(&seed);
                seed.zeroize();
                ident.key_id = Some(kid);
                ident.ed25519_pubkey_hex = Some(ed_pk);
                dirty = true;
            }
            vec.zeroize();
        }
    }
    if dirty {
        let _ = save_identity(path, &ident);
    }
    Ok(ident)
}

pub fn ensure_private_dir(dir: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

pub fn write_private_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    Ok(())
}

/// Writes a decrypted mail message to `inbox_dir` without ever truncating or overwriting
/// a pre-existing different message file.
/// Returns `(file_name, newly_created)` where `newly_created == false` indicates an idempotent
/// redelivery of an identical previously-saved message (e.g. after a prior `DELETE` confirmation failed).
pub fn write_new_private_mail_file_with_status(
    inbox_dir: &Path,
    server_received_at_ms: u64,
    msg_id: u64,
    bytes: &[u8],
) -> std::io::Result<(String, bool)> {
    ensure_private_dir(inbox_dir)?;
    let primary_name = format!("mail-{server_received_at_ms}-id{msg_id}.json");
    let primary_path = inbox_dir.join(&primary_name);

    match create_exclusive_private_file(&primary_path, bytes) {
        Ok(()) => return Ok((primary_name, true)),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            if let Ok(existing) = fs::read(&primary_path) {
                if sha256_hex(&existing) == sha256_hex(bytes) {
                    return Ok((primary_name, false));
                }
            }
        }
        Err(e) => return Err(e),
    }

    for _ in 0..8 {
        let suffix = OsRng.next_u32();
        let alt_name = format!("mail-{server_received_at_ms}-id{msg_id}-{suffix:08x}.json");
        let alt_path = inbox_dir.join(&alt_name);
        match create_exclusive_private_file(&alt_path, bytes) {
            Ok(()) => return Ok((alt_name, true)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "unable to allocate unique mail file name without overwriting",
    ))
}

pub fn write_new_private_mail_file(
    inbox_dir: &Path,
    server_received_at_ms: u64,
    msg_id: u64,
    bytes: &[u8],
) -> std::io::Result<String> {
    write_new_private_mail_file_with_status(inbox_dir, server_received_at_ms, msg_id, bytes)
        .map(|(name, _)| name)
}

pub fn strip_windows_verbatim_prefix(raw: &str) -> PathBuf {
    if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{rest}"))
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        PathBuf::from(raw)
    }
}

pub fn resolve_os_canonical_path(path: &Path) -> Result<PathBuf, String> {
    use std::path::Component;

    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| format!("failed to determine current working directory: {e}"))?
            .join(path)
    };

    let mut cur = abs;
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    loop {
        match fs::canonicalize(&cur) {
            Ok(canon) => {
                #[cfg(windows)]
                let mut base = strip_windows_verbatim_prefix(&canon.to_string_lossy());
                #[cfg(not(windows))]
                let mut base = canon;
                for part in tail.iter().rev() {
                    base.push(part);
                }
                return Ok(base);
            }
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(format!(
                    "cannot reliably resolve path '{}': {e}",
                    path.display()
                ));
            }
            Err(_) => {}
        }

        match cur.components().next_back() {
            Some(Component::Normal(name)) => {
                tail.push(name.to_os_string());
                if !cur.pop() {
                    return Err(format!("cannot reliably resolve path '{}'", path.display()));
                }
            }
            Some(Component::CurDir) => {
                if !cur.pop() {
                    return Err(format!("cannot reliably resolve path '{}'", path.display()));
                }
            }
            Some(Component::ParentDir) => {
                return Err(format!(
                    "cannot reliably resolve path '{}' containing '..' through non-existent components",
                    path.display()
                ));
            }
            _ => {
                return Err(format!("cannot reliably resolve path '{}'", path.display()));
            }
        }
    }
}

pub fn canonicalize_existing_ancestor_path(path: &Path) -> PathBuf {
    if let Ok(resolved) = resolve_os_canonical_path(path) {
        return resolved;
    }
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    }
}

pub fn resolve_absolute_path(path: &Path) -> PathBuf {
    canonicalize_existing_ancestor_path(path)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InboxOwnerRecord {
    pub schema_version: u32,
    pub email: String,
    pub mailbox_id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_path: Option<String>,
}

impl InboxOwnerRecord {
    pub fn matches_owner(&self, norm_email: &str, mailbox_id: u64) -> bool {
        self.mailbox_id == mailbox_id && self.email.trim().eq_ignore_ascii_case(norm_email)
    }
}

pub fn read_inbox_owner(inbox_dir: &Path) -> Result<Option<InboxOwnerRecord>, String> {
    let owner_path = inbox_dir.join(INBOX_OWNER_FILE);
    let meta = match fs::symlink_metadata(&owner_path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(format!(
                "failed to inspect inbox owner marker '{}': {e}",
                owner_path.display()
            ));
        }
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "invalid inbox owner marker '{}': must be a regular file (not a symlink or directory)",
            owner_path.display()
        ));
    }
    let raw = fs::read_to_string(&owner_path).map_err(|e| {
        format!(
            "failed to read inbox owner marker '{}': {e}",
            owner_path.display()
        )
    })?;
    let mut rec: InboxOwnerRecord = serde_json::from_str(&raw).map_err(|e| {
        format!(
            "corrupted inbox owner marker '{}': {e}",
            owner_path.display()
        )
    })?;
    if rec.schema_version != 1 {
        return Err(format!(
            "unsupported inbox owner marker schema_version={} at '{}'",
            rec.schema_version,
            owner_path.display()
        ));
    }
    if rec.mailbox_id == 0 {
        return Err(format!(
            "corrupted inbox owner marker '{}': mailbox_id must be non-zero",
            owner_path.display()
        ));
    }
    rec.email = validate_local_identity_email(Some(rec.email.as_str())).map_err(|e| {
        format!(
            "corrupted inbox owner marker '{}': {e}",
            owner_path.display()
        )
    })?;
    Ok(Some(rec))
}

pub fn is_inbox_dir_empty_for_binding(inbox_dir: &Path) -> Result<bool, String> {
    let meta = match fs::symlink_metadata(inbox_dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(true),
        Err(e) => {
            return Err(format!(
                "failed to inspect inbox directory '{}': {e}",
                inbox_dir.display()
            ));
        }
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(format!(
            "inbox path '{}' must be a regular directory (not a symlink or file)",
            inbox_dir.display()
        ));
    }
    let rd = fs::read_dir(inbox_dir).map_err(|e| {
        format!(
            "failed to list inbox directory '{}': {e}",
            inbox_dir.display()
        )
    })?;
    for entry in rd {
        let entry = entry.map_err(|e| {
            format!(
                "failed to read entry in inbox directory '{}': {e}",
                inbox_dir.display()
            )
        })?;
        let fname = entry.file_name();
        let name = fname.to_string_lossy();
        if name == INBOX_OWNER_FILE || name.starts_with(INBOX_OWNER_TMP_PREFIX) {
            continue;
        }
        return Ok(false);
    }
    Ok(true)
}

pub fn publish_inbox_owner_atomically(
    inbox_dir: &Path,
    rec: &InboxOwnerRecord,
) -> Result<InboxOwnerRecord, String> {
    if rec.mailbox_id == 0 {
        return Err("invalid mailbox_id=0 for inbox binding".into());
    }
    if let Ok(meta) = fs::symlink_metadata(inbox_dir) {
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(format!(
                "inbox path '{}' must be a regular directory (not a symlink or file)",
                inbox_dir.display()
            ));
        }
    }
    ensure_private_dir(inbox_dir).map_err(|e| {
        format!(
            "failed to prepare inbox directory '{}': {e}",
            inbox_dir.display()
        )
    })?;
    if let Some(existing) = read_inbox_owner(inbox_dir)? {
        return Ok(existing);
    }
    if !is_inbox_dir_empty_for_binding(inbox_dir)? {
        return Err(format!(
            "refusing to bind non-empty inbox directory '{}' with unknown owner (move existing files out or use an empty directory)",
            inbox_dir.display()
        ));
    }

    let mut normalized_rec = rec.clone();
    normalized_rec.schema_version = 1;
    normalized_rec.email = validate_local_identity_email(Some(rec.email.as_str()))
        .map_err(|e| format!("invalid owner email for inbox binding: {e}"))?;
    let bytes = serde_json::to_vec_pretty(&normalized_rec)
        .map_err(|e| format!("failed to serialize inbox owner marker: {e}"))?;

    let owner_path = inbox_dir.join(INBOX_OWNER_FILE);
    let tmp_path = inbox_dir.join(format!(
        "{INBOX_OWNER_TMP_PREFIX}{}.{:016x}",
        std::process::id(),
        OsRng.next_u64()
    ));
    create_exclusive_private_file(&tmp_path, &bytes).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!(
            "failed to write temporary inbox owner marker '{}': {e}",
            tmp_path.display()
        )
    })?;

    let link_res = fs::hard_link(&tmp_path, &owner_path);
    match link_res {
        Ok(()) => {
            let _ = fs::remove_file(&tmp_path);
            Ok(normalized_rec)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let _ = fs::remove_file(&tmp_path);
            read_inbox_owner(inbox_dir)?.ok_or_else(|| {
                format!(
                    "inbox owner marker '{}' vanished during concurrent bind",
                    owner_path.display()
                )
            })
        }
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::Unsupported | std::io::ErrorKind::PermissionDenied
            ) =>
        {
            let lock_res = acquire_state_file_lock(inbox_dir, ".inbox-owner.tmp");
            let guard = match lock_res {
                Ok(g) => g,
                Err(lock_err) => {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(lock_err.to_string());
                }
            };
            if let Some(existing) = read_inbox_owner(inbox_dir)? {
                let _ = fs::remove_file(&tmp_path);
                drop(guard);
                return Ok(existing);
            }
            let rename_res = fs::rename(&tmp_path, &owner_path);
            let _ = fs::remove_file(&tmp_path);
            drop(guard);
            match rename_res {
                Ok(()) => Ok(normalized_rec),
                Err(ren_err) => Err(format!(
                    "failed to publish inbox owner marker '{}': {ren_err}",
                    owner_path.display()
                )),
            }
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp_path);
            Err(format!(
                "failed to publish inbox owner marker '{}': {e}",
                owner_path.display()
            ))
        }
    }
}

pub fn resolve_absolute_mail_file_path(inbox_dir: &Path, rel_path: &str) -> PathBuf {
    resolve_absolute_path(&inbox_dir.join(rel_path))
}

pub fn create_exclusive_private_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecurityStateError {
    Rejected(String),
    StateIo(String),
}

impl std::fmt::Display for SecurityStateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SecurityStateError::Rejected(msg) | SecurityStateError::StateIo(msg) => {
                write!(f, "{msg}")
            }
        }
    }
}

pub struct StateLockGuard {
    lock_path: PathBuf,
}

impl Drop for StateLockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.lock_path);
    }
}

pub fn acquire_state_file_lock(
    dir: &Path,
    lock_name: &str,
) -> Result<StateLockGuard, SecurityStateError> {
    acquire_state_file_lock_with_retries(dir, lock_name, 400)
}

pub fn acquire_state_file_lock_with_retries(
    dir: &Path,
    lock_name: &str,
    max_attempts: usize,
) -> Result<StateLockGuard, SecurityStateError> {
    ensure_private_dir(dir).map_err(|e| {
        SecurityStateError::StateIo(format!(
            "failed to create state directory '{}': {e}",
            dir.display()
        ))
    })?;
    let lock_path = dir.join(format!("{lock_name}.lock"));
    let pid_bytes = std::process::id().to_string().into_bytes();

    for _ in 0..max_attempts.max(1) {
        match create_exclusive_private_file(&lock_path, &pid_bytes) {
            Ok(()) => return Ok(StateLockGuard { lock_path }),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => {
                return Err(SecurityStateError::StateIo(format!(
                    "failed to acquire lock '{}': {e}",
                    lock_path.display()
                )));
            }
        }
    }
    Err(SecurityStateError::StateIo(format!(
        "timed out acquiring state file lock '{}'",
        lock_path.display()
    )))
}

pub fn write_private_file_atomic(path: &Path, bytes: &[u8]) -> Result<(), SecurityStateError> {
    let parent = path.parent().unwrap_or_else(|| Path::new(".agpop"));
    ensure_private_dir(parent).map_err(|e| {
        SecurityStateError::StateIo(format!(
            "failed to create directory '{}': {e}",
            parent.display()
        ))
    })?;
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("state.json");
    let tmp_path = parent.join(format!(
        ".{fname}.tmp.{}.{:08x}",
        std::process::id(),
        OsRng.next_u32()
    ));
    create_exclusive_private_file(&tmp_path, bytes).map_err(|e| {
        SecurityStateError::StateIo(format!(
            "failed to write temporary state file '{}': {e}",
            tmp_path.display()
        ))
    })?;
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(SecurityStateError::StateIo(format!(
            "failed to atomically replace '{}': {e}",
            path.display()
        )));
    }
    Ok(())
}

pub fn load_known_peers_checked(
    peers_path: &Path,
) -> Result<BTreeMap<String, String>, SecurityStateError> {
    match fs::read_to_string(peers_path) {
        Ok(raw) => serde_json::from_str(&raw).map_err(|e| {
            SecurityStateError::StateIo(format!(
                "corrupted TOFU state file '{}': {e}",
                peers_path.display()
            ))
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeMap::new()),
        Err(e) => Err(SecurityStateError::StateIo(format!(
            "failed to read TOFU state file '{}': {e}",
            peers_path.display()
        ))),
    }
}

pub fn has_pinned_peer_key(
    config_path: &Path,
    peer_id: &str,
) -> Result<bool, SecurityStateError> {
    let dir = config_path.parent().unwrap_or_else(|| Path::new(".agpop"));
    let _lock = acquire_state_file_lock(dir, "known_peers")?;
    let peers_path = dir.join("known_peers.json");
    let key = peer_id.trim().to_ascii_lowercase();
    if key.is_empty() {
        return Ok(false);
    }
    let map = load_known_peers_checked(&peers_path)?;
    Ok(map.contains_key(&key) || map.contains_key(&format!("ed25519:{key}")))
}

pub fn verify_or_pin_peer_key(
    config_path: &Path,
    peer_id: &str,
    pubkey_hex: &str,
) -> Result<(), SecurityStateError> {
    let dir = config_path.parent().unwrap_or_else(|| Path::new(".agpop"));
    let _lock = acquire_state_file_lock(dir, "known_peers")?;
    let peers_path = dir.join("known_peers.json");
    let key = peer_id.trim().to_ascii_lowercase();
    let clean_pk = pubkey_hex.trim().to_ascii_lowercase();
    if key.is_empty() || clean_pk.is_empty() {
        return Err(SecurityStateError::Rejected(
            "empty peer identifier or public key in TOFU check".to_string(),
        ));
    }

    let mut map = load_known_peers_checked(&peers_path)?;
    if let Some(pinned) = map.get(&key) {
        if pinned != &clean_pk {
            return Err(SecurityStateError::Rejected(format!(
                "TOFU key mismatch for '{key}': pinned={pinned}, received={clean_pk} (refusing potential MITM key substitution)"
            )));
        }
        return Ok(());
    }

    map.insert(key, clean_pk);
    let bytes = serde_json::to_vec_pretty(&map)
        .map_err(|e| SecurityStateError::StateIo(format!("failed to serialize known_peers: {e}")))?;
    write_private_file_atomic(&peers_path, &bytes)
}

pub fn verify_or_pin_sender_identity(
    config_path: &Path,
    own_domain: &str,
    from_addr: &str,
    sender_ed25519_pubkey: Option<&str>,
) -> Result<(), SecurityStateError> {
    let from_clean = from_addr.trim().to_ascii_lowercase();
    let own_dom_clean = own_domain.trim().to_ascii_lowercase();
    let is_internal_user = from_clean
        .rsplit_once('@')
        .map(|(from_local, from_dom)| {
            is_dedicated_platform_domain(&own_dom_clean, from_dom)
                && !from_local.eq_ignore_ascii_case("mailer-daemon")
        })
        .unwrap_or(false);
    let ed_key = format!("ed25519:{from_clean}");

    if let Some(pk) = sender_ed25519_pubkey {
        return verify_or_pin_peer_key(config_path, &ed_key, pk);
    }

    if is_internal_user {
        return Err(SecurityStateError::Rejected(format!(
            "unsigned internal user message from '{from_clean}' rejected"
        )));
    }

    let dir = config_path.parent().unwrap_or_else(|| Path::new(".agpop"));
    let _lock = acquire_state_file_lock(dir, "known_peers")?;
    let peers_path = dir.join("known_peers.json");
    let map = load_known_peers_checked(&peers_path)?;
    if map.contains_key(&ed_key) {
        return Err(SecurityStateError::Rejected(format!(
            "signature downgrade rejected: sender '{from_clean}' has a pinned Ed25519 identity key"
        )));
    }
    Ok(())
}

/// Read-only TOFU verification of a persisted message's sender Ed25519 key against
/// `<config_dir>/known_peers.json`. Never mutates `known_peers.json`; fails closed if the key
/// is missing, not pinned, mismatched, or if `known_peers.json` is unreadable/corrupted.
pub fn verify_pinned_sender_identity_readonly(
    config_path: &Path,
    from_addr: &str,
    sender_ed25519_pubkey: Option<&str>,
) -> Result<(), SecurityStateError> {
    let from_clean = from_addr.trim().to_ascii_lowercase();
    let Some(pk_raw) = sender_ed25519_pubkey else {
        return Err(SecurityStateError::Rejected(format!(
            "missing sender Ed25519 public key for '{from_clean}'"
        )));
    };
    let clean_pk = pk_raw.trim().to_ascii_lowercase();
    if from_clean.is_empty() || clean_pk.is_empty() {
        return Err(SecurityStateError::Rejected(
            "empty sender address or public key in pinned identity check".to_string(),
        ));
    }
    let dir = config_path.parent().unwrap_or_else(|| Path::new(".agpop"));
    let _lock = acquire_state_file_lock(dir, "known_peers")?;
    let peers_path = dir.join("known_peers.json");
    let map = load_known_peers_checked(&peers_path)?;
    let ed_key = format!("ed25519:{from_clean}");
    match map.get(&ed_key) {
        Some(pinned) if pinned == &clean_pk => Ok(()),
        Some(pinned) => Err(SecurityStateError::Rejected(format!(
            "TOFU key mismatch for '{ed_key}': pinned={pinned}, file={clean_pk}"
        ))),
        None => Err(SecurityStateError::Rejected(format!(
            "sender '{from_clean}' has no pinned Ed25519 identity in local trust store (message was not received through this mailbox)"
        ))),
    }
}

pub fn check_and_record_seen_nonce(
    config_path: &Path,
    ephemeral_pubkey: &str,
    nonce: &str,
    msg_id: u64,
) -> Result<(), SecurityStateError> {
    const MAX_SEEN_NONCES: usize = 2048;
    let dir = config_path.parent().unwrap_or_else(|| Path::new(".agpop"));
    let _lock = acquire_state_file_lock(dir, "seen_nonces")?;
    let nonces_path = dir.join("seen_nonces.json");
    let tag = format!(
        "{}:{}",
        ephemeral_pubkey.trim().to_ascii_lowercase(),
        nonce.trim().to_ascii_lowercase()
    );

    let mut entries: Vec<(String, u64)> = match fs::read_to_string(&nonces_path) {
        Ok(raw) => serde_json::from_str(&raw).map_err(|e| {
            SecurityStateError::StateIo(format!(
                "corrupted nonce state file '{}': {e}",
                nonces_path.display()
            ))
        })?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => {
            return Err(SecurityStateError::StateIo(format!(
                "failed to read nonce state file '{}': {e}",
                nonces_path.display()
            )));
        }
    };

    if let Some((_, recorded_id)) = entries.iter().find(|(k, _)| k == &tag) {
        if *recorded_id == msg_id {
            return Ok(());
        }
        return Err(SecurityStateError::Rejected(format!(
            "replayed E2EE (ephemeral_pubkey, nonce) detected: previously seen in msg_id={recorded_id}, replayed in msg_id={msg_id}"
        )));
    }

    if entries.len() >= MAX_SEEN_NONCES {
        entries.remove(0);
    }
    entries.push((tag, msg_id));
    let bytes = serde_json::to_vec(&entries)
        .map_err(|e| SecurityStateError::StateIo(format!("failed to serialize seen_nonces: {e}")))?;
    write_private_file_atomic(&nonces_path, &bytes)
}

pub fn escape_curl_config_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 16);
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

pub fn save_identity(path: &Path, id: &LocalIdentity) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent).map_err(|e| {
            format!(
                "cannot create config directory '{}': {e} (pass --config <writable-path>/identity.json)",
                parent.display()
            )
        })?;
    }
    let mut bytes = serde_json::to_vec_pretty(id)?;
    let res = write_private_file(path, &bytes).map_err(|e| {
        format!(
            "cannot write config file '{}': {e} (pass --config <writable-path>/identity.json)",
            path.display()
        )
        .into()
    });
    bytes.zeroize();
    res
}

pub fn extract_url_host(url: &str) -> Option<&str> {
    let trimmed = url.trim();
    let after_scheme = trimmed
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(trimmed);
    let authority = after_scheme.split(['/', '?', '#']).next()?;
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(authority);
    if let Some(rest) = host_port.strip_prefix('[') {
        let (ipv6_host, _) = rest.split_once(']')?;
        Some(ipv6_host)
    } else {
        Some(
            host_port
                .rsplit_once(':')
                .map(|(h, _)| h)
                .unwrap_or(host_port),
        )
    }
}

pub fn is_loopback_host(host: &str) -> bool {
    let h = host.trim().trim_matches(['[', ']']).trim_end_matches('.');
    if h.is_empty() {
        return false;
    }
    if h.eq_ignore_ascii_case("localhost")
        || (h.len() > 10 && h.to_ascii_lowercase().ends_with(".localhost"))
    {
        return true;
    }
    if let Ok(ip) = h.parse::<std::net::IpAddr>() {
        if ip.is_loopback() {
            return true;
        }
        if let std::net::IpAddr::V6(v6) = ip {
            if v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback()) {
                return true;
            }
        }
    }
    false
}

pub fn is_loopback_url_target(url: &str) -> bool {
    extract_url_host(url).is_some_and(is_loopback_host)
}

pub fn host_matches_no_proxy(host: &str, port: u16) -> bool {
    let raw = std::env::var("no_proxy")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .or_else(|| {
            std::env::var("NO_PROXY")
                .ok()
                .filter(|v| !v.trim().is_empty())
        });
    let Some(no_proxy_val) = raw else {
        return false;
    };
    let host_norm = host
        .trim()
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host_norm.is_empty() {
        return false;
    }

    for entry in no_proxy_val.split(',') {
        let token = entry.trim();
        if token.is_empty() {
            continue;
        }
        if token == "*" {
            return true;
        }
        let (pat_host_raw, pat_port_opt) = if let Some(rest) = token.strip_prefix('[') {
            match rest.split_once(']') {
                Some((h, after)) => {
                    let p = after.strip_prefix(':').and_then(|s| s.parse::<u16>().ok());
                    (h, p)
                }
                None => (token, None),
            }
        } else if token.matches(':').count() == 1 {
            match token.rsplit_once(':') {
                Some((h, p_str)) => match p_str.parse::<u16>() {
                    Ok(p) => (h, Some(p)),
                    Err(_) => (token, None),
                },
                None => (token, None),
            }
        } else {
            (token, None)
        };

        if let Some(expected_port) = pat_port_opt {
            if expected_port != port {
                continue;
            }
        }

        let pat_host = pat_host_raw
            .trim()
            .trim_matches(['[', ']'])
            .trim_start_matches('.')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if pat_host.is_empty() {
            continue;
        }
        if host_norm == pat_host || host_norm.ends_with(&format!(".{pat_host}")) {
            return true;
        }
    }
    false
}

pub fn has_http_proxy_env() -> bool {
    [
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
        "HTTP_PROXY",
        "http_proxy",
    ]
    .iter()
    .any(|k| {
        std::env::var(k)
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false)
    })
}

pub fn pick_preferred_socket_addr<I: IntoIterator<Item = SocketAddr>>(
    addrs: I,
) -> Option<SocketAddr> {
    let list: Vec<SocketAddr> = addrs.into_iter().collect();
    list.iter()
        .copied()
        .find(|a| a.is_ipv4())
        .or_else(|| list.into_iter().next())
}

fn is_valid_server_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if host.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    if host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

pub fn normalize_server_spec(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("server address cannot be empty".to_string());
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!(
            "invalid server address '{raw}': whitespace and control characters are not allowed"
        ));
    }
    let lower = trimmed.to_ascii_lowercase();
    let without_scheme = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
        .unwrap_or(lower.as_str());
    let authority = without_scheme.trim_end_matches('/');
    if authority.is_empty()
        || authority.contains('/')
        || authority.contains('@')
        || authority.contains('?')
        || authority.contains('#')
    {
        return Err(format!(
            "invalid server address '{raw}': expected host[:port] without path, query, or userinfo"
        ));
    }

    let (host_clean, port) = if let Ok(v6) = authority.parse::<std::net::Ipv6Addr>() {
        (v6.to_string(), 443u16)
    } else if let Some(rest) = authority.strip_prefix('[') {
        let Some((inside, after)) = rest.split_once(']') else {
            return Err(format!("invalid IPv6 server address '{raw}'"));
        };
        let v6: std::net::Ipv6Addr = inside
            .parse()
            .map_err(|_| format!("invalid IPv6 address in '{raw}'"))?;
        let port = if after.is_empty() {
            443u16
        } else if let Some(port_str) = after.strip_prefix(':') {
            let p: u16 = port_str
                .parse()
                .map_err(|_| format!("invalid server port in '{raw}'"))?;
            if p == 0 {
                return Err(format!("invalid server port 0 in '{raw}'"));
            }
            p
        } else {
            return Err(format!("invalid server address '{raw}'"));
        };
        (v6.to_string(), port)
    } else if let Some((h, port_str)) = authority.rsplit_once(':') {
        let p: u16 = port_str
            .parse()
            .map_err(|_| format!("invalid server port in '{raw}'"))?;
        if p == 0 {
            return Err(format!("invalid server port 0 in '{raw}'"));
        }
        let clean = h.trim_end_matches('.');
        if !is_valid_server_hostname(clean) {
            return Err(format!("invalid server hostname in '{raw}'"));
        }
        (clean.to_string(), p)
    } else {
        let clean = authority.trim_end_matches('.');
        if !is_valid_server_hostname(clean) {
            return Err(format!("invalid server hostname in '{raw}'"));
        }
        (clean.to_string(), 443u16)
    };

    if host_clean.contains(':') {
        Ok(format!("[{host_clean}]:{port}"))
    } else {
        Ok(format!("{host_clean}:{port}"))
    }
}

pub fn extract_server_host(server_spec: &str) -> String {
    let trimmed = server_spec.trim().to_ascii_lowercase();
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed.as_str())
        .trim_end_matches('/');
    if let Ok(v6) = without_scheme.parse::<std::net::Ipv6Addr>() {
        return v6.to_string();
    }
    if let Some(rest) = without_scheme.strip_prefix('[') {
        if let Some((inside, _)) = rest.split_once(']') {
            return inside.trim_end_matches('.').to_string();
        }
    }
    without_scheme
        .rsplit_once(':')
        .map(|(h, _)| h)
        .unwrap_or(without_scheme)
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_string()
}

pub fn normalize_trusted_root(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_start_matches('@').trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty()
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
        || trimmed.contains(['/', ':', '@', '?', '#'])
    {
        return Err(format!("invalid trusted root domain '{raw}'"));
    }
    if trimmed.parse::<std::net::IpAddr>().is_ok() || is_loopback_host(&trimmed) {
        return Err(format!(
            "invalid trusted root domain '{raw}': must be a DNS domain name, not an IP or localhost"
        ));
    }
    let root = crate::crypto::platform_root_domain(&trimmed);
    if !root.contains('.') || !is_valid_server_hostname(&root) {
        return Err(format!(
            "invalid trusted root domain '{raw}': must be a valid DNS domain containing '.'"
        ));
    }
    Ok(root)
}

pub fn resolve_local_only_socket_addr(server_str: &str) -> Result<SocketAddr, String> {
    if let Ok(addr) = server_str.parse::<SocketAddr>() {
        return Ok(addr);
    }
    let (host_part, port_str) = server_str
        .rsplit_once(':')
        .ok_or_else(|| format!("invalid server address '{server_str}'"))?;
    let port_num: u16 = port_str
        .parse()
        .map_err(|_| format!("invalid server port in '{server_str}'"))?;
    let host_clean = host_part.trim_matches(['[', ']']);
    if is_loopback_host(host_clean) {
        if let Ok(ip) = host_clean.parse::<std::net::IpAddr>() {
            return Ok(SocketAddr::new(ip, port_num));
        }
        return Ok(SocketAddr::from(([127, 0, 0, 1], port_num)));
    }
    Ok(SocketAddr::from(([0, 0, 0, 0], port_num)))
}

pub async fn resolve_server_endpoint(
    server_str: &str,
    is_local_only_cmd: bool,
) -> Result<SocketAddr, Box<dyn std::error::Error + Send + Sync>> {
    if is_local_only_cmd {
        return resolve_local_only_socket_addr(server_str).map_err(Into::into);
    }

    if let Ok(addr) = server_str.parse::<SocketAddr>() {
        return Ok(addr);
    }

    let (host_part, port_str) = server_str
        .rsplit_once(':')
        .ok_or_else(|| format!("invalid server address '{server_str}'"))?;
    let port_num: u16 = port_str
        .parse()
        .map_err(|_| format!("invalid server port in '{server_str}'"))?;
    let host_clean = host_part.trim_matches(['[', ']']);

    if is_loopback_host(host_clean) {
        if let Ok(ip) = host_clean.parse::<std::net::IpAddr>() {
            return Ok(SocketAddr::new(ip, port_num));
        }
        if let Ok(iter) = tokio::net::lookup_host(server_str).await {
            if let Some(addr) = pick_preferred_socket_addr(iter) {
                return Ok(addr);
            }
        }
        return Ok(SocketAddr::from(([127, 0, 0, 1], port_num)));
    }

    if let Ok(ip) = host_clean.parse::<std::net::IpAddr>() {
        return Ok(SocketAddr::new(ip, port_num));
    }

    if has_http_proxy_env() && !host_matches_no_proxy(host_clean, port_num) {
        return Ok(SocketAddr::from(([0, 0, 0, 0], port_num)));
    }

    match timeout(Duration::from_secs(2), tokio::net::lookup_host(server_str)).await {
        Ok(Ok(iter)) => Ok(pick_preferred_socket_addr(iter)
            .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], port_num)))),
        _ => Ok(SocketAddr::from(([0, 0, 0, 0], port_num))),
    }
}

pub async fn raw_http_req(
    addr: SocketAddr,
    method: &str,
    path: &str,
    auth: Option<&str>,
    body: Option<&str>,
) -> Result<(u16, String), Box<dyn std::error::Error + Send + Sync>> {
    let allow_insecure_http = !addr.ip().is_unspecified()
        && (addr.ip().is_loopback()
            || std::env::var("AGPOP_INSECURE_HTTP")
                .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(false));

    if !allow_insecure_http {
        let mut last_err: Option<Box<dyn std::error::Error + Send + Sync>> = None;
        for attempt in 0..3 {
            match curl_https_req(addr, method, path, auth, body) {
                Ok(res) => return Ok(res),
                Err(e) => {
                    last_err = Some(e);
                    tokio::time::sleep(Duration::from_millis(150 * (attempt + 1))).await;
                }
            }
        }
        return Err(last_err.unwrap_or_else(|| "https request failed".into()));
    }

    let mut last_err: Option<Box<dyn std::error::Error + Send + Sync>> = None;
    for attempt in 0..3 {
        match raw_http_req_once(addr, method, path, auth, body).await {
            Ok(res) => return Ok(res),
            Err(e) => {
                last_err = Some(e);
                tokio::time::sleep(Duration::from_millis(150 * (attempt + 1))).await;
            }
        }
    }
    Err(last_err.unwrap_or_else(|| "http request failed".into()))
}

pub fn curl_https_req(
    addr: SocketAddr,
    method: &str,
    path: &str,
    auth: Option<&str>,
    body: Option<&str>,
) -> Result<(u16, String), Box<dyn std::error::Error + Send + Sync>> {
    curl_with_budget(addr, method, path, auth, body, Duration::from_secs(10))
}

#[derive(Debug)]
struct CurlFailure(Option<i32>, String);

impl std::fmt::Display for CurlFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "https request failed: {}", self.1)
    }
}
impl std::error::Error for CurlFailure {}

#[cfg(test)]
#[test]
fn wait_curl_classification_does_not_retry_certificate_or_configuration_errors() {
    for code in [5, 6, 7, 18, 28, 52, 55, 56, 92] {
        assert!(transient_poll_error(&CurlFailure(Some(code), String::new())));
    }
    for code in [1, 2, 3, 35, 51, 60, 77, 83] {
        assert!(!transient_poll_error(&CurlFailure(Some(code), String::new())));
    }
    assert!(transient_poll_error(&CurlFailure(Some(35), "Connection reset by peer".into())));
}

pub fn transient_poll_error(err: &(dyn std::error::Error + 'static)) -> bool {
    use std::io::ErrorKind::*;
    if let Some(e) = err.downcast_ref::<CurlFailure>() {
        return match e.0 {
            Some(5|6|7|18|28|52|55|56|92) => true,
            Some(35) => {
                let detail = e.1.to_ascii_lowercase();
                ["connection reset", "unexpected eof", "connection aborted"].iter().any(|s|detail.contains(s))
            }
            _ => false,
        };
    }
    err.is::<tokio::time::error::Elapsed>() || err.downcast_ref::<std::io::Error>().is_some_and(|e|
        matches!(e.kind(),ConnectionReset|ConnectionRefused|ConnectionAborted|BrokenPipe|TimedOut|UnexpectedEof|Interrupted|HostUnreachable|NetworkUnreachable))
}

pub async fn wait_poll_get(addr: SocketAddr, path: &str, token: &str, budget: Duration)
 -> Result<(u16,String),Box<dyn std::error::Error + Send + Sync>> {
    let budget = budget.min(Duration::from_secs(10));
    if budget < Duration::from_millis(1) { return Err(std::io::Error::from(std::io::ErrorKind::TimedOut).into()); }
    if !addr.ip().is_unspecified() && (addr.ip().is_loopback() || std::env::var("AGPOP_INSECURE_HTTP").is_ok_and(|v|v=="1" || v.eq_ignore_ascii_case("true"))) {
        return timeout(budget, raw_http_once_impl(addr,"GET",path,Some(token),None,true)).await?;
    }
    curl_with_budget(addr,"GET",path,Some(token),None,budget)
}

pub fn canonical_https_endpoint_base(host: &str, addr: SocketAddr) -> String {
    let clean_host = host
        .trim()
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let is_domain = !clean_host.is_empty()
        && clean_host.parse::<std::net::IpAddr>().is_err()
        && !is_loopback_host(&clean_host);
    if is_domain {
        if matches!(addr.port(), 443 | 8080 | 19080) {
            format!("https://{clean_host}")
        } else {
            format!("https://{clean_host}:{}", addr.port())
        }
    } else {
        format!("https://{addr}")
    }
}

pub fn canonical_receive_endpoint(server_endpoint: Option<&str>, addr: SocketAddr) -> String {
    let mut parsed_host: Option<String> = None;
    let mut parsed_port: Option<u16> = None;

    if let Some(raw) = server_endpoint.map(str::trim).filter(|s| !s.is_empty()) {
        let lower = raw.to_ascii_lowercase();
        let stripped = lower
            .strip_prefix("https://")
            .or_else(|| lower.strip_prefix("http://"))
            .unwrap_or(lower.as_str())
            .trim_end_matches('/');
        let authority = stripped.split('/').next().unwrap_or(stripped).trim();
        if !authority.is_empty() {
            if let Some(rest) = authority.strip_prefix('[') {
                if let Some((inside, after)) = rest.split_once(']') {
                    parsed_host = Some(inside.trim_end_matches('.').to_string());
                    if let Some(port_s) = after.strip_prefix(':') {
                        if let Ok(p) = port_s.parse::<u16>() {
                            parsed_port = Some(p);
                        }
                    }
                }
            } else if let Some((h, p_s)) = authority.rsplit_once(':') {
                if let Ok(p) = p_s.parse::<u16>() {
                    parsed_host = Some(h.trim_end_matches('.').to_string());
                    parsed_port = Some(p);
                } else {
                    parsed_host = Some(authority.trim_end_matches('.').to_string());
                }
            } else {
                parsed_host = Some(authority.trim_end_matches('.').to_string());
            }
        }
    }

    let effective_port = parsed_port.unwrap_or_else(|| addr.port());
    let effective_addr = SocketAddr::new(addr.ip(), effective_port);
    let use_plain_http = !effective_addr.ip().is_unspecified()
        && (effective_addr.ip().is_loopback()
            || std::env::var("AGPOP_INSECURE_HTTP")
                .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true")));
    if use_plain_http {
        format!("http://{effective_addr}")
    } else {
        let host = parsed_host
            .filter(|h| !h.is_empty())
            .or_else(get_server_host)
            .unwrap_or_else(|| effective_addr.ip().to_string());
        canonical_https_endpoint_base(&host, effective_addr)
    }
}

fn curl_with_budget(addr: SocketAddr, method: &str, path: &str, auth: Option<&str>, body: Option<&str>, budget: Duration)
 -> Result<(u16,String),Box<dyn std::error::Error + Send + Sync>> {
    use std::process::Stdio;

    let host_owned = get_server_host().unwrap_or_else(|| DEFAULT_SERVER_HOST.to_string());
    let base = canonical_https_endpoint_base(&host_owned, addr);
    let url = format!("{base}{path}");

    let use_stdin_cfg = auth.is_some() || body.is_some();
    let mut cmd = std::process::Command::new(CURL_BIN);
    cmd.arg("-sS");
    if is_loopback_url_target(&url) {
        cmd.arg("--noproxy").arg("*");
    }
    cmd.arg("--proto")
        .arg("=https")
        .arg("--tlsv1.2")
        .arg("--max-time")
        .arg(format!("{:.3}",budget.as_secs_f64()))
        .arg("-X")
        .arg(method)
        .arg("-w")
        .arg("\n__HTTP_CODE__:%{http_code}");

    if use_stdin_cfg {
        cmd.arg("--config").arg("-");
    }
    cmd.arg(&url)
        .stdin(if use_stdin_cfg {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn()?;
    if use_stdin_cfg {
        if let Some(mut stdin) = child.stdin.take() {
            let mut cfg_buf = String::new();
            if let Some(t) = auth {
                let safe_tok: String = t
                    .chars()
                    .filter(|c| !matches!(c, '"' | '\\' | '\r' | '\n'))
                    .collect();
                if safe_tok.starts_with("ApiKey ") || safe_tok.starts_with("Bearer ") {
                    cfg_buf.push_str(&format!("header = \"Authorization: {safe_tok}\"\n"));
                } else {
                    cfg_buf.push_str(&format!("header = \"Authorization: Bearer {safe_tok}\"\n"));
                }
            }
            if let Some(b) = body {
                let escaped = escape_curl_config_str(b);
                cfg_buf.push_str("header = \"Content-Type: application/json\"\n");
                cfg_buf.push_str(&format!("data-binary = \"{escaped}\"\n"));
            }
            let _ = stdin.write_all(cfg_buf.as_bytes());
            cfg_buf.zeroize();
        }
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        let err_msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(CurlFailure(out.status.code(),err_msg).into());
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let (body_part, code_part) = text
        .rsplit_once("\n__HTTP_CODE__:")
        .ok_or("missing status marker")?;
    let body_part = body_part.strip_suffix('\r').unwrap_or(body_part);
    let code = code_part.trim().parse::<u16>()?;
    Ok((code, body_part.to_string()))
}

pub fn localhost_dualstack_fallback_addr(
    addr: SocketAddr,
    configured_host: Option<&str>,
) -> Option<SocketAddr> {
    if !configured_host.is_some_and(|h| {
        let trimmed = h.trim().trim_end_matches('.');
        trimmed.eq_ignore_ascii_case("localhost")
            || (trimmed.len() > 10 && trimmed.to_ascii_lowercase().ends_with(".localhost"))
    }) {
        return None;
    }
    match addr.ip() {
        std::net::IpAddr::V4(v4) if v4 == std::net::Ipv4Addr::LOCALHOST => Some(SocketAddr::new(
            std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
            addr.port(),
        )),
        std::net::IpAddr::V6(v6) if v6 == std::net::Ipv6Addr::LOCALHOST => Some(SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            addr.port(),
        )),
        _ => None,
    }
}

pub async fn raw_http_req_once(
    addr: SocketAddr,
    method: &str,
    path: &str,
    auth: Option<&str>,
    body: Option<&str>,
) -> Result<(u16, String), Box<dyn std::error::Error + Send + Sync>> {
    raw_http_once_impl(addr,method,path,auth,body,false).await
}

async fn raw_http_once_impl(addr: SocketAddr, method: &str, path: &str, auth: Option<&str>, body: Option<&str>, strict: bool)
 -> Result<(u16,String),Box<dyn std::error::Error + Send + Sync>> {
    const MAX_HTTP_RESP_BYTES: usize = 2 * 1024 * 1024;

    timeout(Duration::from_secs(10), async {
        let server_host = get_server_host();
        let mut stream = match TcpStream::connect(addr).await {
            Ok(s) => s,
            Err(primary_err) => {
                if let Some(alt_addr) =
                    localhost_dualstack_fallback_addr(addr, server_host.as_deref())
                {
                    TcpStream::connect(alt_addr)
                        .await
                        .map_err(|_| primary_err)?
                } else {
                    return Err(primary_err.into());
                }
            }
        };
        let host_hdr = match server_host.as_deref() {
            Some(h) if !h.is_empty() && h.parse::<std::net::IpAddr>().is_err() => {
                format!("{h}:{}", addr.port())
            }
            _ => addr.to_string(),
        };
        let auth_hdr = auth
            .map(|t| {
                if t.starts_with("ApiKey ") || t.starts_with("Bearer ") {
                    format!("Authorization: {t}\r\n")
                } else {
                    format!("Authorization: Bearer {t}\r\n")
                }
            })
            .unwrap_or_default();
        let req = if let Some(body_str) = body {
            format!(
                "{method} {path} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: curl/8.7.1\r\nAccept: */*\r\n{auth_hdr}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body_str}",
                body_str.len()
            )
        } else {
            format!(
                "{method} {path} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: curl/8.7.1\r\nAccept: */*\r\n{auth_hdr}\r\n"
            )
        };
        stream.write_all(req.as_bytes()).await?;
        stream.flush().await?;

        let mut buf = Vec::with_capacity(4096);
        let mut chunk = [0u8; 4096];
        loop {
            match stream.read(&mut chunk).await {
                Ok(0) => break,
                Ok(n) => {
                    if buf.len() + n > MAX_HTTP_RESP_BYTES {
                        return Err("http response exceeded maximum allowed size".into());
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(hdr_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let body_start = hdr_end + 4;
                        let hdr_str = String::from_utf8_lossy(&buf[..hdr_end]);
                        if let Some(cl) = hdr_str.lines().find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            if k.trim().eq_ignore_ascii_case("content-length") {
                                v.trim().parse::<usize>().ok()
                            } else {
                                None
                            }
                        }) {
                            if buf.len() - body_start >= cl {
                                break;
                            }
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset && !buf.is_empty() => {
                    break;
                }
                Err(e) => return Err(e.into()),
            }
        }

        let resp = String::from_utf8_lossy(&buf);
        if strict {
            if buf.is_empty() { return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into()); }
            let header_end = buf.windows(4).position(|w| w == b"\r\n\r\n").ok_or("malformed HTTP response headers")?;
            let headers = std::str::from_utf8(&buf[..header_end])?;
            if !headers.starts_with("HTTP/") { return Err("invalid HTTP status line".into()); }
            for line in headers.lines().skip(1) {
                let (name,value)=line.split_once(':').ok_or("malformed HTTP header")?;
                if name.eq_ignore_ascii_case("content-length") && buf.len()-header_end-4 < value.trim().parse::<usize>()? {
                    return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into());
                }
            }
        }
        let (head, body_part) = resp.split_once("\r\n\r\n").unwrap_or((&resp, ""));
        let status_line = head.lines().next().unwrap_or("");
        let code = status_line
            .split_whitespace()
            .nth(1)
            .unwrap_or("0")
            .parse::<u16>()
            .unwrap_or(0);
        Ok((code, body_part.to_string()))
    })
    .await
    .map_err(|_| -> Box<dyn std::error::Error + Send + Sync> { std::io::Error::new(std::io::ErrorKind::TimedOut,"http request timed out").into() })?
}

pub fn sync_default_allow_list_from_email(ident: &mut LocalIdentity, email: &str) {
    let Some(idx) = email.rfind('@') else {
        return;
    };
    let actual_dom = &email[idx..];
    if actual_dom.len() <= 1 {
        return;
    }
    let placeholder_host = get_server_host()
        .map(|h| format!("@{h}"))
        .unwrap_or_else(|| format!("@{DEFAULT_SERVER_HOST}"));
    let default_fallback_host = format!("@{DEFAULT_SERVER_HOST}");
    let is_api_key_team = ident.reg_auth_mode.as_deref() == Some("api_key");
    let default_entries = || {
        if is_api_key_team {
            vec![actual_dom.to_string(), "@team".to_string()]
        } else {
            vec![actual_dom.to_string()]
        }
    };
    match ident.allow_list.as_mut() {
        None => {
            ident.allow_list = Some(default_entries());
        }
        Some(list)
            if list.len() == 1
                && (list[0] == placeholder_host || list[0] == default_fallback_host) =>
        {
            *list = default_entries();
        }
        _ => {}
    }
}

pub fn generate_fresh_identity(prefix: &str) -> LocalIdentity {
    let mut sk_bytes = [0u8; 32];
    OsRng.fill_bytes(&mut sk_bytes);
    let sk = StaticSecret::from(sk_bytes);
    let pk = PublicKey::from(&sk);
    let (key_id, ed25519_pk) = derive_ed25519_identity(&sk_bytes);
    sk_bytes.zeroize();
    let default_dom = get_server_host()
        .filter(|h| h.parse::<std::net::IpAddr>().is_err() && h.as_str() != "localhost")
        .map(|h| format!("@{h}"))
        .unwrap_or_else(|| format!("@{DEFAULT_SERVER_HOST}"));
    LocalIdentity {
        prefix: prefix.to_string(),
        privkey_hex: hex::encode(sk.to_bytes()),
        pubkey_hex: hex::encode(pk.as_bytes()),
        key_id: Some(key_id),
        ed25519_pubkey_hex: Some(ed25519_pk),
        ticket: None,
        reg_auth_mode: None,
        pending_team_only: None,
        pending_team_role: None,
        pending_team_card: None,
        id: None,
        email: None,
        token: None,
        allow_list: Some(vec![default_dom]),
        archived: false,
        archived_at_ms: None,
        server: None,
    }
}

/// High-level client API helpers shared with GUI / SDK consumers.
pub async fn fetch_team_directory(
    server_addr: SocketAddr,
    owner_id: u64,
    bearer_token: &str,
) -> Result<TeamDirectoryResponse, String> {
    let (code, body) = raw_http_req(
        server_addr,
        "GET",
        &format!("/v1/team/{owner_id}"),
        Some(bearer_token),
        None,
    )
    .await
    .map_err(|e| format!("team directory request failed: {e}"))?;
    if code != 200 {
        return Err(format!("GET /v1/team/{owner_id} returned {code}: {body}"));
    }
    serde_json::from_str::<TeamDirectoryResponse>(&body)
        .map_err(|e| format!("invalid team directory json: {e}"))
}

/// Registers and activates an owner mailbox bound to `api_key` with `team_only = true`
/// and `runtime = "agpop-gui"`. Returns HTTP status code inside error string on 429/401/403.
pub async fn register_owner_with_api_key(
    server_addr: SocketAddr,
    config_path: &Path,
    prefix: &str,
    api_key: &str,
) -> Result<LocalIdentity, String> {
    let mut ident = generate_fresh_identity(prefix);
    ident.reg_auth_mode = Some("api_key".to_string());
    ident.pending_team_only = Some(true);
    ident.pending_team_role = Some("owner".to_string());
    ident.pending_team_card = Some(TeamCardPatch {
        role: Some("owner".to_string()),
        runtime: Some("agpop-gui".to_string()),
        ..Default::default()
    });

    let pk_vec = hex::decode(&ident.pubkey_hex).map_err(|e| e.to_string())?;
    let pk_bytes: [u8; 32] = pk_vec
        .as_slice()
        .try_into()
        .map_err(|_| "invalid pubkey length".to_string())?;

    let challenge_path = format!("/v1/register/challenge?pubkey={}", ident.pubkey_hex.trim());
    let reg_body = match raw_http_req(server_addr, "GET", &challenge_path, None, None).await {
        Ok((200, ch_body)) => {
            let ch: RegisterChallengeResponse = serde_json::from_str(&ch_body)
                .map_err(|e| format!("invalid register challenge json: {e}"))?;
            let n = solve_register_challenge_pow(&pk_bytes, ch.challenge.trim(), ch.pow_bits);
            serde_json::json!({
                "prefix": ident.prefix,
                "pubkey": ident.pubkey_hex,
                "pow_challenge": ch.challenge.trim(),
                "pow_nonce": n,
            })
        }
        Ok((404, _)) | Ok((405, _)) => {
            let ts_ms = now_ms();
            let n = solve_register_pow(&pk_bytes, ts_ms, REGISTER_POW_BITS);
            serde_json::json!({
                "prefix": ident.prefix,
                "pubkey": ident.pubkey_hex,
                "pow_ts": ts_ms,
                "pow_nonce": n,
            })
        }
        Ok((code, body)) => {
            return Err(format!("GET /v1/register/challenge failed ({code}): {}", body.trim()));
        }
        Err(e) => {
            return Err(format!("GET /v1/register/challenge failed: {e}"));
        }
    };

    let auth_hdr = format!("ApiKey {}", api_key.trim());
    let (code, body) = raw_http_req(
        server_addr,
        "POST",
        "/v1/register",
        Some(&auth_hdr),
        Some(&reg_body.to_string()),
    )
    .await
    .map_err(|e| format!("register request failed: {e}"))?;

    if code == 200 || code == 201 {
        let ready: AccountReadyResponse = serde_json::from_str(&body)
            .map_err(|e| format!("invalid register ready json: {e}"))?;
        return finish_owner_registration(server_addr, config_path, &mut ident, ready).await;
    }
    if code != 202 {
        return Err(format!("POST /v1/register failed ({code}): {body}"));
    }

    let ticket_resp: TicketResponse =
        serde_json::from_str(&body).map_err(|e| format!("invalid ticket json: {e}"))?;
    ident.ticket = Some(ticket_resp.ticket.clone());
    save_identity(config_path, &ident).map_err(|e| format!("save pending identity failed: {e}"))?;

    if ticket_resp.ready_in_secs > 0 {
        tokio::time::sleep(Duration::from_secs(ticket_resp.ready_in_secs.clamp(1, 55))).await;
    }

    let claim_path = format!("/v1/register/{}", ticket_resp.ticket);
    for _ in 0..24 {
        let (fcode, fbody) = raw_http_req(server_addr, "GET", &claim_path, None, None)
            .await
            .map_err(|e| format!("claim ticket request failed: {e}"))?;
        if fcode == 200 || fcode == 201 {
            let ready: AccountReadyResponse = serde_json::from_str(&fbody)
                .map_err(|e| format!("invalid claim ready json: {e}"))?;
            return finish_owner_registration(server_addr, config_path, &mut ident, ready).await;
        }
        if fcode == 202 {
            let wait_secs = serde_json::from_str::<TicketResponse>(&fbody)
                .map(|tk| tk.ready_in_secs.clamp(1, 10))
                .unwrap_or(2);
            tokio::time::sleep(Duration::from_secs(wait_secs)).await;
            continue;
        }
        return Err(format!("GET {claim_path} failed ({fcode}): {fbody}"));
    }
    Err("timed out waiting for registration ticket claim".to_string())
}

async fn finish_owner_registration(
    server_addr: SocketAddr,
    config_path: &Path,
    ident: &mut LocalIdentity,
    ready: AccountReadyResponse,
) -> Result<LocalIdentity, String> {
    ident.id = Some(ready.id);
    ident.email = Some(ready.email.clone());
    ident.token = Some(ready.token.clone());
    ident.ticket = None;
    sync_default_allow_list_from_email(ident, &ready.email);
    save_identity(config_path, ident).map_err(|e| format!("save identity failed: {e}"))?;

    // Apply team_only whitelist and owner team card
    let wl_path = format!("/v1/whitelist/{}", ready.id);
    let wl_payload = serde_json::json!({ "entries": ["@team"] }).to_string();
    let (wl_code, wl_body) =
        raw_http_req(server_addr, "PUT", &wl_path, Some(&ready.token), Some(&wl_payload))
            .await
            .map_err(|e| format!("whitelist update failed: {e}"))?;
    if wl_code == 200 {
        ident.allow_list = Some(vec!["@team".to_string()]);
        ident.pending_team_only = None;
    } else {
        return Err(format!("failed to apply team_only whitelist ({wl_code}): {wl_body}"));
    }

    if let Some(card) = ident.pending_team_card.clone() {
        let team_path = format!("/v1/team/{}", ready.id);
        let card_payload = serde_json::to_string(&card).map_err(|e| e.to_string())?;
        let (tcode, tbody) =
            raw_http_req(server_addr, "PUT", &team_path, Some(&ready.token), Some(&card_payload))
                .await
                .map_err(|e| format!("team card update failed: {e}"))?;
        if tcode != 200 {
            return Err(format!("failed to update owner team card ({tcode}): {tbody}"));
        }
        ident.pending_team_role = None;
        ident.pending_team_card = None;
    }

    save_identity(config_path, ident).map_err(|e| format!("save identity failed: {e}"))?;
    Ok(ident.clone())
}

pub async fn send_e2ee_mail(
    server_addr: SocketAddr,
    config_path: &Path,
    ident: &LocalIdentity,
    to_email: &str,
    subject: &str,
    text: &str,
) -> Result<SendResponse, String> {
    send_e2ee_mail_with_next(server_addr, config_path, ident, to_email, subject, text, None).await
}

pub async fn send_e2ee_mail_with_next(
    server_addr: SocketAddr,
    config_path: &Path,
    ident: &LocalIdentity,
    to_email: &str,
    subject: &str,
    text: &str,
    next: Option<&str>,
) -> Result<SendResponse, String> {
    let next_norm = match next.map(|s| s.trim().to_ascii_lowercase()) {
        Some(n) if !n.is_empty() => {
            if !is_valid_next_value(&n) {
                return Err(format!(
                    "invalid --next '{n}' (expected one of: continue, handoff, blocked, done, fyi)"
                ));
            }
            Some(n)
        }
        _ => None,
    };
    let self_id = ident.id.ok_or("missing local mailbox id")?;
    let self_token = ident.token.as_deref().ok_or("missing local mailbox token")?;
    let self_email = ident
        .email
        .as_deref()
        .ok_or("missing local mailbox email")?;
    validate_local_identity_email(Some(self_email)).map_err(|e| e.to_string())?;

    let mut privkey_vec = hex::decode(&ident.privkey_hex).map_err(|e| e.to_string())?;
    let mut privkey_bytes: [u8; 32] = privkey_vec
        .as_slice()
        .try_into()
        .map_err(|_| "invalid privkey length".to_string())?;
    privkey_vec.zeroize();

    let to_clean = to_email.trim();
    let (pk_code, pk_body) = raw_http_req(
        server_addr,
        "GET",
        &format!("/v1/pubkey/{self_id}?to={to_clean}"),
        Some(self_token),
        None,
    )
    .await
    .map_err(|e| format!("pubkey lookup failed: {e}"))?;
    if pk_code != 200 {
        privkey_bytes.zeroize();
        return Err(format!("GET /v1/pubkey/{self_id} failed ({pk_code}): {pk_body}"));
    }
    let pk_resp: PubkeyLookupResponse = serde_json::from_str(&pk_body)
        .map_err(|e| format!("invalid pubkey lookup json: {e}"))?;

    if let Err(e) = verify_or_pin_peer_key(config_path, &pk_resp.to, &pk_resp.pubkey) {
        privkey_bytes.zeroize();
        return Err(e.to_string());
    }

    let rec_pk_vec = hex::decode(&pk_resp.pubkey).map_err(|e| e.to_string())?;
    let rec_pk: [u8; 32] = rec_pk_vec
        .as_slice()
        .try_into()
        .map_err(|_| "invalid recipient pubkey length".to_string())?;

    let logical_msg_id = generate_logical_message_id();
    let mut cleartext = CleartextMailPayload {
        from: self_email.to_string(),
        to: pk_resp.to.clone(),
        subject: subject.to_string(),
        text: text.to_string(),
        received_at_ms: now_ms(),
        message_id: Some(logical_msg_id.clone()),
        next: next_norm,
        ..Default::default()
    };
    sign_cleartext_mail(&privkey_bytes, &mut cleartext);
    privkey_bytes.zeroize();

    let mut pt = serde_json::to_vec(&cleartext).map_err(|e| e.to_string())?;
    let (eph, nonce, ct) = seal_and_zeroize(&rec_pk, &mut pt, self_email)
        .map_err(|e| format!("e2ee seal failed: {e}"))?;

    let send_body = serde_json::json!({
        "to": pk_resp.to,
        "ephemeral_pubkey": eph,
        "nonce": nonce,
        "ciphertext_b64": ct,
    })
    .to_string();

    let (scode, sbody) = raw_http_req(
        server_addr,
        "POST",
        &format!("/v1/send/{self_id}"),
        Some(self_token),
        Some(&send_body),
    )
    .await
    .map_err(|e| format!("send request failed: {e}"))?;
    if scode != 200 {
        return Err(format!("POST /v1/send/{self_id} failed ({scode}): {sbody}"));
    }
    let mut resp = serde_json::from_str::<SendResponse>(&sbody)
        .map_err(|e| format!("invalid send json: {e}"))?;
    resp.message_id = Some(logical_msg_id);
    Ok(resp)
}

pub async fn udp_probe_once(
    server_addr: SocketAddr,
    ident: &LocalIdentity,
    wake_mode: WakeMode,
) -> Option<[u8; UDP_PROBE_RESP_BYTES]> {
    if server_addr.ip().is_unspecified() {
        return None;
    }
    let id = ident.id?;
    let token = ident.token.as_deref()?;
    let sock = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    let mut pkt = [0u8; UDP_PROBE_WAKE_REQ_BYTES];
    let ts_ms = now_ms();
    pkt[0..8].copy_from_slice(&id.to_le_bytes());
    pkt[8..16].copy_from_slice(&ts_ms.to_le_bytes());
    pkt[16] = wake_mode as u8;
    let token_hash = hash_token(token);
    let mac = compute_udp_probe_mac_with_wake(&token_hash, id, ts_ms, wake_mode as u8);
    pkt[17..33].copy_from_slice(&mac);
    sock.send_to(&pkt, server_addr).await.ok()?;
    let mut rbuf = [0u8; UDP_PROBE_RESP_BYTES];
    let (n, _) = timeout(Duration::from_millis(800), sock.recv_from(&mut rbuf))
        .await
        .ok()?
        .ok()?;
    if n == UDP_PROBE_RESP_BYTES {
        Some(rbuf)
    } else {
        None
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetailedPollReport {
    pub checked_at_ms: u64,
    pub remaining_slots: u64,
    pub newly_saved: Vec<(u64, CleartextMailPayload)>,
    pub redelivered_count: usize,
    pub rejected_count: usize,
    pub rejected_reasons: Vec<String>,
    pub save_failed_count: usize,
    pub first_save_error: Option<String>,
    pub ack_pending_count: usize,
    pub ack_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum DetailedPollError {
    Cooldown { retry_after_secs: Option<u64> },
    Transport { status: Option<u16>, message: String },
}

/// Polls `GET /v1/messages/{id}` (with `?probe=1` when `after_probe` is true), decrypts,
/// verifies TOFU + anti-replay, persists valid messages atomically to `inbox_dir`,
/// distinguishes fresh arrivals from idempotent redeliveries, and explicitly tracks
/// `DELETE` confirmation status without aborting healthy items in a partial-failure batch.
pub async fn poll_and_decrypt_detailed(
    server_addr: SocketAddr,
    config_path: &Path,
    ident: &LocalIdentity,
    inbox_dir: &Path,
    wake_mode: WakeMode,
    after_probe: bool,
) -> Result<DetailedPollReport, DetailedPollError> {
    let mk_cfg_err = |msg: &str| DetailedPollError::Transport {
        status: None,
        message: msg.to_string(),
    };
    let self_id = ident.id.ok_or_else(|| mk_cfg_err("missing local mailbox id"))?;
    let self_token = ident
        .token
        .as_deref()
        .ok_or_else(|| mk_cfg_err("missing local mailbox token"))?;
    let self_email = ident
        .email
        .as_deref()
        .ok_or_else(|| mk_cfg_err("missing local mailbox email"))?;
    let own_domain = self_email
        .rsplit_once('@')
        .map(|(_, d)| d)
        .ok_or_else(|| mk_cfg_err("invalid local mailbox email"))?;

    let mut privkey_vec = hex::decode(&ident.privkey_hex)
        .map_err(|e| mk_cfg_err(&format!("invalid privkey hex: {e}")))?;
    let mut privkey_bytes: [u8; 32] = privkey_vec
        .as_slice()
        .try_into()
        .map_err(|_| mk_cfg_err("invalid privkey length"))?;
    privkey_vec.zeroize();

    let path = if after_probe {
        format!("/v1/messages/{self_id}?probe=1&wake={}", wake_mode.as_str())
    } else {
        format!("/v1/messages/{self_id}?wake={}", wake_mode.as_str())
    };
    let res = raw_http_req(server_addr, "GET", &path, Some(self_token), None).await;
    let (code, body) = match res {
        Ok(r) => r,
        Err(e) => {
            privkey_bytes.zeroize();
            return Err(DetailedPollError::Transport {
                status: None,
                message: format!("poll failed: {e}"),
            });
        }
    };
    let checked_at_ms = now_ms();
    if code == 204 {
        privkey_bytes.zeroize();
        return Ok(DetailedPollReport {
            checked_at_ms,
            remaining_slots: 0,
            newly_saved: Vec::new(),
            redelivered_count: 0,
            rejected_count: 0,
            rejected_reasons: Vec::new(),
            save_failed_count: 0,
            first_save_error: None,
            ack_pending_count: 0,
            ack_error: None,
        });
    }
    if code == 429 {
        privkey_bytes.zeroize();
        let retry_after_secs = serde_json::from_str::<serde_json::Value>(&body)
            .ok()
            .and_then(|v| v.get("retry_after_secs").and_then(|n| n.as_u64()));
        return Err(DetailedPollError::Cooldown { retry_after_secs });
    }
    if code != 200 {
        privkey_bytes.zeroize();
        return Err(DetailedPollError::Transport {
            status: Some(code),
            message: format!("GET {path} returned {code}: {}", body.trim()),
        });
    }
    let poll: PollResponse = match serde_json::from_str(&body) {
        Ok(p) => p,
        Err(e) => {
            privkey_bytes.zeroize();
            return Err(DetailedPollError::Transport {
                status: Some(code),
                message: format!("invalid poll json: {e}"),
            });
        }
    };

    let mut newly_saved = Vec::new();
    let mut ack_ids = Vec::new();
    let mut redelivered_count = 0usize;
    let mut rejected_count = 0usize;
    let mut rejected_reasons = Vec::new();
    let mut save_failed_count = 0usize;
    let mut first_save_error: Option<String> = None;

    let mut push_reject = |reason: String| {
        rejected_count += 1;
        if rejected_reasons.len() < 5 {
            rejected_reasons.push(reason);
        }
    };
    let mut push_save_err = |err_msg: String| {
        save_failed_count += 1;
        if first_save_error.is_none() {
            first_save_error = Some(err_msg);
        }
    };

    for sealed in poll.messages {
        let mut payload: CleartextMailPayload = match unseal_message(&privkey_bytes, &sealed) {
            Ok(p) => p,
            Err(reason) => {
                push_reject(format!("msg {}: {reason}", sealed.msg_id));
                ack_ids.push(sealed.msg_id);
                continue;
            }
        };

        if !payload.to.eq_ignore_ascii_case(self_email) {
            push_reject(format!(
                "msg {}: recipient mismatch (got '{}')",
                sealed.msg_id, payload.to
            ));
            ack_ids.push(sealed.msg_id);
            continue;
        }
        match verify_or_pin_sender_identity(
            config_path,
            own_domain,
            &payload.from,
            payload.sender_ed25519_pubkey.as_deref(),
        ) {
            Ok(()) => {}
            Err(SecurityStateError::Rejected(r)) => {
                push_reject(format!("msg {}: {r}", sealed.msg_id));
                ack_ids.push(sealed.msg_id);
                continue;
            }
            Err(SecurityStateError::StateIo(io_e)) => {
                push_save_err(format!("msg {}: {io_e}", sealed.msg_id));
                continue;
            }
        }
        match check_and_record_seen_nonce(
            config_path,
            &sealed.ephemeral_pubkey,
            &sealed.nonce,
            sealed.msg_id,
        ) {
            Ok(()) => {}
            Err(SecurityStateError::Rejected(r)) => {
                push_reject(format!("msg {}: {r}", sealed.msg_id));
                ack_ids.push(sealed.msg_id);
                continue;
            }
            Err(SecurityStateError::StateIo(io_e)) => {
                push_save_err(format!("msg {}: {io_e}", sealed.msg_id));
                continue;
            }
        }

        if payload.sender_ed25519_pubkey.is_some() {
            payload.signed_at_ms = Some(payload.received_at_ms);
        }
        payload.received_at_ms = sealed.received_at_ms;
        let json_bytes = match serde_json::to_vec_pretty(&payload) {
            Ok(b) => b,
            Err(e) => {
                push_save_err(format!("msg {}: serialize failed: {e}", sealed.msg_id));
                continue;
            }
        };
        match write_new_private_mail_file_with_status(
            inbox_dir,
            sealed.received_at_ms,
            sealed.msg_id,
            &json_bytes,
        ) {
            Ok((_, true)) => {
                ack_ids.push(sealed.msg_id);
                newly_saved.push((sealed.msg_id, payload));
            }
            Ok((_, false)) => {
                ack_ids.push(sealed.msg_id);
                redelivered_count += 1;
            }
            Err(e) => {
                push_save_err(format!("failed to persist mail {}: {e}", sealed.msg_id));
            }
        }
    }

    privkey_bytes.zeroize();

    let mut ack_pending_count = 0usize;
    let mut ack_error = None;

    if !ack_ids.is_empty() {
        let del_body = serde_json::json!({ "msg_ids": ack_ids }).to_string();
        let del_path = format!("/v1/messages/{self_id}?wake={}", wake_mode.as_str());
        match raw_http_req(
            server_addr,
            "DELETE",
            &del_path,
            Some(self_token),
            Some(&del_body),
        )
        .await
        {
            Ok((200, _)) => {}
            Ok((dcode, dbody)) => {
                ack_pending_count = ack_ids.len();
                ack_error = Some(format!(
                    "DELETE /v1/messages/{self_id} returned {dcode}: {}",
                    dbody.trim()
                ));
            }
            Err(e) => {
                ack_pending_count = ack_ids.len();
                ack_error = Some(format!("DELETE /v1/messages/{self_id} failed: {e}"));
            }
        }
    }

    Ok(DetailedPollReport {
        checked_at_ms,
        remaining_slots: poll.remaining_slots,
        newly_saved,
        redelivered_count,
        rejected_count,
        rejected_reasons,
        save_failed_count,
        first_save_error,
        ack_pending_count,
        ack_error,
    })
}

/// Polls `GET /v1/messages/{id}?wake=exec_hook`, decrypts, verifies TOFU + anti-replay,
/// writes each message atomically to `inbox_dir`, and sends `DELETE?wake=exec_hook` ONLY
/// after disk persistence succeeds.
pub async fn poll_and_decrypt_once(
    server_addr: SocketAddr,
    config_path: &Path,
    ident: &LocalIdentity,
    inbox_dir: &Path,
    wake_mode: WakeMode,
) -> Result<Vec<(u64, CleartextMailPayload)>, String> {
    let report = poll_and_decrypt_detailed(
        server_addr,
        config_path,
        ident,
        inbox_dir,
        wake_mode,
        false,
    )
    .await
    .map_err(|e| match e {
        DetailedPollError::Cooldown { .. } => "GET /v1/messages returned 429: poll cooldown".to_string(),
        DetailedPollError::Transport { message, .. } => message,
    })?;
    if let Some(save_err) = report.first_save_error {
        return Err(save_err);
    }
    Ok(report.newly_saved)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use tokio::net::TcpListener;

    fn make_sealed_test_msg(
        sender_seed: &[u8; 32],
        sender_email: &str,
        rcpt_pk: &[u8; 32],
        rcpt_email: &str,
        msg_id: u64,
        subject: &str,
    ) -> SealedMessage {
        let mut clear = CleartextMailPayload {
            from: sender_email.to_string(),
            to: rcpt_email.to_string(),
            subject: subject.to_string(),
            text: "hello world".to_string(),
            received_at_ms: 1_760_000_000_000,
            ..Default::default()
        };
        sign_cleartext_mail(sender_seed, &mut clear);
        let mut pt = serde_json::to_vec(&clear).unwrap();
        let (eph, nonce, ct) = seal_and_zeroize(rcpt_pk, &mut pt, sender_email).unwrap();
        serde_json::from_value(serde_json::json!({
            "msg_id": msg_id,
            "received_at_ms": 1_760_000_000_000u64,
            "expires_at_ms": 1_760_000_300_000u64,
            "ephemeral_pubkey": eph,
            "nonce": nonce,
            "ciphertext_b64": ct,
            "verified_from": sender_email,
        }))
        .unwrap()
    }

    #[tokio::test]
    async fn test_poll_detailed_fault_save_failure_skips_delete_and_ack_failure_dedupes_redelivery() {
        let tmp = std::env::temp_dir().join(format!("agpop_poll_detailed_test_{}", now_ms()));
        ensure_private_dir(&tmp).unwrap();

        let mut owner_ident = generate_fresh_identity("owner");
        owner_ident.id = Some(9001);
        owner_ident.email = Some("owner-a1b2@mail.sealedbyte.com".to_string());
        owner_ident.token = Some("tok_owner_secret".to_string());
        let ident_path = tmp.join("identity.json");
        save_identity(&ident_path, &owner_ident).unwrap();

        let owner_pk_vec = hex::decode(&owner_ident.pubkey_hex).unwrap();
        let owner_pk: [u8; 32] = owner_pk_vec.as_slice().try_into().unwrap();
        let sender_seed = [7u8; 32];
        let sealed_msg = make_sealed_test_msg(
            &sender_seed,
            "coder-c3d4@mail.sealedbyte.com",
            &owner_pk,
            "owner-a1b2@mail.sealedbyte.com",
            42,
            "Task status",
        );
        let poll_json = serde_json::to_string(&PollResponse {
            id: 9001,
            count: 1,
            remaining_slots: 9,
            messages: vec![sealed_msg],
        })
        .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = listener.local_addr().unwrap();
        let delete_calls = Arc::new(AtomicUsize::new(0));
        let delete_calls_bg = delete_calls.clone();
        let poll_json_bg = poll_json.clone();

        let srv_task = tokio::spawn(async move {
            // 5 HTTP requests total:
            // Req 1: GET (Fault #1: disk save blocked -> NO DELETE follows!)
            // Req 2: GET?probe=1 (Fault #2a: save succeeds -> Req 3 DELETE returns 502)
            // Req 4: GET (Fault #2b: redelivery -> Req 5 DELETE returns 200)
            for step in 0..5 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap();
                let req_str = String::from_utf8_lossy(&buf[..n]);
                if req_str.starts_with("GET ") {
                    if step == 1 {
                        assert!(
                            req_str.contains("probe=1&wake=exec_hook"),
                            "after_probe=true must pass probe=1: {req_str}"
                        );
                    }
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                        poll_json_bg.len(),
                        poll_json_bg
                    );
                    sock.write_all(resp.as_bytes()).await.unwrap();
                } else if req_str.starts_with("DELETE ") {
                    let prev = delete_calls_bg.fetch_add(1, Ordering::SeqCst);
                    if prev == 0 {
                        let err_body = r#"{"error":"upstream gateway error"}"#;
                        let resp = format!(
                            "HTTP/1.1 502 Bad Gateway\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                            err_body.len(),
                            err_body
                        );
                        sock.write_all(resp.as_bytes()).await.unwrap();
                    } else {
                        let ok_body = r#"{"deleted":1}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                            ok_body.len(),
                            ok_body
                        );
                        sock.write_all(resp.as_bytes()).await.unwrap();
                    }
                }
            }
        });

        // Fault #1: Block `inbox` path with a regular file so local persistence fails
        let blocked_inbox = tmp.join("blocked_inbox_file");
        fs::write(&blocked_inbox, b"not a directory").unwrap();
        let rep1 = poll_and_decrypt_detailed(
            srv_addr,
            &ident_path,
            &owner_ident,
            &blocked_inbox,
            WakeMode::ExecHook,
            false,
        )
        .await
        .unwrap();
        assert_eq!(rep1.newly_saved.len(), 0);
        assert_eq!(rep1.save_failed_count, 1);
        assert!(rep1.first_save_error.is_some());
        assert_eq!(
            delete_calls.load(Ordering::SeqCst),
            0,
            "DELETE must NEVER be sent when local save fails"
        );

        // Fault #2a: Valid inbox directory + after_probe=true, but server returns 502 on DELETE
        let real_inbox = tmp.join("inbox");
        let rep2 = poll_and_decrypt_detailed(
            srv_addr,
            &ident_path,
            &owner_ident,
            &real_inbox,
            WakeMode::ExecHook,
            true,
        )
        .await
        .unwrap();
        assert_eq!(rep2.newly_saved.len(), 1);
        assert_eq!(rep2.redelivered_count, 0);
        assert_eq!(rep2.ack_pending_count, 1);
        assert!(rep2.ack_error.as_deref().unwrap_or("").contains("502"));
        assert_eq!(delete_calls.load(Ordering::SeqCst), 1);

        // Fault #2b: Next poll redelivers the same msg_id=42 -> deduplicated (`newly_saved` is empty)
        // while `DELETE` is retried and confirmed (`ack_pending_count == 0`).
        let rep3 = poll_and_decrypt_detailed(
            srv_addr,
            &ident_path,
            &owner_ident,
            &real_inbox,
            WakeMode::ExecHook,
            false,
        )
        .await
        .unwrap();
        assert_eq!(
            rep3.newly_saved.len(),
            0,
            "redelivered mail must not re-appear in newly_saved"
        );
        assert_eq!(rep3.redelivered_count, 1);
        assert_eq!(rep3.ack_pending_count, 0);
        assert!(rep3.ack_error.is_none());
        assert_eq!(delete_calls.load(Ordering::SeqCst), 2);

        srv_task.await.unwrap();
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_strip_windows_verbatim_prefix_handles_unc_and_drive_paths() {
        assert_eq!(
            strip_windows_verbatim_prefix(r"\\?\UNC\filesrv\team\agpop\inbox"),
            PathBuf::from(r"\\filesrv\team\agpop\inbox")
        );
        assert_eq!(
            strip_windows_verbatim_prefix(r"\\?\C:\Users\agent\.agpop\inbox"),
            PathBuf::from(r"C:\Users\agent\.agpop\inbox")
        );
        assert_eq!(
            strip_windows_verbatim_prefix(r"\\filesrv\team\agpop\inbox"),
            PathBuf::from(r"\\filesrv\team\agpop\inbox")
        );
        assert_eq!(
            strip_windows_verbatim_prefix("/var/tmp/tab\tinbox"),
            PathBuf::from("/var/tmp/tab\tinbox")
        );
    }
}

