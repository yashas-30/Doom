pub mod http_parallel;
pub mod torrent;

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tokio::runtime::Runtime;
use url::Url;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum DownloadStatus {
    Connecting,
    Downloading,
    Paused,
    Completed,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DownloadFileEntry {
    pub index: usize,
    pub path: String,
    pub size: u64,
    pub downloaded_bytes: u64,
    pub included: bool,
    pub risky: bool,
    pub risk_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TorrentPreview {
    pub preview_id: String,
    pub source: String,
    pub is_file: bool,
    pub loading: bool,
    pub ready: bool,
    pub error: Option<String>,
    pub name: String,
    pub info_hash: String,
    pub total_bytes: u64,
    pub seen_peers: usize,
    pub trackers: Vec<String>,
    pub save_dir: String,
    pub files: Vec<DownloadFileEntry>,
    pub security: Option<crate::security::malware_scanner::TorrentSecurityAssessment>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DownloadItem {
    pub id: String,
    pub kind: String, // "http" or "torrent"
    pub name: String,
    pub url: String,
    pub save_path: String,
    pub total_bytes: u64,
    pub downloaded_bytes: u64,
    pub speed_bps: u64,
    pub upload_speed_bps: u64,
    pub peers: usize,
    pub streams: usize,
    pub status: DownloadStatus,
    pub info_hash: Option<String>,
    pub files: Vec<DownloadFileEntry>,
    pub sha256: Option<String>,
    pub risky_executable: bool,
    pub security: Option<crate::security::malware_scanner::ScanReport>,
    pub error: Option<String>,
}

pub struct DownloadTaskControl {
    pub paused: Arc<AtomicBool>,
    pub cancelled: Arc<AtomicBool>,
    pub torrent_id: Option<usize>,
}

pub struct DownloadManager {
    pub runtime: Arc<Runtime>,
    pub items: Arc<Mutex<Vec<DownloadItem>>>,
    controls: Arc<Mutex<HashMap<String, DownloadTaskControl>>>,
    torrent_engine: Arc<torrent::TorrentEngine>,
    auto_quarantine: Arc<AtomicBool>,
    proxy_url: Arc<Mutex<String>>,
}

impl DownloadManager {
    pub fn new(runtime: Arc<Runtime>, default_download_dir: PathBuf) -> Self {
        Self {
            runtime: Arc::clone(&runtime),
            items: Arc::new(Mutex::new(Vec::new())),
            controls: Arc::new(Mutex::new(HashMap::new())),
            torrent_engine: Arc::new(torrent::TorrentEngine::new(runtime, default_download_dir)),
            auto_quarantine: Arc::new(AtomicBool::new(true)),
            proxy_url: Arc::new(Mutex::new(String::new())),
        }
    }

    pub fn set_security_options(&self, auto_quarantine: bool, proxy_url: &str) {
        self.auto_quarantine.store(auto_quarantine, Ordering::Relaxed);
        if let Ok(mut guard) = self.proxy_url.lock() {
            *guard = proxy_url.trim().to_string();
        }
    }

    pub fn snapshot(&self) -> Vec<DownloadItem> {
        self.items.lock().map(|g| g.clone()).unwrap_or_default()
    }

    /// Zero-clone summary for periodic UI ticks: returns `(has_active_downloads, security_scanned_count, new_completed_torrent)`.
    pub fn tick_summary(
        &self,
        handled_torrent_file_ids: &std::collections::HashSet<String>,
    ) -> (bool, usize, Option<(String, String)>) {
        let Ok(list) = self.items.lock() else {
            return (false, 0, None);
        };
        if list.is_empty() {
            return (false, 0, None);
        }
        let mut has_active = false;
        let mut scan_sig = 0usize;
        let mut auto_torrent: Option<(String, String)> = None;
        for d in list.iter() {
            if matches!(
                d.status,
                DownloadStatus::Connecting | DownloadStatus::Downloading
            ) {
                has_active = true;
            }
            if d.security.is_some() {
                scan_sig += 1;
            }
            if auto_torrent.is_none()
                && d.kind == "http"
                && d.status == DownloadStatus::Completed
                && d.save_path.to_ascii_lowercase().ends_with(".torrent")
                && !d.security.as_ref().is_some_and(|s| s.quarantined)
                && !handled_torrent_file_ids.contains(&d.id)
            {
                auto_torrent = Some((d.id.clone(), d.save_path.clone()));
            }
        }
        (has_active, scan_sig, auto_torrent)
    }

    pub fn start_http_download(
        &self,
        url: String,
        save_dir: PathBuf,
        suggested_name: Option<String>,
        cookie_header: Option<String>,
        streams: usize,
    ) -> String {
        let id = uuid::Uuid::new_v4().to_string();
        let trimmed_url = url.trim().to_string();
        let derived_name = suggested_name
            .filter(|s| !s.trim().is_empty())
            .or_else(|| infer_filename_from_url(&trimmed_url))
            .unwrap_or_else(|| "download.bin".to_string());
        let safe_name = sanitize_download_filename(&derived_name);
        let risky = is_risky_executable(&safe_name);

        let scheme_ok = Url::parse(&trimmed_url)
            .ok()
            .is_some_and(|u| matches!(u.scheme(), "http" | "https") && u.host_str().is_some());
        if !scheme_ok {
            let item = DownloadItem {
                id: id.clone(),
                kind: "http".to_string(),
                name: safe_name,
                url: trimmed_url,
                save_path: String::new(),
                total_bytes: 0,
                downloaded_bytes: 0,
                speed_bps: 0,
                upload_speed_bps: 0,
                peers: 0,
                streams: 1,
                status: DownloadStatus::Failed,
                info_hash: None,
                files: Vec::new(),
                sha256: None,
                risky_executable: risky,
                security: None,
                error: Some("Blocked unsafe download URL scheme".to_string()),
            };
            if let Ok(mut list) = self.items.lock() {
                list.insert(0, item);
            }
            return id;
        }
        let url = trimmed_url;

        let paused = Arc::new(AtomicBool::new(false));
        let cancelled = Arc::new(AtomicBool::new(false));

        let item = DownloadItem {
            id: id.clone(),
            kind: "http".to_string(),
            name: safe_name.clone(),
            url: url.clone(),
            save_path: save_dir.join(&safe_name).to_string_lossy().to_string(),
            total_bytes: 0,
            downloaded_bytes: 0,
            speed_bps: 0,
            upload_speed_bps: 0,
            peers: 0,
            streams: streams.clamp(1, 16),
            status: DownloadStatus::Connecting,
            info_hash: None,
            files: Vec::new(),
            sha256: None,
            risky_executable: risky,
            security: None,
            error: None,
        };

        if let Ok(mut list) = self.items.lock() {
            list.insert(0, item);
        }
        if let Ok(mut ctrls) = self.controls.lock() {
            ctrls.insert(
                id.clone(),
                DownloadTaskControl {
                    paused: Arc::clone(&paused),
                    cancelled: Arc::clone(&cancelled),
                    torrent_id: None,
                },
            );
        }

        let items_arc = Arc::clone(&self.items);
        let id_clone = id.clone();
        let auto_q = self.auto_quarantine.load(Ordering::Relaxed);
        let proxy_opt = self
            .proxy_url
            .lock()
            .ok()
            .and_then(|g| crate::security::url_guard::sanitize_proxy_url(&g));
        let raw_display_name = derived_name;
        self.runtime.spawn(async move {
            http_parallel::run_parallel_download(http_parallel::DownloadJob {
                id: id_clone,
                url,
                save_dir,
                safe_name,
                raw_display_name,
                cookie_header,
                proxy_url: proxy_opt,
                auto_quarantine: auto_q,
                requested_streams: streams.clamp(1, 16),
                items: items_arc,
                paused,
                cancelled,
            })
            .await;
        });

        id
    }

    pub fn start_torrent_magnet_with_options(
        &self,
        magnet_or_url: String,
        save_dir: PathBuf,
        only_files: Option<Vec<usize>>,
        override_name: Option<String>,
    ) -> String {
        let id = uuid::Uuid::new_v4().to_string();
        let trimmed = magnet_or_url.trim().to_string();
        let lower = trimmed.to_ascii_lowercase();
        if !(lower.starts_with("magnet:?") || lower.starts_with("http://") || lower.starts_with("https://")) {
            let item = DownloadItem {
                id: id.clone(),
                kind: "torrent".to_string(),
                name: "Blocked Torrent".to_string(),
                url: trimmed,
                save_path: String::new(),
                total_bytes: 0,
                downloaded_bytes: 0,
                speed_bps: 0,
                upload_speed_bps: 0,
                peers: 0,
                streams: 0,
                status: DownloadStatus::Failed,
                info_hash: None,
                files: Vec::new(),
                sha256: None,
                risky_executable: false,
                security: None,
                error: Some("Blocked unsupported torrent URI scheme".to_string()),
            };
            if let Ok(mut list) = self.items.lock() {
                list.insert(0, item);
            }
            return id;
        }
        let magnet_or_url = trimmed;
        let name = override_name
            .filter(|s| !s.trim().is_empty())
            .or_else(|| infer_magnet_name(&magnet_or_url))
            .unwrap_or_else(|| "Torrent Download".to_string());
        let item = DownloadItem {
            id: id.clone(),
            kind: "torrent".to_string(),
            name,
            url: magnet_or_url.clone(),
            save_path: save_dir.to_string_lossy().to_string(),
            total_bytes: 0,
            downloaded_bytes: 0,
            speed_bps: 0,
            upload_speed_bps: 0,
            peers: 0,
            streams: 0,
            status: DownloadStatus::Connecting,
            info_hash: None,
            files: Vec::new(),
            sha256: None,
            risky_executable: false,
            security: None,
            error: None,
        };

        if let Ok(mut list) = self.items.lock() {
            list.insert(0, item);
        }

        let paused = Arc::new(AtomicBool::new(false));
        let cancelled = Arc::new(AtomicBool::new(false));
        if let Ok(mut ctrls) = self.controls.lock() {
            ctrls.insert(
                id.clone(),
                DownloadTaskControl {
                    paused: Arc::clone(&paused),
                    cancelled: Arc::clone(&cancelled),
                    torrent_id: None,
                },
            );
        }

        let engine = Arc::clone(&self.torrent_engine);
        let items_arc = Arc::clone(&self.items);
        let ctrls_arc = Arc::clone(&self.controls);
        let id_clone = id.clone();
        let auto_q = self.auto_quarantine.load(Ordering::Relaxed);

        self.runtime.spawn(async move {
            engine
                .run_torrent_url(
                    torrent::TorrentJob {
                        id: id_clone,
                        save_dir,
                        only_files,
                        auto_quarantine: auto_q,
                        items: items_arc,
                        controls: ctrls_arc,
                        paused,
                        cancelled,
                    },
                    magnet_or_url,
                )
                .await;
        });

        id
    }

    pub fn start_torrent_file_with_options(
        &self,
        torrent_path: PathBuf,
        save_dir: PathBuf,
        only_files: Option<Vec<usize>>,
        override_name: Option<String>,
    ) -> String {
        let id = uuid::Uuid::new_v4().to_string();
        let name = override_name
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                torrent_path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("file.torrent")
                    .to_string()
            });
        let meta_len = std::fs::metadata(&torrent_path).map(|m| m.len()).unwrap_or(u64::MAX);
        let is_torrent_ext = torrent_path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("torrent"));
        if !is_torrent_ext || meta_len > 20 * 1024 * 1024 {
            let item = DownloadItem {
                id: id.clone(),
                kind: "torrent".to_string(),
                name,
                url: torrent_path.to_string_lossy().to_string(),
                save_path: String::new(),
                total_bytes: 0,
                downloaded_bytes: 0,
                speed_bps: 0,
                upload_speed_bps: 0,
                peers: 0,
                streams: 0,
                status: DownloadStatus::Failed,
                info_hash: None,
                files: Vec::new(),
                sha256: None,
                risky_executable: false,
                security: None,
                error: Some("Invalid or oversized .torrent metadata file (limit 20 MiB)".to_string()),
            };
            if let Ok(mut list) = self.items.lock() {
                list.insert(0, item);
            }
            return id;
        }

        let item = DownloadItem {
            id: id.clone(),
            kind: "torrent".to_string(),
            name,
            url: torrent_path.to_string_lossy().to_string(),
            save_path: save_dir.to_string_lossy().to_string(),
            total_bytes: 0,
            downloaded_bytes: 0,
            speed_bps: 0,
            upload_speed_bps: 0,
            peers: 0,
            streams: 0,
            status: DownloadStatus::Connecting,
            info_hash: None,
            files: Vec::new(),
            sha256: None,
            risky_executable: false,
            security: None,
            error: None,
        };

        if let Ok(mut list) = self.items.lock() {
            list.insert(0, item);
        }

        let paused = Arc::new(AtomicBool::new(false));
        let cancelled = Arc::new(AtomicBool::new(false));
        if let Ok(mut ctrls) = self.controls.lock() {
            ctrls.insert(
                id.clone(),
                DownloadTaskControl {
                    paused: Arc::clone(&paused),
                    cancelled: Arc::clone(&cancelled),
                    torrent_id: None,
                },
            );
        }

        let engine = Arc::clone(&self.torrent_engine);
        let items_arc = Arc::clone(&self.items);
        let ctrls_arc = Arc::clone(&self.controls);
        let id_clone = id.clone();
        let auto_q = self.auto_quarantine.load(Ordering::Relaxed);

        self.runtime.spawn(async move {
            engine
                .run_torrent_file(
                    torrent::TorrentJob {
                        id: id_clone,
                        save_dir,
                        only_files,
                        auto_quarantine: auto_q,
                        items: items_arc,
                        controls: ctrls_arc,
                        paused,
                        cancelled,
                    },
                    torrent_path,
                )
                .await;
        });

        id
    }

    pub async fn inspect_torrent_preview(
        &self,
        preview_id: String,
        source: String,
        is_file: bool,
        save_dir: PathBuf,
    ) -> TorrentPreview {
        self.torrent_engine
            .inspect_preview(preview_id, source, is_file, save_dir)
            .await
    }

    pub fn update_torrent_files(&self, id: &str, selected_files: Vec<usize>) {
        let tid_opt = self
            .controls
            .lock()
            .ok()
            .and_then(|c| c.get(id).and_then(|ctrl| ctrl.torrent_id));
        if let Ok(mut list) = self.items.lock()
            && let Some(item) = list.iter_mut().find(|i| i.id == id)
        {
            for f in &mut item.files {
                f.included = selected_files.contains(&f.index);
            }
        }
        if let Some(tid) = tid_opt {
            let engine = Arc::clone(&self.torrent_engine);
            self.runtime.spawn(async move {
                engine.update_only_files(tid, selected_files).await;
            });
        }
    }

    pub fn change_torrent_save_dir(&self, id: &str, new_dir: PathBuf) {
        let (url, is_file, old_save_path, selected_files, old_tid, old_paused) = {
            let Ok(mut list) = self.items.lock() else {
                return;
            };
            let Some(item) = list.iter_mut().find(|i| i.id == id && i.kind == "torrent") else {
                return;
            };
            let old_path = item.save_path.clone();
            let only: Option<Vec<usize>> = if item.files.is_empty() {
                None
            } else {
                Some(
                    item.files
                        .iter()
                        .filter(|f| f.included)
                        .map(|f| f.index)
                        .collect(),
                )
            };
            let is_file = !item.url.to_ascii_lowercase().starts_with("magnet:?")
                && !item.url.to_ascii_lowercase().starts_with("http://")
                && !item.url.to_ascii_lowercase().starts_with("https://");
            item.save_path = new_dir.to_string_lossy().to_string();
            item.status = DownloadStatus::Connecting;
            item.error = None;
            let (tid, was_paused) = self
                .controls
                .lock()
                .ok()
                .and_then(|mut c| {
                    c.get_mut(id).map(|ctrl| {
                        ctrl.cancelled.store(true, Ordering::Relaxed);
                        (ctrl.torrent_id.take(), ctrl.paused.load(Ordering::Relaxed))
                    })
                })
                .unwrap_or((None, false));
            (
                item.url.clone(),
                is_file,
                old_path,
                only,
                tid,
                was_paused,
            )
        };

        let _ = std::fs::create_dir_all(&new_dir);
        let paused = Arc::new(AtomicBool::new(old_paused));
        let cancelled = Arc::new(AtomicBool::new(false));
        if let Ok(mut ctrls) = self.controls.lock() {
            ctrls.insert(
                id.to_string(),
                DownloadTaskControl {
                    paused: Arc::clone(&paused),
                    cancelled: Arc::clone(&cancelled),
                    torrent_id: None,
                },
            );
        }

        let engine = Arc::clone(&self.torrent_engine);
        let items_arc = Arc::clone(&self.items);
        let ctrls_arc = Arc::clone(&self.controls);
        let id_owned = id.to_string();
        let auto_q = self.auto_quarantine.load(Ordering::Relaxed);

        self.runtime.spawn(async move {
            if let Some(tid) = old_tid {
                engine.remove_torrent_keep_files(tid).await;
            }
            let old_p = PathBuf::from(&old_save_path);
            if !old_save_path.is_empty() && old_p.exists() && old_p != new_dir
                && let Some(fname) = old_p.file_name()
            {
                let target_dest = new_dir.join(fname);
                if !target_dest.exists() {
                    let _ = std::fs::rename(&old_p, &target_dest);
                }
            }
            let job = torrent::TorrentJob {
                id: id_owned,
                save_dir: new_dir,
                only_files: selected_files,
                auto_quarantine: auto_q,
                items: items_arc,
                controls: ctrls_arc,
                paused,
                cancelled,
            };
            if is_file {
                engine.run_torrent_file(job, PathBuf::from(url)).await;
            } else {
                engine.run_torrent_url(job, url).await;
            }
        });
    }

    pub fn toggle_pause(&self, id: &str) {
        let mut torrent_action: Option<(usize, bool)> = None;
        if let Ok(ctrls) = self.controls.lock()
            && let Some(ctrl) = ctrls.get(id)
        {
            let was_paused = ctrl.paused.load(Ordering::Relaxed);
            let now_paused = !was_paused;
            ctrl.paused.store(now_paused, Ordering::Relaxed);
            if let Some(tid) = ctrl.torrent_id {
                torrent_action = Some((tid, now_paused));
            }
            if let Ok(mut list) = self.items.lock()
                && let Some(item) = list.iter_mut().find(|i| i.id == id)
                && (item.status == DownloadStatus::Downloading || item.status == DownloadStatus::Paused)
            {
                item.status = if now_paused {
                    DownloadStatus::Paused
                } else {
                    DownloadStatus::Downloading
                };
                if now_paused {
                    item.speed_bps = 0;
                }
            }
        }
        if let Some((tid, pause)) = torrent_action {
            let engine = Arc::clone(&self.torrent_engine);
            self.runtime.spawn(async move {
                engine.set_paused(tid, pause).await;
            });
        }
    }

    pub fn cancel_download(&self, id: &str) {
        if let Ok(ctrls) = self.controls.lock()
            && let Some(ctrl) = ctrls.get(id)
        {
            ctrl.cancelled.store(true, Ordering::Relaxed);
        }
        if let Ok(mut list) = self.items.lock()
            && let Some(item) = list.iter_mut().find(|i| i.id == id)
            && item.status != DownloadStatus::Completed
        {
            item.status = DownloadStatus::Cancelled;
            item.speed_bps = 0;
        }
    }

    pub fn restore_quarantined_download(&self, id: &str, allowed_download_root: &Path) -> Result<(), String> {
        let (q_path, orig_path) = self
            .items
            .lock()
            .map_err(|_| "lock poisoned".to_string())?
            .iter()
            .find(|i| i.id == id)
            .and_then(|i| {
                i.security.as_ref().and_then(|s| {
                    s.quarantine_path
                        .as_ref()
                        .map(|qp| (qp.clone(), s.original_path.clone()))
                })
            })
            .ok_or_else(|| "No quarantined payload found".to_string())?;

        crate::security::malware_scanner::restore_from_quarantine(
            &q_path,
            &orig_path,
            allowed_download_root,
        )?;
        if let Ok(mut list) = self.items.lock()
            && let Some(item) = list.iter_mut().find(|i| i.id == id)
        {
            item.save_path = orig_path;
            if let Some(ref mut sec) = item.security {
                sec.quarantined = false;
                sec.quarantine_path = None;
                sec.verdict = crate::security::malware_scanner::RiskVerdict::Dangerous;
                sec.indicators
                    .push("Restored manually from quarantine by user".to_string());
            }
        }
        Ok(())
    }

    pub fn delete_download_payload(&self, id: &str, allowed_download_root: &Path) {
        if let Ok(mut list) = self.items.lock()
            && let Some(pos) = list.iter().position(|i| i.id == id)
        {
            let item = list.remove(pos);
            if let Some(sec) = item.security {
                if let Some(qp) = sec.quarantine_path {
                    let _ = crate::security::malware_scanner::delete_quarantine_or_file(
                        &qp,
                        allowed_download_root,
                    );
                }
                if sec.original_path != item.save_path {
                    let _ = crate::security::malware_scanner::delete_quarantine_or_file(
                        &sec.original_path,
                        allowed_download_root,
                    );
                }
            }
            let _ = crate::security::malware_scanner::delete_quarantine_or_file(
                &item.save_path,
                allowed_download_root,
            );
        }
    }

    pub fn reveal_in_explorer(&self, id: &str) {
        let path_opt = self
            .items
            .lock()
            .ok()
            .and_then(|list| list.iter().find(|i| i.id == id).map(|i| i.save_path.clone()));
        if let Some(path) = path_opt {
            #[cfg(target_os = "windows")]
            {
                let p = Path::new(&path);
                if let Ok(canon) = std::fs::canonicalize(p) {
                    if canon.is_file() {
                        let _ = std::process::Command::new("explorer.exe")
                            .arg(format!("/select,{}", canon.display()))
                            .spawn();
                    } else if canon.is_dir() {
                        let _ = std::process::Command::new("explorer.exe")
                            .arg(&canon)
                            .spawn();
                    }
                } else if let Some(parent) = p.parent()
                    && let Ok(canon_parent) = std::fs::canonicalize(parent)
                {
                    let _ = std::process::Command::new("explorer.exe")
                        .arg(canon_parent)
                        .spawn();
                }
            }
            #[cfg(not(target_os = "windows"))]
            let _ = path;
        }
    }
}

pub fn sanitize_download_filename(raw: &str) -> String {
    let base = raw
        .rsplit(&['/', '\\'][..])
        .next()
        .unwrap_or("download.bin")
        .trim();

    let mut cleaned: String = base
        .chars()
        .filter(|c| !matches!(*c as u32, 0x202A..=0x202E | 0x2066..=0x2069 | 0x200E | 0x200F))
        .map(|c| {
            if c.is_control() || matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') {
                '_'
            } else {
                c
            }
        })
        .collect();

    cleaned = cleaned.trim_matches(|c| c == '.' || c == ' ').to_string();
    if cleaned.is_empty() {
        cleaned = "download.bin".to_string();
    }

    let first_dot_seg = cleaned
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    let reserved = [
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7",
        "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];
    if reserved.contains(&first_dot_seg.as_str()) {
        cleaned = format!("_{cleaned}");
    }

    // UTF-8 safe truncation preserving final extension so multi-byte filenames never panic or lose .ext
    if cleaned.len() > 180 {
        let ext = Path::new(&cleaned)
            .extension()
            .and_then(|e| e.to_str())
            .filter(|e| e.len() <= 20)
            .map(|e| format!(".{e}"))
            .unwrap_or_default();
        let max_stem_bytes = 180usize.saturating_sub(ext.len());
        let mut end = 0usize;
        for (idx, ch) in cleaned.char_indices() {
            if idx + ch.len_utf8() > max_stem_bytes {
                break;
            }
            end = idx + ch.len_utf8();
        }
        cleaned = format!("{}{}", cleaned[..end].trim_end_matches(['.', ' ']), ext);
    }
    cleaned
}

pub fn is_risky_executable(filename: &str) -> bool {
    let lower = filename.to_ascii_lowercase();
    [
        ".exe", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse", ".scr", ".hta", ".com",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
}

pub fn allocate_unique_path(dir: &Path, filename: &str) -> std::io::Result<PathBuf> {
    std::fs::create_dir_all(dir)?;
    let candidate = dir.join(filename);
    if OpenOptions::new().write(true).create_new(true).open(&candidate).is_ok() {
        return Ok(candidate);
    }

    let path_obj = Path::new(filename);
    let stem = path_obj
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("download");
    let ext = path_obj
        .extension()
        .and_then(|s| s.to_str())
        .map(|e| format!(".{e}"))
        .unwrap_or_default();

    for idx in 1..1000 {
        let next_name = format!("{stem} ({idx}){ext}");
        let next_path = dir.join(next_name);
        if OpenOptions::new().write(true).create_new(true).open(&next_path).is_ok() {
            return Ok(next_path);
        }
    }
    Ok(dir.join(format!("{}_{}", uuid::Uuid::new_v4(), filename)))
}

fn infer_filename_from_url(raw: &str) -> Option<String> {
    let parsed = Url::parse(raw).ok()?;
    let seg = parsed.path_segments()?.next_back()?;
    if seg.is_empty() {
        None
    } else {
        Some(seg.to_string())
    }
}

fn infer_magnet_name(magnet: &str) -> Option<String> {
    let parsed = Url::parse(magnet).ok()?;
    for (k, v) in parsed.query_pairs() {
        if k == "dn" && !v.trim().is_empty() {
            return Some(v.into_owned());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_traversal_ads_and_reserved_names() {
        assert_eq!(sanitize_download_filename("../../evil.exe"), "evil.exe");
        assert_eq!(sanitize_download_filename("file.txt:Zone.Identifier"), "file.txt_Zone.Identifier");
        assert_eq!(sanitize_download_filename("CON.txt"), "_CON.txt");
        assert!(is_risky_executable("invoice.pdf.exe"));
        assert!(!is_risky_executable("ubuntu-24.04.iso"));
    }
}
