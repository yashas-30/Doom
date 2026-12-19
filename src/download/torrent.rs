use super::{DownloadFileEntry, DownloadItem, DownloadStatus, DownloadTaskControl, TorrentPreview};
use crate::security::malware_scanner::{
    assess_torrent_manifest, check_torrent_file_entry, scan_and_protect_download, RiskVerdict,
    ScanReport,
};
use librqbit::api::TorrentIdOrHash;
use librqbit::{AddTorrent, AddTorrentOptions, AddTorrentResponse, Session, SessionOptions};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::runtime::Runtime;
use tokio::sync::Mutex as AsyncMutex;

pub struct TorrentJob {
    pub id: String,
    pub save_dir: PathBuf,
    pub only_files: Option<Vec<usize>>,
    pub auto_quarantine: bool,
    pub items: Arc<Mutex<Vec<DownloadItem>>>,
    pub controls: Arc<Mutex<HashMap<String, DownloadTaskControl>>>,
    pub paused: Arc<AtomicBool>,
    pub cancelled: Arc<AtomicBool>,
}

pub struct TorrentEngine {
    #[allow(dead_code)]
    runtime: Arc<Runtime>,
    default_dir: PathBuf,
    session: AsyncMutex<Option<Arc<Session>>>,
}

impl TorrentEngine {
    pub fn new(runtime: Arc<Runtime>, default_dir: PathBuf) -> Self {
        Self {
            runtime,
            default_dir,
            session: AsyncMutex::new(None),
        }
    }

    async fn get_or_init_session(&self, save_dir: &Path) -> Result<Arc<Session>, String> {
        let mut guard = self.session.lock().await;
        if let Some(ref s) = *guard {
            return Ok(Arc::clone(s));
        }

        let target = if save_dir.as_os_str().is_empty() {
            &self.default_dir
        } else {
            save_dir
        };
        let _ = std::fs::create_dir_all(target);

        let opts = SessionOptions::default();
        let s = Session::new_with_opts(target.to_path_buf(), opts)
            .await
            .map_err(|e| format!("Failed to initialize BitTorrent engine: {e}"))?;
        *guard = Some(Arc::clone(&s));
        Ok(s)
    }

    /// Inspects magnet URI or `.torrent` file metadata WITHOUT downloading payload files (`list_only: true`)
    /// and runs pre-download security & path-traversal checks.
    pub async fn inspect_preview(
        &self,
        preview_id: String,
        source: String,
        is_file: bool,
        save_dir: PathBuf,
    ) -> TorrentPreview {
        let save_dir_str = save_dir.to_string_lossy().to_string();
        let (fallback_name, parsed_hash, parsed_trackers) = if is_file {
            let fname = Path::new(&source)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("Torrent File")
                .to_string();
            (fname, String::new(), Vec::new())
        } else {
            parse_magnet_metadata(&source)
        };

        let session = match self.get_or_init_session(&save_dir).await {
            Ok(s) => s,
            Err(e) => {
                return TorrentPreview {
                    preview_id,
                    source,
                    is_file,
                    loading: false,
                    ready: false,
                    error: Some(e),
                    name: fallback_name,
                    info_hash: parsed_hash,
                    total_bytes: 0,
                    seen_peers: 0,
                    trackers: parsed_trackers,
                    save_dir: save_dir_str,
                    files: Vec::new(),
                    security: None,
                };
            }
        };

        let bytes_opt = if is_file {
            match tokio::fs::metadata(&source).await {
                Ok(m) if m.len() <= 20 * 1024 * 1024 => match tokio::fs::read(&source).await {
                    Ok(b) => Some(b),
                    Err(e) => {
                        return TorrentPreview {
                            preview_id,
                            source,
                            is_file,
                            loading: false,
                            ready: false,
                            error: Some(format!("Failed reading .torrent file: {e}")),
                            name: fallback_name,
                            info_hash: parsed_hash,
                            total_bytes: 0,
                            seen_peers: 0,
                            trackers: parsed_trackers,
                            save_dir: save_dir_str,
                            files: Vec::new(),
                            security: None,
                        };
                    }
                },
                Ok(_) => {
                    return TorrentPreview {
                        preview_id,
                        source,
                        is_file,
                        loading: false,
                        ready: false,
                        error: Some("Refused oversized .torrent file (>20 MiB)".to_string()),
                        name: fallback_name,
                        info_hash: parsed_hash,
                        total_bytes: 0,
                        seen_peers: 0,
                        trackers: parsed_trackers,
                        save_dir: save_dir_str,
                        files: Vec::new(),
                        security: None,
                    };
                }
                Err(e) => {
                    return TorrentPreview {
                        preview_id,
                        source,
                        is_file,
                        loading: false,
                        ready: false,
                        error: Some(format!("Cannot access .torrent file: {e}")),
                        name: fallback_name,
                        info_hash: parsed_hash,
                        total_bytes: 0,
                        seen_peers: 0,
                        trackers: parsed_trackers,
                        save_dir: save_dir_str,
                        files: Vec::new(),
                        security: None,
                    };
                }
            }
        } else {
            None
        };

        let add = if let Some(ref b) = bytes_opt {
            AddTorrent::from_bytes(b.clone())
        } else {
            AddTorrent::from_url(&source)
        };

        let opts = AddTorrentOptions {
            list_only: true,
            output_folder: Some(save_dir_str.clone()),
            ..Default::default()
        };

        let res = tokio::time::timeout(
            Duration::from_secs(25),
            session.add_torrent(add, Some(opts)),
        )
        .await;

        match res {
            Ok(Ok(AddTorrentResponse::ListOnly(resp))) => {
                let info_hash = resp.info_hash.as_string();
                let name = resp
                    .info
                    .name()
                    .map(|n| sanitize_torrent_display_name(&n))
                    .unwrap_or_else(|| fallback_name.clone());
                let raw_files: Vec<(String, u64)> = resp
                    .info
                    .iter_file_details()
                    .map(|d| (d.filename.to_string(), d.len))
                    .collect();
                let total_bytes: u64 = raw_files.iter().map(|(_, s)| *s).sum();
                let assessment = assess_torrent_manifest(&name, &raw_files, &parsed_trackers);
                let files: Vec<DownloadFileEntry> = assessment
                    .file_risks
                    .iter()
                    .map(|fr| {
                        let traversal_blocked = fr.path.contains("..")
                            || fr.path.starts_with('/')
                            || fr.path.starts_with('\\')
                            || fr.path.contains(':');
                        DownloadFileEntry {
                            index: fr.index,
                            path: fr.path.clone(),
                            size: fr.size,
                            downloaded_bytes: 0,
                            included: !traversal_blocked,
                            risky: fr.risky,
                            risk_reason: fr.reason.clone(),
                        }
                    })
                    .collect();

                TorrentPreview {
                    preview_id,
                    source,
                    is_file,
                    loading: false,
                    ready: true,
                    error: None,
                    name,
                    info_hash,
                    total_bytes,
                    seen_peers: resp.seen_peers.len(),
                    trackers: parsed_trackers,
                    save_dir: save_dir_str,
                    files,
                    security: Some(assessment),
                }
            }
            Ok(Ok(AddTorrentResponse::Added(_, handle) | AddTorrentResponse::AlreadyManaged(_, handle))) => {
                let info_hash = handle.info_hash().as_string();
                let name = handle
                    .name()
                    .map(|n| sanitize_torrent_display_name(&n))
                    .unwrap_or(fallback_name);
                let trackers: Vec<String> = handle
                    .shared()
                    .trackers
                    .iter()
                    .map(|u| u.to_string())
                    .collect();
                let only_opt = handle.only_files();
                let mut raw_files = Vec::new();
                if let Some(meta) = handle.metadata.load().as_ref() {
                    for d in meta.info.iter_file_details() {
                        raw_files.push((d.filename.to_string(), d.len));
                    }
                }
                let total_bytes: u64 = raw_files.iter().map(|(_, s)| *s).sum();
                let assessment = assess_torrent_manifest(&name, &raw_files, &trackers);
                let files: Vec<DownloadFileEntry> = assessment
                    .file_risks
                    .iter()
                    .map(|fr| DownloadFileEntry {
                        index: fr.index,
                        path: fr.path.clone(),
                        size: fr.size,
                        downloaded_bytes: 0,
                        included: only_opt
                            .as_ref()
                            .map(|o| o.contains(&fr.index))
                            .unwrap_or(true),
                        risky: fr.risky,
                        risk_reason: fr.reason.clone(),
                    })
                    .collect();

                TorrentPreview {
                    preview_id,
                    source,
                    is_file,
                    loading: false,
                    ready: true,
                    error: None,
                    name,
                    info_hash,
                    total_bytes,
                    seen_peers: 0,
                    trackers: if trackers.is_empty() {
                        parsed_trackers
                    } else {
                        trackers
                    },
                    save_dir: save_dir_str,
                    files,
                    security: Some(assessment),
                }
            }
            Ok(Err(e)) => TorrentPreview {
                preview_id,
                source,
                is_file,
                loading: false,
                ready: false,
                error: Some(format!("Failed inspecting torrent metadata: {e}")),
                name: fallback_name,
                info_hash: parsed_hash,
                total_bytes: 0,
                seen_peers: 0,
                trackers: parsed_trackers,
                save_dir: save_dir_str,
                files: Vec::new(),
                security: None,
            },
            Err(_) => TorrentPreview {
                preview_id,
                source,
                is_file,
                loading: false,
                ready: false,
                error: Some(
                    "Timed out fetching peer metadata from DHT/trackers. You can still retry or start downloading to wait for peers.".to_string(),
                ),
                name: fallback_name,
                info_hash: parsed_hash,
                total_bytes: 0,
                seen_peers: 0,
                trackers: parsed_trackers,
                save_dir: save_dir_str,
                files: Vec::new(),
                security: None,
            },
        }
    }

    pub async fn run_torrent_url(&self, job: TorrentJob, magnet_or_url: String) {
        let add = AddTorrent::from_url(&magnet_or_url);
        self.execute_torrent_add(job, add).await;
    }

    pub async fn run_torrent_file(&self, job: TorrentJob, torrent_path: PathBuf) {
        match tokio::fs::read(&torrent_path).await {
            Ok(bytes) => {
                let add = AddTorrent::from_bytes(bytes);
                self.execute_torrent_add(job, add).await;
            }
            Err(e) => {
                update_item(&job.items, &job.id, |item| {
                    item.status = DownloadStatus::Failed;
                    item.error = Some(format!("Read .torrent file failed: {e}"));
                });
            }
        }
    }

    async fn execute_torrent_add(&self, job: TorrentJob, add: AddTorrent<'_>) {
        let session = match self.get_or_init_session(&job.save_dir).await {
            Ok(s) => s,
            Err(e) => {
                update_item(&job.items, &job.id, |item| {
                    item.status = DownloadStatus::Failed;
                    item.error = Some(e);
                });
                return;
            }
        };

        let is_paused_init = job.paused.load(Ordering::Relaxed);
        let opts = AddTorrentOptions {
            paused: is_paused_init,
            overwrite: true,
            only_files: job.only_files.clone(),
            output_folder: Some(job.save_dir.to_string_lossy().to_string()),
            ..Default::default()
        };

        let added = match session.add_torrent(add, Some(opts)).await {
            Ok(resp) => resp,
            Err(e) => {
                update_item(&job.items, &job.id, |item| {
                    item.status = DownloadStatus::Failed;
                    item.error = Some(format!("Torrent error: {e}"));
                });
                return;
            }
        };

        let (tid, handle) = match added {
            AddTorrentResponse::Added(tid, h) | AddTorrentResponse::AlreadyManaged(tid, h) => (tid, h),
            AddTorrentResponse::ListOnly(_) => return,
        };

        if let Ok(mut ctrls) = job.controls.lock()
            && let Some(ctrl) = ctrls.get_mut(&job.id)
        {
            ctrl.torrent_id = Some(tid);
        }

        let info_hash = handle.info_hash().as_string();
        let raw_name = handle.name().unwrap_or_else(|| format!("Torrent #{tid}"));
        let display_name = sanitize_torrent_display_name(&raw_name);
        let _ = std::fs::create_dir_all(&job.save_dir);
        let actual_output_dir = job.save_dir.clone();
        update_item(&job.items, &job.id, |item| {
            item.name = display_name.clone();
            item.info_hash = Some(info_hash.clone());
            item.save_path = actual_output_dir.to_string_lossy().to_string();
            item.status = if is_paused_init {
                DownloadStatus::Paused
            } else {
                DownloadStatus::Downloading
            };
        });

        let mut last_scanned = false;

        loop {
            if job.cancelled.load(Ordering::Relaxed) {
                let _ = session.delete(TorrentIdOrHash::Id(tid), false).await;
                break;
            }

            let stats = handle.stats();
            let is_paused = job.paused.load(Ordering::Relaxed);
            let dl_bps = stats
                .live
                .as_ref()
                .map(|l| (l.download_speed.mbps * 1_000_000.0 / 8.0) as u64)
                .unwrap_or(0);
            let ul_bps = stats
                .live
                .as_ref()
                .map(|l| (l.upload_speed.mbps * 1_000_000.0 / 8.0) as u64)
                .unwrap_or(0);
            let peers = stats
                .live
                .as_ref()
                .map(|l| l.snapshot.peer_stats.live as usize)
                .unwrap_or(0);

            let live_only = handle.only_files();
            let live_files: Vec<DownloadFileEntry> = handle
                .metadata
                .load()
                .as_ref()
                .map(|meta| {
                    meta.info
                        .iter_file_details()
                        .enumerate()
                        .map(|(idx, d)| {
                            let path_str = d.filename.to_string();
                            let dl = stats.file_progress.get(idx).copied().unwrap_or(0);
                            let (risky, _, risk_reason) =
                                check_torrent_file_entry(&path_str, d.len);
                            let included = live_only
                                .as_ref()
                                .map(|o| o.contains(&idx))
                                .unwrap_or(true);
                            DownloadFileEntry {
                                index: idx,
                                path: path_str,
                                size: d.len,
                                downloaded_bytes: dl.min(d.len),
                                included,
                                risky,
                                risk_reason,
                            }
                        })
                        .collect()
                })
                .unwrap_or_default();

            let any_selected = live_files.is_empty() || live_files.iter().any(|f| f.included);

            update_item(&job.items, &job.id, |item| {
                if let Some(n) = handle.name() {
                    item.name = sanitize_torrent_display_name(&n);
                }
                item.total_bytes = stats.total_bytes;
                item.downloaded_bytes = stats.progress_bytes;
                item.speed_bps = if is_paused { 0 } else { dl_bps };
                item.upload_speed_bps = if is_paused { 0 } else { ul_bps };
                item.peers = peers;
                if !live_files.is_empty() {
                    item.files = live_files.clone();
                    item.risky_executable = live_files.iter().any(|f| f.included && f.risky);
                }
                if stats.finished && any_selected {
                    item.status = DownloadStatus::Completed;
                    item.speed_bps = 0;
                } else if is_paused || !any_selected {
                    item.status = DownloadStatus::Paused;
                    item.speed_bps = 0;
                } else {
                    item.status = DownloadStatus::Downloading;
                }
            });

            if stats.finished && any_selected && !last_scanned {
                last_scanned = true;
                let selected_paths: Vec<(String, PathBuf)> = live_files
                    .iter()
                    .filter(|f| f.included)
                    .filter_map(|f| {
                        let candidate = actual_output_dir.join(&f.path);
                        let base_canon = std::fs::canonicalize(&actual_output_dir).ok()?;
                        let file_canon = std::fs::canonicalize(&candidate).ok()?;
                        if file_canon.starts_with(&base_canon) && file_canon.is_file() {
                            Some((f.path.clone(), file_canon))
                        } else {
                            None
                        }
                    })
                    .collect();

                if !selected_paths.is_empty() {
                    let auto_q = job.auto_quarantine;
                    let out_dir_str = actual_output_dir.to_string_lossy().to_string();
                    let scan_res = tokio::task::spawn_blocking(move || {
                        scan_selected_torrent_files(&selected_paths, &out_dir_str, auto_q)
                    })
                    .await
                    .ok();
                    if let Some((report, first_sha)) = scan_res {
                        update_item(&job.items, &job.id, |item| {
                            if first_sha.is_some() {
                                item.sha256 = first_sha;
                            }
                            item.risky_executable = report.verdict != RiskVerdict::Clean;
                            if report.quarantined
                                && let Some(ref qp) = report.quarantine_path
                            {
                                item.save_path = qp.clone();
                            }
                            item.security = Some(report);
                        });
                    }
                }
            } else if !stats.finished {
                // Reset scan flag if user newly selects extra files dynamically in Downloads
                last_scanned = false;
            }

            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    pub async fn set_paused(&self, tid: usize, pause: bool) {
        let guard = self.session.lock().await;
        if let Some(ref session) = *guard
            && let Some(handle) = session.get(TorrentIdOrHash::Id(tid))
        {
            if pause {
                let _ = session.pause(&handle).await;
            } else {
                let _ = session.unpause(&handle).await;
            }
        }
    }

    pub async fn update_only_files(&self, tid: usize, selected_files: Vec<usize>) {
        let guard = self.session.lock().await;
        if let Some(ref session) = *guard
            && let Some(handle) = session.get(TorrentIdOrHash::Id(tid))
        {
            let set: HashSet<usize> = selected_files.into_iter().collect();
            let _ = session.update_only_files(&handle, &set).await;
        }
    }

    pub async fn remove_torrent_keep_files(&self, tid: usize) {
        let guard = self.session.lock().await;
        if let Some(ref session) = *guard {
            let _ = session.delete(TorrentIdOrHash::Id(tid), false).await;
        }
    }
}

fn scan_selected_torrent_files(
    selected_paths: &[(String, PathBuf)],
    base_dir_str: &str,
    auto_quarantine: bool,
) -> (ScanReport, Option<String>) {
    let mut max_score = 0u8;
    let mut max_entropy = 0.0f64;
    let mut indicators = Vec::new();
    let mut any_quarantined = false;
    let mut first_q_path: Option<String> = None;
    let mut first_sha: Option<String> = None;
    let mut any_zone = false;

    for (rel_path, canon_file) in selected_paths {
        let short_name = rel_path.rsplit(&['/', '\\'][..]).next().unwrap_or(rel_path);
        let (rep, sha) = scan_and_protect_download(
            canon_file,
            short_name,
            "bittorrent://payload",
            auto_quarantine,
        );
        if first_sha.is_none() && sha.is_some() {
            first_sha = sha;
        }
        any_zone = any_zone || rep.zone_marked;
        max_score = max_score.max(rep.risk_score);
        if rep.entropy > max_entropy {
            max_entropy = rep.entropy;
        }
        if rep.quarantined {
            any_quarantined = true;
            if first_q_path.is_none() {
                first_q_path = rep.quarantine_path.clone();
            }
        }
        if rep.verdict != RiskVerdict::Clean {
            for ind in rep.indicators.into_iter().take(3) {
                if indicators.len() < 12 {
                    indicators.push(format!("[{short_name}] {ind}"));
                }
            }
        }
    }

    let verdict = if any_quarantined {
        RiskVerdict::Quarantined
    } else if max_score >= 70 {
        RiskVerdict::Dangerous
    } else if max_score >= 25 {
        RiskVerdict::Caution
    } else {
        RiskVerdict::Clean
    };

    if indicators.is_empty() {
        indicators.push("All selected torrent payload files passed offline inspection".to_string());
    }

    (
        ScanReport {
            verdict,
            risk_score: max_score,
            detected_type: format!("BitTorrent ({} selected files)", selected_paths.len()),
            entropy: (max_entropy * 100.0).round() / 100.0,
            indicators,
            quarantined: any_quarantined,
            quarantine_path: first_q_path,
            original_path: base_dir_str.to_string(),
            scanned_files: selected_paths.len(),
            zone_marked: any_zone,
        },
        first_sha,
    )
}

fn parse_magnet_metadata(magnet: &str) -> (String, String, Vec<String>) {
    let mut name = "Magnet Torrent".to_string();
    let mut info_hash = String::new();
    let mut trackers = Vec::new();
    if let Ok(parsed) = url::Url::parse(magnet) {
        for (k, v) in parsed.query_pairs() {
            match k.as_ref() {
                "dn" if !v.trim().is_empty() => name = sanitize_torrent_display_name(&v),
                "xt" => {
                    if let Some(h) = v.strip_prefix("urn:btih:") {
                        info_hash = h.to_ascii_lowercase();
                    }
                }
                "tr" if !v.trim().is_empty() => trackers.push(v.into_owned()),
                _ => {}
            }
        }
    }
    (name, info_hash, trackers)
}

pub fn sanitize_torrent_display_name(raw: &str) -> String {
    let cleaned = super::sanitize_download_filename(raw);
    if cleaned.is_empty() {
        "torrent_payload".to_string()
    } else {
        cleaned
    }
}

fn update_item<F>(items: &Arc<Mutex<Vec<DownloadItem>>>, id: &str, f: F)
where
    F: FnOnce(&mut DownloadItem),
{
    if let Ok(mut list) = items.lock()
        && let Some(item) = list.iter_mut().find(|i| i.id == id)
    {
        f(item);
    }
}
