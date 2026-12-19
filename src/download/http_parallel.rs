use super::{allocate_unique_path, DownloadItem, DownloadStatus};
use futures::stream::{FuturesUnordered, StreamExt};
use crate::security::url_guard::{
    is_known_ip_logger_host, is_private_or_loopback_host, is_private_or_reserved_ip,
};
use reqwest::header::{ACCEPT_RANGES, CONTENT_LENGTH, COOKIE, RANGE};
use reqwest::{Client, StatusCode};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use url::Url;

const CHUNK_WRITE_BUFFER_BYTES: usize = 1024 * 1024; // 1 MiB coalesced writes per stream

pub struct DownloadJob {
    pub id: String,
    pub url: String,
    pub save_dir: PathBuf,
    pub safe_name: String,
    pub raw_display_name: String,
    pub cookie_header: Option<String>,
    pub proxy_url: Option<String>,
    pub auto_quarantine: bool,
    pub requested_streams: usize,
    pub items: Arc<Mutex<Vec<DownloadItem>>>,
    pub paused: Arc<AtomicBool>,
    pub cancelled: Arc<AtomicBool>,
}

struct ChunkSpec<'a> {
    client: &'a Client,
    url: &'a str,
    cookie_header: Option<&'a str>,
    part_path: &'a Path,
    total_size: u64,
    streams: usize,
    downloaded_counter: &'a Arc<AtomicU64>,
    paused: &'a Arc<AtomicBool>,
    cancelled: &'a Arc<AtomicBool>,
}

struct RangeWorkerArgs {
    client: Client,
    url: String,
    cookie_header: Option<String>,
    file: Arc<File>,
    start: u64,
    end: u64,
    counter: Arc<AtomicU64>,
    paused: Arc<AtomicBool>,
    cancelled: Arc<AtomicBool>,
}

pub async fn run_parallel_download(job: DownloadJob) {
    let result = execute_download(&job).await;

    if let Err(err_msg) = result {
        if job.cancelled.load(Ordering::Relaxed) {
            return;
        }
        update_item(&job.items, &job.id, |item| {
            item.status = DownloadStatus::Failed;
            item.speed_bps = 0;
            item.error = Some(err_msg);
        });
    }
}

async fn execute_download(job: &DownloadJob) -> Result<(), String> {
    let parsed_initial = Url::parse(&job.url).map_err(|e| format!("invalid url: {e}"))?;
    let initial_host = parsed_initial
        .host_str()
        .ok_or_else(|| "missing host".to_string())?
        .to_string();
    let initial_origin = parsed_initial.origin().unicode_serialization();
    if is_known_ip_logger_host(&initial_host) {
        return Err(format!("Blocked known IP-logger domain: {initial_host}"));
    }
    let allow_local = is_private_or_loopback_host(&initial_host);

    // DNS rebinding guard: verify resolved host IPs are non-private before connecting (when external & no proxy)
    if !allow_local && job.proxy_url.is_none() {
        let port = parsed_initial.port_or_known_default().unwrap_or(443);
        if let Ok(addrs) = tokio::net::lookup_host((initial_host.as_str(), port)).await {
            for addr in addrs {
                if is_private_or_reserved_ip(addr.ip()) {
                    return Err("Blocked DNS resolution to private/loopback IP (SSRF protection)".into());
                }
            }
        }
    }

    let mut client_builder = Client::builder()
        .tcp_nodelay(true)
        .pool_max_idle_per_host(job.requested_streams.max(16))
        .connect_timeout(Duration::from_secs(20))
        .redirect(reqwest::redirect::Policy::custom(move |attempt| {
            if attempt.previous().len() > 8 {
                return attempt.error("Too many redirects");
            }
            if let Some(host) = attempt.url().host_str() {
                if is_known_ip_logger_host(host) {
                    return attempt.error("Blocked redirect to IP-logger domain");
                }
                if !allow_local && is_private_or_loopback_host(host) {
                    return attempt.error("Blocked redirect to private/loopback network");
                }
            }
            attempt.follow()
        }));
    if let Some(ref px) = job.proxy_url {
        let proxy = reqwest::Proxy::all(px).map_err(|e| format!("invalid proxy: {e}"))?;
        client_builder = client_builder.proxy(proxy);
    }
    let client = client_builder
        .build()
        .map_err(|e| format!("http client: {e}"))?;

    let (total_size, supports_ranges, final_url, expected_etag) =
        probe_server(&client, &job.url, &initial_origin, job.cookie_header.as_deref()).await?;

    if total_size > 64 * 1024 * 1024 * 1024u64 {
        return Err("Refusing absurdly large download (> 64 GiB Content-Length)".to_string());
    }
    let same_origin_final = Url::parse(&final_url)
        .ok()
        .is_some_and(|u| u.origin().unicode_serialization() == initial_origin);
    let safe_cookie = if same_origin_final {
        job.cookie_header.as_deref()
    } else {
        None
    };

    let final_path = allocate_unique_path(&job.save_dir, &job.safe_name)
        .map_err(|e| format!("create target: {e}"))?;
    let part_path = PathBuf::from(format!("{}.doompart", final_path.display()));

    let use_parallel = supports_ranges && total_size >= 512 * 1024 && job.requested_streams > 1;
    let active_streams = if use_parallel { job.requested_streams } else { 1 };

    update_item(&job.items, &job.id, |item| {
        item.save_path = final_path.to_string_lossy().to_string();
        item.total_bytes = total_size;
        item.streams = active_streams;
        item.status = DownloadStatus::Downloading;
    });

    let downloaded_counter = Arc::new(AtomicU64::new(0));
    let monitor_stop = Arc::new(AtomicBool::new(false));
    let monitor_handle = spawn_speed_monitor(
        job.id.clone(),
        Arc::clone(&job.items),
        Arc::clone(&downloaded_counter),
        Arc::clone(&monitor_stop),
    );

    let dl_res = if use_parallel {
        download_chunked(ChunkSpec {
            client: &client,
            url: &final_url,
            cookie_header: safe_cookie,
            part_path: &part_path,
            total_size,
            streams: active_streams,
            downloaded_counter: &downloaded_counter,
            paused: &job.paused,
            cancelled: &job.cancelled,
        }, expected_etag)
        .await
    } else {
        download_single_stream(
            &client,
            &final_url,
            safe_cookie,
            &part_path,
            &downloaded_counter,
            &job.paused,
            &job.cancelled,
        )
        .await
    };

    monitor_stop.store(true, Ordering::Relaxed);
    let _ = monitor_handle.await;

    if let Err(e) = dl_res {
        let _ = fs::remove_file(&part_path);
        let _ = fs::remove_file(&final_path);
        return Err(e);
    }

    if job.cancelled.load(Ordering::Relaxed) {
        let _ = fs::remove_file(&part_path);
        let _ = fs::remove_file(&final_path);
        return Ok(());
    }

    fs::rename(&part_path, &final_path).map_err(|e| format!("finalize file: {e}"))?;

    let final_size = fs::metadata(&final_path).map(|m| m.len()).unwrap_or(total_size);
    let scan_path = final_path.clone();
    let raw_name = job.raw_display_name.clone();
    let src_url = job.url.clone();
    let auto_q = job.auto_quarantine;
    let scan_res = tokio::task::spawn_blocking(move || {
        crate::security::malware_scanner::scan_and_protect_download(
            &scan_path,
            &raw_name,
            &src_url,
            auto_q,
        )
    })
    .await
    .ok();

    update_item(&job.items, &job.id, |item| {
        item.total_bytes = final_size;
        item.downloaded_bytes = final_size;
        item.speed_bps = 0;
        item.status = DownloadStatus::Completed;
        if let Some((report, sha_opt)) = scan_res {
            item.sha256 = sha_opt;
            item.risky_executable = item.risky_executable
                || report.verdict != crate::security::malware_scanner::RiskVerdict::Clean;
            if report.quarantined
                && let Some(ref qp) = report.quarantine_path
            {
                item.save_path = qp.clone();
            }
            item.security = Some(report);
        } else {
            item.sha256 = compute_sha256_hex(&final_path);
        }
    });

    Ok(())
}

async fn probe_server(
    client: &Client,
    url: &str,
    _initial_origin: &str,
    cookie_header: Option<&str>,
) -> Result<(u64, bool, String, Option<String>), String> {
    let mut req = client.head(url);
    if let Some(c) = cookie_header {
        req = req.header(COOKIE, c);
    }

    if let Ok(resp) = req.send().await
        && resp.status().is_success()
    {
        let final_u = resp.url().to_string();
        let etag = resp
            .headers()
            .get(reqwest::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let len = resp
            .headers()
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        let ranges = resp
            .headers()
            .get(ACCEPT_RANGES)
            .and_then(|v| v.to_str().ok())
            .map(|v| v.eq_ignore_ascii_case("bytes"))
            .unwrap_or(false);
        if len > 0 {
            return Ok((len, ranges, final_u, etag));
        }
    }

    let mut probe = client.get(url).header(RANGE, "bytes=0-0");
    if let Some(c) = cookie_header {
        probe = probe.header(COOKIE, c);
    }
    let resp = probe.send().await.map_err(|e| format!("probe failed: {e}"))?;
    let final_u = resp.url().to_string();
    let etag = resp
        .headers()
        .get(reqwest::header::ETAG)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    if resp.status() == StatusCode::PARTIAL_CONTENT
        && let Some(cr) = resp.headers().get("content-range").and_then(|v| v.to_str().ok())
        && let Some(total_str) = cr.rsplit('/').next()
        && let Ok(total) = total_str.parse::<u64>()
    {
        return Ok((total, true, final_u, etag));
    }

    let len = resp
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    Ok((len, false, final_u, etag))
}

#[cfg(windows)]
fn write_all_at(file: &File, offset: u64, data: &[u8]) -> std::io::Result<()> {
    use std::os::windows::fs::FileExt;
    let mut written = 0usize;
    while written < data.len() {
        let n = file.seek_write(&data[written..], offset + written as u64)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "seek_write returned 0 bytes",
            ));
        }
        written += n;
    }
    Ok(())
}

#[cfg(unix)]
fn write_all_at(file: &File, offset: u64, data: &[u8]) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    let mut written = 0usize;
    while written < data.len() {
        let n = file.write_at(&data[written..], offset + written as u64)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "write_at returned 0 bytes",
            ));
        }
        written += n;
    }
    Ok(())
}

async fn flush_chunk_buffer(file: &Arc<File>, offset: u64, data: Vec<u8>) -> Result<(), String> {
    if data.is_empty() {
        return Ok(());
    }
    let f = Arc::clone(file);
    tokio::task::spawn_blocking(move || write_all_at(&f, offset, &data))
        .await
        .map_err(|e| format!("write join: {e}"))?
        .map_err(|e| format!("disk write: {e}"))
}

async fn download_chunked(spec: ChunkSpec<'_>, expected_etag: Option<String>) -> Result<(), String> {
    let shared_file = {
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(spec.part_path)
            .map_err(|e| format!("preallocate part file: {e}"))?;
        file.set_len(spec.total_size)
            .map_err(|e| format!("set_len failed: {e}"))?;
        Arc::new(file)
    };

    let chunk_size = spec.total_size.div_ceil(spec.streams as u64).max(256 * 1024);
    let mut tasks = FuturesUnordered::new();

    let mut offset = 0u64;
    while offset < spec.total_size {
        let end = (offset + chunk_size - 1).min(spec.total_size - 1);
        let worker = RangeWorkerArgs {
            client: spec.client.clone(),
            url: spec.url.to_string(),
            cookie_header: spec.cookie_header.map(|s| s.to_string()),
            file: Arc::clone(&shared_file),
            start: offset,
            end,
            counter: Arc::clone(spec.downloaded_counter),
            paused: Arc::clone(spec.paused),
            cancelled: Arc::clone(spec.cancelled),
        };
        let etag_c = expected_etag.clone();
        tasks.push(tokio::spawn(async move {
            download_single_range_chunk(worker, etag_c).await
        }));
        offset = end + 1;
    }

    while let Some(joined) = tasks.next().await {
        match joined {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return Err(e),
            Err(e) => return Err(format!("chunk task panic: {e}")),
        }
    }

    // Ensure all worker handles finish cleanly and the shared file closes before rename
    drop(tasks);
    drop(shared_file);
    Ok(())
}

async fn download_single_range_chunk(
    w: RangeWorkerArgs,
    expected_etag: Option<String>,
) -> Result<(), String> {
    let mut cursor = w.start;
    let mut retries = 0usize;
    let mut buf: Vec<u8> = Vec::with_capacity(CHUNK_WRITE_BUFFER_BYTES);
    let mut buf_offset = cursor;

    while cursor <= w.end {
        if w.cancelled.load(Ordering::Relaxed) {
            return Ok(());
        }
        while w.paused.load(Ordering::Relaxed) {
            if !buf.is_empty() {
                let to_flush = std::mem::take(&mut buf);
                flush_chunk_buffer(&w.file, buf_offset, to_flush).await?;
                buf_offset = cursor;
            }
            if w.cancelled.load(Ordering::Relaxed) {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(120)).await;
        }

        let mut req = w
            .client
            .get(&w.url)
            .header(RANGE, format!("bytes={cursor}-{}", w.end));
        if let Some(ref c) = w.cookie_header {
            req = req.header(COOKIE, c);
        }

        let resp = match req.send().await {
            Ok(r) => r,
            Err(_e) if retries < 4 => {
                retries += 1;
                tokio::time::sleep(Duration::from_millis(300 * retries as u64)).await;
                continue;
            }
            Err(e) => return Err(format!("chunk request error: {e}")),
        };

        if resp.status() != StatusCode::PARTIAL_CONTENT {
            return Err(format!(
                "Server returned {} instead of 206 Partial Content",
                resp.status()
            ));
        }
        if let Some(ref exp) = expected_etag
            && let Some(actual) = resp
                .headers()
                .get(reqwest::header::ETAG)
                .and_then(|v| v.to_str().ok())
            && actual != exp
        {
            return Err("File ETag changed mid-download; aborted to prevent corruption".to_string());
        }

        let mut stream = resp.bytes_stream();
        while let Some(chunk_res) = stream.next().await {
            if w.cancelled.load(Ordering::Relaxed) {
                return Ok(());
            }
            while w.paused.load(Ordering::Relaxed) {
                if !buf.is_empty() {
                    let to_flush = std::mem::take(&mut buf);
                    flush_chunk_buffer(&w.file, buf_offset, to_flush).await?;
                    buf_offset = cursor;
                }
                if w.cancelled.load(Ordering::Relaxed) {
                    return Ok(());
                }
                tokio::time::sleep(Duration::from_millis(120)).await;
            }

            let bytes = match chunk_res {
                Ok(b) => b,
                Err(_e) if retries < 4 => {
                    if !buf.is_empty() {
                        let to_flush = std::mem::take(&mut buf);
                        flush_chunk_buffer(&w.file, buf_offset, to_flush).await?;
                        buf_offset = cursor;
                    }
                    retries += 1;
                    tokio::time::sleep(Duration::from_millis(250 * retries as u64)).await;
                    break;
                }
                Err(e) => return Err(format!("chunk stream error: {e}")),
            };

            let remaining = (w.end - cursor + 1) as usize;
            let slice_len = bytes.len().min(remaining);
            if slice_len > 0 {
                if buf.is_empty() {
                    buf_offset = cursor;
                }
                buf.extend_from_slice(&bytes[..slice_len]);
                cursor += slice_len as u64;
                w.counter.fetch_add(slice_len as u64, Ordering::Relaxed);

                if buf.len() >= CHUNK_WRITE_BUFFER_BYTES {
                    let to_flush = std::mem::replace(
                        &mut buf,
                        Vec::with_capacity(CHUNK_WRITE_BUFFER_BYTES),
                    );
                    flush_chunk_buffer(&w.file, buf_offset, to_flush).await?;
                    buf_offset = cursor;
                }
            }
        }
    }

    if !buf.is_empty() {
        flush_chunk_buffer(&w.file, buf_offset, buf).await?;
    }

    Ok(())
}

async fn download_single_stream(
    client: &Client,
    url: &str,
    cookie_header: Option<&str>,
    part_path: &Path,
    counter: &Arc<AtomicU64>,
    paused: &Arc<AtomicBool>,
    cancelled: &Arc<AtomicBool>,
) -> Result<(), String> {
    let mut req = client.get(url);
    if let Some(c) = cookie_header {
        req = req.header(COOKIE, c);
    }

    let resp = req.send().await.map_err(|e| format!("download failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("HTTP error {}", resp.status()));
    }

    let file = File::create(part_path).map_err(|e| format!("create file: {e}"))?;
    let mut writer = BufWriter::with_capacity(CHUNK_WRITE_BUFFER_BYTES, file);
    let mut stream = resp.bytes_stream();

    while let Some(chunk_res) = stream.next().await {
        if cancelled.load(Ordering::Relaxed) {
            return Ok(());
        }
        while paused.load(Ordering::Relaxed) {
            if cancelled.load(Ordering::Relaxed) {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(120)).await;
        }

        let bytes = chunk_res.map_err(|e| format!("stream read: {e}"))?;
        writer.write_all(&bytes).map_err(|e| format!("disk write: {e}"))?;
        counter.fetch_add(bytes.len() as u64, Ordering::Relaxed);
    }

    writer.flush().map_err(|e| format!("flush: {e}"))?;
    Ok(())
}

fn spawn_speed_monitor(
    id: String,
    items: Arc<Mutex<Vec<DownloadItem>>>,
    counter: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut last_bytes = 0u64;
        let mut last_tick = Instant::now();
        while !stop.load(Ordering::Relaxed) {
            tokio::time::sleep(Duration::from_millis(450)).await;
            if stop.load(Ordering::Relaxed) {
                break;
            }
            let now = Instant::now();
            let dt = now.duration_since(last_tick).as_secs_f64().max(0.1);
            let cur = counter.load(Ordering::Relaxed);
            let delta = cur.saturating_sub(last_bytes);
            let bps = ((delta as f64) / dt) as u64;
            last_bytes = cur;
            last_tick = now;

            update_item(&items, &id, |item| {
                if item.status == DownloadStatus::Downloading {
                    item.downloaded_bytes = cur;
                    item.speed_bps = bps;
                }
            });
        }
    })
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

fn compute_sha256_hex(path: &Path) -> Option<String> {
    let mut file = File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    Some(digest.iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn parallel_range_downloader_reassembles_and_hashes_accurately() {
        let payload: Vec<u8> = (0..(1200 * 1024)).map(|i| (i % 251) as u8).collect();
        let expected_hash = {
            let mut h = Sha256::new();
            h.update(&payload);
            h.finalize().iter().map(|b| format!("{b:02x}")).collect::<String>()
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let payload_arc = Arc::new(payload);

        let server_payload = Arc::clone(&payload_arc);
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let data = Arc::clone(&server_payload);
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let Ok(n) = sock.read(&mut buf).await else {
                        return;
                    };
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if req.starts_with("HEAD ") {
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nAccept-Ranges: bytes\r\nConnection: close\r\n\r\n",
                            data.len()
                        );
                        let _ = sock.write_all(hdr.as_bytes()).await;
                    } else if let Some(range_line) = req.lines().find(|l| l.to_ascii_lowercase().starts_with("range:")) {
                        let r = range_line.split(':').nth(1).unwrap().trim().trim_start_matches("bytes=");
                        let mut parts = r.split('-');
                        let start: usize = parts.next().unwrap().parse().unwrap();
                        let end: usize = parts.next().unwrap().parse().unwrap();
                        let slice = &data[start..=end];
                        let hdr = format!(
                            "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {}-{}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            start, end, data.len(), slice.len()
                        );
                        let _ = sock.write_all(hdr.as_bytes()).await;
                        let _ = sock.write_all(slice).await;
                    }
                });
            }
        });

        let tmp_dir = std::env::temp_dir().join(format!("sentry_dl_test_{}", uuid::Uuid::new_v4()));
        let items = Arc::new(Mutex::new(vec![DownloadItem {
            id: "test1".into(),
            kind: "http".into(),
            name: "test.bin".into(),
            url: format!("http://{addr}/test.bin"),
            save_path: String::new(),
            total_bytes: 0,
            downloaded_bytes: 0,
            speed_bps: 0,
            upload_speed_bps: 0,
            peers: 0,
            streams: 6,
            status: DownloadStatus::Connecting,
            info_hash: None,
            files: Vec::new(),
            sha256: None,
            risky_executable: false,
            security: None,
            error: None,
        }]));
        let paused = Arc::new(AtomicBool::new(false));
        let cancelled = Arc::new(AtomicBool::new(false));

        run_parallel_download(DownloadJob {
            id: "test1".into(),
            url: format!("http://{addr}/test.bin"),
            save_dir: tmp_dir.clone(),
            safe_name: "test.bin".into(),
            raw_display_name: "test.bin".into(),
            cookie_header: None,
            proxy_url: None,
            auto_quarantine: false,
            requested_streams: 6,
            items: Arc::clone(&items),
            paused,
            cancelled,
        })
        .await;

        let snapshot = items.lock().unwrap().clone();
        assert_eq!(snapshot[0].status, DownloadStatus::Completed);
        assert_eq!(snapshot[0].sha256.as_deref(), Some(expected_hash.as_str()));
        assert_eq!(snapshot[0].streams, 6);

        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
