use crate::config::{app_data_root, webview_profile_dir, SearchEngine, SentryConfig};
use crate::download::http_parallel::{run_parallel_download, DownloadJob};
use crate::download::{is_risky_executable, sanitize_download_filename, DownloadItem, DownloadStatus};
use crate::security::adblock_engine::{is_tracking_cookie_name, SentryAdblocker};
use crate::security::scriptlets::build_document_init_script;
use crate::security::url_guard::{
    detect_homograph_warning, parse_omnibox_input, strip_tracking_params, OmniboxResolution,
};
use crate::security::vault::EncryptedVault;
use crate::ui::handle_doom_protocol;
use http::Request;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::runtime::Runtime;

#[derive(Debug, Clone, Serialize)]
pub struct DiagnosticCheck {
    pub id: String,
    pub subsystem: String,
    pub name: String,
    pub status: String, // "PASS" | "FAIL" | "WARN"
    pub latency_ms: f64,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct IpcLogEntry {
    pub ts_unix: i64,
    pub cmd: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DevToolsReport {
    pub app_version: String,
    pub build_profile: String,
    pub webview2_version: String,
    pub display_summary: String,
    pub data_root: String,
    pub config_path: String,
    pub vault_db_path: String,
    pub vault_db_bytes: u64,
    pub profile_dir: String,
    pub ephemeral_dir: String,
    pub custom_rules_count: usize,
    pub builtin_rules_count: usize,
    pub checks: Vec<DiagnosticCheck>,
    pub passed: usize,
    pub failed: usize,
    pub warned: usize,
    pub last_run_unix: i64,
    pub ipc_log: Vec<IpcLogEntry>,
}

pub fn run_all_self_tests(
    runtime: &Arc<Runtime>,
    adblocker: &SentryAdblocker,
    vault: &EncryptedVault,
    _config: &SentryConfig,
    display_summary: String,
    ipc_log: &[IpcLogEntry],
) -> DevToolsReport {
    let mut checks = Vec::new();

    // 1. Chromium Embedded Framework (CEF) Runtime check (Zero Microsoft Edge WebView2)
    let t0 = Instant::now();
    let api_ver = cef::sys::CEF_API_VERSION_LAST;
    let exe_dir_has_cef = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("libcef.dll").exists()))
        .unwrap_or(false);
    let cef_dir_ok = cef::sys::get_cef_dir()
        .map(|d| d.join("libcef.dll").exists())
        .unwrap_or(false);
    let wv_ok = exe_dir_has_cef || cef_dir_ok;
    let wv_ver = if wv_ok {
        format!("Chromium CEF (API v{api_ver})")
    } else {
        "Missing: libcef.dll not found".to_string()
    };
    checks.push(DiagnosticCheck {
        id: "cef_runtime".into(),
        subsystem: "Engine".into(),
        name: "Browser Engine (Chromium)".into(),
        status: if wv_ok { "PASS" } else { "FAIL" }.into(),
        latency_ms: elapsed_ms(t0),
        detail: format!("Active: {wv_ver}"),
    });

    // 2. Adblock & Auth Safelist check
    let t1 = Instant::now();
    let ad_blocked = adblocker.should_block_request_readonly(
        "https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js",
        "https://example.com/",
        "script",
        true,
        true,
    );
    let cookie_blocked = adblocker.should_block_request_readonly(
        "https://cdn.cookielaw.org/scripttemplates/otSDKStub.js",
        "https://example.com/",
        "script",
        true,
        true,
    );
    let oauth_allowed = !adblocker.should_block_request_readonly(
        "https://accounts.google.com/gsi/client",
        "https://github.com/login",
        "script",
        true,
        true,
    );
    let stripe_allowed = !adblocker.should_block_request_readonly(
        "https://js.stripe.com/v3/",
        "https://shop.example.com/checkout",
        "script",
        true,
        true,
    );
    let cookie_fw_ok = is_tracking_cookie_name("_ga")
        && is_tracking_cookie_name("_fbp")
        && !is_tracking_cookie_name("sessionid")
        && !is_tracking_cookie_name("OptanonConsent");
    let ad_ok = ad_blocked && cookie_blocked && oauth_allowed && stripe_allowed && cookie_fw_ok;
    checks.push(DiagnosticCheck {
        id: "adblock_safelist".into(),
        subsystem: "Shield".into(),
        name: "Ad, Cookie & Sign-In Filter".into(),
        status: if ad_ok { "PASS" } else { "FAIL" }.into(),
        latency_ms: elapsed_ms(t1),
        detail: format!(
            "Ad={ad_blocked}, CookieCMP={cookie_blocked}, OAuthSafe={oauth_allowed}, CheckoutSafe={stripe_allowed}"
        ),
    });

    // 3. URL Guard & Homograph Detector
    let t2 = Instant::now();
    let js_blocked = matches!(
        parse_omnibox_input("javascript:alert(1)", &SearchEngine::Google, true),
        OmniboxResolution::BlockedDangerous(_)
    );
    let stripped = strip_tracking_params("https://example.com/?a=1&utm_source=x&fbclid=y");
    let oauth_preserved = strip_tracking_params(
        "https://accounts.google.com/o/oauth2/auth?state=abc&utm_source=keep",
    )
    .contains("utm_source=keep");
    let homograph = detect_homograph_warning("https://xn--pple-43d.com/").is_some();
    let url_ok = js_blocked && stripped == "https://example.com/?a=1" && oauth_preserved && homograph;
    checks.push(DiagnosticCheck {
        id: "url_guard".into(),
        subsystem: "Security".into(),
        name: "Link & Lookalike Domain Guard".into(),
        status: if url_ok { "PASS" } else { "FAIL" }.into(),
        latency_ms: elapsed_ms(t2),
        detail: format!(
            "JSBlocked={js_blocked}, TrackerStripped={}, OAuthPreserved={oauth_preserved}, Homograph={homograph}",
            stripped == "https://example.com/?a=1"
        ),
    });

    // 4. Pre-Document Scriptlets Engine
    let t3 = Instant::now();
    let script = build_document_init_script(true, true, true, true, true, true, true, "diag_token");
    let script_ok = script.contains("fuckAdBlock")
        && script.contains("#onetrust-banner-sdk")
        && script.contains("accounts.google.com")
        && script.contains("RTCPeerConnection")
        && script.contains("sanitizeStatsReport")
        && script.contains("getGamepads")
        && script.contains("requestMIDIAccess")
        && script.contains("HTMLIFrameElement");
    checks.push(DiagnosticCheck {
        id: "scriptlets".into(),
        subsystem: "Shield".into(),
        name: "Page Protection Scripts".into(),
        status: if script_ok { "PASS" } else { "FAIL" }.into(),
        latency_ms: elapsed_ms(t3),
        detail: format!("Bundle size: {} bytes", script.len()),
    });

    // 4b. Anti-IP, Device Permission Gate & Offline Malware Entropy Engine
    let t_sec = Instant::now();
    let ip_guard_ok = crate::security::url_guard::is_known_ip_logger_host("grabify.link")
        && crate::security::url_guard::is_third_party_ip_probe_host("api64.ipify.org", "example.com")
        && !crate::security::url_guard::is_third_party_ip_probe_host("ipinfo.io", "ipinfo.io")
        && crate::security::url_guard::is_private_or_loopback_host("192.168.1.1");
    let ent_ok = crate::security::malware_scanner::shannon_entropy(b"AAAAAA") == 0.0
        && crate::security::malware_scanner::shannon_entropy(&(0u8..=255u8).collect::<Vec<_>>()) > 7.9;
    checks.push(DiagnosticCheck {
        id: "security_hardening".into(),
        subsystem: "Security".into(),
        name: "Anti-IP & Malware Engine".into(),
        status: if ip_guard_ok && ent_ok { "PASS" } else { "FAIL" }.into(),
        latency_ms: elapsed_ms(t_sec),
        detail: format!("AntiIP={ip_guard_ok}, EntropyEngine={ent_ok}"),
    });

    // 5. Encrypted History Vault (AES-256-GCM + DPAPI / Argon2id)
    let t4 = Instant::now();
    let v_status = vault.status();
    let db_path = vault.db_file_path().to_path_buf();
    let db_size = fs::metadata(&db_path).map(|m| m.len()).unwrap_or(0);
    let vault_ok = db_path.exists() && (v_status.unlocked || v_status.has_passphrase);
    checks.push(DiagnosticCheck {
        id: "encrypted_vault".into(),
        subsystem: "Privacy".into(),
        name: "Encrypted History Storage".into(),
        status: if vault_ok {
            if v_status.unlocked { "PASS" } else { "WARN" }
        } else {
            "FAIL"
        }
        .into(),
        latency_ms: elapsed_ms(t4),
        detail: format!(
            "Unlocked={}, Passphrase={}, EncryptedRows={}, ZeroHistory={}",
            v_status.unlocked, v_status.has_passphrase, v_status.encrypted_records, v_status.zero_history_mode
        ),
    });

    // 6. Custom Protocol Security & Path Traversal Defense
    let t5 = Instant::now();
    let chrome_resp = handle_doom_protocol(
        Request::builder()
            .uri("https://doom.local/chrome.html")
            .body(Vec::new())
            .unwrap(),
    );
    let traversal_resp = handle_doom_protocol(
        Request::builder()
            .uri("https://doom.local/wallpaper/../../Windows/win.ini")
            .body(Vec::new())
            .unwrap(),
    );
    let proto_ok = chrome_resp.status() == 200 && traversal_resp.status() == 404;
    checks.push(DiagnosticCheck {
        id: "doom_protocol".into(),
        subsystem: "Security".into(),
        name: "Internal Pages & Path Guard".into(),
        status: if proto_ok { "PASS" } else { "FAIL" }.into(),
        latency_ms: elapsed_ms(t5),
        detail: format!(
            "ChromeStatus={}, TraversalStatus={}",
            chrome_resp.status(),
            traversal_resp.status()
        ),
    });

    // 7. Download Path Sanitizer
    let t6 = Instant::now();
    let san_ok = sanitize_download_filename("../../evil.exe") == "evil.exe"
        && sanitize_download_filename("CON.txt") == "_CON.txt"
        && is_risky_executable("invoice.pdf.exe");
    checks.push(DiagnosticCheck {
        id: "filename_sanitizer".into(),
        subsystem: "Downloads".into(),
        name: "Filename Safety Check".into(),
        status: if san_ok { "PASS" } else { "FAIL" }.into(),
        latency_ms: elapsed_ms(t6),
        detail: "Path traversal, reserved names, and double extensions checked".into(),
    });

    // 8. Live Multi-Stream Parallel HTTP Range Downloader Self-Test
    let t7 = Instant::now();
    let dl_bench = runtime.block_on(run_loopback_parallel_check());
    checks.push(DiagnosticCheck {
        id: "parallel_http_dl".into(),
        subsystem: "Downloads".into(),
        name: "Multi-Stream Download Engine".into(),
        status: if dl_bench.0 { "PASS" } else { "FAIL" }.into(),
        latency_ms: elapsed_ms(t7),
        detail: dl_bench.1,
    });

    let passed = checks.iter().filter(|c| c.status == "PASS").count();
    let failed = checks.iter().filter(|c| c.status == "FAIL").count();
    let warned = checks.iter().filter(|c| c.status == "WARN").count();

    DevToolsReport {
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        build_profile: if cfg!(debug_assertions) {
            "debug (dev)".to_string()
        } else {
            "release (LTO)".to_string()
        },
        webview2_version: wv_ver,
        display_summary,
        data_root: app_data_root().to_string_lossy().to_string(),
        config_path: SentryConfig::config_path().to_string_lossy().to_string(),
        vault_db_path: db_path.to_string_lossy().to_string(),
        vault_db_bytes: db_size,
        profile_dir: webview_profile_dir(false).to_string_lossy().to_string(),
        ephemeral_dir: webview_profile_dir(true).to_string_lossy().to_string(),
        custom_rules_count: adblocker.stats().custom_rules_count,
        builtin_rules_count: adblocker.builtin_rule_count(),
        checks,
        passed,
        failed,
        warned,
        last_run_unix: crate::security::vault::now_unix(),
        ipc_log: ipc_log.to_vec(),
    }
}

fn elapsed_ms(start: Instant) -> f64 {
    (start.elapsed().as_secs_f64() * 10000.0).round() / 10.0
}

async fn run_loopback_parallel_check() -> (bool, String) {
    let payload: Vec<u8> = (0..(768 * 1024)).map(|i| (i % 251) as u8).collect();
    let expected_hash = {
        let mut h = Sha256::new();
        h.update(&payload);
        h.finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };

    let Ok(listener) = TcpListener::bind("127.0.0.1:0").await else {
        return (false, "Failed to bind loopback socket".into());
    };
    let Ok(addr) = listener.local_addr() else {
        return (false, "Missing loopback addr".into());
    };
    let payload_arc = Arc::new(payload);
    let server_payload = Arc::clone(&payload_arc);

    let srv = tokio::spawn(async move {
        for _ in 0..16 {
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
                } else if let Some(range_line) = req
                    .lines()
                    .find(|l| l.to_ascii_lowercase().starts_with("range:"))
                {
                    let r = range_line
                        .split(':')
                        .nth(1)
                        .unwrap_or("")
                        .trim()
                        .trim_start_matches("bytes=");
                    let mut parts = r.split('-');
                    let start: usize = parts.next().unwrap_or("0").parse().unwrap_or(0);
                    let end: usize = parts
                        .next()
                        .unwrap_or("0")
                        .parse()
                        .unwrap_or(data.len().saturating_sub(1))
                        .min(data.len().saturating_sub(1));
                    let slice = &data[start..=end];
                    let hdr = format!(
                        "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {}-{}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        start,
                        end,
                        data.len(),
                        slice.len()
                    );
                    let _ = sock.write_all(hdr.as_bytes()).await;
                    let _ = sock.write_all(slice).await;
                }
            });
        }
    });

    let tmp_dir = std::env::temp_dir().join(format!("sentry_diag_{}", uuid::Uuid::new_v4()));
    let items = Arc::new(Mutex::new(vec![DownloadItem {
        id: "diag".into(),
        kind: "http".into(),
        name: "diag.bin".into(),
        url: format!("http://{addr}/diag.bin"),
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

    run_parallel_download(DownloadJob {
        id: "diag".into(),
        url: format!("http://{addr}/diag.bin"),
        save_dir: tmp_dir.clone(),
        safe_name: "diag.bin".into(),
        raw_display_name: "diag.bin".into(),
        cookie_header: None,
        proxy_url: None,
        auto_quarantine: false,
        requested_streams: 6,
        items: Arc::clone(&items),
        paused: Arc::new(AtomicBool::new(false)),
        cancelled: Arc::new(AtomicBool::new(false)),
    })
    .await;

    srv.abort();
    let _ = fs::remove_dir_all(&tmp_dir);

    let snap = items.lock().ok().and_then(|g| g.first().cloned());
    match snap {
        Some(item)
            if item.status == DownloadStatus::Completed
                && item.sha256.as_deref() == Some(expected_hash.as_str()) =>
        {
            (
                true,
                format!(
                    "768 KB across {} streams verified SHA-256 ({}..)",
                    item.streams,
                    &expected_hash[..12]
                ),
            )
        }
        Some(item) => (
            false,
            format!("Status={:?}, err={:?}", item.status, item.error),
        ),
        None => (false, "Missing download result".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_live_diagnostics_pass() {
        let rt = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .unwrap(),
        );
        let tmp = std::env::temp_dir().join(format!("sentry_diag_unit_{}", uuid::Uuid::new_v4()));
        let vault = EncryptedVault::open(&tmp, false).unwrap();
        let adblocker = SentryAdblocker::new_with_dirs(None, None);
        let cfg = SentryConfig::default();

        let report = run_all_self_tests(
            &rt,
            &adblocker,
            &vault,
            &cfg,
            "1920x1080 @ 1.00x (test)".into(),
            &[],
        );
        for chk in &report.checks {
            assert_eq!(
                chk.status, "PASS",
                "Diagnostic check '{}' failed: {}",
                chk.name, chk.detail
            );
        }
        assert_eq!(report.failed, 0);
        assert_eq!(report.passed, 9);

        drop(vault);
        let _ = fs::remove_dir_all(&tmp);
    }
}
