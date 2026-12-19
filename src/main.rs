#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod cef_host;
mod config;
mod diagnostics;
mod download;
mod security;
mod ui;

use cef_host::{
    begin_cef_shutdown, cancel_permission_prompts_for_tab, create_ephemeral_request_context,
    create_shell_browser, create_tab_browser, initialize_cef, resolve_permission_prompt,
    run_subprocess_if_needed, CefBrowserHandle, CefEngineGuard, RuntimeFilterPolicy,
    ShellBrowserIds,
};
use config::{
    app_data_root, favicons_dir, filters_dir, wallpapers_dir, webview_profile_dir, ArcFolder,
    ArcSpace, FavoriteSite, PinnedBookmark, SearchEngine, SentryConfig, TabLayoutMode,
};
use diagnostics::{run_all_self_tests, DevToolsReport, IpcLogEntry};
use download::{DownloadItem, DownloadManager, TorrentPreview};
use security::adblock_engine::{SentryAdblocker, ShieldStats, sync_official_filter_lists};
use security::permissions::{
    self, PermissionCapability, PermissionDecision, PermissionPromptItem, StoredOriginPermission,
};
use security::scriptlets::build_document_init_script;
use security::url_guard::{
    detect_homograph_warning, is_auth_or_payment_host, is_known_ip_logger_host,
    is_private_or_loopback_host, is_safe_http_scheme, parse_omnibox_input,
    redact_url_for_storage, sanitize_proxy_url, strip_tracking_params, OmniboxResolution,
};
use security::vault::{now_unix, EncryptedVault, HistoryEntry, ReadingListEntry, VaultStatus};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use tao::dpi::{LogicalPosition, LogicalSize};
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy};
use tao::platform::windows::{EventLoopBuilderExtWindows, WindowBuilderExtWindows, WindowExtWindows};
use tao::window::{Fullscreen, Icon, ResizeDirection, Window, WindowBuilder};
use tokio::runtime::Runtime;
use url::Url;
use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{COLORREF, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows::Win32::Graphics::Dwm::{
    DwmSetWindowAttribute, DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND,
    DWM_WINDOW_CORNER_PREFERENCE, DWMWINDOWATTRIBUTE,
};
use windows::Win32::Graphics::Gdi::{
    CreateSolidBrush, GetMonitorInfoW, MonitorFromWindow, MONITORINFO, MONITOR_DEFAULTTONEAREST,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Shell::{SetCurrentProcessExplicitAppUserModelID, SHChangeNotify, SHCNE_ASSOCCHANGED, SHCNF_IDLIST};
use windows::Win32::UI::WindowsAndMessaging::{
    CallWindowProcW, LoadImageW, SendMessageW, SetClassLongPtrW, SetWindowLongPtrW,
    SetWindowPos, SystemParametersInfoW, GCLP_HBRBACKGROUND, GCLP_HICON, GCLP_HICONSM,
    GWLP_WNDPROC, ICON_BIG, ICON_SMALL, IMAGE_ICON, LR_DEFAULTSIZE, LR_SHARED, SPI_GETWORKAREA,
    SWP_NOACTIVATE, SWP_NOZORDER, SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS, WM_ENDSESSION,
    WM_QUERYENDSESSION, WM_SETICON, WNDPROC,
};

#[derive(Debug, Clone)]
pub enum UserEvent {
    ChromeIpc(String),
    OverlayIpc(String),
    CefShellReady {
        is_overlay: bool,
    },
    CefTabReady {
        tab_id: String,
    },
    ContentFocused(Option<String>),
    TabUrlChanged {
        tab_id: String,
        url: String,
    },
    TabTitleChanged {
        tab_id: String,
        title: String,
    },
    TabLoadState {
        tab_id: String,
        is_loading: bool,
        can_go_back: bool,
        can_go_forward: bool,
    },
    CefFaviconUrls {
        tab_id: String,
        urls: Vec<String>,
    },
    TabFaviconUpdated {
        tab_id: String,
        favicon_url: String,
    },
    FaviconsUpdated,
    FilterListsUpdated,
    SearchSuggestionsReady {
        seq: u64,
        mode: String,
        query: String,
        engine_label: String,
        items: Vec<SearchSuggestionItem>,
    },
    RevealWindowFallback,
    StartHttpDownload {
        tab_id: String,
        url: String,
        suggested_name: Option<String>,
    },
    MagnetPromptRequested {
        tab_id: String,
        url: String,
    },
    TorrentPreviewUpdated(TorrentPreview),
    OpenPopupTab {
        opener_tab_id: String,
        url: String,
    },
    PermissionPromptRequested(PermissionPromptItem),
    StatusTextChanged {
        tab_id: String,
        text: String,
    },
    HttpsLoadFailed {
        tab_id: String,
        url: String,
    },
    LocalProxyDetected(Option<String>),
    FindResult {
        tab_id: String,
        count: i32,
        active_match_ordinal: i32,
        final_update: bool,
    },
    ContextOpenSplit(String),
    ContextCopyText(String),
    ContextSearchText(String),
    ShortcutCmd(String),
    TickSync,
    QuitApp,
    ForceQuitTimeout,
}

const DIRECTORY_PREFETCH_URLS: &[&str] = &[
    "https://www.youtube.com",
    "https://github.com",
    "https://www.reddit.com",
    "https://x.com",
    "https://www.google.com",
    "https://mail.google.com",
    "https://chatgpt.com",
    "https://claude.ai",
    "https://gemini.google.com",
    "https://www.wikipedia.org",
    "https://stackoverflow.com",
    "https://www.notion.so",
    "https://www.figma.com",
    "https://www.twitch.tv",
    "https://open.spotify.com",
    "https://discord.com",
    "https://www.linkedin.com",
    "https://www.netflix.com",
    "https://www.amazon.com",
    "https://news.ycombinator.com",
    "https://developer.mozilla.org",
    "https://huggingface.co",
    "https://store.steampowered.com",
    "https://www.instagram.com",
    "https://web.whatsapp.com",
    "https://drive.google.com",
];

#[derive(Debug, Deserialize)]
struct IpcMessage {
    cmd: String,
    #[serde(default)]
    input: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    page: Option<String>,
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    theme: Option<String>,
    #[serde(default)]
    engine: Option<String>,
    #[serde(default)]
    key: Option<String>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    passphrase: Option<String>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    space_id: Option<String>,
    #[serde(default)]
    folder_id: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    icon: Option<String>,
    #[serde(default)]
    color: Option<String>,
    #[serde(default)]
    ratio: Option<f64>,
    #[serde(default)]
    minutes: Option<u64>,
    #[serde(default)]
    selected_files: Option<Vec<usize>>,
    #[serde(default)]
    save_dir: Option<String>,
    #[serde(default)]
    urls: Option<Vec<String>>,
    #[serde(default)]
    forward: Option<bool>,
    #[serde(default)]
    match_case: Option<bool>,
    #[serde(default)]
    zoom: Option<u32>,
    #[serde(default)]
    x: Option<f64>,
    #[serde(default)]
    y: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SavedTab {
    id: String,
    space_id: String,
    title: String,
    url: String,
    #[serde(default)]
    back_stack: Vec<String>,
    #[serde(default)]
    forward_stack: Vec<String>,
    #[serde(default)]
    muted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SavedSession {
    clean_exit: bool,
    interrupted_by_shutdown: bool,
    saved_at_unix: i64,
    active_space_id: String,
    active_tab_id: String,
    #[serde(default)]
    split_panes: Option<(String, String)>,
    #[serde(default = "default_split_ratio")]
    split_ratio: f64,
    #[serde(default)]
    tabs: Vec<SavedTab>,
}

fn default_split_ratio() -> f64 {
    0.5
}

#[derive(Debug, Clone, Serialize)]
struct RestoreSessionPrompt {
    tab_count: usize,
    interrupted_by_shutdown: bool,
    crashed: bool,
}

#[derive(Debug, Clone)]
struct ClosedTabEntry {
    space_id: String,
    title: String,
    url: String,
    ephemeral: bool,
    back_stack: Vec<String>,
    forward_stack: Vec<String>,
}

static LATEST_SESSION: OnceLock<Mutex<Option<SavedSession>>> = OnceLock::new();
static PREV_MAIN_WNDPROC: AtomicIsize = AtomicIsize::new(0);

fn session_file_path() -> PathBuf {
    app_data_root().join("session.json")
}

fn load_saved_session() -> Option<SavedSession> {
    let raw = fs::read_to_string(session_file_path()).ok()?;
    serde_json::from_str::<SavedSession>(&raw).ok()
}

fn persist_session_atomic(session: &SavedSession) {
    if let Ok(mut slot) = LATEST_SESSION.get_or_init(|| Mutex::new(None)).lock() {
        *slot = Some(session.clone());
    }
    let path = session_file_path();
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(json) = serde_json::to_string(session) {
        let tmp = path.with_extension("json.tmp");
        if fs::write(&tmp, json.as_bytes()).is_ok() {
            let _ = fs::rename(&tmp, &path);
        }
    }
}

fn flush_session_on_os_shutdown() {
    let snap = LATEST_SESSION
        .get_or_init(|| Mutex::new(None))
        .lock()
        .ok()
        .and_then(|mut g| {
            g.as_mut().map(|s| {
                s.interrupted_by_shutdown = true;
                s.clean_exit = false;
                s.saved_at_unix = now_unix();
                s.clone()
            })
        });
    if let Some(s) = snap {
        let path = session_file_path();
        if let Ok(json) = serde_json::to_string(&s) {
            let tmp = path.with_extension("json.tmp");
            if fs::write(&tmp, json.as_bytes()).is_ok() {
                let _ = fs::rename(&tmp, &path);
            }
        }
    }
}

unsafe extern "system" fn sentry_main_wndproc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if msg == WM_QUERYENDSESSION {
        flush_session_on_os_shutdown();
        return LRESULT(1);
    }
    if msg == WM_ENDSESSION {
        if wparam.0 != 0 {
            flush_session_on_os_shutdown();
        }
        return LRESULT(0);
    }
    let prev_raw = PREV_MAIN_WNDPROC.load(Ordering::Acquire);
    let prev: WNDPROC = if prev_raw == 0 {
        None
    } else {
        unsafe { std::mem::transmute::<isize, WNDPROC>(prev_raw) }
    };
    unsafe { CallWindowProcW(prev, hwnd, msg, wparam, lparam) }
}

fn install_os_shutdown_hook(hwnd: HWND) {
    unsafe {
        let prev = SetWindowLongPtrW(
            hwnd,
            GWLP_WNDPROC,
            sentry_main_wndproc as *const () as usize as isize,
        );
        if prev != 0 {
            PREV_MAIN_WNDPROC.store(prev, Ordering::Release);
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SearchSuggestionItem {
    pub title: String,
    pub url: String,
    pub kind: String,
    pub is_search: bool,
}

#[derive(Debug, Clone, Serialize)]
struct TabSnapshot {
    id: String,
    space_id: String,
    title: String,
    url: String,
    favicon_url: Option<String>,
    is_loading: bool,
    ephemeral: bool,
    can_go_back: bool,
    can_go_forward: bool,
    blocked_count: u64,
    hibernated: bool,
    muted: bool,
    zoom_pct: u32,
    reader_active: bool,
    theme_color: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct WindowSizePreset {
    id: String,
    label: String,
    width: u32,
    height: u32,
}

#[derive(Debug, Clone, Serialize)]
struct DisplayMetrics {
    monitor_phys_w: u32,
    monitor_phys_h: u32,
    work_logical_w: f64,
    work_logical_h: f64,
    window_logical_w: f64,
    window_logical_h: f64,
    scale_factor: f64,
    toolbar_h: f64,
    tabbar_h: f64,
    bookmarks_bar_h: f64,
    sidebar_w: f64,
    ui_font_px: f64,
    presets: Vec<WindowSizePreset>,
}

#[derive(Debug, Clone, Serialize)]
struct SplitSnapshot {
    left_id: String,
    right_id: String,
    ratio: f64,
    stacked: bool,
}

#[derive(Debug, Serialize)]
struct AppStateSnapshot {
    tabs: Vec<TabSnapshot>,
    active_tab_id: String,
    split_tab_id: Option<String>,
    split: Option<SplitSnapshot>,
    is_maximized: bool,
    is_fullscreen: bool,
    display: DisplayMetrics,
    config: SentryConfig,
    search_engine_label: String,
    stats: ShieldStats,
    downloads: Vec<DownloadItem>,
    history: Vec<HistoryEntry>,
    reading_list: Vec<ReadingListEntry>,
    vault: VaultStatus,
    devtools: Option<DevToolsReport>,
    custom_filters_text: String,
    favorite_favicons: Vec<(String, String)>,
    homograph_warning: Option<String>,
    site_permissions: Vec<StoredOriginPermission>,
    active_permission: Option<PermissionPromptItem>,
    torrent_preview: Option<TorrentPreview>,
    default_download_dir: String,
    context_tab_id: Option<String>,
    active_site_shield_disabled: bool,
    find_query: String,
    find_count: i32,
    find_active_match: i32,
    restore_prompt: Option<RestoreSessionPrompt>,
    proxy_status: String,
    startup_proxy_url: String,
    detected_local_proxy: Option<String>,
}

type PhysRect = (i32, i32, i32, i32);

struct TabItem {
    id: String,
    space_id: String,
    title: String,
    url: String,
    favicon_url: Option<String>,
    is_loading: bool,
    hide_until_commit: bool,
    ephemeral: bool,
    back_stack: Vec<String>,
    forward_stack: Vec<String>,
    can_go_back_native: bool,
    can_go_forward_native: bool,
    skip_next_history_push: bool,
    last_active_unix: i64,
    hibernated: bool,
    muted: bool,
    zoom_pct: u32,
    reader_active: bool,
    webview: Option<CefBrowserHandle>,
}

struct BrowserApp {
    window: Window,
    proxy: EventLoopProxy<UserEvent>,
    runtime: Arc<Runtime>,
    _cef_guard: CefEngineGuard,
    chrome_browser: CefBrowserHandle,
    overlay_browser: CefBrowserHandle,
    overlay_kind: Option<String>,
    overlay_cmd_mode: String,
    overlay_anchor: Option<(f64, f64)>,
    context_tab_id: Option<String>,
    ephemeral_ctx: Option<cef::RequestContext>,
    tabs: Vec<TabItem>,
    closed_tabs: Vec<ClosedTabEntry>,
    pending_restore_session: Option<SavedSession>,
    session_dirty: bool,
    active_tab_id: String,
    split_panes: Option<(String, String)>,
    split_ratio: f64,
    config: SentryConfig,
    adblocker: Arc<SentryAdblocker>,
    filter_policy: Arc<RwLock<RuntimeFilterPolicy>>,
    custom_filter_path: PathBuf,
    vault: Arc<EncryptedVault>,
    downloads: Arc<DownloadManager>,
    devtools_report: Option<DevToolsReport>,
    ipc_log: Vec<IpcLogEntry>,
    http_fallback_hosts: HashSet<String>,
    startup_proxy_url: String,
    detected_local_proxy: Option<String>,
    last_total_blocked: u64,
    last_tab_blocked: u64,
    last_scan_sig: usize,
    tick_counter: u64,
    pending_permission_queue: VecDeque<PermissionPromptItem>,
    active_permission_prompt: Option<PermissionPromptItem>,
    pending_magnet_urls: HashMap<String, String>,
    active_torrent_preview: Option<TorrentPreview>,
    handled_torrent_file_ids: HashSet<String>,
    cached_vault_status: VaultStatus,
    vault_unlock_failures: u32,
    vault_locked_until_unix: i64,
    pii_guard_token: String,
    last_suggest_seq: u64,
    find_query: String,
    find_count: i32,
    find_active_match: i32,
    ui_ready: bool,
    revealed: bool,
    is_exiting: bool,
}

impl BrowserApp {
    fn shield_disabled_set(config: &SentryConfig) -> HashSet<String> {
        config
            .shield_disabled_hosts
            .iter()
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .collect()
    }

    fn canonical_host_key(raw_url: &str) -> Option<String> {
        let u = Url::parse(raw_url).ok()?;
        let h = u.host_str()?.trim().to_ascii_lowercase();
        let clean = h.strip_prefix("www.").unwrap_or(h.as_str()).to_string();
        if clean.is_empty() { None } else { Some(clean) }
    }

    fn current_policy(config: &SentryConfig, pii_guard_token: &str) -> RuntimeFilterPolicy {
        RuntimeFilterPolicy {
            adblock_enabled: config.adblock_enabled,
            cookie_banner_blocking: config.cookie_banner_blocking,
            zero_telemetry_cookies: config.zero_telemetry_cookies,
            strip_tracking_params: config.strip_tracking_params,
            strict_anti_ip_mode: config.strict_anti_ip_mode,
            pii_leak_guard: config.pii_leak_guard,
            pii_guard_token: pii_guard_token.to_string(),
            shield_disabled_hosts: Self::shield_disabled_set(config),
            site_permissions: config.site_permissions.clone(),
            init_script: build_document_init_script(
                config.anti_adblock_bypass,
                config.cookie_banner_blocking,
                config.fingerprint_protection,
                config.youtube_hide_shorts,
                config.zero_telemetry_cookies,
                config.strict_anti_ip_mode,
                config.pii_leak_guard,
                pii_guard_token,
            ),
        }
    }

    fn theme_argb(&self) -> u32 {
        if self.config.theme_mode == "light" {
            0xFFE4E7ED
        } else if self.config.theme_mode == "darkmagic" {
            0xFF060908
        } else {
            0xFF121215
        }
    }

    fn new(
        window: Window,
        proxy: EventLoopProxy<UserEvent>,
        runtime: Arc<Runtime>,
        config: SentryConfig,
        pii_guard_token: String,
    ) -> Result<Self, String> {
        let data_root = app_data_root();
        let custom_filter_path = data_root.join("custom_filters.txt");
        let f_dir = filters_dir();
        let _ = fs::create_dir_all(favicons_dir());
        let _ = fs::create_dir_all(&f_dir);

        // Instant startup (<5ms) using built-in rules; full EasyList/uBlock rules load & sync off-thread.
        let adblocker = Arc::new(SentryAdblocker::new_with_dirs(
            Some(&custom_filter_path),
            None,
        ));
        let vault = Arc::new(EncryptedVault::open(&data_root, config.zero_history_mode)?);
        let initial_vault_status = vault.status();
        let downloads = Arc::new(DownloadManager::new(
            Arc::clone(&runtime),
            config.resolved_download_dir(),
        ));
        downloads.set_security_options(config.quarantine_risky_downloads, &config.proxy_url);

        let cef_root_cache = data_root.join("profiles");
        let def_dir = webview_profile_dir(false);
        let eph_dir = webview_profile_dir(true);
        let _ = fs::create_dir_all(&cef_root_cache);
        let _ = fs::create_dir_all(&def_dir);
        let _ = fs::create_dir_all(&eph_dir);

        let policy_snapshot = Self::current_policy(&config, &pii_guard_token);
        let filter_policy = Arc::new(RwLock::new(policy_snapshot.clone()));
        let shell_ids = Arc::new(ShellBrowserIds::new());

        let bg_argb = if config.theme_mode == "light" {
            0xFFE4E7ED
        } else if config.theme_mode == "darkmagic" {
            0xFF060908
        } else {
            0xFF121215
        };

        let cef_guard = initialize_cef(
            &cef_root_cache,
            &def_dir,
            &policy_snapshot.init_script,
            config.webrtc_leak_protection,
            config.strict_anti_ip_mode,
            &config.proxy_url,
            bg_argb,
            proxy.clone(),
            Arc::clone(&shell_ids),
        )?;

        // Load cached EasyList/EasyPrivacy/uBlock engine + fetch upstream updates completely off-thread
        let bg_adblocker = Arc::clone(&adblocker);
        let filter_proxy = proxy.clone();
        let bg_custom = custom_filter_path.clone();
        let sync_dir = f_dir.clone();
        let sync_proxy = config.proxy_url.clone();
        runtime.spawn(async move {
            let ab_cached = Arc::clone(&bg_adblocker);
            let c1 = bg_custom.clone();
            let d1 = sync_dir.clone();
            let _ = tokio::task::spawn_blocking(move || {
                ab_cached.reload_all(Some(&c1), Some(&d1));
            })
            .await;
            let _ = filter_proxy.send_event(UserEvent::FilterListsUpdated);

            if sync_official_filter_lists(sync_dir.clone(), &sync_proxy).await {
                let ab_sync = Arc::clone(&bg_adblocker);
                let _ = tokio::task::spawn_blocking(move || {
                    ab_sync.reload_all(Some(&bg_custom), Some(&sync_dir));
                })
                .await;
                let _ = filter_proxy.send_event(UserEvent::FilterListsUpdated);
            }
        });

        // Background prefetch real website favicons for Start Page Favorites, Bookmarks, and Shortcut Picker
        let mut fav_urls: Vec<String> = config.favorites.iter().map(|f| f.url.clone()).collect();
        for sp in &config.spaces {
            for p in &sp.pins {
                fav_urls.push(p.url.clone());
            }
            for fl in &sp.folders {
                for p in &fl.items {
                    fav_urls.push(p.url.clone());
                }
            }
        }
        for u in DIRECTORY_PREFETCH_URLS {
            fav_urls.push((*u).to_string());
        }
        let fav_proxy = proxy.clone();
        let fav_proxy_url = config.proxy_url.clone();
        runtime.spawn(async move {
            if prefetch_favorite_favicons(fav_urls, &fav_proxy_url).await {
                let _ = fav_proxy.send_event(UserEvent::FaviconsUpdated);
            }
        });

        let inner = window.inner_size();
        let parent_hwnd = window.hwnd();

        let chrome_browser = CefBrowserHandle::new();
        create_shell_browser(
            parent_hwnd,
            "https://doom.local/chrome.html",
            inner.width.max(320) as i32,
            inner.height.max(240) as i32,
            bg_argb,
            false,
            Arc::clone(&shell_ids),
            chrome_browser.clone(),
            proxy.clone(),
        )?;

        let overlay_browser = CefBrowserHandle::new();
        create_shell_browser(
            parent_hwnd,
            "https://doom.local/overlay.html",
            640,
            460,
            bg_argb,
            true,
            Arc::clone(&shell_ids),
            overlay_browser.clone(),
            proxy.clone(),
        )?;
        // Park off-screen until CefShellReady warms its Chromium compositor surface
        overlay_browser.set_bounds_phys(-3200, -3200, 640, 460);

        let prev_session = if config.zero_history_mode {
            None
        } else {
            load_saved_session()
        };

        let mut restored_tabs: Vec<TabItem> = Vec::new();
        let mut restored_active_id: Option<String> = None;
        let mut restored_split: Option<(String, String)> = None;
        let mut restored_split_ratio = 0.5f64;
        let mut restored_space_id = config.active_space_id.clone();
        let mut pending_restore_session: Option<SavedSession> = None;

        if let Some(prev) = prev_session {
            let meaningful_tabs: Vec<&SavedTab> = prev
                .tabs
                .iter()
                .filter(|t| !t.url.trim().is_empty())
                .collect();
            let has_non_start = meaningful_tabs
                .iter()
                .any(|t| !matches!(t.url.as_str(), "doom://start" | "sentry://start"));
            let was_interrupted = !prev.clean_exit || prev.interrupted_by_shutdown;

            if config.startup_behavior == "continue" && has_non_start {
                for st in meaningful_tabs {
                    let sid = if config.spaces.iter().any(|s| s.id == st.space_id) {
                        st.space_id.clone()
                    } else {
                        config.active_space_id.clone()
                    };
                    let url_norm = if let Some(rest) = st.url.strip_prefix("sentry://") {
                        format!("doom://{rest}")
                    } else {
                        st.url.clone()
                    };
                    let is_ext = !url_norm.starts_with("doom://");
                    restored_tabs.push(TabItem {
                        id: st.id.clone(),
                        space_id: sid,
                        title: if st.title.is_empty() {
                            st.url.clone()
                        } else {
                            st.title.clone()
                        },
                        url: st.url.clone(),
                        favicon_url: if is_ext { cached_favicon_url(&st.url) } else { None },
                        is_loading: false,
                        hide_until_commit: false,
                        ephemeral: false,
                        back_stack: st.back_stack.clone(),
                        forward_stack: st.forward_stack.clone(),
                        can_go_back_native: !st.back_stack.is_empty(),
                        can_go_forward_native: !st.forward_stack.is_empty(),
                        skip_next_history_push: false,
                        last_active_unix: now_unix(),
                        hibernated: is_ext,
                        muted: st.muted,
                        zoom_pct: 100,
                        reader_active: false,
                        webview: None,
                    });
                }
                if !restored_tabs.is_empty() {
                    if config.spaces.iter().any(|s| s.id == prev.active_space_id) {
                        restored_space_id = prev.active_space_id.clone();
                    }
                    restored_active_id = restored_tabs
                        .iter()
                        .find(|t| t.id == prev.active_tab_id)
                        .or_else(|| restored_tabs.iter().find(|t| t.space_id == restored_space_id))
                        .or_else(|| restored_tabs.first())
                        .map(|t| t.id.clone());
                    if let Some((ref l, ref r)) = prev.split_panes
                        && restored_tabs.iter().any(|t| &t.id == l)
                        && restored_tabs.iter().any(|t| &t.id == r)
                    {
                        restored_split = Some((l.clone(), r.clone()));
                    }
                    restored_split_ratio = prev.split_ratio.clamp(0.25, 0.75);
                }
            } else if has_non_start && (was_interrupted || config.startup_behavior == "restore_prompt") {
                pending_restore_session = Some(prev);
            }
        }

        let mut config = config;
        if config.spaces.iter().any(|s| s.id == restored_space_id) {
            config.active_space_id = restored_space_id;
        }

        let (initial_tabs, active_id) = if !restored_tabs.is_empty() {
            let aid = restored_active_id.unwrap_or_else(|| restored_tabs[0].id.clone());
            (restored_tabs, aid)
        } else {
            let initial_tab = TabItem {
                id: uuid::Uuid::new_v4().to_string(),
                space_id: config.active_space_id.clone(),
                title: "Start Page".to_string(),
                url: "doom://start".to_string(),
                favicon_url: None,
                is_loading: false,
                hide_until_commit: false,
                ephemeral: false,
                back_stack: Vec::new(),
                forward_stack: Vec::new(),
                can_go_back_native: false,
                can_go_forward_native: false,
                skip_next_history_push: false,
                last_active_unix: now_unix(),
                hibernated: false,
                muted: false,
                zoom_pct: 100,
                reader_active: false,
                webview: None,
            };
            let aid = initial_tab.id.clone();
            (vec![initial_tab], aid)
        };

        let startup_proxy_url = sanitize_proxy_url(&config.proxy_url).unwrap_or_default();
        let mut app = Self {
            window,
            proxy,
            runtime,
            _cef_guard: cef_guard,
            chrome_browser,
            overlay_browser,
            overlay_kind: None,
            overlay_cmd_mode: "new_tab".to_string(),
            overlay_anchor: None,
            context_tab_id: None,
            ephemeral_ctx: None,
            tabs: initial_tabs,
            closed_tabs: Vec::new(),
            pending_restore_session,
            session_dirty: false,
            active_tab_id: active_id.clone(),
            split_panes: restored_split,
            split_ratio: restored_split_ratio,
            config,
            adblocker,
            filter_policy,
            custom_filter_path,
            vault,
            downloads,
            devtools_report: None,
            ipc_log: Vec::new(),
            http_fallback_hosts: HashSet::new(),
            startup_proxy_url,
            detected_local_proxy: None,
            last_total_blocked: 0,
            last_tab_blocked: 0,
            last_scan_sig: 0,
            tick_counter: 0,
            pending_permission_queue: VecDeque::new(),
            active_permission_prompt: None,
            pending_magnet_urls: HashMap::new(),
            active_torrent_preview: None,
            handled_torrent_file_ids: HashSet::new(),
            cached_vault_status: initial_vault_status,
            vault_unlock_failures: 0,
            vault_locked_until_unix: 0,
            pii_guard_token,
            last_suggest_seq: 0,
            find_query: String::new(),
            find_count: 0,
            find_active_match: 0,
            ui_ready: false,
            revealed: false,
            is_exiting: false,
        };
        app.ensure_tab_webview_awake(&active_id);
        app.flush_session_now(false);
        Ok(app)
    }

    fn build_saved_session(&self, clean_exit: bool) -> SavedSession {
        let tabs: Vec<SavedTab> = if self.config.zero_history_mode {
            Vec::new()
        } else {
            self.tabs
                .iter()
                .filter(|t| !t.ephemeral)
                .map(|t| SavedTab {
                    id: t.id.clone(),
                    space_id: t.space_id.clone(),
                    title: t.title.clone(),
                    url: t.url.clone(),
                    back_stack: t.back_stack.clone(),
                    forward_stack: t.forward_stack.clone(),
                    muted: t.muted,
                })
                .collect()
        };
        SavedSession {
            clean_exit,
            interrupted_by_shutdown: false,
            saved_at_unix: now_unix(),
            active_space_id: self.config.active_space_id.clone(),
            active_tab_id: self.active_tab_id.clone(),
            split_panes: self.valid_split_panes(),
            split_ratio: self.split_ratio.clamp(0.25, 0.75),
            tabs,
        }
    }

    fn sync_session_snapshot(&mut self) {
        let snap = self.build_saved_session(false);
        if let Ok(mut slot) = LATEST_SESSION.get_or_init(|| Mutex::new(None)).lock() {
            *slot = Some(snap);
        }
        self.session_dirty = true;
    }

    fn flush_session_now(&mut self, clean_exit: bool) {
        let snap = self.build_saved_session(clean_exit);
        persist_session_atomic(&snap);
        self.session_dirty = false;
    }

    fn sync_filter_policy(&self) {
        let updated = Self::current_policy(&self.config, &self.pii_guard_token);
        if let Ok(mut g) = self.filter_policy.write() {
            *g = updated;
        }
    }

    fn spawn_favicon_prefetch(&self, urls: Vec<String>) {
        if urls.is_empty() {
            return;
        }
        let fav_proxy = self.proxy.clone();
        let proxy_url = self.config.proxy_url.clone();
        self.runtime.spawn(async move {
            if prefetch_favorite_favicons(urls, &proxy_url).await {
                let _ = fav_proxy.send_event(UserEvent::FaviconsUpdated);
            }
        });
    }

    fn current_work_area_and_scale(&self) -> (f64, f64, u32, u32, f64, i32, i32) {
        let scale = self.window.scale_factor().max(0.5);
        let mon = self
            .window
            .current_monitor()
            .or_else(|| self.window.primary_monitor());
        let (mon_w, mon_h) = mon
            .as_ref()
            .map(|m| (m.size().width, m.size().height))
            .unwrap_or((1920, 1080));

        unsafe {
            let hwnd = HWND(self.window.hwnd() as _);
            let hmon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
            let mut info = MONITORINFO {
                cbSize: std::mem::size_of::<MONITORINFO>() as u32,
                ..Default::default()
            };
            if GetMonitorInfoW(hmon, &mut info).as_bool() {
                let wa = info.rcWork;
                let phys_w = (wa.right - wa.left).max(640) as f64;
                let phys_h = (wa.bottom - wa.top).max(480) as f64;
                return (
                    (phys_w / scale).round(),
                    (phys_h / scale).round(),
                    mon_w,
                    mon_h,
                    scale,
                    wa.left,
                    wa.top,
                );
            }
        }

        (
            (mon_w as f64 / scale).round(),
            (mon_h as f64 / scale).round(),
            mon_w,
            mon_h,
            scale,
            0,
            0,
        )
    }

    fn display_metrics(&self) -> DisplayMetrics {
        let (work_w, work_h, mon_phys_w, mon_phys_h, scale, _, _) =
            self.current_work_area_and_scale();
        let inner = self.window.inner_size().to_logical::<f64>(scale);
        let win_w = inner.width.max(320.0);

        let toolbar_h: f64 = if matches!(self.config.layout_mode, TabLayoutMode::Arc) {
            34.0
        } else if work_h < 760.0 {
            42.0
        } else if work_h >= 1200.0 {
            50.0
        } else {
            46.0
        };
        let tabbar_h = (toolbar_h * 0.68).round().clamp(30.0, 34.0);
        let bookmarks_bar_h = if matches!(
            self.config.layout_mode,
            TabLayoutMode::Separate | TabLayoutMode::Compact
        ) {
            let has_top_bm = !self.config.favorites.is_empty()
                || self.config.spaces.first().is_some_and(|sp| {
                    !sp.pins.is_empty() || !sp.folders.is_empty()
                });
            if has_top_bm { 28.0 } else { 0.0 }
        } else {
            0.0
        };
        let sidebar_w = if matches!(self.config.layout_mode, TabLayoutMode::Arc) {
            let min_sb = if win_w < 560.0 { 168.0 } else { 196.0 };
            (win_w * 0.21)
                .round()
                .clamp(min_sb, (win_w * 0.38).clamp(min_sb, 268.0))
        } else {
            (win_w * 0.19)
                .round()
                .clamp(176.0, (win_w * 0.34).clamp(176.0, 268.0))
        };
        let ui_font_px =
            ((12.5 + ((work_h - 720.0) / 720.0).clamp(0.0, 1.0) * 1.5) * 2.0).round() / 2.0;

        let make_preset = |id: &str, label: &str, rw: f64, rh: f64| WindowSizePreset {
            id: id.to_string(),
            label: label.to_string(),
            width: ((work_w * rw).clamp(400.0, work_w)).round() as u32,
            height: ((work_h * rh).clamp(360.0, work_h)).round() as u32,
        };

        let presets = vec![
            make_preset("compact", "Compact (65%)", 0.65, 0.72),
            make_preset("standard", "Default (84%)", 0.84, 0.86),
            make_preset("theater", "Wide (94%)", 0.94, 0.92),
            make_preset("focused", "Tall (55%)", 0.55, 0.90),
        ];

        DisplayMetrics {
            monitor_phys_w: mon_phys_w,
            monitor_phys_h: mon_phys_h,
            work_logical_w: work_w,
            work_logical_h: work_h,
            window_logical_w: inner.width.round(),
            window_logical_h: inner.height.round(),
            scale_factor: scale,
            toolbar_h,
            tabbar_h,
            bookmarks_bar_h,
            sidebar_w,
            ui_font_px,
            presets,
        }
    }

    fn content_bounds_phys(&self) -> (i32, i32, i32, i32) {
        let metrics = self.display_metrics();
        let scale = metrics.scale_factor;
        let inner = self.window.inner_size().to_logical::<f64>(scale);
        let is_fullscreen = self.window.fullscreen().is_some();
        let is_max = self.window.is_maximized();
        let is_arc = matches!(self.config.layout_mode, TabLayoutMode::Arc);
        let pad = if !is_arc || is_fullscreen {
            0.0
        } else if is_max {
            5.0
        } else {
            8.0
        };
        let gap = if is_arc { pad } else { 0.0 };
        let bm_h = if is_fullscreen { 0.0 } else { metrics.bookmarks_bar_h };
        let top_h = match self.config.layout_mode {
            TabLayoutMode::Separate => {
                if is_fullscreen { 0.0 } else { metrics.toolbar_h + metrics.tabbar_h + bm_h }
            }
            TabLayoutMode::Compact => {
                if is_fullscreen { 0.0 } else { metrics.toolbar_h + bm_h }
            }
            TabLayoutMode::Arc | TabLayoutMode::Vertical => {
                if is_fullscreen { 0.0 } else { metrics.toolbar_h }
            }
        };
        let left_w = if self.config.sidebar_open && matches!(self.config.layout_mode, TabLayoutMode::Arc | TabLayoutMode::Vertical) {
            if is_arc {
                pad + metrics.sidebar_w + gap
            } else {
                metrics.sidebar_w
            }
        } else {
            pad
        };
        let cw = (inner.width - left_w - pad).max(120.0);
        let ch = (inner.height - top_h - pad).max(120.0);
        (
            (left_w * scale).round() as i32,
            (top_h * scale).round() as i32,
            (cw * scale).round() as i32,
            (ch * scale).round() as i32,
        )
    }

    fn valid_split_panes(&self) -> Option<(String, String)> {
        let (l, r) = self.split_panes.as_ref()?;
        if l == r {
            return None;
        }
        let has_l = self.tabs.iter().any(|t| &t.id == l);
        let has_r = self.tabs.iter().any(|t| &t.id == r);
        if has_l && has_r && (self.active_tab_id == *l || self.active_tab_id == *r) {
            Some((l.clone(), r.clone()))
        } else {
            None
        }
    }

    fn other_split_tab_id(&self) -> Option<String> {
        let (l, r) = self.valid_split_panes()?;
        if self.active_tab_id == l {
            Some(r)
        } else if self.active_tab_id == r {
            Some(l)
        } else {
            None
        }
    }

    fn inset_split_rect(r: PhysRect, inset: i32) -> PhysRect {
        (
            r.0 + inset,
            r.1 + inset,
            (r.2 - inset * 2).max(80),
            (r.3 - inset * 2).max(80),
        )
    }

    fn split_panes_phys(&self) -> (PhysRect, Option<PhysRect>, bool) {
        let base = self.content_bounds_phys();
        if self.valid_split_panes().is_some() {
            let scale = self.display_metrics().scale_factor;
            let gap = (8.0 * scale).round() as i32;
            let ratio = self.split_ratio.clamp(0.25, 0.75);
            // On narrow custom windows, stack split view top/bottom cleanly instead of crushing columns
            if base.2 < (560.0 * scale).round() as i32 {
                let min_pane = (110.0 * scale).round() as i32;
                let avail = (base.3 - gap).max(min_pane * 2);
                let top_h = ((avail as f64 * ratio).round() as i32)
                    .clamp(min_pane, (avail - min_pane).max(min_pane));
                let bot_h = (base.3 - gap - top_h).max(min_pane);
                let top = (base.0, base.1, base.2, top_h);
                let bot = (base.0, base.1 + top_h + gap, base.2, bot_h);
                return (top, Some(bot), true);
            }
            let min_pane = (160.0 * scale).round() as i32;
            let avail = (base.2 - gap).max(min_pane * 2);
            let left_w = ((avail as f64 * ratio).round() as i32)
                .clamp(min_pane, (avail - min_pane).max(min_pane));
            let right_w = (base.2 - gap - left_w).max(min_pane);
            let left = (base.0, base.1, left_w, base.3);
            let right = (base.0 + left_w + gap, base.1, right_w, base.3);
            return (left, Some(right), false);
        }
        (base, None, false)
    }

    fn pane_bounds_phys(&self, tab_id: &str) -> PhysRect {
        let (left_outer, right_outer_opt, _) = self.split_panes_phys();
        if let Some((ref l, ref r)) = self.valid_split_panes() {
            let scale = self.display_metrics().scale_factor;
            let inset = if matches!(self.config.layout_mode, TabLayoutMode::Arc)
                && self.window.fullscreen().is_none()
            {
                (2.0 * scale).round() as i32
            } else {
                (1.0 * scale).round() as i32
            };
            if tab_id == l {
                return Self::inset_split_rect(left_outer, inset);
            }
            if tab_id == r
                && let Some(right_outer) = right_outer_opt
            {
                return Self::inset_split_rect(right_outer, inset);
            }
        }
        left_outer
    }

    fn overlay_bounds_phys(&self, kind: &str) -> (i32, i32, i32, i32) {
        let metrics = self.display_metrics();
        let scale = metrics.scale_factor;
        let inner = self.window.inner_size().to_logical::<f64>(scale);
        let win_w = inner.width.max(360.0);
        let win_h = inner.height.max(320.0);
        let top_h = match self.config.layout_mode {
            TabLayoutMode::Separate => {
                metrics.toolbar_h + metrics.tabbar_h + metrics.bookmarks_bar_h
            }
            TabLayoutMode::Compact => metrics.toolbar_h + metrics.bookmarks_bar_h,
            TabLayoutMode::Arc | TabLayoutMode::Vertical => metrics.toolbar_h,
        };
        let is_arc = matches!(self.config.layout_mode, TabLayoutMode::Arc);

        let (x, y, w, h) = match kind {
            "command_bar" => {
                let w = (win_w - 32.0).clamp(280.0, 580.0);
                let cy = (win_h * 0.14).clamp(40.0, 108.0);
                let h = (win_h - cy - 16.0).clamp(180.0, 380.0);
                (((win_w - w) / 2.0), cy, w, h)
            }
            "suggest" => {
                let w = if is_arc && self.config.sidebar_open {
                    (metrics.sidebar_w.max(300.0)).min(win_w - 16.0)
                } else {
                    (win_w - 24.0).clamp(260.0, 500.0)
                };
                let sx = if is_arc && self.config.sidebar_open {
                    8.0
                } else {
                    ((win_w - w) / 2.0).max(8.0)
                };
                let sy = if is_arc && self.config.sidebar_open {
                    top_h + 74.0
                } else {
                    top_h + 6.0
                };
                let sh = (win_h - sy - 10.0).clamp(140.0, 300.0);
                (sx, sy, w, sh)
            }
            "shield" => {
                let w = (win_w - 16.0).clamp(280.0, 356.0);
                let sx = 10.0;
                let sy = if self.config.sidebar_open && is_arc {
                    top_h + 72.0
                } else {
                    top_h + 6.0
                };
                let sh = (win_h - sy - 10.0).clamp(210.0, 418.0);
                (sx, sy, w, sh)
            }
            "permission" => {
                let w = (win_w - 24.0).clamp(300.0, 400.0);
                let sx = ((win_w - w) / 2.0).max(8.0);
                let sy = top_h + 10.0;
                let sh = (win_h - sy - 12.0).clamp(185.0, 240.0);
                (sx, sy, w, sh)
            }
            "torrent_add" => {
                let w = (win_w - 28.0).clamp(360.0, 620.0);
                let h = (win_h - top_h - 28.0).clamp(300.0, 500.0);
                let sx = ((win_w - w) / 2.0).max(8.0);
                let sy = (top_h + ((win_h - top_h - h) / 2.0)).max(top_h + 8.0);
                (sx, sy, w, h)
            }
            "confirm_close" => {
                let w = (win_w - 32.0).clamp(320.0, 420.0);
                let h = (win_h - top_h - 32.0).clamp(148.0, 166.0);
                let sx = ((win_w - w) / 2.0).max(8.0);
                let sy = (top_h + ((win_h - top_h - h) / 2.0)).max(top_h + 12.0);
                (sx, sy, w, h)
            }
            "tab_menu" => {
                let w = 236.0f64.min((win_w - 16.0).max(180.0));
                let h = 436.0f64.min((win_h - 24.0).max(200.0));
                let (ax, ay) = self.overlay_anchor.unwrap_or((16.0, top_h + 12.0));
                let sx = ax.clamp(8.0, (win_w - w - 8.0).max(8.0));
                let sy = ay.clamp(8.0, (win_h - h - 8.0).max(8.0));
                (sx, sy, w, h)
            }
            "downloads" => {
                let w = (win_w - 16.0).clamp(280.0, 410.0);
                if self.config.sidebar_open && is_arc {
                    let sh = (win_h - top_h - 60.0).clamp(190.0, 390.0);
                    let sy = (win_h - sh - 46.0).clamp(top_h + 6.0, (win_h - sh - 8.0).max(top_h + 6.0));
                    (8.0, sy, w, sh)
                } else {
                    let sy = top_h + 6.0;
                    let sh = (win_h - sy - 10.0).clamp(190.0, 390.0);
                    ((win_w - w - 10.0).max(8.0), sy, w, sh)
                }
            }
            "find" => {
                let w = (win_w - 24.0).clamp(280.0, 360.0);
                let sy = top_h + 8.0;
                let sx = (win_w - w - 14.0).max(8.0);
                (sx, sy, w, 54.0)
            }
            _ => {
                let w = (win_w - 16.0).clamp(260.0, 390.0);
                let sy = top_h + 6.0;
                let sh = (win_h - sy - 10.0).clamp(160.0, 296.0);
                ((win_w - w - 10.0).max(8.0), sy, w, sh)
            }
        };

        let clamped_x = x.clamp(6.0, (win_w - w - 6.0).max(6.0));
        let clamped_y = y.clamp(6.0, (win_h - h - 6.0).max(6.0));
        (
            (clamped_x * scale).round() as i32,
            (clamped_y * scale).round() as i32,
            (w * scale).round() as i32,
            (h * scale).round() as i32,
        )
    }

    fn relayout(&self) {
        let phys = self.window.inner_size();
        if phys.width < 120 || phys.height < 120 {
            return;
        }
        let metrics = self.display_metrics();
        let scale = metrics.scale_factor;
        let is_arc = matches!(self.config.layout_mode, TabLayoutMode::Arc);
        let is_fullscreen = self.window.fullscreen().is_some();
        let tab_radius = if is_arc && !is_fullscreen {
            (12.0 * scale).round() as i32
        } else {
            0
        };

        self.chrome_browser
            .set_bounds_phys(0, 0, phys.width as i32, phys.height as i32);
        self.chrome_browser.set_visible(true);

        let split_pair = self.valid_split_panes();
        let (left_outer, right_outer_opt, _) = self.split_panes_phys();
        let inset = if is_arc && !is_fullscreen {
            (2.0 * scale).round() as i32
        } else {
            (1.0 * scale).round() as i32
        };
        let pane_radius = if split_pair.is_some() {
            (tab_radius - inset).max(0)
        } else {
            tab_radius
        };

        for tab in &self.tabs {
            let (is_in_view, target_rect) = if let Some((ref l_id, ref r_id)) = split_pair {
                if tab.id == *l_id {
                    (true, Self::inset_split_rect(left_outer, inset))
                } else if tab.id == *r_id {
                    (
                        true,
                        Self::inset_split_rect(right_outer_opt.unwrap_or(left_outer), inset),
                    )
                } else {
                    (false, left_outer)
                }
            } else if tab.id == self.active_tab_id {
                (true, left_outer)
            } else {
                (false, left_outer)
            };

            let should_show =
                is_in_view && !tab.url.starts_with("doom://") && !tab.hide_until_commit;

            if let Some(ref wv) = tab.webview {
                if should_show {
                    let newly_shown = wv.is_visible_cached() != Some(true);
                    wv.set_bounds_rounded_phys(
                        target_rect.0,
                        target_rect.1,
                        target_rect.2,
                        target_rect.3,
                        pane_radius,
                    );
                    wv.set_visible(true);
                    if newly_shown {
                        wv.bring_to_front();
                    }
                } else {
                    // Never resize or invalidate hidden background tabs during sidebar toggles or window drags
                    wv.set_visible(false);
                }
            }
        }

        if let Some(ref kind) = self.overlay_kind {
            let (ox, oy, ow, oh) = self.overlay_bounds_phys(kind);
            let ov_radius = ((if kind == "command_bar" { 16.0 } else { 14.0 }) * scale).round() as i32;
            self.overlay_browser
                .set_bounds_rounded_phys(ox, oy, ow, oh, ov_radius);
            self.overlay_browser.set_visible(true);
            self.overlay_browser.bring_to_front();
            if kind == "command_bar" {
                self.overlay_browser.set_focus(true);
            }
        } else {
            self.overlay_browser.set_visible(false);
        }
    }

    fn hide_overlay(&mut self) {
        if let Some(pending) = self.active_permission_prompt.take() {
            resolve_permission_prompt(&pending.request_id, PermissionDecision::Cancel);
        }
        while let Some(queued) = self.pending_permission_queue.pop_front() {
            resolve_permission_prompt(&queued.request_id, PermissionDecision::Cancel);
        }
        self.overlay_anchor = None;
        self.context_tab_id = None;
        if self.overlay_kind.take().is_some() {
            self.overlay_browser.set_visible(false);
        }
    }

    fn focus_active_browser(&self) {
        if self.overlay_kind.is_some() {
            self.overlay_browser.set_focus(true);
            return;
        }
        if let Some(tab) = self.tabs.iter().find(|t| t.id == self.active_tab_id)
            && !tab.url.starts_with("doom://")
            && !tab.hide_until_commit
            && let Some(ref wv) = tab.webview
        {
            wv.set_focus(true);
            return;
        }
        self.chrome_browser.set_focus(true);
    }

    fn push_layout_metrics_to_ui(&self) {
        if !self.ui_ready {
            return;
        }
        let metrics = self.display_metrics();
        let (_, _, split_stacked) = self.split_panes_phys();
        let payload = serde_json::json!({
            "display": metrics,
            "is_maximized": self.window.is_maximized(),
            "is_fullscreen": self.window.fullscreen().is_some(),
            "split_stacked": split_stacked,
        });
        let script = format!("if(window.updateLayoutMetrics) window.updateLayoutMetrics({payload});");
        self.chrome_browser.eval_js(&script);
    }

    fn run_devtools_diagnostics(&mut self) {
        let m = self.display_metrics();
        let summary = format!(
            "Monitor {}x{} phys | Work {}x{} logical @ {:.2}x DPI | Window {}x{}",
            m.monitor_phys_w,
            m.monitor_phys_h,
            m.work_logical_w,
            m.work_logical_h,
            m.scale_factor,
            m.window_logical_w,
            m.window_logical_h
        );
        let report = run_all_self_tests(
            &self.runtime,
            &self.adblocker,
            &self.vault,
            &self.config,
            summary,
            &self.ipc_log,
        );
        self.devtools_report = Some(report);
    }

    fn push_state_to_ui(&self) {
        if !self.ui_ready {
            return;
        }
        let active_url = self
            .tabs
            .iter()
            .find(|t| t.id == self.active_tab_id)
            .map(|t| t.url.clone())
            .unwrap_or_default();

        let tabs_snap: Vec<TabSnapshot> = self
            .tabs
            .iter()
            .map(|t| {
                let fav = t.favicon_url.clone().or_else(|| cached_favicon_url(&t.url));
                TabSnapshot {
                    id: t.id.clone(),
                    space_id: t.space_id.clone(),
                    title: t.title.clone(),
                    url: t.url.clone(),
                    favicon_url: fav,
                    is_loading: t.is_loading,
                    ephemeral: t.ephemeral,
                    can_go_back: !t.back_stack.is_empty() || t.can_go_back_native,
                    can_go_forward: !t.forward_stack.is_empty() || t.can_go_forward_native,
                    blocked_count: self.adblocker.tab_blocked_count(&t.id),
                    hibernated: t.hibernated,
                    muted: t.muted,
                    zoom_pct: t.zoom_pct,
                    reader_active: t.reader_active,
                    theme_color: None,
                }
            })
            .collect();

        let mut favorite_favicons: Vec<(String, String)> = Vec::new();
        let mut seen_fav_urls: HashSet<String> = HashSet::new();
        for u in self
            .config
            .favorites
            .iter()
            .map(|f| f.url.as_str())
            .chain(self.tabs.iter().map(|t| t.url.as_str()))
            .chain(self.config.spaces.iter().flat_map(|sp| {
                sp.pins
                    .iter()
                    .map(|p| p.url.as_str())
                    .chain(sp.folders.iter().flat_map(|fl| fl.items.iter().map(|p| p.url.as_str())))
            }))
            .chain(DIRECTORY_PREFETCH_URLS.iter().copied())
        {
            if seen_fav_urls.insert(u.to_string())
                && let Some(ico) = cached_favicon_url(u)
            {
                favorite_favicons.push((u.to_string(), ico));
            }
        }

        let custom_filters_text = if active_url == "doom://settings" {
            fs::read_to_string(&self.custom_filter_path).unwrap_or_default()
        } else {
            String::new()
        };

        let history = if active_url == "doom://history" {
            self.vault.list_history(80).unwrap_or_default()
        } else if active_url == "doom://start" {
            self.vault.list_history(30).unwrap_or_default()
        } else {
            Vec::new()
        };

        let display = self.display_metrics();
        let active_split = self.other_split_tab_id();
        let (_, _, split_stacked) = self.split_panes_phys();
        let split_snap = self.valid_split_panes().map(|(l, r)| SplitSnapshot {
            left_id: l,
            right_id: r,
            ratio: self.split_ratio.clamp(0.25, 0.75),
            stacked: split_stacked,
        });
        let site_permissions = if active_url == "doom://settings" {
            permissions::list_stored_permissions(&self.config.site_permissions)
        } else {
            Vec::new()
        };
        let active_site_shield_disabled = Self::canonical_host_key(&active_url)
            .is_some_and(|h| self.config.shield_disabled_hosts.iter().any(|x| x.eq_ignore_ascii_case(&h)));
        let snap = AppStateSnapshot {
            tabs: tabs_snap,
            active_tab_id: self.active_tab_id.clone(),
            split_tab_id: active_split.clone(),
            split: split_snap,
            is_maximized: self.window.is_maximized(),
            is_fullscreen: self.window.fullscreen().is_some(),
            display: display.clone(),
            config: self.config.clone(),
            search_engine_label: self.config.search_engine.label().to_string(),
            stats: self.adblocker.stats(),
            downloads: self.downloads.snapshot(),
            history,
            reading_list: if matches!(
                active_url.as_str(),
                "doom://history" | "doom://downloads" | "doom://bookmarks"
            ) {
                self.vault.list_reading_list().unwrap_or_default()
            } else {
                Vec::new()
            },
            vault: if active_url.starts_with("doom://history") || active_url == "doom://devtools" {
                self.vault.status()
            } else {
                self.cached_vault_status.clone()
            },
            devtools: if active_url == "doom://devtools" {
                self.devtools_report.clone()
            } else {
                None
            },
            custom_filters_text,
            favorite_favicons,
            homograph_warning: detect_homograph_warning(&active_url),
            site_permissions,
            active_permission: self.active_permission_prompt.clone(),
            torrent_preview: self.active_torrent_preview.clone(),
            default_download_dir: self
                .config
                .resolved_download_dir()
                .to_string_lossy()
                .to_string(),
            context_tab_id: self.context_tab_id.clone(),
            active_site_shield_disabled,
            find_query: self.find_query.clone(),
            find_count: self.find_count,
            find_active_match: self.find_active_match,
            restore_prompt: self.pending_restore_session.as_ref().map(|s| RestoreSessionPrompt {
                tab_count: s.tabs.len(),
                interrupted_by_shutdown: s.interrupted_by_shutdown,
                crashed: !s.clean_exit && !s.interrupted_by_shutdown,
            }),
            proxy_status: self.proxy_status().to_string(),
            startup_proxy_url: self.startup_proxy_url.clone(),
            detected_local_proxy: self.detected_local_proxy.clone(),
        };

        if let Ok(json) = serde_json::to_string(&snap) {
            let script = format!("if(window.updateDoomState) window.updateDoomState({json});");
            self.chrome_browser.eval_js(&script);

            if let Some(ref kind) = self.overlay_kind
                && kind != "suggest"
            {
                let tab_blocked = self.adblocker.tab_blocked_count(&self.active_tab_id);
                let cmd_history = if kind == "command_bar" {
                    self.vault.list_history(24).unwrap_or_default()
                } else {
                    Vec::new()
                };
                let active_space = self
                    .config
                    .spaces
                    .iter()
                    .find(|s| s.id == self.config.active_space_id)
                    .or_else(|| self.config.spaces.first());
                let space_preset = if !self.config.wallpaper_id.is_empty()
                    && self.config.wallpaper_id != "pure"
                {
                    self.config.wallpaper_id.clone()
                } else {
                    active_space
                        .map(|s| s.theme_preset.clone())
                        .unwrap_or_else(|| "pure".into())
                };
                let overlay_payload = serde_json::json!({
                    "active_url": active_url,
                    "active_tab_id": self.active_tab_id,
                    "split_tab_id": active_split,
                    "cmd_mode": self.overlay_cmd_mode,
                    "tab_blocked": tab_blocked,
                    "stats": snap.stats,
                    "downloads": snap.downloads,
                    "homograph_warning": snap.homograph_warning,
                    "is_maximized": snap.is_maximized,
                    "is_fullscreen": snap.is_fullscreen,
                    "theme_mode": self.config.theme_mode,
                    "wallpaper_id": self.config.wallpaper_id,
                    "space_preset": space_preset,
                    "shield_config": {
                        "adblock_enabled": self.config.adblock_enabled,
                        "cookie_banner_blocking": self.config.cookie_banner_blocking,
                        "youtube_hide_shorts": self.config.youtube_hide_shorts,
                        "zero_telemetry_cookies": self.config.zero_telemetry_cookies,
                        "strict_anti_ip_mode": self.config.strict_anti_ip_mode,
                        "pii_leak_guard": self.config.pii_leak_guard,
                    },
                    "search_engine_label": snap.search_engine_label,
                    "sidebar_open": self.config.sidebar_open,
                    "tabs": snap.tabs,
                    "spaces": self.config.spaces,
                    "active_space_id": self.config.active_space_id,
                    "favorites": self.config.favorites,
                    "history": cmd_history,
                    "active_permission": self.active_permission_prompt,
                    "torrent_preview": self.active_torrent_preview,
                    "default_download_dir": snap.default_download_dir,
                    "context_tab_id": self.context_tab_id,
                    "active_site_shield_disabled": snap.active_site_shield_disabled,
                    "proxy_status": snap.proxy_status,
                    "startup_proxy_url": snap.startup_proxy_url,
                    "configured_proxy_url": self.config.proxy_url,
                    "find_query": snap.find_query,
                    "find_count": snap.find_count,
                    "find_active_match": snap.find_active_match,
                    "close_summary": {
                        "tab_count": self.tabs.len(),
                        "active_dl_count": self.downloads.tick_summary(&self.handled_torrent_file_ids).0 as usize,
                    },
                    "display": display
                });
                let ov_script = format!(
                    "if(window.renderOverlay) window.renderOverlay({}, {});",
                    serde_json::to_string(kind).unwrap_or_else(|_| "\"shield\"".into()),
                    overlay_payload
                );
                self.overlay_browser.eval_js(&ov_script);
            }
        }
    }

    fn active_tab_mut(&mut self) -> Option<&mut TabItem> {
        let id = self.active_tab_id.clone();
        self.tabs.iter_mut().find(|t| t.id == id)
    }

    fn proxy_status(&self) -> &'static str {
        let configured = sanitize_proxy_url(&self.config.proxy_url).unwrap_or_default();
        if configured != self.startup_proxy_url {
            "restart_required"
        } else if !self.startup_proxy_url.is_empty() {
            "active"
        } else {
            "direct"
        }
    }

    fn is_library_url(url: &str) -> bool {
        matches!(
            url,
            "doom://downloads"
                | "doom://history"
                | "doom://bookmarks"
                | "doom://devtools"
                | "sentry://downloads"
                | "sentry://history"
                | "sentry://bookmarks"
                | "sentry://devtools"
        )
    }

    fn open_or_focus_internal(&mut self, page: &str) {
        self.hide_overlay();
        let active_space = self.config.active_space_id.clone();
        if let Some(existing_id) = self
            .tabs
            .iter()
            .find(|t| t.space_id == active_space && t.url == page)
            .map(|t| t.id.clone())
        {
            self.switch_tab(&existing_id);
            return;
        }
        let active_url = self
            .tabs
            .iter()
            .find(|t| t.id == self.active_tab_id)
            .map(|t| t.url.clone())
            .unwrap_or_default();
        if active_url == "doom://start"
            || active_url == "sentry://start"
            || (Self::is_library_url(&active_url) && Self::is_library_url(page))
        {
            self.navigate_active_tab(page, true);
        } else {
            self.new_tab(page, false);
        }
    }

    fn internal_title_for(page: &str) -> String {
        match page {
            "doom://downloads" | "sentry://downloads" => "Downloads".to_string(),
            "doom://history" | "sentry://history" => "History".to_string(),
            "doom://bookmarks" | "sentry://bookmarks" => "Bookmarks & Reading List".to_string(),
            "doom://devtools" | "sentry://devtools" => "Diagnostics".to_string(),
            "doom://settings" | "sentry://settings" => "Settings".to_string(),
            _ => "Start Page".to_string(),
        }
    }

    fn navigate_active_tab(&mut self, raw_input: &str, record_history_stack: bool) {
        self.hide_overlay();
        let resolved =
            parse_omnibox_input(raw_input, &self.config.search_engine, self.config.https_first);
        match resolved {
            OmniboxResolution::BlockedDangerous(bad) => {
                if let Some(t) = self.active_tab_mut() {
                    t.title = format!("Blocked unsafe scheme: {bad}");
                }
                self.push_state_to_ui();
            }
            OmniboxResolution::Magnet(magnet) => {
                self.open_torrent_preview(magnet, false);
            }
            OmniboxResolution::Internal(page) => {
                cancel_permission_prompts_for_tab(&self.active_tab_id);
                if page == "doom://devtools" {
                    self.run_devtools_diagnostics();
                }
                if let Some(t) = self.active_tab_mut() {
                    if record_history_stack && t.url != page {
                        t.back_stack.push(t.url.clone());
                        t.forward_stack.clear();
                    }
                    t.url = page.clone();
                    t.is_loading = false;
                    t.hide_until_commit = false;
                    t.hibernated = false;
                    t.last_active_unix = now_unix();
                    t.title = Self::internal_title_for(&page);
                    if let Some(ref wv) = t.webview {
                        wv.set_visible(false);
                    }
                }
                self.relayout();
                self.push_state_to_ui();
            }
            OmniboxResolution::ExternalUrl(url) => {
                cancel_permission_prompts_for_tab(&self.active_tab_id);
                let mut target_url = url;
                if let Some(host_key) = Self::canonical_host_key(&target_url)
                    && self.http_fallback_hosts.contains(&host_key)
                    && target_url.to_ascii_lowercase().starts_with("https://")
                    && let Ok(mut parsed) = Url::parse(&target_url)
                {
                    let _ = parsed.set_scheme("http");
                    target_url = parsed.to_string();
                }
                let clean_url = if self.config.strip_tracking_params {
                    strip_tracking_params(&target_url)
                } else {
                    target_url
                };
                self.adblocker.reset_tab_count(&self.active_tab_id);
                let active_id = self.active_tab_id.clone();
                let (cx, cy, cw, ch) = self.pane_bounds_phys(&active_id);

                let needs_create = self
                    .tabs
                    .iter()
                    .find(|t| t.id == active_id)
                    .map(|t| t.webview.is_none())
                    .unwrap_or(false);

                if needs_create {
                    let is_ephemeral = self
                        .tabs
                        .iter()
                        .find(|t| t.id == active_id)
                        .map(|t| t.ephemeral)
                        .unwrap_or(false);
                    let eph_ctx = if is_ephemeral {
                        if self.ephemeral_ctx.is_none() {
                            self.ephemeral_ctx = create_ephemeral_request_context();
                        }
                        self.ephemeral_ctx.clone()
                    } else {
                        None
                    };
                    let init_script = self
                        .filter_policy
                        .read()
                        .map(|p| p.init_script.clone())
                        .unwrap_or_default();

                    if let Ok(wv) = create_tab_browser(
                        &active_id,
                        self.window.hwnd(),
                        &clean_url,
                        cx,
                        cy,
                        cw,
                        ch,
                        self.theme_argb(),
                        &init_script,
                        eph_ctx,
                        Arc::clone(&self.adblocker),
                        Arc::clone(&self.filter_policy),
                        self.proxy.clone(),
                    ) && let Some(t) = self.active_tab_mut()
                    {
                        if record_history_stack && t.url != clean_url {
                            t.back_stack.push(t.url.clone());
                            t.forward_stack.clear();
                        }
                        t.skip_next_history_push = true;
                        t.is_loading = true;
                        t.hide_until_commit = true;
                        t.hibernated = false;
                        t.last_active_unix = now_unix();
                        t.favicon_url = cached_favicon_url(&clean_url);
                        t.url = clean_url.clone();
                        t.title = clean_url.clone();
                        t.webview = Some(wv);
                    }
                } else if let Some(t) = self.active_tab_mut() {
                    if record_history_stack && t.url != clean_url {
                        t.back_stack.push(t.url.clone());
                        t.forward_stack.clear();
                    }
                    t.skip_next_history_push = true;
                    t.is_loading = true;
                    t.hide_until_commit = true;
                    t.hibernated = false;
                    t.last_active_unix = now_unix();
                    t.favicon_url = cached_favicon_url(&clean_url);
                    t.url = clean_url.clone();
                    t.title = clean_url.clone();
                    if let Some(ref wv) = t.webview {
                        wv.set_visible(false);
                        wv.load_url(&clean_url);
                    }
                }

                if !self
                    .tabs
                    .iter()
                    .find(|t| t.id == active_id)
                    .map(|t| t.ephemeral)
                    .unwrap_or(false)
                {
                    let redacted = redact_url_for_storage(&clean_url);
                    let _ = self.vault.record_history(&redacted, &redacted, now_unix());
                }

                self.relayout();
                self.push_state_to_ui();
            }
        }
    }

    fn inject_cosmetic_css_for_tab(&self, tab_id: &str) {
        if let Some(t) = self.tabs.iter().find(|t| t.id == tab_id)
            && !t.url.starts_with("doom://")
            && let Some(ref wv) = t.webview
        {
            let site_off = Self::canonical_host_key(&t.url)
                .is_some_and(|h| self.config.shield_disabled_hosts.iter().any(|x| x.eq_ignore_ascii_case(&h)));
            if !self.config.adblock_enabled || site_off {
                wv.eval_js(
                    "(function(){['__doom_cosmetic','__doom_collapse_ads','__doom_yt_adblock'].forEach(id=>{const el=document.getElementById(id);if(el)el.textContent='';});})();",
                );
                return;
            }
            let bundle = self.adblocker.cosmetic_resources_for_url(&t.url);
            if bundle.generichide {
                wv.eval_js(
                    "(function(){window.__doomGenerichide=true;const c=document.getElementById('__doom_collapse_ads');if(c)c.textContent='';})();",
                );
            }
            if !bundle.css.is_empty()
                && let Ok(css_json) = serde_json::to_string(&bundle.css)
            {
                let js = format!(
                    "(function(){{let s=document.getElementById('__doom_cosmetic');if(!s){{s=document.createElement('style');s.id='__doom_cosmetic';(document.head||document.documentElement).appendChild(s);}}s.textContent={css_json};}})();"
                );
                wv.eval_js(&js);
            }
            if !bundle.procedural_json.is_empty()
                && let Some(proc_js) = build_procedural_filter_js(&bundle.procedural_json)
            {
                wv.eval_js(&proc_js);
            }
            if !bundle.injected_script.is_empty() {
                let wrapped = format!(
                    "(function(){{try{{\n{}\n}}catch(_){{}}}})();",
                    bundle.injected_script
                );
                wv.eval_js(&wrapped);
            }
        }
    }

    fn apply_youtube_shorts_live(&self) {
        let hide = self.config.youtube_hide_shorts;
        let js = format!("if(window.__doomSetHideShorts) window.__doomSetHideShorts({hide});");
        for tab in &self.tabs {
            if (tab.url.contains("youtube.com") || tab.url.contains("youtu.be"))
                && let Some(ref wv) = tab.webview
            {
                wv.eval_js(&js);
            }
        }
    }

    fn new_tab(&mut self, url: &str, ephemeral: bool) {
        if url == "doom://start"
            && !ephemeral
            && let Some(cur) = self.tabs.iter().find(|t| t.id == self.active_tab_id)
            && cur.space_id == self.config.active_space_id
            && cur.url == "doom://start"
            && cur.back_stack.is_empty()
            && self.split_panes.is_none()
        {
            // Focus the existing untouched Start Page instead of stacking multiple empty home pages
            self.hide_overlay();
            self.relayout();
            self.push_state_to_ui();
            self.chrome_browser
                .eval_js("if(window.focusStartInput) window.focusStartInput();");
            return;
        }
        let id = uuid::Uuid::new_v4().to_string();
        let tab = TabItem {
            id: id.clone(),
            space_id: self.config.active_space_id.clone(),
            title: if ephemeral {
                "Private Tab".into()
            } else {
                "Start Page".into()
            },
            url: "doom://start".to_string(),
            favicon_url: None,
            is_loading: false,
            hide_until_commit: false,
            ephemeral,
            back_stack: Vec::new(),
            forward_stack: Vec::new(),
            can_go_back_native: false,
            can_go_forward_native: false,
            skip_next_history_push: false,
            last_active_unix: now_unix(),
            hibernated: false,
            muted: false,
            zoom_pct: 100,
            reader_active: false,
            webview: None,
        };
        self.tabs.push(tab);
        self.split_panes = None;
        self.active_tab_id = id;
        self.sync_session_snapshot();
        if url != "doom://start" {
            self.navigate_active_tab(url, false);
        } else {
            self.hide_overlay();
            self.relayout();
            self.push_state_to_ui();
            self.chrome_browser
                .eval_js("if(window.focusStartInput) window.focusStartInput();");
        }
    }

    fn close_tab(&mut self, id: &str) {
        cancel_permission_prompts_for_tab(id);
        let Some(pos) = self.tabs.iter().position(|t| t.id == id) else {
            return;
        };

        // Never kill the browser or create stacked Start Pages when closing the last remaining tab
        if self.tabs.len() == 1 {
            if self.tabs[0].url == "doom://start" && !self.tabs[0].ephemeral {
                self.chrome_browser
                    .eval_js("if(window.showToast) window.showToast('Use the X button or Alt+F4 to close Doom');");
                return;
            }
            let was_eph = self.tabs[0].ephemeral;
            if !was_eph && self.tabs[0].url != "doom://start" {
                self.closed_tabs.push(ClosedTabEntry {
                    space_id: self.tabs[0].space_id.clone(),
                    title: self.tabs[0].title.clone(),
                    url: self.tabs[0].url.clone(),
                    ephemeral: false,
                    back_stack: self.tabs[0].back_stack.clone(),
                    forward_stack: self.tabs[0].forward_stack.clone(),
                });
                if self.closed_tabs.len() > 25 {
                    self.closed_tabs.remove(0);
                }
            }
            if let Some(wv) = self.tabs[0].webview.take() {
                wv.close();
            }
            self.tabs[0].url = "doom://start".to_string();
            self.tabs[0].title = "Start Page".to_string();
            self.tabs[0].favicon_url = None;
            self.tabs[0].is_loading = false;
            self.tabs[0].hide_until_commit = false;
            self.tabs[0].ephemeral = false;
            self.tabs[0].hibernated = false;
            self.tabs[0].muted = false;
            self.tabs[0].back_stack.clear();
            self.tabs[0].forward_stack.clear();
            self.tabs[0].can_go_back_native = false;
            self.tabs[0].can_go_forward_native = false;
            self.tabs[0].last_active_unix = now_unix();
            if self.ephemeral_ctx.is_some() {
                self.ephemeral_ctx = None;
                let _ = fs::remove_dir_all(webview_profile_dir(true));
            }
            self.split_panes = None;
            self.hide_overlay();
            self.relayout();
            self.sync_session_snapshot();
            self.push_state_to_ui();
            return;
        }

        let split_partner = match self.split_panes.take() {
            Some((l, r)) if l == id => Some(r),
            Some((l, r)) if r == id => Some(l),
            other => {
                self.split_panes = other;
                None
            }
        };
        let mut removed = self.tabs.remove(pos);
        if !removed.ephemeral && removed.url != "doom://start" {
            self.closed_tabs.push(ClosedTabEntry {
                space_id: removed.space_id.clone(),
                title: removed.title.clone(),
                url: removed.url.clone(),
                ephemeral: false,
                back_stack: removed.back_stack.clone(),
                forward_stack: removed.forward_stack.clone(),
            });
            if self.closed_tabs.len() > 25 {
                self.closed_tabs.remove(0);
            }
        }
        if let Some(wv) = removed.webview.take() {
            wv.close();
        }
        if !self.tabs.iter().any(|t| t.ephemeral) && self.ephemeral_ctx.is_some() {
            self.ephemeral_ctx = None;
            let _ = fs::remove_dir_all(webview_profile_dir(true));
        }
        if self.active_tab_id == id {
            if let Some(partner) = split_partner.filter(|p| self.tabs.iter().any(|t| &t.id == p)) {
                self.active_tab_id = partner;
            } else {
                let active_space = self.config.active_space_id.clone();
                if let Some(same_space) = self.tabs.iter().find(|t| t.space_id == active_space) {
                    self.active_tab_id = same_space.id.clone();
                } else {
                    let next_idx = pos.min(self.tabs.len() - 1);
                    self.active_tab_id = self.tabs[next_idx].id.clone();
                    self.config.active_space_id = self.tabs[next_idx].space_id.clone();
                }
            }
            let awake_id = self.active_tab_id.clone();
            self.ensure_tab_webview_awake(&awake_id);
        }
        self.hide_overlay();
        self.relayout();
        self.sync_session_snapshot();
        self.push_state_to_ui();
    }

    fn is_tab_auto_sleep_exempt(url: &str) -> bool {
        let lower = url.to_ascii_lowercase();
        if lower.contains("youtube.com/watch")
            || lower.contains("music.youtube.com")
            || lower.contains("open.spotify.com")
            || lower.contains("spotify.com")
            || lower.contains("meet.google.com")
            || lower.contains("zoom.us")
            || lower.contains("teams.microsoft.com")
            || lower.contains("discord.com")
            || lower.contains("twitch.tv")
        {
            return true;
        }
        Url::parse(url)
            .ok()
            .and_then(|u| u.host_str().map(is_auth_or_payment_host))
            .unwrap_or(false)
    }

    fn ensure_tab_webview_awake(&mut self, id: &str) {
        let Some(idx) = self.tabs.iter().position(|t| t.id == id) else {
            return;
        };
        let now = now_unix();
        self.tabs[idx].last_active_unix = now;
        if self.tabs[idx].url.starts_with("doom://") || self.tabs[idx].webview.is_some() {
            self.tabs[idx].hibernated = false;
            return;
        }
        let target_url = self.tabs[idx].url.clone();
        let is_eph = self.tabs[idx].ephemeral;
        let eph_ctx = if is_eph {
            if self.ephemeral_ctx.is_none() {
                self.ephemeral_ctx = create_ephemeral_request_context();
            }
            self.ephemeral_ctx.clone()
        } else {
            None
        };
        let (cx, cy, cw, ch) = self.pane_bounds_phys(id);
        let init_script = self
            .filter_policy
            .read()
            .map(|p| p.init_script.clone())
            .unwrap_or_default();
        if let Ok(wv) = create_tab_browser(
            id,
            self.window.hwnd(),
            &target_url,
            cx,
            cy,
            cw,
            ch,
            self.theme_argb(),
            &init_script,
            eph_ctx,
            Arc::clone(&self.adblocker),
            Arc::clone(&self.filter_policy),
            self.proxy.clone(),
        ) && let Some(t) = self.tabs.iter_mut().find(|t| t.id == id)
        {
            if t.muted {
                wv.set_audio_muted(true);
            }
            t.hibernated = false;
            t.is_loading = true;
            t.hide_until_commit = true;
            t.skip_next_history_push = true;
            t.last_active_unix = now;
            t.webview = Some(wv);
        }
    }

    fn sleep_inactive_tabs(&mut self, force_all_eligible: bool) -> usize {
        if !force_all_eligible && !self.config.memory_saver {
            return 0;
        }
        let now = now_unix();
        let cutoff_secs = (self.config.memory_saver_minutes.max(1) as i64) * 60;
        let split_pair = self.valid_split_panes();
        let active_id = self.active_tab_id.clone();
        let mut slept = 0usize;
        for t in &mut self.tabs {
            if t.id == active_id
                || split_pair
                    .as_ref()
                    .is_some_and(|(l, r)| *l == t.id || *r == t.id)
                || t.url.starts_with("doom://")
                || t.ephemeral
                || t.is_loading
                || t.webview.is_none()
            {
                continue;
            }
            if !force_all_eligible
                && (Self::is_tab_auto_sleep_exempt(&t.url)
                    || now.saturating_sub(t.last_active_unix) < cutoff_secs)
            {
                continue;
            }
            if let Some(wv) = t.webview.take() {
                cancel_permission_prompts_for_tab(&t.id);
                wv.close();
                t.hibernated = true;
                t.is_loading = false;
                t.hide_until_commit = false;
                slept += 1;
            }
        }
        slept
    }

    fn switch_tab(&mut self, id: &str) {
        if let Some(tab_space) = self.tabs.iter().find(|t| t.id == id).map(|t| t.space_id.clone())
        {
            if let Some(prev) = self.tabs.iter_mut().find(|t| t.id == self.active_tab_id) {
                prev.last_active_unix = now_unix();
            }
            let in_current_split = matches!(
                self.valid_split_panes(),
                Some((ref l, ref r)) if l == id || r == id
            );
            if in_current_split {
                // Focus the clicked split pane WITHOUT moving/swapping left<->right positions
                self.active_tab_id = id.to_string();
            } else {
                self.split_panes = None;
                self.active_tab_id = id.to_string();
                if tab_space != self.config.active_space_id {
                    self.config.active_space_id = tab_space;
                    let _ = self.config.save();
                }
            }
            self.ensure_tab_webview_awake(id);
            self.hide_overlay();
            self.relayout();
            self.push_state_to_ui();
        }
    }

    fn switch_space(&mut self, space_id: &str) {
        if !self.config.spaces.iter().any(|s| s.id == space_id) {
            return;
        }
        let prev_space = self.config.active_space_id.clone();
        if prev_space == space_id {
            return;
        }
        self.config.active_space_id = space_id.to_string();
        self.split_panes = None;
        let _ = self.config.save();
        if let Some(existing) = self
            .tabs
            .iter()
            .rev()
            .find(|t| t.space_id == space_id)
            .map(|t| t.id.clone())
        {
            // Clean up a lone untouched Start Page in the old Space so Start Pages don't accumulate across Spaces
            let prev_space_count = self.tabs.iter().filter(|t| t.space_id == prev_space).count();
            if prev_space_count == 1
                && let Some(idx) = self.tabs.iter().position(|t| {
                    t.space_id == prev_space
                        && t.url == "doom://start"
                        && t.back_stack.is_empty()
                        && !t.ephemeral
                })
            {
                let mut orphan = self.tabs.remove(idx);
                if let Some(wv) = orphan.webview.take() {
                    wv.close();
                }
            }
            self.active_tab_id = existing.clone();
            self.ensure_tab_webview_awake(&existing);
            self.hide_overlay();
            self.relayout();
            self.sync_session_snapshot();
            self.push_state_to_ui();
        } else if self.tabs.iter().filter(|t| t.space_id == prev_space).count() == 1
            && let Some(t) = self.tabs.iter_mut().find(|t| {
                t.space_id == prev_space
                    && t.url == "doom://start"
                    && t.back_stack.is_empty()
                    && !t.ephemeral
            })
        {
            // Move the idle Start Page into the newly selected empty Space instead of cloning duplicates
            t.space_id = space_id.to_string();
            self.active_tab_id = t.id.clone();
            self.hide_overlay();
            self.relayout();
            self.sync_session_snapshot();
            self.push_state_to_ui();
        } else {
            self.new_tab("doom://start", false);
        }
    }

    fn request_window_close(&mut self) -> bool {
        if self.is_exiting {
            return false;
        }
        let (has_active_dl, _, _) = self.downloads.tick_summary(&self.handled_torrent_file_ids);
        let tab_count = self.tabs.len();
        if (self.config.confirm_close_multiple_tabs && tab_count > 1) || has_active_dl {
            self.overlay_anchor = None;
            self.context_tab_id = None;
            self.overlay_kind = Some("confirm_close".into());
            self.relayout();
            self.push_state_to_ui();
            self.overlay_browser.set_focus(true);
            return false;
        }
        self.perform_clean_shutdown_exit();
        false
    }

    fn perform_clean_shutdown_exit(&mut self) {
        if self.is_exiting {
            return;
        }
        self.is_exiting = true;
        // Hide the main window immediately so exit feels instant while CEF tears down child HWNDs cleanly
        self.window.set_visible(false);
        self.flush_session_now(true);
        self.shutdown_all_browsers();
        let remaining = begin_cef_shutdown();
        if remaining == 0 {
            let _ = self.proxy.send_event(UserEvent::QuitApp);
        } else {
            // Keep event loop pumping Win32 messages until on_before_close finishes, with a hard watchdog
            let watchdog_proxy = self.proxy.clone();
            self.runtime.spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(1800)).await;
                let _ = watchdog_proxy.send_event(UserEvent::ForceQuitTimeout);
            });
        }
    }

    fn restore_pending_session(&mut self) {
        let Some(sess) = self.pending_restore_session.take() else {
            return;
        };
        let mut added_ids = Vec::new();
        for st in sess.tabs {
            let norm_url = if let Some(rest) = st.url.strip_prefix("sentry://") {
                format!("doom://{rest}")
            } else {
                st.url.clone()
            };
            if norm_url.trim().is_empty() || norm_url == "doom://start" {
                continue;
            }
            if self.tabs.iter().any(|existing| existing.url == norm_url && existing.space_id == st.space_id) {
                continue;
            }
            let sid = if self.config.spaces.iter().any(|s| s.id == st.space_id) {
                st.space_id
            } else {
                self.config.active_space_id.clone()
            };
            let new_id = uuid::Uuid::new_v4().to_string();
            let is_ext = !norm_url.starts_with("doom://");
            self.tabs.push(TabItem {
                id: new_id.clone(),
                space_id: sid,
                title: if st.title.is_empty() { norm_url.clone() } else { st.title },
                url: norm_url.clone(),
                favicon_url: if is_ext { cached_favicon_url(&norm_url) } else { None },
                is_loading: false,
                hide_until_commit: false,
                ephemeral: false,
                back_stack: st.back_stack,
                forward_stack: st.forward_stack,
                can_go_back_native: false,
                can_go_forward_native: false,
                skip_next_history_push: false,
                last_active_unix: now_unix(),
                hibernated: is_ext,
                muted: st.muted,
                zoom_pct: 100,
                reader_active: false,
                webview: None,
            });
            added_ids.push((st.id, new_id));
        }

        if let Some((_, mapped_active)) = added_ids.iter().find(|(old, _)| *old == sess.active_tab_id) {
            self.active_tab_id = mapped_active.clone();
        } else if let Some((_, first_restored)) = added_ids.first() {
            self.active_tab_id = first_restored.clone();
        }

        // Remove lone untouched initial Start Page after restoring real tabs
        if !added_ids.is_empty() && self.tabs.len() > added_ids.len() {
            self.tabs.retain(|t| {
                !(t.url == "doom://start"
                    && t.back_stack.is_empty()
                    && t.id != self.active_tab_id)
            });
        }

        let aid = self.active_tab_id.clone();
        if let Some(sp) = self.tabs.iter().find(|t| t.id == aid).map(|t| t.space_id.clone()) {
            self.config.active_space_id = sp;
        }
        self.ensure_tab_webview_awake(&aid);
        self.hide_overlay();
        self.relayout();
        self.sync_session_snapshot();
        self.push_state_to_ui();
    }

    fn open_command_bar(&mut self) {
        self.open_command_bar_mode("new_tab");
    }

    fn open_command_bar_mode(&mut self, mode: &str) {
        self.overlay_kind = Some("command_bar".to_string());
        self.overlay_cmd_mode = mode.to_string();
        self.relayout();
        self.overlay_browser
            .eval_js("if(window.resetCommandBar) window.resetCommandBar();");
        self.push_state_to_ui();
        self.overlay_browser.set_focus(true);
        self.overlay_browser
            .eval_js("if(window.focusCommandBar) window.focusCommandBar();");
    }

    fn copy_text_to_clipboard(&self, text: &str, toast: &str) {
        if let (Ok(txt_json), Ok(toast_json)) = (serde_json::to_string(text), serde_json::to_string(toast)) {
            let js = format!(
                "(function(){{const u={txt_json}; if(navigator.clipboard&&navigator.clipboard.writeText){{navigator.clipboard.writeText(u).catch(()=>{{}});}} try{{const a=document.createElement('textarea');a.value=u;a.style.position='fixed';a.style.opacity='0';document.body.appendChild(a);a.select();document.execCommand('copy');a.remove();}}catch(_){{}} if(window.showToast) window.showToast({toast_json});}})();"
            );
            self.chrome_browser.eval_js(&js);
        }
    }

    fn copy_active_url(&self) {
        if let Some(t) = self.tabs.iter().find(|t| t.id == self.active_tab_id) {
            let url = t.url.clone();
            self.copy_text_to_clipboard(&url, "Link copied");
        }
    }

    fn apply_zoom_step(&mut self, delta: i32, reset: bool, explicit_pct: Option<u32>) {
        const STEPS: &[u32] = &[50, 67, 75, 80, 90, 100, 110, 125, 150, 175, 200, 250, 300];
        let applied: u32;
        if let Some(t) = self.tabs.iter_mut().find(|t| t.id == self.active_tab_id)
            && !t.url.starts_with("doom://")
        {
            let next = if reset {
                100
            } else if let Some(p) = explicit_pct {
                p.clamp(50, 300)
            } else if delta > 0 {
                STEPS.iter().copied().find(|&s| s > t.zoom_pct).unwrap_or(300)
            } else {
                STEPS.iter().rev().copied().find(|&s| s < t.zoom_pct).unwrap_or(50)
            };
            t.zoom_pct = next;
            applied = next;
            if let Some(ref wv) = t.webview {
                wv.set_zoom_pct(next);
            }
        } else {
            return;
        }
        self.chrome_browser.eval_js(&format!(
            "if(window.showToast) window.showToast('Zoom {applied}%');"
        ));
        self.push_state_to_ui();
    }

    fn open_find_bar(&mut self) {
        let on_internal = self
            .tabs
            .iter()
            .find(|t| t.id == self.active_tab_id)
            .is_some_and(|t| t.url.starts_with("doom://"));
        if on_internal {
            self.chrome_browser.eval_js(
                "if(window.showToast) window.showToast('Open a webpage to use Find in Page');",
            );
            return;
        }
        self.overlay_kind = Some("find".to_string());
        self.relayout();
        self.push_state_to_ui();
        self.overlay_browser.set_focus(true);
        self.overlay_browser
            .eval_js("if(window.focusFindInput) window.focusFindInput();");
    }

    fn toggle_reader_mode_active(&mut self) {
        let mut next_state = false;
        let mut ran = false;
        if let Some(t) = self.tabs.iter_mut().find(|t| t.id == self.active_tab_id)
            && !t.url.starts_with("doom://")
            && let Some(ref wv) = t.webview
        {
            t.reader_active = !t.reader_active;
            next_state = t.reader_active;
            ran = true;
            if next_state {
                let js = r#"(function(){
                    if(document.getElementById('__doom_reader_root')) return;
                    const pick = document.querySelector('article, main, [role="main"], .post-content, .article-body') || document.body;
                    const title = document.title || location.hostname;
                    const rawParas = Array.from(pick.querySelectorAll('h1,h2,h3,p,blockquote,pre,ul,ol'))
                        .filter(n => n.innerText && n.innerText.trim().length > 20)
                        .slice(0, 260);
                    const root = document.createElement('div');
                    root.id = '__doom_reader_root';
                    root.style.cssText = 'position:fixed;inset:0;z-index:2147483646;overflow:auto;background:#121316;color:#e7e9ee;padding:48px 20px 80px;font-family:Georgia,"Times New Roman",serif;line-height:1.72;';
                    const wrap = document.createElement('div');
                    wrap.style.cssText = 'max-width:720px;margin:0 auto;';
                    const hdr = document.createElement('div');
                    hdr.style.cssText = 'display:flex;justify-content:space-between;align-items:center;margin-bottom:28px;font-family:-apple-system,Segoe UI,sans-serif;font-size:13px;color:#9aa2b1;';
                    const hostSpan = document.createElement('span');
                    hostSpan.textContent = location.hostname.replace(/^www\./,'') + ' · Reader View';
                    const closeBtn = document.createElement('button');
                    closeBtn.textContent = 'Exit Reader';
                    closeBtn.style.cssText = 'background:#242730;color:#fff;border:1px solid rgba(255,255,255,0.14);border-radius:8px;padding:6px 12px;cursor:pointer;font-size:12px;';
                    closeBtn.onclick = () => root.remove();
                    hdr.appendChild(hostSpan); hdr.appendChild(closeBtn);
                    const h1 = document.createElement('h1');
                    h1.style.cssText = 'font-family:-apple-system,Segoe UI,sans-serif;font-size:30px;line-height:1.25;margin:0 0 22px;color:#ffffff;';
                    h1.textContent = title;
                    wrap.appendChild(hdr); wrap.appendChild(h1);
                    rawParas.forEach(n => {
                        const clone = document.createElement(n.tagName.toLowerCase() === 'h1' ? 'h2' : n.tagName.toLowerCase());
                        clone.textContent = n.innerText.trim();
                        clone.style.cssText = /^h[1-3]$/.test(clone.tagName.toLowerCase())
                            ? 'font-family:-apple-system,Segoe UI,sans-serif;margin:26px 0 10px;color:#fff;'
                            : 'font-size:18px;margin:0 0 16px;color:#d9dde6;';
                        wrap.appendChild(clone);
                    });
                    if(!rawParas.length){
                        const p = document.createElement('p');
                        p.style.fontSize = '17px';
                        p.textContent = (pick.innerText || '').slice(0, 24000);
                        wrap.appendChild(p);
                    }
                    root.appendChild(wrap);
                    document.body.appendChild(root);
                })();"#;
                wv.eval_js(js);
            } else {
                wv.eval_js("var r=document.getElementById('__doom_reader_root');if(r)r.remove();");
            }
        }
        if ran {
            let msg = if next_state { "Reader View enabled" } else { "Reader View closed" };
            self.chrome_browser.eval_js(&format!(
                "if(window.showToast) window.showToast('{msg}');"
            ));
            self.push_state_to_ui();
        }
    }

    fn export_bookmarks_html(&self) {
        let Some(dest) = rfd::FileDialog::new()
            .set_file_name("doom-bookmarks.html")
            .add_filter("HTML Bookmarks", &["html", "htm"])
            .save_file()
        else {
            return;
        };
        let esc_html = |s: &str| {
            s.replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
                .replace('"', "&quot;")
        };
        let mut out = String::from(
            "<!DOCTYPE NETSCAPE-Bookmark-file-1>\n<META HTTP-EQUIV=\"Content-Type\" CONTENT=\"text/html; charset=UTF-8\">\n<TITLE>Doom Bookmarks</TITLE>\n<H1>Doom Bookmarks</H1>\n<DL><p>\n",
        );
        for fav in &self.config.favorites {
            out.push_str(&format!(
                "    <DT><A HREF=\"{}\">{}</A>\n",
                esc_html(&fav.url),
                esc_html(&fav.title)
            ));
        }
        if let Some(sp) = self.config.spaces.first() {
            for pin in &sp.pins {
                out.push_str(&format!(
                    "    <DT><A HREF=\"{}\">{}</A>\n",
                    esc_html(&pin.url),
                    esc_html(&pin.title)
                ));
            }
            for fl in &sp.folders {
                out.push_str(&format!("    <DT><H3>{}</H3>\n    <DL><p>\n", esc_html(&fl.name)));
                for item in &fl.items {
                    out.push_str(&format!(
                        "        <DT><A HREF=\"{}\">{}</A>\n",
                        esc_html(&item.url),
                        esc_html(&item.title)
                    ));
                }
                out.push_str("    </DL><p>\n");
            }
        }
        out.push_str("</DL><p>\n");
        let toast = if fs::write(&dest, out).is_ok() {
            "Bookmarks exported"
        } else {
            "Failed to export bookmarks"
        };
        self.chrome_browser
            .eval_js(&format!("if(window.showToast) window.showToast('{toast}');"));
    }

    fn import_bookmarks_html(&mut self) {
        let Some(src) = rfd::FileDialog::new()
            .add_filter("HTML Bookmarks", &["html", "htm"])
            .pick_file()
        else {
            return;
        };
        let Ok(raw) = fs::read_to_string(&src) else {
            return;
        };
        let mut added_urls = Vec::new();
        let lower = raw.to_ascii_lowercase();
        let mut idx = 0usize;
        let sid = self.config.active_space_id.clone();
        while let Some(rel) = lower[idx..].find("<a ") {
            let start = idx + rel;
            let Some(end_tag) = lower[start..].find('>') else {
                break;
            };
            let attrs = &raw[start..start + end_tag + 1];
            let attrs_l = &lower[start..start + end_tag + 1];
            if let Some(hp) = attrs_l.find("href=") {
                let rest = attrs[hp + 5..].trim_start();
                let href = rest
                    .strip_prefix('"')
                    .and_then(|s| s.split('"').next())
                    .or_else(|| rest.strip_prefix('\'').and_then(|s| s.split('\'').next()))
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let title_start = start + end_tag + 1;
                let title_end = lower[title_start..]
                    .find("</a>")
                    .map(|p| title_start + p)
                    .unwrap_or(title_start);
                let title = raw[title_start..title_end].trim().to_string();
                if is_safe_http_scheme(&href)
                    && let Ok(parsed) = Url::parse(&href)
                    && parsed.host_str().is_some()
                    && let Some(sp) = self.config.spaces.iter_mut().find(|s| s.id == sid)
                    && !sp.pins.iter().any(|p| p.url.eq_ignore_ascii_case(&href))
                {
                    sp.pins.push(PinnedBookmark {
                        id: uuid::Uuid::new_v4().to_string(),
                        title: if title.is_empty() { href.clone() } else { title },
                        url: href.clone(),
                    });
                    added_urls.push(href);
                }
            }
            idx = start + end_tag + 1;
            if added_urls.len() >= 500 {
                break;
            }
        }
        let n = added_urls.len();
        if n > 0 {
            let _ = self.config.save();
            self.spawn_favicon_prefetch(added_urls);
            self.push_state_to_ui();
        }
        self.chrome_browser.eval_js(&format!(
            "if(window.showToast) window.showToast('Imported {n} bookmark(s)');"
        ));
    }

    fn panic_burn(&mut self) {
        self.split_panes = None;
        for tab in &mut self.tabs {
            cancel_permission_prompts_for_tab(&tab.id);
            if let Some(wv) = tab.webview.take() {
                wv.close();
            }
        }
        self.tabs.clear();
        self.closed_tabs.clear();
        self.pending_permission_queue.clear();
        self.active_permission_prompt = None;
        self.pending_magnet_urls.clear();
        self.active_torrent_preview = None;
        self.handled_torrent_file_ids.clear();
        self.ipc_log.clear();
        self.devtools_report = None;
        self.ephemeral_ctx = None;
        let _ = self.vault.clear_history_and_scrub();
        self.vault.lock();
        self.cached_vault_status = self.vault.status();
        let _ = fs::remove_dir_all(webview_profile_dir(true));
        self.hide_overlay();
        self.new_tab("doom://start", false);
    }

    fn shutdown_all_browsers(&mut self) {
        self.hide_overlay();
        for tab in &mut self.tabs {
            if let Some(wv) = tab.webview.take() {
                wv.close();
            }
        }
        self.overlay_browser.close();
        self.chrome_browser.close();
        if self.config.scrub_cache_on_exit {
            let _ = fs::remove_dir_all(webview_profile_dir(true));
        }
    }

    fn push_ipc_log(&mut self, cmd: &str, detail: String) {
        let mut safe_detail = if detail.contains("://") {
            redact_url_for_storage(&detail)
        } else {
            detail
        };
        if safe_detail.len() > 256 {
            let mut cut = 256;
            while cut > 0 && !safe_detail.is_char_boundary(cut) {
                cut -= 1;
            }
            safe_detail.truncate(cut);
        }
        self.ipc_log.insert(
            0,
            IpcLogEntry {
                ts_unix: now_unix(),
                cmd: cmd.to_string(),
                detail: safe_detail,
            },
        );
        self.ipc_log.truncate(30);
    }

    fn handle_ipc(&mut self, raw: &str) {
        let Ok(msg) = serde_json::from_str::<IpcMessage>(raw) else {
            return;
        };

        if msg.cmd != "omnibox_suggest" && msg.cmd != "close_overlay" {
            self.push_ipc_log(
                &msg.cmd,
                msg.input
                    .clone()
                    .or(msg.page.clone())
                    .or(msg.url.clone())
                    .unwrap_or_default(),
            );
        }

        match msg.cmd.as_str() {
            "ui_ready" => {
                self.ui_ready = true;
                self.relayout();
                self.push_state_to_ui();
                if !self.revealed {
                    self.revealed = true;
                    self.window.set_visible(true);
                    self.focus_active_browser();
                }
            }
            "drag_window" => {
                let _ = self.window.drag_window();
            }
            "window_close" => {
                self.request_window_close();
            }
            "confirm_window_close" => {
                self.perform_clean_shutdown_exit();
            }
            "window_minimize" => self.window.set_minimized(true),
            "window_maximize" => {
                if self.window.fullscreen().is_some() {
                    self.window.set_fullscreen(None);
                }
                self.window.set_maximized(!self.window.is_maximized());
                self.relayout();
                self.push_state_to_ui();
            }
            "toggle_fullscreen" => {
                let next = if self.window.fullscreen().is_some() {
                    None
                } else {
                    Some(Fullscreen::Borderless(None))
                };
                self.window.set_fullscreen(next);
                self.relayout();
                self.push_state_to_ui();
            }
            "resize_window" => {
                if let Some(dir_str) = msg.mode {
                    let dir = match dir_str.as_str() {
                        "n" => Some(ResizeDirection::North),
                        "s" => Some(ResizeDirection::South),
                        "w" => Some(ResizeDirection::West),
                        "e" => Some(ResizeDirection::East),
                        "nw" => Some(ResizeDirection::NorthWest),
                        "ne" => Some(ResizeDirection::NorthEast),
                        "sw" => Some(ResizeDirection::SouthWest),
                        "se" => Some(ResizeDirection::SouthEast),
                        _ => None,
                    };
                    if let Some(d) = dir {
                        let _ = self.window.drag_resize_window(d);
                    }
                }
            }
            "snap_left" | "snap_right" | "snap_top" | "snap_bottom" => {
                if self.window.fullscreen().is_some() {
                    self.window.set_fullscreen(None);
                }
                if self.window.is_maximized() {
                    self.window.set_maximized(false);
                }
                unsafe {
                    let hwnd = HWND(self.window.hwnd() as _);
                    let mon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
                    let mut info = MONITORINFO {
                        cbSize: std::mem::size_of::<MONITORINFO>() as u32,
                        ..Default::default()
                    };
                    if GetMonitorInfoW(mon, &mut info).as_bool() {
                        let wa = info.rcWork;
                        let total_w = wa.right - wa.left;
                        let total_h = wa.bottom - wa.top;
                        let (x, y, w, h) = match msg.cmd.as_str() {
                            "snap_left" => (wa.left, wa.top, total_w / 2, total_h),
                            "snap_right" => (wa.left + total_w / 2, wa.top, total_w / 2, total_h),
                            "snap_top" => (wa.left, wa.top, total_w, total_h / 2),
                            _ => (wa.left, wa.top + total_h / 2, total_w, total_h / 2),
                        };
                        let _ = SetWindowPos(
                            hwnd,
                            None,
                            x,
                            y,
                            w,
                            h,
                            SWP_NOZORDER | SWP_NOACTIVATE,
                        );
                    }
                }
                self.relayout();
                self.push_state_to_ui();
            }
            "set_window_size" => {
                if let Some(mode) = msg.mode {
                    if self.window.fullscreen().is_some() {
                        self.window.set_fullscreen(None);
                    }
                    if self.window.is_maximized() {
                        self.window.set_maximized(false);
                    }
                    let (work_w, work_h, _, _, scale, wa_left, wa_top) =
                        self.current_work_area_and_scale();
                    let (rw, rh) = match mode.as_str() {
                        "compact" => (0.65, 0.72),
                        "theater" => (0.94, 0.92),
                        "focused" => (0.55, 0.90),
                        _ => (0.84, 0.86),
                    };
                    let lw = (work_w * rw).clamp(380.0, work_w).round();
                    let lh = (work_h * rh).clamp(340.0, work_h).round();
                    unsafe {
                        let phys_w = (lw * scale).round() as i32;
                        let phys_h = (lh * scale).round() as i32;
                        let phys_x = wa_left + ((work_w * scale - phys_w as f64) / 2.0).round() as i32;
                        let phys_y = wa_top + ((work_h * scale - phys_h as f64) / 2.0).round() as i32;
                        let _ = SetWindowPos(
                            HWND(self.window.hwnd() as _),
                            None,
                            phys_x,
                            phys_y,
                            phys_w,
                            phys_h,
                            SWP_NOZORDER | SWP_NOACTIVATE,
                        );
                    }
                    self.relayout();
                    self.push_state_to_ui();
                }
            }
            "navigate" => {
                if let Some(input) = msg.input {
                    self.navigate_active_tab(&input, true);
                }
            }
            "open_internal" => {
                if let Some(page) = msg.page {
                    self.open_or_focus_internal(&page);
                }
            }
            "new_tab" => {
                let url = msg.url.unwrap_or_else(|| "doom://start".into());
                self.new_tab(&url, false);
            }
            "new_ephemeral_tab" => {
                self.new_tab("doom://start", true);
            }
            "reopen_closed_tab" => {
                if let Some(entry) = self.closed_tabs.pop() {
                    if self.config.spaces.iter().any(|s| s.id == entry.space_id) {
                        self.config.active_space_id = entry.space_id;
                    }
                    self.new_tab(&entry.url, entry.ephemeral);
                    if let Some(t) = self.active_tab_mut() {
                        if !entry.title.is_empty() {
                            t.title = entry.title;
                        }
                        t.back_stack = entry.back_stack;
                        t.forward_stack = entry.forward_stack;
                    }
                    self.sync_session_snapshot();
                    self.push_state_to_ui();
                }
            }
            "close_tab" => {
                if let Some(id) = msg.id {
                    self.close_tab(&id);
                }
            }
            "switch_tab" => {
                if let Some(id) = msg.id {
                    self.switch_tab(&id);
                }
            }
            "nav_back" => {
                let target = if let Some(t) = self.active_tab_mut() {
                    if let Some(prev) = t.back_stack.pop() {
                        t.forward_stack.push(t.url.clone());
                        Some(prev)
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some(url) = target {
                    self.navigate_active_tab(&url, false);
                }
            }
            "nav_forward" => {
                let target = if let Some(t) = self.active_tab_mut() {
                    if let Some(next) = t.forward_stack.pop() {
                        t.back_stack.push(t.url.clone());
                        Some(next)
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some(url) = target {
                    self.navigate_active_tab(&url, false);
                }
            }
            "nav_reload" => {
                let mut internal_page = None;
                let mut reloaded = false;
                if let Some(t) = self.tabs.iter_mut().find(|t| t.id == self.active_tab_id) {
                    if t.url.starts_with("doom://") {
                        internal_page = Some(t.url.clone());
                    } else if let Some(ref wv) = t.webview {
                        if let Some(live_url) = wv.current_url()
                            && live_url != "about:blank"
                            && !live_url.starts_with("https://doom.local/")
                        {
                            t.url = if self.config.strip_tracking_params {
                                strip_tracking_params(&live_url)
                            } else {
                                live_url
                            };
                        }
                        t.skip_next_history_push = true;
                        t.is_loading = true;
                        wv.reload();
                        reloaded = true;
                    }
                }
                if let Some(page) = internal_page {
                    if page == "doom://devtools" {
                        self.run_devtools_diagnostics();
                    }
                    self.push_state_to_ui();
                } else if reloaded {
                    self.push_state_to_ui();
                }
            }
            "nav_stop" => {
                if let Some(t) = self.tabs.iter_mut().find(|t| t.id == self.active_tab_id) {
                    t.is_loading = false;
                    t.hide_until_commit = false;
                    if let Some(ref wv) = t.webview {
                        wv.stop_load();
                    }
                }
                self.push_state_to_ui();
            }
            "nav_hard_reload" => {
                if let Some(t) = self.tabs.iter_mut().find(|t| t.id == self.active_tab_id)
                    && !t.url.starts_with("doom://")
                    && let Some(ref wv) = t.webview
                {
                    t.skip_next_history_push = true;
                    t.is_loading = true;
                    wv.reload_ignore_cache();
                }
                self.push_state_to_ui();
            }
            "zoom_in" => self.apply_zoom_step(1, false, None),
            "zoom_out" => self.apply_zoom_step(-1, false, None),
            "zoom_reset" => self.apply_zoom_step(0, true, None),
            "set_zoom" => self.apply_zoom_step(0, false, msg.zoom),
            "open_find" => self.open_find_bar(),
            "find_query" => {
                let q = msg.input.unwrap_or_default();
                let mc = msg.match_case.unwrap_or(false);
                self.find_query = q.clone();
                if q.is_empty() {
                    self.find_count = 0;
                    self.find_active_match = 0;
                    if let Some(t) = self.tabs.iter().find(|t| t.id == self.active_tab_id)
                        && let Some(ref wv) = t.webview
                    {
                        wv.stop_finding();
                    }
                    self.push_state_to_ui();
                } else if let Some(t) = self.tabs.iter().find(|t| t.id == self.active_tab_id)
                    && let Some(ref wv) = t.webview
                {
                    wv.find_text(&q, true, mc, false);
                }
            }
            "find_next" | "find_prev" => {
                if self.find_query.is_empty() {
                    self.open_find_bar();
                } else if let Some(t) = self.tabs.iter().find(|t| t.id == self.active_tab_id)
                    && let Some(ref wv) = t.webview
                {
                    let fwd = msg.forward.unwrap_or_else(|| msg.cmd == "find_next");
                    let mc = msg.match_case.unwrap_or(false);
                    wv.find_text(&self.find_query, fwd, mc, true);
                }
            }
            "find_stop" => {
                self.find_query.clear();
                self.find_count = 0;
                self.find_active_match = 0;
                if let Some(t) = self.tabs.iter().find(|t| t.id == self.active_tab_id)
                    && let Some(ref wv) = t.webview
                {
                    wv.stop_finding();
                }
                self.hide_overlay();
            }
            "inspect_page" => {
                self.hide_overlay();
                if let Some(t) = self.tabs.iter().find(|t| t.id == self.active_tab_id)
                    && !t.url.starts_with("doom://")
                    && let Some(ref wv) = t.webview
                {
                    wv.show_dev_tools(None);
                } else {
                    self.navigate_active_tab("doom://devtools", true);
                }
            }
            "print_page" => {
                self.hide_overlay();
                if let Some(t) = self.tabs.iter().find(|t| t.id == self.active_tab_id)
                    && !t.url.starts_with("doom://")
                    && let Some(ref wv) = t.webview
                {
                    wv.print();
                }
            }
            "view_source" => {
                self.hide_overlay();
                if let Some(url) = self
                    .tabs
                    .iter()
                    .find(|t| t.id == self.active_tab_id)
                    .map(|t| t.url.clone())
                    .filter(|u| is_safe_http_scheme(u))
                {
                    let vs = format!("view-source:{url}");
                    self.new_tab(&vs, false);
                }
            }
            "toggle_site_shield" => {
                let active_url = self
                    .tabs
                    .iter()
                    .find(|t| t.id == self.active_tab_id)
                    .map(|t| t.url.clone())
                    .unwrap_or_default();
                if let Some(host_key) = Self::canonical_host_key(&active_url) {
                    if let Some(pos) = self
                        .config
                        .shield_disabled_hosts
                        .iter()
                        .position(|h| h.eq_ignore_ascii_case(&host_key))
                    {
                        self.config.shield_disabled_hosts.remove(pos);
                    } else {
                        self.config.shield_disabled_hosts.push(host_key);
                    }
                    self.sync_filter_policy();
                    let _ = self.config.save();
                    if let Some(t) = self.tabs.iter_mut().find(|t| t.id == self.active_tab_id)
                        && let Some(ref wv) = t.webview
                    {
                        t.skip_next_history_push = true;
                        t.is_loading = true;
                        wv.reload_ignore_cache();
                    }
                    self.push_state_to_ui();
                }
            }
            "toggle_reader_mode" => {
                self.hide_overlay();
                self.toggle_reader_mode_active();
            }
            "bookmark_toggle" => {
                if let Some(t) = self.tabs.iter().find(|t| t.id == self.active_tab_id)
                    && is_safe_http_scheme(&t.url)
                {
                    let sid = self.config.active_space_id.clone();
                    let url = t.url.clone();
                    let title = if t.title.is_empty() { url.clone() } else { t.title.clone() };
                    let mut removed = false;
                    if let Some(sp) = self.config.spaces.iter_mut().find(|s| s.id == sid) {
                        if let Some(pos) = sp.pins.iter().position(|p| p.url == url) {
                            sp.pins.remove(pos);
                            removed = true;
                        } else {
                            sp.pins.push(PinnedBookmark {
                                id: uuid::Uuid::new_v4().to_string(),
                                title,
                                url: url.clone(),
                            });
                            self.spawn_favicon_prefetch(vec![url]);
                        }
                    }
                    let _ = self.config.save();
                    let toast = if removed { "Bookmark removed" } else { "Bookmarked" };
                    self.chrome_browser
                        .eval_js(&format!("if(window.showToast) window.showToast('{toast}');"));
                    self.push_state_to_ui();
                }
            }
            "export_bookmarks_html" => self.export_bookmarks_html(),
            "import_bookmarks_html" => self.import_bookmarks_html(),
            "toggle_sidebar" => {
                let next_open = !self.config.sidebar_open;
                self.config.sidebar_open = next_open;
                // Apply sidebar layout change fast without heavy full-state JSON or file reads
                let fast_js =
                    format!("if(window.setSidebarOpenFast) window.setSidebarOpenFast({next_open});");
                self.chrome_browser.eval_js(&fast_js);
                self.relayout();
                let _ = self.config.save();
            }
            "cycle_layout" => {
                self.config.layout_mode = match self.config.layout_mode {
                    TabLayoutMode::Arc => {
                        self.config.sidebar_open = false;
                        TabLayoutMode::Compact
                    }
                    TabLayoutMode::Compact => {
                        self.config.sidebar_open = false;
                        TabLayoutMode::Separate
                    }
                    TabLayoutMode::Separate => {
                        self.config.sidebar_open = true;
                        TabLayoutMode::Vertical
                    }
                    TabLayoutMode::Vertical => {
                        self.config.sidebar_open = true;
                        TabLayoutMode::Arc
                    }
                };
                let _ = self.config.save();
                self.relayout();
                self.push_state_to_ui();
            }
            "set_layout" => {
                if let Some(mode) = msg.mode {
                    self.config.layout_mode = match mode.as_str() {
                        "arc" => {
                            self.config.sidebar_open = true;
                            TabLayoutMode::Arc
                        }
                        "separate" => {
                            self.config.sidebar_open = false;
                            TabLayoutMode::Separate
                        }
                        "vertical" => {
                            self.config.sidebar_open = true;
                            TabLayoutMode::Vertical
                        }
                        _ => {
                            self.config.sidebar_open = false;
                            TabLayoutMode::Compact
                        }
                    };
                    let _ = self.config.save();
                    self.relayout();
                    self.push_state_to_ui();
                }
            }
            "set_theme" => {
                if let Some(theme) = msg.theme {
                    self.config.theme_mode = match theme.as_str() {
                        "light" => "light".into(),
                        "darkmagic" => "darkmagic".into(),
                        _ => "dark".into(),
                    };
                    let _ = self.config.save();
                    self.push_state_to_ui();
                }
            }
            "set_wallpaper" => {
                if let Some(id) = msg.id
                    && is_valid_wallpaper_id(&id)
                {
                    self.config.wallpaper_id = id;
                    let _ = self.config.save();
                    self.push_state_to_ui();
                }
            }
            "pick_wallpaper" => {
                if let Some(file) = rfd::FileDialog::new()
                    .add_filter("Images", &["png", "jpg", "jpeg", "webp"])
                    .pick_file()
                    && let Ok(meta) = fs::metadata(&file)
                    && meta.len() > 0
                    && meta.len() <= 25 * 1024 * 1024
                    && let Ok(bytes) = fs::read(&file)
                    && let Some(ext) = detect_safe_image_ext(&bytes)
                {
                    let _ = fs::create_dir_all(wallpapers_dir());
                    let dest_name = format!("wallpaper_{}.{}", uuid::Uuid::new_v4(), ext);
                    let dest_path = wallpapers_dir().join(&dest_name);
                    if fs::write(&dest_path, &bytes).is_ok() {
                        self.config.wallpaper_id = format!("custom:{dest_name}");
                        let _ = self.config.save();
                        self.push_state_to_ui();
                    }
                }
            }
            "set_search_engine" => {
                if let Some(engine) = msg.engine {
                    self.config.search_engine = match engine.as_str() {
                        "duckduckgo" => SearchEngine::DuckDuckGo,
                        "bing" => SearchEngine::Bing,
                        "brave" => SearchEngine::Brave,
                        "startpage" => SearchEngine::Startpage,
                        "perplexity" => SearchEngine::Perplexity,
                        "kagi" => SearchEngine::Kagi,
                        _ => SearchEngine::Google,
                    };
                    let _ = self.config.save();
                    self.push_state_to_ui();
                }
            }
            "toggle_setting" => {
                if let Some(k) = msg.key {
                    match k.as_str() {
                        "adblock_enabled" => {
                            self.config.adblock_enabled = !self.config.adblock_enabled;
                            let tab_ids: Vec<String> = self.tabs.iter().map(|t| t.id.clone()).collect();
                            for id in tab_ids {
                                self.inject_cosmetic_css_for_tab(&id);
                            }
                        }
                        "cookie_banner_blocking" => {
                            self.config.cookie_banner_blocking = !self.config.cookie_banner_blocking;
                        }
                        "anti_adblock_bypass" => {
                            self.config.anti_adblock_bypass = !self.config.anti_adblock_bypass;
                        }
                        "fingerprint_protection" => {
                            self.config.fingerprint_protection = !self.config.fingerprint_protection;
                        }
                        "https_first" => self.config.https_first = !self.config.https_first,
                        "strip_tracking_params" => {
                            self.config.strip_tracking_params = !self.config.strip_tracking_params;
                        }
                        "adaptive_tab_tinting" => {
                            self.config.adaptive_tab_tinting = !self.config.adaptive_tab_tinting;
                        }
                        "zero_history_mode" => {
                            self.config.zero_history_mode = !self.config.zero_history_mode;
                            self.vault.set_zero_history_mode(self.config.zero_history_mode);
                        }
                        "youtube_hide_shorts" => {
                            self.config.youtube_hide_shorts = !self.config.youtube_hide_shorts;
                            self.apply_youtube_shorts_live();
                        }
                        "zero_telemetry_cookies" => {
                            self.config.zero_telemetry_cookies = !self.config.zero_telemetry_cookies;
                        }
                        "strict_anti_ip_mode" => {
                            self.config.strict_anti_ip_mode = !self.config.strict_anti_ip_mode;
                        }
                        "quarantine_risky_downloads" => {
                            self.config.quarantine_risky_downloads =
                                !self.config.quarantine_risky_downloads;
                            self.downloads.set_security_options(
                                self.config.quarantine_risky_downloads,
                                &self.config.proxy_url,
                            );
                        }
                        "pii_leak_guard" => {
                            self.config.pii_leak_guard = !self.config.pii_leak_guard;
                        }
                        "memory_saver" => {
                            self.config.memory_saver = !self.config.memory_saver;
                        }
                        "confirm_close_multiple_tabs" => {
                            self.config.confirm_close_multiple_tabs =
                                !self.config.confirm_close_multiple_tabs;
                        }
                        _ => {}
                    }
                    self.sync_filter_policy();
                    let _ = self.config.save();
                    self.push_state_to_ui();
                }
            }
            "set_startup_behavior" => {
                if let Some(mode) = msg.mode
                    && matches!(mode.as_str(), "restore_prompt" | "continue" | "fresh")
                {
                    self.config.startup_behavior = mode;
                    let _ = self.config.save();
                    self.push_state_to_ui();
                }
            }
            "restore_previous_session" => {
                self.restore_pending_session();
            }
            "dismiss_restore_session" => {
                self.pending_restore_session = None;
                self.sync_session_snapshot();
                self.push_state_to_ui();
            }
            "open_tab_menu" => {
                if let Some(id) = msg.id
                    && self.tabs.iter().any(|t| t.id == id)
                {
                    self.context_tab_id = Some(id);
                    self.overlay_anchor = match (msg.x, msg.y) {
                        (Some(x), Some(y)) => Some((x, y)),
                        _ => None,
                    };
                    self.overlay_kind = Some("tab_menu".into());
                    self.relayout();
                    self.push_state_to_ui();
                    self.overlay_browser.set_focus(true);
                }
            }
            "duplicate_tab" => {
                let target_id = msg.id.unwrap_or_else(|| self.active_tab_id.clone());
                if let Some((src_space, dup_url, dup_eph)) = self
                    .tabs
                    .iter()
                    .find(|t| t.id == target_id)
                    .map(|src| (src.space_id.clone(), src.url.clone(), src.ephemeral))
                {
                    if self.config.spaces.iter().any(|s| s.id == src_space) {
                        self.config.active_space_id = src_space;
                    }
                    self.new_tab(&dup_url, dup_eph);
                }
            }
            "reload_tab" => {
                let target_id = msg.id.unwrap_or_else(|| self.active_tab_id.clone());
                self.hide_overlay();
                if let Some(t) = self.tabs.iter_mut().find(|t| t.id == target_id)
                    && !t.url.starts_with("doom://")
                {
                    if let Some(ref wv) = t.webview {
                        t.skip_next_history_push = true;
                        t.is_loading = true;
                        wv.reload();
                    } else if t.hibernated {
                        self.ensure_tab_webview_awake(&target_id);
                    }
                    self.relayout();
                    self.push_state_to_ui();
                }
            }
            "toggle_tab_mute" => {
                let target_id = msg.id.unwrap_or_else(|| self.active_tab_id.clone());
                self.hide_overlay();
                if let Some(t) = self.tabs.iter_mut().find(|t| t.id == target_id) {
                    t.muted = !t.muted;
                    if let Some(ref wv) = t.webview {
                        wv.set_audio_muted(t.muted);
                    }
                    let msg_txt = if t.muted { "Tab muted" } else { "Tab unmuted" };
                    self.sync_session_snapshot();
                    self.push_state_to_ui();
                    self.chrome_browser.eval_js(&format!(
                        "if(window.showToast) window.showToast('{msg_txt}');"
                    ));
                }
            }
            "sleep_tab" => {
                if let Some(target_id) = msg.id {
                    self.hide_overlay();
                    let mut slept = false;
                    if target_id != self.active_tab_id
                        && !self
                            .valid_split_panes()
                            .is_some_and(|(l, r)| l == target_id || r == target_id)
                        && let Some(t) = self.tabs.iter_mut().find(|t| t.id == target_id)
                        && !t.url.starts_with("doom://")
                        && !t.ephemeral
                        && let Some(wv) = t.webview.take()
                    {
                        cancel_permission_prompts_for_tab(&t.id);
                        wv.close();
                        t.hibernated = true;
                        t.is_loading = false;
                        t.hide_until_commit = false;
                        slept = true;
                    }
                    if slept {
                        self.relayout();
                        self.push_state_to_ui();
                        self.chrome_browser.eval_js(
                            "if(window.showToast) window.showToast('Tab put to sleep to free RAM');",
                        );
                    } else {
                        self.chrome_browser.eval_js(
                            "if(window.showToast) window.showToast('Switch to another tab first to sleep this tab');",
                        );
                    }
                }
            }
            "pin_tab" => {
                let target_id = msg.id.unwrap_or_else(|| self.active_tab_id.clone());
                self.hide_overlay();
                if let Some(t) = self.tabs.iter().find(|t| t.id == target_id)
                    && !t.url.starts_with("doom://")
                {
                    let sid = t.space_id.clone();
                    let url = t.url.clone();
                    let title = if t.title.is_empty() { url.clone() } else { t.title.clone() };
                    if let Some(sp) = self.config.spaces.iter_mut().find(|s| s.id == sid)
                        && !sp.pins.iter().any(|p| p.url == url)
                    {
                        sp.pins.push(PinnedBookmark {
                            id: uuid::Uuid::new_v4().to_string(),
                            title,
                            url: url.clone(),
                        });
                        let _ = self.config.save();
                        self.spawn_favicon_prefetch(vec![url]);
                        self.push_state_to_ui();
                    }
                }
            }
            "close_tabs_to_right" => {
                let target_id = msg.id.unwrap_or_else(|| self.active_tab_id.clone());
                let target_space = self
                    .tabs
                    .iter()
                    .find(|t| t.id == target_id)
                    .map(|t| t.space_id.clone())
                    .unwrap_or_else(|| self.config.active_space_id.clone());
                let mut seen_target = false;
                let mut i = 0;
                let mut closed_n = 0usize;
                while i < self.tabs.len() {
                    if self.tabs[i].id == target_id {
                        seen_target = true;
                        i += 1;
                        continue;
                    }
                    if seen_target && self.tabs[i].space_id == target_space {
                        let mut removed = self.tabs.remove(i);
                        cancel_permission_prompts_for_tab(&removed.id);
                        closed_n += 1;
                        if !removed.ephemeral && removed.url != "doom://start" {
                            self.closed_tabs.push(ClosedTabEntry {
                                space_id: removed.space_id.clone(),
                                title: removed.title.clone(),
                                url: removed.url.clone(),
                                ephemeral: false,
                                back_stack: removed.back_stack.clone(),
                                forward_stack: removed.forward_stack.clone(),
                            });
                        }
                        if let Some(wv) = removed.webview.take() {
                            wv.close();
                        }
                    } else {
                        i += 1;
                    }
                }
                if self.closed_tabs.len() > 25 {
                    let drop_n = self.closed_tabs.len() - 25;
                    self.closed_tabs.drain(0..drop_n);
                }
                if !self.tabs.iter().any(|t| t.id == self.active_tab_id)
                    && let Some(first) = self.tabs.first().map(|t| t.id.clone())
                {
                    self.active_tab_id = first;
                }
                self.split_panes = None;
                self.hide_overlay();
                self.relayout();
                self.sync_session_snapshot();
                self.push_state_to_ui();
                if closed_n > 0 {
                    self.chrome_browser.eval_js(&format!(
                        "if(window.showToast) window.showToast('Closed {closed_n} tab(s) to the right');"
                    ));
                }
            }
            "close_other_tabs" => {
                let keep_id = msg.id.unwrap_or_else(|| self.active_tab_id.clone());
                let target_space = self
                    .tabs
                    .iter()
                    .find(|t| t.id == keep_id)
                    .map(|t| t.space_id.clone())
                    .unwrap_or_else(|| self.config.active_space_id.clone());
                let mut i = 0;
                let mut closed_n = 0usize;
                while i < self.tabs.len() {
                    if self.tabs[i].space_id == target_space && self.tabs[i].id != keep_id {
                        let mut removed = self.tabs.remove(i);
                        cancel_permission_prompts_for_tab(&removed.id);
                        closed_n += 1;
                        if !removed.ephemeral && removed.url != "doom://start" {
                            self.closed_tabs.push(ClosedTabEntry {
                                space_id: removed.space_id.clone(),
                                title: removed.title.clone(),
                                url: removed.url.clone(),
                                ephemeral: false,
                                back_stack: removed.back_stack.clone(),
                                forward_stack: removed.forward_stack.clone(),
                            });
                        }
                        if let Some(wv) = removed.webview.take() {
                            wv.close();
                        }
                    } else {
                        i += 1;
                    }
                }
                if self.closed_tabs.len() > 25 {
                    let drop_n = self.closed_tabs.len() - 25;
                    self.closed_tabs.drain(0..drop_n);
                }
                self.split_panes = None;
                if self.tabs.iter().any(|t| t.id == keep_id) {
                    self.active_tab_id = keep_id.clone();
                    self.ensure_tab_webview_awake(&keep_id);
                }
                self.hide_overlay();
                self.relayout();
                self.sync_session_snapshot();
                self.push_state_to_ui();
                if closed_n > 0 {
                    self.chrome_browser.eval_js(&format!(
                        "if(window.showToast) window.showToast('Closed {closed_n} other tab(s)');"
                    ));
                }
            }
            "close_duplicate_tabs" => {
                let target_space = self.config.active_space_id.clone();
                let active_id = self.active_tab_id.clone();
                let mut seen_urls = HashSet::new();
                // Keep the currently active tab's URL prioritized if duplicated
                if let Some(act) = self.tabs.iter().find(|t| t.id == active_id) {
                    seen_urls.insert(act.url.clone());
                }
                let mut i = 0;
                let mut closed_n = 0usize;
                while i < self.tabs.len() {
                    if self.tabs[i].space_id == target_space && self.tabs[i].id != active_id {
                        if seen_urls.contains(&self.tabs[i].url) {
                            let mut removed = self.tabs.remove(i);
                            cancel_permission_prompts_for_tab(&removed.id);
                            closed_n += 1;
                            if !removed.ephemeral && removed.url != "doom://start" {
                                self.closed_tabs.push(ClosedTabEntry {
                                    space_id: removed.space_id.clone(),
                                    title: removed.title.clone(),
                                    url: removed.url.clone(),
                                    ephemeral: false,
                                    back_stack: removed.back_stack.clone(),
                                    forward_stack: removed.forward_stack.clone(),
                                });
                            }
                            if let Some(wv) = removed.webview.take() {
                                wv.close();
                            }
                            continue;
                        } else {
                            seen_urls.insert(self.tabs[i].url.clone());
                        }
                    }
                    i += 1;
                }
                if self.closed_tabs.len() > 25 {
                    let drop_n = self.closed_tabs.len() - 25;
                    self.closed_tabs.drain(0..drop_n);
                }
                self.hide_overlay();
                self.relayout();
                self.sync_session_snapshot();
                self.push_state_to_ui();
                let toast = if closed_n > 0 {
                    format!("if(window.showToast) window.showToast('Closed {closed_n} duplicate tab(s)');")
                } else {
                    "if(window.showToast) window.showToast('No duplicate tabs found');".to_string()
                };
                self.chrome_browser.eval_js(&toast);
            }
            "set_memory_saver_minutes" => {
                if let Some(mins) = msg.minutes {
                    self.config.memory_saver_minutes = mins.clamp(1, 120);
                    let _ = self.config.save();
                    self.push_state_to_ui();
                }
            }
            "sleep_inactive_tabs" => {
                let slept = self.sleep_inactive_tabs(true);
                self.relayout();
                self.push_state_to_ui();
                let toast = if slept > 0 {
                    format!(
                        "if(window.showToast) window.showToast('Slept {slept} background tab(s) to free RAM');"
                    )
                } else {
                    "if(window.showToast) window.showToast('No eligible background tabs to sleep');".to_string()
                };
                self.chrome_browser.eval_js(&toast);
            }
            "toggle_youtube_shorts" => {
                self.config.youtube_hide_shorts = !self.config.youtube_hide_shorts;
                self.sync_filter_policy();
                let _ = self.config.save();
                self.apply_youtube_shorts_live();
                self.push_state_to_ui();
            }
            "save_custom_filters" => {
                if let Some(text) = msg.input
                    && text.len() <= 2 * 1024 * 1024
                {
                    if let Some(parent) = self.custom_filter_path.parent() {
                        let _ = fs::create_dir_all(parent);
                    }
                    if fs::write(&self.custom_filter_path, text).is_ok() {
                        let ab = Arc::clone(&self.adblocker);
                        let p = self.custom_filter_path.clone();
                        let fd = filters_dir();
                        let prx = self.proxy.clone();
                        self.runtime.spawn(async move {
                            let _ = tokio::task::spawn_blocking(move || {
                                ab.reload_all(Some(&p), Some(&fd));
                            })
                            .await;
                            let _ = prx.send_event(UserEvent::FilterListsUpdated);
                        });
                    }
                }
            }
            "run_diagnostics" => {
                self.run_devtools_diagnostics();
                self.push_state_to_ui();
            }
            "omnibox_suggest" | "search_suggest" => {
                let raw = msg.input.unwrap_or_default();
                let mode = if msg.cmd == "omnibox_suggest" {
                    "omnibox".to_string()
                } else {
                    msg.mode.unwrap_or_else(|| "home".to_string())
                };
                self.trigger_search_suggestions(&raw, &mode);
            }
            "start_download" => {
                if let Some(url) = msg.url {
                    let trimmed = url.trim().to_string();
                    if trimmed.to_ascii_lowercase().starts_with("magnet:?") {
                        self.open_torrent_preview(trimmed, false);
                    } else {
                        let save_dir = self.config.resolved_download_dir();
                        self.downloads.start_http_download(
                            trimmed,
                            save_dir,
                            None,
                            None,
                            self.config.parallel_download_streams,
                        );
                        self.push_state_to_ui();
                    }
                }
            }
            "pick_torrent_file" => {
                if let Some(file) = rfd::FileDialog::new()
                    .add_filter("BitTorrent", &["torrent"])
                    .pick_file()
                {
                    self.open_torrent_preview(file.to_string_lossy().to_string(), true);
                }
            }
            "pick_default_download_dir" => {
                let cur = self.config.resolved_download_dir();
                if let Some(folder) = rfd::FileDialog::new()
                    .set_directory(&cur)
                    .pick_folder()
                {
                    let _ = fs::create_dir_all(&folder);
                    self.config.download_dir = folder.to_string_lossy().to_string();
                    let _ = self.config.save();
                    self.push_state_to_ui();
                }
            }
            "torrent_browse_folder" => {
                let cur_dir = self
                    .active_torrent_preview
                    .as_ref()
                    .map(|p| PathBuf::from(&p.save_dir))
                    .filter(|p| p.exists())
                    .unwrap_or_else(|| self.config.resolved_download_dir());
                if let Some(folder) = rfd::FileDialog::new()
                    .set_directory(&cur_dir)
                    .pick_folder()
                {
                    let _ = fs::create_dir_all(&folder);
                    if let Some(ref mut prev) = self.active_torrent_preview {
                        prev.save_dir = folder.to_string_lossy().to_string();
                    }
                    self.push_state_to_ui();
                }
            }
            "torrent_retry_preview" => {
                if let Some(prev) = self.active_torrent_preview.clone() {
                    self.open_torrent_preview(prev.source, prev.is_file);
                }
            }
            "torrent_cancel_add" => {
                self.active_torrent_preview = None;
                self.hide_overlay();
                self.relayout();
                self.push_state_to_ui();
            }
            "torrent_confirm_add" => {
                if let Some(prev) = self.active_torrent_preview.take() {
                    let chosen_dir = msg
                        .save_dir
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .map(PathBuf::from)
                        .unwrap_or_else(|| PathBuf::from(&prev.save_dir));
                    let safe_chosen = if chosen_dir.is_absolute() {
                        chosen_dir
                    } else {
                        self.config.resolved_download_dir()
                    };
                    let _ = fs::create_dir_all(&safe_chosen);

                    let mut chosen_indices: Vec<usize> = msg
                        .selected_files
                        .unwrap_or_else(|| {
                            prev.files
                                .iter()
                                .filter(|f| f.included)
                                .map(|f| f.index)
                                .collect()
                        });
                    if !prev.files.is_empty() {
                        let traversal_blocked: HashSet<usize> = prev
                            .files
                            .iter()
                            .filter(|f| {
                                f.path.contains("..")
                                    || f.path.starts_with('/')
                                    || f.path.starts_with('\\')
                                    || f.path.contains(':')
                            })
                            .map(|f| f.index)
                            .collect();
                        chosen_indices.retain(|idx| !traversal_blocked.contains(idx));
                    }

                    let is_multi = prev.files.len() > 1;
                    let safe_name = download::torrent::sanitize_torrent_display_name(&prev.name);
                    let final_save_dir = if is_multi {
                        safe_chosen.join(&safe_name)
                    } else {
                        safe_chosen
                    };
                    let only_opt = if prev.files.is_empty() {
                        None
                    } else {
                        Some(chosen_indices)
                    };

                    if prev.is_file {
                        self.downloads.start_torrent_file_with_options(
                            PathBuf::from(prev.source),
                            final_save_dir,
                            only_opt,
                            Some(safe_name),
                        );
                    } else {
                        self.downloads.start_torrent_magnet_with_options(
                            prev.source,
                            final_save_dir,
                            only_opt,
                            Some(safe_name),
                        );
                    }
                    self.hide_overlay();
                    self.navigate_active_tab("doom://downloads", true);
                }
            }
            "torrent_update_files" => {
                if let (Some(id), Some(selected)) = (msg.id, msg.selected_files) {
                    self.downloads.update_torrent_files(&id, selected);
                    self.push_state_to_ui();
                }
            }
            "torrent_change_folder" => {
                if let Some(id) = msg.id {
                    let cur = self
                        .downloads
                        .snapshot()
                        .into_iter()
                        .find(|d| d.id == id)
                        .map(|d| PathBuf::from(d.save_path))
                        .and_then(|p| {
                            if p.is_dir() {
                                Some(p)
                            } else {
                                p.parent().map(Path::to_path_buf)
                            }
                        })
                        .filter(|p| p.exists())
                        .unwrap_or_else(|| self.config.resolved_download_dir());
                    if let Some(folder) = rfd::FileDialog::new()
                        .set_directory(&cur)
                        .pick_folder()
                    {
                        self.downloads.change_torrent_save_dir(&id, folder);
                        self.push_state_to_ui();
                    }
                }
            }
            "dl_pause" => {
                if let Some(id) = msg.id {
                    self.downloads.toggle_pause(&id);
                    self.push_state_to_ui();
                }
            }
            "dl_cancel" => {
                if let Some(id) = msg.id {
                    self.downloads.cancel_download(&id);
                    self.push_state_to_ui();
                }
            }
            "dl_reveal" => {
                if let Some(id) = msg.id {
                    self.downloads.reveal_in_explorer(&id);
                }
            }
            "dl_restore" => {
                if let Some(id) = msg.id {
                    let dl_dir = self.config.resolved_download_dir();
                    let _ = self.downloads.restore_quarantined_download(&id, &dl_dir);
                    self.push_state_to_ui();
                }
            }
            "dl_delete" => {
                if let Some(id) = msg.id {
                    let dl_dir = self.config.resolved_download_dir();
                    self.downloads.delete_download_payload(&id, &dl_dir);
                    self.push_state_to_ui();
                }
            }
            "set_proxy_url" => {
                let raw = msg.input.unwrap_or_default();
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    self.config.proxy_url.clear();
                    self.downloads
                        .set_security_options(self.config.quarantine_risky_downloads, "");
                    let _ = self.config.save();
                    let toast = if !self.startup_proxy_url.is_empty() {
                        "Proxy cleared — click Restart to connect directly"
                    } else {
                        "Proxy cleared (using direct connection)"
                    };
                    self.chrome_browser
                        .eval_js(&format!("if(window.showToast) window.showToast('{toast}');"));
                    self.push_state_to_ui();
                } else if let Some(cleaned) = sanitize_proxy_url(trimmed) {
                    self.config.proxy_url = cleaned;
                    self.downloads
                        .set_security_options(self.config.quarantine_risky_downloads, &self.config.proxy_url);
                    let _ = self.config.save();
                    let toast = if self.proxy_status() == "restart_required" {
                        "Proxy saved — click Restart to apply"
                    } else {
                        "Proxy active"
                    };
                    self.chrome_browser
                        .eval_js(&format!("if(window.showToast) window.showToast('{toast}');"));
                    self.push_state_to_ui();
                } else {
                    self.chrome_browser.eval_js(
                        "if(window.showToast) window.showToast('Invalid proxy URL (use socks5h://, socks5://, or http://)');",
                    );
                }
            }
            "clear_proxy_url" => {
                self.config.proxy_url.clear();
                self.detected_local_proxy = None;
                self.downloads
                    .set_security_options(self.config.quarantine_risky_downloads, "");
                let _ = self.config.save();
                let toast = if !self.startup_proxy_url.is_empty() {
                    "Proxy cleared — click Restart to connect directly"
                } else {
                    "Proxy cleared"
                };
                self.chrome_browser
                    .eval_js(&format!("if(window.showToast) window.showToast('{toast}');"));
                self.push_state_to_ui();
            }
            "detect_local_proxy" => {
                let p = self.proxy.clone();
                self.runtime.spawn_blocking(move || {
                    use std::net::{SocketAddr, TcpStream};
                    use std::time::Duration;
                    let candidates: &[(u16, &str)] = &[
                        (9050, "socks5h://127.0.0.1:9050"),
                        (9150, "socks5h://127.0.0.1:9150"),
                        (1080, "socks5://127.0.0.1:1080"),
                        (7890, "socks5://127.0.0.1:7890"),
                    ];
                    let mut found: Option<String> = None;
                    for (port, url) in candidates {
                        let addr = SocketAddr::from(([127, 0, 0, 1], *port));
                        if TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok() {
                            found = Some((*url).to_string());
                            break;
                        }
                    }
                    let _ = p.send_event(UserEvent::LocalProxyDetected(found));
                });
            }
            "restart_app" => {
                let _ = self.config.save();
                if let Ok(exe) = std::env::current_exe() {
                    let mut cmd = std::process::Command::new(exe);
                    if let Ok(cwd) = std::env::current_dir() {
                        cmd.current_dir(cwd);
                    }
                    let _ = cmd.spawn();
                }
                self.perform_clean_shutdown_exit();
            }
            "set_site_permission" => {
                if let (Some(raw_origin), Some(key)) = (msg.url, msg.key)
                    && let Some((origin, _)) = permissions::canonical_origin(&raw_origin)
                {
                    let action = msg.mode.as_deref().unwrap_or("reset");
                    if key == "*" {
                        self.config.site_permissions.remove(&origin);
                    } else if PermissionCapability::from_key(&key).is_some() {
                        if action == "reset" {
                            if let Some(map) = self.config.site_permissions.get_mut(&origin) {
                                map.remove(&key);
                                if map.is_empty() {
                                    self.config.site_permissions.remove(&origin);
                                }
                            }
                        } else if matches!(action, "allow" | "block") {
                            self.config
                                .site_permissions
                                .entry(origin)
                                .or_default()
                                .insert(key, action.to_string());
                        }
                    }
                    self.sync_filter_policy();
                    let _ = self.config.save();
                    self.push_state_to_ui();
                }
            }
            "permission_decide" => {
                let req_id = msg.id.unwrap_or_default();
                let decision = match msg.mode.as_deref() {
                    Some("accept") => PermissionDecision::Accept,
                    Some("block") => PermissionDecision::Block,
                    _ => PermissionDecision::Cancel,
                };
                if let Some(magnet) = self.pending_magnet_urls.remove(&req_id)
                    && decision == PermissionDecision::Accept
                {
                    let save_dir = self.config.resolved_download_dir();
                    self.downloads
                        .start_torrent_magnet_with_options(magnet, save_dir, None, None);
                    self.navigate_active_tab("doom://downloads", true);
                }
                let matching_prompt = self
                    .active_permission_prompt
                    .as_ref()
                    .filter(|p| p.request_id == req_id)
                    .cloned();
                if let Some(prompt) = matching_prompt {
                    if !req_id.starts_with("js-") && !req_id.starts_with("magnet-") {
                        let caps: Vec<PermissionCapability> = prompt
                            .capabilities
                            .iter()
                            .filter_map(|c| PermissionCapability::from_key(&c.key))
                            .collect();
                        permissions::apply_decision(
                            &mut self.config.site_permissions,
                            &prompt.origin,
                            &caps,
                            decision,
                        );
                        if !matches!(decision, PermissionDecision::Cancel) {
                            self.sync_filter_policy();
                            let _ = self.config.save();
                        }
                    }
                    self.active_permission_prompt = None;
                }
                resolve_permission_prompt(&req_id, decision);
                if let Some(next_p) = self.pending_permission_queue.pop_front() {
                    self.active_permission_prompt = Some(next_p);
                    self.overlay_kind = Some("permission".into());
                } else if self.overlay_kind.as_deref() == Some("permission") {
                    self.overlay_kind = None;
                    self.overlay_browser.set_visible(false);
                }
                self.relayout();
                self.push_state_to_ui();
            }
            "vault_set_passphrase" => {
                if let Some(pass) = msg.passphrase {
                    match self.vault.set_passphrase(&pass) {
                        Ok(()) => {
                            self.cached_vault_status = self.vault.status();
                            self.chrome_browser
                                .eval_js("if(window.showToast) window.showToast('Vault passphrase saved');");
                        }
                        Err(e) => {
                            if let Ok(msg_json) = serde_json::to_string(&e) {
                                self.chrome_browser.eval_js(&format!(
                                    "if(window.showToast) window.showToast({msg_json});"
                                ));
                            }
                        }
                    }
                    self.push_state_to_ui();
                }
            }
            "vault_unlock" => {
                if let Some(pass) = msg.passphrase {
                    let now = now_unix();
                    if now < self.vault_locked_until_unix {
                        let rem = self.vault_locked_until_unix - now;
                        let js = format!(
                            "if(window.showToast) window.showToast('Too many failed attempts — retry in {rem}s');"
                        );
                        self.chrome_browser.eval_js(&js);
                        return;
                    }
                    match self.vault.unlock_with_passphrase(&pass) {
                        Ok(true) => {
                            self.vault_unlock_failures = 0;
                            self.vault_locked_until_unix = 0;
                            self.cached_vault_status = self.vault.status();
                        }
                        Ok(false) => {
                            self.vault_unlock_failures = self.vault_unlock_failures.saturating_add(1);
                            if self.vault_unlock_failures >= 3 {
                                let shift = (self.vault_unlock_failures - 3).min(7);
                                let wait_secs = 2i64 << shift;
                                self.vault_locked_until_unix = now + wait_secs;
                            }
                            self.chrome_browser
                                .eval_js("if(window.showToast) window.showToast('Incorrect vault passphrase');");
                        }
                        Err(e) => {
                            if let Ok(msg_json) = serde_json::to_string(&e) {
                                self.chrome_browser.eval_js(&format!(
                                    "if(window.showToast) window.showToast({msg_json});"
                                ));
                            }
                        }
                    }
                    self.push_state_to_ui();
                }
            }
            "vault_lock" => {
                self.vault.lock();
                self.push_state_to_ui();
            }
            "clear_history" => {
                let _ = self.vault.clear_history_and_scrub();
                self.push_state_to_ui();
            }
            "add_reading_current" => {
                if let Some(t) = self.tabs.iter().find(|t| t.id == self.active_tab_id)
                    && !t.url.starts_with("doom://")
                {
                    let _ = self.vault.add_reading_list(&t.url, &t.title);
                    self.chrome_browser
                        .eval_js("if(window.showToast) window.showToast('Saved to Reading List');");
                    self.push_state_to_ui();
                }
            }
            "remove_reading_item" => {
                if let Some(id_str) = msg.id
                    && let Ok(rid) = id_str.parse::<i64>()
                {
                    let _ = self.vault.remove_reading_list(rid);
                    self.push_state_to_ui();
                }
            }
            "toggle_favorite" => {
                if let Some(t) = self.tabs.iter().find(|t| t.id == self.active_tab_id)
                    && !t.url.starts_with("doom://")
                {
                    let mut added_url = None;
                    if let Some(pos) = self.config.favorites.iter().position(|f| f.url == t.url) {
                        self.config.favorites.remove(pos);
                    } else {
                        let title = if t.title.is_empty() {
                            t.url.clone()
                        } else {
                            t.title.clone()
                        };
                        let monogram = title.chars().take(2).collect::<String>().to_uppercase();
                        added_url = Some(t.url.clone());
                        self.config.favorites.push(FavoriteSite {
                            title,
                            url: t.url.clone(),
                            monogram,
                            accent: "#0A84FF".into(),
                        });
                    }
                    let _ = self.config.save();
                    if let Some(u) = added_url {
                        self.spawn_favicon_prefetch(vec![u]);
                    }
                    self.push_state_to_ui();
                }
            }
            "remove_favorite" => {
                if let Some(url) = msg.url {
                    self.config.favorites.retain(|f| f.url != url);
                    let _ = self.config.save();
                    self.push_state_to_ui();
                }
            }
            "add_favorite" => {
                if let (Some(raw_title), Some(raw_url)) = (msg.title, msg.url) {
                    let normalized = if is_safe_http_scheme(raw_url.trim()) {
                        raw_url.trim().to_string()
                    } else {
                        format!("https://{}", raw_url.trim())
                    };
                    if let Ok(parsed) = Url::parse(&normalized)
                        && is_safe_http_scheme(normalized.as_str())
                        && parsed.host_str().is_some()
                    {
                        let norm_key = Self::canonical_host_key(&normalized);
                        let dup_exact = self
                            .config
                            .favorites
                            .iter()
                            .any(|f| f.url.eq_ignore_ascii_case(&normalized));
                        let dup_same_root = parsed.path() == "/"
                            && norm_key.is_some()
                            && self
                                .config
                                .favorites
                                .iter()
                                .any(|f| Self::canonical_host_key(&f.url) == norm_key && Url::parse(&f.url).ok().map(|u| u.path() == "/").unwrap_or(false));
                        if !dup_exact && !dup_same_root {
                            let title: String = raw_title.trim().chars().take(64).collect();
                            let monogram = title.chars().take(2).collect::<String>().to_uppercase();
                            self.config.favorites.push(FavoriteSite {
                                title: if title.is_empty() { normalized.clone() } else { title },
                                url: normalized.clone(),
                                monogram,
                                accent: "#0A84FF".into(),
                            });
                            let _ = self.config.save();
                            self.spawn_favicon_prefetch(vec![normalized]);
                        }
                        self.push_state_to_ui();
                    }
                }
            }
            "prefetch_favicons" => {
                if let Some(urls) = msg.urls {
                    let clean: Vec<String> = urls
                        .into_iter()
                        .filter(|u| is_safe_http_scheme(u))
                        .take(40)
                        .collect();
                    self.spawn_favicon_prefetch(clean);
                }
            }
            "open_command_bar" => {
                self.open_command_bar();
            }
            "copy_active_url" => {
                self.copy_active_url();
            }
            "switch_space" => {
                if let Some(sid) = msg.space_id {
                    self.switch_space(&sid);
                }
            }
            "create_space" => {
                if self.config.spaces.len() < 24 {
                    let name: String = msg
                        .name
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(|s| s.chars().take(40).collect())
                        .unwrap_or_else(|| format!("Space {}", self.config.spaces.len() + 1));
                    let theme_preset = msg
                        .theme
                        .filter(|t| is_valid_space_theme_preset(t))
                        .unwrap_or_else(|| "arc-indigo".into());
                    let accent_hex = msg
                        .color
                        .filter(|c| is_valid_hex_color(c))
                        .unwrap_or_else(|| "#6366F1".into());
                    let icon = msg
                        .icon
                        .filter(|i| !i.is_empty() && i.len() <= 32 && i.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'))
                        .unwrap_or_else(|| "layers".into());
                    let id = uuid::Uuid::new_v4().to_string();
                    self.config.spaces.push(ArcSpace {
                        id: id.clone(),
                        name,
                        icon,
                        theme_preset,
                        accent_hex,
                        pins: Vec::new(),
                        folders: Vec::new(),
                    });
                    let _ = self.config.save();
                    self.switch_space(&id);
                }
            }
            "delete_space" => {
                if let Some(sid) = msg.space_id
                    && self.config.spaces.len() > 1
                {
                    self.config.spaces.retain(|s| s.id != sid);
                    let fallback = self.config.spaces[0].id.clone();
                    for t in &mut self.tabs {
                        if t.space_id == sid {
                            t.space_id = fallback.clone();
                        }
                    }
                    if self.config.active_space_id == sid {
                        self.config.active_space_id = fallback;
                    }
                    let _ = self.config.save();
                    self.relayout();
                    self.push_state_to_ui();
                }
            }
            "set_space_theme" => {
                let sid = msg
                    .space_id
                    .unwrap_or_else(|| self.config.active_space_id.clone());
                if let Some(sp) = self.config.spaces.iter_mut().find(|s| s.id == sid) {
                    if let Some(theme) = msg.theme
                        && is_valid_space_theme_preset(&theme)
                    {
                        sp.theme_preset = theme;
                    }
                    if let Some(color) = msg.color
                        && is_valid_hex_color(&color)
                    {
                        sp.accent_hex = color;
                    }
                    let _ = self.config.save();
                    self.push_state_to_ui();
                }
            }
            "pin_active_tab" => {
                if let Some(t) = self.tabs.iter().find(|t| t.id == self.active_tab_id)
                    && !t.url.starts_with("doom://")
                {
                    let sid = self.config.active_space_id.clone();
                    let url = t.url.clone();
                    let title = if t.title.is_empty() {
                        url.clone()
                    } else {
                        t.title.clone()
                    };
                    if let Some(sp) = self.config.spaces.iter_mut().find(|s| s.id == sid)
                        && !sp.pins.iter().any(|p| p.url == url)
                    {
                        sp.pins.push(PinnedBookmark {
                            id: uuid::Uuid::new_v4().to_string(),
                            title,
                            url: url.clone(),
                        });
                        let _ = self.config.save();
                        self.spawn_favicon_prefetch(vec![url]);
                        self.push_state_to_ui();
                    }
                }
            }
            "open_pinned" => {
                if let Some(url) = msg.url {
                    let cur_space = self.config.active_space_id.clone();
                    if let Some(existing_id) = self
                        .tabs
                        .iter()
                        .find(|t| t.space_id == cur_space && t.url == url)
                        .map(|t| t.id.clone())
                    {
                        self.switch_tab(&existing_id);
                    } else {
                        self.new_tab(&url, false);
                    }
                }
            }
            "unpin_item" => {
                if let Some(id) = msg.id {
                    for sp in &mut self.config.spaces {
                        sp.pins.retain(|p| p.id != id);
                        for f in &mut sp.folders {
                            f.items.retain(|p| p.id != id);
                        }
                    }
                    let _ = self.config.save();
                    self.push_state_to_ui();
                }
            }
            "create_folder" => {
                let name = msg
                    .name
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| "Folder".into());
                let sid = self.config.active_space_id.clone();
                if let Some(sp) = self.config.spaces.iter_mut().find(|s| s.id == sid) {
                    sp.folders.push(ArcFolder {
                        id: uuid::Uuid::new_v4().to_string(),
                        name,
                        expanded: true,
                        items: Vec::new(),
                    });
                    let _ = self.config.save();
                    self.push_state_to_ui();
                }
            }
            "toggle_folder" => {
                if let Some(fid) = msg.folder_id {
                    for sp in &mut self.config.spaces {
                        if let Some(f) = sp.folders.iter_mut().find(|f| f.id == fid) {
                            f.expanded = !f.expanded;
                        }
                    }
                    let _ = self.config.save();
                    self.push_state_to_ui();
                }
            }
            "add_to_folder" => {
                if let Some(fid) = msg.folder_id
                    && let Some(t) = self.tabs.iter().find(|t| t.id == self.active_tab_id)
                    && !t.url.starts_with("doom://")
                {
                    let url = t.url.clone();
                    let title = if t.title.is_empty() {
                        url.clone()
                    } else {
                        t.title.clone()
                    };
                    for sp in &mut self.config.spaces {
                        if let Some(f) = sp.folders.iter_mut().find(|f| f.id == fid)
                            && !f.items.iter().any(|p| p.url == url)
                        {
                            f.expanded = true;
                            f.items.push(PinnedBookmark {
                                id: uuid::Uuid::new_v4().to_string(),
                                title,
                                url,
                            });
                            break;
                        }
                    }
                    let _ = self.config.save();
                    self.push_state_to_ui();
                }
            }
            "clear_today_tabs" => {
                let sid = self.config.active_space_id.clone();
                let split_pair = self.valid_split_panes();
                let mut i = 0;
                let mut removed_count = 0usize;
                while i < self.tabs.len() {
                    let is_split_member = split_pair
                        .as_ref()
                        .is_some_and(|(l, r)| *l == self.tabs[i].id || *r == self.tabs[i].id);
                    if self.tabs[i].space_id == sid
                        && self.tabs[i].id != self.active_tab_id
                        && !is_split_member
                    {
                        let mut removed = self.tabs.remove(i);
                        cancel_permission_prompts_for_tab(&removed.id);
                        removed_count += 1;
                        if !removed.ephemeral && removed.url != "doom://start" {
                            self.closed_tabs.push(ClosedTabEntry {
                                space_id: removed.space_id.clone(),
                                title: removed.title.clone(),
                                url: removed.url.clone(),
                                ephemeral: false,
                                back_stack: removed.back_stack.clone(),
                                forward_stack: removed.forward_stack.clone(),
                            });
                        }
                        if let Some(wv) = removed.webview.take() {
                            wv.close();
                        }
                    } else {
                        i += 1;
                    }
                }
                if self.closed_tabs.len() > 20 {
                    let drop_n = self.closed_tabs.len() - 20;
                    self.closed_tabs.drain(0..drop_n);
                }
                if !self.tabs.iter().any(|t| t.ephemeral) && self.ephemeral_ctx.is_some() {
                    self.ephemeral_ctx = None;
                    let _ = fs::remove_dir_all(webview_profile_dir(true));
                }
                self.relayout();
                self.push_state_to_ui();
                if removed_count > 0 {
                    self.chrome_browser
                        .eval_js("if(window.showToast) window.showToast('Open tabs cleared');");
                }
            }
            "focus_tab" => {
                if let Some(id) = msg.id
                    && self.tabs.iter().any(|t| t.id == id)
                {
                    if self.active_tab_id != id {
                        self.active_tab_id = id.clone();
                        self.push_state_to_ui();
                    }
                    if let Some(t) = self.tabs.iter().find(|t| t.id == id)
                        && !t.url.starts_with("doom://")
                        && !t.hide_until_commit
                        && let Some(ref wv) = t.webview
                    {
                        wv.set_focus(true);
                    }
                }
            }
            "set_split_ratio" => {
                if let Some(ratio) = msg.ratio
                    && ratio.is_finite()
                {
                    self.split_ratio = ratio.clamp(0.25, 0.75);
                    self.relayout();
                    let js = format!(
                        "if(window.updateSplitRatioFast) window.updateSplitRatioFast({:.4});",
                        self.split_ratio
                    );
                    self.chrome_browser.eval_js(&js);
                }
            }
            "toggle_split_view" => {
                if self.split_panes.is_some() {
                    self.split_panes = None;
                } else {
                    let cur_space = self.config.active_space_id.clone();
                    let left_id = self.active_tab_id.clone();
                    let candidate = self
                        .tabs
                        .iter()
                        .rev()
                        .find(|t| {
                            t.id != left_id
                                && t.space_id == cur_space
                                && !t.url.starts_with("doom://")
                        })
                        .or_else(|| {
                            self.tabs
                                .iter()
                                .rev()
                                .find(|t| t.id != left_id && t.space_id == cur_space)
                        })
                        .map(|t| t.id.clone());

                    if let Some(right_id) = candidate {
                        self.split_panes = Some((left_id.clone(), right_id.clone()));
                        self.ensure_tab_webview_awake(&left_id);
                        self.ensure_tab_webview_awake(&right_id);
                    } else {
                        let left_is_internal = self
                            .tabs
                            .iter()
                            .find(|t| t.id == left_id)
                            .is_some_and(|t| t.url.starts_with("doom://"));
                        let new_id = uuid::Uuid::new_v4().to_string();
                        self.tabs.push(TabItem {
                            id: new_id.clone(),
                            space_id: cur_space,
                            title: "Start Page".into(),
                            url: "doom://start".to_string(),
                            favicon_url: None,
                            is_loading: false,
                            hide_until_commit: false,
                            ephemeral: false,
                            back_stack: Vec::new(),
                            forward_stack: Vec::new(),
                            can_go_back_native: false,
                            can_go_forward_native: false,
                            skip_next_history_push: false,
                            last_active_unix: now_unix(),
                            hibernated: false,
                            muted: false,
                            zoom_pct: 100,
                            reader_active: false,
                            webview: None,
                        });
                        self.split_panes = Some((left_id, new_id.clone()));
                        self.active_tab_id = new_id;
                        if left_is_internal {
                            let companion_url = match self.config.search_engine {
                                SearchEngine::DuckDuckGo => "https://duckduckgo.com",
                                SearchEngine::Bing => "https://www.bing.com",
                                SearchEngine::Brave => "https://search.brave.com",
                                SearchEngine::Startpage => "https://www.startpage.com",
                                SearchEngine::Perplexity => "https://www.perplexity.ai",
                                SearchEngine::Kagi => "https://kagi.com",
                                SearchEngine::Google => "https://www.google.com",
                            };
                            self.navigate_active_tab(companion_url, false);
                            return;
                        }
                    }
                }
                self.hide_overlay();
                self.relayout();
                self.push_state_to_ui();
            }
            "split_with_tab" => {
                if let Some(id) = msg.id
                    && id != self.active_tab_id
                    && self.tabs.iter().any(|t| t.id == id)
                {
                    let left_id = match self.valid_split_panes() {
                        Some((l, _)) if l != id => l,
                        _ => self.active_tab_id.clone(),
                    };
                    self.split_panes = Some((left_id.clone(), id.clone()));
                    self.active_tab_id = id.clone();
                    self.ensure_tab_webview_awake(&left_id);
                    self.ensure_tab_webview_awake(&id);
                    self.hide_overlay();
                    self.relayout();
                    self.push_state_to_ui();
                }
            }
            "swap_split" => {
                if let Some((l, r)) = self.split_panes.take() {
                    self.split_panes = Some((r, l));
                    self.relayout();
                    self.push_state_to_ui();
                }
            }
            "close_split" => {
                self.split_panes = None;
                self.relayout();
                self.push_state_to_ui();
            }
            "open_overlay" => {
                if let Some(kind) = msg.kind {
                    if self.overlay_kind.as_deref() == Some(kind.as_str()) {
                        self.hide_overlay();
                    } else if kind == "command_bar" {
                        let mode = msg.mode.as_deref().unwrap_or("new_tab");
                        self.open_command_bar_mode(mode);
                    } else {
                        self.overlay_kind = Some(kind);
                        self.relayout();
                        self.push_state_to_ui();
                    }
                }
            }
            "close_overlay" => {
                if !matches!(
                    self.overlay_kind.as_deref(),
                    Some("torrent_add" | "find")
                ) {
                    self.hide_overlay();
                }
            }
            "panic_burn" => self.panic_burn(),
            _ => {}
        }
    }

    fn open_torrent_preview(&mut self, source: String, is_file: bool) {
        let trimmed = source.trim().to_string();
        if !is_file && !trimmed.to_ascii_lowercase().starts_with("magnet:?") {
            return;
        }
        let preview_id = uuid::Uuid::new_v4().to_string();
        let save_dir = self.config.resolved_download_dir();
        let save_dir_str = save_dir.to_string_lossy().to_string();

        let (name, info_hash, trackers) = if is_file {
            let fname = Path::new(&trimmed)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("Torrent File")
                .to_string();
            (fname, String::new(), Vec::new())
        } else {
            let mut n = "Fetching Magnet Metadata…".to_string();
            let mut h = String::new();
            let mut trs = Vec::new();
            if let Ok(parsed) = Url::parse(&trimmed) {
                for (k, v) in parsed.query_pairs() {
                    if k == "dn" && !v.trim().is_empty() {
                        n = v.into_owned();
                    } else if k == "xt"
                        && let Some(hash) = v.strip_prefix("urn:btih:")
                    {
                        h = hash.to_ascii_lowercase();
                    } else if k == "tr" && !v.trim().is_empty() {
                        trs.push(v.into_owned());
                    }
                }
            }
            (n, h, trs)
        };

        self.active_torrent_preview = Some(TorrentPreview {
            preview_id: preview_id.clone(),
            source: trimmed.clone(),
            is_file,
            loading: true,
            ready: false,
            error: None,
            name,
            info_hash,
            total_bytes: 0,
            seen_peers: 0,
            trackers,
            save_dir: save_dir_str,
            files: Vec::new(),
            security: None,
        });
        self.overlay_kind = Some("torrent_add".into());
        self.relayout();
        self.overlay_browser.set_focus(true);
        self.push_state_to_ui();

        let dl = Arc::clone(&self.downloads);
        let prx = self.proxy.clone();
        self.runtime.spawn(async move {
            let prev = dl
                .inspect_torrent_preview(preview_id, trimmed, is_file, save_dir)
                .await;
            let _ = prx.send_event(UserEvent::TorrentPreviewUpdated(prev));
        });
    }

    fn active_space_preset(&self) -> String {
        if !self.config.wallpaper_id.is_empty() && self.config.wallpaper_id != "pure" {
            return self.config.wallpaper_id.clone();
        }
        self.config
            .spaces
            .iter()
            .find(|s| s.id == self.config.active_space_id)
            .or_else(|| self.config.spaces.first())
            .map(|s| s.theme_preset.clone())
            .unwrap_or_else(|| "pure".into())
    }

    fn collect_local_suggestions(&self, ql: &str) -> Vec<SearchSuggestionItem> {
        let mut items = Vec::new();
        let mut seen_urls = std::collections::HashSet::new();

        for t in &self.tabs {
            if t.url.starts_with("doom://") {
                continue;
            }
            if (t.title.to_ascii_lowercase().contains(ql)
                || t.url.to_ascii_lowercase().contains(ql))
                && seen_urls.insert(t.url.clone())
            {
                items.push(SearchSuggestionItem {
                    title: if t.title.is_empty() {
                        t.url.clone()
                    } else {
                        t.title.clone()
                    },
                    url: t.url.clone(),
                    kind: "Open Tab".into(),
                    is_search: false,
                });
            }
        }
        for sp in &self.config.spaces {
            for p in &sp.pins {
                if (p.title.to_ascii_lowercase().contains(ql)
                    || p.url.to_ascii_lowercase().contains(ql))
                    && seen_urls.insert(p.url.clone())
                {
                    items.push(SearchSuggestionItem {
                        title: p.title.clone(),
                        url: p.url.clone(),
                        kind: "Pinned".into(),
                        is_search: false,
                    });
                }
            }
        }
        for f in &self.config.favorites {
            if (f.title.to_ascii_lowercase().contains(ql)
                || f.url.to_ascii_lowercase().contains(ql))
                && seen_urls.insert(f.url.clone())
            {
                items.push(SearchSuggestionItem {
                    title: f.title.clone(),
                    url: f.url.clone(),
                    kind: "Favorite".into(),
                    is_search: false,
                });
            }
        }
        for h in self.vault.list_history(80).unwrap_or_default() {
            if (h.url.to_ascii_lowercase().contains(ql)
                || h.title.to_ascii_lowercase().contains(ql))
                && seen_urls.insert(h.url.clone())
            {
                items.push(SearchSuggestionItem {
                    title: if h.title.is_empty() {
                        h.url.clone()
                    } else {
                        h.title
                    },
                    url: h.url,
                    kind: "History".into(),
                    is_search: false,
                });
            }
        }
        items.truncate(3);
        items
    }

    fn deliver_search_suggestions(
        &mut self,
        mode: &str,
        query: &str,
        engine_label: &str,
        items: &[SearchSuggestionItem],
    ) {
        let q_json = serde_json::to_string(query).unwrap_or_else(|_| "\"\"".into());
        let eng_json = serde_json::to_string(engine_label).unwrap_or_else(|_| "\"Google\"".into());
        let items_json = serde_json::to_string(items).unwrap_or_else(|_| "[]".into());
        match mode {
            "home" => {
                let script = format!(
                    "if(window.renderStartSuggestions) window.renderStartSuggestions({q_json}, {items_json}, {eng_json});"
                );
                self.chrome_browser.eval_js(&script);
            }
            "command_bar" => {
                if self.overlay_kind.as_deref() == Some("command_bar") {
                    let script = format!(
                        "if(window.renderCommandSuggestions) window.renderCommandSuggestions({q_json}, {items_json});"
                    );
                    self.overlay_browser.eval_js(&script);
                }
            }
            _ => {
                if self.overlay_kind.as_deref() == Some("suggest") || !query.is_empty() {
                    if self.overlay_kind.as_deref() != Some("suggest") {
                        self.overlay_kind = Some("suggest".into());
                        self.relayout();
                    }
                    let payload = serde_json::json!({
                        "query": query,
                        "search_engine_label": engine_label,
                        "suggestions": items,
                        "theme_mode": self.config.theme_mode,
                        "wallpaper_id": self.config.wallpaper_id,
                        "space_preset": self.active_space_preset(),
                        "spaces": self.config.spaces,
                        "active_space_id": self.config.active_space_id,
                    });
                    let ov_script = format!(
                        "if(window.renderOverlay) window.renderOverlay(\"suggest\", {payload});"
                    );
                    self.overlay_browser.eval_js(&ov_script);
                }
            }
        }
    }

    fn trigger_search_suggestions(&mut self, raw_query: &str, mode: &str) {
        let q = raw_query.trim().to_string();
        self.last_suggest_seq = self.last_suggest_seq.wrapping_add(1);
        let seq = self.last_suggest_seq;

        if q.is_empty() {
            match mode {
                "home" => {
                    self.deliver_search_suggestions("home", "", self.config.search_engine.label(), &[]);
                }
                "command_bar" => {
                    self.deliver_search_suggestions(
                        "command_bar",
                        "",
                        self.config.search_engine.label(),
                        &[],
                    );
                }
                _ => {
                    self.hide_overlay();
                }
            }
            return;
        }

        let ql = q.to_ascii_lowercase();
        let engine = self.config.search_engine.clone();
        let engine_label = engine.label().to_string();
        let local_items = self.collect_local_suggestions(&ql);

        let looks_like_url = q.contains("://")
            || (!q.contains(' ') && q.contains('.'))
            || ql.starts_with("localhost")
            || ql.starts_with("doom://")
            || ql.starts_with("sentry://");

        // Push instant local matches immediately (or empty for home/cmd while async runs)
        if mode == "omnibox" {
            let mut instant = local_items.clone();
            if instant.is_empty() && !looks_like_url {
                instant.push(SearchSuggestionItem {
                    title: q.clone(),
                    url: q.clone(),
                    kind: engine_label.clone(),
                    is_search: true,
                });
            }
            self.deliver_search_suggestions("omnibox", &q, &engine_label, &instant);
        } else {
            self.deliver_search_suggestions(mode, &q, &engine_label, &local_items);
        }

        if looks_like_url {
            return;
        }

        let proxy = self.proxy.clone();
        let proxy_url = self.config.proxy_url.clone();
        let mode_owned = mode.to_string();
        self.runtime.spawn(async move {
            let (source_label, remote_terms) =
                fetch_search_suggestions(engine, &q, &proxy_url).await;

            let mut merged = local_items;
            let mut seen_terms: std::collections::HashSet<String> = merged
                .iter()
                .map(|item| item.title.to_ascii_lowercase())
                .collect();

            let mut added_remote = 0usize;
            for term in remote_terms {
                let norm = term.trim();
                if norm.is_empty() {
                    continue;
                }
                if seen_terms.insert(norm.to_ascii_lowercase()) {
                    merged.push(SearchSuggestionItem {
                        title: norm.to_string(),
                        url: norm.to_string(),
                        kind: source_label.clone(),
                        is_search: true,
                    });
                    added_remote += 1;
                    if added_remote >= 6 {
                        break;
                    }
                }
            }

            if mode_owned == "omnibox" && merged.is_empty() {
                merged.push(SearchSuggestionItem {
                    title: q.clone(),
                    url: q.clone(),
                    kind: engine_label.clone(),
                    is_search: true,
                });
            }

            let _ = proxy.send_event(UserEvent::SearchSuggestionsReady {
                seq,
                mode: mode_owned,
                query: q,
                engine_label,
                items: merged,
            });
        });
    }
}

pub fn build_procedural_filter_js(rules: &[String]) -> Option<String> {
    if rules.is_empty() {
        return None;
    }
    let proc_json = serde_json::to_string(rules).ok()?;
    Some(format!(
        r#"(function(){{try{{const rules={proc_json};const toRegex=(s)=>{{if(typeof s!=='string'||!s.startsWith('/'))return null;const m=/^\/(.*)\/([gimsuy]*)$/.exec(s);if(!m)return null;try{{return new RegExp(m[1],m[2]);}}catch(_){{return null;}}}};for(const raw of rules){{let r;try{{r=JSON.parse(raw);}}catch(_){{continue;}}if(!r||!Array.isArray(r.selector)||!r.selector.length)continue;const ops=r.selector;if(!ops[0]||ops[0].type!=='css-selector'||!ops[0].arg)continue;let els;try{{els=Array.from(document.querySelectorAll(ops[0].arg));}}catch(_){{continue;}}for(const el of els){{let target=el;let ok=true;for(let i=1;i<ops.length;i++){{const op=ops[i];if(!op){{ok=false;break;}}if(op.type==='has-text'){{const txt=target.textContent||target.innerText||'';const re=toRegex(op.arg);if(re?!re.test(txt):!txt.includes(op.arg||'')){{ok=false;break;}}}}else if(op.type==='min-text-length'){{const minL=parseInt(op.arg,10);if(!Number.isFinite(minL)||(target.textContent||'').trim().length<minL){{ok=false;break;}}}}else if(op.type==='matches-path'){{const path=location.pathname+location.search;const re=toRegex(op.arg);if(re?!re.test(path):!path.includes(op.arg||'')){{ok=false;break;}}}}else if(op.type==='upward'){{const lvl=parseInt(op.arg,10);if(String(lvl)===String(op.arg).trim()&&lvl>0){{let cur=target;for(let s=0;s<lvl&&cur;s++)cur=cur.parentElement;target=cur;}}else{{target=target.parentElement?target.parentElement.closest(op.arg):null;}}if(!target){{ok=false;break;}}}}else{{ok=false;break;}}}}if(!ok||!target)continue;const act=r.action;if(!act){{target.style.setProperty('display','none','important');}}else if(act.type==='remove'){{target.remove();}}else if(act.type==='remove-attr'&&act.arg){{const re=toRegex(act.arg);if(re){{for(const a of Array.from(target.attributes))if(re.test(a.name))target.removeAttribute(a.name);}}else{{target.removeAttribute(act.arg);}}}}else if(act.type==='remove-class'&&act.arg){{const re=toRegex(act.arg);if(re){{for(const c of Array.from(target.classList))if(re.test(c))target.classList.remove(c);}}else{{target.classList.remove(act.arg);}}}}else if(act.type==='style'&&act.arg){{for(const decl of String(act.arg).split(';')){{const c=decl.indexOf(':');if(c>0){{const prop=decl.slice(0,c).trim();let val=decl.slice(c+1).trim();let pri='';if(/!important$/i.test(val)){{pri='important';val=val.replace(/!important$/i,'').trim();}}target.style.setProperty(prop,val,pri);}}}}}}}}}}}}catch(_){{}}}})();"#
    ))
}

pub fn parse_opensearch_suggestions(body: &str, max_items: usize) -> Vec<String> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(body) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();

    let push_term = |out: &mut Vec<String>, seen: &mut std::collections::HashSet<String>, s: &str| {
        if out.len() >= max_items {
            return;
        }
        let trimmed = s.trim();
        if !trimmed.is_empty() && seen.insert(trimmed.to_ascii_lowercase()) {
            out.push(trimmed.to_string());
        }
    };

    if let Some(arr) = val.as_array() {
        // OpenSearch format: ["query", ["sug1", "sug2", ...], ...]
        if arr.len() >= 2
            && let Some(inner) = arr[1].as_array()
        {
            for item in inner {
                if let Some(s) = item.as_str() {
                    push_term(&mut out, &mut seen, s);
                } else if let Some(s) = item.get("phrase").and_then(|v| v.as_str()) {
                    push_term(&mut out, &mut seen, s);
                } else if let Some(s) = item.get("q").and_then(|v| v.as_str()) {
                    push_term(&mut out, &mut seen, s);
                }
                if out.len() >= max_items {
                    return out;
                }
            }
        } else {
            for item in arr {
                if let Some(s) = item.as_str() {
                    push_term(&mut out, &mut seen, s);
                } else if let Some(s) = item
                    .get("phrase")
                    .or_else(|| item.get("q"))
                    .or_else(|| item.get("title"))
                    .and_then(|v| v.as_str())
                {
                    push_term(&mut out, &mut seen, s);
                }
                if out.len() >= max_items {
                    return out;
                }
            }
        }
    } else if let Some(obj) = val.as_object()
        && let Some(inner) = obj
            .get("results")
            .or_else(|| obj.get("suggestions"))
            .and_then(|v| v.as_array())
    {
        for item in inner {
            if let Some(s) = item.as_str() {
                push_term(&mut out, &mut seen, s);
            } else if let Some(s) = item
                .get("q")
                .or_else(|| item.get("phrase"))
                .or_else(|| item.get("title"))
                .and_then(|v| v.as_str())
            {
                push_term(&mut out, &mut seen, s);
            }
            if out.len() >= max_items {
                break;
            }
        }
    }

    out
}

async fn fetch_search_suggestions(
    engine: SearchEngine,
    query: &str,
    proxy_url: &str,
) -> (String, Vec<String>) {
    let encoded: String = url::form_urlencoded::byte_serialize(query.as_bytes()).collect();
    let mut builder = reqwest::Client::builder()
        .timeout(std::time::Duration::from_millis(1800))
        .https_only(true)
        .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36");
    let trimmed_proxy = proxy_url.trim();
    if !trimmed_proxy.is_empty() {
        let Some(clean_proxy) = sanitize_proxy_url(trimmed_proxy) else {
            return (engine.label().to_string(), Vec::new());
        };
        let Ok(p) = reqwest::Proxy::all(&clean_proxy) else {
            return (engine.label().to_string(), Vec::new());
        };
        builder = builder.proxy(p);
    }
    let Ok(client) = builder.build() else {
        return (engine.label().to_string(), Vec::new());
    };

    let primary_url = match engine {
        SearchEngine::Google => Some(format!(
            "https://suggestqueries.google.com/complete/search?client=firefox&hl=en&q={encoded}"
        )),
        SearchEngine::DuckDuckGo => {
            Some(format!("https://duckduckgo.com/ac/?q={encoded}&type=list"))
        }
        SearchEngine::Bing => Some(format!("https://api.bing.com/osjson.aspx?query={encoded}")),
        SearchEngine::Brave => Some(format!(
            "https://search.brave.com/api/suggest?q={encoded}&rich=false"
        )),
        SearchEngine::Startpage => {
            Some(format!("https://www.startpage.com/osuggestions?q={encoded}"))
        }
        SearchEngine::Kagi => Some(format!("https://kagi.com/api/autosuggest?q={encoded}")),
        SearchEngine::Perplexity => None,
    };

    let clean_terms = |raw_terms: Vec<String>| -> Vec<String> {
        raw_terms
            .into_iter()
            .filter_map(|t| {
                let s: String = t
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(120)
                    .collect();
                let tr = s.trim();
                if tr.is_empty() { None } else { Some(tr.to_string()) }
            })
            .collect()
    };

    if let Some(url) = primary_url
        && let Ok(resp) = client
            .get(&url)
            .header(reqwest::header::ACCEPT, "application/json, text/plain, */*")
            .send()
            .await
        && resp.status().is_success()
        && resp.content_length().unwrap_or(0) <= 256 * 1024
        && let Ok(bytes) = resp.bytes().await
        && bytes.len() <= 256 * 1024
    {
        let text = String::from_utf8_lossy(&bytes);
        let parsed = clean_terms(parse_opensearch_suggestions(&text, 7));
        if !parsed.is_empty() {
            return (engine.label().to_string(), parsed);
        }
    }

    // Privacy-preserving OpenSearch fallback when an engine has no public unauthenticated endpoint (Perplexity) or returns HTTP 429 (Brave)
    if matches!(engine, SearchEngine::Brave | SearchEngine::Perplexity) {
        let fb_url = format!("https://duckduckgo.com/ac/?q={encoded}&type=list");
        if let Ok(resp) = client
            .get(&fb_url)
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            && resp.status().is_success()
            && resp.content_length().unwrap_or(0) <= 256 * 1024
            && let Ok(bytes) = resp.bytes().await
            && bytes.len() <= 256 * 1024
        {
            let text = String::from_utf8_lossy(&bytes);
            let parsed = clean_terms(parse_opensearch_suggestions(&text, 7));
            if !parsed.is_empty() {
                return ("Suggestion".to_string(), parsed);
            }
        }
    }

    (engine.label().to_string(), Vec::new())
}

fn is_valid_hex_color(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 7 && b[0] == b'#' && b[1..].iter().all(|c| c.is_ascii_hexdigit())
}

fn is_valid_space_theme_preset(s: &str) -> bool {
    matches!(s, "pure" | "darkmagic")
}

fn is_valid_wallpaper_id(id: &str) -> bool {
    if is_valid_space_theme_preset(id) {
        return true;
    }
    if let Some(fname) = id.strip_prefix("custom:") {
        return !fname.is_empty()
            && fname.len() <= 96
            && !fname.contains('/')
            && !fname.contains('\\')
            && !fname.contains("..")
            && !fname.contains('%')
            && fname
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_');
    }
    false
}

/// Inspects magic bytes and ensures only safe raster formats are accepted (never SVG/HTML).
pub fn detect_safe_image_ext(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("png")
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some("jpg")
    } else if bytes.len() >= 12 && bytes.starts_with(b"RIFF") && &bytes[8..12] == b"WEBP" {
        Some("webp")
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        Some("gif")
    } else {
        None
    }
}

pub fn detect_safe_favicon_ext(bytes: &[u8]) -> Option<&'static str> {
    if let Some(ext) = detect_safe_image_ext(bytes) {
        return Some(ext);
    }
    // Windows ICO (00 00 01 00) or CUR (00 00 02 00) header
    if bytes.len() >= 4 && bytes[0] == 0 && bytes[1] == 0 && (bytes[2] == 1 || bytes[2] == 2) && bytes[3] == 0 {
        return Some("ico");
    }
    None
}

fn build_safe_http_client(proxy_url: &str, timeout_secs: u64) -> Option<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36")
        .timeout(std::time::Duration::from_secs(timeout_secs))
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() >= 4 {
                return attempt.stop();
            }
            let u = attempt.url();
            if !(u.scheme() == "http" || u.scheme() == "https") {
                return attempt.stop();
            }
            if let Some(h) = u.host_str()
                && (is_private_or_loopback_host(h) || is_known_ip_logger_host(h))
            {
                return attempt.stop();
            }
            attempt.follow()
        }));
    let trimmed = proxy_url.trim();
    if !trimmed.is_empty() {
        let clean = sanitize_proxy_url(trimmed)?;
        let proxy = reqwest::Proxy::all(&clean).ok()?;
        builder = builder.proxy(proxy);
    }
    builder.build().ok()
}

pub fn safe_host_key(raw_url: &str) -> Option<String> {
    let parsed = Url::parse(raw_url).ok()?;
    let host = parsed.host_str()?.to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    let clean: String = host
        .trim_matches('.')
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if clean.is_empty() || clean.contains("..") {
        return None;
    }
    Some(clean)
}

static FAVICON_MEM_CACHE: OnceLock<Mutex<HashMap<String, Option<String>>>> = OnceLock::new();

fn favicon_mem_cache() -> &'static Mutex<HashMap<String, Option<String>>> {
    FAVICON_MEM_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn invalidate_favicon_cache(host_key: &str, url: Option<String>) {
    if let Ok(mut map) = favicon_mem_cache().lock() {
        if let Some(u) = url {
            map.insert(host_key.to_string(), Some(u));
        } else {
            map.remove(host_key);
        }
    }
}

fn cached_favicon_url(raw_url: &str) -> Option<String> {
    let host_key = safe_host_key(raw_url)?;
    if let Ok(map) = favicon_mem_cache().lock()
        && let Some(cached) = map.get(&host_key)
    {
        return cached.clone();
    }
    let dir = favicons_dir();
    let mut found = None;
    for ext in ["png", "webp", "jpg", "gif", "ico"] {
        let name = format!("{host_key}.{ext}");
        if dir.join(&name).exists() {
            found = Some(format!("https://doom.local/favicon/{name}"));
            break;
        }
    }
    if let Ok(mut map) = favicon_mem_cache().lock() {
        if map.len() > 1024 {
            map.clear();
        }
        map.insert(host_key, found.clone());
    }
    found
}

fn pick_best_icon_url(urls: &[String]) -> Option<String> {
    urls.iter()
        .filter(|u| {
            let l = u.to_ascii_lowercase();
            !l.ends_with(".svg") && !l.contains(".svg?")
        })
        .max_by_key(|u| {
            let l = u.to_ascii_lowercase();
            if l.contains("192") || l.contains("180") || l.contains("128") {
                200
            } else if l.contains(".png") || l.contains(".webp") {
                100
            } else {
                10
            }
        })
        .cloned()
}

async fn download_favicon_url(
    host_key: &str,
    icon_url: &str,
    proxy_url: &str,
) -> Option<String> {
    let parsed = Url::parse(icon_url).ok()?;
    if !(parsed.scheme() == "http" || parsed.scheme() == "https") {
        return None;
    }
    let host = parsed.host_str()?;
    if is_private_or_loopback_host(host) || is_known_ip_logger_host(host) {
        return None;
    }
    let dir = favicons_dir();
    fs::create_dir_all(&dir).ok()?;
    let client = build_safe_http_client(proxy_url, 6)?;
    let resp = client.get(icon_url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    if resp.content_length().unwrap_or(0) > 1024 * 1024 {
        return None;
    }
    let bytes = resp.bytes().await.ok()?;
    if bytes.is_empty() || bytes.len() > 1024 * 1024 {
        return None;
    }
    let ext = detect_safe_favicon_ext(&bytes)?;
    let fname = format!("{host_key}.{ext}");
    fs::write(dir.join(&fname), &bytes).ok()?;
    let ts = now_unix();
    let local_url = format!("https://doom.local/favicon/{fname}?v={ts}");
    invalidate_favicon_cache(host_key, Some(local_url.clone()));
    Some(local_url)
}

async fn try_fetch_favicon_bytes(
    client: &reqwest::Client,
    url: &str,
) -> Option<(&'static str, Vec<u8>)> {
    let parsed = Url::parse(url).ok()?;
    if !(parsed.scheme() == "http" || parsed.scheme() == "https") {
        return None;
    }
    let host = parsed.host_str()?;
    if is_private_or_loopback_host(host) || is_known_ip_logger_host(host) {
        return None;
    }
    let resp = client.get(url).send().await.ok()?;
    if !resp.status().is_success() || resp.content_length().unwrap_or(0) > 512 * 1024 {
        return None;
    }
    let bytes = resp.bytes().await.ok()?;
    if bytes.is_empty() || bytes.len() > 512 * 1024 {
        return None;
    }
    let ext = detect_safe_favicon_ext(&bytes)?;
    Some((ext, bytes.to_vec()))
}

fn extract_html_icon_urls(base: &Url, html: &str) -> Vec<String> {
    let mut found = Vec::new();
    let lower = html.to_ascii_lowercase();
    let mut idx = 0usize;
    while let Some(rel) = lower[idx..].find("<link") {
        let start = idx + rel;
        let Some(end_rel) = lower[start..].find('>') else {
            break;
        };
        let tag = &html[start..start + end_rel + 1];
        let tag_l = &lower[start..start + end_rel + 1];
        if (tag_l.contains("icon") || tag_l.contains("apple-touch-icon"))
            && let Some(href_pos) = tag_l.find("href=")
        {
            let rest = &tag[href_pos + 5..].trim_start();
            let raw_href = if let Some(q) = rest.strip_prefix('"') {
                q.split('"').next()
            } else if let Some(q) = rest.strip_prefix('\'') {
                q.split('\'').next()
            } else {
                rest.split_whitespace().next()
            };
            if let Some(h) = raw_href
                && !h.starts_with("data:")
                && let Ok(joined) = base.join(h.trim())
            {
                found.push(joined.to_string());
            }
        }
        idx = start + end_rel + 1;
        if found.len() >= 8 {
            break;
        }
    }
    found
}

async fn fetch_single_host_favicon(
    client: reqwest::Client,
    dir: PathBuf,
    raw: String,
    host_key: String,
) -> Option<String> {
    if ["png", "webp", "jpg", "gif", "ico"]
        .iter()
        .any(|ext| dir.join(format!("{host_key}.{ext}")).exists())
    {
        return None;
    }
    let parsed = Url::parse(&raw).ok()?;
    if !(parsed.scheme() == "http" || parsed.scheme() == "https") {
        return None;
    }
    let host = parsed.host_str()?;
    if is_private_or_loopback_host(host) || is_known_ip_logger_host(host) {
        return None;
    }

    let origin = format!("{}://{}", parsed.scheme(), host);
    let mut candidates: Vec<String> = Vec::new();
    if let Ok(resp) = client.get(&origin).send().await
        && resp.status().is_success()
        && resp.content_length().unwrap_or(0) <= 1024 * 1024
        && let Ok(body_bytes) = resp.bytes().await
    {
        let slice = &body_bytes[..body_bytes.len().min(256 * 1024)];
        let html_head = String::from_utf8_lossy(slice);
        let mut extracted = extract_html_icon_urls(&parsed, &html_head);
        if let Some(best) = pick_best_icon_url(&extracted) {
            candidates.push(best);
        }
        candidates.append(&mut extracted);
    }
    candidates.push(format!("{origin}/apple-touch-icon.png"));
    candidates.push(format!("{origin}/favicon.png"));
    candidates.push(format!("{origin}/favicon.ico"));
    // Reliable high-res fallback when origins block raw requests (e.g. Cloudflare)
    candidates.push(format!(
        "https://www.google.com/s2/favicons?domain={host}&sz=128"
    ));
    candidates.push(format!("https://icons.duckduckgo.com/ip3/{host}.ico"));

    for cand in candidates {
        if let Some((ext, bytes)) = try_fetch_favicon_bytes(&client, &cand).await {
            let dest = dir.join(format!("{host_key}.{ext}"));
            if fs::write(dest, &bytes).is_ok() {
                invalidate_favicon_cache(&host_key, None);
                return Some(host_key);
            }
            break;
        }
    }
    None
}

async fn prefetch_favorite_favicons(urls: Vec<String>, proxy_url: &str) -> bool {
    let dir = favicons_dir();
    if fs::create_dir_all(&dir).is_err() {
        return false;
    }
    let Some(client) = build_safe_http_client(proxy_url, 6) else {
        return false;
    };

    let mut seen = HashSet::new();
    let sem = Arc::new(tokio::sync::Semaphore::new(8));
    let mut join_set = tokio::task::JoinSet::new();

    for raw in urls {
        let Some(host_key) = safe_host_key(&raw) else {
            continue;
        };
        if !seen.insert(host_key.clone()) {
            continue;
        }
        let client_c = client.clone();
        let dir_c = dir.clone();
        let sem_c = Arc::clone(&sem);
        join_set.spawn(async move {
            let _permit = sem_c.acquire().await.ok()?;
            fetch_single_host_favicon(client_c, dir_c, raw, host_key).await
        });
    }

    let mut updated = false;
    while let Some(res) = join_set.join_next().await {
        if matches!(res, Ok(Some(_))) {
            updated = true;
        }
    }
    updated
}

/// Loads the embedded 64x64 RGBA Dr. Doom mask icon for the Windows taskbar and Alt-Tab switcher.
fn load_doom_window_icon() -> Option<Icon> {
    let rgba = include_bytes!("../assets/doom_icon_64.rgba").to_vec();
    Icon::from_rgba(rgba, 64, 64).ok()
}

fn main() {
    // Give Doom a unique Windows Taskbar / Shell AppUserModelID so Explorer & Taskbar never
    // associate Doom windows with any legacy Sentry cache or shortcut.
    unsafe {
        let _ = SetCurrentProcessExplicitAppUserModelID(w!("DoomBrowser.Latveria.Desktop.v1"));
    }
    // 1. CEF Subprocess Dispatch MUST happen before any GUI / Tokio initialization!
    let config = SentryConfig::load();
    let pii_guard_token = format!("{:016x}", rand::random::<u64>());
    let boot_policy = BrowserApp::current_policy(&config, &pii_guard_token);
    run_subprocess_if_needed(
        &boot_policy.init_script,
        config.webrtc_leak_protection,
        config.strict_anti_ip_mode,
        &config.proxy_url,
    );

    let runtime = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .max_blocking_threads(4)
            .enable_all()
            .build()
            .expect("Tokio runtime failed"),
    );

    let mut el_builder = EventLoopBuilder::<UserEvent>::with_user_event();
    el_builder.with_dpi_aware(true);
    let event_loop = el_builder.build();
    let proxy = event_loop.create_proxy();

    let (init_w, init_h, min_w, min_h, init_pos) = {
        let primary = event_loop.primary_monitor();
        let scale = primary.as_ref().map(|m| m.scale_factor()).unwrap_or(1.0).max(0.5);
        let (mon_w, mon_h) = primary
            .as_ref()
            .map(|m| (m.size().width as f64 / scale, m.size().height as f64 / scale))
            .unwrap_or((1920.0, 1080.0));

        let (work_left, work_top, work_w, work_h) = unsafe {
            let mut rc = RECT::default();
            if SystemParametersInfoW(
                SPI_GETWORKAREA,
                0,
                Some(&mut rc as *mut _ as *mut _),
                SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0),
            )
            .is_ok()
            {
                (
                    rc.left as f64 / scale,
                    rc.top as f64 / scale,
                    ((rc.right - rc.left) as f64 / scale).max(640.0),
                    ((rc.bottom - rc.top) as f64 / scale).max(480.0),
                )
            } else {
                (0.0, 0.0, mon_w, mon_h)
            }
        };

        let w = (work_w * 0.84).clamp(480.0, (work_w - 24.0).max(480.0)).round();
        let h = (work_h * 0.86).clamp(400.0, (work_h - 24.0).max(400.0)).round();
        let mw = (work_w * 0.28).clamp(380.0, 440.0).round();
        let mh = (work_h * 0.34).clamp(340.0, 420.0).round();
        let x = (work_left + (work_w - w) / 2.0).round();
        let y = (work_top + (work_h - h) / 2.0).round();
        (w, h, mw, mh, LogicalPosition::new(x, y))
    };

    let mut builder = WindowBuilder::new()
        .with_title("Doom")
        .with_visible(false)
        .with_decorations(false)
        .with_undecorated_shadow(true)
        .with_inner_size(LogicalSize::new(init_w, init_h))
        .with_min_inner_size(LogicalSize::new(min_w, min_h))
        .with_position(init_pos);

    if let Some(icon) = load_doom_window_icon() {
        builder = builder
            .with_window_icon(Some(icon.clone()))
            .with_taskbar_icon(Some(icon));
    }

    let is_light_boot = config.theme_mode == "light";
    let window = builder
        .build(&event_loop)
        .expect("Failed to create Doom window");

    unsafe {
        let hwnd = HWND(window.hwnd() as _);
        // Bind the embedded multi-size doom.ico resource (#1) explicitly to HWND small & big icons
        // so Windows Explorer, Alt-Tab, Taskbar, and Task Manager show the exact Dr. Doom icon.
        if let Ok(hmod) = GetModuleHandleW(None) {
            if let Ok(big) = LoadImageW(
                Some(hmod.into()),
                PCWSTR(1 as _),
                IMAGE_ICON,
                48,
                48,
                LR_SHARED,
            ) {
                let _ = SendMessageW(hwnd, WM_SETICON, Some(WPARAM(ICON_BIG as usize)), Some(LPARAM(big.0 as isize)));
                SetClassLongPtrW(hwnd, GCLP_HICON, big.0 as isize);
            }
            if let Ok(small) = LoadImageW(
                Some(hmod.into()),
                PCWSTR(1 as _),
                IMAGE_ICON,
                16,
                16,
                LR_DEFAULTSIZE | LR_SHARED,
            ) {
                let _ = SendMessageW(hwnd, WM_SETICON, Some(WPARAM(ICON_SMALL as usize)), Some(LPARAM(small.0 as isize)));
                SetClassLongPtrW(hwnd, GCLP_HICONSM, small.0 as isize);
            }
        }
        SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, None, None);

        let pref = DWMWCP_ROUND;
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE,
            &pref as *const _ as *const _,
            std::mem::size_of::<DWM_WINDOW_CORNER_PREFERENCE>() as u32,
        );
        let dark_mode: i32 = if is_light_boot { 0 } else { 1 };
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWINDOWATTRIBUTE(20),
            &dark_mode as *const _ as *const _,
            std::mem::size_of::<i32>() as u32,
        );
        // Set OS class background brush matching theme so unpainted surface never flashes white
        let bgr: u32 = if is_light_boot {
            0x00EDE7E4
        } else if config.theme_mode == "darkmagic" {
            0x00080A07
        } else {
            0x00151212
        };
        let brush = CreateSolidBrush(COLORREF(bgr));
        SetClassLongPtrW(hwnd, GCLP_HBRBACKGROUND, brush.0 as isize);
    }

    let app_hwnd = HWND(window.hwnd() as _);
    install_os_shutdown_hook(app_hwnd);

    let app_instance = BrowserApp::new(
        window,
        proxy.clone(),
        Arc::clone(&runtime),
        config,
        pii_guard_token,
    )
    .expect("Failed to initialize Doom Browser with CEF");
    let mut app_opt = Some(app_instance);

    let reveal_proxy = proxy.clone();
    runtime.spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(1600)).await;
        let _ = reveal_proxy.send_event(UserEvent::RevealWindowFallback);
    });

    let tick_proxy = proxy.clone();
    runtime.spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_millis(1000));
        loop {
            interval.tick().await;
            if tick_proxy.send_event(UserEvent::TickSync).is_err() {
                break;
            }
        }
    });

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;
        let Some(app) = app_opt.as_mut() else {
            *control_flow = ControlFlow::Exit;
            return;
        };

        match event {
            Event::WindowEvent { event, .. } => match event {
                WindowEvent::CloseRequested => {
                    app.request_window_close();
                }
                WindowEvent::Resized(_) => {
                    app.relayout();
                    app.push_layout_metrics_to_ui();
                }
                WindowEvent::Moved(_) => {}
                WindowEvent::ScaleFactorChanged { .. } => {
                    app.chrome_browser.notify_screen_info_changed();
                    app.overlay_browser.notify_screen_info_changed();
                    for t in &app.tabs {
                        if let Some(ref wv) = t.webview {
                            wv.notify_screen_info_changed();
                        }
                    }
                    app.relayout();
                    app.push_layout_metrics_to_ui();
                }
                WindowEvent::Focused(true) => {
                    app.focus_active_browser();
                }
                _ => {}
            },
            Event::UserEvent(ue) => match ue {
                UserEvent::QuitApp => {
                    app_opt.take();
                    *control_flow = ControlFlow::Exit;
                }
                UserEvent::ForceQuitTimeout => {
                    if let Some(app) = app_opt.take() {
                        std::mem::forget(app);
                    }
                    std::process::exit(0);
                }
                UserEvent::ShortcutCmd(action) => match action.as_str() {
                    "window_close" => {
                        app.request_window_close();
                    }
                    "cycle_tab_next" | "cycle_tab_prev" => {
                        let space = app.config.active_space_id.clone();
                        let space_ids: Vec<String> = app
                            .tabs
                            .iter()
                            .filter(|t| t.space_id == space)
                            .map(|t| t.id.clone())
                            .collect();
                        if space_ids.len() > 1
                            && let Some(pos) = space_ids.iter().position(|id| *id == app.active_tab_id)
                        {
                            let next_idx = if action == "cycle_tab_next" {
                                (pos + 1) % space_ids.len()
                            } else {
                                (pos + space_ids.len() - 1) % space_ids.len()
                            };
                            let target = space_ids[next_idx].clone();
                            app.switch_tab(&target);
                        }
                    }
                    other if other.starts_with("switch_tab_num_") => {
                        if let Ok(num) = other["switch_tab_num_".len()..].parse::<usize>()
                            && num >= 1
                        {
                            let space = app.config.active_space_id.clone();
                            let space_ids: Vec<String> = app
                                .tabs
                                .iter()
                                .filter(|t| t.space_id == space)
                                .map(|t| t.id.clone())
                                .collect();
                            let target = if num == 9 {
                                space_ids.last().cloned()
                            } else {
                                space_ids.get(num - 1).cloned()
                            };
                            if let Some(tid) = target {
                                app.switch_tab(&tid);
                            }
                        }
                    }
                    "focus_omnibox" => {
                        if matches!(app.config.layout_mode, TabLayoutMode::Arc)
                            && !app.config.sidebar_open
                        {
                            app.open_command_bar_mode("navigate");
                        } else {
                            app.chrome_browser.set_focus(true);
                            app.chrome_browser
                                .eval_js("if(window.focusOmnibox) window.focusOmnibox();");
                        }
                    }
                    "close_active_tab" => {
                        let id = app.active_tab_id.clone();
                        app.close_tab(&id);
                    }
                    "open_devtools" => {
                        app.open_or_focus_internal("doom://devtools");
                    }
                    "open_history" => {
                        app.open_or_focus_internal("doom://history");
                    }
                    "open_downloads" => {
                        app.open_or_focus_internal("doom://downloads");
                    }
                    "open_settings" => {
                        app.open_or_focus_internal("doom://settings");
                    }
                    "open_tab_search" => {
                        app.open_command_bar();
                    }
                    "new_tab" => {
                        app.new_tab("doom://start", false);
                    }
                    "command_bar_or_new_tab" => {
                        if matches!(app.config.layout_mode, TabLayoutMode::Arc) {
                            app.open_command_bar();
                        } else {
                            app.new_tab("doom://start", false);
                        }
                    }
                    "copy_active_url" => {
                        app.copy_active_url();
                    }
                    other if other.starts_with("switch_space_") => {
                        if let Ok(idx) = other["switch_space_".len()..].parse::<usize>()
                            && idx >= 1
                            && let Some(sid) = app.config.spaces.get(idx - 1).map(|s| s.id.clone())
                        {
                            app.switch_space(&sid);
                        }
                    }
                    other => {
                        let raw = serde_json::json!({ "cmd": other }).to_string();
                        app.handle_ipc(&raw);
                    }
                },
                UserEvent::ChromeIpc(raw) | UserEvent::OverlayIpc(raw) => {
                    app.handle_ipc(&raw);
                }
                UserEvent::CefShellReady { is_overlay } => {
                    app.relayout();
                    if !is_overlay {
                        app.focus_active_browser();
                    }
                }
                UserEvent::CefTabReady { .. } => {
                    app.relayout();
                }
                UserEvent::ContentFocused(opt_tid) => {
                    if app.overlay_kind.as_deref() != Some("find") {
                        app.hide_overlay();
                    }
                    if let Some(tid) = opt_tid
                        && app.active_tab_id != tid
                        && app.tabs.iter().any(|t| t.id == tid)
                    {
                        app.active_tab_id = tid;
                        app.push_state_to_ui();
                    }
                }
                UserEvent::TabUrlChanged { tab_id, url } => {
                    let is_eph = app
                        .tabs
                        .iter()
                        .find(|t| t.id == tab_id)
                        .map(|t| t.ephemeral)
                        .unwrap_or(false);
                    let mut did_change = false;
                    if let Some(t) = app.tabs.iter_mut().find(|t| t.id == tab_id) {
                        if t.url == url {
                            t.skip_next_history_push = false;
                        } else {
                            if t.skip_next_history_push {
                                t.skip_next_history_push = false;
                            } else {
                                t.back_stack.push(t.url.clone());
                                t.forward_stack.clear();
                            }
                            t.url = url.clone();
                            t.favicon_url = cached_favicon_url(&url).or(t.favicon_url.take());
                            did_change = true;
                        }
                    }
                    if did_change {
                        if !is_eph {
                            let redacted = redact_url_for_storage(&url);
                            let _ = app.vault.record_history(&redacted, &redacted, now_unix());
                        }
                        let tab_is_loading = app
                            .tabs
                            .iter()
                            .find(|t| t.id == tab_id)
                            .is_some_and(|t| t.is_loading);
                        if !tab_is_loading {
                            app.inject_cosmetic_css_for_tab(&tab_id);
                        }
                        app.sync_session_snapshot();
                        app.push_state_to_ui();
                    }
                }
                UserEvent::TabTitleChanged { tab_id, title } => {
                    let mut changed = false;
                    let mut hist_update: Option<(String, String)> = None;
                    if let Some(t) = app.tabs.iter_mut().find(|t| t.id == tab_id)
                        && t.title != title
                    {
                        if !t.ephemeral && is_safe_http_scheme(&t.url) {
                            hist_update = Some((redact_url_for_storage(&t.url), title.clone()));
                        }
                        t.title = title;
                        changed = true;
                    }
                    if let Some((u, ttl)) = hist_update {
                        let _ = app.vault.update_latest_history_title(&u, &ttl);
                    }
                    if changed {
                        app.sync_session_snapshot();
                        app.push_state_to_ui();
                    }
                }
                UserEvent::TabLoadState {
                    tab_id,
                    is_loading,
                    can_go_back,
                    can_go_forward,
                } => {
                    let mut live_sync_url = None;
                    if let Some(t) = app.tabs.iter_mut().find(|t| t.id == tab_id) {
                        t.is_loading = is_loading;
                        t.can_go_back_native = can_go_back;
                        t.can_go_forward_native = can_go_forward;
                        t.hide_until_commit = false;
                        if !is_loading
                            && !t.url.starts_with("doom://")
                            && let Some(ref wv) = t.webview
                            && let Some(live) = wv.current_url()
                            && live != "about:blank"
                            && !live.starts_with("https://doom.local/")
                        {
                            let clean = if app.config.strip_tracking_params {
                                strip_tracking_params(&live)
                            } else {
                                live
                            };
                            if t.url != clean {
                                live_sync_url = Some(clean);
                            }
                        }
                    }
                    if let Some(clean) = live_sync_url
                        && let Some(t) = app.tabs.iter_mut().find(|t| t.id == tab_id)
                    {
                        t.url = clean;
                    }
                    if !is_loading {
                        app.inject_cosmetic_css_for_tab(&tab_id);
                        if let Some(t) = app.tabs.iter().find(|t| t.id == tab_id)
                            && t.zoom_pct != 100
                            && let Some(ref wv) = t.webview
                        {
                            wv.set_zoom_pct(t.zoom_pct);
                        }
                    }
                    app.relayout();
                    app.push_state_to_ui();
                }
                UserEvent::StatusTextChanged { tab_id, text } => {
                    if tab_id == app.active_tab_id
                        && let Ok(txt_json) = serde_json::to_string(&text)
                    {
                        app.chrome_browser.eval_js(&format!(
                            "if(window.setStatusText) window.setStatusText({txt_json});"
                        ));
                    }
                }
                UserEvent::LocalProxyDetected(found) => {
                    app.detected_local_proxy = found.clone();
                    if let Some(ref url) = found {
                        if let Ok(js_url) = serde_json::to_string(url) {
                            app.chrome_browser.eval_js(&format!(
                                "if(window.onLocalProxyDetected) window.onLocalProxyDetected({js_url});"
                            ));
                        }
                        app.chrome_browser.eval_js(
                            "if(window.showToast) window.showToast('Local proxy found — click Apply & Restart');",
                        );
                    } else {
                        app.chrome_browser.eval_js(
                            "if(window.showToast) window.showToast('No local Tor/SOCKS proxy found (ports 9050, 9150, 1080, 7890)');",
                        );
                    }
                    app.push_state_to_ui();
                }
                UserEvent::HttpsLoadFailed { tab_id, url } => {
                    if app.config.https_first
                        && let Some(host_key) = BrowserApp::canonical_host_key(&url)
                        && app.http_fallback_hosts.insert(host_key)
                        && let Ok(mut parsed) = Url::parse(&url)
                        && parsed.scheme() == "https"
                    {
                        let _ = parsed.set_scheme("http");
                        let fallback_url = parsed.to_string();
                        if let Some(t) = app.tabs.iter_mut().find(|t| t.id == tab_id) {
                            t.url = fallback_url.clone();
                            t.is_loading = true;
                            t.hide_until_commit = false;
                            if let Some(ref wv) = t.webview {
                                wv.set_visible(true);
                                wv.load_url(&fallback_url);
                            }
                        }
                        app.relayout();
                        app.chrome_browser.eval_js(
                            "if(window.showToast) window.showToast('HTTPS unavailable — loaded over HTTP');",
                        );
                        app.push_state_to_ui();
                    }
                }
                UserEvent::FindResult {
                    tab_id,
                    count,
                    active_match_ordinal,
                    final_update: _,
                } => {
                    if tab_id == app.active_tab_id {
                        app.find_count = count;
                        app.find_active_match = active_match_ordinal;
                        if app.overlay_kind.as_deref() == Some("find") {
                            app.overlay_browser.eval_js(&format!(
                                "if(window.updateFindCountFast) window.updateFindCountFast({active_match_ordinal}, {count});"
                            ));
                        }
                    }
                }
                UserEvent::ContextOpenSplit(url) => {
                    app.split_panes = None;
                    let left_id = app.active_tab_id.clone();
                    app.new_tab(&url, false);
                    let right_id = app.active_tab_id.clone();
                    if left_id != right_id {
                        app.split_panes = Some((left_id, right_id));
                        app.relayout();
                        app.push_state_to_ui();
                    }
                }
                UserEvent::ContextCopyText(text) => {
                    app.copy_text_to_clipboard(&text, "Clean link copied");
                }
                UserEvent::ContextSearchText(query) => {
                    let search_url = app.config.search_engine.search_url(&query);
                    app.new_tab(&search_url, false);
                }
                UserEvent::CefFaviconUrls { tab_id, urls } => {
                    if let Some(t) = app.tabs.iter().find(|t| t.id == tab_id)
                        && let Some(host_key) = safe_host_key(&t.url)
                        && let Some(best_icon) = pick_best_icon_url(&urls)
                    {
                        let p = app.proxy.clone();
                        let tid = tab_id.clone();
                        let proxy_url = app.config.proxy_url.clone();
                        app.runtime.spawn(async move {
                            if let Some(local_url) =
                                download_favicon_url(&host_key, &best_icon, &proxy_url).await
                            {
                                let _ = p.send_event(UserEvent::TabFaviconUpdated {
                                    tab_id: tid,
                                    favicon_url: local_url,
                                });
                            }
                        });
                    }
                }
                UserEvent::TabFaviconUpdated {
                    tab_id,
                    favicon_url,
                } => {
                    if let Some(t) = app.tabs.iter_mut().find(|t| t.id == tab_id) {
                        t.favicon_url = Some(favicon_url);
                    }
                    app.push_state_to_ui();
                }
                UserEvent::FaviconsUpdated => {
                    app.push_state_to_ui();
                }
                UserEvent::FilterListsUpdated => {
                    app.push_state_to_ui();
                }
                UserEvent::SearchSuggestionsReady {
                    seq,
                    mode,
                    query,
                    engine_label,
                    items,
                } => {
                    if seq == app.last_suggest_seq {
                        app.deliver_search_suggestions(&mode, &query, &engine_label, &items);
                    }
                }
                UserEvent::RevealWindowFallback => {
                    if !app.revealed {
                        app.revealed = true;
                        app.window.set_visible(true);
                        app.focus_active_browser();
                    }
                }
                UserEvent::StartHttpDownload {
                    tab_id: _,
                    url,
                    suggested_name,
                } => {
                    let save_dir = app.config.resolved_download_dir();
                    app.downloads.start_http_download(
                        url,
                        save_dir,
                        suggested_name,
                        None,
                        app.config.parallel_download_streams,
                    );
                    app.overlay_kind = Some("downloads".into());
                    app.relayout();
                    app.push_state_to_ui();
                }
                UserEvent::MagnetPromptRequested { tab_id: _, url } => {
                    app.open_torrent_preview(url, false);
                }
                UserEvent::TorrentPreviewUpdated(preview) => {
                    if let Some(ref current) = app.active_torrent_preview
                        && current.preview_id == preview.preview_id
                    {
                        let mut merged = preview;
                        if !current.save_dir.is_empty() {
                            merged.save_dir = current.save_dir.clone();
                        }
                        app.active_torrent_preview = Some(merged);
                        app.push_state_to_ui();
                    }
                }
                UserEvent::OpenPopupTab { opener_tab_id, url } => {
                    if app.tabs.len() >= 64 {
                        app.chrome_browser
                            .eval_js("if(window.showToast) window.showToast('Tab limit reached');");
                        return;
                    }
                    let trimmed = url.trim();
                    let Ok(parsed) = Url::parse(trimmed) else {
                        return;
                    };
                    if !is_safe_http_scheme(parsed.as_str()) {
                        return;
                    }
                    if let Some(host) = parsed.host_str()
                        && app.config.strict_anti_ip_mode
                        && is_known_ip_logger_host(host)
                    {
                        return;
                    }
                    let final_url = if app.config.strip_tracking_params {
                        strip_tracking_params(parsed.as_str())
                    } else {
                        parsed.to_string()
                    };
                    let (opener_eph, opener_space) = app
                        .tabs
                        .iter()
                        .find(|t| t.id == opener_tab_id)
                        .map(|t| (t.ephemeral, t.space_id.clone()))
                        .unwrap_or_else(|| (false, app.config.active_space_id.clone()));
                    let eph_ctx = if opener_eph {
                        if app.ephemeral_ctx.is_none() {
                            app.ephemeral_ctx = create_ephemeral_request_context();
                        }
                        app.ephemeral_ctx.clone()
                    } else {
                        None
                    };
                    let bounds = app.content_bounds_phys();
                    let new_id = uuid::Uuid::new_v4().to_string();
                    let init_script = app
                        .filter_policy
                        .read()
                        .map(|p| p.init_script.clone())
                        .unwrap_or_default();
                    if let Ok(wv) = create_tab_browser(
                        &new_id,
                        app.window.hwnd(),
                        &final_url,
                        bounds.0,
                        bounds.1,
                        bounds.2,
                        bounds.3,
                        app.theme_argb(),
                        &init_script,
                        eph_ctx,
                        Arc::clone(&app.adblocker),
                        Arc::clone(&app.filter_policy),
                        app.proxy.clone(),
                    ) {
                        app.tabs.push(TabItem {
                            id: new_id.clone(),
                            space_id: opener_space,
                            title: final_url.clone(),
                            url: final_url.clone(),
                            favicon_url: cached_favicon_url(&final_url),
                            is_loading: true,
                            hide_until_commit: true,
                            ephemeral: opener_eph,
                            back_stack: Vec::new(),
                            forward_stack: Vec::new(),
                            can_go_back_native: false,
                            can_go_forward_native: false,
                            skip_next_history_push: true,
                            last_active_unix: now_unix(),
                            hibernated: false,
                            muted: false,
                            zoom_pct: 100,
                            reader_active: false,
                            webview: Some(wv),
                        });
                        app.active_tab_id = new_id;
                        app.hide_overlay();
                        app.relayout();
                        app.sync_session_snapshot();
                        app.push_state_to_ui();
                    }
                }
                UserEvent::PermissionPromptRequested(prompt) => {
                    if app.active_permission_prompt.is_none() {
                        app.active_permission_prompt = Some(prompt);
                        app.overlay_kind = Some("permission".into());
                        app.relayout();
                        app.overlay_browser.set_focus(true);
                        app.push_state_to_ui();
                    } else {
                        app.pending_permission_queue.push_back(prompt);
                    }
                }
                UserEvent::TickSync => {
                    if app.is_exiting {
                        return;
                    }
                    app.tick_counter = app.tick_counter.wrapping_add(1);

                    let total_blocked = app
                        .adblocker
                        .total_blocked
                        .load(std::sync::atomic::Ordering::Relaxed);
                    let active_tab_blocked = app.adblocker.tab_blocked_count(&app.active_tab_id);
                    let blocked_changed = total_blocked != app.last_total_blocked
                        || active_tab_blocked != app.last_tab_blocked;
                    app.last_total_blocked = total_blocked;
                    app.last_tab_blocked = active_tab_blocked;

                    let (has_active_dl, scan_sig, auto_torrent) =
                        app.downloads.tick_summary(&app.handled_torrent_file_ids);
                    let scan_changed = scan_sig != app.last_scan_sig;
                    app.last_scan_sig = scan_sig;

                    if let Some((dl_id, save_path)) = auto_torrent {
                        app.handled_torrent_file_ids.insert(dl_id);
                        app.open_torrent_preview(save_path, true);
                    }

                    // Run automatic Memory Saver background-tab hibernation check every ~15 seconds
                    let slept_count = if app.tick_counter.is_multiple_of(15) {
                        if app.session_dirty {
                            app.flush_session_now(false);
                        }
                        app.sleep_inactive_tabs(false)
                    } else {
                        0
                    };

                    let shield_or_dev_open = app.overlay_kind.as_deref() == Some("shield")
                        || app
                            .tabs
                            .iter()
                            .find(|t| t.id == app.active_tab_id)
                            .is_some_and(|t| t.url == "doom://devtools");

                    if has_active_dl || scan_changed || slept_count > 0 || (blocked_changed && shield_or_dev_open) {
                        if slept_count > 0 {
                            app.relayout();
                        }
                        app.push_state_to_ui();
                    } else if blocked_changed {
                        let js = format!(
                            "if(window.updateBlockedCountFast) window.updateBlockedCountFast({total_blocked}, {});",
                            serde_json::to_string(&app.active_tab_id).unwrap_or_else(|_| "\"\"".into())
                        );
                        app.chrome_browser.eval_js(&js);
                    }
                }
            },
            _ => {}
        }
    });
}

#[cfg(test)]
mod tests {
    use super::{
        build_procedural_filter_js, detect_safe_favicon_ext, detect_safe_image_ext,
        parse_opensearch_suggestions, safe_host_key, BrowserApp,
    };

    #[test]
    fn opensearch_parser_handles_standard_and_brave_formats() {
        let google = r#"["d",["discord","docs","drive","disney plus"]]"#;
        assert_eq!(
            parse_opensearch_suggestions(google, 6),
            vec!["discord", "docs", "drive", "disney plus"]
        );

        let brave = r#"["rust",[{"q":"rust language"},{"phrase":"rustdesk"},{"q":"RUST LANGUAGE"}]]"#;
        assert_eq!(
            parse_opensearch_suggestions(brave, 6),
            vec!["rust language", "rustdesk"]
        );

        assert!(parse_opensearch_suggestions("not-json", 6).is_empty());
    }

    #[test]
    fn image_magic_bytes_reject_svg_and_executables() {
        assert_eq!(detect_safe_image_ext(b"\x89PNG\r\n\x1a\npayload"), Some("png"));
        assert_eq!(detect_safe_image_ext(&[0xFF, 0xD8, 0xFF, 0xE0]), Some("jpg"));
        assert_eq!(detect_safe_image_ext(b"RIFF1234WEBPdata"), Some("webp"));
        assert_eq!(detect_safe_image_ext(b"<svg onload=alert(1)>"), None);
        assert_eq!(detect_safe_image_ext(b"MZ\x90\x00PE"), None);
        assert_eq!(detect_safe_favicon_ext(&[0, 0, 1, 0, 1, 0]), Some("ico"));
        assert_eq!(detect_safe_favicon_ext(b"<svg></svg>"), None);
    }

    #[test]
    fn safe_host_key_rejects_traversal() {
        assert_eq!(safe_host_key("https://example.com/"), Some("example.com".to_string()));
        assert_eq!(safe_host_key("https://.."), None);
    }

    #[test]
    fn procedural_filter_js_handles_remove_attr_and_never_hides_links() {
        let google_ping_rule = r##"{"selector":[{"type":"css-selector","arg":"#main a[href][ping^=\"/url?\"]"}],"action":{"type":"remove-attr","arg":"ping"}}"##.to_string();
        let js = build_procedural_filter_js(&[google_ping_rule]).expect("js generated");
        assert!(js.contains("act.type==='remove-attr'"));
        assert!(js.contains("removeAttribute"));
        assert!(js.contains("if(!act){target.style.setProperty('display','none','important');}"));
        assert!(js.contains("else{ok=false;break;}"));
    }

    #[test]
    fn memory_saver_exempts_media_calls_and_auth_hosts() {
        assert!(BrowserApp::is_tab_auto_sleep_exempt("https://www.youtube.com/watch?v=dQw4w9WgXcQ"));
        assert!(BrowserApp::is_tab_auto_sleep_exempt("https://open.spotify.com/track/123"));
        assert!(BrowserApp::is_tab_auto_sleep_exempt("https://meet.google.com/abc-defg-hij"));
        assert!(BrowserApp::is_tab_auto_sleep_exempt("https://accounts.google.com/v3/signin"));
        assert!(!BrowserApp::is_tab_auto_sleep_exempt("https://en.wikipedia.org/wiki/Rust_(programming_language)"));
        assert!(!BrowserApp::is_tab_auto_sleep_exempt("https://www.reddit.com/r/rust/"));
    }

    #[test]
    fn saved_session_roundtrips_cleanly_for_shutdown_recovery() {
        let sess = super::SavedSession {
            clean_exit: false,
            interrupted_by_shutdown: true,
            saved_at_unix: 1797600000,
            active_space_id: "personal".into(),
            active_tab_id: "tab-2".into(),
            split_panes: Some(("tab-1".into(), "tab-2".into())),
            split_ratio: 0.5,
            tabs: vec![
                super::SavedTab {
                    id: "tab-1".into(),
                    space_id: "personal".into(),
                    title: "Rust".into(),
                    url: "https://www.rust-lang.org/".into(),
                    back_stack: vec!["https://www.google.com/".into()],
                    forward_stack: Vec::new(),
                    muted: false,
                },
                super::SavedTab {
                    id: "tab-2".into(),
                    space_id: "personal".into(),
                    title: "YouTube".into(),
                    url: "https://www.youtube.com/".into(),
                    back_stack: Vec::new(),
                    forward_stack: Vec::new(),
                    muted: true,
                },
            ],
        };
        let json = serde_json::to_string(&sess).expect("serialize session");
        let back: super::SavedSession = serde_json::from_str(&json).expect("deserialize session");
        assert!(back.interrupted_by_shutdown);
        assert!(!back.clean_exit);
        assert_eq!(back.tabs.len(), 2);
        assert!(back.tabs[1].muted);
        assert_eq!(back.split_panes, Some(("tab-1".into(), "tab-2".into())));
    }
}
