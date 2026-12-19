use crate::security::adblock_engine::{
    is_tracking_cookie_name, FilterCheck, NetworkAction, SentryAdblocker,
};
use crate::security::permissions::{
    self, PermissionCapability, PermissionCapabilityInfo, PermissionDecision,
    PermissionEvaluation, PermissionPromptItem,
};
use crate::security::url_guard::{
    is_auth_or_payment_host, is_auth_or_sso_flow_url, is_known_ip_logger_host, is_local_host,
    is_private_or_loopback_host, is_safe_http_scheme, is_third_party_ip_probe_host,
    sanitize_proxy_url, strip_tracking_params,
};
use crate::ui::handle_doom_protocol;
use crate::UserEvent;
use cef::args::Args;
use cef::rc::Rc as CefRc;
use cef::{Rect as CefRect, *};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock};
use tao::event_loop::EventLoopProxy;
use url::Url;
use windows::Win32::Foundation::HWND;
use windows::Win32::Graphics::Gdi::{CreateRoundRectRgn, DeleteObject, SetWindowRgn};
use windows::Win32::UI::Input::KeyboardAndMouse::SetFocus;
use windows::Win32::UI::WindowsAndMessaging::{
    DestroyWindow, SetWindowPos, ShowWindow, CW_USEDEFAULT, HWND_TOP, SWP_NOACTIVATE,
    SWP_NOCOPYBITS, SWP_NOMOVE, SWP_NOSIZE, SWP_NOZORDER, SW_HIDE, SW_SHOWNOACTIVATE,
    WS_CLIPCHILDREN, WS_CLIPSIBLINGS, WS_OVERLAPPEDWINDOW, WS_VISIBLE,
};

const MAX_IPC_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone)]
pub struct RuntimeFilterPolicy {
    pub adblock_enabled: bool,
    pub cookie_banner_blocking: bool,
    pub zero_telemetry_cookies: bool,
    pub strip_tracking_params: bool,
    pub strict_anti_ip_mode: bool,
    pub pii_leak_guard: bool,
    pub pii_guard_token: String,
    pub shield_disabled_hosts: HashSet<String>,
    pub site_permissions: HashMap<String, HashMap<String, String>>,
    pub init_script: String,
}

fn is_host_shield_disabled(disabled: &HashSet<String>, url: &str) -> bool {
    if disabled.is_empty() {
        return false;
    }
    let Some(raw_host) = extract_url_host_fast(url) else {
        return false;
    };
    let lower = raw_host.to_ascii_lowercase();
    let stripped = lower.strip_prefix("www.").unwrap_or(lower.as_str());
    disabled.contains(&lower) || disabled.contains(stripped)
}

struct SendWrap<T>(T);
unsafe impl<T> Send for SendWrap<T> {}
unsafe impl<T> Sync for SendWrap<T> {}

enum PendingCefCallback {
    Prompt(SendWrap<PermissionPromptCallback>),
    Media {
        callback: SendWrap<MediaAccessCallback>,
        allowed_mask: u32,
    },
    JsConfirm(SendWrap<JsdialogCallback>),
}

static PENDING_PERMS: OnceLock<Mutex<HashMap<String, (String, PendingCefCallback)>>> =
    OnceLock::new();
static NEXT_PERM_ID: AtomicU64 = AtomicU64::new(1);

fn pending_perms_map() -> &'static Mutex<HashMap<String, (String, PendingCefCallback)>> {
    PENDING_PERMS.get_or_init(|| Mutex::new(HashMap::new()))
}

wrap_task! {
    struct CefPermissionResolveTask {
        pending: Arc<Mutex<Option<PendingCefCallback>>>,
        decision: PermissionDecision,
    }

    impl Task {
        fn execute(&self) {
            if let Ok(mut guard) = self.pending.lock()
                && let Some(cb) = guard.take()
            {
                match cb {
                    PendingCefCallback::Prompt(inner) => {
                        let res = match self.decision {
                            PermissionDecision::Accept => PermissionRequestResult::ACCEPT,
                            PermissionDecision::Block => PermissionRequestResult::DENY,
                            PermissionDecision::Cancel => PermissionRequestResult::DISMISS,
                        };
                        inner.0.cont(res);
                    }
                    PendingCefCallback::Media {
                        callback,
                        allowed_mask,
                    } => match self.decision {
                        PermissionDecision::Accept => callback.0.cont(allowed_mask),
                        PermissionDecision::Block | PermissionDecision::Cancel => {
                            callback.0.cancel()
                        }
                    },
                    PendingCefCallback::JsConfirm(cb) => match self.decision {
                        PermissionDecision::Accept => cb.0.cont(1, None),
                        PermissionDecision::Block | PermissionDecision::Cancel => {
                            cb.0.cont(0, None)
                        }
                    },
                }
            }
        }
    }
}

pub fn resolve_permission_prompt(request_id: &str, decision: PermissionDecision) {
    let entry = pending_perms_map()
        .lock()
        .ok()
        .and_then(|mut map| map.remove(request_id).map(|(_, cb)| cb));
    if let Some(cb) = entry {
        let holder = Arc::new(Mutex::new(Some(cb)));
        let mut task = CefPermissionResolveTask::new(holder, decision);
        let _ = post_task(ThreadId::UI, Some(&mut task));
    }
}

pub fn cancel_permission_prompts_for_tab(tab_id: &str) {
    let canceled: Vec<PendingCefCallback> = pending_perms_map()
        .lock()
        .ok()
        .map(|mut map| {
            let keys: Vec<String> = map
                .iter()
                .filter(|(_, (tid, _))| tid == tab_id)
                .map(|(k, _)| k.clone())
                .collect();
            keys.into_iter()
                .filter_map(|k| map.remove(&k).map(|(_, cb)| cb))
                .collect()
        })
        .unwrap_or_default();
    for cb in canceled {
        let holder = Arc::new(Mutex::new(Some(cb)));
        let mut task = CefPermissionResolveTask::new(holder, PermissionDecision::Cancel);
        let _ = post_task(ThreadId::UI, Some(&mut task));
    }
}

#[derive(Debug, Default)]
pub struct ShellBrowserIds {
    pub chrome_id: AtomicI32,
    pub overlay_id: AtomicI32,
}

impl ShellBrowserIds {
    pub fn new() -> Self {
        Self {
            chrome_id: AtomicI32::new(-1),
            overlay_id: AtomicI32::new(-1),
        }
    }

    pub fn is_chrome(&self, id: i32) -> bool {
        id > 0 && self.chrome_id.load(Ordering::Acquire) == id
    }

    pub fn is_overlay(&self, id: i32) -> bool {
        id > 0 && self.overlay_id.load(Ordering::Acquire) == id
    }

    pub fn is_shell(&self, id: i32) -> bool {
        self.is_chrome(id) || self.is_overlay(id)
    }
}

type CachedRect = (i32, i32, i32, i32, i32);

#[derive(Clone)]
pub struct CefBrowserHandle {
    inner: Arc<Mutex<Option<Browser>>>,
    last_bounds: Arc<Mutex<Option<CachedRect>>>,
    last_visible: Arc<Mutex<Option<bool>>>,
}

impl CefBrowserHandle {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(None)),
            last_bounds: Arc::new(Mutex::new(None)),
            last_visible: Arc::new(Mutex::new(None)),
        }
    }

    pub fn attach(&self, browser: Browser) {
        if let Ok(mut g) = self.inner.lock() {
            *g = Some(browser);
        }
    }

    pub fn browser(&self) -> Option<Browser> {
        self.inner.lock().ok().and_then(|g| g.clone())
    }

    pub fn load_url(&self, url: &str) {
        if let Some(b) = self.browser()
            && let Some(frame) = b.main_frame()
        {
            frame.load_url(Some(&CefString::from(url)));
        }
    }

    pub fn reload(&self) {
        if let Some(b) = self.browser() {
            b.reload();
        }
    }

    pub fn reload_ignore_cache(&self) {
        if let Some(b) = self.browser() {
            b.reload_ignore_cache();
        }
    }

    pub fn stop_load(&self) {
        if let Some(b) = self.browser() {
            b.stop_load();
        }
    }

    pub fn set_zoom_pct(&self, pct: u32) {
        if let Some(b) = self.browser()
            && let Some(host) = b.host()
        {
            let clamped = pct.clamp(50, 300) as f64;
            let level = if (clamped - 100.0).abs() < 0.5 {
                0.0
            } else {
                (clamped / 100.0).ln() / 1.2_f64.ln()
            };
            host.set_zoom_level(level);
        }
    }

    pub fn find_text(&self, text: &str, forward: bool, match_case: bool, find_next: bool) {
        if let Some(b) = self.browser()
            && let Some(host) = b.host()
        {
            host.find(
                Some(&CefString::from(text)),
                if forward { 1 } else { 0 },
                if match_case { 1 } else { 0 },
                if find_next { 1 } else { 0 },
            );
        }
    }

    pub fn stop_finding(&self) {
        if let Some(b) = self.browser()
            && let Some(host) = b.host()
        {
            host.stop_finding(1);
        }
    }

    pub fn print(&self) {
        if let Some(b) = self.browser()
            && let Some(host) = b.host()
        {
            host.print();
        }
    }

    pub fn show_dev_tools(&self, inspect_at: Option<(i32, i32)>) {
        if let Some(b) = self.browser()
            && let Some(host) = b.host()
        {
            open_cef_devtools(&host, inspect_at);
        }
    }

    pub fn eval_js(&self, js: &str) {
        if let Some(b) = self.browser()
            && let Some(frame) = b.main_frame()
        {
            frame.execute_java_script(Some(&CefString::from(js)), None, 0);
        }
    }

    pub fn current_url(&self) -> Option<String> {
        let b = self.browser()?;
        let frame = b.main_frame()?;
        let s = CefString::from(&frame.url()).to_string();
        if s.is_empty() { None } else { Some(s) }
    }

    pub fn hwnd(&self) -> Option<HWND> {
        let b = self.browser()?;
        let host = b.host()?;
        let raw = host.window_handle().0;
        if raw.is_null() {
            None
        } else {
            Some(HWND(raw as _))
        }
    }

    pub fn set_bounds_phys(&self, x: i32, y: i32, w: i32, h: i32) {
        self.set_bounds_rounded_phys(x, y, w, h, 0);
    }

    pub fn set_bounds_rounded_phys(&self, x: i32, y: i32, w: i32, h: i32, radius_px: i32) {
        let cw = w.max(1);
        let ch = h.max(1);
        let target: CachedRect = (x, y, cw, ch, radius_px);
        let prev = self.last_bounds.lock().ok().and_then(|g| *g);
        if prev == Some(target) {
            return;
        }
        let size_or_radius_changed = prev
            .map(|(_, _, pw, ph, pr)| pw != cw || ph != ch || pr != radius_px)
            .unwrap_or(true);
        if let Ok(mut g) = self.last_bounds.lock() {
            *g = Some(target);
        }

        if let Some(hwnd) = self.hwnd() {
            unsafe {
                let _ = SetWindowPos(
                    hwnd,
                    None,
                    x,
                    y,
                    cw,
                    ch,
                    SWP_NOZORDER | SWP_NOACTIVATE | SWP_NOCOPYBITS,
                );
                if size_or_radius_changed {
                    if radius_px > 0 {
                        let d = radius_px * 2;
                        let rgn = CreateRoundRectRgn(0, 0, cw, ch, d, d);
                        if !rgn.is_invalid() && SetWindowRgn(hwnd, Some(rgn), false) == 0 {
                            let _ = DeleteObject(rgn.into());
                        }
                    } else {
                        let _ = SetWindowRgn(hwnd, None, false);
                    }
                }
            }
        }
        if size_or_radius_changed
            && let Some(b) = self.browser()
            && let Some(host) = b.host()
        {
            host.was_resized();
        }
    }

    pub fn notify_screen_info_changed(&self) {
        if let Some(b) = self.browser()
            && let Some(host) = b.host()
        {
            host.notify_screen_info_changed();
        }
    }

    pub fn is_visible_cached(&self) -> Option<bool> {
        self.last_visible.lock().ok().and_then(|g| *g)
    }

    pub fn set_visible(&self, visible: bool) {
        let prev = self.last_visible.lock().ok().and_then(|g| *g);
        if prev == Some(visible) {
            return;
        }
        if let Ok(mut g) = self.last_visible.lock() {
            *g = Some(visible);
        }
        if let Some(hwnd) = self.hwnd() {
            unsafe {
                let _ = ShowWindow(hwnd, if visible { SW_SHOWNOACTIVATE } else { SW_HIDE });
            }
        }
        if let Some(b) = self.browser()
            && let Some(host) = b.host()
        {
            host.was_hidden(if visible { 0 } else { 1 });
            if visible {
                host.invalidate(cef::PaintElementType::VIEW);
            }
        }
    }

    pub fn bring_to_front(&self) {
        if let Some(hwnd) = self.hwnd() {
            unsafe {
                let _ = SetWindowPos(
                    hwnd,
                    Some(HWND_TOP),
                    0,
                    0,
                    0,
                    0,
                    SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
                );
            }
        }
    }

    pub fn set_focus(&self, focus: bool) {
        if focus
            && let Some(hwnd) = self.hwnd()
        {
            unsafe {
                let _ = SetFocus(Some(hwnd));
            }
        }
        if let Some(b) = self.browser()
            && let Some(host) = b.host()
        {
            host.set_focus(if focus { 1 } else { 0 });
        }
    }

    pub fn set_audio_muted(&self, muted: bool) {
        if let Some(b) = self.browser()
            && let Some(host) = b.host()
        {
            host.set_audio_muted(if muted { 1 } else { 0 });
        }
    }

    pub fn close(&self) {
        if let Some(b) = self.browser()
            && let Some(host) = b.host()
        {
            host.close_browser(1);
        }
        if let Ok(mut g) = self.inner.lock() {
            *g = None;
        }
        if let Ok(mut g) = self.last_visible.lock() {
            *g = None;
        }
        if let Ok(mut g) = self.last_bounds.lock() {
            *g = None;
        }
    }
}

static OPEN_CEF_BROWSERS: AtomicUsize = AtomicUsize::new(0);
static CEF_SHUTTING_DOWN: AtomicBool = AtomicBool::new(false);

pub fn begin_cef_shutdown() -> usize {
    CEF_SHUTTING_DOWN.store(true, Ordering::Release);
    OPEN_CEF_BROWSERS.load(Ordering::Acquire)
}

fn on_browser_opened_track() {
    OPEN_CEF_BROWSERS.fetch_add(1, Ordering::AcqRel);
}

fn on_browser_closed_track(proxy: &EventLoopProxy<UserEvent>) {
    let prev = OPEN_CEF_BROWSERS.fetch_sub(1, Ordering::AcqRel);
    let remaining = prev.saturating_sub(1);
    if remaining == 0 && CEF_SHUTTING_DOWN.load(Ordering::Acquire) {
        let _ = proxy.send_event(UserEvent::QuitApp);
    }
}

fn close_child_browser_hwnd(browser: Option<&mut Browser>) -> ::std::os::raw::c_int {
    if let Some(b) = browser
        && let Some(host) = b.host()
    {
        let raw = host.window_handle().0;
        if !raw.is_null() {
            unsafe {
                let hwnd = HWND(raw as _);
                let _ = ShowWindow(hwnd, SW_HIDE);
                let _ = DestroyWindow(hwnd);
            }
        }
    }
    // Returning 1 destroys only this child browser HWND instead of sending WM_CLOSE to the parent Sentry window
    1
}

pub struct CefEngineGuard {
    _app: App,
}

impl Drop for CefEngineGuard {
    fn drop(&mut self) {
        shutdown();
    }
}

// =========================================================================
// 1. CEF Renderer Process Handler (Document-Start Scriptlets Before Page JS)
// =========================================================================

wrap_render_process_handler! {
    struct SentryRenderHandler {
        fallback_init_script: String,
        tab_scripts: Arc<Mutex<HashMap<i32, Option<String>>>>,
    }

    impl RenderProcessHandler {
        fn on_browser_created(
            &self,
            browser: Option<&mut Browser>,
            extra_info: Option<&mut DictionaryValue>,
        ) {
            let Some(b) = browser else {
                return;
            };
            let id = b.identifier();
            let mut script_opt = Some(self.fallback_init_script.clone());
            if let Some(info) = extra_info {
                if info.bool(Some(&CefString::from("is_shell"))) != 0 {
                    script_opt = None;
                } else {
                    let s = CefString::from(&info.string(Some(&CefString::from("init_script")))).to_string();
                    if !s.is_empty() {
                        script_opt = Some(s);
                    }
                }
            }
            if let Ok(mut map) = self.tab_scripts.lock() {
                map.insert(id, script_opt);
            }
        }

        fn on_browser_destroyed(&self, browser: Option<&mut Browser>) {
            if let Some(b) = browser
                && let Ok(mut map) = self.tab_scripts.lock()
            {
                map.remove(&b.identifier());
            }
        }

        fn on_context_created(
            &self,
            browser: Option<&mut Browser>,
            frame: Option<&mut Frame>,
            context: Option<&mut V8Context>,
        ) {
            let (Some(b), Some(f), Some(ctx)) = (browser, frame, context) else {
                return;
            };
            let frame_url = CefString::from(&f.url()).to_string();
            let main_url = b
                .main_frame()
                .map(|mf| CefString::from(&mf.url()).to_string())
                .unwrap_or_default();
            if frame_url.starts_with("https://doom.local/")
                || main_url.starts_with("https://doom.local/")
                || frame_url.starts_with("chrome://")
                || frame_url.starts_with("devtools://")
            {
                return;
            }
            let main_is_http = main_url.starts_with("http://") || main_url.starts_with("https://");
            let frame_is_subdoc = frame_url.starts_with("about:srcdoc")
                || frame_url.starts_with("blob:")
                || frame_url.starts_with("data:");
            if !(frame_url.starts_with("http://")
                || frame_url.starts_with("https://")
                || frame_url.is_empty()
                || frame_url == "about:blank"
                || (frame_is_subdoc && main_is_http))
            {
                return;
            }
            let script = {
                let Ok(map) = self.tab_scripts.lock() else {
                    return;
                };
                match map.get(&b.identifier()) {
                    Some(Some(s)) => s.clone(),
                    Some(None) => return, // Shell/Overlay never receives content scriptlets
                    None => self.fallback_init_script.clone(),
                }
            };
            if !script.is_empty() {
                if ctx.enter() != 0 {
                    let ok = ctx.eval(
                        Some(&CefString::from(script.as_str())),
                        Some(&CefString::from("https://doom.local/doom_init.js")),
                        1,
                        None,
                        None,
                    );
                    ctx.exit();
                    if ok == 0 {
                        f.execute_java_script(
                            Some(&CefString::from(script.as_str())),
                            Some(&CefString::from("https://doom.local/doom_init.js")),
                            1,
                        );
                    }
                } else {
                    f.execute_java_script(
                        Some(&CefString::from(script.as_str())),
                        Some(&CefString::from("https://doom.local/doom_init.js")),
                        1,
                    );
                }
            }
        }
    }
}

// =========================================================================
// 2. CEF App & BrowserProcessHandler
// =========================================================================

wrap_browser_process_handler! {
    struct SentryBrowserProcessHandler {
        ready: Arc<(Mutex<bool>, Condvar)>,
        scheme_factory: SchemeHandlerFactory,
    }

    impl BrowserProcessHandler {
        fn on_context_initialized(&self) {
            let mut factory = self.scheme_factory.clone();
            let _ = register_scheme_handler_factory(
                Some(&CefString::from("https")),
                Some(&CefString::from("doom.local")),
                Some(&mut factory),
            );
            let (lock, cvar) = &*self.ready;
            if let Ok(mut ok) = lock.lock() {
                *ok = true;
                cvar.notify_all();
            }
        }
    }
}

wrap_app! {
    struct SentryCefApp {
        webrtc_leak_protection: bool,
        strict_anti_ip_mode: bool,
        proxy_url: String,
        browser_handler: Option<BrowserProcessHandler>,
        render_handler: RenderProcessHandler,
    }

    impl App {
        fn on_before_command_line_processing(
            &self,
            _process_type: Option<&CefString>,
            command_line: Option<&mut CommandLine>,
        ) {
            let Some(cmd) = command_line else {
                return;
            };
            let clean_proxy = sanitize_proxy_url(&self.proxy_url);
            let switches = [
                "disable-breakpad",
                "disable-background-networking",
                "disable-component-update",
                "disable-domain-reliability",
                "disable-metrics",
                "disable-metrics-reporting",
                "disable-client-side-phishing-detection",
                "no-first-run",
                "no-default-browser-check",
                "disable-sync",
                "process-per-site",
                "enable-gpu-rasterization",
            ];
            for sw in switches {
                cmd.append_switch(Some(&CefString::from(sw)));
            }
            // Disable QUIC/HTTP3 UDP transport when Strict Anti-IP or a proxy is active
            // so raw UDP packets cannot leak IPv4/IPv6 alongside proxied/hardened TCP.
            if self.strict_anti_ip_mode || clean_proxy.is_some() {
                cmd.append_switch(Some(&CefString::from("disable-quic")));
            } else {
                cmd.append_switch(Some(&CefString::from("enable-quic")));
            }
            cmd.append_switch_with_value(
                Some(&CefString::from("enable-features")),
                Some(&CefString::from("WebAssemblyLazyCompilation,ParallelDownloading")),
            );
            cmd.append_switch_with_value(
                Some(&CefString::from("js-flags")),
                Some(&CefString::from("--max-old-space-size=512")),
            );
            cmd.append_switch_with_value(
                Some(&CefString::from("disk-cache-size")),
                Some(&CefString::from("268435456")),
            );
            // Keep CalculateNativeWinOcclusion enabled so Windows stops rendering occluded/minimized tabs
            let disabled_features = if self.strict_anti_ip_mode {
                "InterestGroupStorage,PrivacySandboxAdsAPIsOverride,OptimizationHints,OptimizationGuideModelDownloading,MediaRouter,WebUSB,WebHID,WebBluetooth,Serial,DirectSockets,WebNFC,WebOTP,IdleDetection,ComputePressure,LocalFontAccess,WindowManagement,NetworkTimeServiceQuerying"
            } else {
                "InterestGroupStorage,PrivacySandboxAdsAPIsOverride,OptimizationHints,OptimizationGuideModelDownloading,MediaRouter"
            };
            cmd.append_switch_with_value(
                Some(&CefString::from("disable-features")),
                Some(&CefString::from(disabled_features)),
            );
            if self.webrtc_leak_protection || self.strict_anti_ip_mode {
                // In strict mode or whenever a proxy is active, block all non-proxied UDP
                // (prevents STUN/TURN dual-stack IPv4/IPv6 & VPN-bypass leaks).
                let webrtc_policy = if self.strict_anti_ip_mode || clean_proxy.is_some() {
                    "disable_non_proxied_udp"
                } else {
                    "default_public_interface_only"
                };
                cmd.append_switch_with_value(
                    Some(&CefString::from("force-webrtc-ip-handling-policy")),
                    Some(&CefString::from(webrtc_policy)),
                );
                cmd.append_switch(Some(&CefString::from("enforce-webrtc-ip-permission-check")));
            }
            if let Some(clean_proxy) = clean_proxy {
                cmd.append_switch_with_value(
                    Some(&CefString::from("proxy-server")),
                    Some(&CefString::from(clean_proxy.as_str())),
                );
                if clean_proxy.starts_with("socks5://") || clean_proxy.starts_with("socks4://") {
                    cmd.append_switch_with_value(
                        Some(&CefString::from("host-resolver-rules")),
                        Some(&CefString::from(
                            "MAP * ~NOTFOUND , EXCLUDE 127.0.0.1 , EXCLUDE localhost , EXCLUDE doom.local",
                        )),
                    );
                }
            }
        }

        fn browser_process_handler(&self) -> Option<BrowserProcessHandler> {
            self.browser_handler.clone()
        }

        fn render_process_handler(&self) -> Option<RenderProcessHandler> {
            Some(self.render_handler.clone())
        }
    }
}

pub fn run_subprocess_if_needed(
    fallback_init_script: &str,
    webrtc_leak_protection: bool,
    strict_anti_ip_mode: bool,
    proxy_url: &str,
) {
    // CEF API hash MUST be configured before constructing any CEF objects or calling execute_process/initialize
    let _ = api_hash(cef::sys::CEF_API_VERSION_LAST, 0);
    let args = Args::new();
    let render = SentryRenderHandler::new(
        fallback_init_script.to_string(),
        Arc::new(Mutex::new(HashMap::new())),
    );
    let mut app = SentryCefApp::new(
        webrtc_leak_protection,
        strict_anti_ip_mode,
        proxy_url.to_string(),
        None,
        render,
    );
    let exit_code = execute_process(Some(args.as_main_args()), Some(&mut app), std::ptr::null_mut());
    if exit_code >= 0 {
        std::process::exit(exit_code);
    }
}

#[allow(clippy::too_many_arguments)]
pub fn initialize_cef(
    root_cache_dir: &Path,
    default_profile_dir: &Path,
    fallback_init_script: &str,
    webrtc_leak_protection: bool,
    strict_anti_ip_mode: bool,
    proxy_url: &str,
    background_color: u32,
    proxy: EventLoopProxy<UserEvent>,
    shell_ids: Arc<ShellBrowserIds>,
) -> Result<CefEngineGuard, String> {
    let _ = api_hash(cef::sys::CEF_API_VERSION_LAST, 0);
    let _ = std::fs::create_dir_all(root_cache_dir);
    let _ = std::fs::create_dir_all(default_profile_dir);

    let scheme_factory = SentrySchemeHandlerFactory::new(proxy, shell_ids);
    let ready = Arc::new((Mutex::new(false), Condvar::new()));
    let browser_handler = SentryBrowserProcessHandler::new(Arc::clone(&ready), scheme_factory);
    let render_handler = SentryRenderHandler::new(
        fallback_init_script.to_string(),
        Arc::new(Mutex::new(HashMap::new())),
    );
    let mut app = SentryCefApp::new(
        webrtc_leak_protection,
        strict_anti_ip_mode,
        proxy_url.to_string(),
        Some(browser_handler),
        render_handler,
    );

    let args = Args::new();
    let settings = Settings {
        no_sandbox: 1,
        multi_threaded_message_loop: 1,
        root_cache_path: CefString::from(root_cache_dir.to_string_lossy().as_ref()),
        cache_path: CefString::from(default_profile_dir.to_string_lossy().as_ref()),
        persist_session_cookies: 1,
        remote_debugging_port: 0, // Security: never expose Chrome CDP socket to local infostealers
        background_color,
        log_severity: LogSeverity::DISABLE,
        ..Default::default()
    };

    if initialize(
        Some(args.as_main_args()),
        Some(&settings),
        Some(&mut app),
        std::ptr::null_mut(),
    ) == 0
    {
        return Err("CEF initialization failed".into());
    }

    let (lock, cvar) = &*ready;
    if let Ok(mut guard) = lock.lock() {
        while !*guard {
            let (g, timeout) = cvar
                .wait_timeout(guard, std::time::Duration::from_secs(10))
                .map_err(|_| "CEF readiness wait failed".to_string())?;
            guard = g;
            if timeout.timed_out() && !*guard {
                return Err("Timed out waiting for CEF context initialization".into());
            }
        }
    }

    Ok(CefEngineGuard { _app: app })
}

// =========================================================================
// 3. Custom Scheme Handler for https://sentry.local/* + Privileged IPC
// =========================================================================

wrap_resource_handler! {
    struct BytesResourceHandler {
        status: i32,
        status_text: String,
        mime: String,
        csp: Option<String>,
        allow_frame_cors: bool,
        data: Arc<Vec<u8>>,
        offset: Arc<Mutex<usize>>,
    }

    impl ResourceHandler {
        fn open(
            &self,
            _request: Option<&mut Request>,
            handle_request: Option<&mut ::std::os::raw::c_int>,
            _callback: Option<&mut Callback>,
        ) -> ::std::os::raw::c_int {
            if let Some(h) = handle_request {
                *h = 1;
            }
            1
        }

        fn response_headers(
            &self,
            response: Option<&mut Response>,
            response_length: Option<&mut i64>,
            _redirect_url: Option<&mut CefString>,
        ) {
            if let Some(resp) = response {
                let mime_clean = self
                    .mime
                    .split(';')
                    .next()
                    .unwrap_or("application/octet-stream")
                    .trim();
                resp.set_status(self.status);
                resp.set_status_text(Some(&CefString::from(self.status_text.as_str())));
                resp.set_mime_type(Some(&CefString::from(mime_clean)));
                if self.mime.to_ascii_lowercase().contains("utf-8")
                    || mime_clean.starts_with("text/")
                    || mime_clean == "application/javascript"
                    || mime_clean == "application/json"
                {
                    resp.set_charset(Some(&CefString::from("utf-8")));
                }
                resp.set_header_by_name(
                    Some(&CefString::from("X-Content-Type-Options")),
                    Some(&CefString::from("nosniff")),
                    1,
                );
                if self.allow_frame_cors {
                    resp.set_header_by_name(
                        Some(&CefString::from("Access-Control-Allow-Origin")),
                        Some(&CefString::from("*")),
                        1,
                    );
                    resp.set_header_by_name(
                        Some(&CefString::from("Cache-Control")),
                        Some(&CefString::from("no-store")),
                        1,
                    );
                } else {
                    resp.set_header_by_name(
                        Some(&CefString::from("X-Frame-Options")),
                        Some(&CefString::from("DENY")),
                        1,
                    );
                }
                if let Some(ref csp) = self.csp {
                    resp.set_header_by_name(
                        Some(&CefString::from("Content-Security-Policy")),
                        Some(&CefString::from(csp.as_str())),
                        1,
                    );
                }
            }
            if let Some(len) = response_length {
                *len = self.data.len() as i64;
            }
        }

        fn read(
            &self,
            data_out: *mut u8,
            bytes_to_read: ::std::os::raw::c_int,
            bytes_read: Option<&mut ::std::os::raw::c_int>,
            _callback: Option<&mut ResourceReadCallback>,
        ) -> ::std::os::raw::c_int {
            let Some(out_read) = bytes_read else {
                return 0;
            };
            if bytes_to_read <= 0 || data_out.is_null() {
                *out_read = 0;
                return 0;
            }
            let Ok(mut pos) = self.offset.lock() else {
                *out_read = 0;
                return 0;
            };
            if *pos >= self.data.len() {
                *out_read = 0;
                return 0;
            }
            let remaining = self.data.len() - *pos;
            let n = remaining.min(bytes_to_read as usize);
            unsafe {
                std::ptr::copy_nonoverlapping(self.data.as_ptr().add(*pos), data_out, n);
            }
            *pos += n;
            *out_read = n as i32;
            1
        }
    }
}

fn read_request_post_bytes(req: &Request) -> Option<String> {
    let pd = req.post_data()?;
    let count = pd.element_count();
    if count == 0 {
        return None;
    }
    let mut elements: Vec<Option<PostDataElement>> = vec![None; count];
    pd.elements(Some(&mut elements));
    let mut out = Vec::new();
    for el in elements.into_iter().flatten() {
        let count = el.bytes_count();
        if count == 0 {
            continue;
        }
        if out.len().saturating_add(count) > MAX_IPC_BYTES {
            return None;
        }
        let mut chunk = vec![0u8; count];
        let copied = el.bytes(count, chunk.as_mut_ptr());
        out.extend_from_slice(&chunk[..copied.min(count)]);
    }
    String::from_utf8(out).ok()
}

wrap_scheme_handler_factory! {
    struct SentrySchemeHandlerFactory {
        proxy: EventLoopProxy<UserEvent>,
        shell_ids: Arc<ShellBrowserIds>,
    }

    impl SchemeHandlerFactory {
        fn create(
            &self,
            browser: Option<&mut Browser>,
            frame: Option<&mut Frame>,
            _scheme_name: Option<&CefString>,
            request: Option<&mut Request>,
        ) -> Option<ResourceHandler> {
            let req = request?;
            let url_str = CefString::from(&req.url()).to_string();
            let parsed = Url::parse(&url_str).ok()?;
            let path = parsed.path();
            let browser_id = browser.map(|b| b.identifier()).unwrap_or(-1);
            let is_main = frame.map(|f| f.is_main() != 0).unwrap_or(false);

            // Privileged IPC bridge — strictly restricted to main frames of Sentry UI shells
            if path == "/__ipc" {
                let method = CefString::from(&req.method()).to_string();
                if !is_main
                    || !method.eq_ignore_ascii_case("POST")
                    || !self.shell_ids.is_shell(browser_id)
                {
                    return Some(BytesResourceHandler::new(
                        403,
                        "Forbidden".into(),
                        "text/plain".into(),
                        None,
                        false,
                        Arc::new(b"Forbidden".to_vec()),
                        Arc::new(Mutex::new(0)),
                    ));
                }
                if let Some(body) = read_request_post_bytes(req) {
                    let ev = if self.shell_ids.is_overlay(browser_id) {
                        UserEvent::OverlayIpc(body)
                    } else {
                        UserEvent::ChromeIpc(body)
                    };
                    let _ = self.proxy.send_event(ev);
                }
                return Some(BytesResourceHandler::new(
                    204,
                    "No Content".into(),
                    "text/plain".into(),
                    None,
                    false,
                    Arc::new(Vec::new()),
                    Arc::new(Mutex::new(0)),
                ));
            }

            // Internal HTML shell pages are restricted to Doom shell browsers
            if matches!(path, "/" | "/chrome.html" | "/start" | "/overlay.html")
                && !self.shell_ids.is_shell(browser_id)
            {
                return Some(BytesResourceHandler::new(
                    403,
                    "Forbidden".into(),
                    "text/plain".into(),
                    None,
                    false,
                    Arc::new(b"Forbidden".to_vec()),
                    Arc::new(Mutex::new(0)),
                ));
            }

            let http_req = http::Request::builder()
                .uri(url_str.as_str())
                .body(Vec::new())
                .ok()?;
            let resp = handle_doom_protocol(http_req);
            let status = resp.status().as_u16() as i32;
            let mime = resp
                .headers()
                .get(http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("application/octet-stream")
                .to_string();
            let csp = resp
                .headers()
                .get("Content-Security-Policy")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string());
            let bytes = resp.into_body().into_owned();

            Some(BytesResourceHandler::new(
                status,
                if status == 200 { "OK" } else { "Not Found" }.into(),
                mime,
                csp,
                false,
                Arc::new(bytes),
                Arc::new(Mutex::new(0)),
            ))
        }
    }
}

wrap_client! {
    struct DoomDevToolsClient;
    impl Client {}
}

fn open_cef_devtools(host: &BrowserHost, inspect_at: Option<(i32, i32)>) {
    let wi = WindowInfo {
        window_name: CefString::from("Doom Inspector (DevTools)"),
        style: WS_OVERLAPPEDWINDOW.0 | WS_CLIPCHILDREN.0 | WS_CLIPSIBLINGS.0 | WS_VISIBLE.0,
        bounds: CefRect {
            x: CW_USEDEFAULT,
            y: CW_USEDEFAULT,
            width: 1020,
            height: 700,
        },
        runtime_style: RuntimeStyle::ALLOY,
        ..Default::default()
    };
    let mut client = DoomDevToolsClient::new();
    let settings = BrowserSettings::default();
    let pt = inspect_at.map(|(x, y)| Point { x, y });
    host.show_dev_tools(Some(&wi), Some(&mut client), Some(&settings), pt.as_ref());
}

// =========================================================================
// Shared Keyboard Shortcut Handler (Works Across Both Shell & Webpage Tabs)
// =========================================================================

wrap_keyboard_handler! {
    struct SentryKeyboardHandler {
        proxy: EventLoopProxy<UserEvent>,
    }

    impl KeyboardHandler {
        fn on_pre_key_event(
            &self,
            _browser: Option<&mut Browser>,
            event: Option<&KeyEvent>,
            _os_event: Option<&mut cef::sys::MSG>,
            _is_keyboard_shortcut: Option<&mut ::std::os::raw::c_int>,
        ) -> ::std::os::raw::c_int {
            let Some(ev) = event else {
                return 0;
            };
            if ev.type_ != KeyEventType::RAWKEYDOWN {
                return 0;
            }
            const SHIFT: u32 = 2;
            const CTRL: u32 = 4;
            const ALT: u32 = 8;
            let ctrl = (ev.modifiers & CTRL) != 0;
            let shift = (ev.modifiers & SHIFT) != 0;
            let alt = (ev.modifiers & ALT) != 0;
            let vk = ev.windows_key_code;

            let cmd: Option<String> = if alt && vk == 0x73 {
                Some("window_close".into())
            } else if alt && !ctrl && vk == 0x25 {
                Some("nav_back".into())
            } else if alt && !ctrl && vk == 0x27 {
                Some("nav_forward".into())
            } else if vk == 0x7A && !ctrl && !alt {
                Some("toggle_fullscreen".into())
            } else if (vk == 0x74 && !ctrl && !alt) || (ctrl && !shift && !alt && vk == 0x52) {
                Some("nav_reload".into())
            } else if (vk == 0x74 && ctrl && !alt) || (ctrl && shift && !alt && vk == 0x52) {
                Some("nav_hard_reload".into())
            } else if (vk == 0x7B && !ctrl && !alt) || (ctrl && shift && !alt && vk == 0x49) {
                Some("inspect_page".into())
            } else if ctrl && !shift && !alt && vk == 0x4C {
                Some("focus_omnibox".into())
            } else if ctrl && !shift && !alt && vk == 0x46 {
                Some("open_find".into())
            } else if (vk == 0x72 && !ctrl && !alt) || (ctrl && !alt && vk == 0x47) {
                Some(if shift { "find_prev" } else { "find_next" }.into())
            } else if ctrl && !shift && !alt && (vk == 0xBB || vk == 0x6B) {
                Some("zoom_in".into())
            } else if ctrl && !shift && !alt && (vk == 0xBD || vk == 0x6D) {
                Some("zoom_out".into())
            } else if ctrl && !shift && !alt && (vk == 0x30 || vk == 0x60) {
                Some("zoom_reset".into())
            } else if ctrl && !shift && !alt && vk == 0x50 {
                Some("print_page".into())
            } else if ctrl && !shift && !alt && vk == 0x55 {
                Some("view_source".into())
            } else if ctrl && !shift && !alt && vk == 0x44 {
                Some("bookmark_toggle".into())
            } else if ctrl && !shift && !alt && vk == 0x48 {
                Some("open_history".into())
            } else if ctrl && !shift && !alt && vk == 0x4A {
                Some("open_downloads".into())
            } else if ctrl && shift && !alt && vk == 0x41 {
                Some("open_tab_search".into())
            } else if ctrl && !shift && !alt && vk == 0x54 {
                Some("command_bar_or_new_tab".into())
            } else if ctrl && shift && !alt && vk == 0x54 {
                Some("reopen_closed_tab".into())
            } else if ctrl && !shift && !alt && vk == 0x57 {
                Some("close_active_tab".into())
            } else if ctrl && !alt && vk == 0x09 {
                Some(if shift { "cycle_tab_prev" } else { "cycle_tab_next" }.into())
            } else if ctrl && !shift && !alt && (0x31..=0x39).contains(&vk) {
                let idx = (vk - 0x31) + 1;
                Some(format!("switch_tab_num_{idx}"))
            } else if ctrl && shift && !alt && vk == 0x44 {
                Some("open_devtools".into())
            } else if ctrl && !shift && !alt && vk == 0xBC {
                Some("open_settings".into())
            } else if (ctrl && shift && !alt && vk == 0x53)
                || (ctrl && !shift && !alt && vk == 0x42)
            {
                Some("toggle_sidebar".into())
            } else if ctrl && shift && !alt && vk == 0x43 {
                Some("copy_active_url".into())
            } else if ctrl && shift && !alt && vk == 0xBB {
                Some("toggle_split_view".into())
            } else {
                None
            };

            if let Some(action) = cmd {
                let _ = self
                    .proxy
                    .send_event(UserEvent::ShortcutCmd(action));
                return 1;
            }
            0
        }
    }
}

// =========================================================================
// 4. Chrome / Overlay Shell Client
// =========================================================================

wrap_life_span_handler! {
    struct ShellLifeSpanHandler {
        is_overlay: bool,
        shell_ids: Arc<ShellBrowserIds>,
        handle: CefBrowserHandle,
        proxy: EventLoopProxy<UserEvent>,
    }

    impl LifeSpanHandler {
        fn on_after_created(&self, browser: Option<&mut Browser>) {
            if let Some(b) = browser {
                on_browser_opened_track();
                let id = b.identifier();
                if self.is_overlay {
                    self.shell_ids.overlay_id.store(id, Ordering::Release);
                    self.handle.attach(b.clone());
                    self.handle.set_visible(false);
                    self.handle.set_bounds_phys(-3200, -3200, 640, 460);
                } else {
                    self.shell_ids.chrome_id.store(id, Ordering::Release);
                    self.handle.attach(b.clone());
                }
                let _ = self.proxy.send_event(UserEvent::CefShellReady {
                    is_overlay: self.is_overlay,
                });
            }
        }

        fn do_close(&self, browser: Option<&mut Browser>) -> ::std::os::raw::c_int {
            close_child_browser_hwnd(browser)
        }

        fn on_before_close(&self, _browser: Option<&mut Browser>) {
            on_browser_closed_track(&self.proxy);
        }
    }
}

wrap_request_handler! {
    struct ShellRequestHandler {}

    impl RequestHandler {
        fn on_before_browse(
            &self,
            _browser: Option<&mut Browser>,
            _frame: Option<&mut Frame>,
            request: Option<&mut Request>,
            _user_gesture: ::std::os::raw::c_int,
            _is_redirect: ::std::os::raw::c_int,
        ) -> ::std::os::raw::c_int {
            // Security: Chrome & Overlay shells may ONLY load https://doom.local/*
            if let Some(req) = request {
                let url = CefString::from(&req.url()).to_string();
                if !url.starts_with("https://doom.local/") {
                    return 1;
                }
            }
            0
        }
    }
}

wrap_client! {
    struct SentryShellClient {
        life_span: LifeSpanHandler,
        request: RequestHandler,
        keyboard: KeyboardHandler,
    }

    impl Client {
        fn life_span_handler(&self) -> Option<LifeSpanHandler> {
            Some(self.life_span.clone())
        }

        fn request_handler(&self) -> Option<RequestHandler> {
            Some(self.request.clone())
        }

        fn keyboard_handler(&self) -> Option<KeyboardHandler> {
            Some(self.keyboard.clone())
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn create_shell_browser(
    parent_hwnd: isize,
    url: &str,
    phys_w: i32,
    phys_h: i32,
    background_color: u32,
    is_overlay: bool,
    shell_ids: Arc<ShellBrowserIds>,
    handle: CefBrowserHandle,
    proxy: EventLoopProxy<UserEvent>,
) -> Result<(), String> {
    let win_info = WindowInfo {
        runtime_style: RuntimeStyle::ALLOY,
        ..Default::default()
    }
    .set_as_child(
        cef::sys::HWND(parent_hwnd as _),
        &CefRect {
            x: 0,
            y: 0,
            width: phys_w.max(100),
            height: phys_h.max(100),
        },
    );

    let settings = BrowserSettings {
        background_color,
        local_storage: State::DISABLED,
        databases_deprecated: State::DISABLED,
        ..Default::default()
    };

    let extra = dictionary_value_create().ok_or("Failed to create extra_info")?;
    let _ = extra.set_bool(Some(&CefString::from("is_shell")), 1);
    let mut extra_opt = extra;

    let life_span = ShellLifeSpanHandler::new(is_overlay, shell_ids, handle.clone(), proxy.clone());
    let req_handler = ShellRequestHandler::new();
    let kbd_handler = SentryKeyboardHandler::new(proxy);
    let mut client = SentryShellClient::new(life_span, req_handler, kbd_handler);

    if browser_host_create_browser(
        Some(&win_info),
        Some(&mut client),
        Some(&CefString::from(url)),
        Some(&settings),
        Some(&mut extra_opt),
        None,
    ) != 0
    {
        Ok(())
    } else {
        Err("Failed to create CEF shell browser".into())
    }
}

// =========================================================================
// 5. Content Tab Client (Network Adblock + HTTP Wire Cookie Firewall + Events)
// =========================================================================

wrap_cookie_access_filter! {
    struct SentryCookieFilter {
        tab_id: String,
        adblocker: Arc<SentryAdblocker>,
        policy: Arc<RwLock<RuntimeFilterPolicy>>,
    }

    impl CookieAccessFilter {
        fn can_send_cookie(
            &self,
            _browser: Option<&mut Browser>,
            _frame: Option<&mut Frame>,
            request: Option<&mut Request>,
            cookie: Option<&Cookie>,
        ) -> ::std::os::raw::c_int {
            let Some(c) = cookie else {
                return 1;
            };
            let (zero_tel, site_off) = self
                .policy
                .read()
                .map(|p| {
                    let url_str = request
                        .as_ref()
                        .map(|r| CefString::from(&r.url()).to_string())
                        .unwrap_or_default();
                    (
                        p.zero_telemetry_cookies,
                        !url_str.is_empty() && is_host_shield_disabled(&p.shield_disabled_hosts, &url_str),
                    )
                })
                .unwrap_or((true, false));
            if !zero_tel || site_off {
                return 1;
            }
            let name = c.name.to_string();
            if !is_tracking_cookie_name(&name) {
                return 1;
            }
            if let Some(req) = request {
                let u = CefString::from(&req.url()).to_string();
                if is_auth_or_sso_flow_url(&u) {
                    return 1;
                }
                if let Some(host) = extract_url_host_fast(&u)
                    && is_auth_or_payment_host(host)
                {
                    return 1;
                }
            }
            self.adblocker.record_cookie_blocked(&self.tab_id);
            0
        }

        fn can_save_cookie(
            &self,
            _browser: Option<&mut Browser>,
            _frame: Option<&mut Frame>,
            request: Option<&mut Request>,
            _response: Option<&mut Response>,
            cookie: Option<&Cookie>,
        ) -> ::std::os::raw::c_int {
            let Some(c) = cookie else {
                return 1;
            };
            let (zero_tel, site_off) = self
                .policy
                .read()
                .map(|p| {
                    let url_str = request
                        .as_ref()
                        .map(|r| CefString::from(&r.url()).to_string())
                        .unwrap_or_default();
                    (
                        p.zero_telemetry_cookies,
                        !url_str.is_empty() && is_host_shield_disabled(&p.shield_disabled_hosts, &url_str),
                    )
                })
                .unwrap_or((true, false));
            if !zero_tel || site_off {
                return 1;
            }
            let name = c.name.to_string();
            if !is_tracking_cookie_name(&name) {
                return 1;
            }
            if let Some(req) = request {
                let u = CefString::from(&req.url()).to_string();
                if is_auth_or_sso_flow_url(&u) {
                    return 1;
                }
                if let Some(host) = extract_url_host_fast(&u)
                    && is_auth_or_payment_host(host)
                {
                    return 1;
                }
            }
            self.adblocker.record_cookie_blocked(&self.tab_id);
            0
        }
    }
}

fn extract_url_host_fast(raw: &str) -> Option<&str> {
    let after_scheme = raw
        .strip_prefix("https://")
        .or_else(|| raw.strip_prefix("http://"))?;
    let host_port = after_scheme.split(['/', '?', '#']).next()?;
    let host = if let Some(rest) = host_port.rsplit('@').next() {
        rest
    } else {
        host_port
    };
    let clean = if host.starts_with('[') {
        host
    } else {
        host.split(':').next()?
    };
    if clean.is_empty() { None } else { Some(clean) }
}

type PendingRedirects = Arc<Mutex<HashMap<u64, (String, Vec<u8>)>>>;

fn cef_resource_type_str(rt: ResourceType) -> &'static str {
    if rt == ResourceType::MAIN_FRAME {
        "document"
    } else if rt == ResourceType::SUB_FRAME {
        "subdocument"
    } else if rt == ResourceType::STYLESHEET {
        "stylesheet"
    } else if rt == ResourceType::SCRIPT {
        "script"
    } else if rt == ResourceType::IMAGE || rt == ResourceType::FAVICON {
        "image"
    } else if rt == ResourceType::MEDIA {
        "media"
    } else if rt == ResourceType::FONT_RESOURCE {
        "font"
    } else if rt == ResourceType::OBJECT {
        "object"
    } else if rt == ResourceType::XHR {
        "xmlhttprequest"
    } else if rt == ResourceType::PING || rt == ResourceType::CSP_REPORT {
        "ping"
    } else {
        "other"
    }
}

wrap_resource_request_handler! {
    struct SentryResourceRequestHandler {
        tab_id: String,
        adblocker: Arc<SentryAdblocker>,
        policy: Arc<RwLock<RuntimeFilterPolicy>>,
        source_url: Arc<Mutex<String>>,
        cookie_filter: CookieAccessFilter,
        pending_redirects: PendingRedirects,
    }

    impl ResourceRequestHandler {
        fn cookie_access_filter(
            &self,
            _browser: Option<&mut Browser>,
            _frame: Option<&mut Frame>,
            _request: Option<&mut Request>,
        ) -> Option<CookieAccessFilter> {
            Some(self.cookie_filter.clone())
        }

        fn on_before_resource_load(
            &self,
            _browser: Option<&mut Browser>,
            _frame: Option<&mut Frame>,
            request: Option<&mut Request>,
            _callback: Option<&mut Callback>,
        ) -> ReturnValue {
            let Some(req) = request else {
                return ReturnValue::CONTINUE;
            };
            let url = CefString::from(&req.url()).to_string();
            // Content tabs must never talk to Doom internal shell/IPC endpoints
            if url.starts_with("https://doom.local/") {
                return ReturnValue::CANCEL;
            }

            let (
                adblock_enabled,
                cookie_banner_blocking,
                zero_telemetry_cookies,
                strict_anti_ip_mode,
            ) = self
                .policy
                .read()
                .map(|p| {
                    (
                        p.adblock_enabled,
                        p.cookie_banner_blocking,
                        p.zero_telemetry_cookies,
                        p.strict_anti_ip_mode,
                    )
                })
                .unwrap_or((true, true, true, true));

            let ref_url = CefString::from(&req.referrer_url()).to_string();
            let src = self
                .source_url
                .lock()
                .map(|g| g.clone())
                .unwrap_or_default();
            let rt = req.resource_type();
            if rt == ResourceType::MAIN_FRAME
                && (url.starts_with("http://") || url.starts_with("https://"))
                && let Ok(mut g) = self.source_url.lock()
            {
                *g = url.clone();
            }
            let effective_src = if !src.is_empty() { &src } else { &ref_url };
            let in_auth_context = is_auth_or_sso_flow_url(&url)
                || is_auth_or_sso_flow_url(effective_src)
                || is_auth_or_sso_flow_url(&ref_url);

            let site_shield_disabled = self
                .policy
                .read()
                .map(|p| {
                    is_host_shield_disabled(&p.shield_disabled_hosts, effective_src)
                        || is_host_shield_disabled(&p.shield_disabled_hosts, &url)
                })
                .unwrap_or(false);

            if (zero_telemetry_cookies || strict_anti_ip_mode) && !in_auth_context && !site_shield_disabled {
                req.set_header_by_name(
                    Some(&CefString::from("Sec-GPC")),
                    Some(&CefString::from("1")),
                    1,
                );
                // Strip client IP-forwarding & hardware/network-telemetry headers
                for hdr in [
                    "X-Client-Data",
                    "X-Forwarded-For",
                    "X-Real-IP",
                    "True-Client-IP",
                    "CF-Connecting-IP",
                    "Forwarded",
                    "Via",
                    "Client-IP",
                    "Save-Data",
                    "Device-Memory",
                    "Downlink",
                    "RTT",
                    "ECT",
                ] {
                    req.set_header_by_name(Some(&CefString::from(hdr)), None, 1);
                }
            }
            if strict_anti_ip_mode
                && let Some(dest_host) = extract_url_host_fast(&url)
            {
                let src_host = extract_url_host_fast(effective_src).unwrap_or("");
                if rt != ResourceType::MAIN_FRAME
                    && !in_auth_context
                    && !site_shield_disabled
                    && is_third_party_ip_probe_host(dest_host, src_host)
                {
                    return ReturnValue::CANCEL;
                }
                if is_known_ip_logger_host(dest_host) {
                    if rt == ResourceType::MAIN_FRAME {
                        let req_id = req.identifier();
                        let safe_host = dest_host
                            .replace('&', "&amp;")
                            .replace('<', "&lt;")
                            .replace('>', "&gt;")
                            .replace('"', "&quot;")
                            .replace('\'', "&#39;");
                        let html = format!(
                            "<!doctype html><html><body style='margin:0;background:#0d0f14;color:#f3f4f6;font-family:-apple-system,Segoe UI,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh'><div style='max-width:520px;background:#151923;border:1px solid #ef4444;border-radius:14px;padding:24px'><h2 style='margin:0 0 8px;color:#f87171'>Blocked IP-Logger / Tracking Trap</h2><p style='margin:0 0 12px;color:#cbd5e1;font-size:14px'>Doom blocked a connection to <code>{safe_host}</code> because this domain is known to harvest visitor IP addresses and device fingerprints.</p><button onclick='history.back()' style='background:#ef4444;color:#fff;border:none;border-radius:8px;padding:8px 14px;font-weight:600;cursor:pointer'>Go Back Safely</button></div></body></html>"
                        );
                        if let Ok(mut map) = self.pending_redirects.lock() {
                            if map.len() > 256 {
                                map.clear();
                            }
                            map.insert(req_id, ("text/html; charset=utf-8".to_string(), html.into_bytes()));
                        }
                        return ReturnValue::CONTINUE;
                    }
                    return ReturnValue::CANCEL;
                }

                // Public-to-Private / Loopback LAN Probe Protection (anti-SSRF)
                if rt != ResourceType::MAIN_FRAME && is_private_or_loopback_host(dest_host) {
                    let src_is_local = src.starts_with("https://doom.local/")
                        || extract_url_host_fast(&src).is_some_and(is_local_host);
                    let has_lan_grant = permissions::canonical_origin(&src)
                        .and_then(|(orig, _)| {
                            self.policy.read().ok().and_then(|p| {
                                p.site_permissions
                                    .get(&orig)
                                    .and_then(|m| m.get("local_network"))
                                    .map(|v| v == "allow")
                            })
                        })
                        .unwrap_or(false);
                    if !src_is_local && !has_lan_grant {
                        return ReturnValue::CANCEL;
                    }
                }
            }

            if rt == ResourceType::MAIN_FRAME || in_auth_context || site_shield_disabled {
                return ReturnValue::CONTINUE;
            }

            let res_type = cef_resource_type_str(rt);
            let method = CefString::from(&req.method()).to_string();

            match self.adblocker.evaluate_request(FilterCheck {
                tab_id: &self.tab_id,
                request_url: &url,
                source_url: effective_src,
                resource_type: res_type,
                method: &method,
                adblock_enabled,
                cookie_blocking_enabled: cookie_banner_blocking,
            }) {
                NetworkAction::Cancel => ReturnValue::CANCEL,
                NetworkAction::Redirect { mime, body, .. } => {
                    let req_id = req.identifier();
                    if let Ok(mut map) = self.pending_redirects.lock() {
                        if map.len() > 256 {
                            map.clear();
                        }
                        map.insert(req_id, (mime, body));
                    }
                    ReturnValue::CONTINUE
                }
                NetworkAction::Allow { rewritten_url } => {
                    if let Some(clean) = rewritten_url {
                        req.set_url(Some(&CefString::from(clean.as_str())));
                    }
                    ReturnValue::CONTINUE
                }
            }
        }

        fn resource_handler(
            &self,
            _browser: Option<&mut Browser>,
            _frame: Option<&mut Frame>,
            request: Option<&mut Request>,
        ) -> Option<ResourceHandler> {
            let req = request?;
            let (mime, body) = self
                .pending_redirects
                .lock()
                .ok()
                .and_then(|mut m| m.remove(&req.identifier()))?;
            Some(BytesResourceHandler::new(
                200,
                "OK".into(),
                mime,
                None,
                true,
                Arc::new(body),
                Arc::new(Mutex::new(0)),
            ))
        }
    }
}

wrap_request_handler! {
    struct SentryTabRequestHandler {
        tab_id: String,
        proxy: EventLoopProxy<UserEvent>,
        source_url: Arc<Mutex<String>>,
        resource_handler: ResourceRequestHandler,
    }

    impl RequestHandler {
        fn on_before_browse(
            &self,
            _browser: Option<&mut Browser>,
            frame: Option<&mut Frame>,
            request: Option<&mut Request>,
            _user_gesture: ::std::os::raw::c_int,
            _is_redirect: ::std::os::raw::c_int,
        ) -> ::std::os::raw::c_int {
            if let Some(req) = request {
                let url = CefString::from(&req.url()).to_string().trim().to_string();
                let lower = url.to_ascii_lowercase();
                if lower.starts_with("magnet:?") {
                    let _ = self.proxy.send_event(UserEvent::MagnetPromptRequested {
                        tab_id: self.tab_id.clone(),
                        url,
                    });
                    return 1;
                }
                if lower.starts_with("https://doom.local/") {
                    return 1;
                }
                let is_main = frame.as_ref().is_some_and(|f| f.is_main() != 0);
                let allowed_scheme = lower.starts_with("http://")
                    || lower.starts_with("https://")
                    || lower == "about:blank"
                    || (!is_main
                        && (lower.starts_with("about:srcdoc")
                            || lower.starts_with("data:")
                            || lower.starts_with("blob:http://")
                            || lower.starts_with("blob:https://")));
                if !allowed_scheme {
                    return 1;
                }
                if is_main
                    && (lower.starts_with("http://") || lower.starts_with("https://"))
                    && let Ok(mut g) = self.source_url.lock()
                {
                    *g = url;
                }
            }
            0
        }

        fn resource_request_handler(
            &self,
            _browser: Option<&mut Browser>,
            _frame: Option<&mut Frame>,
            _request: Option<&mut Request>,
            _is_navigation: ::std::os::raw::c_int,
            _is_download: ::std::os::raw::c_int,
            _request_initiator: Option<&CefString>,
            _disable_default_handling: Option<&mut ::std::os::raw::c_int>,
        ) -> Option<ResourceRequestHandler> {
            Some(self.resource_handler.clone())
        }
    }
}

wrap_life_span_handler! {
    struct SentryTabLifeSpanHandler {
        tab_id: String,
        handle: CefBrowserHandle,
        proxy: EventLoopProxy<UserEvent>,
        policy: Arc<RwLock<RuntimeFilterPolicy>>,
    }

    impl LifeSpanHandler {
        fn on_after_created(&self, browser: Option<&mut Browser>) {
            if let Some(b) = browser {
                on_browser_opened_track();
                self.handle.attach(b.clone());
                let _ = self.proxy.send_event(UserEvent::CefTabReady {
                    tab_id: self.tab_id.clone(),
                });
            }
        }

        fn do_close(&self, browser: Option<&mut Browser>) -> ::std::os::raw::c_int {
            close_child_browser_hwnd(browser)
        }

        fn on_before_close(&self, _browser: Option<&mut Browser>) {
            on_browser_closed_track(&self.proxy);
        }

        fn on_before_popup(
            &self,
            _browser: Option<&mut Browser>,
            _frame: Option<&mut Frame>,
            _popup_id: ::std::os::raw::c_int,
            target_url: Option<&CefString>,
            _target_frame_name: Option<&CefString>,
            _target_disposition: WindowOpenDisposition,
            user_gesture: ::std::os::raw::c_int,
            _popup_features: Option<&PopupFeatures>,
            _window_info: Option<&mut WindowInfo>,
            _client: Option<&mut Option<Client>>,
            _settings: Option<&mut BrowserSettings>,
            _extra_info: Option<&mut Option<DictionaryValue>>,
            _no_javascript_access: Option<&mut ::std::os::raw::c_int>,
        ) -> ::std::os::raw::c_int {
            let url = target_url
                .map(|u| u.to_string().trim().to_string())
                .unwrap_or_default();
            let lower = url.to_ascii_lowercase();
            if lower.starts_with("https://doom.local/") {
                return 1;
            }
            // Allow OAuth/SSO JS popups opened with about:blank or empty target before assigning popup.location
            if (url.is_empty() || lower == "about:blank") && user_gesture != 0 {
                return 0;
            }
            if !(lower.starts_with("http://") || lower.starts_with("https://")) {
                return 1;
            }
            let ad_on = self.policy.read().map(|p| p.adblock_enabled).unwrap_or(true);
            if ad_on
                && (lower.contains("doubleclick.net")
                    || lower.contains("googlesyndication")
                    || lower.contains("popads")
                    || lower.contains("propellerads")
                    || lower.contains("/pagead/"))
            {
                return 1;
            }
            if is_auth_or_sso_flow_url(&url) {
                // Allow OAuth / Sign-in / Payment popups natively so window.opener + postMessage work
                return 0;
            }
            if let Ok(parsed) = Url::parse(&url)
                && parsed.scheme() == "https"
                && let Some(host) = parsed.host_str()
                && is_auth_or_payment_host(host)
            {
                return 0;
            }
            let _ = self.proxy.send_event(UserEvent::OpenPopupTab {
                opener_tab_id: self.tab_id.clone(),
                url,
            });
            1
        }
    }
}

wrap_display_handler! {
    struct SentryTabDisplayHandler {
        tab_id: String,
        proxy: EventLoopProxy<UserEvent>,
        source_url: Arc<Mutex<String>>,
        policy: Arc<RwLock<RuntimeFilterPolicy>>,
    }

    impl DisplayHandler {
        fn on_address_change(
            &self,
            _browser: Option<&mut Browser>,
            frame: Option<&mut Frame>,
            url: Option<&CefString>,
        ) {
            let Some(f) = frame else {
                return;
            };
            if f.is_main() == 0 {
                return;
            }
            let Some(u) = url else {
                return;
            };
            let raw = u.to_string();
            if raw.is_empty() || raw == "about:blank" || raw.starts_with("https://doom.local/") {
                return;
            }
            let strip = self.policy.read().map(|p| p.strip_tracking_params).unwrap_or(true);
            let final_url = if strip {
                strip_tracking_params(&raw)
            } else {
                raw
            };
            if let Ok(mut g) = self.source_url.lock() {
                *g = final_url.clone();
            }
            let _ = self.proxy.send_event(UserEvent::TabUrlChanged {
                tab_id: self.tab_id.clone(),
                url: final_url,
            });
        }

        fn on_title_change(&self, _browser: Option<&mut Browser>, title: Option<&CefString>) {
            if let Some(t) = title {
                let s = t.to_string();
                if !s.is_empty() {
                    let _ = self.proxy.send_event(UserEvent::TabTitleChanged {
                        tab_id: self.tab_id.clone(),
                        title: s,
                    });
                }
            }
        }

        fn on_favicon_urlchange(
            &self,
            _browser: Option<&mut Browser>,
            icon_urls: Option<&mut CefStringList>,
        ) {
            let Some(list) = icon_urls else {
                return;
            };
            let urls: Vec<String> = list
                .clone()
                .into_iter()
                .filter(|u| {
                    Url::parse(u).ok().is_some_and(|parsed| {
                        (parsed.scheme() == "http" || parsed.scheme() == "https")
                            && parsed.host_str().is_some_and(|h| {
                                !is_private_or_loopback_host(h) && !is_known_ip_logger_host(h)
                            })
                    })
                })
                .collect();
            if !urls.is_empty() {
                let _ = self.proxy.send_event(UserEvent::CefFaviconUrls {
                    tab_id: self.tab_id.clone(),
                    urls,
                });
            }
        }

        fn on_status_message(&self, _browser: Option<&mut Browser>, value: Option<&CefString>) {
            let text = value.map(|s| s.to_string()).unwrap_or_default();
            let _ = self.proxy.send_event(UserEvent::StatusTextChanged {
                tab_id: self.tab_id.clone(),
                text,
            });
        }
    }
}

wrap_find_handler! {
    struct SentryFindHandler {
        tab_id: String,
        proxy: EventLoopProxy<UserEvent>,
    }

    impl FindHandler {
        fn on_find_result(
            &self,
            _browser: Option<&mut Browser>,
            _identifier: ::std::os::raw::c_int,
            count: ::std::os::raw::c_int,
            _selection_rect: Option<&CefRect>,
            active_match_ordinal: ::std::os::raw::c_int,
            final_update: ::std::os::raw::c_int,
        ) {
            let _ = self.proxy.send_event(UserEvent::FindResult {
                tab_id: self.tab_id.clone(),
                count,
                active_match_ordinal,
                final_update: final_update != 0,
            });
        }
    }
}

const CMD_DOOM_OPEN_LINK: i32 = 26501;
const CMD_DOOM_SPLIT_LINK: i32 = 26502;
const CMD_DOOM_DOWNLOAD_LINK: i32 = 26503;
const CMD_DOOM_COPY_CLEAN_LINK: i32 = 26504;
const CMD_DOOM_SEARCH_SEL: i32 = 26505;
const CMD_DOOM_READER: i32 = 26506;
const CMD_DOOM_INSPECT: i32 = 26507;

wrap_context_menu_handler! {
    struct SentryContextMenuHandler {
        tab_id: String,
        proxy: EventLoopProxy<UserEvent>,
    }

    impl ContextMenuHandler {
        fn on_before_context_menu(
            &self,
            _browser: Option<&mut Browser>,
            _frame: Option<&mut Frame>,
            params: Option<&mut ContextMenuParams>,
            model: Option<&mut MenuModel>,
        ) {
            let Some(m) = model else {
                return;
            };
            let link = params
                .as_ref()
                .map(|p| CefString::from(&p.link_url()).to_string())
                .unwrap_or_default();
            let sel = params
                .as_ref()
                .map(|p| CefString::from(&p.selection_text()).to_string())
                .unwrap_or_default();

            m.add_separator();
            if is_safe_http_scheme(&link) {
                let _ = m.add_item(CMD_DOOM_OPEN_LINK, Some(&CefString::from("Open Link in New Tab")));
                let _ = m.add_item(CMD_DOOM_SPLIT_LINK, Some(&CefString::from("Open Link in Split View")));
                let _ = m.add_item(CMD_DOOM_DOWNLOAD_LINK, Some(&CefString::from("Download Link via Doom")));
                let _ = m.add_item(CMD_DOOM_COPY_CLEAN_LINK, Some(&CefString::from("Copy Clean Link")));
                m.add_separator();
            }
            if !sel.trim().is_empty() {
                let _ = m.add_item(CMD_DOOM_SEARCH_SEL, Some(&CefString::from("Search Selected Text")));
            }
            let _ = m.add_item(CMD_DOOM_READER, Some(&CefString::from("Toggle Reader View")));
            let _ = m.add_item(CMD_DOOM_INSPECT, Some(&CefString::from("Inspect Element (F12)")));
        }

        fn on_context_menu_command(
            &self,
            browser: Option<&mut Browser>,
            _frame: Option<&mut Frame>,
            params: Option<&mut ContextMenuParams>,
            command_id: ::std::os::raw::c_int,
            _event_flags: EventFlags,
        ) -> ::std::os::raw::c_int {
            let link = params
                .as_ref()
                .map(|p| CefString::from(&p.link_url()).to_string())
                .unwrap_or_default();
            let sel = params
                .as_ref()
                .map(|p| CefString::from(&p.selection_text()).to_string())
                .unwrap_or_default();
            let x = params.as_ref().map(|p| p.xcoord()).unwrap_or(0);
            let y = params.as_ref().map(|p| p.ycoord()).unwrap_or(0);

            match command_id {
                CMD_DOOM_OPEN_LINK if is_safe_http_scheme(&link) => {
                    let _ = self.proxy.send_event(UserEvent::OpenPopupTab {
                        opener_tab_id: self.tab_id.clone(),
                        url: link,
                    });
                    1
                }
                CMD_DOOM_SPLIT_LINK if is_safe_http_scheme(&link) => {
                    let _ = self.proxy.send_event(UserEvent::ContextOpenSplit(link));
                    1
                }
                CMD_DOOM_DOWNLOAD_LINK if is_safe_http_scheme(&link) => {
                    let _ = self.proxy.send_event(UserEvent::StartHttpDownload {
                        tab_id: self.tab_id.clone(),
                        url: link,
                        suggested_name: None,
                    });
                    1
                }
                CMD_DOOM_COPY_CLEAN_LINK if is_safe_http_scheme(&link) => {
                    let clean = strip_tracking_params(&link);
                    let _ = self.proxy.send_event(UserEvent::ContextCopyText(clean));
                    1
                }
                CMD_DOOM_SEARCH_SEL if !sel.trim().is_empty() => {
                    let _ = self.proxy.send_event(UserEvent::ContextSearchText(sel.trim().to_string()));
                    1
                }
                CMD_DOOM_READER => {
                    let _ = self.proxy.send_event(UserEvent::ShortcutCmd("toggle_reader_mode".into()));
                    1
                }
                CMD_DOOM_INSPECT => {
                    if let Some(b) = browser
                        && let Some(host) = b.host()
                    {
                        open_cef_devtools(&host, Some((x, y)));
                    }
                    1
                }
                _ => 0,
            }
        }
    }
}

wrap_load_handler! {
    struct SentryTabLoadHandler {
        tab_id: String,
        proxy: EventLoopProxy<UserEvent>,
    }

    impl LoadHandler {
        fn on_loading_state_change(
            &self,
            _browser: Option<&mut Browser>,
            is_loading: ::std::os::raw::c_int,
            can_go_back: ::std::os::raw::c_int,
            can_go_forward: ::std::os::raw::c_int,
        ) {
            let _ = self.proxy.send_event(UserEvent::TabLoadState {
                tab_id: self.tab_id.clone(),
                is_loading: is_loading != 0,
                can_go_back: can_go_back != 0,
                can_go_forward: can_go_forward != 0,
            });
        }

        fn on_load_error(
            &self,
            _browser: Option<&mut Browser>,
            frame: Option<&mut Frame>,
            error_code: Errorcode,
            _error_text: Option<&CefString>,
            failed_url: Option<&CefString>,
        ) {
            let Some(f) = frame else {
                return;
            };
            if f.is_main() == 0 {
                return;
            }
            let url = failed_url.map(|s| s.to_string()).unwrap_or_default();
            if !url.to_ascii_lowercase().starts_with("https://") {
                return;
            }
            let is_https_unsupported = matches!(
                error_code,
                Errorcode::SSL_VERSION_OR_CIPHER_MISMATCH
                    | Errorcode::SSL_PROTOCOL_ERROR
                    | Errorcode::CONNECTION_REFUSED
            );
            if is_https_unsupported {
                let _ = self.proxy.send_event(UserEvent::HttpsLoadFailed {
                    tab_id: self.tab_id.clone(),
                    url,
                });
            }
        }
    }
}

wrap_focus_handler! {
    struct SentryTabFocusHandler {
        tab_id: String,
        proxy: EventLoopProxy<UserEvent>,
    }

    impl FocusHandler {
        fn on_got_focus(&self, _browser: Option<&mut Browser>) {
            let _ = self
                .proxy
                .send_event(UserEvent::ContentFocused(Some(self.tab_id.clone())));
        }
    }
}

wrap_download_handler! {
    struct SentryTabDownloadHandler {
        tab_id: String,
        proxy: EventLoopProxy<UserEvent>,
    }

    impl DownloadHandler {
        fn can_download(
            &self,
            _browser: Option<&mut Browser>,
            url: Option<&CefString>,
            _request_method: Option<&CefString>,
        ) -> ::std::os::raw::c_int {
            let Some(u) = url.map(|s| s.to_string()) else {
                return 0;
            };
            let Ok(parsed) = Url::parse(u.trim()) else {
                return 0;
            };
            if (parsed.scheme() == "http" || parsed.scheme() == "https")
                && parsed
                    .host_str()
                    .is_some_and(|h| !is_known_ip_logger_host(h))
            {
                1
            } else {
                0
            }
        }

        fn on_before_download(
            &self,
            _browser: Option<&mut Browser>,
            download_item: Option<&mut DownloadItem>,
            suggested_name: Option<&CefString>,
            _callback: Option<&mut BeforeDownloadCallback>,
        ) -> ::std::os::raw::c_int {
            if let Some(item) = download_item {
                let url = CefString::from(&item.url()).to_string().trim().to_string();
                let name = suggested_name
                    .map(|s| s.to_string())
                    .filter(|s| !s.is_empty());
                if is_safe_http_scheme(&url)
                    && Url::parse(&url)
                        .ok()
                        .and_then(|u| u.host_str().map(str::to_string))
                        .is_some_and(|h| !is_known_ip_logger_host(&h))
                {
                    let _ = self.proxy.send_event(UserEvent::StartHttpDownload {
                        tab_id: self.tab_id.clone(),
                        url,
                        suggested_name: name,
                    });
                }
            }
            // Cancel CEF's built-in download because Sentry's multi-stream downloader handles it
            0
        }

        fn on_download_updated(
            &self,
            _browser: Option<&mut Browser>,
            _download_item: Option<&mut DownloadItem>,
            _callback: Option<&mut DownloadItemCallback>,
        ) {
        }
    }
}

wrap_permission_handler! {
    struct SentryPermissionHandler {
        tab_id: String,
        policy: Arc<RwLock<RuntimeFilterPolicy>>,
        proxy: EventLoopProxy<UserEvent>,
    }

    impl PermissionHandler {
        fn on_request_media_access_permission(
            &self,
            _browser: Option<&mut Browser>,
            _frame: Option<&mut Frame>,
            requesting_origin: Option<&CefString>,
            requested_permissions: u32,
            callback: Option<&mut MediaAccessCallback>,
        ) -> ::std::os::raw::c_int {
            let Some(cb) = callback else {
                return 0;
            };
            let origin_raw = requesting_origin.map(|s| s.to_string()).unwrap_or_default();
            let caps = PermissionCapability::from_cef_media_mask(requested_permissions);
            let allowed_mask = caps.iter().fold(0u32, |acc, c| acc | c.cef_media_mask())
                & requested_permissions;
            let eval_res = self
                .policy
                .read()
                .map(|p| permissions::evaluate_request(&p.site_permissions, &origin_raw, &caps))
                .unwrap_or_else(|_| (origin_raw.clone(), PermissionEvaluation::Prompt));

            match eval_res {
                (origin, PermissionEvaluation::Allow) => {
                    let _ = origin;
                    cb.cont(allowed_mask);
                    1
                }
                (_, PermissionEvaluation::Deny { .. }) => {
                    cb.cancel();
                    1
                }
                (origin, PermissionEvaluation::Prompt) => {
                    let req_id = format!(
                        "perm-{}",
                        NEXT_PERM_ID.fetch_add(1, Ordering::Relaxed)
                    );
                    if let Ok(mut map) = pending_perms_map().lock() {
                        map.insert(
                            req_id.clone(),
                            (
                                self.tab_id.clone(),
                                PendingCefCallback::Media {
                                    callback: SendWrap(cb.clone()),
                                    allowed_mask,
                                },
                            ),
                        );
                    }
                    let cap_infos: Vec<PermissionCapabilityInfo> =
                        caps.iter().map(PermissionCapabilityInfo::from).collect();
                    let overall_risk = caps
                        .iter()
                        .map(|c| c.risk_summary())
                        .collect::<Vec<_>>()
                        .join(" ");
                    let _ = self.proxy.send_event(UserEvent::PermissionPromptRequested(
                        PermissionPromptItem {
                            request_id: req_id,
                            tab_id: self.tab_id.clone(),
                            origin,
                            capabilities: cap_infos,
                            overall_risk,
                        },
                    ));
                    1
                }
            }
        }

        fn on_show_permission_prompt(
            &self,
            _browser: Option<&mut Browser>,
            prompt_id: u64,
            requesting_origin: Option<&CefString>,
            requested_permissions: u32,
            callback: Option<&mut PermissionPromptCallback>,
        ) -> ::std::os::raw::c_int {
            let Some(cb) = callback else {
                return 0;
            };
            let origin_raw = requesting_origin.map(|s| s.to_string()).unwrap_or_default();
            let caps = PermissionCapability::from_cef_permission_mask(requested_permissions);
            let eval_res = self
                .policy
                .read()
                .map(|p| {
                    permissions::evaluate_request_with_policy(
                        &p.site_permissions,
                        &origin_raw,
                        &caps,
                        p.strict_anti_ip_mode,
                    )
                })
                .unwrap_or_else(|_| (origin_raw.clone(), PermissionEvaluation::Prompt));

            match eval_res {
                (_, PermissionEvaluation::Allow) => {
                    cb.cont(PermissionRequestResult::ACCEPT);
                    1
                }
                (_, PermissionEvaluation::Deny { .. }) => {
                    cb.cont(PermissionRequestResult::DENY);
                    1
                }
                (origin, PermissionEvaluation::Prompt) => {
                    let req_id = format!("cef-{prompt_id}");
                    if let Ok(mut map) = pending_perms_map().lock() {
                        map.insert(
                            req_id.clone(),
                            (self.tab_id.clone(), PendingCefCallback::Prompt(SendWrap(cb.clone()))),
                        );
                    }
                    let cap_infos: Vec<PermissionCapabilityInfo> =
                        caps.iter().map(PermissionCapabilityInfo::from).collect();
                    let overall_risk = caps
                        .iter()
                        .map(|c| c.risk_summary())
                        .collect::<Vec<_>>()
                        .join(" ");
                    let _ = self.proxy.send_event(UserEvent::PermissionPromptRequested(
                        PermissionPromptItem {
                            request_id: req_id,
                            tab_id: self.tab_id.clone(),
                            origin,
                            capabilities: cap_infos,
                            overall_risk,
                        },
                    ));
                    1
                }
            }
        }

        fn on_dismiss_permission_prompt(
            &self,
            _browser: Option<&mut Browser>,
            prompt_id: u64,
            _result: PermissionRequestResult,
        ) {
            let req_id = format!("cef-{prompt_id}");
            if let Ok(mut map) = pending_perms_map().lock() {
                map.remove(&req_id);
            }
        }
    }
}

wrap_dialog_handler! {
    struct SentryDialogHandler {
        tab_id: String,
        policy: Arc<RwLock<RuntimeFilterPolicy>>,
        source_url: Arc<Mutex<String>>,
        proxy: EventLoopProxy<UserEvent>,
    }

    impl DialogHandler {
        fn on_file_dialog(
            &self,
            _browser: Option<&mut Browser>,
            mode: FileDialogMode,
            _title: Option<&CefString>,
            _default_file_path: Option<&CefString>,
            _accept_filters: Option<&mut CefStringList>,
            _accept_extensions: Option<&mut CefStringList>,
            _accept_descriptions: Option<&mut CefStringList>,
            callback: Option<&mut FileDialogCallback>,
        ) -> ::std::os::raw::c_int {
            if mode == FileDialogMode::OPEN_FOLDER {
                let pii_guard = self.policy.read().map(|p| p.pii_leak_guard).unwrap_or(true);
                if pii_guard {
                    let src = self.source_url.lock().map(|g| g.clone()).unwrap_or_default();
                    let caps = [PermissionCapability::FileSystem];
                    let eval_res = self
                        .policy
                        .read()
                        .map(|p| permissions::evaluate_request(&p.site_permissions, &src, &caps))
                        .unwrap_or_else(|_| (src.clone(), PermissionEvaluation::Prompt));
                    if !matches!(eval_res.1, PermissionEvaluation::Allow) {
                        if let Some(cb) = callback {
                            cb.cancel();
                        }
                        if matches!(eval_res.1, PermissionEvaluation::Prompt) {
                            let req_id = format!(
                                "folder-{}",
                                NEXT_PERM_ID.fetch_add(1, Ordering::Relaxed)
                            );
                            let _ = self.proxy.send_event(UserEvent::PermissionPromptRequested(
                                PermissionPromptItem {
                                    request_id: req_id,
                                    tab_id: self.tab_id.clone(),
                                    origin: eval_res.0,
                                    capabilities: vec![PermissionCapabilityInfo::from(
                                        &PermissionCapability::FileSystem,
                                    )],
                                    overall_risk: "This website requested access to an entire local folder (which could expose personal photos or documents). Allow folder selection before retrying.".to_string(),
                                },
                            ));
                        }
                        return 1;
                    }
                }
            }
            0
        }
    }
}

wrap_jsdialog_handler! {
    struct SentryJsdialogHandler {
        tab_id: String,
        policy: Arc<RwLock<RuntimeFilterPolicy>>,
        proxy: EventLoopProxy<UserEvent>,
    }

    impl JsdialogHandler {
        fn on_jsdialog(
            &self,
            _browser: Option<&mut Browser>,
            origin_url: Option<&CefString>,
            dialog_type: JsdialogType,
            message_text: Option<&CefString>,
            _default_prompt_text: Option<&CefString>,
            callback: Option<&mut JsdialogCallback>,
            _suppress_message: Option<&mut ::std::os::raw::c_int>,
        ) -> ::std::os::raw::c_int {
            let msg = message_text.map(|s| s.to_string()).unwrap_or_default();
            let token = self
                .policy
                .read()
                .map(|p| p.pii_guard_token.clone())
                .unwrap_or_default();
            let expected_prefix = if token.is_empty() {
                String::new()
            } else {
                format!("[DOOM-GUARD:{token}] ")
            };
            if dialog_type == JsdialogType::CONFIRM
                && !expected_prefix.is_empty()
                && let Some(clean_msg) = msg.strip_prefix(&expected_prefix)
                && (clean_msg.starts_with("DOOM DATA LEAK GUARD:")
                    || clean_msg.starts_with("DOOM CROSS-ORIGIN DATA GUARD:")
                    || clean_msg.starts_with("DOOM FETCH DATA GUARD:"))
                && let Some(cb) = callback
            {
                let req_id = format!("js-{}", NEXT_PERM_ID.fetch_add(1, Ordering::Relaxed));
                if let Ok(mut map) = pending_perms_map().lock() {
                    map.insert(
                        req_id.clone(),
                        (self.tab_id.clone(), PendingCefCallback::JsConfirm(SendWrap(cb.clone()))),
                    );
                }
                let origin = origin_url
                    .map(|s| s.to_string())
                    .and_then(|o| permissions::canonical_origin(&o).map(|p| p.0))
                    .unwrap_or_else(|| "Current site".to_string());
                let label = if clean_msg.starts_with("DOOM CROSS-ORIGIN") {
                    "Cross-Origin Personal Data / File Transfer".to_string()
                } else {
                    "Unencrypted HTTP Personal Data Submission".to_string()
                };
                let _ = self.proxy.send_event(UserEvent::PermissionPromptRequested(
                    PermissionPromptItem {
                        request_id: req_id,
                        tab_id: self.tab_id.clone(),
                        origin,
                        capabilities: vec![PermissionCapabilityInfo {
                            key: "pii_submit".to_string(),
                            label,
                            risk: clean_msg.to_string(),
                        }],
                        overall_risk: "Submitting passwords, addresses, emails, or personal photos over plaintext HTTP or to an unverified cross-origin host puts your identity at risk.".to_string(),
                    },
                ));
                return 1;
            }
            0
        }

        fn on_before_unload_dialog(
            &self,
            _browser: Option<&mut Browser>,
            _message_text: Option<&CefString>,
            _is_reload: ::std::os::raw::c_int,
            callback: Option<&mut JsdialogCallback>,
        ) -> ::std::os::raw::c_int {
            // Never stall application shutdown behind a website beforeunload confirm prompt
            if CEF_SHUTTING_DOWN.load(Ordering::Acquire) {
                if let Some(cb) = callback {
                    cb.cont(1, None);
                }
                return 1;
            }
            0
        }
    }
}

#[derive(Clone)]
struct TabClientHandlers {
    life_span: LifeSpanHandler,
    display: DisplayHandler,
    load: LoadHandler,
    focus: FocusHandler,
    download: DownloadHandler,
    request: RequestHandler,
    keyboard: KeyboardHandler,
    permission: PermissionHandler,
    dialog: DialogHandler,
    jsdialog: JsdialogHandler,
    find: FindHandler,
    context_menu: ContextMenuHandler,
}

wrap_client! {
    struct SentryTabClient {
        handlers: TabClientHandlers,
    }

    impl Client {
        fn life_span_handler(&self) -> Option<LifeSpanHandler> {
            Some(self.handlers.life_span.clone())
        }

        fn display_handler(&self) -> Option<DisplayHandler> {
            Some(self.handlers.display.clone())
        }

        fn load_handler(&self) -> Option<LoadHandler> {
            Some(self.handlers.load.clone())
        }

        fn focus_handler(&self) -> Option<FocusHandler> {
            Some(self.handlers.focus.clone())
        }

        fn download_handler(&self) -> Option<DownloadHandler> {
            Some(self.handlers.download.clone())
        }

        fn request_handler(&self) -> Option<RequestHandler> {
            Some(self.handlers.request.clone())
        }

        fn keyboard_handler(&self) -> Option<KeyboardHandler> {
            Some(self.handlers.keyboard.clone())
        }

        fn permission_handler(&self) -> Option<PermissionHandler> {
            Some(self.handlers.permission.clone())
        }

        fn dialog_handler(&self) -> Option<DialogHandler> {
            Some(self.handlers.dialog.clone())
        }

        fn jsdialog_handler(&self) -> Option<JsdialogHandler> {
            Some(self.handlers.jsdialog.clone())
        }

        fn find_handler(&self) -> Option<FindHandler> {
            Some(self.handlers.find.clone())
        }

        fn context_menu_handler(&self) -> Option<ContextMenuHandler> {
            Some(self.handlers.context_menu.clone())
        }
    }
}

pub fn create_ephemeral_request_context() -> Option<RequestContext> {
    // Empty cache_path creates an isolated RAM-only incognito RequestContext in CEF
    let settings = RequestContextSettings {
        persist_session_cookies: 0,
        ..Default::default()
    };
    request_context_create_context(Some(&settings), None)
}

#[allow(clippy::too_many_arguments)]
pub fn create_tab_browser(
    tab_id: &str,
    parent_hwnd: isize,
    initial_url: &str,
    phys_x: i32,
    phys_y: i32,
    phys_w: i32,
    phys_h: i32,
    background_color: u32,
    init_script: &str,
    ephemeral_ctx: Option<RequestContext>,
    adblocker: Arc<SentryAdblocker>,
    policy: Arc<RwLock<RuntimeFilterPolicy>>,
    proxy: EventLoopProxy<UserEvent>,
) -> Result<CefBrowserHandle, String> {
    let handle = CefBrowserHandle::new();
    let source_url = Arc::new(Mutex::new(initial_url.to_string()));

    let cookie_filter = SentryCookieFilter::new(
        tab_id.to_string(),
        Arc::clone(&adblocker),
        Arc::clone(&policy),
    );
    let pending_redirects = Arc::new(Mutex::new(HashMap::new()));
    let res_req_handler = SentryResourceRequestHandler::new(
        tab_id.to_string(),
        Arc::clone(&adblocker),
        Arc::clone(&policy),
        Arc::clone(&source_url),
        cookie_filter,
        pending_redirects,
    );
    let req_handler = SentryTabRequestHandler::new(
        tab_id.to_string(),
        proxy.clone(),
        Arc::clone(&source_url),
        res_req_handler,
    );
    let life_span = SentryTabLifeSpanHandler::new(
        tab_id.to_string(),
        handle.clone(),
        proxy.clone(),
        Arc::clone(&policy),
    );
    let display = SentryTabDisplayHandler::new(
        tab_id.to_string(),
        proxy.clone(),
        Arc::clone(&source_url),
        Arc::clone(&policy),
    );
    let load = SentryTabLoadHandler::new(tab_id.to_string(), proxy.clone());
    let focus = SentryTabFocusHandler::new(tab_id.to_string(), proxy.clone());
    let download = SentryTabDownloadHandler::new(tab_id.to_string(), proxy.clone());
    let keyboard = SentryKeyboardHandler::new(proxy.clone());
    let permission = SentryPermissionHandler::new(
        tab_id.to_string(),
        Arc::clone(&policy),
        proxy.clone(),
    );
    let dialog = SentryDialogHandler::new(
        tab_id.to_string(),
        Arc::clone(&policy),
        source_url,
        proxy.clone(),
    );
    let jsdialog = SentryJsdialogHandler::new(tab_id.to_string(), policy, proxy.clone());
    let find = SentryFindHandler::new(tab_id.to_string(), proxy.clone());
    let context_menu = SentryContextMenuHandler::new(tab_id.to_string(), proxy);

    let mut client = SentryTabClient::new(TabClientHandlers {
        life_span,
        display,
        load,
        focus,
        download,
        request: req_handler,
        keyboard,
        permission,
        dialog,
        jsdialog,
        find,
        context_menu,
    });

    let win_info = WindowInfo {
        runtime_style: RuntimeStyle::ALLOY,
        ..Default::default()
    }
    .set_as_child(
        cef::sys::HWND(parent_hwnd as _),
        &CefRect {
            x: phys_x,
            y: phys_y,
            width: phys_w.max(120),
            height: phys_h.max(120),
        },
    );

    let settings = BrowserSettings {
        background_color,
        ..Default::default()
    };

    let extra = dictionary_value_create().ok_or("Failed to create tab extra_info")?;
    let _ = extra.set_bool(Some(&CefString::from("is_shell")), 0);
    let _ = extra.set_string(
        Some(&CefString::from("init_script")),
        Some(&CefString::from(init_script)),
    );
    let mut extra_opt = extra;
    let mut ctx_opt = ephemeral_ctx;

    if browser_host_create_browser(
        Some(&win_info),
        Some(&mut client),
        Some(&CefString::from(initial_url)),
        Some(&settings),
        Some(&mut extra_opt),
        ctx_opt.as_mut(),
    ) == 0
    {
        return Err("Failed to launch CEF tab browser".into());
    }

    Ok(handle)
}
