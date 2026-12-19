use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum TabLayoutMode {
    #[default]
    Arc,
    Compact,
    Separate,
    Vertical,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PinnedBookmark {
    pub id: String,
    pub title: String,
    pub url: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ArcFolder {
    pub id: String,
    pub name: String,
    pub expanded: bool,
    pub items: Vec<PinnedBookmark>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ArcSpace {
    pub id: String,
    pub name: String,
    pub icon: String,
    pub theme_preset: String,
    pub accent_hex: String,
    pub pins: Vec<PinnedBookmark>,
    pub folders: Vec<ArcFolder>,
}

pub fn default_arc_spaces() -> Vec<ArcSpace> {
    vec![ArcSpace {
        id: "personal".to_string(),
        name: "Doom".to_string(),
        icon: "home".to_string(),
        theme_preset: "pure".to_string(),
        accent_hex: "#3B82F6".to_string(),
        pins: Vec::new(),
        folders: Vec::new(),
    }]
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SearchEngine {
    #[default]
    Google,
    DuckDuckGo,
    Bing,
    Brave,
    Startpage,
    Perplexity,
    Kagi,
}

impl SearchEngine {
    pub fn search_url(&self, query: &str) -> String {
        let encoded: String = url::form_urlencoded::byte_serialize(query.as_bytes()).collect();
        match self {
            Self::Google => format!("https://www.google.com/search?q={encoded}"),
            Self::DuckDuckGo => format!("https://duckduckgo.com/?q={encoded}"),
            Self::Bing => format!("https://www.bing.com/search?q={encoded}"),
            Self::Brave => format!("https://search.brave.com/search?q={encoded}"),
            Self::Startpage => format!("https://www.startpage.com/do/search?query={encoded}"),
            Self::Perplexity => format!("https://www.perplexity.ai/search?q={encoded}"),
            Self::Kagi => format!("https://kagi.com/search?q={encoded}"),
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::Google => "Google",
            Self::DuckDuckGo => "DuckDuckGo",
            Self::Bing => "Bing",
            Self::Brave => "Brave Search",
            Self::Startpage => "Startpage",
            Self::Perplexity => "Perplexity",
            Self::Kagi => "Kagi",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct FavoriteSite {
    pub title: String,
    pub url: String,
    pub monogram: String,
    pub accent: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SentryConfig {
    pub config_version: u32,
    pub layout_mode: TabLayoutMode,
    pub sidebar_open: bool,
    pub sidebar_width: u32,
    pub theme_mode: String,
    pub adaptive_tab_tinting: bool,
    pub wallpaper_id: String,
    pub search_engine: SearchEngine,
    pub adblock_enabled: bool,
    pub cookie_banner_blocking: bool,
    pub anti_adblock_bypass: bool,
    pub fingerprint_protection: bool,
    pub webrtc_leak_protection: bool,
    pub https_first: bool,
    pub strip_tracking_params: bool,
    pub zero_history_mode: bool,
    pub scrub_cache_on_exit: bool,
    pub youtube_hide_shorts: bool,
    pub zero_telemetry_cookies: bool,
    pub parallel_download_streams: usize,
    pub download_dir: String,
    pub favorites: Vec<FavoriteSite>,
    pub active_space_id: String,
    pub spaces: Vec<ArcSpace>,
    #[serde(default = "default_true")]
    pub strict_anti_ip_mode: bool,
    #[serde(default)]
    pub proxy_url: String,
    #[serde(default = "default_true")]
    pub quarantine_risky_downloads: bool,
    #[serde(default = "default_true")]
    pub pii_leak_guard: bool,
    #[serde(default = "default_true")]
    pub memory_saver: bool,
    #[serde(default = "default_memory_saver_minutes")]
    pub memory_saver_minutes: u64,
    #[serde(default = "default_true")]
    pub confirm_close_multiple_tabs: bool,
    #[serde(default = "default_startup_behavior")]
    pub startup_behavior: String,
    #[serde(default)]
    pub shield_disabled_hosts: Vec<String>,
    #[serde(default)]
    pub site_permissions: std::collections::HashMap<String, std::collections::HashMap<String, String>>,
}

fn default_true() -> bool {
    true
}

fn default_memory_saver_minutes() -> u64 {
    10
}

fn default_startup_behavior() -> String {
    "restore_prompt".to_string()
}

impl Default for SentryConfig {
    fn default() -> Self {
        let dl_dir = dirs::download_dir()
            .unwrap_or_else(|| dirs::home_dir().unwrap_or_else(|| PathBuf::from(".")).join("Downloads"));

        Self {
            config_version: 5,
            layout_mode: TabLayoutMode::Arc,
            sidebar_open: true,
            sidebar_width: 260,
            theme_mode: "dark".to_string(),
            adaptive_tab_tinting: true,
            wallpaper_id: "pure".to_string(),
            search_engine: SearchEngine::Google,
            adblock_enabled: true,
            cookie_banner_blocking: true,
            anti_adblock_bypass: true,
            fingerprint_protection: true,
            webrtc_leak_protection: true,
            https_first: true,
            strip_tracking_params: true,
            zero_history_mode: false,
            scrub_cache_on_exit: false,
            youtube_hide_shorts: true,
            zero_telemetry_cookies: true,
            parallel_download_streams: 12,
            download_dir: dl_dir.to_string_lossy().to_string(),
            favorites: Vec::new(),
            active_space_id: "personal".to_string(),
            spaces: default_arc_spaces(),
            strict_anti_ip_mode: true,
            proxy_url: String::new(),
            quarantine_risky_downloads: true,
            pii_leak_guard: true,
            memory_saver: true,
            memory_saver_minutes: 10,
            confirm_close_multiple_tabs: true,
            startup_behavior: "restore_prompt".to_string(),
            shield_disabled_hosts: Vec::new(),
            site_permissions: std::collections::HashMap::new(),
        }
    }
}

pub fn legacy_sentry_data_root() -> PathBuf {
    let base = dirs::data_local_dir().unwrap_or_else(|| PathBuf::from("."));
    base.join("SentryBrowser")
}

pub fn app_data_root() -> PathBuf {
    let base = dirs::data_local_dir().unwrap_or_else(|| PathBuf::from("."));
    base.join("DoomBrowser")
}

fn migrate_legacy_sentry_data() {
    let doom_root = app_data_root();
    let sentry_root = legacy_sentry_data_root();
    if !sentry_root.exists() {
        return;
    }
    let _ = fs::create_dir_all(&doom_root);
    for file in ["config.json", "session.json", "sentry_vault.db", "vault_seal.bin"] {
        let src = sentry_root.join(file);
        let dst = doom_root.join(file);
        if src.exists() && !dst.exists() {
            let _ = fs::copy(&src, &dst);
        }
    }
    let src_filters = sentry_root.join("filters");
    let dst_filters = doom_root.join("filters");
    if src_filters.exists() && !dst_filters.exists() {
        let _ = fs::create_dir_all(&dst_filters);
        if let Ok(entries) = fs::read_dir(&src_filters) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_file()
                    && let Some(name) = path.file_name()
                {
                    let _ = fs::copy(&path, dst_filters.join(name));
                }
            }
        }
    }
}

pub fn wallpapers_dir() -> PathBuf {
    app_data_root().join("wallpapers")
}

pub fn favicons_dir() -> PathBuf {
    app_data_root().join("favicons")
}

pub fn filters_dir() -> PathBuf {
    app_data_root().join("filters")
}

pub fn webview_profile_dir(ephemeral: bool) -> PathBuf {
    if ephemeral {
        app_data_root().join("profiles").join("ephemeral_tmp")
    } else {
        app_data_root().join("profiles").join("default")
    }
}

impl SentryConfig {
    pub fn config_path() -> PathBuf {
        app_data_root().join("config.json")
    }

    pub fn load() -> Self {
        migrate_legacy_sentry_data();
        let path = Self::config_path();
        if let Ok(raw) = fs::read_to_string(&path)
            && let Ok(mut parsed) = serde_json::from_str::<Self>(&raw)
        {
            if parsed.config_version < 3 {
                parsed.config_version = 3;
                parsed.search_engine = SearchEngine::Google;
                parsed.layout_mode = TabLayoutMode::Separate;
                parsed.favorites.clear();
                let _ = parsed.save();
            }
            if parsed.config_version < 4 {
                parsed.config_version = 4;
                if parsed.wallpaper_id == "sequoia" {
                    parsed.wallpaper_id = "pure".to_string();
                }
                let _ = parsed.save();
            }
            if parsed.config_version < 5 {
                parsed.config_version = 5;
                parsed.layout_mode = TabLayoutMode::Arc;
                parsed.sidebar_open = true;
                parsed.sidebar_width = 260;
                if parsed.spaces.is_empty() {
                    parsed.spaces = default_arc_spaces();
                }
                if parsed.active_space_id.is_empty()
                    || !parsed.spaces.iter().any(|s| s.id == parsed.active_space_id)
                {
                    parsed.active_space_id = parsed
                        .spaces
                        .first()
                        .map(|s| s.id.clone())
                        .unwrap_or_else(|| "personal".to_string());
                }
                let _ = parsed.save();
            }
            if parsed.config_version < 6 {
                parsed.config_version = 6;
                // Remove separate Work and Dev Spaces; keep a clean single workspace
                parsed.spaces.retain(|s| s.id != "work" && s.id != "research");
                if parsed.spaces.is_empty() {
                    parsed.spaces = default_arc_spaces();
                } else {
                    parsed.spaces.truncate(1);
                    parsed.spaces[0].name = "Doom".to_string();
                    parsed.spaces[0].theme_preset = "pure".to_string();
                }
                parsed.active_space_id = parsed.spaces[0].id.clone();
                if !matches!(parsed.theme_mode.as_str(), "dark" | "light" | "darkmagic") {
                    parsed.theme_mode = "dark".to_string();
                }
                if !parsed.wallpaper_id.starts_with("custom:") {
                    parsed.wallpaper_id = "pure".to_string();
                }
                let _ = parsed.save();
            }
            if parsed.spaces.is_empty() {
                parsed.spaces = default_arc_spaces();
            } else if parsed.spaces.len() > 1 {
                parsed.spaces.truncate(1);
            }
            if !parsed.spaces.iter().any(|s| s.id == parsed.active_space_id) {
                parsed.active_space_id = parsed.spaces[0].id.clone();
            }
            if !matches!(parsed.theme_mode.as_str(), "dark" | "light" | "darkmagic") {
                parsed.theme_mode = "dark".to_string();
            }
            parsed.sidebar_width = parsed.sidebar_width.clamp(220, 340);
            parsed.parallel_download_streams = parsed.parallel_download_streams.clamp(1, 16);
            parsed.memory_saver_minutes = parsed.memory_saver_minutes.clamp(1, 120);
            if !matches!(
                parsed.startup_behavior.as_str(),
                "restore_prompt" | "continue" | "fresh"
            ) {
                parsed.startup_behavior = "restore_prompt".to_string();
            }
            return parsed;
        }
        let cfg = Self::default();
        let _ = cfg.save();
        cfg
    }

    pub fn save(&self) -> std::io::Result<()> {
        let path = Self::config_path();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::create_dir_all(wallpapers_dir())?;
        fs::create_dir_all(favicons_dir())?;
        fs::create_dir_all(filters_dir())?;
        let tmp_path = path.with_extension("json.tmp");
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        fs::write(&tmp_path, json)?;
        fs::rename(&tmp_path, &path)?;
        Ok(())
    }

    pub fn resolved_download_dir(&self) -> PathBuf {
        let p = Path::new(&self.download_dir);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            dirs::download_dir().unwrap_or_else(|| app_data_root().join("Downloads"))
        }
    }
}
