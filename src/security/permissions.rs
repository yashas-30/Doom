use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use url::Url;

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PermissionCapability {
    Geolocation,
    Microphone,
    Camera,
    ScreenCapture,
    Clipboard,
    Usb,
    Hid,
    Serial,
    Bluetooth,
    Midi,
    Notifications,
    LocalNetwork,
    Sensors,
    FileSystem,
    KeyboardPointerLock,
    MultipleDownloads,
    WindowManagement,
    LocalFonts,
    IdleDetection,
    StorageAccess,
    Other(u32),
}

impl PermissionCapability {
    pub fn key(&self) -> String {
        match self {
            Self::Geolocation => "geolocation".to_string(),
            Self::Microphone => "microphone".to_string(),
            Self::Camera => "camera".to_string(),
            Self::ScreenCapture => "screen_capture".to_string(),
            Self::Clipboard => "clipboard".to_string(),
            Self::Usb => "usb".to_string(),
            Self::Hid => "hid".to_string(),
            Self::Serial => "serial".to_string(),
            Self::Bluetooth => "bluetooth".to_string(),
            Self::Midi => "midi".to_string(),
            Self::Notifications => "notifications".to_string(),
            Self::LocalNetwork => "local_network".to_string(),
            Self::Sensors => "sensors".to_string(),
            Self::FileSystem => "file_system".to_string(),
            Self::KeyboardPointerLock => "pointer_keyboard_lock".to_string(),
            Self::MultipleDownloads => "multiple_downloads".to_string(),
            Self::WindowManagement => "window_management".to_string(),
            Self::LocalFonts => "local_fonts".to_string(),
            Self::IdleDetection => "idle_detection".to_string(),
            Self::StorageAccess => "storage_access".to_string(),
            Self::Other(bits) => format!("device_bitmask_{bits}"),
        }
    }

    pub fn from_key(key: &str) -> Option<Self> {
        match key {
            "geolocation" => Some(Self::Geolocation),
            "microphone" => Some(Self::Microphone),
            "camera" => Some(Self::Camera),
            "screen_capture" => Some(Self::ScreenCapture),
            "clipboard" => Some(Self::Clipboard),
            "usb" => Some(Self::Usb),
            "hid" => Some(Self::Hid),
            "serial" => Some(Self::Serial),
            "bluetooth" => Some(Self::Bluetooth),
            "midi" => Some(Self::Midi),
            "notifications" => Some(Self::Notifications),
            "local_network" => Some(Self::LocalNetwork),
            "sensors" => Some(Self::Sensors),
            "file_system" => Some(Self::FileSystem),
            "pointer_keyboard_lock" => Some(Self::KeyboardPointerLock),
            "multiple_downloads" => Some(Self::MultipleDownloads),
            "window_management" => Some(Self::WindowManagement),
            "local_fonts" => Some(Self::LocalFonts),
            "idle_detection" => Some(Self::IdleDetection),
            "storage_access" => Some(Self::StorageAccess),
            other if other.starts_with("device_bitmask_") => other
                .trim_start_matches("device_bitmask_")
                .parse::<u32>()
                .ok()
                .map(Self::Other),
            _ => None,
        }
    }

    pub fn label(&self) -> String {
        match self {
            Self::Geolocation => "Location (GPS / Wi-Fi)".to_string(),
            Self::Microphone => "Microphone (Audio Capture)".to_string(),
            Self::Camera => "Camera (Video Capture)".to_string(),
            Self::ScreenCapture => "Screen & Desktop Capture".to_string(),
            Self::Clipboard => "Clipboard Read / Write".to_string(),
            Self::Usb => "USB Device Control".to_string(),
            Self::Hid => "HID / Peripheral Device Control".to_string(),
            Self::Serial => "Serial / COM Port Control".to_string(),
            Self::Bluetooth => "Bluetooth Device Access".to_string(),
            Self::Midi => "MIDI Hardware Access".to_string(),
            Self::Notifications => "Desktop Notifications".to_string(),
            Self::LocalNetwork => "Local / LAN Device Access".to_string(),
            Self::Sensors => "Motion / Hardware Sensors".to_string(),
            Self::FileSystem => "Local File System Access".to_string(),
            Self::KeyboardPointerLock => "Pointer / Keyboard Lock".to_string(),
            Self::MultipleDownloads => "Automatic Multiple Downloads".to_string(),
            Self::WindowManagement => "Multi-Screen Window Placement".to_string(),
            Self::LocalFonts => "Installed System Fonts".to_string(),
            Self::IdleDetection => "User Idle / Presence Detection".to_string(),
            Self::StorageAccess => "Cross-Site Cookie / Storage Access".to_string(),
            Self::Other(bits) => format!("Device Capability ({bits:#x})"),
        }
    }

    pub fn risk_summary(&self) -> &'static str {
        match self {
            Self::Geolocation => {
                "Reveals your physical coordinates, street area, and ISP/Wi-Fi neighborhood."
            }
            Self::Microphone => "Allows live audio recording from your microphone.",
            Self::Camera => "Allows live video capture from your webcam.",
            Self::ScreenCapture => "Allows capturing your display, windows, or personal desktop.",
            Self::Clipboard => "Allows reading copied passwords, tokens, addresses, or photos.",
            Self::Usb | Self::Hid | Self::Serial | Self::Bluetooth | Self::Midi => {
                "Grants direct low-level control over connected physical hardware devices."
            }
            Self::LocalNetwork => {
                "Lets the site probe routers, printers, NAS, or services on your private LAN."
            }
            Self::FileSystem => "Allows reading or writing local files and folders on your PC.",
            Self::MultipleDownloads => {
                "Allows the site to queue multiple file downloads automatically."
            }
            Self::KeyboardPointerLock => {
                "Captures raw keyboard input or locks the mouse cursor inside the page."
            }
            Self::LocalFonts | Self::Sensors | Self::IdleDetection => {
                "Can fingerprint your hardware or monitor physical device activity."
            }
            Self::StorageAccess => "Allows embedded third-party trackers to read cookies.",
            Self::Notifications | Self::WindowManagement | Self::Other(_) => {
                "Requests extra browser or OS-level capabilities beyond page rendering."
            }
        }
    }

    pub fn requires_secure_context(&self) -> bool {
        !matches!(self, Self::Notifications)
    }

    pub fn is_hardware_control(&self) -> bool {
        matches!(self, Self::Usb | Self::Hid | Self::Serial | Self::Bluetooth)
    }

    pub fn cef_media_mask(&self) -> u32 {
        use cef::sys::cef_media_access_permission_types_t as m;
        match self {
            Self::Microphone => m::CEF_MEDIA_PERMISSION_DEVICE_AUDIO_CAPTURE as u32,
            Self::Camera => m::CEF_MEDIA_PERMISSION_DEVICE_VIDEO_CAPTURE as u32,
            Self::ScreenCapture => {
                (m::CEF_MEDIA_PERMISSION_DESKTOP_AUDIO_CAPTURE as u32)
                    | (m::CEF_MEDIA_PERMISSION_DESKTOP_VIDEO_CAPTURE as u32)
            }
            _ => 0,
        }
    }

    pub fn from_cef_media_mask(mask: u32) -> Vec<Self> {
        use cef::sys::cef_media_access_permission_types_t as m;
        let mut caps = Vec::new();
        if (mask & (m::CEF_MEDIA_PERMISSION_DEVICE_AUDIO_CAPTURE as u32)) != 0 {
            caps.push(Self::Microphone);
        }
        if (mask & (m::CEF_MEDIA_PERMISSION_DEVICE_VIDEO_CAPTURE as u32)) != 0 {
            caps.push(Self::Camera);
        }
        if (mask
            & ((m::CEF_MEDIA_PERMISSION_DESKTOP_AUDIO_CAPTURE as u32)
                | (m::CEF_MEDIA_PERMISSION_DESKTOP_VIDEO_CAPTURE as u32)))
            != 0
        {
            caps.push(Self::ScreenCapture);
        }
        caps
    }

    pub fn from_cef_permission_mask(mask: u32) -> Vec<Self> {
        use cef::sys::cef_permission_request_types_t as p;
        let checks: &[(u32, Self)] = &[
            (p::CEF_PERMISSION_TYPE_GEOLOCATION as u32, Self::Geolocation),
            (p::CEF_PERMISSION_TYPE_MIC_STREAM as u32, Self::Microphone),
            (p::CEF_PERMISSION_TYPE_CAMERA_STREAM as u32, Self::Camera),
            (
                p::CEF_PERMISSION_TYPE_CAMERA_PAN_TILT_ZOOM as u32,
                Self::Camera,
            ),
            (p::CEF_PERMISSION_TYPE_CLIPBOARD as u32, Self::Clipboard),
            (p::CEF_PERMISSION_TYPE_MIDI_SYSEX as u32, Self::Midi),
            (
                p::CEF_PERMISSION_TYPE_NOTIFICATIONS as u32,
                Self::Notifications,
            ),
            (
                p::CEF_PERMISSION_TYPE_LOCAL_NETWORK as u32,
                Self::LocalNetwork,
            ),
            (
                p::CEF_PERMISSION_TYPE_LOOPBACK_NETWORK as u32,
                Self::LocalNetwork,
            ),
            (
                p::CEF_PERMISSION_TYPE_FILE_SYSTEM_ACCESS as u32,
                Self::FileSystem,
            ),
            (p::CEF_PERMISSION_TYPE_SENSORS as u32, Self::Sensors),
            (
                p::CEF_PERMISSION_TYPE_KEYBOARD_LOCK as u32,
                Self::KeyboardPointerLock,
            ),
            (
                p::CEF_PERMISSION_TYPE_POINTER_LOCK as u32,
                Self::KeyboardPointerLock,
            ),
            (
                p::CEF_PERMISSION_TYPE_IDLE_DETECTION as u32,
                Self::IdleDetection,
            ),
            (
                p::CEF_PERMISSION_TYPE_MULTIPLE_DOWNLOADS as u32,
                Self::MultipleDownloads,
            ),
            (
                p::CEF_PERMISSION_TYPE_WINDOW_MANAGEMENT as u32,
                Self::WindowManagement,
            ),
            (p::CEF_PERMISSION_TYPE_LOCAL_FONTS as u32, Self::LocalFonts),
            (
                p::CEF_PERMISSION_TYPE_STORAGE_ACCESS as u32,
                Self::StorageAccess,
            ),
            (
                p::CEF_PERMISSION_TYPE_TOP_LEVEL_STORAGE_ACCESS as u32,
                Self::StorageAccess,
            ),
        ];

        let mut caps = Vec::new();
        for (flag, cap) in checks {
            if (mask & *flag) != 0 && !caps.contains(cap) {
                caps.push(cap.clone());
            }
        }
        if caps.is_empty() && mask != 0 {
            caps.push(Self::Other(mask));
        }
        caps
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PermissionDecision {
    Accept,
    Cancel,
    Block,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PermissionEvaluation {
    Allow,
    Deny { reason: String },
    Prompt,
}

#[derive(Debug, Clone, Serialize)]
pub struct PermissionPromptItem {
    pub request_id: String,
    pub tab_id: String,
    pub origin: String,
    pub capabilities: Vec<PermissionCapabilityInfo>,
    pub overall_risk: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PermissionCapabilityInfo {
    pub key: String,
    pub label: String,
    pub risk: String,
}

impl From<&PermissionCapability> for PermissionCapabilityInfo {
    fn from(cap: &PermissionCapability) -> Self {
        Self {
            key: cap.key(),
            label: cap.label(),
            risk: cap.risk_summary().to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct StoredOriginPermission {
    pub origin: String,
    pub capability: String,
    pub label: String,
    pub state: String, // "allow" | "block"
}

pub fn canonical_origin(raw: &str) -> Option<(String, bool)> {
    let trimmed = raw.trim();
    let parsed = Url::parse(trimmed).ok()?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme != "https" && scheme != "http" {
        return None;
    }
    let host = parsed.host_str()?.to_ascii_lowercase();
    let is_loopback = host == "localhost"
        || host
            .trim_matches(|c| c == '[' || c == ']')
            .parse::<IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false);
    let secure = scheme == "https" || is_loopback;

    let origin = match parsed.port() {
        Some(port) => format!("{scheme}://{host}:{port}"),
        None => format!("{scheme}://{host}"),
    };
    Some((origin, secure))
}

pub fn evaluate_request(
    store: &HashMap<String, HashMap<String, String>>,
    raw_origin: &str,
    capabilities: &[PermissionCapability],
) -> (String, PermissionEvaluation) {
    evaluate_request_with_policy(store, raw_origin, capabilities, false)
}

pub fn evaluate_request_with_policy(
    store: &HashMap<String, HashMap<String, String>>,
    raw_origin: &str,
    capabilities: &[PermissionCapability],
    strict_anti_ip_mode: bool,
) -> (String, PermissionEvaluation) {
    let Some((origin, is_secure)) = canonical_origin(raw_origin) else {
        return (
            raw_origin.to_string(),
            PermissionEvaluation::Deny {
                reason: "Unsupported or untrusted origin scheme".to_string(),
            },
        );
    };

    if capabilities.is_empty() {
        return (
            origin,
            PermissionEvaluation::Deny {
                reason: "Empty capability request".to_string(),
            },
        );
    }

    if strict_anti_ip_mode
        && capabilities
            .iter()
            .any(PermissionCapability::is_hardware_control)
    {
        return (
            origin,
            PermissionEvaluation::Deny {
                reason: "USB, HID, Serial, and Bluetooth hardware access is locked when Strict Anti-IP Mode is enabled".to_string(),
            },
        );
    }

    if !is_secure && capabilities.iter().any(PermissionCapability::requires_secure_context) {
        return (
            origin,
            PermissionEvaluation::Deny {
                reason: "Hardware, location, and device access require HTTPS encryption".to_string(),
            },
        );
    }

    let origin_rules = store.get(&origin);
    let mut all_allowed = true;

    for cap in capabilities {
        let key = cap.key();
        match origin_rules.and_then(|m| m.get(&key)).map(String::as_str) {
            Some("block") => {
                return (
                    origin,
                    PermissionEvaluation::Deny {
                        reason: format!("Blocked {} by site rule", cap.label()),
                    },
                );
            }
            Some("allow") => {}
            _ => {
                all_allowed = false;
            }
        }
    }

    if all_allowed {
        (origin, PermissionEvaluation::Allow)
    } else {
        (origin, PermissionEvaluation::Prompt)
    }
}

/// Applies the user's explicit Block / Cancel / Accept choice strictly for the exact
/// `(origin, requested capability)` pair(s). Never grants wildcard or sibling access.
pub fn apply_decision(
    store: &mut HashMap<String, HashMap<String, String>>,
    raw_origin: &str,
    capabilities: &[PermissionCapability],
    decision: PermissionDecision,
) {
    let Some((origin, is_secure)) = canonical_origin(raw_origin) else {
        return;
    };

    match decision {
        PermissionDecision::Cancel => {
            // Dismisses once without persisting either allow or block.
        }
        PermissionDecision::Block => {
            let entry = store.entry(origin).or_default();
            for cap in capabilities {
                entry.insert(cap.key(), "block".to_string());
            }
        }
        PermissionDecision::Accept => {
            if !is_secure && capabilities.iter().any(PermissionCapability::requires_secure_context) {
                return;
            }
            let entry = store.entry(origin).or_default();
            for cap in capabilities {
                entry.insert(cap.key(), "allow".to_string());
            }
        }
    }
}

pub fn list_stored_permissions(
    store: &HashMap<String, HashMap<String, String>>,
) -> Vec<StoredOriginPermission> {
    let mut out = Vec::new();
    for (origin, caps) in store {
        for (cap_key, state) in caps {
            let label = PermissionCapability::from_key(cap_key)
                .map(|c| c.label())
                .unwrap_or_else(|| cap_key.clone());
            out.push(StoredOriginPermission {
                origin: origin.clone(),
                capability: cap_key.clone(),
                label,
                state: state.clone(),
            });
        }
    }
    out.sort_by(|a, b| a.origin.cmp(&b.origin).then(a.capability.cmp(&b.capability)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accept_grants_only_exact_capability_and_exact_origin() {
        let mut store = HashMap::new();
        let origin = "https://meet.example.com/room/123";

        let (_, ev) = evaluate_request(&store, origin, &[PermissionCapability::Camera]);
        assert_eq!(ev, PermissionEvaluation::Prompt);

        apply_decision(
            &mut store,
            origin,
            &[PermissionCapability::Camera],
            PermissionDecision::Accept,
        );

        // Same origin + Camera -> Allow
        let (_, ev_cam) = evaluate_request(&store, origin, &[PermissionCapability::Camera]);
        assert_eq!(ev_cam, PermissionEvaluation::Allow);

        // Same origin + Microphone -> Still Prompt (no escalation!)
        let (_, ev_mic) = evaluate_request(&store, origin, &[PermissionCapability::Microphone]);
        assert_eq!(ev_mic, PermissionEvaluation::Prompt);

        // Different origin + Camera -> Still Prompt
        let (_, ev_other) = evaluate_request(
            &store,
            "https://evil.example.com",
            &[PermissionCapability::Camera],
        );
        assert_eq!(ev_other, PermissionEvaluation::Prompt);
    }

    #[test]
    fn block_persists_while_cancel_dismisses_without_persisting() {
        let mut store = HashMap::new();
        let origin = "https://tracker.test";

        apply_decision(
            &mut store,
            origin,
            &[PermissionCapability::Geolocation],
            PermissionDecision::Cancel,
        );
        assert_eq!(
            evaluate_request(&store, origin, &[PermissionCapability::Geolocation]).1,
            PermissionEvaluation::Prompt
        );

        apply_decision(
            &mut store,
            origin,
            &[PermissionCapability::Geolocation],
            PermissionDecision::Block,
        );
        assert!(matches!(
            evaluate_request(&store, origin, &[PermissionCapability::Geolocation]).1,
            PermissionEvaluation::Deny { .. }
        ));
    }

    #[test]
    fn plaintext_http_auto_denies_hardware_and_location() {
        let mut store = HashMap::new();
        let origin = "http://untrusted.example.com";

        let (_, ev) = evaluate_request(&store, origin, &[PermissionCapability::Geolocation]);
        assert!(matches!(ev, PermissionEvaluation::Deny { .. }));

        // Even calling Accept on plaintext HTTP is rejected cleanly
        apply_decision(
            &mut store,
            origin,
            &[PermissionCapability::Microphone],
            PermissionDecision::Accept,
        );
        assert!(store.is_empty());

        // Loopback HTTP is permitted as a secure development origin
        let (_, local_ev) =
            evaluate_request(&store, "http://127.0.0.1:8080/cam", &[PermissionCapability::Camera]);
        assert_eq!(local_ev, PermissionEvaluation::Prompt);
    }
}
