use crate::config::SearchEngine;
use url::Url;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OmniboxResolution {
    Internal(String),
    ExternalUrl(String),
    Magnet(String),
    BlockedDangerous(String),
}

const TRACKING_PARAMS: &[&str] = &[
    "utm_source",
    "utm_medium",
    "utm_campaign",
    "utm_term",
    "utm_content",
    "utm_id",
    "fbclid",
    "gclid",
    "dclid",
    "gbraid",
    "wbraid",
    "mc_cid",
    "mc_eid",
    "igshid",
    "yclid",
    "msclkid",
    "_hsenc",
    "_hsmi",
    "mkt_tok",
    "vero_id",
    "oly_anon_id",
    "oly_enc_id",
    "wickedid",
    "twclid",
    "ttclid",
    "si",
    "spm",
];

const AUTH_EXEMPT_DOMAINS: &[&str] = &[
    "accounts.google.com",
    "myaccount.google.com",
    "accounts.youtube.com",
    "apis.google.com",
    "oauth2.googleapis.com",
    "clients6.google.com",
    "gds.google.com",
    "ssl.gstatic.com",
    "www.gstatic.com",
    "login.microsoftonline.com",
    "login.live.com",
    "account.live.com",
    "login.microsoft.com",
    "login.windows.net",
    "b2clogin.com",
    "appleid.apple.com",
    "appleid.cdn-apple.com",
    "idmsa.apple.com",
    "gsa.apple.com",
    "github.com",
    "gitlab.com",
    "id.atlassian.com",
    "auth.atlassian.com",
    "signin.aws.amazon.com",
    "cognito-idp.amazonaws.com",
    "login.yahoo.com",
    "api.login.yahoo.com",
    "auth0.com",
    "okta.com",
    "oktapreview.com",
    "oktacdn.com",
    "duosecurity.com",
    "pingidentity.com",
    "onelogin.com",
    "clerk.com",
    "clerk.dev",
    "clerk.accounts.dev",
    "discord.com",
    "discordapp.com",
    "id.twitch.tv",
    "passport.twitch.tv",
    "oauth.reddit.com",
    "accounts.reddit.com",
    "accounts.spotify.com",
    "login.steampowered.com",
    "store.steampowered.com",
    "auth.wikimedia.org",
    // X / Twitter app bundles, media & auth APIs
    "api.x.com",
    "api.twitter.com",
    "abs.twimg.com",
    "pbs.twimg.com",
    "ton.twimg.com",
    "upload.x.com",
    "upload.twitter.com",
    "caps.twitter.com",
    "t.co",
    // Major Social & Identity Providers
    "www.facebook.com",
    "m.facebook.com",
    "www.instagram.com",
    "i.instagram.com",
    "www.linkedin.com",
    // Payments & Identity Challenges (CAPTCHA / Proof-of-Work / Anti-Bot)
    "stripe.com",
    "js.stripe.com",
    "checkout.stripe.com",
    "paypal.com",
    "paypalobjects.com",
    "braintreegateway.com",
    "adyen.com",
    "razorpay.com",
    "payu.in",
    "cashfree.com",
    "plaid.com",
    "venmo.com",
    "pay.amazon.com",
    "signin.amazon.com",
    "challenges.cloudflare.com",
    "turnstile.cloudflare.com",
    "hcaptcha.com",
    "newassets.hcaptcha.com",
    "recaptcha.net",
    "arkoselabs.com",
    "funcaptcha.com",
];

pub fn is_auth_or_payment_host(host: &str) -> bool {
    let lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
    AUTH_EXEMPT_DOMAINS
        .iter()
        .any(|d| lower == *d || lower.ends_with(&format!(".{d}")))
}

pub fn is_auth_or_sso_flow_url(raw_url: &str) -> bool {
    let Ok(parsed) = Url::parse(raw_url) else {
        return false;
    };
    if parsed.host_str().is_some_and(is_auth_or_payment_host) {
        return true;
    }
    let path_lower = parsed.path().to_ascii_lowercase();
    if [
        "/oauth",
        "/saml",
        "/sso",
        "/oidc",
        "/signin",
        "/sign-in",
        "/login",
        "/log-in",
        "/signup",
        "/sign-up",
        "/register",
        "/auth/",
        "/i/flow",
        "/i/api",
        "/onboarding",
        "/2fa",
        "/mfa",
        "/challenge",
        "/checkpoint",
        "/verify",
        "/checkout",
        "/account",
        "/session",
    ]
    .iter()
    .any(|seg| path_lower.contains(seg))
    {
        return true;
    }
    parsed.query_pairs().any(|(k, _)| {
        matches!(
            k.to_ascii_lowercase().as_str(),
            "code"
                | "state"
                | "nonce"
                | "code_challenge"
                | "redirect_uri"
                | "samlrequest"
                | "samlresponse"
                | "id_token"
                | "access_token"
                | "signature"
                | "sig"
                | "hmac"
        )
    })
}

pub fn parse_omnibox_input(
    raw: &str,
    search_engine: &SearchEngine,
    https_first: bool,
) -> OmniboxResolution {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return OmniboxResolution::Internal("doom://start".to_string());
    }

    let lower = trimmed.to_ascii_lowercase();
    let compact: String = lower.chars().filter(|c| !c.is_control() && !c.is_whitespace()).collect();
    if compact.starts_with("javascript:")
        || compact.starts_with("vbscript:")
        || compact.starts_with("data:")
        || compact.starts_with("file:")
        || compact.starts_with("blob:")
        || compact.starts_with("filesystem:")
        || compact.starts_with("view-source:")
        || compact.starts_with("chrome:")
        || compact.starts_with("devtools:")
        || compact.starts_with("ms-")
        || compact.starts_with("search-ms:")
    {
        return OmniboxResolution::BlockedDangerous(trimmed.to_string());
    }

    if compact.starts_with("doom://") || compact.starts_with("sentry://") {
        let rest = compact
            .strip_prefix("doom://")
            .or_else(|| compact.strip_prefix("sentry://"))
            .unwrap_or("start");
        let page = match rest {
            "downloads" => "doom://downloads",
            "history" => "doom://history",
            "bookmarks" => "doom://bookmarks",
            "devtools" => "doom://devtools",
            "settings" => "doom://settings",
            _ => "doom://start",
        };
        return OmniboxResolution::Internal(page.to_string());
    }

    if compact.starts_with("magnet:?") {
        return OmniboxResolution::Magnet(trimmed.to_string());
    }

    if (lower.starts_with("http://") || lower.starts_with("https://"))
        && let Ok(mut parsed) = Url::parse(trimmed)
    {
        if https_first
            && parsed.scheme() == "http"
            && !is_local_host(parsed.host_str().unwrap_or_default())
        {
            let _ = parsed.set_scheme("https");
        }
        return OmniboxResolution::ExternalUrl(parsed.to_string());
    }

    // Detect hostnames/IPs/localhost without whitespace
    let looks_like_host = !trimmed.contains(' ')
        && (lower.starts_with("localhost")
            || lower.starts_with("127.0.0.1")
            || lower.starts_with("[::1]")
            || (trimmed.contains('.') && !trimmed.starts_with('.')));

    if looks_like_host {
        let candidate_scheme = if lower.starts_with("localhost") || lower.starts_with("127.0.0.1") || lower.starts_with("[::1]") {
            "http"
        } else if https_first {
            "https"
        } else {
            "http"
        };
        let candidate = format!("{candidate_scheme}://{trimmed}");
        if let Ok(parsed) = Url::parse(&candidate)
            && parsed.host_str().is_some()
        {
            return OmniboxResolution::ExternalUrl(parsed.to_string());
        }
    }

    OmniboxResolution::ExternalUrl(search_engine.search_url(trimmed))
}

pub fn is_local_host(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    h == "localhost"
        || h.ends_with(".localhost")
        || h == "127.0.0.1"
        || h == "::1"
        || h == "[::1]"
        || h.ends_with(".local")
}

/// Detects private, loopback, link-local, CGNAT, multicast, NAT64, and internal network hosts (anti-SSRF / LAN port-scan protection).
pub fn is_private_or_loopback_host(host: &str) -> bool {
    let h = host
        .trim()
        .trim_end_matches('.')
        .trim_matches(|c| c == '[' || c == ']')
        .to_ascii_lowercase();
    if h.is_empty()
        || h == "localhost"
        || h.ends_with(".localhost")
        || h.ends_with(".local")
        || h.ends_with(".internal")
        || h.ends_with(".lan")
        || h.ends_with(".home")
        || h.ends_with(".home.arpa")
        || h.ends_with(".corp")
        || h.ends_with(".intranet")
        || h == "wpad"
    {
        return true;
    }

    // Strip optional IPv6 zone ID (e.g. fe80::1%eth0) before parsing
    let ip_str = h.split('%').next().unwrap_or(&h);
    if let Ok(ip) = ip_str.parse::<std::net::IpAddr>() {
        return is_private_or_reserved_ip(ip);
    }
    false
}

pub fn is_private_or_reserved_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => is_private_v4(v4),
        std::net::IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_private_v4(mapped);
            }
            let segs = v6.segments();
            // NAT64 prefix 64:ff9b::/96 -> embed last 32 bits as IPv4
            if segs[0] == 0x0064
                && segs[1] == 0xff9b
                && segs[2] == 0
                && segs[3] == 0
                && segs[4] == 0
                && segs[5] == 0
            {
                let embedded = std::net::Ipv4Addr::new(
                    (segs[6] >> 8) as u8,
                    (segs[6] & 0xff) as u8,
                    (segs[7] >> 8) as u8,
                    (segs[7] & 0xff) as u8,
                );
                return is_private_v4(embedded);
            }
            // IPv4-compatible ::/96
            if segs[0..6] == [0, 0, 0, 0, 0, 0] && (segs[6] != 0 || segs[7] > 1) {
                let embedded = std::net::Ipv4Addr::new(
                    (segs[6] >> 8) as u8,
                    (segs[6] & 0xff) as u8,
                    (segs[7] >> 8) as u8,
                    (segs[7] & 0xff) as u8,
                );
                if is_private_v4(embedded) {
                    return true;
                }
            }
            let seg0 = segs[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg0 & 0xfe00) == 0xfc00 // fc00::/7 Unique Local
                || (seg0 & 0xffc0) == 0xfe80 // fe80::/10 Link Local
                || (seg0 == 0x2001 && segs[1] == 0x0db8) // 2001:db8::/32 Documentation
        }
    }
}

fn is_private_v4(v4: std::net::Ipv4Addr) -> bool {
    let o = v4.octets();
    let is_this_network = o[0] == 0;
    let is_cgnat = o[0] == 100 && (64..=127).contains(&o[1]);
    let is_ietf_proto = o[0] == 192 && o[1] == 0 && o[2] == 0;
    let is_benchmark = o[0] == 198 && (o[1] == 18 || o[1] == 19);
    let is_testnet = (o[0] == 192 && o[1] == 0 && o[2] == 2)
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113);
    let is_reserved_or_mcast = o[0] >= 224;
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || is_this_network
        || is_cgnat
        || is_ietf_proto
        || is_benchmark
        || is_testnet
        || is_reserved_or_mcast
}

const IP_LOGGER_DOMAINS: &[&str] = &[
    "iplogger.org",
    "iplogger.com",
    "iplogger.ru",
    "2no.co",
    "yip.su",
    "grabify.link",
    "blasze.tk",
    "ps3cfw.com",
    "bmwforum.co",
    "leancoding.co",
    "spottyfly.com",
    "stopify.co",
    "canarytokens.com",
    "oastify.com",
    "interact.sh",
    "oast.pro",
    "oast.live",
    "oast.me",
    "dnslog.cn",
    "ceye.io",
];

pub fn is_known_ip_logger_host(host: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    IP_LOGGER_DOMAINS
        .iter()
        .any(|d| h == *d || h.ends_with(&format!(".{d}")))
}

const IP_PROBE_DOMAINS: &[&str] = &[
    "ipify.org",
    "icanhazip.com",
    "checkip.amazonaws.com",
    "ipinfo.io",
    "ipapi.co",
    "ip-api.com",
    "freeipapi.com",
    "ifconfig.me",
    "ifconfig.co",
    "ident.me",
    "wtfismyip.com",
    "ipwho.is",
    "ipgeolocation.io",
    "extreme-ip-lookup.com",
    "geoplugin.net",
    "ipdata.co",
    "myip.com",
    "seeip.org",
    "ipecho.net",
    "showmyip.com",
    "checkip.dyndns.org",
    "myexternalip.com",
    "ipv4bot.whatismyipaddress.com",
    "ipv6bot.whatismyipaddress.com",
    "api.my-ip.io",
    "ip.sb",
    "ipaddress.my",
    "abstractapi.com",
    "bigdatacloud.net",
    "ipregistry.co",
];

/// Matches public IPv4/IPv6 reflection & geo-IP APIs used for silent cross-site IP harvesting.
/// Only block these as third-party subresources so direct main-frame visits still work.
pub fn is_third_party_ip_probe_host(dest_host: &str, source_host: &str) -> bool {
    let dh = dest_host.trim().trim_end_matches('.').to_ascii_lowercase();
    let sh = source_host.trim().trim_end_matches('.').to_ascii_lowercase();
    if dh.is_empty() || (!sh.is_empty() && (dh == sh || dh.ends_with(&format!(".{sh}")) || sh.ends_with(&format!(".{dh}")))) {
        return false;
    }
    IP_PROBE_DOMAINS
        .iter()
        .any(|d| dh == *d || dh.ends_with(&format!(".{d}")))
}

/// Validates and normalizes an optional HTTP/HTTPS/SOCKS4/SOCKS5/SOCKS5H proxy URL safely.
pub fn sanitize_proxy_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 512 {
        return None;
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '"' | '\'' | ';' | '`'))
    {
        return None;
    }
    let parsed = Url::parse(trimmed).ok()?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    if !matches!(scheme.as_str(), "http" | "https" | "socks4" | "socks5" | "socks5h") {
        return None;
    }
    let host = parsed.host_str()?.trim();
    if host.is_empty() {
        return None;
    }
    // Chromium uses socks5:// + host-resolver-rules for remote DNS (socks5h semantics)
    if scheme == "socks5h" {
        return Some(format!("socks5://{}", &trimmed["socks5h://".len()..]));
    }
    Some(trimmed.to_string())
}

/// Strips embedded credentials AND OAuth/magic-link bearer parameters before writing URLs to history or logs.
pub fn redact_url_for_storage(raw_url: &str) -> String {
    let Ok(mut parsed) = Url::parse(raw_url) else {
        return raw_url.to_string();
    };
    if !parsed.username().is_empty() || parsed.password().is_some() {
        let _ = parsed.set_username("");
        let _ = parsed.set_password(None);
    }
    if parsed.query().is_some() {
        let pairs: Vec<(String, String)> = parsed
            .query_pairs()
            .map(|(k, v)| {
                let kl = k.to_ascii_lowercase();
                if matches!(
                    kl.as_str(),
                    "code"
                        | "access_token"
                        | "id_token"
                        | "refresh_token"
                        | "session_token"
                        | "token"
                        | "auth"
                        | "secret"
                        | "password"
                        | "samlresponse"
                ) {
                    (k.into_owned(), "REDACTED".to_string())
                } else {
                    (k.into_owned(), v.into_owned())
                }
            })
            .collect();
        let mut qp = parsed.query_pairs_mut();
        qp.clear();
        for (k, v) in pairs {
            qp.append_pair(&k, &v);
        }
    }
    if parsed
        .fragment()
        .is_some_and(|f| f.contains("access_token=") || f.contains("id_token="))
    {
        parsed.set_fragment(Some("REDACTED"));
    }
    parsed.to_string()
}

pub fn is_safe_http_scheme(raw_url: &str) -> bool {
    Url::parse(raw_url.trim())
        .ok()
        .is_some_and(|u| matches!(u.scheme(), "http" | "https") && u.host_str().is_some())
}

pub fn strip_tracking_params(raw_url: &str) -> String {
    if is_auth_or_sso_flow_url(raw_url) {
        return raw_url.to_string();
    }
    let Ok(mut parsed) = Url::parse(raw_url) else {
        return raw_url.to_string();
    };

    if parsed.query().is_none() {
        return raw_url.to_string();
    }

    let kept: Vec<(String, String)> = parsed
        .query_pairs()
        .filter(|(k, _)| {
            let kl = k.to_ascii_lowercase();
            !TRACKING_PARAMS.iter().any(|tp| *tp == kl)
        })
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();

    if kept.is_empty() {
        parsed.set_query(None);
    } else {
        let mut pairs = parsed.query_pairs_mut();
        pairs.clear();
        for (k, v) in kept {
            pairs.append_pair(&k, &v);
        }
    }

    parsed.to_string()
}

/// Detects Punycode / IDN homograph or userinfo `@`-spoofing risk so the address bar can warn clearly.
pub fn detect_homograph_warning(raw_url: &str) -> Option<String> {
    let Ok(parsed) = Url::parse(raw_url) else {
        return None;
    };
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Some("URL contains embedded credentials (@ host-spoofing risk)".to_string());
    }
    let host = parsed.host_str()?;
    if host.contains("xn--") {
        return Some(format!("IDN Punycode domain: {host}"));
    }
    if !host.is_ascii() {
        return Some(format!("Non-ASCII domain: {host}"));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn omnibox_routes_urls_searches_and_blocks_js() {
        let se = SearchEngine::Google;
        assert_eq!(
            parse_omnibox_input("github.com/rust-lang/rust", &se, true),
            OmniboxResolution::ExternalUrl("https://github.com/rust-lang/rust".to_string())
        );
        assert_eq!(
            parse_omnibox_input("localhost:3000", &se, true),
            OmniboxResolution::ExternalUrl("http://localhost:3000/".to_string())
        );
        assert!(matches!(
            parse_omnibox_input("javascript:alert(1)", &se, true),
            OmniboxResolution::BlockedDangerous(_)
        ));
        assert!(matches!(
            parse_omnibox_input("magnet:?xt=urn:btih:abc", &se, true),
            OmniboxResolution::Magnet(_)
        ));
        assert_eq!(
            parse_omnibox_input("rust async runtime", &se, true),
            OmniboxResolution::ExternalUrl("https://www.google.com/search?q=rust+async+runtime".to_string())
        );
    }

    #[test]
    fn strips_trackers_but_preserves_oauth() {
        let cleaned = strip_tracking_params("https://example.com/article?id=42&utm_source=twitter&fbclid=12345");
        assert_eq!(cleaned, "https://example.com/article?id=42");

        let auth = "https://accounts.google.com/o/oauth2/v2/auth?client_id=abc&state=xyz&utm_source=keep";
        assert_eq!(strip_tracking_params(auth), auth);

        let custom_sso = "https://app.company.example/callback?code=secret123&state=s1&si=ok";
        assert_eq!(strip_tracking_params(custom_sso), custom_sso);
        let stored = redact_url_for_storage("https://user:pass@app.company.example/cb?code=secret123#access_token=xyz");
        assert!(!stored.contains("secret123"));
        assert!(!stored.contains("pass"));
        assert!(!stored.contains("xyz"));
    }

    #[test]
    fn detects_punycode_homographs() {
        assert!(detect_homograph_warning("https://xn--pple-43d.com/login").is_some());
        assert!(detect_homograph_warning("https://apple.com/").is_none());
    }

    #[test]
    fn blocks_ip_loggers_private_hosts_and_sanitizes_proxy() {
        assert!(is_known_ip_logger_host("grabify.link"));
        assert!(is_known_ip_logger_host("sub.iplogger.org"));
        assert!(!is_known_ip_logger_host("github.com"));

        assert!(is_private_or_loopback_host("127.0.0.1"));
        assert!(is_private_or_loopback_host("192.168.1.1"));
        assert!(is_private_or_loopback_host("10.0.0.5"));
        assert!(is_private_or_loopback_host("100.64.0.1"));
        assert!(is_private_or_loopback_host("[::ffff:127.0.0.1]"));
        assert!(!is_private_or_loopback_host("1.1.1.1"));

        assert_eq!(
            sanitize_proxy_url("  socks5://127.0.0.1:9050 "),
            Some("socks5://127.0.0.1:9050".to_string())
        );
        assert_eq!(
            sanitize_proxy_url("socks5h://127.0.0.1:9050"),
            Some("socks5://127.0.0.1:9050".to_string())
        );
        assert!(sanitize_proxy_url("socks5://127.0.0.1:9050 --evil").is_none());
        assert!(sanitize_proxy_url("javascript:alert(1)").is_none());

        assert!(is_third_party_ip_probe_host("api.ipify.org", "example.com"));
        assert!(is_third_party_ip_probe_host("api6.ipify.org", "news.site"));
        assert!(is_third_party_ip_probe_host("ipv6.icanhazip.com", "shop.test"));
        assert!(is_third_party_ip_probe_host("ipinfo.io", "blog.example"));
        assert!(!is_third_party_ip_probe_host("ipinfo.io", "ipinfo.io"));
        assert!(!is_third_party_ip_probe_host("cdn.example.com", "example.com"));
    }
}
