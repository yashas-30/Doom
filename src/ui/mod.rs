use crate::config::{favicons_dir, wallpapers_dir};
use http::{header::CONTENT_TYPE, Request, Response};
use std::borrow::Cow;
use std::fs;
use std::path::Path;

pub const CHROME_HTML: &str = include_str!("chrome.html");
pub const OVERLAY_HTML: &str = include_str!("overlay.html");
pub const DOOM_LOGO_PNG: &[u8] = include_bytes!("../../assets/doom_logo.png");

/// Serves `doom://` (`https://doom.local/...` inside CEF) strictly from
/// embedded Rust strings/assets or canonicalized files inside `wallpapers/` or `favicons/`.
pub fn handle_doom_protocol(req: Request<Vec<u8>>) -> Response<Cow<'static, [u8]>> {
    let path = req.uri().path();

    if path == "/" || path == "/chrome.html" || path == "/start" {
        return html_response(CHROME_HTML.as_bytes());
    }

    if path == "/overlay.html" {
        return html_response(OVERLAY_HTML.as_bytes());
    }

    if path == "/doom-logo.png" {
        return Response::builder()
            .status(200)
            .header(CONTENT_TYPE, "image/png")
            .header("Cache-Control", "public, max-age=86400")
            .header("X-Content-Type-Options", "nosniff")
            .body(Cow::Borrowed(DOOM_LOGO_PNG))
            .unwrap_or_else(|_| not_found());
    }

    if let Some(file_part) = path.strip_prefix("/wallpaper/") {
        return serve_safe_image(&wallpapers_dir(), file_part, 3600);
    }

    if let Some(file_part) = path.strip_prefix("/favicon/") {
        return serve_safe_image(&favicons_dir(), file_part, 600);
    }

    not_found()
}

fn serve_safe_image(base: &Path, file_part: &str, max_age: u32) -> Response<Cow<'static, [u8]>> {
    let trimmed = file_part.trim();
    if trimmed.is_empty()
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('%')
        || trimmed.chars().any(|c| c.is_control())
    {
        return not_found();
    }
    let Some(mime) = guess_image_mime(trimmed) else {
        return not_found();
    };
    if let Ok(canon_base) = fs::canonicalize(base) {
        let candidate = canon_base.join(trimmed);
        if let Ok(canon_target) = fs::canonicalize(&candidate)
            && canon_target.starts_with(&canon_base)
            && canon_target.is_file()
            && let Ok(bytes) = fs::read(&canon_target)
        {
            return Response::builder()
                .status(200)
                .header(CONTENT_TYPE, mime)
                .header("Cache-Control", format!("public, max-age={max_age}"))
                .header("Content-Security-Policy", "sandbox; default-src 'none'; img-src 'self';")
                .header("X-Content-Type-Options", "nosniff")
                .body(Cow::Owned(bytes))
                .unwrap_or_else(|_| not_found());
        }
    }
    not_found()
}

fn html_response(body: &'static [u8]) -> Response<Cow<'static, [u8]>> {
    Response::builder()
        .status(200)
        .header(CONTENT_TYPE, "text/html; charset=utf-8")
        .header(
            "Content-Security-Policy",
            "default-src 'self' https://doom.local; img-src 'self' https://doom.local data: blob:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src https://doom.local; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none';",
        )
        .header("X-Frame-Options", "DENY")
        .header("X-Content-Type-Options", "nosniff")
        .body(Cow::Borrowed(body))
        .unwrap_or_else(|_| not_found())
}

fn not_found() -> Response<Cow<'static, [u8]>> {
    Response::builder()
        .status(404)
        .header(CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Cow::Borrowed(b"Not Found" as &[u8]))
        .unwrap()
}

fn guess_image_mime(name: &str) -> Option<&'static str> {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".png") {
        Some("image/png")
    } else if lower.ends_with(".ico") {
        Some("image/x-icon")
    } else if lower.ends_with(".webp") {
        Some("image/webp")
    } else if lower.ends_with(".gif") {
        Some("image/gif")
    } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        Some("image/jpeg")
    } else {
        // Reject raw SVG / non-raster / HTML files on privileged https://doom.local origin
        None
    }
}
