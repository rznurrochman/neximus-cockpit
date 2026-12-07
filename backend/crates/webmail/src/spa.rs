//! The embedded SPA and the Content-Security-Policy (with hashes of SvelteKit's inline bootstrap scripts).
use axum::body::Body;
use axum::http::{header, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use sha2::Digest;
use std::sync::OnceLock;

#[derive(rust_embed::RustEmbed)]
#[folder = "$WEBMAIL_SPA_DIR"]
struct Spa;

/// sha256 sources for every inline `<script>` of index.html.
fn inline_script_hashes(html: &str) -> Vec<String> {
    let mut out = Vec::new();
    let lower = html.to_ascii_lowercase();
    let mut from = 0;
    while let Some(i) = lower[from..].find("<script") {
        let start = from + i;
        let Some(gt) = lower[start..].find('>') else { break };
        let open = &lower[start..start + gt];
        let body_start = start + gt + 1;
        let Some(end) = lower[body_start..].find("</script>") else { break };
        if !open.contains(" src=") {
            let body = &html[body_start..body_start + end];
            if !body.trim().is_empty() {
                let h = base64::engine::general_purpose::STANDARD.encode(sha2::Sha256::digest(body.as_bytes()));
                out.push(format!("'sha256-{h}'"));
            }
        }
        from = body_start + end + 9;
    }
    out
}

pub fn csp() -> &'static str {
    static CSP: OnceLock<String> = OnceLock::new();
    CSP.get_or_init(|| {
        let hashes = Spa::get("index.html").map(|f| inline_script_hashes(&String::from_utf8_lossy(&f.data))).unwrap_or_default();
        let base = "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob: https: http:; \
                    frame-src 'self' blob:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'";
        // Scripts stay 'self' only; hashes are added only if a build ever ships an inline script.
        if hashes.is_empty() { base.to_string() } else { format!("{base}; script-src 'self' {}", hashes.join(" ")) }
    })
}

pub async fn serve(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    let (file, is_index) = match Spa::get(path).filter(|_| !path.is_empty()) {
        Some(f) => (Some(f), false),
        None => {
            // Client-side routes fall back to index.html; missing assets are 404.
            let last = path.rsplit('/').next().unwrap_or_default();
            if last.contains('.') && !last.ends_with(".html") {
                (None, false)
            } else {
                (Spa::get(&format!("{path}.html")).or_else(|| Spa::get("index.html")), true)
            }
        }
    };
    let Some(file) = file else {
        return (StatusCode::NOT_FOUND, "Not found").into_response();
    };
    let mime = if is_index { "text/html; charset=utf-8".to_string() } else { mime_guess::from_path(path).first_or_octet_stream().to_string() };
    let cache = if path.contains("/immutable/") { "public, max-age=31536000, immutable" } else { "no-cache" };
    let mut resp = Response::new(Body::from(file.data.into_owned()));
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_str(&mime).unwrap_or(HeaderValue::from_static("application/octet-stream")));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_inline_scripts_only() {
        let html = r#"<script type="module" src="/a.js"></script><script>
            __sveltekit = {};
        </script><SCRIPT>x()</SCRIPT>"#;
        let h = inline_script_hashes(html);
        assert_eq!(h.len(), 2);
        assert!(h[0].starts_with("'sha256-"));
        assert!(csp().contains("frame-ancestors 'none'"));
    }
}
