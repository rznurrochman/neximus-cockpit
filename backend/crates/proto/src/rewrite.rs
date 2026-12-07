//! Tenant-written nginx rules ("URL rewrite" box of a site). nginx's master process runs as root and every
//! directive can reach other tenants' files or sockets, so only a fixed set of directives is accepted, checked on
//! the parsed tree (never with text search).
use crate::nginxconf::{self, Node};

/// Directives allowed anywhere in a rewrite snippet.
const ALLOWED: &[&str] = &[
    "location", "if", "rewrite", "return", "try_files", "set", "break", "index", "deny", "allow", "expires", "add_header",
    "proxy_pass", "proxy_set_header", "proxy_http_version", "proxy_read_timeout", "proxy_connect_timeout",
    "proxy_send_timeout", "proxy_buffering", "proxy_redirect", "proxy_hide_header", "proxy_pass_header",
    "proxy_ssl_server_name", "error_page", "autoindex", "charset", "default_type", "limit_except", "log_not_found",
    "gzip", "gzip_types", "gzip_vary", "gzip_proxied", "gzip_comp_level", "gzip_min_length", "client_max_body_size",
    "sub_filter", "sub_filter_once", "sub_filter_types", "internal", "etag", "if_modified_since", "keepalive_timeout",
    "send_timeout", "rewrite_log", "absolute_redirect", "port_in_redirect", "server_name_in_redirect",
];

pub fn check(text: &str) -> Result<(), String> {
    if text.trim().is_empty() {
        return Ok(());
    }
    if text.len() > 64 * 1024 {
        return Err("Rewrite rules: at most 64 KB.".into());
    }
    let nodes = nginxconf::parse(text).map_err(|e| format!("Rewrite rules: {e}"))?;
    walk(&nodes)
}

fn walk(nodes: &[Node]) -> Result<(), String> {
    for n in nodes {
        let name = n.name.as_str();
        if !ALLOWED.contains(&name) {
            return Err(format!(
                "Rewrite rules, line {}: \"{name}\" is not allowed here (allowed: location, if, rewrite, return, try_files, set, headers, proxy_pass to http(s) hosts, ...).",
                n.line
            ));
        }
        if name == "proxy_pass" {
            let target = n.arg(0);
            let ok = (target.starts_with("http://") || target.starts_with("https://")) && !target.contains('$') && !target.contains("unix:");
            if !ok {
                return Err(format!("Rewrite rules, line {}: proxy_pass must be a fixed http:// or https:// address.", n.line));
            }
        }
        if let Some(children) = &n.children {
            walk(children)?;
        }
    }
    Ok(())
}

/// Built-in rewrite rules offered in the UI (same names aaPanel used, so migrated sites map onto them).
pub fn template(name: &str) -> Option<&'static str> {
    Some(match name {
        "wordpress" => "location / {\n    try_files $uri $uri/ /index.php?$args;\n}\nrewrite /wp-admin$ $scheme://$host$uri/ permanent;",
        "laravel" => "location / {\n    try_files $uri $uri/ /index.php?$query_string;\n}",
        "codeigniter" => "location / {\n    try_files $uri $uri/ /index.php?/$request_uri;\n}",
        "thinkphp" => "location / {\n    if (!-e $request_filename) {\n        rewrite ^(.*)$ /index.php?s=$1 last;\n        break;\n    }\n}",
        "spa" => "location / {\n    try_files $uri $uri/ /index.html;\n}",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowed() {
        assert!(check("location / { try_files $uri $uri/ /index.php?$args; }").is_ok());
        assert!(check(template("thinkphp").unwrap()).is_ok());
        assert!(check("location /api { proxy_pass http://127.0.0.1:3000; }").is_ok());
    }

    #[test]
    fn refused() {
        assert!(check("root /etc;").is_err());
        assert!(check("location /x { alias /var/www/users/other/; }").is_err());
        assert!(check("include /etc/shadow;").is_err());
        assert!(check("access_log /root/x.log;").is_err());
        assert!(check("location / { fastcgi_pass unix:/run/php/cockpit-other.sock; }").is_err());
        assert!(check("location / { proxy_pass http://unix:/run/x.sock; }").is_err());
        assert!(check("location / { proxy_pass $target; }").is_err());
        assert!(check("location / { content_by_lua_block { os.execute('id') } }").is_err());
    }
}
