//! Container file manager: paths inside a container and the mount a path belongs to. Shared by the API (Docker
//! archive/exec) and the agent (host-side operations on volume / bind mountpoints of stopped containers).

use serde::{Deserialize, Serialize};

/// Paths that are never deleted, renamed or created through the file manager.
pub const PROTECTED: &[&str] = &["/", "/proc", "/sys", "/dev"];

/// An absolute, normalised path inside a container: starts with `/`, no NUL or control characters, no `.`/`..`
/// components, no empty components (duplicate slashes are collapsed), no trailing slash except for `/`.
pub fn container_path(p: &str) -> Result<String, String> {
    if p.is_empty() || p.len() > 4096 {
        return Err("Path: 1-4096 characters.".into());
    }
    if !p.starts_with('/') {
        return Err("The path must be absolute (start with /).".into());
    }
    if p.chars().any(|c| c == '\0' || c.is_control()) {
        return Err("The path contains control characters.".into());
    }
    let mut parts = Vec::new();
    for c in p.split('/') {
        match c {
            "" => continue,
            "." | ".." => return Err("The path may not contain . or .. components.".into()),
            c if c.len() > 255 => return Err("A path component is longer than 255 bytes.".into()),
            c => parts.push(c),
        }
    }
    Ok(if parts.is_empty() { "/".to_string() } else { format!("/{}", parts.join("/")) })
}

/// `/proc`, `/sys`, `/dev` (and anything under them) and `/` itself.
pub fn is_protected(p: &str) -> bool {
    p == "/" || PROTECTED.iter().filter(|x| **x != "/").any(|x| p == *x || p.starts_with(&format!("{x}/")))
}

/// Last component of a normalised path ("" for `/`).
pub fn base_name(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or("")
}

/// Parent of a normalised path (`/` for `/x` and for `/`).
pub fn parent(p: &str) -> &str {
    match p.rfind('/') {
        Some(0) | None => "/",
        Some(i) => &p[..i],
    }
}

/// `dir` joined with a single file name (validated: no slash, not `.`/`..`).
pub fn join_name(dir: &str, name: &str) -> Result<String, String> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0') || name.len() > 255 {
        return Err(format!("Invalid file name: {name:?}"));
    }
    container_path(&if dir == "/" { format!("/{name}") } else { format!("{dir}/{name}") })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MountKind {
    Volume,
    Bind,
    Tmpfs,
    /// not a mount: the container's own (image + writable layer) filesystem
    Image,
}

/// One entry of `docker inspect` → `Mounts`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mount {
    pub kind: MountKind,
    pub name: Option<String>,
    /// host path (volume mountpoint or bind source); empty for tmpfs
    pub source: String,
    /// path inside the container (normalised)
    pub destination: String,
    pub rw: bool,
}

impl Mount {
    /// From a `docker inspect` Mounts element (`Type`, `Name`, `Source`, `Destination`, `RW`).
    pub fn from_inspect(v: &serde_json::Value) -> Option<Mount> {
        let kind = match v["Type"].as_str()? {
            "volume" => MountKind::Volume,
            "bind" => MountKind::Bind,
            "tmpfs" => MountKind::Tmpfs,
            _ => return None,
        };
        let destination = container_path(v["Destination"].as_str()?).ok()?;
        Some(Mount {
            kind,
            name: v["Name"].as_str().filter(|s| !s.is_empty()).map(str::to_string),
            source: v["Source"].as_str().unwrap_or("").to_string(),
            destination,
            rw: v["RW"].as_bool().unwrap_or(true),
        })
    }

    pub fn persistent(&self) -> bool {
        matches!(self.kind, MountKind::Volume | MountKind::Bind)
    }

    /// Path of `p` relative to this mount's destination ("" = the mount root), when `p` lies inside it.
    pub fn rel<'a>(&self, p: &'a str) -> Option<&'a str> {
        if self.destination == "/" {
            return Some(p.trim_start_matches('/'));
        }
        if p == self.destination {
            return Some("");
        }
        p.strip_prefix(&self.destination).and_then(|r| r.strip_prefix('/'))
    }
}

/// All mounts of an inspected container.
pub fn mounts_from_inspect(inspect: &serde_json::Value) -> Vec<Mount> {
    inspect["Mounts"].as_array().map(|a| a.iter().filter_map(Mount::from_inspect).collect()).unwrap_or_default()
}

/// The mount `p` belongs to: the one with the longest matching destination; `None` = the image filesystem.
pub fn mount_for<'a>(mounts: &'a [Mount], p: &str) -> Option<&'a Mount> {
    mounts.iter().filter(|m| m.rel(p).is_some()).max_by_key(|m| m.destination.len())
}

/// What the API reports for a path: `{kind, name, persistent}`.
pub fn mount_info(mounts: &[Mount], p: &str) -> serde_json::Value {
    match mount_for(mounts, p) {
        Some(m) => serde_json::json!({ "kind": m.kind, "name": m.name, "persistent": m.persistent(), "destination": m.destination, "rw": m.rw }),
        None => serde_json::json!({ "kind": MountKind::Image, "name": null, "persistent": false, "destination": null, "rw": true }),
    }
}

/// Host-side operation on a stopped container's volume or bind mount (agent op `ContainerMountFs`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum MountFsAction {
    Delete { recursive: bool },
    Mkdir,
    Rename { to: String },
}

/// Container name or id as accepted by the agent (Docker's own rules: `[a-zA-Z0-9][a-zA-Z0-9_.-]*` or a hex id).
pub fn container_ref(s: &str) -> Result<(), String> {
    let ok = !s.is_empty()
        && s.len() <= 128
        && s.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
        && s.chars().all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c));
    if ok {
        Ok(())
    } else {
        Err("Invalid container name.".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn paths_are_normalised_and_checked() {
        assert_eq!(container_path("/").unwrap(), "/");
        assert_eq!(container_path("//var//www/").unwrap(), "/var/www");
        assert_eq!(container_path("/a b/c\td").is_err(), true); // tab is a control char
        assert_eq!(container_path("/a b/ü.txt").unwrap(), "/a b/ü.txt");
        for bad in ["", "var/www", "/var/../etc", "/./x", "/x\0y", "/x\ny"] {
            assert!(container_path(bad).is_err(), "{bad:?}");
        }
        assert!(container_path(&format!("/{}", "a".repeat(256))).is_err());
    }

    #[test]
    fn protected_paths() {
        for p in ["/", "/proc", "/proc/1", "/sys/kernel", "/dev", "/dev/null"] {
            assert!(is_protected(p), "{p}");
        }
        for p in ["/devices", "/procs", "/system", "/app", "/var/dev"] {
            assert!(!is_protected(p), "{p}");
        }
    }

    #[test]
    fn names_and_parents() {
        assert_eq!(parent("/a/b"), "/a");
        assert_eq!(parent("/a"), "/");
        assert_eq!(parent("/"), "/");
        assert_eq!(base_name("/a/b.txt"), "b.txt");
        assert_eq!(join_name("/", "x").unwrap(), "/x");
        assert_eq!(join_name("/a", "x y").unwrap(), "/a/x y");
        for bad in ["", ".", "..", "a/b", "a\0"] {
            assert!(join_name("/a", bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn longest_prefix_mount_wins() {
        let inspect = json!({"Mounts": [
            {"Type": "volume", "Name": "data", "Source": "/var/lib/docker/volumes/data/_data", "Destination": "/var/lib/app", "RW": true},
            {"Type": "bind", "Source": "/srv/conf", "Destination": "/var/lib/app/conf", "RW": false},
            {"Type": "tmpfs", "Source": "", "Destination": "/tmp", "RW": true},
            {"Type": "npipe", "Source": "x", "Destination": "/x"}
        ]});
        let m = mounts_from_inspect(&inspect);
        assert_eq!(m.len(), 3);
        assert_eq!(mount_for(&m, "/var/lib/app/conf/a.ini").unwrap().kind, MountKind::Bind);
        assert_eq!(mount_for(&m, "/var/lib/app/conf").unwrap().kind, MountKind::Bind);
        assert_eq!(mount_for(&m, "/var/lib/app/db/x").unwrap().name.as_deref(), Some("data"));
        assert_eq!(mount_for(&m, "/var/lib/application"), None); // prefix but not a path prefix
        assert_eq!(mount_for(&m, "/tmp/x").unwrap().kind, MountKind::Tmpfs);
        assert!(!mount_for(&m, "/tmp/x").unwrap().persistent());
        assert_eq!(mount_for(&m, "/etc/passwd"), None);
        assert_eq!(m[0].rel("/var/lib/app"), Some(""));
        assert_eq!(m[0].rel("/var/lib/app/db/x"), Some("db/x"));
        let info = mount_info(&m, "/etc");
        assert_eq!(info["kind"], "image");
        assert_eq!(info["persistent"], false);
        assert_eq!(mount_info(&m, "/var/lib/app/x")["persistent"], true);
    }

    #[test]
    fn container_refs() {
        assert!(container_ref("acme-erp-db-1").is_ok());
        assert!(container_ref("a1b2c3d4e5f6").is_ok());
        for bad in ["", "-x", "a b", "a/b", "../x"] {
            assert!(container_ref(bad).is_err(), "{bad:?}");
        }
    }
}
