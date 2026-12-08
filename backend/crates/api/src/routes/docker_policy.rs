//! What a tenant (non-admin) may ask of Docker: the checks for `docker run`-style container creation and for
//! compose files. Pure functions (plus `canonical_inside`, which reads the file system), unit-tested.
//!
//! The Docker daemon is root: a bind mount, a device, a capability or a host namespace is root on the host. So a
//! tenant gets named volumes (owner-prefixed), bind mounts only inside folders the panel checked (their home, their
//! stack folder), ports on 127.0.0.1 only (public traffic goes through the reverse proxy), CPU/memory limits from
//! their permissions, and the `cockpit.owner` label on everything.
use serde_yaml::{Mapping, Value};
use std::path::{Component, Path, PathBuf};

pub const OWNER_LABEL: &str = "cockpit.owner";
pub const PROJECT_LABEL: &str = "com.docker.compose.project";
/// Security option every tenant container gets (security review X2): a process inside cannot gain privileges
/// through setuid binaries or file capabilities.
pub const NO_NEW_PRIVILEGES: &str = "no-new-privileges:true";

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Limits {
    /// CPUs per container (0 = unlimited)
    pub cpus: f64,
    /// MB per container (0 = unlimited)
    pub mem_mb: i64,
}

/// Lexical normalization of an absolute path: "." and ".." resolved, never above "/". None for relative paths or
/// paths that climb above the root.
pub fn normalize(path: &str) -> Option<PathBuf> {
    let p = Path::new(path);
    if !p.is_absolute() {
        return None;
    }
    let mut out = PathBuf::from("/");
    for c in p.components() {
        match c {
            Component::RootDir => {}
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    return None;
                }
            }
            Component::Normal(x) => out.push(x),
            Component::Prefix(_) => return None,
        }
    }
    Some(out)
}

pub fn is_inside(path: &Path, root: &Path) -> bool {
    path == root || path.starts_with(root)
}

/// The real location of `path` (following symlinks) stays inside one of `roots`. For a path that does not exist
/// yet, its nearest existing ancestor is checked (Docker creates the rest of it). Errors are messages for the user.
pub fn canonical_inside(path: &Path, roots: &[PathBuf]) -> Result<(), String> {
    let mut probe = path.to_path_buf();
    let mut rest: Vec<std::ffi::OsString> = Vec::new();
    loop {
        match std::fs::canonicalize(&probe) {
            Ok(real) => {
                let mut full = real;
                for r in rest.iter().rev() {
                    full.push(r);
                }
                let ok = roots.iter().any(|root| {
                    let root_real = std::fs::canonicalize(root).unwrap_or_else(|_| root.clone());
                    is_inside(&full, &root_real)
                });
                return if ok { Ok(()) } else { Err(format!("{} leads outside your folders (symbolic link?).", path.display())) };
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let Some(name) = probe.file_name().map(|n| n.to_os_string()) else {
                    return Err(format!("{} cannot be checked.", path.display()));
                };
                rest.push(name);
                if !probe.pop() {
                    return Err(format!("{} cannot be checked.", path.display()));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                return Err(format!(
                    "The panel cannot verify {} (permission denied). Use a named volume, or a folder inside the stack.",
                    path.display()
                ))
            }
            Err(e) => return Err(format!("{}: {e}", path.display())),
        }
    }
}

/// Lexical check of a bind source against the allowed roots, plus the docker socket ban.
pub fn bind_allowed(source: &str, roots: &[PathBuf]) -> Result<PathBuf, String> {
    if source.contains("docker.sock") || source.contains("podman.sock") || source.contains("containerd.sock") {
        return Err("Mounting the Docker socket is not allowed.".into());
    }
    let Some(p) = normalize(source) else { return Err(format!("\"{source}\" is not an absolute path.")) };
    if !roots.iter().any(|r| is_inside(&p, r)) {
        let list = roots.iter().map(|r| r.display().to_string()).collect::<Vec<_>>().join(", ");
        return Err(format!("You may only mount folders inside {list} (not {source})."));
    }
    Ok(p)
}

/// Image repositories only the panel (or an administrator) may name (security review H1): the panel runs and
/// re-tags images there as root (the Pure-FTPd container on Arch, rollback copies of image updates). A tenant who
/// could pull or build such a name would replace the panel's image.
pub const RESERVED_IMAGE_NAMESPACES: &[&str] = &["neximus", "cockpit", cockpit_proto::imgupd::ROLLBACK_REPO];

/// The repository path of an image reference, without registry docker.io / library/, tag or digest, lowercase.
pub fn image_repo(image: &str) -> String {
    let i = image.trim().to_ascii_lowercase();
    let i = i.split('@').next().unwrap_or("");
    // the tag is after the last ':' that comes after the last '/' (a registry port has a '/' after it)
    let i = match (i.rfind(':'), i.rfind('/')) {
        (Some(c), Some(sl)) if c > sl => &i[..c],
        (Some(c), None) => &i[..c],
        _ => i,
    };
    let i = i.strip_prefix("docker.io/").or_else(|| i.strip_prefix("index.docker.io/")).or_else(|| i.strip_prefix("registry-1.docker.io/")).unwrap_or(i);
    i.strip_prefix("library/").unwrap_or(i).to_string()
}

/// A tenant may not pull, build or run images in the panel's namespaces.
pub fn tenant_image(image: &str) -> Result<(), String> {
    let repo = image_repo(image);
    let ns = repo.split('/').next().unwrap_or("");
    if RESERVED_IMAGE_NAMESPACES.iter().any(|r| ns == *r || ns.starts_with(&format!("{r}-")) || ns.starts_with(&format!("{r}_"))) {
        return Err(format!("\"{image}\": image names under {}/ are reserved for the panel.", ns));
    }
    Ok(())
}

/// Named volume of a tenant: "<username>_<name>" (an already prefixed name is kept).
pub fn owner_volume(username: &str, name: &str) -> Result<String, String> {
    let ok = !name.is_empty() && name.len() <= 100 && name.chars().all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c));
    if !ok {
        return Err(format!("\"{name}\" is not a volume name."));
    }
    let prefix = format!("{username}_");
    Ok(if name.starts_with(&prefix) { name.to_string() } else { format!("{prefix}{name}") })
}

fn loopback(ip: &str) -> bool {
    let ip = ip.trim_start_matches('[').trim_end_matches(']');
    ip == "127.0.0.1" || ip == "::1" || ip == "localhost"
}

/// Host side of a published port for a tenant: loopback only, port >= 1024. Returns the host IP to bind.
pub fn tenant_host_ip(host_ip: Option<&str>, host_port: Option<u32>) -> Result<String, String> {
    if let Some(p) = host_port {
        if p != 0 && p < 1024 {
            return Err(format!("Port {p}: ports below 1024 are for administrators. Publish your site with a reverse proxy."));
        }
    }
    match host_ip {
        None | Some("") => Ok("127.0.0.1".into()),
        Some(ip) if loopback(ip) => Ok(ip.trim_start_matches('[').trim_end_matches(']').to_string()),
        Some(ip) => Err(format!("Ports may only listen on 127.0.0.1 (not {ip}); publish them with a reverse proxy.")),
    }
}

fn s(v: &str) -> Value {
    Value::String(v.to_string())
}

fn key<'a>(m: &'a Mapping, k: &str) -> Option<&'a Value> {
    m.get(s(k))
}

fn truthy(v: Option<&Value>) -> bool {
    match v {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(t)) => t == "true" || t == "yes",
        _ => false,
    }
}

/// Short port syntax "[ip:][host:]container[/proto]" → (ip, host, container_and_proto).
fn split_port(spec: &str) -> (Option<String>, Option<String>, String) {
    // IPv6 "[::1]:8080:80"
    if let Some(rest) = spec.strip_prefix('[') {
        if let Some((ip, after)) = rest.split_once("]:") {
            let (host, cont) = after.split_once(':').map(|(h, c)| (Some(h.to_string()), c.to_string())).unwrap_or((None, after.to_string()));
            return (Some(ip.to_string()), host, cont);
        }
    }
    let parts: Vec<&str> = spec.split(':').collect();
    match parts.len() {
        1 => (None, None, parts[0].to_string()),
        2 => (None, Some(parts[0].to_string()), parts[1].to_string()),
        _ => (Some(parts[..parts.len() - 2].join(":")), Some(parts[parts.len() - 2].to_string()), parts[parts.len() - 1].to_string()),
    }
}

fn first_port(range: &str) -> Option<u32> {
    range.split('-').next().and_then(|p| p.trim().parse().ok())
}

/// Rewrite one compose port entry for a tenant.
fn tenant_port_entry(v: &Value) -> Result<Value, String> {
    match v {
        Value::Number(n) => Ok(s(&format!("127.0.0.1::{n}"))),
        Value::String(spec) => {
            let (ip, host, cont) = split_port(spec);
            let host_port = host.as_deref().filter(|h| !h.is_empty()).and_then(first_port);
            let ip = tenant_host_ip(ip.as_deref(), host_port)?;
            let ip = if ip.contains(':') { format!("[{ip}]") } else { ip };
            Ok(s(&format!("{ip}:{}:{cont}", host.unwrap_or_default())))
        }
        Value::Mapping(m) => {
            let mut m = m.clone();
            let published = key(&m, "published").and_then(|p| match p {
                Value::Number(n) => n.as_u64().map(|x| x as u32),
                Value::String(t) => first_port(t),
                _ => None,
            });
            let ip = tenant_host_ip(key(&m, "host_ip").and_then(|x| x.as_str()), published)?;
            m.insert(s("host_ip"), s(&ip));
            Ok(Value::Mapping(m))
        }
        _ => Err("Unreadable port entry.".into()),
    }
}

/// Context passed to compose validation.
pub struct ComposeCtx<'a> {
    pub username: &'a str,
    /// folder of the compose file (relative paths resolve here)
    pub stack_dir: &'a Path,
    /// where bind mounts may point (tenant home, stack folder)
    pub bind_roots: Vec<PathBuf>,
    pub limits: Limits,
    /// also resolve symlinks of bind sources on this machine (off in unit tests)
    pub check_fs: bool,
}

impl ComposeCtx<'_> {
    fn resolve(&self, p: &str) -> Result<PathBuf, String> {
        if p.starts_with('~') {
            return Err(format!("\"{p}\": home-relative paths are not allowed."));
        }
        let joined = if p.starts_with('/') { p.to_string() } else { format!("{}/{}", self.stack_dir.display(), p) };
        normalize(&joined).ok_or_else(|| format!("\"{p}\" leaves the stack folder."))
    }

    /// A file the compose CLI reads (env_file, secrets, configs, build context): inside the stack folder.
    fn stack_file(&self, p: &str, what: &str) -> Result<(), String> {
        let full = self.resolve(p)?;
        if !is_inside(&full, self.stack_dir) {
            return Err(format!("{what} \"{p}\" must be inside the stack folder."));
        }
        if self.check_fs && full.exists() {
            canonical_inside(&full, &[self.stack_dir.to_path_buf()])?;
        }
        Ok(())
    }

    fn bind(&self, source: &str) -> Result<String, String> {
        let full = self.resolve(source)?;
        let full = bind_allowed(&full.display().to_string(), &self.bind_roots)?;
        if self.check_fs {
            canonical_inside(&full, &self.bind_roots)?;
        }
        Ok(full.display().to_string())
    }
}

const FORBIDDEN_SERVICE_KEYS: &[(&str, &str)] = &[
    ("privileged", "privileged mode"),
    ("cap_add", "extra capabilities (cap_add)"),
    ("devices", "host devices"),
    ("device_cgroup_rules", "device rules"),
    ("security_opt", "security_opt"),
    ("cgroup_parent", "cgroup_parent"),
    ("runtime", "another runtime"),
    ("userns_mode", "userns_mode"),
    ("gpus", "GPUs"),
    ("volumes_from", "volumes_from"),
    ("extends", "extends"),
    ("uts", "the host UTS namespace"),
    ("cgroup", "the host cgroup namespace"),
    ("isolation", "isolation"),
    ("oom_kill_disable", "oom_kill_disable"),
    // security review H1: "build" or "always" could replace an image tag other containers (or the panel) run
    ("pull_policy", "pull_policy"),
];

/// Validate a compose file for a tenant and return it rewritten (owner label, limits, loopback ports).
pub fn compose_for_tenant(yaml: &str, ctx: &ComposeCtx) -> Result<String, String> {
    let mut doc: Value = serde_yaml::from_str(yaml).map_err(|e| format!("YAML: {e}"))?;
    doc.apply_merge().map_err(|e| format!("YAML merge keys: {e}"))?;
    let Value::Mapping(root) = &mut doc else { return Err("A compose file is a mapping with a services section.".into()) };

    if key(root, "include").is_some() {
        return Err("\"include\" is not allowed.".into());
    }

    // top-level volumes: no external volumes of others, no driver options (a "local" bind in disguise)
    if let Some(Value::Mapping(vols)) = root.get_mut(s("volumes")) {
        for (name, def) in vols.iter() {
            let n = name.as_str().unwrap_or("");
            if let Value::Mapping(d) = def {
                if d.contains_key(s("driver_opts")) {
                    return Err(format!("Volume \"{n}\": driver_opts are not allowed."));
                }
                if let Some(drv) = key(d, "driver").and_then(|x| x.as_str()) {
                    if drv != "local" {
                        return Err(format!("Volume \"{n}\": driver \"{drv}\" is not allowed."));
                    }
                }
                let real = key(d, "name").and_then(|x| x.as_str()).unwrap_or(n);
                if (truthy(key(d, "external")) || key(d, "name").is_some()) && !real.starts_with(&format!("{}_", ctx.username)) {
                    return Err(format!("Volume \"{n}\": named or external volumes must start with \"{}_\".", ctx.username));
                }
            }
        }
    }
    if let Some(Value::Mapping(nets)) = root.get(s("networks")) {
        for (name, def) in nets {
            let n = name.as_str().unwrap_or("");
            if let Value::Mapping(d) = def {
                if let Some(drv) = key(d, "driver").and_then(|x| x.as_str()) {
                    if !["bridge", "overlay"].contains(&drv) {
                        return Err(format!("Network \"{n}\": driver \"{drv}\" is not allowed."));
                    }
                }
                let real = key(d, "name").and_then(|x| x.as_str()).unwrap_or(n);
                if (truthy(key(d, "external")) || key(d, "name").is_some()) && !real.starts_with(&format!("{}_", ctx.username)) {
                    return Err(format!("Network \"{n}\": named or external networks must start with \"{}_\".", ctx.username));
                }
            }
        }
    }
    for section in ["secrets", "configs"] {
        if let Some(Value::Mapping(items)) = root.get(s(section)) {
            for (name, def) in items {
                let n = name.as_str().unwrap_or("");
                if let Value::Mapping(d) = def {
                    if truthy(key(d, "external")) {
                        return Err(format!("{section} \"{n}\": external is not allowed."));
                    }
                    if let Some(f) = key(d, "file").and_then(|x| x.as_str()) {
                        ctx.stack_file(f, section)?;
                    }
                }
            }
        }
    }

    let Some(Value::Mapping(services)) = root.get_mut(s("services")) else { return Err("The compose file has no services.".into()) };
    if services.is_empty() {
        return Err("The compose file has no services.".into());
    }
    for (sname, svc) in services.iter_mut() {
        let sname = sname.as_str().unwrap_or("?").to_string();
        let Value::Mapping(svc) = svc else { return Err(format!("Service \"{sname}\" is not a mapping.")) };
        let err = |m: String| format!("Service \"{sname}\": {m}");

        for (k, label) in FORBIDDEN_SERVICE_KEYS {
            if let Some(v) = key(svc, k) {
                let harmless = matches!(v, Value::Bool(false) | Value::Null) || matches!(v, Value::Sequence(x) if x.is_empty());
                if !harmless {
                    return Err(err(format!("{label} is not allowed.")));
                }
            }
        }
        for k in ["pid", "ipc"] {
            if let Some(v) = key(svc, k).and_then(|x| x.as_str()) {
                if v == "host" || v.starts_with("container:") {
                    return Err(err(format!("{k}: {v} is not allowed.")));
                }
            }
        }
        if let Some(v) = key(svc, "network_mode").and_then(|x| x.as_str()) {
            if v == "host" || v.starts_with("container:") {
                return Err(err(format!("network_mode: {v} is not allowed.")));
            }
        }
        // env files and build contexts are read by the compose CLI on the host
        match key(svc, "env_file") {
            Some(Value::String(f)) => ctx.stack_file(f, "env_file").map_err(&err)?,
            Some(Value::Sequence(list)) => {
                for f in list {
                    let p = match f {
                        Value::String(p) => p.as_str(),
                        Value::Mapping(m) => key(m, "path").and_then(|x| x.as_str()).unwrap_or(""),
                        _ => "",
                    };
                    ctx.stack_file(p, "env_file").map_err(&err)?;
                }
            }
            _ => {}
        }
        // images: not the panel's names; a built image is named after its owner, so a build never replaces a tag
        // another tenant's (or the panel's) containers run (security review H1)
        let image = key(svc, "image").and_then(|x| x.as_str()).map(str::to_string);
        if let Some(i) = &image {
            tenant_image(i).map_err(&err)?;
        }
        if key(svc, "build").is_some_and(|b| !b.is_null()) {
            if let Some(i) = &image {
                let repo = image_repo(i);
                if !repo.starts_with(&format!("{}_", ctx.username)) || repo.contains('/') {
                    return Err(err(format!("an image built here must be named {}_<name> (not \"{i}\"): a build would replace that image for everyone.", ctx.username)));
                }
            }
        }
        match key(svc, "build") {
            Some(Value::String(c)) => ctx.stack_file(c, "build context").map_err(&err)?,
            Some(Value::Mapping(b)) => {
                let c = key(b, "context").and_then(|x| x.as_str()).unwrap_or(".");
                if !c.starts_with("https://") {
                    ctx.stack_file(c, "build context").map_err(&err)?;
                }
                if let Some(df) = key(b, "dockerfile").and_then(|x| x.as_str()) {
                    if df.starts_with('/') || df.split('/').any(|p| p == "..") {
                        return Err(err("the dockerfile must be inside the build context.".into()));
                    }
                }
                if b.contains_key(s("additional_contexts")) {
                    return Err(err("additional_contexts are not allowed.".into()));
                }
            }
            _ => {}
        }
        // volumes: binds inside the allowed folders only
        if let Some(Value::Sequence(vols)) = svc.get_mut(s("volumes")) {
            for v in vols.iter_mut() {
                match v {
                    Value::String(spec) => {
                        let mut parts = spec.splitn(2, ':');
                        let src = parts.next().unwrap_or("");
                        let rest = parts.next();
                        let is_bind = src.starts_with('/') || src.starts_with('.') || src.starts_with('~');
                        if is_bind {
                            let real = ctx.bind(src).map_err(&err)?;
                            *spec = match rest {
                                Some(r) => format!("{real}:{r}"),
                                None => real,
                            };
                        } else if rest.is_some() && src.contains('/') {
                            return Err(err(format!("\"{src}\" is not a volume name.")));
                        } else if src.contains("docker.sock") {
                            return Err(err("Mounting the Docker socket is not allowed.".into()));
                        }
                    }
                    Value::Mapping(m) => {
                        let ty = key(m, "type").and_then(|x| x.as_str()).unwrap_or("volume").to_string();
                        match ty.as_str() {
                            "bind" => {
                                let src = key(m, "source").and_then(|x| x.as_str()).unwrap_or("").to_string();
                                let real = ctx.bind(&src).map_err(&err)?;
                                m.insert(s("source"), s(&real));
                            }
                            "volume" | "tmpfs" => {}
                            other => return Err(err(format!("volume type \"{other}\" is not allowed."))),
                        }
                    }
                    _ => return Err(err("unreadable volume entry.".into())),
                }
            }
        }
        // ports: 127.0.0.1 only
        if let Some(Value::Sequence(ports)) = svc.get_mut(s("ports")) {
            for p in ports.iter_mut() {
                *p = tenant_port_entry(p).map_err(&err)?;
            }
        }
        // limits: replace whatever the file says
        for k in ["mem_limit", "memswap_limit", "cpus", "cpu_quota", "cpu_period", "cpu_count", "cpu_percent", "mem_reservation"] {
            svc.remove(s(k));
        }
        let deploy = svc.entry(s("deploy")).or_insert_with(|| Value::Mapping(Mapping::new()));
        if let Value::Mapping(d) = deploy {
            let resources = d.entry(s("resources")).or_insert_with(|| Value::Mapping(Mapping::new()));
            if let Value::Mapping(r) = resources {
                if let Some(Value::Mapping(res)) = r.get(s("reservations")) {
                    if res.contains_key(s("devices")) {
                        return Err(err("device reservations (GPUs) are not allowed.".into()));
                    }
                }
                let mut lim = Mapping::new();
                if ctx.limits.cpus > 0.0 {
                    lim.insert(s("cpus"), s(&format!("{}", ctx.limits.cpus)));
                }
                if ctx.limits.mem_mb > 0 {
                    lim.insert(s("memory"), s(&format!("{}M", ctx.limits.mem_mb)));
                }
                if lim.is_empty() {
                    r.remove(s("limits"));
                } else {
                    r.insert(s("limits"), Value::Mapping(lim));
                }
            }
        }
        // security review X2: no setuid/file-capability gain inside the container (the key itself is refused above)
        svc.insert(s("security_opt"), Value::Sequence(vec![s(NO_NEW_PRIVILEGES)]));
        // owner label (list or map form)
        let labels = svc.entry(s("labels")).or_insert_with(|| Value::Mapping(Mapping::new()));
        match labels {
            Value::Mapping(l) => {
                l.insert(s(OWNER_LABEL), s(ctx.username));
            }
            Value::Sequence(list) => {
                list.retain(|x| !x.as_str().is_some_and(|t| t.starts_with(&format!("{OWNER_LABEL}="))));
                list.push(s(&format!("{OWNER_LABEL}={}", ctx.username)));
            }
            _ => {
                *labels = Value::Mapping(Mapping::from_iter([(s(OWNER_LABEL), s(ctx.username))]));
            }
        }
    }
    serde_yaml::to_string(&doc).map_err(|e| e.to_string())
}

/// Bind sources of a compose file (absolute; relative ones resolved against `stack_dir`): what Docker will
/// resolve at the next start (security review X1). Sources with an unresolved `${...}` are skipped (admin files).
pub fn compose_bind_sources(yaml: &str, stack_dir: &Path) -> Vec<String> {
    let Ok(mut doc) = serde_yaml::from_str::<Value>(yaml) else { return Vec::new() };
    let _ = doc.apply_merge();
    let mut out = Vec::new();
    let Some(Value::Mapping(services)) = doc.get("services") else { return out };
    let mut push = |src: &str| {
        if src.is_empty() || src.contains('$') || src.starts_with('~') {
            return;
        }
        let joined = if src.starts_with('/') { src.to_string() } else { format!("{}/{}", stack_dir.display(), src) };
        if let Some(p) = normalize(&joined) {
            let p = p.display().to_string();
            if !out.contains(&p) {
                out.push(p);
            }
        }
    };
    for (_, svc) in services {
        let Some(Value::Sequence(vols)) = svc.get("volumes") else { continue };
        for v in vols {
            match v {
                Value::String(spec) => {
                    let src = spec.split(':').next().unwrap_or("");
                    if src.starts_with('/') || src.starts_with('.') {
                        push(src);
                    }
                }
                Value::Mapping(m) if key(m, "type").and_then(|x| x.as_str()) == Some("bind") => {
                    push(key(m, "source").and_then(|x| x.as_str()).unwrap_or(""));
                }
                _ => {}
            }
        }
    }
    out
}

/// Check a compose file is YAML with services (admins: no policy).
pub fn compose_parses(yaml: &str) -> Result<(), String> {
    let doc: Value = serde_yaml::from_str(yaml).map_err(|e| format!("YAML: {e}"))?;
    match doc.get("services") {
        Some(Value::Mapping(m)) if !m.is_empty() => Ok(()),
        _ => Err("The compose file has no services.".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx(dir: &str) -> ComposeCtx<'_> {
        ComposeCtx {
            username: "budi",
            stack_dir: Path::new(dir),
            bind_roots: vec![PathBuf::from("/var/www/users/budi"), PathBuf::from(dir)],
            limits: Limits { cpus: 1.0, mem_mb: 512 },
            check_fs: false,
        }
    }

    const DIR: &str = "/var/lib/neximus/stacks/budi/app";

    #[test]
    fn rewrites() {
        let y = "services:\n  web:\n    image: nginx\n    ports: ['8080:80', '9000', {target: 80, published: 8081}]\n    volumes: ['./data:/data', 'cache:/cache']\n    mem_limit: 8g\n    labels: [a=b]\nvolumes:\n  cache: {}\n";
        let out = compose_for_tenant(y, &ctx(DIR)).unwrap();
        assert!(out.contains("127.0.0.1:8080:80"), "{out}");
        assert!(out.contains("127.0.0.1::9000"));
        assert!(out.contains("host_ip: 127.0.0.1"));
        assert!(out.contains("/var/lib/neximus/stacks/budi/app/data:/data"));
        assert!(out.contains("cockpit.owner=budi"));
        assert!(out.contains("memory: 512M"));
        assert!(out.contains("no-new-privileges:true"), "{out}");
        assert!(!out.contains("8g"));
    }

    #[test]
    fn refuses() {
        let bad = [
            "services:\n  a:\n    image: x\n    privileged: true\n",
            "services:\n  a:\n    image: x\n    cap_add: [SYS_ADMIN]\n",
            "services:\n  a:\n    image: x\n    network_mode: host\n",
            "services:\n  a:\n    image: x\n    pid: host\n",
            "services:\n  a:\n    image: x\n    volumes: ['/etc:/x']\n",
            "services:\n  a:\n    image: x\n    volumes: ['../../other/x:/x']\n",
            "services:\n  a:\n    image: x\n    volumes: ['/var/run/docker.sock:/var/run/docker.sock']\n",
            "services:\n  a:\n    image: x\n    volumes: [{type: bind, source: /root, target: /r}]\n",
            "services:\n  a:\n    image: x\n    ports: ['0.0.0.0:8080:80']\n",
            "services:\n  a:\n    image: x\n    ports: ['80:80']\n",
            "services:\n  a:\n    image: x\n    env_file: /etc/neximus/secret.key\n",
            "services:\n  a:\n    image: x\nsecrets:\n  k:\n    file: /etc/shadow\n",
            "services:\n  a:\n    image: x\nvolumes:\n  v:\n    driver_opts: {type: none, o: bind, device: /}\n",
            "services:\n  a:\n    image: x\nvolumes:\n  v:\n    external: true\n    name: other_data\n",
            "include: [other.yml]\nservices:\n  a:\n    image: x\n",
            "services:\n  a:\n    image: x\n    volumes_from: [other]\n",
            // security review H1: the panel's images, a build replacing a shared tag, pull_policy
            "services:\n  a:\n    image: neximus/pure-ftpd:current\n",
            "services:\n  a:\n    image: docker.io/neximus/pure-ftpd\n",
            "services:\n  a:\n    image: cockpit-rollback/x:1\n",
            "services:\n  a:\n    image: nginx:1.27\n    build: .\n",
            "services:\n  a:\n    image: budi_app/../x\n    build: .\n",
            "services:\n  a:\n    image: budi_x\n    pull_policy: build\n    build: .\n",
            "services:\n  a:\n    image: nginx\n    pull_policy: always\n",
        ];
        for y in bad {
            assert!(compose_for_tenant(y, &ctx(DIR)).is_err(), "should refuse: {y}");
        }
        // allowed: home bind, privileged false
        let ok = "services:\n  a:\n    image: x\n    privileged: false\n    volumes: ['/var/www/users/budi/site:/site:ro']\n";
        assert!(compose_for_tenant(ok, &ctx(DIR)).is_ok());
        // a build named after its owner, or without a name (compose names it <project>-<service>)
        for ok in ["services:\n  a:\n    image: budi_app:1\n    build: .\n", "services:\n  a:\n    build: .\n"] {
            assert!(compose_for_tenant(ok, &ctx(DIR)).is_ok(), "{ok}");
        }
    }

    #[test]
    fn bind_sources_of_a_compose_file() {
        let y = "services:\n  a:\n    image: x\n    volumes: ['./data:/data', '/var/www/users/budi/site:/site:ro', 'named:/n', {type: bind, source: ../app/conf, target: /c}, '${HOME}/x:/h']\n  b:\n    image: y\n    volumes: ['./data:/again']\n";
        let got = compose_bind_sources(y, Path::new(DIR));
        assert_eq!(got, vec![format!("{DIR}/data"), "/var/www/users/budi/site".to_string(), format!("{DIR}/conf")]);
        assert!(compose_bind_sources("not: [yaml", Path::new(DIR)).is_empty());
    }

    #[test]
    fn reserved_images() {
        assert_eq!(image_repo("docker.io/library/Nginx:1.27@sha256:abc"), "nginx");
        assert_eq!(image_repo("localhost:5000/neximus/x:1"), "localhost:5000/neximus/x");
        assert_eq!(image_repo("neximus/pure-ftpd"), "neximus/pure-ftpd");
        for bad in ["neximus/pure-ftpd:current", "docker.io/neximus/pure-ftpd", "index.docker.io/neximus/x", "NEXIMUS/x", "cockpit-rollback/web:1", "cockpit/x", "neximus-foo/bar"] {
            assert!(tenant_image(bad).is_err(), "{bad}");
        }
        for ok in ["nginx", "ghcr.io/neximus/x", "neximusfan/x", "budi_app:1", "library/redis:7"] {
            assert!(tenant_image(ok).is_ok(), "{ok}");
        }
    }

    #[test]
    fn helpers() {
        assert_eq!(normalize("/a/b/../c").unwrap(), PathBuf::from("/a/c"));
        assert!(normalize("/../x").is_none());
        assert!(bind_allowed("/var/www/users/budi/x", &[PathBuf::from("/var/www/users/budi")]).is_ok());
        assert!(bind_allowed("/var/www/users/budiman/x", &[PathBuf::from("/var/www/users/budi")]).is_err());
        assert_eq!(owner_volume("budi", "data").unwrap(), "budi_data");
        assert_eq!(owner_volume("budi", "budi_data").unwrap(), "budi_data");
        assert!(tenant_host_ip(Some("0.0.0.0"), Some(8080)).is_err());
        assert!(tenant_host_ip(None, Some(80)).is_err());
        assert_eq!(tenant_host_ip(None, Some(8080)).unwrap(), "127.0.0.1");
        let mut tmp = std::env::temp_dir();
        tmp.push(format!("cockpit-policy-{}", std::process::id()));
        std::fs::create_dir_all(tmp.join("inside")).unwrap();
        std::os::unix::fs::symlink("/etc", tmp.join("escape")).unwrap();
        assert!(canonical_inside(&tmp.join("inside/new/dir"), &[tmp.clone()]).is_ok());
        assert!(canonical_inside(&tmp.join("escape/x"), &[tmp.clone()]).is_err());
        std::fs::remove_dir_all(&tmp).unwrap();
    }
}
