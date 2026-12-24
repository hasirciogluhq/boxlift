//! Reads the running server into a [`Spec`]. Never changes anything.

use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Path,
};

use anyhow::{Context, Result, bail};
use base64::{Engine, prelude::BASE64_STANDARD};
use serde_json::Value;

use crate::{
    secrets,
    spec::*,
    sys::{self, Ids},
};

const MAX_FILE_SIZE: u64 = 1024 * 1024;

/// Places where people add their own files. Files shipped by packages are skipped.
const CONFIG_ROOTS: &[&str] = &[
    "/etc/apt/sources.list",
    "/etc/apt/sources.list.d",
    "/etc/apt/preferences.d",
    "/etc/apt/keyrings",
    "/etc/apt/trusted.gpg.d",
    "/usr/share/keyrings",
    "/etc/systemd/system",
    "/etc/cron.d",
    "/etc/cron.hourly",
    "/etc/cron.daily",
    "/etc/cron.weekly",
    "/etc/cron.monthly",
    "/var/spool/cron/crontabs",
    "/etc/environment",
    "/etc/sysctl.d",
    "/etc/modules-load.d",
    "/etc/security/limits.d",
    "/etc/sudoers.d",
    "/etc/logrotate.d",
    "/etc/profile.d",
    "/etc/ssh/sshd_config.d",
    "/etc/docker",
    "/etc/ufw",
    "/etc/fail2ban",
    "/etc/nginx",
    "/etc/apache2",
    "/etc/caddy",
    "/etc/haproxy",
    "/etc/supervisor",
    "/etc/redis",
    "/etc/postgresql",
    "/etc/mysql",
];

/// Tied to one machine's disks, network or boot loader.
const MACHINE_SPECIFIC: &[&str] = &[
    "/etc/fstab",
    "/etc/hosts",
    "/etc/hostname",
    "/etc/default/grub",
    "/etc/grub.d",
    "/etc/netplan",
    "/etc/network",
    "/etc/cloud",
];

const MACHINE_PACKAGES: &[&str] = &[
    "linux-image",
    "linux-headers",
    "linux-modules",
    "linux-generic",
    "linux-virtual",
    "linux-aws",
    "linux-azure",
    "linux-gcp",
    "linux-oracle",
    "linux-kvm",
    "linux-cloud",
    "grub-",
    "shim-signed",
];

pub fn read_os() -> Result<Os> {
    let text = fs::read_to_string("/etc/os-release").context("cannot read /etc/os-release")?;
    let field = |key: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(key)?.strip_prefix('='))
            .map(|value| value.trim_matches('"').to_string())
            .unwrap_or_default()
    };
    Ok(Os {
        id: field("ID"),
        version: field("VERSION_ID"),
        arch: std::env::consts::ARCH.into(),
    })
}

pub fn scan() -> Result<Spec> {
    let os = read_os()?;
    if !matches!(os.id.as_str(), "ubuntu" | "debian") {
        bail!(
            "only Ubuntu and Debian are supported for now, this is '{}'",
            os.id
        );
    }

    let mut scanner = Scanner {
        files: BTreeMap::new(),
        review: Vec::new(),
        users: Ids::users()?,
        groups: Ids::groups()?,
    };
    let packages = Packages {
        apt: apt_packages()?,
        snap: snaps(),
    };
    let users = scanner.scan_users()?;
    scanner.scan_config()?;
    let docker = scanner.scan_docker()?;

    Ok(Spec {
        version: VERSION,
        os,
        review: scanner.review,
        timezone: timezone(),
        packages,
        users,
        services: services()?,
        docker,
        files: scanner.files.into_values().collect(),
    })
}

struct Scanner {
    files: BTreeMap<String, File>,
    review: Vec<Review>,
    users: Ids,
    groups: Ids,
}

impl Scanner {
    fn note(&mut self, item: impl Into<String>, reason: impl Into<String>) {
        self.review.push(Review {
            item: item.into(),
            reason: reason.into(),
        });
    }

    /// Adds one file. Returns false when it was left out.
    fn capture(&mut self, path: &str) -> Result<bool> {
        if self.files.contains_key(path) {
            return Ok(true);
        }
        let meta = fs::symlink_metadata(path).with_context(|| format!("cannot read {path}"))?;
        let mut file = File {
            path: path.into(),
            link: None,
            mode: None,
            owner: None,
            content: None,
            content_base64: None,
        };
        if meta.is_symlink() {
            file.link = Some(fs::read_link(path)?.to_string_lossy().into_owned());
        } else if !meta.is_file() {
            return Ok(false);
        } else if meta.len() > MAX_FILE_SIZE {
            self.note(path, "larger than 1 MiB, copy it by hand");
            return Ok(false);
        } else {
            let bytes = fs::read(path)?;
            if secrets::in_path(path) || secrets::in_text(&String::from_utf8_lossy(&bytes)) {
                self.note(path, "looks like it holds a secret, copy it by hand");
                return Ok(false);
            }
            let name = |ids: &Ids, id: u32| {
                ids.by_id
                    .get(&id)
                    .cloned()
                    .unwrap_or_else(|| id.to_string())
            };
            file.mode = Some(format!("{:04o}", meta.permissions().mode() & 0o7777));
            file.owner = Some(format!(
                "{}:{}",
                name(&self.users, meta.uid()),
                name(&self.groups, meta.gid())
            ));
            match String::from_utf8(bytes) {
                Ok(text) if !text.contains('\0') => file.content = Some(text),
                Ok(text) => file.content_base64 = Some(BASE64_STANDARD.encode(text)),
                Err(err) => file.content_base64 = Some(BASE64_STANDARD.encode(err.as_bytes())),
            }
        }
        self.files.insert(path.into(), file);
        Ok(true)
    }

    fn scan_users(&mut self) -> Result<Vec<User>> {
        let group_file = fs::read_to_string("/etc/group")?;
        let mut users = Vec::new();
        for line in fs::read_to_string("/etc/passwd")?.lines() {
            let cols: Vec<&str> = line.split(':').collect();
            let [name, _, uid, gid, _, home, shell] = cols[..] else {
                continue;
            };
            let (Ok(uid), Ok(gid)) = (uid.parse::<u32>(), gid.parse::<u32>()) else {
                continue;
            };
            if !(1000..60000).contains(&uid) {
                continue;
            }
            let groups = group_file
                .lines()
                .filter_map(|line| {
                    let cols: Vec<&str> = line.split(':').collect();
                    let member = cols.get(3)?.split(',').any(|user| user == name);
                    member.then(|| cols[0].to_string())
                })
                .collect();
            if Path::new(home).join(".ssh/authorized_keys").exists() {
                self.note(
                    format!("{home}/.ssh/authorized_keys"),
                    "SSH keys are not copied",
                );
            }
            users.push(User {
                name: name.into(),
                uid,
                gid,
                group: self
                    .groups
                    .by_id
                    .get(&gid)
                    .cloned()
                    .unwrap_or_else(|| name.into()),
                home: home.into(),
                shell: shell.into(),
                groups,
            });
        }
        Ok(users)
    }

    fn scan_config(&mut self) -> Result<()> {
        let mut paths = changed_conffiles()?;
        let owned = package_files()?;
        for root in CONFIG_ROOTS {
            walk(Path::new(root), &owned, &mut paths);
        }
        for path in paths {
            if MACHINE_SPECIFIC
                .iter()
                .any(|prefix| Path::new(&path).starts_with(prefix))
            {
                self.note(
                    path,
                    "changed on this server but specific to this machine, not copied",
                );
            } else {
                self.capture(&path)?;
            }
        }
        Ok(())
    }

    fn scan_docker(&mut self) -> Result<Docker> {
        let mut docker = Docker::default();
        let ids = match sys::output("docker", &["ps", "-q", "--no-trunc"]) {
            Ok(ids) => ids,
            Err(err) => {
                if Path::new("/usr/bin/docker").exists() {
                    self.note("docker", format!("could not be scanned: {err}"));
                }
                return Ok(docker);
            }
        };
        let mut compose: BTreeMap<String, Compose> = BTreeMap::new();
        for id in ids.lines() {
            let info = inspect(&["inspect", id])?;
            let labels = &info["Config"]["Labels"];
            if let Some(project) = labels["com.docker.compose.project"].as_str() {
                if !compose.contains_key(project) {
                    let found = self.compose_project(project, labels)?;
                    compose.insert(project.into(), found);
                }
            } else if let Some(container) = self.container(&info)? {
                docker.containers.push(container);
            }
            self.note_volumes(&info);
        }
        docker.compose = compose.into_values().collect();
        docker.containers.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(docker)
    }

    fn compose_project(&mut self, name: &str, labels: &Value) -> Result<Compose> {
        let label = |key: &str| {
            labels[format!("com.docker.compose.project.{key}")]
                .as_str()
                .unwrap_or_default()
        };
        let dir = label("working_dir").to_string();
        let files: Vec<String> = label("config_files")
            .split(',')
            .filter(|f| !f.is_empty())
            .map(Into::into)
            .collect();
        let mut requires = Vec::new();
        for file in &files {
            if !Path::new(file).exists() {
                self.note(file, "compose file no longer exists on this server");
                requires.push(file.clone());
            } else if !self.capture(file)? {
                requires.push(file.clone());
            }
        }
        let env = format!("{dir}/.env");
        if Path::new(&env).exists() {
            self.note(&env, "looks like it holds a secret, copy it by hand");
            requires.push(env);
        }
        self.note(
            format!("compose project {name}"),
            format!("only the compose files are copied, not build folders or other files in {dir}"),
        );
        Ok(Compose {
            name: name.into(),
            dir,
            files,
            requires,
        })
    }

    fn container(&mut self, info: &Value) -> Result<Option<Container>> {
        let name = text(&info["Name"]).trim_start_matches('/').to_string();
        let config = &info["Config"];
        let host = &info["HostConfig"];
        let image = text(&config["Image"]);
        let item = format!("container {name}");

        let base = inspect(&["image", "inspect", &text(&info["Image"])])?;
        if strings(&base["RepoDigests"]).is_empty() {
            self.note(
                &item,
                format!("image {image} was built here, push it to a registry first"),
            );
        }

        let entrypoint = changed(&config["Entrypoint"], &base["Config"]["Entrypoint"]);
        let command = changed(&config["Cmd"], &base["Config"]["Cmd"]);
        if secrets::in_text(&entrypoint.join(" ")) || secrets::in_text(&command.join(" ")) {
            self.note(&item, "its command line holds a secret, not copied");
            return Ok(None);
        }
        let mode = text(&host["NetworkMode"]);
        if mode.starts_with("container:") {
            self.note(&item, "shares another container's network, not copied");
            return Ok(None);
        }
        let set = |key: &str| match &host[key] {
            Value::Array(list) => !list.is_empty(),
            Value::Object(map) => !map.is_empty(),
            Value::Number(number) => number.as_f64() != Some(0.0),
            _ => false,
        };
        let unsupported: Vec<&str> = [
            "Devices",
            "DeviceRequests",
            "Memory",
            "NanoCpus",
            "ExtraHosts",
            "Dns",
            "Tmpfs",
            "Sysctls",
            "CapDrop",
            "SecurityOpt",
        ]
        .into_iter()
        .filter(|key| set(key))
        .collect();
        if !unsupported.is_empty() {
            self.note(
                &item,
                format!("options not copied: {}", unsupported.join(", ")),
            );
        }

        let image_env = strings(&base["Config"]["Env"]);
        let env = strings(&config["Env"])
            .into_iter()
            .filter(|entry| !image_env.contains(entry))
            .filter_map(|entry| Some((entry.split_once('=')?.0.to_string(), None)))
            .collect();

        let mut ports = Vec::new();
        for (port, bindings) in host["PortBindings"].as_object().into_iter().flatten() {
            for binding in bindings.as_array().into_iter().flatten() {
                let (ip, host_port) = (text(&binding["HostIp"]), text(&binding["HostPort"]));
                ports.push(match ip.as_str() {
                    "" => format!("{host_port}:{port}"),
                    ip if ip.contains(':') => format!("[{ip}]:{host_port}:{port}"),
                    ip => format!("{ip}:{host_port}:{port}"),
                });
            }
        }

        let mut volumes = Vec::new();
        for mount in info["Mounts"].as_array().into_iter().flatten() {
            let target = text(&mount["Destination"]);
            let suffix = if mount["RW"] == Value::Bool(false) {
                ":ro"
            } else {
                ""
            };
            match text(&mount["Type"]).as_str() {
                "bind" => volumes.push(format!("{}:{target}{suffix}", text(&mount["Source"]))),
                "volume" if is_anonymous(&text(&mount["Name"])) => volumes.push(target),
                "volume" => volumes.push(format!("{}:{target}{suffix}", text(&mount["Name"]))),
                _ => {}
            }
        }

        let networks = match mode.as_str() {
            "host" | "none" => vec![mode],
            _ => info["NetworkSettings"]["Networks"]
                .as_object()
                .into_iter()
                .flatten()
                .map(|(network, _)| network.clone())
                .filter(|network| network != "bridge")
                .collect(),
        };
        let policy = &host["RestartPolicy"];
        let restart = match (
            text(&policy["Name"]).as_str(),
            policy["MaximumRetryCount"].as_u64(),
        ) {
            ("" | "no", _) => None,
            ("on-failure", Some(count)) if count > 0 => Some(format!("on-failure:{count}")),
            (name, _) => Some(name.to_string()),
        };
        let user = Some(text(&config["User"]))
            .filter(|user| !user.is_empty() && *user != text(&base["Config"]["User"]));

        Ok(Some(Container {
            name,
            image,
            restart,
            ports,
            volumes,
            networks,
            env,
            user,
            entrypoint,
            command,
            privileged: host["Privileged"] == Value::Bool(true),
            cap_add: strings(&host["CapAdd"]),
        }))
    }

    fn note_volumes(&mut self, info: &Value) {
        let name = text(&info["Name"]).trim_start_matches('/').to_string();
        let sources: Vec<String> = info["Mounts"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|mount| match text(&mount["Type"]).as_str() {
                "volume" => format!("volume {}", text(&mount["Name"])),
                _ => text(&mount["Source"]),
            })
            .filter(|source| !source.is_empty() && source != "/var/run/docker.sock")
            .collect();
        if !sources.is_empty() {
            self.note(
                format!("container {name}"),
                format!("data not copied: {}", sources.join(", ")),
            );
        }
    }
}

fn inspect(args: &[&str]) -> Result<Value> {
    let list: Value = serde_json::from_str(&sys::output("docker", args)?)?;
    Ok(list[0].clone())
}

fn text(value: &Value) -> String {
    value.as_str().unwrap_or_default().to_string()
}

fn strings(value: &Value) -> Vec<String> {
    value.as_array().into_iter().flatten().map(text).collect()
}

/// The container's value when it differs from what the image already sets.
fn changed(container: &Value, image: &Value) -> Vec<String> {
    let value = strings(container);
    if value == strings(image) {
        Vec::new()
    } else {
        value
    }
}

fn is_anonymous(volume: &str) -> bool {
    volume.len() == 64 && volume.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn apt_packages() -> Result<BTreeMap<String, String>> {
    let manual: HashSet<String> = sys::output("apt-mark", &["showmanual"])?
        .lines()
        .map(Into::into)
        .collect();
    // Every Debian system already has the "required" ones.
    let format = "${db:Status-Status}:${Priority}\t${binary:Package}\t${Version}\n";
    let installed = sys::output("dpkg-query", &["-W", "-f", format])?;
    Ok(installed
        .lines()
        .filter_map(|line| {
            let (status, rest) = line.split_once('\t')?;
            if !status.starts_with("installed:") || status == "installed:required" {
                return None;
            }
            let (name, version) = rest.split_once('\t')?;
            // dpkg writes "libc6:amd64" where apt-mark writes "libc6".
            let short = name.split(':').next()?;
            let name = if manual.contains(name) { name } else { short };
            let skip = MACHINE_PACKAGES
                .iter()
                .any(|prefix| name.starts_with(prefix));
            (manual.contains(name) && !skip).then(|| (name.into(), version.into()))
        })
        .collect())
}

fn snaps() -> Vec<Snap> {
    let Ok(list) = sys::output("snap", &["list"]) else {
        return Vec::new();
    };
    list.lines()
        .skip(1)
        .filter_map(|line| {
            let cols: Vec<&str> = line.split_whitespace().collect();
            let [name, _, _, channel, _, notes] = cols[..] else {
                return None;
            };
            // Bases and snapd itself are installed on demand.
            if notes
                .split(',')
                .any(|note| matches!(note, "base" | "snapd"))
            {
                return None;
            }
            Some(Snap {
                name: name.into(),
                channel: channel.into(),
                classic: notes.split(',').any(|note| note == "classic"),
            })
        })
        .collect()
}

fn services() -> Result<Vec<String>> {
    if !sys::has_systemd() {
        return Ok(Vec::new());
    }
    let list = sys::output(
        "systemctl",
        &[
            "list-unit-files",
            "--type=service,timer,socket",
            "--state=enabled",
            "--no-legend",
            "--plain",
        ],
    )?;
    let units: BTreeSet<String> = list
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .filter(|unit| !unit.contains("@.") && !unit.starts_with("snap"))
        .map(Into::into)
        .collect();
    Ok(units.into_iter().collect())
}

fn timezone() -> Option<String> {
    let target = fs::canonicalize("/etc/localtime").ok()?;
    Some(
        target
            .to_str()?
            .strip_prefix("/usr/share/zoneinfo/")?
            .to_string(),
    )
}

/// Config files that came with a package and were edited afterwards.
fn changed_conffiles() -> Result<BTreeSet<String>> {
    let mut changed = BTreeSet::new();
    let format = "${Conffiles}\n";
    let mut known: Vec<(String, String)> = sys::output("dpkg-query", &["-W", "-f", format])?
        .lines()
        .filter(|line| !line.ends_with(" obsolete"))
        .filter_map(|line| line.trim().split_once(' '))
        .map(|(path, hash)| (hash.to_string(), path.to_string()))
        .collect();
    // Files such as sshd_config are tracked by ucf instead of dpkg.
    let ucf = fs::read_to_string("/var/lib/ucf/hashfile").unwrap_or_default();
    known.extend(ucf.lines().filter_map(|line| {
        let (hash, path) = line.split_once(' ')?;
        Some((hash.to_string(), path.trim().to_string()))
    }));
    for (hash, path) in known {
        if let Ok(bytes) = fs::read(&path)
            && format!("{:x}", md5::compute(bytes)) != hash
        {
            changed.insert(path);
        }
    }
    Ok(changed)
}

fn package_files() -> Result<HashSet<String>> {
    let mut owned = HashSet::new();
    for entry in fs::read_dir("/var/lib/dpkg/info")? {
        let path = entry?.path();
        if path.extension().is_some_and(|ext| ext == "list") {
            owned.extend(fs::read_to_string(path)?.lines().map(String::from));
        }
    }
    Ok(owned)
}

fn walk(path: &Path, owned: &HashSet<String>, found: &mut BTreeSet<String>) {
    let (Ok(meta), Some(text)) = (fs::symlink_metadata(path), path.to_str()) else {
        return;
    };
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    if meta.is_dir() {
        // Enabled units are listed under `services`.
        if name.ends_with(".wants") || name.ends_with(".requires") {
            return;
        }
        for entry in fs::read_dir(path).into_iter().flatten().flatten() {
            walk(&entry.path(), owned, found);
        }
        return;
    }
    if text.starts_with("/etc/systemd/system/") {
        let masked = fs::read_link(path).is_ok_and(|target| target == Path::new("/dev/null"));
        if name.starts_with("snap") || (meta.is_symlink() && !masked) {
            return;
        }
    }
    if !owned.contains(text) {
        found.insert(text.into());
    }
}
