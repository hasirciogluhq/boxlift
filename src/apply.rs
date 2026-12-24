//! Carries out a plan. Adds and replaces things, never removes them.

use std::{
    fs,
    io::Write,
    os::unix::fs::{OpenOptionsExt, PermissionsExt, chown, symlink},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail};
use base64::{Engine, prelude::BASE64_STANDARD};

use crate::{
    plan::Action,
    spec::*,
    sys::{self, Ids},
};

pub struct Applier {
    /// Replaced files are kept here.
    pub backup: PathBuf,
}

impl Applier {
    pub fn new() -> Result<Self> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        Ok(Self {
            backup: format!("/var/lib/boxlift/backup/{now}").into(),
        })
    }

    pub fn run(&self, action: &Action) -> Result<()> {
        match action {
            Action::WriteFile { file, .. } => self.write_file(file),
            Action::AptUpdate => sys::run("apt-get", &["update"]),
            Action::AptInstall(names) => apt_install(names),
            Action::SnapInstall(snap) => {
                let channel = format!("--channel={}", snap.channel);
                let mut args = vec!["install", snap.name.as_str(), channel.as_str()];
                if snap.classic {
                    args.push("--classic");
                }
                sys::run("snap", &args)
            }
            Action::CreateUser(user) => create_user(user),
            Action::AddToGroups { user, groups } => add_to_groups(user, groups),
            Action::SetTimezone(zone) => set_timezone(zone),
            Action::ReloadSystemd => sys::run("systemctl", &["daemon-reload"]),
            Action::EnableService(unit) => sys::run("systemctl", &["enable", "--now", "--", unit]),
            Action::ComposeUp(project) => compose_up(project),
            Action::RunContainer(container) => run_container(container),
        }
    }

    fn write_file(&self, file: &File) -> Result<()> {
        let path = Path::new(&file.path);
        let parent = path.parent().context("file has no parent folder")?;
        fs::create_dir_all(parent)?;
        self.keep_old(path)?;

        // Written next to the target and renamed, so readers never see half a file.
        let temp = parent.join(format!(".boxlift-{}", std::process::id()));
        let _ = fs::remove_file(&temp);
        let result = write_temp(file, &temp).and_then(|()| Ok(fs::rename(&temp, path)?));
        if result.is_err() {
            let _ = fs::remove_file(&temp);
        }
        result
    }

    fn keep_old(&self, path: &Path) -> Result<()> {
        let Ok(meta) = fs::symlink_metadata(path) else {
            return Ok(());
        };
        if meta.is_dir() {
            bail!("{} is a folder on this machine", path.display());
        }
        let copy = self.backup.join(path.strip_prefix("/")?);
        fs::create_dir_all(copy.parent().context("backup has no parent folder")?)?;
        fs::set_permissions(&self.backup, fs::Permissions::from_mode(0o700))?;
        let (from, to) = (path.to_string_lossy(), copy.to_string_lossy());
        sys::run("cp", &["-a", "--", &from, &to])
    }
}

fn write_temp(file: &File, temp: &Path) -> Result<()> {
    if let Some(link) = &file.link {
        return Ok(symlink(link, temp)?);
    }
    let mode = file.mode.as_deref().unwrap_or("0644");
    let mode = u32::from_str_radix(mode, 8).with_context(|| format!("bad mode {mode}"))?;
    let mut out = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(temp)?;
    out.write_all(&file_bytes(file)?)?;
    out.sync_all()?;
    let (uid, gid) = resolve_owner(file.owner.as_deref().unwrap_or("root:root"))?;
    chown(temp, Some(uid), Some(gid))?;
    // After chown, which clears the setuid bits.
    Ok(fs::set_permissions(temp, fs::Permissions::from_mode(mode))?)
}

pub fn file_bytes(file: &File) -> Result<Vec<u8>> {
    match (&file.content, &file.content_base64) {
        (Some(text), _) => Ok(text.clone().into_bytes()),
        (_, Some(encoded)) => Ok(BASE64_STANDARD.decode(encoded)?),
        _ => bail!("{} has no content", file.path),
    }
}

pub fn resolve_owner(owner: &str) -> Result<(u32, u32)> {
    let (user, group) = owner.split_once(':').context("owner must be user:group")?;
    let find = |ids: Ids, name: &str| {
        ids.by_name
            .get(name)
            .copied()
            .or_else(|| name.parse().ok())
            .with_context(|| format!("'{name}' does not exist on this machine"))
    };
    Ok((find(Ids::users()?, user)?, find(Ids::groups()?, group)?))
}

/// Keeps packages from starting their services before the config files are in place.
struct NoAutostart {
    created: bool,
}

impl NoAutostart {
    const PATH: &str = "/usr/sbin/policy-rc.d";
    const SCRIPT: &str = "#!/bin/sh\n# Temporary, written by boxlift.\nexit 101\n";

    fn new() -> Result<Self> {
        // A file with our text is left over from an interrupted run and can be reused.
        let created = fs::read_to_string(Self::PATH).map_or(true, |text| text == Self::SCRIPT);
        if created {
            fs::write(Self::PATH, Self::SCRIPT)?;
            fs::set_permissions(Self::PATH, fs::Permissions::from_mode(0o755))?;
        }
        Ok(Self { created })
    }
}

impl Drop for NoAutostart {
    fn drop(&mut self) {
        if self.created {
            let _ = fs::remove_file(Self::PATH);
        }
    }
}

fn apt_install(names: &[String]) -> Result<()> {
    let _guard = NoAutostart::new()?;
    let install = |names: &[String]| {
        let mut args = vec![
            "install",
            "-y",
            "-o",
            "Dpkg::Options::=--force-confold",
            "--",
        ];
        args.extend(names.iter().map(String::as_str));
        sys::run("apt-get", &args)
    };
    if install(names).is_ok() {
        return Ok(());
    }
    // One unknown package fails the whole batch, so find out which.
    println!("  batch install failed, trying packages one by one");
    let failed: Vec<&str> = names
        .iter()
        .filter(|name| install(std::slice::from_ref(name)).is_err())
        .map(String::as_str)
        .collect();
    if !failed.is_empty() {
        bail!("could not install: {}", failed.join(" "));
    }
    Ok(())
}

fn create_user(user: &User) -> Result<()> {
    let (uid, gid) = (user.uid.to_string(), user.gid.to_string());
    if !Ids::groups()?.by_name.contains_key(&user.group) {
        sys::run("groupadd", &["-g", &gid, "--", &user.group])?;
    }
    // No password is set, so the account can only be used with an SSH key or sudo.
    sys::run(
        "useradd",
        &[
            "-m",
            "-u",
            &uid,
            "-g",
            &user.group,
            "-d",
            &user.home,
            "-s",
            &user.shell,
            "--",
            &user.name,
        ],
    )?;
    add_to_groups(&user.name, &user.groups)
}

fn add_to_groups(user: &str, groups: &[String]) -> Result<()> {
    if groups.is_empty() {
        return Ok(());
    }
    let known = Ids::groups()?;
    for group in groups
        .iter()
        .filter(|group| !known.by_name.contains_key(*group))
    {
        sys::run("groupadd", &["--", group])?;
    }
    sys::run("usermod", &["-aG", &groups.join(","), "--", user])
}

fn set_timezone(zone: &str) -> Result<()> {
    let source = format!("/usr/share/zoneinfo/{zone}");
    if !Path::new(&source).is_file() {
        bail!("unknown timezone {zone}");
    }
    sys::run("ln", &["-sfn", &source, "/etc/localtime"])?;
    Ok(fs::write("/etc/timezone", format!("{zone}\n"))?)
}

fn compose_up(project: &Compose) -> Result<()> {
    let mut args = vec![
        "compose",
        "-p",
        &project.name,
        "--project-directory",
        &project.dir,
    ];
    for file in &project.files {
        args.extend(["-f", file]);
    }
    args.extend(["up", "-d"]);
    sys::run("docker", &args)
}

fn run_container(container: &Container) -> Result<()> {
    let builtin = ["host", "none", "bridge"];
    for network in container
        .networks
        .iter()
        .filter(|n| !builtin.contains(&n.as_str()))
    {
        if !sys::succeeds("docker", &["network", "inspect", network]) {
            sys::run("docker", &["network", "create", network])?;
        }
    }

    let mut args: Vec<&str> = vec!["create", "--name", &container.name];
    if let Some(restart) = &container.restart {
        args.extend(["--restart", restart]);
    }
    if let Some(user) = &container.user {
        args.extend(["--user", user]);
    }
    if let Some(network) = container.networks.first() {
        args.extend(["--network", network]);
    }
    for port in &container.ports {
        args.extend(["-p", port]);
    }
    for volume in &container.volumes {
        args.extend(["-v", volume]);
    }
    for cap in &container.cap_add {
        args.extend(["--cap-add", cap]);
    }
    if container.privileged {
        args.push("--privileged");
    }
    // Values go through stdin so they never show up in the process list.
    let mut env = String::new();
    for (key, value) in &container.env {
        let value = value.as_deref().unwrap_or_default();
        if value.contains('\n') {
            bail!("{key} has more than one line, docker cannot take that from an env file");
        }
        env += &format!("{key}={value}\n");
    }
    if !env.is_empty() {
        args.extend(["--env-file", "/dev/stdin"]);
    }
    if let Some(entrypoint) = container.entrypoint.first() {
        args.extend(["--entrypoint", entrypoint]);
    }
    args.push(&container.image);
    // docker takes one word as entrypoint, the rest goes in front of the command.
    args.extend(container.entrypoint.iter().skip(1).map(String::as_str));
    args.extend(container.command.iter().map(String::as_str));
    sys::run_with_stdin("docker", &args, (!env.is_empty()).then_some(env.as_str()))?;

    for network in container.networks.iter().skip(1) {
        sys::run("docker", &["network", "connect", network, &container.name])?;
    }
    sys::run("docker", &["start", &container.name])
}
