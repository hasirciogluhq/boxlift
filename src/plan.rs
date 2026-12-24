//! Compares a [`Spec`] with this machine and lists what has to change.

use std::{collections::HashMap, fmt, fs, path::Path};

use anyhow::{Result, bail};

use crate::{
    scan,
    spec::*,
    sys::{self, Ids},
};

pub enum Action {
    WriteFile { file: File, exists: bool },
    AptUpdate,
    AptInstall(Vec<String>),
    SnapInstall(Snap),
    CreateUser(User),
    AddToGroups { user: String, groups: Vec<String> },
    SetTimezone(String),
    ReloadSystemd,
    EnableService(String),
    ComposeUp(Compose),
    RunContainer(Container),
}

impl fmt::Display for Action {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::WriteFile { file, exists: true } => write!(f, "~ replace file {}", file.path),
            Self::WriteFile { file, .. } => write!(f, "+ create file {}", file.path),
            Self::AptUpdate => write!(f, "~ refresh apt package lists"),
            Self::AptInstall(names) => write!(f, "+ install packages: {}", names.join(" ")),
            Self::SnapInstall(snap) => write!(f, "+ install snap {} ({})", snap.name, snap.channel),
            Self::CreateUser(user) => {
                write!(f, "+ create user {} (uid {}", user.name, user.uid)?;
                if !user.groups.is_empty() {
                    write!(f, ", groups {}", user.groups.join(","))?;
                }
                write!(f, ")")
            }
            Self::AddToGroups { user, groups } => {
                write!(f, "~ add user {user} to {}", groups.join(","))
            }
            Self::SetTimezone(zone) => write!(f, "~ set timezone to {zone}"),
            Self::ReloadSystemd => write!(f, "~ reload systemd units"),
            Self::EnableService(unit) => write!(f, "+ enable and start {unit}"),
            Self::ComposeUp(project) => write!(f, "+ start compose project {}", project.name),
            Self::RunContainer(container) => {
                write!(
                    f,
                    "+ run container {} ({})",
                    container.name, container.image
                )?;
                if container.privileged {
                    write!(f, " PRIVILEGED")?;
                }
                Ok(())
            }
        }
    }
}

pub struct Plan {
    pub actions: Vec<Action>,
    /// Things that cannot be done until the user fixes something.
    pub blocked: Vec<Review>,
}

/// Lines of `container.KEY=value`.
pub fn load_secrets(path: Option<&Path>) -> Result<HashMap<String, String>> {
    let Some(path) = path else {
        return Ok(HashMap::new());
    };
    let mut values = HashMap::new();
    for (number, line) in fs::read_to_string(path)?.lines().enumerate() {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            bail!(
                "{}:{}: expected container.KEY=value",
                path.display(),
                number + 1
            );
        };
        values.insert(key.trim().to_string(), value.to_string());
    }
    Ok(values)
}

pub fn build(spec: &Spec, secrets: &HashMap<String, String>, force: bool) -> Result<Plan> {
    let os = scan::read_os()?;
    if os != spec.os && !force {
        let show = |os: &Os| format!("{} {} {}", os.id, os.version, os.arch);
        bail!(
            "the file is from {} but this machine is {}, use --force to go on anyway",
            show(&spec.os),
            show(&os)
        );
    }
    let now = scan::scan()?;
    let mut actions = Vec::new();
    let mut blocked = Vec::new();

    let (apt_files, other_files): (Vec<_>, Vec<_>) = spec
        .files
        .iter()
        .filter(|file| !is_current(file))
        .cloned()
        .partition(|f| {
            f.path.starts_with("/etc/apt/") || f.path.starts_with("/usr/share/keyrings/")
        });
    let write = |file: File| {
        let exists = fs::symlink_metadata(&file.path).is_ok();
        Action::WriteFile { file, exists }
    };

    // Package sources first, so the packages below can be found.
    let missing: Vec<String> = spec
        .packages
        .apt
        .keys()
        .filter(|name| !is_installed(name))
        .cloned()
        .collect();
    let refresh = !apt_files.is_empty() || !missing.is_empty();
    actions.extend(apt_files.into_iter().map(write));
    if refresh {
        actions.push(Action::AptUpdate);
    }
    if !missing.is_empty() {
        actions.push(Action::AptInstall(missing));
    }

    // Users come after packages, which bring groups such as "docker".
    let user_ids = Ids::users()?;
    let group_ids = Ids::groups()?;
    for user in &spec.users {
        if user_ids.by_name.contains_key(&user.name) {
            let current = now.users.iter().find(|u| u.name == user.name);
            let groups: Vec<String> = user
                .groups
                .iter()
                .filter(|group| !current.is_some_and(|u| u.groups.contains(group)))
                .cloned()
                .collect();
            if !groups.is_empty() {
                actions.push(Action::AddToGroups {
                    user: user.name.clone(),
                    groups,
                });
            }
            continue;
        }
        let taken = user_ids
            .by_id
            .get(&user.uid)
            .map(|name| format!("uid {} is {name}", user.uid));
        let group_taken = group_ids
            .by_id
            .get(&user.gid)
            .filter(|name| **name != user.group)
            .map(|name| format!("gid {} is {name}", user.gid));
        match taken.or(group_taken) {
            Some(owner) => blocked.push(Review {
                item: format!("user {}", user.name),
                reason: format!("{owner} on this machine, change the id in the file"),
            }),
            None => actions.push(Action::CreateUser(user.clone())),
        }
    }

    let units_change = other_files
        .iter()
        .any(|f| f.path.starts_with("/etc/systemd/system/"));
    actions.extend(other_files.into_iter().map(write));
    if let Some(zone) = &spec.timezone
        && now.timezone.as_ref() != Some(zone)
    {
        actions.push(Action::SetTimezone(zone.clone()));
    }
    for snap in &spec.packages.snap {
        if !now.packages.snap.iter().any(|s| s.name == snap.name) {
            actions.push(Action::SnapInstall(snap.clone()));
        }
    }

    let services: Vec<_> = spec
        .services
        .iter()
        .filter(|s| !now.services.contains(s))
        .collect();
    if sys::has_systemd() {
        if units_change {
            actions.push(Action::ReloadSystemd);
        }
        actions.extend(services.into_iter().cloned().map(Action::EnableService));
    } else if !services.is_empty() {
        blocked.push(Review {
            item: format!("{} services", services.len()),
            reason: "systemd is not running on this machine".into(),
        });
    }

    for project in &spec.docker.compose {
        if now.docker.compose.iter().any(|p| p.name == project.name) {
            continue;
        }
        let missing: Vec<&str> = project
            .requires
            .iter()
            .filter(|path| !Path::new(path).exists())
            .map(String::as_str)
            .collect();
        if missing.is_empty() {
            actions.push(Action::ComposeUp(project.clone()));
        } else {
            blocked.push(Review {
                item: format!("compose project {}", project.name),
                reason: format!("copy these files here first: {}", missing.join(", ")),
            });
        }
    }
    for container in &spec.docker.containers {
        if sys::succeeds("docker", &["container", "inspect", &container.name]) {
            continue;
        }
        let mut container = container.clone();
        let mut missing = Vec::new();
        for (key, value) in container
            .env
            .iter_mut()
            .filter(|(_, value)| value.is_none())
        {
            let full = format!("{}.{key}", container.name);
            match secrets.get(&full) {
                Some(found) => *value = Some(found.clone()),
                None => missing.push(full),
            }
        }
        if missing.is_empty() {
            actions.push(Action::RunContainer(container));
        } else {
            blocked.push(Review {
                item: format!("container {}", container.name),
                reason: format!("add to the --secrets file: {}", missing.join(", ")),
            });
        }
    }
    Ok(Plan { actions, blocked })
}

fn is_installed(package: &str) -> bool {
    sys::output(
        "dpkg-query",
        &["-W", "-f", "${db:Status-Status}\n", package],
    )
    .is_ok_and(|status| status.lines().any(|line| line == "installed"))
}

fn is_current(file: &File) -> bool {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    if let Some(link) = &file.link {
        return fs::read_link(&file.path).is_ok_and(|target| target == Path::new(link));
    }
    let Ok(meta) = fs::symlink_metadata(&file.path) else {
        return false;
    };
    let same_mode = file.mode.as_ref().is_none_or(|mode| {
        u32::from_str_radix(mode, 8).is_ok_and(|mode| mode == meta.permissions().mode() & 0o7777)
    });
    let same_owner = file.owner.as_ref().is_none_or(|owner| {
        crate::apply::resolve_owner(owner).is_ok_and(|ids| ids == (meta.uid(), meta.gid()))
    });
    meta.is_file()
        && same_mode
        && same_owner
        && crate::apply::file_bytes(file)
            .is_ok_and(|want| fs::read(&file.path).is_ok_and(|have| have == want))
}
