//! Small helpers around processes and the user database.

use std::{
    collections::HashMap,
    fs,
    io::Write,
    process::{Command, Stdio},
};

use anyhow::{Context, Result, bail};

/// Runs a command and returns stdout. Fails on a non-zero exit code.
pub fn output(program: &str, args: &[&str]) -> Result<String> {
    let out = Command::new(program)
        .args(args)
        .env("LC_ALL", "C")
        .output()
        .with_context(|| format!("cannot run {program}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!("{program} {}: {}", args.join(" "), stderr.trim());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

pub fn succeeds(program: &str, args: &[&str]) -> bool {
    output(program, args).is_ok()
}

/// Runs a command with its output shown to the user.
pub fn run(program: &str, args: &[&str]) -> Result<()> {
    run_with_stdin(program, args, None)
}

pub fn run_with_stdin(program: &str, args: &[&str], stdin: Option<&str>) -> Result<()> {
    let mut child = Command::new(program)
        .args(args)
        .env("DEBIAN_FRONTEND", "noninteractive")
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .spawn()
        .with_context(|| format!("cannot run {program}"))?;
    if let (Some(text), Some(mut pipe)) = (stdin, child.stdin.take()) {
        // The child may exit early; its status tells the real story.
        let _ = pipe.write_all(text.as_bytes());
    }
    let status = child.wait()?;
    if !status.success() {
        bail!("{program} failed ({status})");
    }
    Ok(())
}

pub fn has_systemd() -> bool {
    fs::exists("/run/systemd/system").unwrap_or(false)
}

pub fn require_root() -> Result<()> {
    if output("id", &["-u"])?.trim() != "0" {
        bail!("this command needs root, run it with sudo");
    }
    Ok(())
}

/// Names and ids from /etc/passwd or /etc/group (both keep the id in column 3).
pub struct Ids {
    pub by_id: HashMap<u32, String>,
    pub by_name: HashMap<String, u32>,
}

impl Ids {
    pub fn users() -> Result<Self> {
        Self::read("/etc/passwd")
    }

    pub fn groups() -> Result<Self> {
        Self::read("/etc/group")
    }

    fn read(path: &str) -> Result<Self> {
        let mut ids = Ids {
            by_id: HashMap::new(),
            by_name: HashMap::new(),
        };
        for line in fs::read_to_string(path)?.lines() {
            let mut cols = line.split(':');
            let (Some(name), Some(id)) = (cols.next(), cols.nth(1)) else {
                continue;
            };
            let Ok(id) = id.parse() else { continue };
            ids.by_id.entry(id).or_insert_with(|| name.to_string());
            ids.by_name.insert(name.to_string(), id);
        }
        Ok(ids)
    }
}
