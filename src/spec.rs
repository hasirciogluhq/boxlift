//! The `boxlift.yaml` format.

use std::{collections::BTreeMap, path::Path};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

pub const VERSION: u32 = 1;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Spec {
    pub version: u32,
    pub os: Os,
    /// Things left out of this file that a human has to look at.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub review: Vec<Review>,
    #[serde(default)]
    pub timezone: Option<String>,
    #[serde(default)]
    pub packages: Packages,
    #[serde(default)]
    pub users: Vec<User>,
    /// Enabled systemd units.
    #[serde(default)]
    pub services: Vec<String>,
    #[serde(default)]
    pub docker: Docker,
    #[serde(default)]
    pub files: Vec<File>,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Os {
    pub id: String,
    pub version: String,
    pub arch: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Review {
    pub item: String,
    pub reason: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Packages {
    /// Package name to the version seen on the source. The version is informational.
    #[serde(default)]
    pub apt: BTreeMap<String, String>,
    #[serde(default)]
    pub snap: Vec<Snap>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snap {
    pub name: String,
    pub channel: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub classic: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct User {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    /// Name of the primary group.
    pub group: String,
    pub home: String,
    pub shell: String,
    /// Supplementary groups.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Docker {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub compose: Vec<Compose>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub containers: Vec<Container>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Compose {
    pub name: String,
    pub dir: String,
    pub files: Vec<String>,
    /// Files with secrets that must be copied by hand before the project can start.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requires: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Container {
    pub name: String,
    pub image: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restart: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub volumes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub networks: Vec<String>,
    /// Values are never scanned. `null` means "take it from the --secrets file".
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entrypoint: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub command: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub privileged: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cap_add: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct File {
    pub path: String,
    /// Symlink target. When set, the other fields are unused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<String>,
    /// Octal mode, for example "0644".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /// "user:group"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_base64: Option<String>,
}

fn is_false(value: &bool) -> bool {
    !value
}

/// YAML that people can edit: file contents become literal blocks, also when
/// they hold tabs or trailing spaces, which the serializer would escape.
pub fn to_yaml(spec: &mut Spec) -> Result<String> {
    let mut contents = Vec::new();
    for file in &mut spec.files {
        if let Some(text) = file.content.take_if(|text| fits_literal_block(text)) {
            file.content = Some(format!("@boxlift-{}@", contents.len()));
            contents.push((file.path.clone(), text));
        }
    }
    let mut yaml = String::new();
    let mut next = 0;
    for line in serde_yaml_ng::to_string(spec)?.lines() {
        if next < contents.len() && line == format!("  content: '@boxlift-{next}@'") {
            let text = &contents[next].1;
            let body = text.strip_suffix('\n');
            let chomp = match body {
                None => "-",
                Some(body) if body.is_empty() || body.ends_with('\n') => "+",
                Some(_) => "",
            };
            yaml += &format!("  content: |2{chomp}\n");
            for line in body.unwrap_or(text).split('\n') {
                yaml += &if line.is_empty() {
                    "\n".into()
                } else {
                    format!("    {line}\n")
                };
            }
            next += 1;
        } else {
            yaml += line;
            yaml.push('\n');
        }
    }

    // A silently altered config file would be worse than no file at all.
    let parsed: Spec = serde_yaml_ng::from_str(&yaml).context("wrote invalid YAML")?;
    for (path, text) in contents {
        let read = parsed.files.iter().find(|file| file.path == path);
        if read.and_then(|file| file.content.as_ref()) != Some(&text) {
            bail!("{path} does not survive being written as YAML");
        }
    }
    Ok(yaml)
}

fn fits_literal_block(text: &str) -> bool {
    !text.is_empty()
        && !text.chars().any(|c| {
            (c.is_control() && c != '\n' && c != '\t')
                || matches!(c, '\u{2028}' | '\u{2029}' | '\u{feff}')
        })
}

impl Spec {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read {}", path.display()))?;
        let spec: Spec = serde_yaml_ng::from_str(&text)
            .with_context(|| format!("{} is not a valid boxlift file", path.display()))?;
        if spec.version != VERSION {
            bail!(
                "unsupported file version {}, expected {VERSION}",
                spec.version
            );
        }
        for file in &spec.files {
            let has = [&file.link, &file.content, &file.content_base64];
            if has.iter().filter(|v| v.is_some()).count() != 1 {
                bail!(
                    "{}: set exactly one of link, content, content_base64",
                    file.path
                );
            }
            if !file.path.starts_with('/') || file.path.split('/').any(|part| part == "..") {
                bail!("{}: path must be absolute and without '..'", file.path);
            }
        }
        Ok(spec)
    }
}
