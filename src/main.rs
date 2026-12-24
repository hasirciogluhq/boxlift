mod apply;
mod plan;
mod scan;
mod secrets;
mod spec;
mod sys;

use std::{
    fs,
    io::{self, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::ExitCode,
};

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};

use crate::{plan::Plan, spec::Spec};

/// Turn a running Linux server into an editable setup file and rebuild it anywhere.
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Read this server into a setup file. Changes nothing.
    Scan {
        #[arg(short, long, default_value = "boxlift.yaml")]
        output: PathBuf,
        /// Replace the output file if it exists.
        #[arg(long)]
        force: bool,
    },
    /// Show what `apply` would change on this machine. Changes nothing.
    Plan(Target),
    /// Set this machine up from a setup file.
    Apply {
        #[command(flatten)]
        target: Target,
        /// Do not ask before starting.
        #[arg(short, long)]
        yes: bool,
    },
}

#[derive(Args)]
struct Target {
    #[arg(default_value = "boxlift.yaml")]
    file: PathBuf,
    /// File with `container.KEY=value` lines for container variables.
    #[arg(long)]
    secrets: Option<PathBuf>,
    /// Go on even if the OS or CPU type differs from the source.
    #[arg(long)]
    force: bool,
}

fn main() -> ExitCode {
    let result = match Cli::parse().command {
        Command::Scan { output, force } => scan(&output, force),
        Command::Plan(target) => show_plan(&target).map(|_| ()),
        Command::Apply { target, yes } => apply(&target, yes),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::FAILURE
        }
    }
}

fn scan(output: &Path, force: bool) -> Result<()> {
    sys::require_root()?;
    if output.exists() && !force {
        bail!("{} exists, use --force to replace it", output.display());
    }
    let mut spec = scan::scan()?;
    let yaml = spec::to_yaml(&mut spec)?;
    if force {
        let _ = fs::remove_file(output);
    }
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(output)
        .and_then(|mut file| file.write_all(yaml.as_bytes()))
        .with_context(|| format!("cannot write {}", output.display()))?;

    println!(
        "{} packages, {} snaps, {} users, {} services, {} files, {} compose projects, {} containers",
        spec.packages.apt.len(),
        spec.packages.snap.len(),
        spec.users.len(),
        spec.services.len(),
        spec.files.len(),
        spec.docker.compose.len(),
        spec.docker.containers.len(),
    );
    print_review("Left out, needs you", &spec.review);
    println!("\nWrote {}. Read it before you share it.", output.display());
    Ok(())
}

fn show_plan(target: &Target) -> Result<Plan> {
    sys::require_root()?;
    let spec = Spec::load(&target.file)?;
    let secrets = plan::load_secrets(target.secrets.as_deref())?;
    let plan = plan::build(&spec, &secrets, target.force)?;
    if plan.actions.is_empty() {
        println!("Nothing to change.");
    }
    for action in &plan.actions {
        println!("{action}");
    }
    print_review("Blocked", &plan.blocked);
    print_review("Left out of the scan", &spec.review);
    Ok(plan)
}

fn apply(target: &Target, yes: bool) -> Result<()> {
    let plan = show_plan(target)?;
    if plan.actions.is_empty() {
        return Ok(());
    }
    if !yes && !confirm()? {
        bail!("cancelled, nothing was changed");
    }

    let applier = apply::Applier::new()?;
    let mut failed = Vec::new();
    for (index, action) in plan.actions.iter().enumerate() {
        println!("\n[{}/{}] {action}", index + 1, plan.actions.len());
        if let Err(err) = applier.run(action) {
            eprintln!("  failed: {err:#}");
            failed.push(format!("{action}: {err:#}"));
        }
    }

    println!(
        "\n{} of {} steps done.",
        plan.actions.len() - failed.len(),
        plan.actions.len()
    );
    if applier.backup.exists() {
        println!("Replaced files are kept in {}.", applier.backup.display());
    }
    println!("Services that were already running keep their old config until you restart them.");
    if !failed.is_empty() {
        bail!("{} steps failed:\n  {}", failed.len(), failed.join("\n  "));
    }
    Ok(())
}

fn confirm() -> Result<bool> {
    print!("\nApply these changes? [y/N] ");
    io::stdout().flush()?;
    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;
    Ok(matches!(answer.trim().to_lowercase().as_str(), "y" | "yes"))
}

fn print_review(title: &str, items: &[spec::Review]) {
    if items.is_empty() {
        return;
    }
    println!("\n{title}:");
    for item in items {
        println!("  ! {}: {}", item.item, item.reason);
    }
}
