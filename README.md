# boxlift

Turn a running Linux server into an editable setup file and rebuild it anywhere.

```bash
sudo boxlift scan                 # on the old server, writes boxlift.yaml
sudo boxlift plan boxlift.yaml    # on the new server, shows what would change
sudo boxlift apply boxlift.yaml   # does it, after asking
```

Works on Ubuntu and Debian.

## Install

```bash
curl -fsSL "https://github.com/hasirciogluhq/boxlift/releases/latest/download/boxlift-$(uname -m)-linux.tar.gz" \
  | sudo tar -xz -C /usr/local/bin boxlift
```

## What it copies

- apt packages you installed, apt sources and keys, snaps
- users and their groups (without passwords)
- enabled systemd units and your own unit files
- config files you added or changed, cron jobs, timezone
- running Docker containers and Compose projects

## What it does not copy

- **Secrets.** Files that look like they hold one are skipped and listed under `review`.
  Detection is based on patterns, so read the file before you share it.
- **Data.** Databases, Docker volumes and home folders are yours to move.
- Network, disk and boot settings, which belong to one machine.
- Exact package versions. They are noted, but the new server gets the current ones.
- Services you disabled, and packages installed with npm, pip or by hand.

## Container variables

Values are never scanned. Put them in a file and pass it with `--secrets`:

```
web.API_KEY=...
```

## Safety

`apply` never deletes anything. Files it replaces are kept in `/var/lib/boxlift/backup`.
Running it twice is fine, the second run has nothing to do.
