# ThunderbirdMailScraper (`tb-watcher`)

Read-only Thunderbird mbox watcher for Linux/KDE with a **3-lane router** (`drop` / `digest` / `immediate`), local corporate-data sanitization + reversible placeholder stitching, `agy -p` structured JSON triage, a rolling **Daily Verdict Digest** in Obsidian, a **Pipeline heartbeat watchdog**, alert-storm cooldown grouping, and interactive KDE Plasma notifications.

## Architecture

1. **Drop lane (0 LLM calls):** Excludes trash/junk/tickets/configured noise folders and regexes.
2. **Digest lane (0 LLM calls for clean successes):** Deterministic local parsers roll routine backups, disk SMART checks, known/private SSH root logins, firewall blocks, cron/log reports, routine SSL domain issues, and Pipeline heartbeats into **one living Daily Digest note** (`Daily Digest - YYYY-MM-DD.md`) with a top-level verdict. Any failed backup, failed SMART check, external root SSH login, or Pipeline outage automatically escalates to the Immediate lane.
3. **Immediate lane (`agy -p` + local stitching + storm grouping):** Scrubs hosts/IPs/emails/URLs/tickets/secrets locally, triages via `agy -p`, stitches real identifiers back locally (secrets stay redacted), writes an Obsidian note, and fires a clickable KDE notification. Repeated identical alerts within `storm_cooldown_minutes` append to the existing note instead of spamming popups.

## Setup

1. Copy the example config and edit paths for your machine:
   ```bash
   cp config.example.json config.json
   cp redact_dictionary.example.txt redact_dictionary.txt
   ```
   *(Both `config.json` and `redact_dictionary.txt` are gitignored so personal paths and custom terms stay local.)*

2. Run the unit tests:
   ```bash
   python3 -m unittest discover -s tests -v
   ```

3. Useful commands:
   ```bash
   # List discovered mbox folders
   python3 tb_watcher.py --list-folders

   # Simulate 3-lane routing on recent mail (0 LLM calls, 0 writes)
   python3 tb_watcher.py --simulate-routing --last 100

   # Audit sanitized payloads without calling agy -p
   python3 tb_watcher.py --dry-run --last 5 --show-sanitized

   # Regenerate today's Daily Digest note
   python3 tb_watcher.py --digest

   # Verify KDE popup -> "Open in Obsidian" click action
   python3 tb_watcher.py --test-notify

   # Preview / run retention cleanup (deletes notes older than retention_days unless status: pinned / keep: true)
   python3 tb_watcher.py --prune --prune-dry-run
   python3 tb_watcher.py --prune

   # Record current EOF offsets so historical mail is not scanned
   python3 tb_watcher.py --bootstrap

   # Process newly arrived mail once
   python3 tb_watcher.py --once
   ```

## Background Timer (`systemd --user`)

```bash
mkdir -p ~/.config/systemd/user
ln -sf ~/scripts/tb-watcher/systemd/tb-watcher.service ~/.config/systemd/user/
ln -sf ~/scripts/tb-watcher/systemd/tb-watcher.timer ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now tb-watcher.timer
```
