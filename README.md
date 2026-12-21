# ThunderbirdMailScraper (`tb-watcher`)

Read-only Thunderbird mbox watcher for Linux/KDE that incrementally tails new mail, scrubs sensitive/corporate identifiers locally before calling `agy -p` for importance triage, stitches real values back locally into Obsidian Markdown alerts, and sends interactive KDE Plasma desktop notifications.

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

3. Safe experimental commands:
   ```bash
   # List discovered mbox folders
   python3 tb_watcher.py --list-folders

   # Audit sanitized payloads without calling agy -p
   python3 tb_watcher.py --dry-run --last 5 --show-sanitized

   # Verify KDE popup -> "Open in Obsidian" click action
   python3 tb_watcher.py --test-notify

   # Record current EOF offsets so historical mail is not scanned
   python3 tb_watcher.py --bootstrap

   # Process newly arrived mail once
   python3 tb_watcher.py --once
   ```
