#!/usr/bin/env python3
"""Detached KDE Plasma notification helper for tb-watcher.

`notify-send --action` implies `--wait`, so reporter.py spawns this helper in a
detached session so clicking "Open in Obsidian" or "Open in Editor" works without
blocking the watcher process.
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys


def main() -> int:
    parser = argparse.ArgumentParser(description="Send interactive KDE desktop notification.")
    parser.add_argument("--urgency", default="normal", choices=["low", "normal", "critical"])
    parser.add_argument("--title", required=True)
    parser.add_argument("--body", required=True)
    parser.add_argument("--obsidian-uri", default="")
    parser.add_argument("--file-path", default="")
    parser.add_argument("--icon", default="mail-mark-important")
    args = parser.parse_args()

    notify_bin = shutil.which("notify-send")
    if not notify_bin:
        return 1

    cmd = [
        notify_bin,
        "-a",
        "Mail Alerts",
        "-u",
        args.urgency,
        "-i",
        args.icon,
    ]
    if args.urgency == "critical":
        cmd.extend(["-t", "0"])

    has_actions = False
    if args.obsidian_uri:
        cmd.extend(["-A", "open_obsidian=Open in Obsidian"])
        has_actions = True
    if args.file_path:
        cmd.extend(["-A", "open_file=Open in Editor"])
        has_actions = True

    cmd.extend([args.title, args.body])

    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if not has_actions or proc.returncode != 0:
        return proc.returncode

    chosen = proc.stdout.strip()
    xdg_open = shutil.which("xdg-open")
    if not xdg_open:
        return 0

    if chosen == "open_obsidian" and args.obsidian_uri:
        subprocess.Popen(
            [xdg_open, args.obsidian_uri],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    elif chosen == "open_file" and args.file_path:
        subprocess.Popen(
            [xdg_open, args.file_path],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
