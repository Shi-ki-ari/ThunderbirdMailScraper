#!/usr/bin/env python3
"""tb-watcher: Read-only Thunderbird mbox monitor -> sanitize -> agy -p -> stitch -> Obsidian & KDE."""

from __future__ import annotations

import argparse
import fcntl
import json
import logging
import re
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from mbox_tailer import (
    ParsedEmail,
    StateDB,
    bootstrap_offsets,
    discover_mbox_files,
    read_most_recent_across_folders,
    read_new_messages,
)
from reporter import (
    send_kde_notification,
    should_emit_alert,
    stitch_decision,
    write_obsidian_alert,
)
from sanitizer import TokenVault, load_redact_dictionary
from triage_agy import TriageDecision, triage_batch_with_agy

LEFTOVER_TOKEN_RE = re.compile(r"<<(?!REDACTED_SECRET>>)[A-Z_]+_\d+>>")


def load_config(config_path: Path) -> Dict[str, Any]:
    return json.loads(config_path.read_text(encoding="utf-8"))


def setup_logging(state_dir: Path, verbose: bool) -> logging.Logger:
    state_dir.mkdir(parents=True, exist_ok=True)
    log_path = state_dir / "watcher.log"
    logger = logging.getLogger("tb-watcher")
    logger.setLevel(logging.DEBUG if verbose else logging.INFO)
    logger.handlers.clear()

    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")
    fh = logging.FileHandler(log_path, encoding="utf-8")
    fh.setFormatter(fmt)
    logger.addHandler(fh)

    sh = logging.StreamHandler(sys.stdout)
    sh.setFormatter(fmt)
    logger.addHandler(sh)
    return logger


def matches_drop_rules(email_obj: ParsedEmail, drop_patterns: List[re.Pattern[str]]) -> bool:
    for pat in drop_patterns:
        if pat.search(email_obj.subject):
            return True
    return False


def prepare_sanitized_item(
    email_index: int,
    email_obj: ParsedEmail,
    custom_terms: List[Tuple[str, str]],
    max_body_chars: int,
) -> Tuple[Dict[str, Any], TokenVault]:
    vault = TokenVault(custom_terms=custom_terms)
    sanitized_sender = vault.sanitize(email_obj.sender)
    sanitized_subject = vault.sanitize(email_obj.subject)
    body_slice = email_obj.body_text[:max_body_chars]
    sanitized_body = vault.sanitize(body_slice)
    if len(email_obj.body_text) > max_body_chars:
        sanitized_body += "\n...[truncated]..."

    payload = {
        "email_index": email_index,
        "folder": email_obj.folder_label,
        "folder_basename": email_obj.folder_basename,
        "date": email_obj.date_iso,
        "from": sanitized_sender,
        "subject": sanitized_subject,
        "body": sanitized_body,
    }
    return payload, vault


def cmd_list_folders(cfg: Dict[str, Any]) -> int:
    profile = Path(cfg["thunderbird_profile"])
    folders = discover_mbox_files(
        profile,
        cfg["watch_roots"],
        cfg["exclude_folder_names"],
        cfg["exclude_extensions"],
    )
    crit = {f.lower() for f in cfg.get("critical_fallback_folders", [])}
    print(f"Profile: {profile}")
    print(f"Discovered {len(folders)} watched mbox folders (excluded: {', '.join(cfg['exclude_folder_names'])}):\n")
    for fpath, label in folders:
        try:
            size_mb = fpath.stat().st_size / (1024 * 1024)
        except OSError:
            size_mb = 0.0
        tag = " [CRITICAL-FALLBACK]" if fpath.name.lower() in crit else ""
        print(f"  {size_mb:8.2f} MB  {label}{tag}")
    return 0


def cmd_bootstrap(cfg: Dict[str, Any], logger: logging.Logger) -> int:
    profile = Path(cfg["thunderbird_profile"])
    folders = discover_mbox_files(
        profile,
        cfg["watch_roots"],
        cfg["exclude_folder_names"],
        cfg["exclude_extensions"],
    )
    state = StateDB(Path(cfg["state_dir"]) / "state.db")
    try:
        count = bootstrap_offsets(folders, state)
    finally:
        state.close()
    logger.info("Bootstrapped EOF offsets for %d folders. Historical mail will not be re-scanned.", count)
    return 0


def cmd_dry_run(
    cfg: Dict[str, Any],
    last_n: int,
    folder_filter: Optional[str],
    show_sanitized: bool,
) -> int:
    profile = Path(cfg["thunderbird_profile"])
    folders = discover_mbox_files(
        profile,
        cfg["watch_roots"],
        cfg["exclude_folder_names"],
        cfg["exclude_extensions"],
    )
    emails = read_most_recent_across_folders(folders, last_n, folder_filter=folder_filter)
    if not emails:
        print("No matching emails found.")
        return 0

    custom_terms = load_redact_dictionary(Path(cfg["redact_dictionary_path"]))
    drop_patterns = [re.compile(p, re.IGNORECASE) for p in cfg.get("drop_subject_regex", [])]

    print(f"Dry-run on {len(emails)} recent email(s) — ZERO LLM calls, ZERO files written.\n")
    for idx, em in enumerate(emails):
        dropped = matches_drop_rules(em, drop_patterns)
        payload, vault = prepare_sanitized_item(
            idx, em, custom_terms, int(cfg.get("max_body_chars_for_llm", 4000))
        )
        print("=" * 72)
        print(f"[{idx}] Folder: {em.folder_label} | Date: {em.date_iso} | Pre-filter drop: {dropped}")
        print(f"    Token count replaced locally: {len(vault.token_map)}")
        if show_sanitized:
            print("\n--- EXACT PAYLOAD THAT WOULD BE SENT TO agy -p ---")
            print(json.dumps(payload, ensure_ascii=False, indent=2))
            if vault.token_map:
                print("\n--- LOCAL RAM-ONLY TOKEN MAP (NEVER SENT TO LLM) ---")
                for tok, raw in vault.token_map.items():
                    print(f"  {tok:18s} -> {raw}")
            # Round-trip sanity check on subject
            restored_subj = vault.rehydrate(payload["subject"])
            print(f"\n--- STITCH CHECK (Subject) ---")
            print(f"  Scrubbed: {payload['subject']}")
            print(f"  Stitched: {restored_subj}")
        print()
    return 0


def cmd_test_notify(cfg: Dict[str, Any], logger: logging.Logger) -> int:
    alerts_dir = Path(cfg["obsidian"]["alerts_dir"])
    vault_name = cfg["obsidian"]["vault_name"]
    now_iso = datetime.now().astimezone().isoformat(timespec="seconds")

    sample_email = ParsedEmail(
        msg_key="test:sample-notification",
        message_id="<tb-watcher-test@localhost>",
        folder_label="Local Folders/ALERTS",
        folder_basename="ALERTS",
        mbox_path="/dev/null",
        sender="monitor@example.internal",
        to="sysadmin@example.internal",
        subject="[TEST] tb-watcher KDE + Obsidian integration check",
        date_raw=now_iso,
        date_iso=now_iso,
        body_text=(
            "This is a synthetic test alert generated by tb-watcher --test-notify.\n"
            "Click 'Open in Obsidian' on the KDE notification to confirm click-to-open works.\n"
            "You can safely delete this note afterward."
        ),
    )
    vault = TokenVault()
    sample_decision = TriageDecision(
        email_index=0,
        severity="important",
        should_notify=True,
        title="tb-watcher notification test",
        why_important="Verifying interactive KDE notification delivery and Obsidian note launch.",
        summary=[
            "Obsidian alert note generated inside 11. Mail Alerts/.",
            "Syncthing ignores this folder via .stignore.",
        ],
        recommended_actions=["Click 'Open in Obsidian' on the popup, then delete this test note."],
    )
    note_path = write_obsidian_alert(alerts_dir, sample_email, sample_decision, vault)
    send_kde_notification(sample_decision, sample_email, note_path, vault_name, alerts_dir)
    logger.info("Sent test KDE notification and wrote sample note: %s", note_path)
    return 0


def process_emails_live(
    emails: List[ParsedEmail],
    cfg: Dict[str, Any],
    logger: logging.Logger,
    state: Optional[StateDB] = None,
    force_notify: bool = False,
) -> int:
    if not emails:
        logger.info("No new emails to process.")
        return 0

    custom_terms = load_redact_dictionary(Path(cfg["redact_dictionary_path"]))
    drop_patterns = [re.compile(p, re.IGNORECASE) for p in cfg.get("drop_subject_regex", [])]
    max_body_chars = int(cfg.get("max_body_chars_for_llm", 4000))
    batch_size = max(1, int(cfg.get("max_emails_per_agy_batch", 6)))
    min_sev = str(cfg.get("notify_min_severity", "important"))
    alerts_dir = Path(cfg["obsidian"]["alerts_dir"])
    vault_name = str(cfg["obsidian"]["vault_name"])
    max_excerpt_lines = int(cfg.get("max_excerpt_lines", 40))

    kept: List[ParsedEmail] = []
    for em in emails:
        if matches_drop_rules(em, drop_patterns):
            logger.info("Dropped by regex pre-filter: [%s] %s", em.folder_label, em.subject)
            if state:
                state.mark_seen(em)
            continue
        kept.append(em)

    if not kept:
        logger.info("All %d new email(s) filtered out by deterministic drop rules.", len(emails))
        return 0

    agy_cfg = cfg["agy"]
    prompt_path = SCRIPT_DIR / "prompt.txt"
    schema_path = SCRIPT_DIR / "schema.json"
    crit_folders = set(cfg.get("critical_fallback_folders", []))

    alerted_count = 0
    for start in range(0, len(kept), batch_size):
        chunk = kept[start : start + batch_size]
        sanitized_batch: List[Dict[str, Any]] = []
        vaults: List[TokenVault] = []

        for local_idx, em in enumerate(chunk):
            payload, vault = prepare_sanitized_item(local_idx, em, custom_terms, max_body_chars)
            sanitized_batch.append(payload)
            vaults.append(vault)

        logger.info(
            "Triaging batch of %d scrubbed email(s) via agy -p (model=%s)...",
            len(chunk),
            agy_cfg["model"],
        )
        decisions = triage_batch_with_agy(
            sanitized_batch=sanitized_batch,
            prompt_path=prompt_path,
            schema_path=schema_path,
            agy_binary=agy_cfg.get("binary", "agy"),
            model=agy_cfg.get("model", "gemini-4-carbon-low"),
            timeout_seconds=int(agy_cfg.get("timeout_seconds", 90)),
            critical_fallback_folders=crit_folders,
        )

        for em, vault, raw_decision in zip(chunk, vaults, decisions):
            stitched = stitch_decision(raw_decision, vault)

            # Audit if any unrecognized placeholder somehow survived stitching
            combined_out = " ".join(
                [stitched.title, stitched.why_important, *stitched.summary, *stitched.recommended_actions]
            )
            leftovers = LEFTOVER_TOKEN_RE.findall(combined_out)
            if leftovers:
                logger.warning("Unmatched placeholder token(s) in LLM output: %s", leftovers)

            logger.info(
                "Result [%s] notify=%s | %s | %s",
                stitched.severity.upper(),
                stitched.should_notify,
                em.folder_label,
                stitched.title,
            )

            if should_emit_alert(stitched, min_sev, force=force_notify):
                note_path = write_obsidian_alert(
                    alerts_dir=alerts_dir,
                    email_obj=em,
                    stitched=stitched,
                    vault=vault,
                    max_excerpt_lines=max_excerpt_lines,
                )
                send_kde_notification(
                    stitched=stitched,
                    email_obj=em,
                    note_path=note_path,
                    vault_name=vault_name,
                    alerts_dir=alerts_dir,
                )
                alerted_count += 1
                logger.info("Alert written & KDE notification sent: %s", note_path)

            if state:
                state.mark_seen(em)

    logger.info("Processed %d email(s); emitted %d alert(s).", len(kept), alerted_count)
    return 0


def cmd_once(
    cfg: Dict[str, Any],
    logger: logging.Logger,
    limit: Optional[int],
    force_notify: bool,
) -> int:
    state_dir = Path(cfg["state_dir"])
    state_dir.mkdir(parents=True, exist_ok=True)
    lock_path = state_dir / "watcher.lock"

    with lock_path.open("w") as lock_fh:
        try:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            logger.info("Another tb-watcher instance is already running; exiting.")
            return 0

        profile = Path(cfg["thunderbird_profile"])
        folders = discover_mbox_files(
            profile,
            cfg["watch_roots"],
            cfg["exclude_folder_names"],
            cfg["exclude_extensions"],
        )
        state = StateDB(state_dir / "state.db")
        try:
            new_emails = read_new_messages(folders, state)
            if limit is not None and limit > 0:
                new_emails = new_emails[:limit]
            return process_emails_live(
                new_emails,
                cfg,
                logger,
                state=state,
                force_notify=force_notify,
            )
        finally:
            state.close()


def cmd_test_last(
    cfg: Dict[str, Any],
    logger: logging.Logger,
    last_n: int,
    folder_filter: Optional[str],
    force_notify: bool,
) -> int:
    profile = Path(cfg["thunderbird_profile"])
    folders = discover_mbox_files(
        profile,
        cfg["watch_roots"],
        cfg["exclude_folder_names"],
        cfg["exclude_extensions"],
    )
    emails = read_most_recent_across_folders(folders, last_n, folder_filter=folder_filter)
    logger.info(
        "Running live experiment on %d recent email(s) without advancing saved offsets...",
        len(emails),
    )
    return process_emails_live(emails, cfg, logger, state=None, force_notify=force_notify)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Read-only Thunderbird mbox watcher with local sanitization, agy -p triage, stitching, Obsidian notes, and KDE alerts."
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=SCRIPT_DIR / "config.json",
        help="Path to config.json",
    )
    parser.add_argument("--verbose", action="store_true", help="Enable debug logging")

    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--list-folders", action="store_true", help="List all discovered watched mbox folders")
    mode.add_argument("--bootstrap", action="store_true", help="Record current EOF byte offsets for all folders")
    mode.add_argument("--dry-run", action="store_true", help="Inspect recent emails and redaction without calling agy -p")
    mode.add_argument("--test-last", type=int, metavar="N", help="Run live end-to-end triage on last N emails without advancing offsets")
    mode.add_argument("--test-notify", action="store_true", help="Create a sample alert note and fire a test KDE notification")
    mode.add_argument("--once", action="store_true", help="Run one incremental cycle on newly arrived emails")

    parser.add_argument("--last", type=int, default=5, help="Number of recent emails for --dry-run (default: 5)")
    parser.add_argument("--folder", type=str, default=None, help="Filter folder path substring (for --dry-run / --test-last)")
    parser.add_argument("--show-sanitized", action="store_true", help="Print scrubbed payload and token map in --dry-run")
    parser.add_argument("--limit", type=int, default=None, help="Max new emails to process in --once")
    parser.add_argument("--force-notify", action="store_true", help="Write Obsidian note & notify regardless of severity (useful for testing)")

    args = parser.parse_args()
    cfg = load_config(args.config)
    logger = setup_logging(Path(cfg["state_dir"]), verbose=args.verbose)

    if args.list_folders:
        return cmd_list_folders(cfg)
    if args.bootstrap:
        return cmd_bootstrap(cfg, logger)
    if args.dry_run:
        return cmd_dry_run(cfg, args.last, args.folder, args.show_sanitized)
    if args.test_notify:
        return cmd_test_notify(cfg, logger)
    if args.test_last is not None:
        return cmd_test_last(cfg, logger, args.test_last, args.folder, args.force_notify)
    if args.once:
        return cmd_once(cfg, logger, args.limit, args.force_notify)
    return 0


if __name__ == "__main__":
    sys.exit(main())
