#!/usr/bin/env python3
"""tb-watcher: Read-only Thunderbird mbox watcher -> 3-lane router -> sanitize -> agy -p -> stitch -> Obsidian & KDE."""

from __future__ import annotations

import argparse
import fcntl
import json
import logging
import re
import sys
import time
from collections import Counter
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
    append_storm_hit,
    prune_old_alerts,
    send_digest_notification,
    send_kde_notification,
    should_emit_alert,
    stitch_decision,
    write_daily_digest,
    write_obsidian_alert,
)
from router import RouteDecision, route_email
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


def _strip_account_prefix(folder_label: str) -> str:
    """Strip IMAP server account prefix (e.g. 'mail.example.org/INBOX' -> 'INBOX') before sending to LLM."""
    parts = folder_label.split("/")
    if len(parts) >= 2 and ("." in parts[0]):
        return "/".join(parts[1:])
    return folder_label


def prepare_sanitized_item(
    email_index: int,
    email_obj: ParsedEmail,
    route: RouteDecision,
    custom_terms: List[Tuple[str, str]],
    max_body_chars: int,
) -> Tuple[Dict[str, Any], TokenVault]:
    vault = TokenVault(custom_terms=list(custom_terms))
    sanitized_sender = vault.sanitize_sender(email_obj.sender)
    sanitized_folder = vault.sanitize(_strip_account_prefix(email_obj.folder_label))
    sanitized_folder_base = vault.sanitize(email_obj.folder_basename)
    sanitized_escalate = vault.sanitize(route.escalate_reason)
    sanitized_subject = vault.sanitize(email_obj.subject)
    body_slice = email_obj.body_text[:max_body_chars]
    sanitized_body = vault.sanitize(body_slice)
    if len(email_obj.body_text) > max_body_chars:
        sanitized_body += "\n...[truncated]..."

    payload = {
        "email_index": email_index,
        "folder": sanitized_folder,
        "folder_basename": sanitized_folder_base,
        "category": route.category,
        "escalate_reason": sanitized_escalate,
        "date": email_obj.date_iso,
        "from": sanitized_sender,
        "subject": sanitized_subject,
        "body": sanitized_body,
    }
    return payload, vault


def _event_day(email_obj: ParsedEmail) -> str:
    if len(email_obj.date_iso) >= 10 and email_obj.date_iso[4] == "-":
        return email_obj.date_iso[:10]
    return datetime.now().astimezone().strftime("%Y-%m-%d")


def _parse_iso_ts(iso_str: str) -> float:
    try:
        return datetime.fromisoformat(iso_str).timestamp()
    except Exception:
        return time.time()


def check_pipeline_watchdog(
    cfg: Dict[str, Any],
    state: StateDB,
    logger: logging.Logger,
    received_any_mail_this_run: bool,
) -> Tuple[Optional[str], bool]:
    """Check if the Pipeline heartbeat has gone silent longer than the threshold."""
    pipe_cfg = cfg.get("pipeline_watchdog", {})
    if not pipe_cfg.get("enabled", True):
        return (None, False)

    pstate = state.get_pipeline_state()
    if pstate is None:
        return (None, False)

    last_seen_ts, last_seen_iso, last_alert_ts = pstate
    max_silence_sec = int(pipe_cfg.get("max_silence_minutes", 30)) * 60
    cooldown_sec = int(pipe_cfg.get("alert_cooldown_minutes", 60)) * 60
    now_ts = time.time()
    silence_sec = now_ts - last_seen_ts

    is_stale = silence_sec > max_silence_sec
    if is_stale and received_any_mail_this_run and (now_ts - last_alert_ts) >= cooldown_sec:
        mins = int(silence_sec // 60)
        now_iso = datetime.now().astimezone().isoformat(timespec="seconds")
        day_str = now_iso[:10]
        synth_email = ParsedEmail(
            msg_key=f"watchdog:pipeline:{int(now_ts)}",
            message_id="",
            folder_label="Local Folders/Pipeline",
            folder_basename="Pipeline",
            mbox_path="",
            sender="tb-watcher-watchdog@localhost",
            to="",
            subject=f"Pipeline heartbeat missing for {mins} minutes",
            date_raw=now_iso,
            date_iso=now_iso,
            body_text=(
                f"No healthy PIPE-OUT heartbeat has been observed for {mins} minutes "
                f"(last seen at {last_seen_iso}), while other mail is still arriving in Thunderbird.\n"
                "Check outbound mail pipeline services and relay queues."
            ),
        )
        decision = TriageDecision(
            email_index=0,
            severity="critical",
            should_notify=True,
            title=f"Mail Pipeline heartbeat silent for {mins}m",
            why_important=(
                f"Expected periodic PIPE-OUT verification pings stopped at {last_seen_iso} "
                f"({mins} minutes ago) even though Thunderbird is receiving other mail."
            ),
            summary=[
                f"Last healthy PIPE-OUT heartbeat: {last_seen_iso}",
                f"Configured silence threshold: {max_silence_sec // 60} minutes",
            ],
            recommended_actions=[
                "Check outbound mail pipeline sender and relay queues.",
                "Verify outbound mail delivery and Thunderbird Pipeline folder sync.",
            ],
        )
        alerts_dir = Path(cfg["obsidian"]["alerts_dir"])
        vault_name = str(cfg["obsidian"]["vault_name"])
        note_path = write_obsidian_alert(alerts_dir, synth_email, decision, TokenVault())
        send_kde_notification(decision, synth_email, note_path, vault_name, alerts_dir)
        state.mark_pipeline_alerted(now_ts)
        state.record_digest_event(
            day=day_str,
            event_iso=now_iso,
            lane="immediate",
            category="pipeline",
            status="fail",
            host="mail-pipeline",
            folder="Local Folders/Pipeline",
            subject=synth_email.subject,
            detail=f"Pipeline heartbeat silent for {mins}m (last seen {last_seen_iso})",
            msg_key=synth_email.msg_key,
            note_name=note_path.stem,
        )
        logger.warning("Pipeline watchdog fired! Silent for %d min -> %s", mins, note_path)

    return (last_seen_iso, is_stale)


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
        state.set_meta("last_run_ts", str(time.time()))
    finally:
        state.close()
    logger.info("Bootstrapped EOF offsets for %d folders. Historical mail will not be re-scanned.", count)
    return 0


def cmd_simulate_routing(
    cfg: Dict[str, Any],
    last_n: int,
    folder_filter: Optional[str],
) -> int:
    """Read-only routing audit: shows Drop vs Digest vs Immediate counts without calling agy -p."""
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

    lane_counts: Counter[str] = Counter()
    cat_counts: Counter[Tuple[str, str, str]] = Counter()
    immediate_samples: List[Tuple[ParsedEmail, RouteDecision]] = []

    for em in emails:
        r = route_email(em, cfg)
        lane_counts[r.lane] += 1
        cat_counts[(r.lane, r.category, r.status)] += 1
        if r.lane == "immediate":
            immediate_samples.append((em, r))

    print(f"Simulated 3-lane routing on {len(emails)} recent email(s) — ZERO LLM calls, ZERO writes:\n")
    for lane in ("drop", "digest", "immediate"):
        c = lane_counts[lane]
        print(f"  {lane.upper():10s}: {c:4d} ({(c / len(emails)) * 100:5.1f}%)")

    print("\nBreakdown by (lane, category, status):")
    for (lane, cat, status), c in sorted(cat_counts.items(), key=lambda kv: (-kv[1], kv[0])):
        print(f"  {lane:10s} | {cat:20s} | {status:5s} : {c:4d}")

    if immediate_samples:
        print(f"\nSample Lane 3 (IMMEDIATE -> agy -p) items ({len(immediate_samples)} total, showing up to 15):")
        for em, r in immediate_samples[:15]:
            why = f" [{r.escalate_reason}]" if r.escalate_reason else ""
            print(f"  - [{em.folder_basename}] {em.subject[:85]}{why}")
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

    print(f"Dry-run on {len(emails)} recent email(s) — ZERO LLM calls, ZERO files written.\n")
    for idx, em in enumerate(emails):
        route = route_email(em, cfg)
        payload, vault = prepare_sanitized_item(
            idx, em, route, custom_terms, int(cfg.get("max_body_chars_for_llm", 4000))
        )
        print("=" * 72)
        print(
            f"[{idx}] Folder: {em.folder_label} | Date: {em.date_iso}\n"
            f"    Route: {route.lane.upper()} ({route.category}/{route.status}) — {route.detail}"
        )
        print(f"    Token count replaced locally: {len(vault.token_map)}")
        if show_sanitized:
            print("\n--- EXACT PAYLOAD THAT WOULD BE SENT TO agy -p (if Lane 3) ---")
            print(json.dumps(payload, ensure_ascii=False, indent=2))
            if vault.token_map:
                print("\n--- LOCAL RAM-ONLY TOKEN MAP (NEVER SENT TO LLM) ---")
                for tok, raw in vault.token_map.items():
                    print(f"  {tok:18s} -> {raw}")
            restored_subj = vault.rehydrate(payload["subject"])
            print("\n--- STITCH CHECK (Subject) ---")
            print(f"  Scrubbed: {payload['subject']}")
            print(f"  Stitched: {restored_subj}")
        print()
    return 0


def cmd_digest(
    cfg: Dict[str, Any],
    day_str: Optional[str],
    notify: bool,
    logger: logging.Logger,
) -> int:
    day = day_str or datetime.now().astimezone().strftime("%Y-%m-%d")
    state = StateDB(Path(cfg["state_dir"]) / "state.db")
    try:
        events = state.get_digest_events(day)
        pstate = state.get_pipeline_state()
    finally:
        state.close()

    last_iso = pstate[1] if pstate else None
    max_sil = int(cfg.get("pipeline_watchdog", {}).get("max_silence_minutes", 30)) * 60
    stale = bool(pstate and (time.time() - pstate[0]) > max_sil)

    alerts_dir = Path(cfg["obsidian"]["alerts_dir"])
    vault_name = str(cfg["obsidian"]["vault_name"])
    note_path = write_daily_digest(
        alerts_dir=alerts_dir,
        day_str=day,
        events=events,
        pipeline_last_seen_iso=last_iso,
        pipeline_stale=stale,
    )
    logger.info("Daily Digest written (%d events): %s", len(events), note_path)

    should_notify = notify or bool(cfg.get("digest", {}).get("notify_on_digest", False))
    if should_notify:
        send_digest_notification(
            day_str=day,
            events=events,
            note_path=note_path,
            vault_name=vault_name,
            alerts_dir=alerts_dir,
            pipeline_stale=stale,
        )
        logger.info("Daily Digest KDE notification sent.")
    return 0


def cmd_prune(cfg: Dict[str, Any], dry_run: bool, logger: logging.Logger) -> int:
    retention_days = int(cfg.get("obsidian", {}).get("retention_days", 7))
    alerts_dir = Path(cfg["obsidian"]["alerts_dir"])
    note_stats = prune_old_alerts(alerts_dir, retention_days=retention_days, dry_run=dry_run)
    db_stats: Dict[str, int] = {}
    if not dry_run:
        state = StateDB(Path(cfg["state_dir"]) / "state.db")
        try:
            db_stats = state.prune_old_records(digest_keep_days=max(14, retention_days))
        finally:
            state.close()
    prefix = "[DRY-RUN] " if dry_run else ""
    logger.info(
        "%sRetention prune (%d days): deleted_notes=%d, deleted_dirs=%d, preserved_pinned=%d, db_pruned=%s",
        prefix,
        retention_days,
        note_stats["deleted_files"],
        note_stats["deleted_dirs"],
        note_stats["preserved_pinned"],
        db_stats or "skipped",
    )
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
    max_body_chars = int(cfg.get("max_body_chars_for_llm", 4000))
    batch_size = max(1, int(cfg.get("max_emails_per_agy_batch", 6)))
    min_sev = str(cfg.get("notify_min_severity", "important"))
    alerts_dir = Path(cfg["obsidian"]["alerts_dir"])
    vault_name = str(cfg["obsidian"]["vault_name"])
    max_excerpt_lines = int(cfg.get("max_excerpt_lines", 40))
    storm_cooldown_sec = int(cfg.get("routing", {}).get("storm_cooldown_minutes", 60)) * 60

    limits_cfg = cfg.get("limits", {})
    if "max_email_age_minutes" in limits_cfg:
        max_age_minutes = float(limits_cfg["max_email_age_minutes"])
    else:
        max_age_minutes = float(limits_cfg.get("max_email_age_hours", 0.42)) * 60.0
    max_calls_per_run = int(limits_cfg.get("max_llm_calls_per_run", 2))
    max_calls_per_day = int(limits_cfg.get("max_llm_calls_per_day", 15))

    dropped_count = 0
    digest_count = 0
    stale_skipped = 0
    storm_suppressed = 0
    touched_days: set[str] = set()
    immediate_queue: List[Tuple[ParsedEmail, RouteDecision]] = []
    batch_storm_keys: set[str] = set()

    now_ts = time.time()
    today_str = datetime.now().astimezone().strftime("%Y-%m-%d")
    for em in emails:
        route = route_email(em, cfg)
        day_str = _event_day(em)

        if route.lane == "drop":
            dropped_count += 1
            if state:
                state.mark_seen(em)
            continue

        if route.is_pipeline_heartbeat and state:
            state.record_pipeline_heartbeat(_parse_iso_ts(em.date_iso), em.date_iso)

        if route.lane == "digest":
            digest_count += 1
            touched_days.add(day_str)
            if state:
                state.record_digest_event(
                    day=day_str,
                    event_iso=em.date_iso,
                    lane="digest",
                    category=route.category,
                    status=route.status,
                    host=route.host,
                    folder=em.folder_label,
                    subject=em.subject,
                    detail=route.detail,
                    msg_key=em.msg_key,
                )
                state.mark_seen(em)
            continue

        # Backlog / days-off guard: never burn LLM quota or popups on stale emails (live --once only)
        if state and not force_notify and max_age_minutes > 0:
            email_ts = _parse_iso_ts(em.date_iso)
            age_minutes = (now_ts - email_ts) / 60.0
            if age_minutes > max_age_minutes:
                stale_skipped += 1
                state.record_digest_event(
                    day=day_str,
                    event_iso=em.date_iso,
                    lane="digest",
                    category=route.category,
                    status="info",
                    host=route.host,
                    folder=em.folder_label,
                    subject=em.subject,
                    detail=f"Skipped stale backlog ({age_minutes:.0f}m old): {em.subject[:80]}",
                    msg_key=em.msg_key,
                )
                state.mark_seen(em)
                continue

        # Lane 3 (IMMEDIATE): check storm cooldown + intra-batch dedup before burning an agy -p call
        if state and not force_notify:
            if route.storm_key in batch_storm_keys:
                storm_suppressed += 1
                state.mark_seen(em)
                logger.info("Intra-batch storm dedup suppressed duplicate for '%s'", route.storm_key)
                continue
            hit = state.check_storm_cooldown(route.storm_key, now_ts, storm_cooldown_sec)
            if hit is not None:
                existing_note, hit_count = hit
                append_storm_hit(Path(existing_note), hit_count, em.date_iso, em.subject)
                storm_suppressed += 1
                state.mark_seen(em)
                logger.info(
                    "Storm-grouped occurrence #%d for '%s' -> appended to %s",
                    hit_count,
                    route.storm_key,
                    Path(existing_note).name,
                )
                continue
            batch_storm_keys.add(route.storm_key)

        immediate_queue.append((em, route))

    logger.info(
        "Routed %d email(s): drop=%d, digest=%d, stale_skipped=%d, storm_suppressed=%d, immediate_for_llm=%d",
        len(emails),
        dropped_count,
        digest_count,
        stale_skipped,
        storm_suppressed,
        len(immediate_queue),
    )

    agy_cfg = cfg["agy"]
    prompt_path = SCRIPT_DIR / "prompt.txt"
    schema_path = SCRIPT_DIR / "schema.json"
    crit_folders = set(cfg.get("critical_fallback_folders", []))
    crit_folders_lower = {f.lower() for f in crit_folders}

    alerted_count = 0
    calls_this_run = 0
    calls_today = state.get_llm_calls_today(today_str) if state else 0
    for start in range(0, len(immediate_queue), batch_size):
        chunk = immediate_queue[start : start + batch_size]

        # Enforce per-run and per-day LLM call circuit breakers (prevents lag & quota burn)
        budget_hit_reason = ""
        if state and not force_notify:
            if max_calls_per_run > 0 and calls_this_run >= max_calls_per_run:
                budget_hit_reason = f"per-run cap ({max_calls_per_run} call(s)) reached"
            elif max_calls_per_day > 0 and calls_today >= max_calls_per_day:
                budget_hit_reason = f"daily cap ({max_calls_per_day} call(s)) reached"

        if budget_hit_reason:
            logger.warning(
                "Skipping agy -p for %d email(s): %s. Recording into Daily Digest instead.",
                len(chunk),
                budget_hit_reason,
            )
            for em, route in chunk:
                day_str = _event_day(em)
                is_crit_folder = em.folder_basename.lower() in crit_folders_lower
                state.record_digest_event(
                    day=day_str,
                    event_iso=em.date_iso,
                    lane="immediate" if is_crit_folder else "digest",
                    category=route.category,
                    status="fail" if is_crit_folder else "warn",
                    host=route.host,
                    folder=em.folder_label,
                    subject=em.subject,
                    detail=f"LLM capped ({budget_hit_reason}): {em.subject[:80]}",
                    msg_key=em.msg_key,
                )
                state.mark_seen(em)
            continue

        sanitized_batch: List[Dict[str, Any]] = []
        vaults: List[TokenVault] = []

        for local_idx, (em, route) in enumerate(chunk):
            payload, vault = prepare_sanitized_item(local_idx, em, route, custom_terms, max_body_chars)
            sanitized_batch.append(payload)
            vaults.append(vault)

        logger.info(
            "Triaging batch of %d scrubbed immediate email(s) via agy -p (model=%s, today=%d/%s)...",
            len(chunk),
            agy_cfg["model"],
            calls_today + 1,
            max_calls_per_day if max_calls_per_day > 0 else "inf",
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
        calls_this_run += 1
        if state:
            calls_today = state.increment_llm_calls(today_str, 1)

        for (em, route), vault, raw_decision in zip(chunk, vaults, decisions):
            stitched = stitch_decision(raw_decision, vault)
            day_str = _event_day(em)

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

            note_stem = ""
            if should_emit_alert(stitched, min_sev, force=force_notify):
                note_path = write_obsidian_alert(
                    alerts_dir=alerts_dir,
                    email_obj=em,
                    stitched=stitched,
                    vault=vault,
                    max_excerpt_lines=max_excerpt_lines,
                )
                note_stem = note_path.stem
                send_kde_notification(
                    stitched=stitched,
                    email_obj=em,
                    note_path=note_path,
                    vault_name=vault_name,
                    alerts_dir=alerts_dir,
                )
                if state:
                    state.record_storm_note(route.storm_key, str(note_path), time.time())
                alerted_count += 1
                logger.info("Alert written & KDE notification sent: %s", note_path)

            # Record escalated immediate alerts in the Daily Digest too so the verdict is complete
            if state and (stitched.severity in ("important", "critical") or route.status == "fail"):
                touched_days.add(day_str)
                state.record_digest_event(
                    day=day_str,
                    event_iso=em.date_iso,
                    lane="immediate",
                    category=route.category,
                    status="fail" if stitched.severity == "critical" or route.status == "fail" else "warn",
                    host=route.host,
                    folder=em.folder_label,
                    subject=em.subject,
                    detail=stitched.title,
                    msg_key=em.msg_key,
                    note_name=note_stem,
                )

            if state:
                state.mark_seen(em)

    # Check Pipeline silence watchdog; only write Daily Digest on --once if explicitly enabled
    if state:
        pipe_iso, pipe_stale = check_pipeline_watchdog(
            cfg, state, logger, received_any_mail_this_run=len(emails) > 0
        )
        if cfg.get("digest", {}).get("write_on_once", False):
            if pipe_stale:
                touched_days.add(datetime.now().astimezone().strftime("%Y-%m-%d"))
            for day_str in sorted(touched_days):
                events = state.get_digest_events(day_str)
                digest_path = write_daily_digest(
                    alerts_dir=alerts_dir,
                    day_str=day_str,
                    events=events,
                    pipeline_last_seen_iso=pipe_iso,
                    pipeline_stale=pipe_stale,
                )
                logger.info("Updated Daily Digest (%d events): %s", len(events), digest_path)

    logger.info(
        "Done. Emitted %d immediate alert(s); rolled %d routine event(s) into Daily Digest.",
        alerted_count,
        digest_count,
    )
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
            now_ts = time.time()
            gap_mins = float(cfg.get("limits", {}).get("skip_backlog_after_gap_minutes", 35))
            last_run_raw = state.get_meta("last_run_ts")
            state.set_meta("last_run_ts", str(now_ts))

            if gap_mins > 0 and last_run_raw is not None and not force_notify:
                try:
                    elapsed_min = (now_ts - float(last_run_raw)) / 60.0
                except ValueError:
                    elapsed_min = 0.0
                if elapsed_min > gap_mins:
                    count = bootstrap_offsets(folders, state)
                    logger.info(
                        "Detected boot/wake after %.1f min gap (>%.0f min) — fast-forwarded %d folders to EOF (0 LLM calls, 0 popups).",
                        elapsed_min,
                        gap_mins,
                        count,
                    )
                    return 0

            new_emails = read_new_messages(folders, state)
            if limit is not None and limit > 0:
                new_emails = new_emails[:limit]
            rc = process_emails_live(
                new_emails,
                cfg,
                logger,
                state=state,
                force_notify=force_notify,
            )
            retention_days = int(cfg.get("obsidian", {}).get("retention_days", 0))
            if retention_days > 0:
                stats = prune_old_alerts(Path(cfg["obsidian"]["alerts_dir"]), retention_days=retention_days)
                if stats["deleted_files"] or stats["deleted_dirs"]:
                    logger.info(
                        "Auto-pruned alerts older than %d days: %s",
                        retention_days,
                        stats,
                    )
                state.prune_old_records(digest_keep_days=max(14, retention_days))
            return rc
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
        description="Read-only Thunderbird mbox watcher with 3-lane routing, local sanitization, agy -p triage, stitching, Daily Verdict Digest, and KDE alerts."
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
    mode.add_argument("--dry-run", action="store_true", help="Inspect recent emails, routing, and redaction without calling agy -p")
    mode.add_argument("--simulate-routing", action="store_true", help="Show 3-lane routing stats across last N emails (zero LLM calls)")
    mode.add_argument("--digest", action="store_true", help="Regenerate the Daily Digest note for today (or --day)")
    mode.add_argument("--prune", action="store_true", help="Delete alert notes older than retention_days (preserves status: pinned / keep: true)")
    mode.add_argument("--test-last", type=int, metavar="N", help="Run live end-to-end triage on last N emails without advancing offsets")
    mode.add_argument("--test-notify", action="store_true", help="Create a sample alert note and fire a test KDE notification")
    mode.add_argument("--once", action="store_true", help="Run one incremental cycle on newly arrived emails")

    parser.add_argument("--last", type=int, default=5, help="Number of recent emails for --dry-run / --simulate-routing (default: 5)")
    parser.add_argument("--folder", type=str, default=None, help="Filter folder path substring (for --dry-run / --simulate-routing / --test-last)")
    parser.add_argument("--day", type=str, default=None, help="Date YYYY-MM-DD for --digest (default: today)")
    parser.add_argument("--notify-digest", action="store_true", help="Send a KDE notification when running --digest")
    parser.add_argument("--show-sanitized", action="store_true", help="Print scrubbed payload and token map in --dry-run")
    parser.add_argument("--prune-dry-run", action="store_true", help="Preview --prune deletions without deleting files")
    parser.add_argument("--limit", type=int, default=None, help="Max new emails to process in --once")
    parser.add_argument("--force-notify", action="store_true", help="Write Obsidian note & notify regardless of severity (useful for testing)")

    args = parser.parse_args()
    cfg = load_config(args.config)
    logger = setup_logging(Path(cfg["state_dir"]), verbose=args.verbose)

    if args.list_folders:
        return cmd_list_folders(cfg)
    if args.bootstrap:
        return cmd_bootstrap(cfg, logger)
    if args.simulate_routing:
        return cmd_simulate_routing(cfg, args.last, args.folder)
    if args.dry_run:
        return cmd_dry_run(cfg, args.last, args.folder, args.show_sanitized)
    if args.digest:
        return cmd_digest(cfg, args.day, args.notify_digest, logger)
    if args.prune:
        return cmd_prune(cfg, args.prune_dry_run, logger)
    if args.test_notify:
        return cmd_test_notify(cfg, logger)
    if args.test_last is not None:
        return cmd_test_last(cfg, logger, args.test_last, args.folder, args.force_notify)
    if args.once:
        return cmd_once(cfg, logger, args.limit, args.force_notify)
    return 0


if __name__ == "__main__":
    sys.exit(main())
