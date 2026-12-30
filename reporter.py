"""Obsidian Markdown report builder (with local re-hydration) and KDE notifier."""

from __future__ import annotations

import json
import re
import subprocess
import sys
import urllib.parse
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

from mbox_tailer import ParsedEmail
from sanitizer import TokenVault, scrub_secrets_only
from triage_agy import TriageDecision

SEVERITY_RANK = {"ignore": 0, "info": 1, "important": 2, "critical": 3}


def slugify(text: str, max_len: int = 48) -> str:
    slug = re.sub(r"[^a-zA-Z0-9]+", "-", text.lower()).strip("-")
    return (slug[:max_len].rstrip("-")) or "alert"


def should_emit_alert(decision: TriageDecision, min_severity: str, force: bool = False) -> bool:
    if force:
        return True
    if not decision.should_notify:
        return False
    return SEVERITY_RANK.get(decision.severity, 0) >= SEVERITY_RANK.get(min_severity.lower(), 2)


def stitch_decision(decision: TriageDecision, vault: TokenVault) -> TriageDecision:
    """Re-hydrate all placeholder tokens in the LLM's output locally."""
    return TriageDecision(
        email_index=decision.email_index,
        severity=decision.severity,
        should_notify=decision.should_notify,
        title=vault.rehydrate(decision.title),
        why_important=vault.rehydrate(decision.why_important),
        summary=vault.rehydrate_list(decision.summary),
        recommended_actions=vault.rehydrate_list(decision.recommended_actions),
        is_fallback=decision.is_fallback,
    )


def render_obsidian_markdown(
    email_obj: ParsedEmail,
    stitched: TriageDecision,
    vault: TokenVault,
    max_excerpt_lines: int = 40,
) -> str:
    """Render an Obsidian-ready Markdown note combining real metadata, stitched AI summary, and scrubbed excerpt."""
    sev_upper = stitched.severity.upper()
    entities = vault.entities_by_category()

    # Exact metadata directly from original parsed email (never passed through LLM)
    fm_lines = [
        "---",
        "type: mail-alert",
        f"severity: {stitched.severity}",
        f"date: {json.dumps(email_obj.date_iso)}",
        f"folder: {json.dumps(email_obj.folder_label)}",
        f"from: {json.dumps(email_obj.sender)}",
        f"subject: {json.dumps(email_obj.subject)}",
        f"message_id: {json.dumps(email_obj.message_id)}",
        f"llm_fallback: {'true' if stitched.is_fallback else 'false'}",
        "status: unread",
        "tags:",
        "  - mail-alert",
        f"  - severity/{stitched.severity}",
        "---",
    ]

    lines: List[str] = list(fm_lines)
    lines.append("")
    lines.append(f"# [{sev_upper}] {stitched.title}")
    lines.append("")

    callout_type = "danger" if stitched.severity == "critical" else "warning"
    lines.append(f"> [!{callout_type}] Why It's {sev_upper.title()}")
    for why_line in (stitched.why_important or "Flagged as requiring attention.").splitlines():
        lines.append(f"> {why_line}")
    lines.append("")

    lines.append("## Summary")
    if stitched.summary:
        for bullet in stitched.summary:
            lines.append(f"- {bullet}")
    else:
        lines.append(f"- Subject: {email_obj.subject}")
    lines.append("")

    if stitched.recommended_actions:
        lines.append("## Recommended Actions")
        for action in stitched.recommended_actions:
            lines.append(f"- [ ] {action}")
        lines.append("")

    lines.append("## Metadata & Involved Entities")
    lines.append(f"- **Folder:** `{email_obj.folder_label}`")
    lines.append(f"- **From:** `{email_obj.sender or '(unknown)'}`")
    lines.append(f"- **Original Subject:** {email_obj.subject}")
    lines.append(f"- **Date:** `{email_obj.date_iso}`")

    label_map: List[tuple[str, List[str]]] = [
        ("Hosts", entities.get("HOST", [])),
        ("Domains", entities.get("DOMAIN", [])),
        ("Private IPs", entities.get("PRIV_IP", [])),
        ("Public IPs", entities.get("PUB_IP", [])),
        ("Emails", entities.get("EMAIL", [])),
        ("Tickets", entities.get("TICKET", [])),
        ("URLs", entities.get("URL", [])),
    ]
    for cat_name, vals in label_map:
        if vals:
            formatted = ", ".join(f"`{v}`" for v in vals[:10])
            lines.append(f"- **{cat_name}:** {formatted}")

    # Include any custom dictionary categories (e.g. CORP, CLIENT, PERSON)
    std_keys = {"HOST", "DOMAIN", "PRIV_IP", "PUB_IP", "EMAIL", "TICKET", "URL", "USER"}
    for cat_key, vals in entities.items():
        if cat_key not in std_keys and vals:
            formatted = ", ".join(f"`{v}`" for v in vals[:10])
            lines.append(f"- **{cat_key.title()}:** {formatted}")

    lines.append("")

    # Collapsible original excerpt with secrets still scrubbed (Layer 1 only)
    safe_excerpt_lines = scrub_secrets_only(email_obj.body_text).splitlines()
    truncated = len(safe_excerpt_lines) > max_excerpt_lines
    shown_lines = safe_excerpt_lines[:max_excerpt_lines]
    lines.append("> [!quote]- Original Email Excerpt (local only — passwords/keys stripped)")
    if shown_lines:
        for ex_line in shown_lines:
            lines.append(f"> {ex_line}" if ex_line else ">")
        if truncated:
            lines.append(">")
            lines.append(f"> *(truncated — {len(safe_excerpt_lines) - max_excerpt_lines} more lines in Thunderbird)*")
    else:
        lines.append("> *(empty text body)*")
    lines.append("")

    return "\n".join(lines)


def write_obsidian_alert(
    alerts_dir: Path,
    email_obj: ParsedEmail,
    stitched: TriageDecision,
    vault: TokenVault,
    max_excerpt_lines: int = 40,
) -> Path:
    now = datetime.now().astimezone()
    day_dir = alerts_dir / now.strftime("%Y-%m-%d")
    day_dir.mkdir(parents=True, exist_ok=True)

    base_name = f"{now.strftime('%H%M%S')}_{stitched.severity}_{slugify(stitched.title)}"
    target = day_dir / f"{base_name}.md"
    suffix = 2
    while target.exists():
        target = day_dir / f"{base_name}_{suffix}.md"
        suffix += 1

    content = render_obsidian_markdown(
        email_obj=email_obj,
        stitched=stitched,
        vault=vault,
        max_excerpt_lines=max_excerpt_lines,
    )
    target.write_text(content, encoding="utf-8")
    return target


def append_storm_hit(note_path: Path, hit_count: int, timestamp_iso: str, subject: str) -> bool:
    """Append a storm-suppression line to an existing alert note instead of creating duplicate notes."""
    if not note_path.is_file():
        return False
    marker = "## Repeated Occurrences (Storm-Grouped)"
    existing = note_path.read_text(encoding="utf-8")
    entry = f"- `{timestamp_iso}` — Occurrence **#{hit_count}** (suppressed duplicate notification): {subject[:120]}"
    if marker in existing:
        updated = existing.rstrip() + "\n" + entry + "\n"
    else:
        updated = existing.rstrip() + f"\n\n{marker}\n{entry}\n"
    note_path.write_text(updated, encoding="utf-8")
    return True


CATEGORY_LABELS = {
    "backups": "Backups",
    "pipeline": "Pipeline Heartbeat",
    "disk_health": "Disk SMART Health",
    "ssh_root_logins": "Root / SSH Logins",
    "firewall_blocks": "Firewall / LFD Blocks",
    "cron_logs": "Cron & System Logs",
    "ssl_notices": "SSL Notices",
    "hosting_advisories": "Hosting Advisories",
    "security_notices": "Security Notices",
    "infra_alerts": "Infra & Service Alerts",
    "general": "Other Infra / Mail",
}


def render_daily_digest(
    day_str: str,
    events: List[Dict[str, str]],
    pipeline_last_seen_iso: Optional[str] = None,
    pipeline_stale: bool = False,
) -> str:
    """Render one living Obsidian Daily Verdict Digest note summarizing routine checks & failures."""
    now_iso = datetime.now().astimezone().isoformat(timespec="seconds")

    failures = [e for e in events if e.get("status") == "fail"]
    warnings = [e for e in events if e.get("status") == "warn"]
    total = len(events)

    by_cat: Dict[str, List[Dict[str, str]]] = {}
    for ev in events:
        by_cat.setdefault(ev.get("category", "general"), []).append(ev)

    if failures or pipeline_stale:
        verdict_type = "danger"
        verdict_headline = (
            f"Verdict: {len(failures)} Failure(s) / Escalation(s) Detected"
            + (" + Pipeline Watchdog Stale" if pipeline_stale else "")
        )
        verdict_body = (
            f"{total} events tracked today: **{len(failures)} failed/escalated**, "
            f"**{len(warnings)} warning(s)**, **{total - len(failures) - len(warnings)} OK/info**."
        )
    elif warnings:
        verdict_type = "warning"
        verdict_headline = f"Verdict: Routine Checks Healthy ({len(warnings)} Minor Warning(s))"
        verdict_body = (
            f"{total} events tracked today with **0 failures** and **{len(warnings)} warning/advisory item(s)**."
        )
    else:
        verdict_type = "success"
        verdict_headline = "Verdict: All Routine Infrastructure Checks Nominal"
        verdict_body = (
            f"{total} events tracked today — backups, disk checks, cron jobs, and pipeline heartbeats are clean."
            if total > 0
            else "No routine events recorded yet today."
        )

    lines: List[str] = [
        "---",
        "type: mail-digest",
        f"date: {json.dumps(day_str)}",
        f"updated: {json.dumps(now_iso)}",
        f"total_events: {total}",
        f"failures: {len(failures)}",
        f"warnings: {len(warnings)}",
        "tags:",
        "  - mail-digest",
        "---",
        "",
        f"# Daily Infrastructure Mail Digest — {day_str}",
        "",
        f"> [!{verdict_type}] {verdict_headline}",
        f"> {verdict_body}",
        f"> *(Last updated: `{now_iso}`)*",
        "",
        "## Category Rollup",
        "",
        "| Category | Total | OK / Info | Warn | Fail | Status |",
        "| --- | ---: | ---: | ---: | ---: | --- |",
    ]

    ordered_cats = [c for c in CATEGORY_LABELS if c in by_cat] + [
        c for c in sorted(by_cat) if c not in CATEGORY_LABELS
    ]
    if not ordered_cats:
        lines.append("| *(no events yet)* | 0 | 0 | 0 | 0 | — |")
    else:
        for cat in ordered_cats:
            cat_events = by_cat[cat]
            c_fail = sum(1 for e in cat_events if e["status"] == "fail")
            c_warn = sum(1 for e in cat_events if e["status"] == "warn")
            c_ok = len(cat_events) - c_fail - c_warn
            badge = "FAIL" if c_fail else ("WARN" if c_warn else "OK")
            label = CATEGORY_LABELS.get(cat, cat)
            lines.append(f"| {label} | {len(cat_events)} | {c_ok} | {c_warn} | {c_fail} | **{badge}** |")

    if pipeline_last_seen_iso:
        pipe_state = "STALE / MISSING" if pipeline_stale else "Healthy"
        lines.append("")
        lines.append(f"- **Pipeline Watchdog:** {pipe_state} (last heartbeat: `{pipeline_last_seen_iso}`)")

    if failures:
        lines.extend(["", "## Failures & Escalated Alerts", ""])
        for ev in failures:
            ts_short = ev["event_iso"][11:19] if len(ev["event_iso"]) >= 19 else ev["event_iso"]
            link = f" → [[{ev['note_name']}]]" if ev.get("note_name") else ""
            lines.append(
                f"- `{ts_short}` **[{CATEGORY_LABELS.get(ev['category'], ev['category'])}]** "
                f"`{ev['host']}` — {ev['detail']}{link}"
            )

    # Backup summary details
    backup_events = by_cat.get("backups", [])
    if backup_events:
        ok_b = [e for e in backup_events if e["status"] == "ok"]
        bad_b = [e for e in backup_events if e["status"] != "ok"]
        unique_hosts = sorted({e["host"] for e in ok_b})
        lines.extend(["", "## Backups Verdict", ""])
        lines.append(
            f"- **{len(ok_b)}/{len(backup_events)} OK** across {len(unique_hosts)} host(s)."
        )
        for ev in bad_b:
            link = f" → [[{ev['note_name']}]]" if ev.get("note_name") else ""
            lines.append(f"- **{ev['status'].upper()}** `{ev['host']}`: {ev['detail']}{link}")

    # Root / SSH login summary
    ssh_events = by_cat.get("ssh_root_logins", [])
    if ssh_events:
        lines.extend(["", "## Root / SSH Logins", ""])
        by_detail: Dict[str, int] = {}
        for ev in ssh_events:
            key = f"{'🚨 ' if ev['status'] == 'fail' else ''}{ev['detail']}"
            by_detail[key] = by_detail.get(key, 0) + 1
        for detail_key, count in sorted(by_detail.items(), key=lambda kv: (-kv[1], kv[0])):
            suffix = f" ({count}x)" if count > 1 else ""
            lines.append(f"- {detail_key}{suffix}")

    # Warnings / advisories rollup (grouped by host + detail to avoid clutter)
    non_backup_warns = [e for e in warnings if e["category"] != "backups"]
    if non_backup_warns:
        lines.extend(["", "## Advisories & Warnings", ""])
        grouped_w: Dict[str, int] = {}
        for ev in non_backup_warns:
            k = f"`{ev['host']}` — {ev['detail']}"
            grouped_w[k] = grouped_w.get(k, 0) + 1
        for k, cnt in sorted(grouped_w.items(), key=lambda kv: (-kv[1], kv[0]))[:25]:
            suffix = f" ({cnt}x)" if cnt > 1 else ""
            lines.append(f"- {k}{suffix}")

    lines.append("")
    return "\n".join(lines)


def write_daily_digest(
    alerts_dir: Path,
    day_str: str,
    events: List[Dict[str, str]],
    pipeline_last_seen_iso: Optional[str] = None,
    pipeline_stale: bool = False,
) -> Path:
    day_dir = alerts_dir / day_str
    day_dir.mkdir(parents=True, exist_ok=True)
    target = day_dir / f"Daily Digest - {day_str}.md"
    content = render_daily_digest(
        day_str=day_str,
        events=events,
        pipeline_last_seen_iso=pipeline_last_seen_iso,
        pipeline_stale=pipeline_stale,
    )
    target.write_text(content, encoding="utf-8")
    return target


DATE_DIR_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
PINNED_FRONTMATTER_RE = re.compile(r"(?im)^(?:status:\s*pinned|keep:\s*true)\s*$")


def _is_pinned_note(md_path: Path) -> bool:
    """Return True if the note's YAML frontmatter marks status: pinned or keep: true."""
    try:
        head = md_path.read_text(encoding="utf-8", errors="replace")[:1500]
    except OSError:
        return True
    if not head.startswith("---"):
        return False
    end = head.find("\n---", 3)
    if end == -1:
        return False
    frontmatter = head[3:end]
    return bool(PINNED_FRONTMATTER_RE.search(frontmatter))


def prune_old_alerts(
    alerts_dir: Path,
    retention_days: int,
    dry_run: bool = False,
    today: Optional[datetime] = None,
) -> Dict[str, int]:
    """Delete YYYY-MM-DD alert notes older than retention_days, preserving pinned notes."""
    stats = {"deleted_files": 0, "deleted_dirs": 0, "preserved_pinned": 0}
    if retention_days <= 0 or not alerts_dir.is_dir():
        return stats

    from datetime import timedelta

    ref_now = today or datetime.now().astimezone()
    cutoff_day = (ref_now - timedelta(days=retention_days)).strftime("%Y-%m-%d")

    for entry in sorted(alerts_dir.iterdir()):
        if not entry.is_dir() or not DATE_DIR_RE.match(entry.name):
            continue
        if entry.name >= cutoff_day:
            continue

        remaining = False
        for child in sorted(entry.iterdir()):
            if child.is_file() and child.suffix.lower() == ".md":
                if _is_pinned_note(child):
                    stats["preserved_pinned"] += 1
                    remaining = True
                    continue
                if not dry_run:
                    child.unlink(missing_ok=True)
                stats["deleted_files"] += 1
            else:
                remaining = True

        if not remaining:
            if not dry_run:
                try:
                    entry.rmdir()
                except OSError:
                    continue
            stats["deleted_dirs"] += 1

    return stats


def send_digest_notification(
    day_str: str,
    events: List[Dict[str, str]],
    note_path: Path,
    vault_name: str,
    alerts_dir: Path,
    pipeline_stale: bool = False,
    helper_script: Optional[Path] = None,
) -> None:
    """Fire one clean KDE notification summarizing today's Daily Digest verdict."""
    helper = helper_script or (Path(__file__).resolve().parent / "notify_helper.py")
    failures = sum(1 for e in events if e.get("status") == "fail")
    warnings = sum(1 for e in events if e.get("status") == "warn")
    total = len(events)
    ok_cnt = total - failures - warnings

    if failures or pipeline_stale:
        urgency = "normal"
        icon = "dialog-warning"
        title = f"[DAILY DIGEST] {failures} failure(s) today ({day_str})"
    else:
        urgency = "low"
        icon = "mail-read"
        title = f"[DAILY DIGEST] All routine checks OK ({day_str})"

    body = (
        f"{total} events tracked: {ok_cnt} OK/info, {warnings} warn, {failures} fail.\n"
        f"Summary: {note_path.name}"
    )
    obsidian_uri = build_obsidian_uri(vault_name, alerts_dir, note_path)

    subprocess.Popen(
        [
            sys.executable,
            str(helper),
            "--urgency",
            urgency,
            "--icon",
            icon,
            "--title",
            title,
            "--body",
            body,
            "--obsidian-uri",
            obsidian_uri,
            "--file-path",
            str(note_path),
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )


def build_obsidian_uri(vault_name: str, alerts_dir: Path, note_path: Path) -> str:
    """Build an `obsidian://open?vault=...&file=...` URI for direct click-to-open."""
    vault_root = alerts_dir.parent
    try:
        rel = note_path.relative_to(vault_root).as_posix()
    except ValueError:
        rel = note_path.name
    return (
        f"obsidian://open?vault={urllib.parse.quote(vault_name, safe='')}"
        f"&file={urllib.parse.quote(rel, safe='')}"
    )


def send_kde_notification(
    stitched: TriageDecision,
    email_obj: ParsedEmail,
    note_path: Path,
    vault_name: str,
    alerts_dir: Path,
    helper_script: Optional[Path] = None,
) -> None:
    """Spawn notify_helper.py detached so KDE interactive actions never block tb_watcher."""
    helper = helper_script or (Path(__file__).resolve().parent / "notify_helper.py")
    urgency = "critical" if stitched.severity == "critical" else "normal"
    icon = "dialog-error" if stitched.severity == "critical" else "mail-mark-important"

    sev_tag = stitched.severity.upper()
    title = f"[{sev_tag}] {stitched.title}"[:120]
    why_short = stitched.why_important.replace("\n", " ").strip()[:240]
    body = f"{why_short}\n\nFolder: {email_obj.folder_label}\nSummary: {note_path.name}"

    obsidian_uri = build_obsidian_uri(vault_name, alerts_dir, note_path)

    subprocess.Popen(
        [
            sys.executable,
            str(helper),
            "--urgency",
            urgency,
            "--icon",
            icon,
            "--title",
            title,
            "--body",
            body,
            "--obsidian-uri",
            obsidian_uri,
            "--file-path",
            str(note_path),
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
