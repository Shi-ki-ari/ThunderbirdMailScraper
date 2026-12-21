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
    lines.append("> [!quote]- Original Email Excerpt (secrets scrubbed)")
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
