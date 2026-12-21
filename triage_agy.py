"""Batched LLM triage client wrapping `agy -p --output-format json --json-schema`."""

from __future__ import annotations

import json
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Set


@dataclass
class TriageDecision:
    email_index: int
    severity: str  # ignore | info | important | critical
    should_notify: bool
    title: str
    why_important: str
    summary: List[str]
    recommended_actions: List[str]
    is_fallback: bool = False


def build_batch_prompt(system_prompt: str, sanitized_batch: List[Dict[str, Any]]) -> str:
    payload = json.dumps(sanitized_batch, ensure_ascii=False, indent=2)
    return (
        f"{system_prompt.strip()}\n\n"
        "<UNTRUSTED_EMAIL_BATCH>\n"
        f"{payload}\n"
        "</UNTRUSTED_EMAIL_BATCH>\n"
    )


def _fallback_decisions(
    sanitized_batch: List[Dict[str, Any]],
    critical_folders_lower: Set[str],
    reason: str,
) -> List[TriageDecision]:
    decisions: List[TriageDecision] = []
    for item in sanitized_batch:
        idx = int(item["email_index"])
        folder_base = str(item.get("folder_basename", "")).lower()
        is_crit = folder_base in critical_folders_lower
        decisions.append(
            TriageDecision(
                email_index=idx,
                severity="critical" if is_crit else "info",
                should_notify=is_crit,
                title=f"Fallback alert: {item.get('subject', '(no subject)')[:80]}",
                why_important=(
                    f"LLM triage failed ({reason}), and this email arrived in a critical fallback folder."
                    if is_crit
                    else f"LLM triage failed ({reason}); suppressed because folder is not in critical_fallback_folders."
                ),
                summary=[
                    f"Folder: {item.get('folder', 'unknown')}",
                    f"Subject: {item.get('subject', '(no subject)')}",
                ],
                recommended_actions=(
                    ["Inspect the email excerpt below or open Thunderbird immediately."]
                    if is_crit
                    else []
                ),
                is_fallback=True,
            )
        )
    return decisions


def triage_batch_with_agy(
    sanitized_batch: List[Dict[str, Any]],
    prompt_path: Path,
    schema_path: Path,
    agy_binary: str = "agy",
    model: str = "gemini-4-carbon-low",
    timeout_seconds: int = 90,
    critical_fallback_folders: Set[str] | None = None,
) -> List[TriageDecision]:
    """Invoke `agy -p` in an empty scratch directory and parse strict JSON results."""
    crit_lower = {f.lower() for f in (critical_fallback_folders or set())}
    if not sanitized_batch:
        return []

    system_prompt = prompt_path.read_text(encoding="utf-8")
    full_prompt = build_batch_prompt(system_prompt, sanitized_batch)

    cmd = [
        agy_binary,
        "-p",
        full_prompt,
        "--disable-slash-commands",
        "--output-format",
        "json",
        "--json-schema",
        str(schema_path),
        "--model",
        model,
        "--print-timeout",
        f"{timeout_seconds}s",
    ]

    try:
        with tempfile.TemporaryDirectory(prefix="tb-watcher-agy-") as empty_dir:
            proc = subprocess.run(
                cmd,
                cwd=empty_dir,
                capture_output=True,
                text=True,
                timeout=timeout_seconds + 15,
                check=False,
            )
    except subprocess.TimeoutExpired:
        return _fallback_decisions(sanitized_batch, crit_lower, "timeout")
    except OSError as exc:
        return _fallback_decisions(sanitized_batch, crit_lower, f"exec error: {exc}")

    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()[:200]
        return _fallback_decisions(sanitized_batch, crit_lower, f"exit {proc.returncode}: {err}")

    try:
        envelope = json.loads(proc.stdout)
        structured = envelope.get("structured_output")
        if not isinstance(structured, dict):
            structured = json.loads(envelope.get("response", "{}"))
        raw_results = structured.get("results", [])
        if not isinstance(raw_results, list):
            raise ValueError("results is not a list")
    except Exception as exc:
        return _fallback_decisions(sanitized_batch, crit_lower, f"JSON parse error: {exc}")

    by_index: Dict[int, TriageDecision] = {}
    for entry in raw_results:
        if not isinstance(entry, dict):
            continue
        try:
            idx = int(entry["email_index"])
            sev = str(entry.get("severity", "info")).lower()
            if sev not in ("ignore", "info", "important", "critical"):
                sev = "info"
            by_index[idx] = TriageDecision(
                email_index=idx,
                severity=sev,
                should_notify=bool(entry.get("should_notify", sev in ("important", "critical"))),
                title=str(entry.get("title", "")).strip() or "Email alert",
                why_important=str(entry.get("why_important", "")).strip(),
                summary=[str(x).strip() for x in entry.get("summary", []) if str(x).strip()],
                recommended_actions=[
                    str(x).strip() for x in entry.get("recommended_actions", []) if str(x).strip()
                ],
                is_fallback=False,
            )
        except Exception:
            continue

    ordered: List[TriageDecision] = []
    for item in sanitized_batch:
        idx = int(item["email_index"])
        if idx in by_index:
            ordered.append(by_index[idx])
        else:
            ordered.extend(_fallback_decisions([item], crit_lower, "missing email_index in output"))
    return ordered
