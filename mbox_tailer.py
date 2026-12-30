"""Read-only Thunderbird mbox discovery, incremental byte-offset tailing, and MIME parsing."""

from __future__ import annotations

import email
import email.header
import email.policy
import email.utils
import hashlib
import os
import re
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

FROM_LINE_RE = re.compile(rb"(?:^|\r?\n)From [^\r\n]*\r?\n")
REPLY_HEADER_RE = re.compile(
    r"^\s*(?:On .+ wrote:|From:\s+.+|-----Original Message-----|----+ Forwarded message ----+)\s*$",
    re.IGNORECASE,
)


@dataclass
class ParsedEmail:
    msg_key: str
    message_id: str
    folder_label: str
    folder_basename: str
    mbox_path: str
    sender: str
    to: str
    subject: str
    date_raw: str
    date_iso: str
    body_text: str


class _HTMLTextExtractor(HTMLParser):
    """Minimal stdlib HTML-to-plain-text converter."""

    _SKIP_TAGS = {"script", "style", "head", "noscript"}
    _BLOCK_TAGS = {"p", "div", "br", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6", "hr"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._skip_depth = 0
        self._parts: List[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        if t in self._SKIP_TAGS:
            self._skip_depth += 1
        elif self._skip_depth == 0 and t in self._BLOCK_TAGS:
            self._parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in self._SKIP_TAGS and self._skip_depth > 0:
            self._skip_depth -= 1
        elif self._skip_depth == 0 and t in {"p", "div", "tr", "li"}:
            self._parts.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0:
            self._parts.append(data)

    def get_text(self) -> str:
        raw = "".join(self._parts)
        lines = [re.sub(r"[ \t]+", " ", line).strip() for line in raw.splitlines()]
        out: List[str] = []
        blank_run = 0
        for line in lines:
            if not line:
                blank_run += 1
                if blank_run <= 1:
                    out.append("")
            else:
                blank_run = 0
                out.append(line)
        return "\n".join(out).strip()


def html_to_text(html_content: str) -> str:
    parser = _HTMLTextExtractor()
    parser.feed(html_content)
    parser.close()
    return parser.get_text()


def decode_mime_header(value: Optional[str]) -> str:
    if not value:
        return ""
    try:
        decoded_parts = email.header.decode_header(value)
        chunks: List[str] = []
        for part, charset in decoded_parts:
            if isinstance(part, bytes):
                enc = charset or "utf-8"
                try:
                    chunks.append(part.decode(enc, errors="replace"))
                except LookupError:
                    chunks.append(part.decode("utf-8", errors="replace"))
            else:
                chunks.append(str(part))
        return re.sub(r"\s+", " ", "".join(chunks)).strip()
    except Exception:
        return str(value).strip()


def parse_date_iso(date_raw: str) -> str:
    if not date_raw:
        return datetime.now().astimezone().isoformat(timespec="seconds")
    try:
        dt = email.utils.parsedate_to_datetime(date_raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone().isoformat(timespec="seconds")
    except Exception:
        return datetime.now().astimezone().isoformat(timespec="seconds")


def clean_body_text(text: str) -> str:
    """Trim signatures, deep quoted reply chains, and excessive blank lines."""
    lines = text.replace("\r\n", "\n").replace("\r", "\n").splitlines()
    cleaned: List[str] = []
    quoted_streak = 0
    for line in lines:
        if line == "-- " or line.strip() == "--":
            break
        if REPLY_HEADER_RE.match(line) and len(cleaned) >= 3:
            break
        if line.lstrip().startswith(">"):
            quoted_streak += 1
            if quoted_streak <= 2:
                cleaned.append(line)
            continue
        quoted_streak = 0
        cleaned.append(line)

    # Collapse >2 consecutive blank lines
    out: List[str] = []
    blanks = 0
    for line in cleaned:
        if not line.strip():
            blanks += 1
            if blanks <= 1:
                out.append("")
        else:
            blanks = 0
            out.append(line.rstrip())
    return "\n".join(out).strip()


def extract_body_from_message(msg: email.message.Message) -> str:
    plain_parts: List[str] = []
    html_parts: List[str] = []

    if msg.is_multipart():
        for part in msg.walk():
            if part.is_multipart():
                continue
            disp = (part.get("Content-Disposition") or "").lower()
            if "attachment" in disp:
                continue
            ctype = (part.get_content_type() or "").lower()
            if ctype not in ("text/plain", "text/html"):
                continue
            payload = part.get_payload(decode=True)
            if payload is None:
                continue
            charset = part.get_content_charset() or "utf-8"
            try:
                decoded = payload.decode(charset, errors="replace")
            except LookupError:
                decoded = payload.decode("utf-8", errors="replace")
            if ctype == "text/plain":
                plain_parts.append(decoded)
            elif ctype == "text/html":
                html_parts.append(decoded)
    else:
        ctype = (msg.get_content_type() or "text/plain").lower()
        payload = msg.get_payload(decode=True)
        if payload is not None:
            charset = msg.get_content_charset() or "utf-8"
            try:
                decoded = payload.decode(charset, errors="replace")
            except LookupError:
                decoded = payload.decode("utf-8", errors="replace")
            if ctype == "text/html":
                html_parts.append(decoded)
            else:
                plain_parts.append(decoded)

    if plain_parts:
        raw = "\n\n".join(plain_parts)
    elif html_parts:
        raw = html_to_text("\n\n".join(html_parts))
    else:
        raw = ""
    return clean_body_text(raw)


def _is_mozilla_deleted(msg: email.message.Message) -> bool:
    status = msg.get("X-Mozilla-Status")
    if not status:
        return False
    try:
        return bool(int(status.strip(), 16) & 0x0008)
    except ValueError:
        return False


def parse_raw_message(raw_bytes: bytes, mbox_path: Path, folder_label: str) -> Optional[ParsedEmail]:
    if not raw_bytes.strip():
        return None
    msg = email.message_from_bytes(raw_bytes, policy=email.policy.compat32)
    if _is_mozilla_deleted(msg):
        return None

    message_id = decode_mime_header(msg.get("Message-ID"))
    sender = decode_mime_header(msg.get("From"))
    to = decode_mime_header(msg.get("To"))
    subject = decode_mime_header(msg.get("Subject")) or "(no subject)"
    date_raw = decode_mime_header(msg.get("Date"))
    date_iso = parse_date_iso(date_raw)
    body_text = extract_body_from_message(msg)

    if not sender and subject == "(no subject)" and not body_text:
        return None

    if message_id:
        msg_key = f"mid:{message_id.lower()}"
    else:
        digest = hashlib.sha256(
            f"{folder_label}|{sender}|{subject}|{date_raw}|{body_text[:500]}".encode("utf-8", errors="replace")
        ).hexdigest()
        msg_key = f"hash:{digest}"

    return ParsedEmail(
        msg_key=msg_key,
        message_id=message_id,
        folder_label=folder_label,
        folder_basename=mbox_path.name,
        mbox_path=str(mbox_path),
        sender=sender,
        to=to,
        subject=subject,
        date_raw=date_raw,
        date_iso=date_iso,
        body_text=body_text,
    )


def split_mbox_messages(data: bytes) -> List[bytes]:
    """Split a raw mbox byte chunk into individual RFC 822 message payloads."""
    if not data:
        return []
    matches = list(FROM_LINE_RE.finditer(data))
    if not matches:
        # Handle raw message chunk without a leading From line (rare fallback)
        if b":" in data[:200] and b"\n" in data[:200]:
            return [data]
        return []
    messages: List[bytes] = []
    for idx, match in enumerate(matches):
        start = match.end()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(data)
        payload = data[start:end].strip(b"\r\n")
        if payload:
            messages.append(payload)
    return messages


def format_folder_label(mbox_path: Path, profile_dir: Path) -> str:
    try:
        rel = mbox_path.relative_to(profile_dir)
    except ValueError:
        return mbox_path.name
    parts = [p[:-4] if p.endswith(".sbd") else p for p in rel.parts]
    if parts and parts[0] in ("ImapMail", "Mail"):
        parts = parts[1:]
    return "/".join(parts)


def discover_mbox_files(
    profile_dir: Path,
    watch_roots: Iterable[str],
    exclude_folder_names: Iterable[str],
    exclude_extensions: Iterable[str],
) -> List[Tuple[Path, str]]:
    """Discover all watched Thunderbird mbox files under ImapMail/ and Mail/."""
    excluded_names = {n.lower() for n in exclude_folder_names}
    excluded_exts = {e.lower() for e in exclude_extensions}
    discovered: List[Tuple[Path, str]] = []

    for root_name in watch_roots:
        root_dir = profile_dir / root_name
        if not root_dir.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(root_dir):
            # Prune excluded subdirectories like Trash.sbd, Junk.sbd, Archives.sbd
            dirnames[:] = [
                d
                for d in sorted(dirnames)
                if (d[:-4] if d.endswith(".sbd") else d).lower() not in excluded_names
            ]
            for fname in sorted(filenames):
                fpath = Path(dirpath) / fname
                if fname.lower() in excluded_names:
                    continue
                if fpath.suffix.lower() in excluded_exts:
                    continue
                if fname.startswith("."):
                    continue
                if not fpath.is_file():
                    continue
                label = format_folder_label(fpath, profile_dir)
                discovered.append((fpath, label))

    return discovered


class StateDB:
    """SQLite state store tracking mbox byte offsets and seen Message-IDs."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(db_path))
        self.conn.execute("PRAGMA journal_mode=WAL")
        self._init_schema()

    def _init_schema(self) -> None:
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS folder_offsets (
                path TEXT PRIMARY KEY,
                inode INTEGER NOT NULL,
                offset INTEGER NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS seen_messages (
                msg_key TEXT PRIMARY KEY,
                folder TEXT NOT NULL,
                subject TEXT NOT NULL,
                first_seen_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS digest_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                day TEXT NOT NULL,
                event_iso TEXT NOT NULL,
                lane TEXT NOT NULL,
                category TEXT NOT NULL,
                status TEXT NOT NULL,
                host TEXT NOT NULL,
                folder TEXT NOT NULL,
                subject TEXT NOT NULL,
                detail TEXT NOT NULL,
                note_name TEXT NOT NULL DEFAULT '',
                msg_key TEXT UNIQUE NOT NULL
            );
            CREATE TABLE IF NOT EXISTS pipeline_state (
                key TEXT PRIMARY KEY,
                last_seen_ts REAL NOT NULL,
                last_seen_iso TEXT NOT NULL,
                last_alert_ts REAL NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS storm_cache (
                storm_key TEXT PRIMARY KEY,
                note_path TEXT NOT NULL,
                hit_count INTEGER NOT NULL DEFAULT 1,
                first_seen_ts REAL NOT NULL,
                last_seen_ts REAL NOT NULL,
                last_notified_ts REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS llm_usage (
                day TEXT PRIMARY KEY,
                call_count INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS watcher_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            """
        )
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    def get_offset(self, path: str) -> Optional[Tuple[int, int]]:
        row = self.conn.execute(
            "SELECT inode, offset FROM folder_offsets WHERE path = ?",
            (path,),
        ).fetchone()
        return (int(row[0]), int(row[1])) if row else None

    def set_offset(self, path: str, inode: int, offset: int) -> None:
        now = datetime.now().astimezone().isoformat(timespec="seconds")
        self.conn.execute(
            """
            INSERT INTO folder_offsets (path, inode, offset, updated_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(path) DO UPDATE SET
                inode = excluded.inode,
                offset = excluded.offset,
                updated_at = excluded.updated_at
            """,
            (path, inode, offset, now),
        )
        self.conn.commit()

    def is_seen(self, msg_key: str) -> bool:
        row = self.conn.execute(
            "SELECT 1 FROM seen_messages WHERE msg_key = ?",
            (msg_key,),
        ).fetchone()
        return row is not None

    def mark_seen(self, email_obj: ParsedEmail) -> None:
        now = datetime.now().astimezone().isoformat(timespec="seconds")
        self.conn.execute(
            """
            INSERT OR IGNORE INTO seen_messages (msg_key, folder, subject, first_seen_at)
            VALUES (?, ?, ?, ?)
            """,
            (email_obj.msg_key, email_obj.folder_label, email_obj.subject[:200], now),
        )
        self.conn.commit()

    def record_digest_event(
        self,
        day: str,
        event_iso: str,
        lane: str,
        category: str,
        status: str,
        host: str,
        folder: str,
        subject: str,
        detail: str,
        msg_key: str,
        note_name: str = "",
    ) -> None:
        self.conn.execute(
            """
            INSERT INTO digest_events (
                day, event_iso, lane, category, status, host, folder, subject, detail, note_name, msg_key
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(msg_key) DO UPDATE SET
                status = excluded.status,
                detail = excluded.detail,
                note_name = CASE WHEN excluded.note_name != '' THEN excluded.note_name ELSE digest_events.note_name END
            """,
            (
                day,
                event_iso,
                lane,
                category,
                status,
                host[:120],
                folder[:120],
                subject[:200],
                detail[:300],
                note_name[:200],
                msg_key,
            ),
        )
        self.conn.commit()

    def get_digest_events(self, day: str) -> List[dict]:
        cur = self.conn.execute(
            """
            SELECT event_iso, lane, category, status, host, folder, subject, detail, note_name, msg_key
            FROM digest_events
            WHERE day = ?
            ORDER BY event_iso ASC
            """,
            (day,),
        )
        cols = [d[0] for d in cur.description]
        return [dict(zip(cols, row)) for row in cur.fetchall()]

    def record_pipeline_heartbeat(self, ts: float, iso_str: str) -> None:
        self.conn.execute(
            """
            INSERT INTO pipeline_state (key, last_seen_ts, last_seen_iso, last_alert_ts)
            VALUES ('global', ?, ?, 0)
            ON CONFLICT(key) DO UPDATE SET
                last_seen_ts = CASE WHEN excluded.last_seen_ts > pipeline_state.last_seen_ts THEN excluded.last_seen_ts ELSE pipeline_state.last_seen_ts END,
                last_seen_iso = CASE WHEN excluded.last_seen_ts > pipeline_state.last_seen_ts THEN excluded.last_seen_iso ELSE pipeline_state.last_seen_iso END
            """,
            (ts, iso_str),
        )
        self.conn.commit()

    def get_pipeline_state(self) -> Optional[Tuple[float, str, float]]:
        row = self.conn.execute(
            "SELECT last_seen_ts, last_seen_iso, last_alert_ts FROM pipeline_state WHERE key = 'global'"
        ).fetchone()
        return (float(row[0]), str(row[1]), float(row[2])) if row else None

    def mark_pipeline_alerted(self, alert_ts: float) -> None:
        self.conn.execute(
            "UPDATE pipeline_state SET last_alert_ts = ? WHERE key = 'global'",
            (alert_ts,),
        )
        self.conn.commit()

    def check_storm_cooldown(self, storm_key: str, now_ts: float, cooldown_seconds: int) -> Optional[Tuple[str, int]]:
        """If storm_key was notified within cooldown_seconds, increment hit_count and return (note_path, hit_count)."""
        row = self.conn.execute(
            "SELECT note_path, hit_count, last_notified_ts FROM storm_cache WHERE storm_key = ?",
            (storm_key,),
        ).fetchone()
        if not row:
            return None
        note_path, hit_count, last_notified_ts = str(row[0]), int(row[1]), float(row[2])
        if (now_ts - last_notified_ts) < cooldown_seconds:
            new_count = hit_count + 1
            self.conn.execute(
                "UPDATE storm_cache SET hit_count = ?, last_seen_ts = ? WHERE storm_key = ?",
                (new_count, now_ts, storm_key),
            )
            self.conn.commit()
            return (note_path, new_count)
        return None

    def record_storm_note(self, storm_key: str, note_path: str, now_ts: float) -> None:
        self.conn.execute(
            """
            INSERT INTO storm_cache (storm_key, note_path, hit_count, first_seen_ts, last_seen_ts, last_notified_ts)
            VALUES (?, ?, 1, ?, ?, ?)
            ON CONFLICT(storm_key) DO UPDATE SET
                note_path = excluded.note_path,
                hit_count = 1,
                first_seen_ts = excluded.first_seen_ts,
                last_seen_ts = excluded.last_seen_ts,
                last_notified_ts = excluded.last_notified_ts
            """,
            (storm_key, note_path, now_ts, now_ts, now_ts),
        )
        self.conn.commit()

    def get_meta(self, key: str) -> Optional[str]:
        row = self.conn.execute("SELECT value FROM watcher_meta WHERE key = ?", (key,)).fetchone()
        return str(row[0]) if row else None

    def set_meta(self, key: str, value: str) -> None:
        self.conn.execute(
            """
            INSERT INTO watcher_meta (key, value)
            VALUES (?, ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value
            """,
            (key, value),
        )
        self.conn.commit()

    def get_llm_calls_today(self, day: str) -> int:
        row = self.conn.execute(
            "SELECT call_count FROM llm_usage WHERE day = ?",
            (day,),
        ).fetchone()
        return int(row[0]) if row else 0

    def increment_llm_calls(self, day: str, delta: int = 1) -> int:
        self.conn.execute(
            """
            INSERT INTO llm_usage (day, call_count)
            VALUES (?, ?)
            ON CONFLICT(day) DO UPDATE SET
                call_count = llm_usage.call_count + excluded.call_count
            """,
            (day, delta),
        )
        self.conn.commit()
        return self.get_llm_calls_today(day)

    def prune_old_records(self, digest_keep_days: int = 14, seen_keep_days: int = 30) -> Dict[str, int]:
        """Keep state.db compact by removing old digest_events, seen_messages, and storm_cache rows."""
        now = datetime.now().astimezone()
        from datetime import timedelta

        digest_cutoff = (now - timedelta(days=digest_keep_days)).strftime("%Y-%m-%d")
        seen_cutoff = (now - timedelta(days=seen_keep_days)).isoformat(timespec="seconds")
        storm_cutoff = (now - timedelta(days=max(7, digest_keep_days))).timestamp()

        c1 = self.conn.execute("DELETE FROM digest_events WHERE day < ?", (digest_cutoff,)).rowcount
        c2 = self.conn.execute("DELETE FROM seen_messages WHERE first_seen_at < ?", (seen_cutoff,)).rowcount
        c3 = self.conn.execute("DELETE FROM storm_cache WHERE last_seen_ts < ?", (storm_cutoff,)).rowcount
        self.conn.commit()
        return {"digest_events": c1, "seen_messages": c2, "storm_cache": c3}


def bootstrap_offsets(folders: List[Tuple[Path, str]], state: StateDB) -> int:
    """Record current EOF byte offset for every discovered mbox file."""
    count = 0
    for fpath, _ in folders:
        try:
            st = fpath.stat()
        except OSError:
            continue
        state.set_offset(str(fpath), st.st_ino, st.st_size)
        count += 1
    return count


def read_new_messages(
    folders: List[Tuple[Path, str]],
    state: StateDB,
    compaction_tail_bytes: int = 1024 * 1024,
) -> List[ParsedEmail]:
    """Read only newly appended messages across all watched mbox files."""
    new_emails: List[ParsedEmail] = []
    batch_seen_keys: set[str] = set()

    for fpath, label in folders:
        try:
            st = fpath.stat()
        except OSError:
            continue

        saved = state.get_offset(str(fpath))
        if saved is None:
            # First time seeing this folder: baseline at EOF so we don't ingest old mail.
            state.set_offset(str(fpath), st.st_ino, st.st_size)
            continue

        saved_inode, saved_offset = saved
        if st.st_ino == saved_inode and st.st_size == saved_offset:
            continue

        if st.st_ino != saved_inode or st.st_size < saved_offset:
            # Compaction or replacement occurred; read only a bounded tail window
            # and let seen_messages filter out already-processed emails.
            read_start = max(0, st.st_size - compaction_tail_bytes)
            compacted = True
        else:
            read_start = saved_offset
            compacted = False

        try:
            with fpath.open("rb") as fh:
                fh.seek(read_start)
                chunk = fh.read()
                new_offset = fh.tell()
        except OSError:
            continue

        if compacted and read_start > 0:
            # Drop leading partial message fragment before first From separator
            first_from = FROM_LINE_RE.search(chunk)
            chunk = chunk[first_from.start():] if first_from else b""

        for raw_msg in split_mbox_messages(chunk):
            parsed = parse_raw_message(raw_msg, fpath, label)
            if parsed is None:
                continue
            if parsed.msg_key in batch_seen_keys or state.is_seen(parsed.msg_key):
                continue
            batch_seen_keys.add(parsed.msg_key)
            new_emails.append(parsed)

        state.set_offset(str(fpath), st.st_ino, new_offset)

    return new_emails


def read_last_n_from_mbox(
    mbox_path: Path,
    folder_label: str,
    n: int,
    max_tail_bytes: int = 8 * 1024 * 1024,
) -> List[ParsedEmail]:
    """Read the last N emails from an mbox efficiently by seeking near EOF."""
    if n <= 0:
        return []
    try:
        st = mbox_path.stat()
    except OSError:
        return []
    if st.st_size == 0:
        return []

    read_start = max(0, st.st_size - max_tail_bytes)
    try:
        with mbox_path.open("rb") as fh:
            fh.seek(read_start)
            chunk = fh.read()
    except OSError:
        return []

    if read_start > 0:
        first_from = FROM_LINE_RE.search(chunk)
        if not first_from:
            return []
        chunk = chunk[first_from.start():]

    raw_messages = split_mbox_messages(chunk)
    parsed_list: List[ParsedEmail] = []
    for raw_msg in reversed(raw_messages):
        parsed = parse_raw_message(raw_msg, mbox_path, folder_label)
        if parsed is not None:
            parsed_list.append(parsed)
            if len(parsed_list) >= n:
                break
    parsed_list.reverse()
    return parsed_list


def read_most_recent_across_folders(
    folders: List[Tuple[Path, str]],
    n: int,
    folder_filter: Optional[str] = None,
) -> List[ParsedEmail]:
    """Gather the N most recently modified messages across watched folders (for dry-run/testing)."""
    candidates: List[Tuple[float, Path, str]] = []
    flt = folder_filter.lower() if folder_filter else None

    for fpath, label in folders:
        if flt and flt not in label.lower():
            continue
        try:
            st = fpath.stat()
        except OSError:
            continue
        if st.st_size == 0:
            continue
        candidates.append((st.st_mtime, fpath, label))

    # Inspect the most recently modified folders first
    candidates.sort(key=lambda item: item[0], reverse=True)
    collected: List[ParsedEmail] = []
    seen_keys: set[str] = set()
    per_folder = max(2, n)

    for _, fpath, label in candidates[: max(8, n * 2)]:
        for item in read_last_n_from_mbox(fpath, label, per_folder):
            if item.msg_key not in seen_keys:
                seen_keys.add(item.msg_key)
                collected.append(item)

    collected.sort(key=lambda e: e.date_iso, reverse=True)
    return collected[:n]
