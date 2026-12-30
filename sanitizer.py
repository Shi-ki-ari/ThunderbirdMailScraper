"""Two-layer local corporate-info sanitizer and reversible placeholder stitcher.

Layer 1 (Irreversible): Strips secrets/credentials/keys/tokens/PII numbers -> <<REDACTED_SECRET>>.
Layer 2 (Reversible, RAM-only): Replaces hosts, IPs, domains, emails, URLs, tickets,
usernames, and optional dictionary terms with atomic <<TYPE_N>> tokens before calling
the LLM, then stitches real values back locally into the final Obsidian report and alert.
"""

from __future__ import annotations

import email.utils
import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

REDACTED_SECRET = "<<REDACTED_SECRET>>"

# Generic technical daemon local-parts preserved as <role>@<<DOMAIN_N>> so the LLM
# still knows whether an email came from an automated service vs. a human sender.
DAEMON_LOCAL_PARTS = {
    "root",
    "postmaster",
    "noreply",
    "no-reply",
    "donotreply",
    "do-not-reply",
    "cron",
    "anacron",
    "alerts",
    "alert",
    "nagios",
    "icinga",
    "zabbix",
    "monit",
    "monitoring",
    "mailer-daemon",
    "daemon",
    "admin",
    "sysadmin",
    "support",
    "otrs",
    "security",
    "abuse",
    "hostmaster",
    "webmaster",
    "backups",
    "backup",
    "cpanel",
    "plesk",
    "clamav",
    "amavis",
    "fail2ban",
    "smokeping",
    "certbot",
    "letsencrypt",
    "logwatch",
    "logcheck",
}

# File extensions & technical suffixes that must NOT be misclassified as FQDNs/domains.
NON_DOMAIN_TLDS = {
    "service",
    "socket",
    "timer",
    "target",
    "mount",
    "slice",
    "scope",
    "conf",
    "cfg",
    "cnf",
    "ini",
    "yaml",
    "yml",
    "json",
    "xml",
    "toml",
    "log",
    "txt",
    "md",
    "csv",
    "tsv",
    "html",
    "htm",
    "xhtml",
    "css",
    "scss",
    "js",
    "mjs",
    "cjs",
    "ts",
    "php",
    "py",
    "pyc",
    "pl",
    "pm",
    "rb",
    "sh",
    "bash",
    "zsh",
    "awk",
    "sed",
    "go",
    "rs",
    "c",
    "h",
    "cpp",
    "hpp",
    "java",
    "jar",
    "war",
    "so",
    "dll",
    "exe",
    "bin",
    "out",
    "pid",
    "sock",
    "lock",
    "tmp",
    "temp",
    "bak",
    "backup",
    "old",
    "orig",
    "new",
    "swp",
    "db",
    "sqlite",
    "sqlite3",
    "sql",
    "msf",
    "mbox",
    "eml",
    "msg",
    "gz",
    "bz2",
    "xz",
    "zst",
    "zip",
    "tar",
    "tgz",
    "rar",
    "7z",
    "deb",
    "rpm",
    "apk",
    "iso",
    "img",
    "crt",
    "cer",
    "pem",
    "key",
    "csr",
    "pfx",
    "p12",
    "pub",
    "jpg",
    "jpeg",
    "png",
    "gif",
    "webp",
    "svg",
    "ico",
    "pdf",
    "doc",
    "docx",
    "xls",
    "xlsx",
    "ppt",
    "pptx",
    "local",
    "localhost",
    "internal",
    "invalid",
    "example",
    "test",
    "err",
    "warn",
    "info",
    "debug",
    "status",
    "state",
    "cache",
    "index",
    "list",
    "repo",
    "rules",
    "allow",
    "deny",
    "zone",
    "rev",
    "arpa",
}

# --- Layer 1: Irreversible Secret Patterns ---

PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.MULTILINE,
)

AUTH_HEADER_RE = re.compile(
    r"(?i)(\bauthorization\s*:\s*(?:bearer|basic|token|digest)\s+)[^\s\r\n]+"
)

KV_SECRET_RE = re.compile(
    r"(?i)\b((?:db_|smtp_|mail_|imap_|pop_|ftp_|ssh_|api_|access_|auth_|client_|secret_|app_)?"
    r"(?:pass(?:word|wd)?|pwd|secret|token|api[-_]?key|private[-_]?key))\s*([:=])\s*(['\"]?)([^\s'\",;]{4,})\3"
)

JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")

KNOWN_API_KEY_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35}|gh[pousr]_[A-Za-z0-9]{30,}|"
    r"xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16})\b"
)

IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){2,7}(?:\s?[A-Z0-9]{1,4})?\b")

CARD_CANDIDATE_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")

PHONE_RE = re.compile(
    r"(?<!\w)\+\d{1,3}[\s.-]?\(?\d{1,4}\)?[\s.-]?\d{3,4}[\s.-]?\d{3,4}(?!\w)"
)

# --- Layer 2: Reversible Entity Patterns ---

URL_RE = re.compile(r"https?://[^\s<>\"'\)\]]+", re.IGNORECASE)

EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+-]{1,64})@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)\b")

DOTLESS_DAEMON_EMAIL_RE = re.compile(
    r"\b(" + "|".join(sorted(re.escape(p) for p in DAEMON_LOCAL_PARTS)) + r")@([A-Za-z][A-Za-z0-9_-]{1,62})\b(?!\.)",
    re.IGNORECASE,
)

GENERIC_DISPLAY_NAMES = {
    "support",
    "admin",
    "administrator",
    "alerts",
    "alert",
    "monitor",
    "monitoring",
    "cron daemon",
    "cron",
    "root",
    "system",
    "security",
    "backup",
    "backups",
    "no-reply",
    "noreply",
    "postmaster",
    "mailer-daemon",
    "mail delivery system",
    "logcheck",
    "logcheck system account",
    "cpanel",
    "otrs",
    "zammad",
    "noc",
    "info",
    "billing",
    "sales",
    "team",
    "it",
    "helpdesk",
    "service",
    "notifications",
    "notification",
}

IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

IPV6_RE = re.compile(r"(?<![A-Za-z0-9:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![A-Za-z0-9:])")

FQDN_RE = re.compile(
    r"(?<![A-Za-z0-9_@-])\b((?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24})\b(?![A-Za-z0-9_-])"
)

TICKET_RE = re.compile(
    r"\b(?:Ticket#|OTRS#|INC|REQ|CHG|CASE[-#]?|TICKET[-#]?)\d{4,}\b",
    re.IGNORECASE,
)

SSH_FP_RE = re.compile(r"\b(?:SHA256:[A-Za-z0-9+/=]{20,}|MD5:(?:[0-9a-fA-F]{2}:){15}[0-9a-fA-F]{2})\b")

UNIX_HOME_RE = re.compile(r"(/home/)([a-zA-Z0-9._-]+)")

# Existing tokens so later passes never touch placeholders already emitted.
TOKEN_GUARD_RE = re.compile(r"<<[A-Z_]+(?:_\d+)?>>")


def _luhn_valid(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    total = 0
    reverse_digits = digits[::-1]
    for i, ch in enumerate(reverse_digits):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def scrub_secrets_only(text: str) -> str:
    """Layer 1 irreversible scrubbing: safe to run on excerpts stored in Obsidian too."""
    if not text:
        return ""
    s = PEM_PRIVATE_KEY_RE.sub(REDACTED_SECRET, text)
    s = AUTH_HEADER_RE.sub(rf"\1{REDACTED_SECRET}", s)
    s = KV_SECRET_RE.sub(rf"\1\2{REDACTED_SECRET}", s)
    s = JWT_RE.sub(REDACTED_SECRET, s)
    s = KNOWN_API_KEY_RE.sub(REDACTED_SECRET, s)
    s = IBAN_RE.sub(REDACTED_SECRET, s)

    def _replace_card(m: re.Match[str]) -> str:
        raw = m.group(0)
        digits = re.sub(r"[ -]", "", raw)
        if _luhn_valid(digits):
            return REDACTED_SECRET
        return raw

    s = CARD_CANDIDATE_RE.sub(_replace_card, s)
    s = PHONE_RE.sub(REDACTED_SECRET, s)
    return s


def load_redact_dictionary(path: Optional[Path]) -> List[Tuple[str, str]]:
    """Load optional custom terms as (category, term) sorted longest-first."""
    if path is None or not path.is_file():
        return []
    entries: List[Tuple[str, str]] = []
    for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if ":" in line:
            cat, term = line.split(":", 1)
            cat = re.sub(r"[^A-Z0-9_]", "", cat.strip().upper()) or "TERM"
            term = term.strip()
        else:
            cat, term = "TERM", line
        if term:
            entries.append((cat, term))
    entries.sort(key=lambda item: len(item[1]), reverse=True)
    return entries


@dataclass
class TokenVault:
    """Per-email in-memory bidirectional placeholder map (never persisted to disk)."""

    custom_terms: List[Tuple[str, str]] = field(default_factory=list)
    _raw_to_token: Dict[str, str] = field(default_factory=dict)
    _token_to_raw: Dict[str, str] = field(default_factory=dict)
    _counters: Dict[str, int] = field(default_factory=dict)
    _by_category: Dict[str, List[str]] = field(default_factory=dict)

    def register(self, category: str, raw_value: str) -> str:
        norm_key = f"{category}:{raw_value.lower()}"
        if norm_key in self._raw_to_token:
            return self._raw_to_token[norm_key]
        idx = self._counters.get(category, 0) + 1
        self._counters[category] = idx
        token = f"<<{category}_{idx}>>"
        self._raw_to_token[norm_key] = token
        self._token_to_raw[token] = raw_value
        self._by_category.setdefault(category, []).append(raw_value)
        return token

    @property
    def token_map(self) -> Dict[str, str]:
        return dict(self._token_to_raw)

    def entities_by_category(self) -> Dict[str, List[str]]:
        return {k: list(v) for k, v in self._by_category.items()}

    def _apply_outside_tokens(self, text: str, transform) -> str:
        """Apply a regex transform only to segments outside existing <<TOKEN>> markers."""
        parts: List[str] = []
        last = 0
        for m in TOKEN_GUARD_RE.finditer(text):
            if m.start() > last:
                parts.append(transform(text[last : m.start()]))
            parts.append(m.group(0))
            last = m.end()
        if last < len(text):
            parts.append(transform(text[last:]))
        return "".join(parts)

    def sanitize(self, text: str) -> str:
        """Run Layer 1 (irreversible secrets) + Layer 2 (reversible placeholders)."""
        if not text:
            return ""
        s = scrub_secrets_only(text)

        # 1. Full URLs
        def _sub_url(m: re.Match[str]) -> str:
            raw = m.group(0)
            trimmed = raw.rstrip(".,;:")
            suffix = raw[len(trimmed) :]
            return self.register("URL", trimmed) + suffix

        s = self._apply_outside_tokens(s, lambda seg: URL_RE.sub(_sub_url, seg))

        # 2. Email addresses (preserve generic daemon local-part roles)
        def _sub_email(m: re.Match[str]) -> str:
            local_part, domain = m.group(1), m.group(2)
            if local_part.lower() in DAEMON_LOCAL_PARTS:
                cat = "HOST" if domain.count(".") >= 2 else "DOMAIN"
                dom_tok = self.register(cat, domain)
                return f"{local_part.lower()}@{dom_tok}"
            return self.register("EMAIL", m.group(0))

        s = self._apply_outside_tokens(s, lambda seg: EMAIL_RE.sub(_sub_email, seg))

        # 2b. Dotless local daemon addresses (e.g. root@shorthost)
        def _sub_dotless_daemon(m: re.Match[str]) -> str:
            local_part, host = m.group(1), m.group(2)
            host_tok = self.register("HOST", host)
            return f"{local_part.lower()}@{host_tok}"

        s = self._apply_outside_tokens(s, lambda seg: DOTLESS_DAEMON_EMAIL_RE.sub(_sub_dotless_daemon, seg))

        # 3. IPv4 addresses
        def _sub_ipv4(m: re.Match[str]) -> str:
            raw = m.group(0)
            try:
                ip = ipaddress.IPv4Address(raw)
            except ValueError:
                return raw
            cat = "PRIV_IP" if (ip.is_private or ip.is_loopback or ip.is_link_local) else "PUB_IP"
            return self.register(cat, raw)

        s = self._apply_outside_tokens(s, lambda seg: IPV4_RE.sub(_sub_ipv4, seg))

        # 4. IPv6 addresses
        def _sub_ipv6(m: re.Match[str]) -> str:
            raw = m.group(0)
            if raw.count(":") < 2:
                return raw
            # Skip timestamps like 18:45:00
            if re.fullmatch(r"\d{1,2}:\d{2}:\d{2}", raw):
                return raw
            try:
                ip = ipaddress.IPv6Address(raw)
            except ValueError:
                return raw
            cat = "PRIV_IP" if (ip.is_private or ip.is_loopback or ip.is_link_local) else "PUB_IP"
            return self.register(cat, raw)

        s = self._apply_outside_tokens(s, lambda seg: IPV6_RE.sub(_sub_ipv6, seg))

        # 5. FQDNs / hostnames / domains (with technical extension allowlist)
        def _sub_fqdn(m: re.Match[str]) -> str:
            raw = m.group(1)
            labels = raw.split(".")
            tld = labels[-1].lower()
            if tld in NON_DOMAIN_TLDS:
                return raw
            # Ignore dotted numeric versions or short abbreviations like e.g.
            if all(len(lbl) == 1 for lbl in labels):
                return raw
            cat = "HOST" if len(labels) >= 3 else "DOMAIN"
            return self.register(cat, raw)

        s = self._apply_outside_tokens(s, lambda seg: FQDN_RE.sub(_sub_fqdn, seg))

        # 6. Ticket / incident IDs
        s = self._apply_outside_tokens(
            s,
            lambda seg: TICKET_RE.sub(lambda m: self.register("TICKET", m.group(0)), seg),
        )

        # 6b. SSH public-key fingerprints (reversible -> <<SSH_FP_N>> so they stitch back locally)
        s = self._apply_outside_tokens(
            s,
            lambda seg: SSH_FP_RE.sub(lambda m: self.register("SSH_FP", m.group(0)), seg),
        )

        # 7. Unix home paths (/home/<user>)
        s = self._apply_outside_tokens(
            s,
            lambda seg: UNIX_HOME_RE.sub(
                lambda m: f"{m.group(1)}{self.register('USER', m.group(2))}", seg
            ),
        )

        # 8. Custom dictionary terms & dynamic sender names LAST so they never split URLs/emails/FQDNs
        for cat, term in self.custom_terms:
            esc = re.escape(term)
            if term[0].isalnum() and term[-1].isalnum():
                pat = re.compile(rf"\b{esc}\b", re.IGNORECASE)
            else:
                pat = re.compile(esc, re.IGNORECASE)
            s = self._apply_outside_tokens(
                s,
                lambda seg, p=pat, c=cat: p.sub(lambda m: self.register(c, m.group(0)), seg),
            )

        return s

    def sanitize_sender(self, sender_header: str) -> str:
        """Sanitize a From header, stripping human display names and dynamically registering them."""
        if not sender_header:
            return ""
        display_name, addr = email.utils.parseaddr(sender_header)
        display_clean = re.sub(r"\s+", " ", display_name).strip(" \"'<>()")
        addr_clean = addr.strip()

        if addr_clean and "@" in addr_clean:
            local_part = addr_clean.split("@", 1)[0].lower()
            is_daemon = local_part in DAEMON_LOCAL_PARTS or display_clean.lower() in GENERIC_DISPLAY_NAMES
            sanitized_addr = self.sanitize(addr_clean)
            if is_daemon:
                if display_clean and display_clean.lower() in GENERIC_DISPLAY_NAMES:
                    return f"{display_clean} <{sanitized_addr}>"
                return sanitized_addr
            # Human sender: drop display name from From and add to dynamic custom_terms
            # so occurrences of their name in subject/body are scrubbed & stitched too.
            if len(display_clean) >= 4 and display_clean.lower() not in GENERIC_DISPLAY_NAMES:
                already = any(t.lower() == display_clean.lower() for _, t in self.custom_terms)
                if not already:
                    self.custom_terms = sorted(
                        [*self.custom_terms, ("PERSON", display_clean)],
                        key=lambda item: len(item[1]),
                        reverse=True,
                    )
                self.register("PERSON", display_clean)
            return sanitized_addr

        return self.sanitize(sender_header)

    def rehydrate(self, text: str) -> str:
        """Stitch real values back locally; hard-redacted secrets stay <<REDACTED_SECRET>>."""
        if not text or not self._token_to_raw:
            return text
        out = text
        # Pass 1: exact <<TYPE_N>> matches (longest first)
        for token in sorted(self._token_to_raw.keys(), key=len, reverse=True):
            out = out.replace(token, self._token_to_raw[token])

        # Pass 2: tolerant fallback if LLM slightly altered brackets/case (e.g. [HOST_1] or HOST_1)
        for token in sorted(self._token_to_raw.keys(), key=len, reverse=True):
            bare = token[2:-2]  # strip << and >>
            pat = re.compile(
                rf"(?<![A-Za-z0-9_])(?:<<|\[|\{{)?{re.escape(bare)}(?:>>|\]|\}})?(?![A-Za-z0-9_])",
                re.IGNORECASE,
            )
            out = pat.sub(lambda _, val=self._token_to_raw[token]: val, out)
        return out

    def rehydrate_list(self, items: List[str]) -> List[str]:
        return [self.rehydrate(item) for item in items]
