"""Deterministic 3-lane email router, infra health parsers, and Pipeline watchdog."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Any, Dict, Sequence

from mbox_tailer import ParsedEmail

# --- Extraction & Normalization Regexes ---

HOSTNAME_LINE_RE = re.compile(r"^\s*HOSTNAME:\s*([A-Za-z0-9._-]+)", re.MULTILINE | re.IGNORECASE)
CRON_HOST_RE = re.compile(r"Cron\s*<[^>]*@([A-Za-z0-9._-]+)>", re.IGNORECASE)
BRACKET_HOST_RE = re.compile(r"^\s*\[([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)\]")
LFD_HOST_RE = re.compile(r"\blfd\s+on\s+([A-Za-z0-9._-]+):", re.IGNORECASE)
PAREN_HOST_RE = re.compile(r"\(([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)\)")
LEADING_HOST_RE = re.compile(r"^\s*([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)\s+")
IPV4_RE = re.compile(r"\b((?:\d{1,3}\.){3}\d{1,3})\b")

PIPELINE_SUBJ_RE = re.compile(r"^\s*Pipeline\s+Outbound\s+PIPE-OUT-\d+\s*$", re.IGNORECASE)
PIPELINE_OK_BODY_RE = re.compile(r"Verification\s+payload:\s*PIPE-OUT-\d+", re.IGNORECASE)

APT_INVENTORY_RE = re.compile(r"(apt-show-versions|grep\s+-m5\s+-ao)", re.IGNORECASE)
CROSS_FOLDER_NOISE_RE = re.compile(
    r"(\[INFO\]\s+www\s+redirects\s+create\b|\[STATIC\s+WEB\]\s+created\b)",
    re.IGNORECASE,
)
PKG_UPDATE_REPORT_RE = re.compile(
    r"(pkg\s+version\s+-vl|Debian\s+security\s+status\s+of|/root/scripts/update\.sh|gw-update\s+report)",
    re.IGNORECASE,
)
DAILY_RUN_RE = re.compile(r"\bdaily\s+(?:security\s+)?run\s+output\b", re.IGNORECASE)
LOGWATCH_SUBJ_RE = re.compile(r"^\s*Logwatch\s+for\s+", re.IGNORECASE)
LOGCHECK_SYSTEM_RE = re.compile(r"\bSystem\s+Events\s*$", re.IGNORECASE)
LOGCHECK_SECURITY_RE = re.compile(r"\bSecurity\s+Events\s*$", re.IGNORECASE)
CPHULK_SUBJ_RE = re.compile(r"\bcPHulk\b", re.IGNORECASE)
BFD_RECOVERED_RE = re.compile(r"\bBFD\b.*\b(?:recovered|up|resolved)\b", re.IGNORECASE)
FW_TABLE_ONLY_RE = re.compile(
    r"^\s*\[fw\s+[^\]]+\].*\bfiles:0\s+ipfw:0\s+pf:0\s+tables:\d+\s+other:0\b",
    re.IGNORECASE,
)
REPORT_MAILBOX_DIGEST_RE = re.compile(r"^\s*Report\s+mailboxes,\s+daily\s+digest\b", re.IGNORECASE)

VZDUMP_SUBJ_RE = re.compile(r"^\s*vzdump\s+backup\s+status\b", re.IGNORECASE)
VZDUMP_OK_RE = re.compile(r"backup\s+successful\b", re.IGNORECASE)
VZDUMP_FAIL_RE = re.compile(r"backup\s+failed\b", re.IGNORECASE)

BACKUP_SUBJ_RE = re.compile(
    r"(rsshpt|rsshpd|rsshpmd|mongodump|mysqldump|gitlab_backup|sysbk|\b(?:etcd|gitea|pgdump|neo4j|elastic)\s+backups?\b)",
    re.IGNORECASE,
)
BACKUP_OK_RE = re.compile(
    r"(TARDUMP\s+FINISHED|MONGODUMP\s+FINISHED|MYSQLDUMP\s+FINISHED|DUMP:\s+DUMP\s+IS\s+DONE|"
    r"Backup\s+task\s+is\s+done|Backup\s+\S+\s+is\s+done\.|completed\s+successfully|backup\s+successful|"
    r"finished\s+successfully|snapshot\s+saved|dump\s+completed)",
    re.IGNORECASE,
)
BACKUP_FAIL_RE = re.compile(
    r"(No\s+route\s+to\s+host|rsync\s+error|tar:\s+Exiting\s+with\s+failure|Permission\s+denied|"
    r"No\s+space\s+left\s+on\s+device|Connection\s+(?:refused|timed\s+out|reset|closed)|"
    r"Cannot\s+connect|mysqldump:\s+Got\s+error|mongodump.*failed|FATAL:|ERROR:|FAILED\b|"
    r"exit\s+code\s+[1-9]|did\s+not\s+exit\s+cleanly)",
    re.IGNORECASE,
)
BENIGN_WARNING_LINE_RE = re.compile(
    r"(DEPRECATION\s+WARNING|Removing\s+leading\s+['`\"]?/|file\s+changed\s+as\s+we\s+read\s+it)",
    re.IGNORECASE,
)

SMART_PASSED_RE = re.compile(r"SMART\s+overall-health\s+self-assessment\s+test\s+result:\s*PASSED", re.IGNORECASE)
SMART_FAIL_RE = re.compile(
    r"(SMART\s+overall-health\s+self-assessment\s+test\s+result:\s*FAILED|FAILING_NOW|"
    r"SMART\s+Health\s+Status:\s*(?!OK)\S+|Device\s+is\s+in\s+FAILED\s+state)",
    re.IGNORECASE,
)

CPANEL_KNOWN_ROOT_RE = re.compile(r"Root\s+Login\s+from\s+a\s+Known\s+Network\s+IP\s+Address", re.IGNORECASE)
CPANEL_ROOT_LOGIN_RE = re.compile(r"Root\s+Login", re.IGNORECASE)
CPANEL_RECOVERED_RE = re.compile(r"\bRECOVERED\b", re.IGNORECASE)
CPANEL_NOISY_APP_RE = re.compile(
    r"(has\s+been\s+registered\s+with\s+AppConfig|WordPress\s+Updates\s+Digest)",
    re.IGNORECASE,
)
CPANEL_FLAPPY_SVC_RE = re.compile(r"\bFAILED\b.*:\s*p0f\b", re.IGNORECASE)
CPANEL_ADVISORY_RE = re.compile(
    r"(Outdated\s+or\s+vulnerable\s+software|Site\s+vulnerabilities\s+found|"
    r"Vulnerabilities\s+found\s+on\s+your\s+Server|Security\s+Advisor|"
    r"Unsupported\s+PHP\s+Versions|DISKWARN\b|update\s+failure\s+in\s+upcp\s+script)",
    re.IGNORECASE,
)
CPANEL_CRITICAL_RE = re.compile(
    r"(DISKCRITICAL\b|\bFAILED\b.*:\s*(?!p0f\b)|service\s+failed|failed\s+to\s+restart|"
    r"is\s+down|out\s+of\s+memory|filesystem.*(?:9[5-9]|100)%)",
    re.IGNORECASE,
)

LFD_SSH_ROOT_RE = re.compile(r"SSH\s+login\s+alert\s+for\s+user\s+(\S+)\s+from\s+([0-9a-fA-F:.]+)", re.IGNORECASE)
LFD_BLOCKED_RE = re.compile(r"\blfd\s+on\s+[A-Za-z0-9._-]+:\s*blocked\s+", re.IGNORECASE)
LFD_SUSPICIOUS_RE = re.compile(r"Suspicious\s+File\s+Alert", re.IGNORECASE)
LFD_SUSPICIOUS_PROC_RE = re.compile(r"Suspicious\s+process\s+running\s+under\s+user\s+([A-Za-z0-9._-]+)", re.IGNORECASE)
BENIGN_SPAMASSASSIN_RE = re.compile(r"/tmp/\.spamassassin", re.IGNORECASE)

CRON_HARD_FAIL_RE = re.compile(
    r"(No\s+space\s+left\s+on\s+device|Read-only\s+file\s+system|Segmentation\s+fault|"
    r"Out\s+of\s+memory|cannot\s+allocate\s+memory|FATAL:|CRITICAL:|service\s+.*failed)",
    re.IGNORECASE,
)

OPEN_PORTS_RE = re.compile(r"^\s*Open\s+Ports\s+Alert\s*$", re.IGNORECASE)
PKW_DOWN_RE = re.compile(r"Is\s+Currently\s+Down", re.IGNORECASE)
PKW_UP_RE = re.compile(r"Is\s+Now\s+Back\s+Up", re.IGNORECASE)
SSL_ROUTINE_RE = re.compile(r"^\s*(?:Re:\s*|AW:\s*)?(?:SSL\s+issue\s+for\s+|SSL\s+renew\s+mismatch)", re.IGNORECASE)


@dataclass
class RouteDecision:
    lane: str  # "drop" | "digest" | "immediate"
    category: str
    status: str  # "ok" | "info" | "warn" | "fail"
    host: str
    detail: str
    storm_key: str
    escalate_reason: str = ""
    is_pipeline_heartbeat: bool = False


def extract_host(email_obj: ParsedEmail) -> str:
    """Best-effort host extraction from standard sysadmin email headers/bodies."""
    for pat, text in [
        (HOSTNAME_LINE_RE, email_obj.body_text[:600]),
        (LFD_HOST_RE, email_obj.subject),
        (BRACKET_HOST_RE, email_obj.subject),
        (PAREN_HOST_RE, email_obj.subject),
        (CRON_HOST_RE, email_obj.subject),
        (LEADING_HOST_RE, email_obj.subject),
    ]:
        m = pat.search(text)
        if m:
            return m.group(1).strip()
    m_ip = IPV4_RE.search(email_obj.subject)
    if m_ip:
        return m_ip.group(1)
    if "@" in email_obj.sender:
        dom = email_obj.sender.split("@", 1)[1].split()[0].strip(">()")
        if dom:
            return dom
    return "unknown"


def is_private_or_known_ip(ip_str: str, known_ips: Sequence[str] = ()) -> bool:
    if ip_str in known_ips:
        return True
    try:
        addr = ipaddress.ip_address(ip_str)
        return bool(addr.is_private or addr.is_loopback or addr.is_link_local)
    except ValueError:
        return False


def make_storm_key(folder_basename: str, subject: str, host: str) -> str:
    """Normalize dynamic numbers/timestamps to group repeated identical alerts."""
    s = subject.lower().strip()
    s = re.sub(r"\b\d{4}-\d{2}-\d{2}\b", "<date>", s)
    s = re.sub(r"\b\d{2}:\d{2}(?::\d{2})?\b", "<time>", s)
    s = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b", "<ip>", s)
    s = re.sub(r"#\d+\b", "#<n>", s)
    s = re.sub(r"\b\d{3,}\b", "<n>", s)
    s = re.sub(r"\s+", " ", s)[:90]
    return f"{folder_basename.lower()}|{host.lower()}|{s}"


def _strip_benign_warning_lines(body: str) -> str:
    return "\n".join(
        line for line in body.splitlines() if not BENIGN_WARNING_LINE_RE.search(line)
    )


def _evaluate_backup_email(email_obj: ParsedEmail, host: str, storm_key: str) -> RouteDecision:
    subj = email_obj.subject
    body = email_obj.body_text
    filtered_body = _strip_benign_warning_lines(body)

    # Fast-path for Proxmox / KVM vzdump reports
    if VZDUMP_SUBJ_RE.search(subj):
        if VZDUMP_FAIL_RE.search(subj) or BACKUP_FAIL_RE.search(filtered_body):
            return RouteDecision(
                lane="immediate",
                category="backups",
                status="fail",
                host=host,
                detail=f"vzdump backup failed on {host}",
                storm_key=storm_key,
                escalate_reason="vzdump backup failed",
            )
        if VZDUMP_OK_RE.search(subj):
            return RouteDecision(
                lane="digest",
                category="backups",
                status="ok",
                host=host,
                detail=f"vzdump backup OK on {host}",
                storm_key=storm_key,
            )

    has_fail = bool(BACKUP_FAIL_RE.search(filtered_body)) or bool(
        re.search(r"\b(failed|error|fatal)\b", subj, re.IGNORECASE)
    )
    has_ok = bool(BACKUP_OK_RE.search(body)) or bool(BACKUP_OK_RE.search(subj))

    if has_fail:
        m = BACKUP_FAIL_RE.search(filtered_body)
        reason = m.group(0) if m else "failure keyword in backup output"
        return RouteDecision(
            lane="immediate",
            category="backups",
            status="fail",
            host=host,
            detail=f"Backup failed on {host} ({reason})",
            storm_key=storm_key,
            escalate_reason=f"Backup failure detected: {reason}",
        )
    if has_ok:
        return RouteDecision(
            lane="digest",
            category="backups",
            status="ok",
            host=host,
            detail=f"Backup OK on {host}",
            storm_key=storm_key,
        )
    if "DONE" in body and len(body.strip()) > 0:
        return RouteDecision(
            lane="digest",
            category="backups",
            status="warn",
            host=host,
            detail=f"Backup finished without explicit FINISHED marker on {host}",
            storm_key=storm_key,
        )
    # Short clean backup summary notifications (e.g., etcd/gitea/pgdump/neo4j backups) with no error keywords
    if re.search(r"\b(?:etcd|gitea|pgdump|neo4j|elastic)\s+backups?\b", subj, re.IGNORECASE) and body.strip():
        return RouteDecision(
            lane="digest",
            category="backups",
            status="ok",
            host=host,
            detail=f"Backup OK on {host} ({subj[:50]})",
            storm_key=storm_key,
        )
    return RouteDecision(
        lane="immediate",
        category="backups",
        status="fail",
        host=host,
        detail=f"Backup output abnormal/incomplete on {host}",
        storm_key=storm_key,
        escalate_reason="Backup email missing completion marker",
    )


def route_email(email_obj: ParsedEmail, cfg: Dict[str, Any]) -> RouteDecision:
    """Route a parsed email deterministically into drop, digest, or immediate."""
    routing = cfg.get("routing", {})
    folder_base = email_obj.folder_basename.lower()
    folder_label_lower = email_obj.folder_label.lower()
    subj = email_obj.subject
    body = email_obj.body_text
    host = extract_host(email_obj)
    storm_key = make_storm_key(email_obj.folder_basename, subj, host)

    # 1. Pipeline Heartbeat Watchdog (handles both Pipeline folder and PIPE-OUT pings in INBOX)
    if folder_base == "pipeline" or PIPELINE_SUBJ_RE.match(subj):
        has_err = bool(re.search(r"\b(error|failed|failure|timeout|refused|undeliver)\b", subj + "\n" + body, re.IGNORECASE))
        if PIPELINE_SUBJ_RE.match(subj) and PIPELINE_OK_BODY_RE.search(body) and not has_err:
            return RouteDecision(
                lane="digest",
                category="pipeline",
                status="ok",
                host=host,
                detail=f"Pipeline heartbeat OK ({host})",
                storm_key=storm_key,
                is_pipeline_heartbeat=True,
            )
        return RouteDecision(
            lane="immediate",
            category="pipeline",
            status="fail",
            host=host,
            detail=f"Pipeline check anomaly/failure: {subj[:80]}",
            storm_key=storm_key,
            escalate_reason="Non-standard or failed Pipeline check email",
        )

    # 2. Cross-folder noise drops (apt inventory cron, redirects/staticweb race, tickets, k8s/Alertmanager)
    if APT_INVENTORY_RE.search(subj) or CROSS_FOLDER_NOISE_RE.search(subj):
        return RouteDecision(
            lane="drop",
            category="dropped",
            status="info",
            host=host,
            detail="Dropped routine cross-folder noise",
            storm_key=storm_key,
        )

    drop_regexes = list(cfg.get("drop_subject_regex", [])) + list(routing.get("drop_subject_regex", []))
    for pat in drop_regexes:
        if re.search(pat, subj, re.IGNORECASE):
            return RouteDecision(
                lane="drop",
                category="dropped",
                status="info",
                host=host,
                detail=f"Dropped by subject rule: {pat}",
                storm_key=storm_key,
            )

    drop_body_regexes = routing.get("drop_body_regex", [])
    for pat in drop_body_regexes:
        if re.search(pat, body[:1500], re.IGNORECASE):
            return RouteDecision(
                lane="drop",
                category="dropped",
                status="info",
                host=host,
                detail=f"Dropped by body rule: {pat}",
                storm_key=storm_key,
            )

    # 3. Always-immediate critical folders (compromised accounts, RAID, hostdown, DDoS, blacklists, etc.)
    always_imm = {f.lower() for f in routing.get("always_immediate_folders", [])}
    if folder_base in always_imm:
        return RouteDecision(
            lane="immediate",
            category="infra_alerts",
            status="fail",
            host=host,
            detail=f"Critical folder [{email_obj.folder_basename}]: {subj[:90]}",
            storm_key=storm_key,
            escalate_reason=f"Arrived in always-immediate folder '{email_obj.folder_basename}'",
        )

    # 4. Cross-folder Backups (vzdump, Backups/*, rsshpt/rsshpd/rsshpmd, etcd/gitea/pgdump/neo4j backups)
    backup_folders = {f.lower() for f in routing.get("backup_folders", ["other backups", "cron-dumps"])}
    if (
        folder_base in backup_folders
        or ("backups/" in folder_label_lower)
        or VZDUMP_SUBJ_RE.search(subj)
        or BACKUP_SUBJ_RE.search(subj)
    ):
        return _evaluate_backup_email(email_obj, host, storm_key)

    # 5. Cross-folder Disk SMART checks (Cron/diskstatus)
    if folder_base == "diskstatus" or "diskstatus" in subj.lower():
        if SMART_FAIL_RE.search(body) or not SMART_PASSED_RE.search(body):
            return RouteDecision(
                lane="immediate",
                category="disk_health",
                status="fail",
                host=host,
                detail=f"Disk SMART check warning/failure on {host}",
                storm_key=storm_key,
                escalate_reason="SMART check did not report PASSED or flagged FAILED",
            )
        return RouteDecision(
            lane="digest",
            category="disk_health",
            status="ok",
            host=host,
            detail=f"Disk SMART PASSED on {host}",
            storm_key=storm_key,
        )

    # 6. Cross-folder FreeBSD daily run / Logwatch / Logcheck / fw table-only drift / report digests / package update reports
    if FW_TABLE_ONLY_RE.search(subj):
        return RouteDecision(
            lane="digest",
            category="firewall_blocks",
            status="info",
            host=host,
            detail=f"Dynamic firewall table update on {host}",
            storm_key=storm_key,
        )

    if REPORT_MAILBOX_DIGEST_RE.search(subj):
        return RouteDecision(
            lane="digest",
            category="cron_logs",
            status="info",
            host=host,
            detail=subj[:90],
            storm_key=storm_key,
        )

    if LOGWATCH_SUBJ_RE.search(subj):
        return RouteDecision(
            lane="digest",
            category="cron_logs",
            status="ok",
            host=host,
            detail=f"Logwatch report ({host})",
            storm_key=storm_key,
        )

    if LOGCHECK_SYSTEM_RE.search(subj) and ("logcheck" in email_obj.sender.lower() or "logcheck" in body[:400].lower()):
        return RouteDecision(
            lane="digest",
            category="cron_logs",
            status="ok",
            host=host,
            detail=f"LogCheck System Events on {host}",
            storm_key=storm_key,
        )

    if LOGCHECK_SECURITY_RE.search(subj) and ("logcheck" in email_obj.sender.lower() or "logcheck" in body[:400].lower()):
        return RouteDecision(
            lane="immediate",
            category="security_notices",
            status="fail",
            host=host,
            detail=f"LogCheck Security Events on {host}",
            storm_key=storm_key,
            escalate_reason="LogCheck Security Events alert",
        )

    if DAILY_RUN_RE.search(subj) or PKG_UPDATE_REPORT_RE.search(subj) or (
        folder_base == "unsorted emails" and subj.lower().startswith("cron <")
    ):
        if CRON_HARD_FAIL_RE.search(body[:2000]):
            return RouteDecision(
                lane="immediate",
                category="cron_logs",
                status="fail",
                host=host,
                detail=f"Hard error in cron/daily output on {host}",
                storm_key=storm_key,
                escalate_reason="Hard system failure in cron/daily output",
            )
        return RouteDecision(
            lane="digest",
            category="cron_logs",
            status="ok",
            host=host,
            detail=f"Routine cron/update report ({host})",
            storm_key=storm_key,
        )

    # 7. SSH / Root Logins & LFD Security Alerts
    known_ssh_ips = routing.get("known_ssh_ips", [])
    m_lfd_ssh = LFD_SSH_ROOT_RE.search(subj)
    if m_lfd_ssh:
        user, ip_str = m_lfd_ssh.group(1), m_lfd_ssh.group(2)
        if is_private_or_known_ip(ip_str, known_ssh_ips):
            return RouteDecision(
                lane="digest",
                category="ssh_root_logins",
                status="ok",
                host=host,
                detail=f"SSH login ({user}) on {host} from {ip_str}",
                storm_key=storm_key,
            )
        return RouteDecision(
            lane="immediate",
            category="ssh_root_logins",
            status="fail",
            host=host,
            detail=f"External SSH login ({user}) on {host} from {ip_str}",
            storm_key=storm_key,
            escalate_reason=f"SSH login for {user} from external/unknown IP {ip_str}",
        )

    if CPANEL_KNOWN_ROOT_RE.search(subj):
        m_ip = IPV4_RE.search(subj)
        ip_str = m_ip.group(1) if m_ip else "known-ip"
        return RouteDecision(
            lane="digest",
            category="ssh_root_logins",
            status="ok",
            host=host,
            detail=f"cPanel known-IP root login on {host} from {ip_str}",
            storm_key=storm_key,
        )

    if CPANEL_ROOT_LOGIN_RE.search(subj) and (
        folder_base == "cpanel"
        or "whm" in subj.lower()
        or "cpanel" in email_obj.sender.lower()
        or "lfd" in subj.lower()
        or "root login" in subj.lower()
    ):
        m_ip = IPV4_RE.search(subj) or IPV4_RE.search(body[:800])
        if m_ip and is_private_or_known_ip(m_ip.group(1), known_ssh_ips):
            return RouteDecision(
                lane="digest",
                category="ssh_root_logins",
                status="ok",
                host=host,
                detail=f"Safe-IP root login on {host} from {m_ip.group(1)}",
                storm_key=storm_key,
            )
        return RouteDecision(
            lane="immediate",
            category="ssh_root_logins",
            status="fail",
            host=host,
            detail=f"Unrecognized root login on {host}: {subj[:80]}",
            storm_key=storm_key,
            escalate_reason="Root login from unknown/unrecognized IP",
        )

    if LFD_BLOCKED_RE.search(subj) or CPHULK_SUBJ_RE.search(subj):
        return RouteDecision(
            lane="digest",
            category="firewall_blocks",
            status="info",
            host=host,
            detail=f"Firewall/cPHulk block on {host}",
            storm_key=storm_key,
        )

    m_lfd_proc = LFD_SUSPICIOUS_PROC_RE.search(subj)
    if m_lfd_proc:
        proc_user = m_lfd_proc.group(1).lower()
        benign_users = {
            u.lower()
            for u in routing.get(
                "benign_lfd_process_users",
                ["wazuh", "node_exporter", "prometheus", "promtail", "netdata"],
            )
        }
        if proc_user in benign_users:
            return RouteDecision(
                lane="digest",
                category="security_notices",
                status="info",
                host=host,
                detail=f"Benign LFD monitoring process ({proc_user}) on {host}",
                storm_key=storm_key,
            )

    if LFD_SUSPICIOUS_RE.search(subj):
        if BENIGN_SPAMASSASSIN_RE.search(body):
            return RouteDecision(
                lane="digest",
                category="security_notices",
                status="info",
                host=host,
                detail=f"Benign SpamAssassin tmp dir notice on {host}",
                storm_key=storm_key,
            )
        return RouteDecision(
            lane="immediate",
            category="security_notices",
            status="fail",
            host=host,
            detail=f"LFD Suspicious File Alert on {host}",
            storm_key=storm_key,
            escalate_reason="LFD suspicious file alert (non-SpamAssassin)",
        )

    # 8. cPanel Service Failures vs Recoveries / Advisories / Noisy AppConfig
    if folder_base == "cpanel":
        if CPANEL_NOISY_APP_RE.search(subj):
            return RouteDecision(
                lane="drop",
                category="dropped",
                status="info",
                host=host,
                detail=f"Dropped routine cPanel notice: {subj[:60]}",
                storm_key=storm_key,
            )
        if CPANEL_RECOVERED_RE.search(subj):
            return RouteDecision(
                lane="digest",
                category="infra_alerts",
                status="ok",
                host=host,
                detail=f"cPanel recovered on {host}: {subj[:80]}",
                storm_key=storm_key,
            )
        if CPANEL_FLAPPY_SVC_RE.search(subj):
            return RouteDecision(
                lane="digest",
                category="infra_alerts",
                status="warn",
                host=host,
                detail=f"cPanel p0f flap on {host}",
                storm_key=storm_key,
            )
        if CPANEL_ADVISORY_RE.search(subj):
            return RouteDecision(
                lane="digest",
                category="hosting_advisories",
                status="warn",
                host=host,
                detail=f"{host}: {subj[:80]}",
                storm_key=storm_key,
            )
        if CPANEL_CRITICAL_RE.search(subj) or CPANEL_CRITICAL_RE.search(body[:800]):
            return RouteDecision(
                lane="immediate",
                category="infra_alerts",
                status="fail",
                host=host,
                detail=f"cPanel critical failure on {host}: {subj[:80]}",
                storm_key=storm_key,
                escalate_reason="cPanel service/disk critical failure",
            )
        return RouteDecision(
            lane="digest",
            category="hosting_advisories",
            status="info",
            host=host,
            detail=f"cPanel notice on {host}: {subj[:80]}",
            storm_key=storm_key,
        )

    # 9. LogCheck (Security Events -> Immediate; System Events -> Digest)
    if folder_base == "logcheck":
        if "security events" in subj.lower():
            return RouteDecision(
                lane="immediate",
                category="security_notices",
                status="fail",
                host=host,
                detail=f"LogCheck Security Events on {host}",
                storm_key=storm_key,
                escalate_reason="LogCheck Security Events alert",
            )
        return RouteDecision(
            lane="digest",
            category="cron_logs",
            status="ok",
            host=host,
            detail=f"LogCheck System Events on {host}",
            storm_key=storm_key,
        )

    # 10. Routine Log & Cron Folders (Digest unless hard failure)
    routine_log_folders = {
        f.lower()
        for f in routing.get(
            "routine_log_folders",
            [
                "logwatch",
                "mail statistics",
                "anacron",
                "anacron job",
                "cron-postfixadmin",
                "charlieroot",
                "mailer-deamon",
                "temp",
            ],
        )
    }
    if folder_base in routine_log_folders:
        if folder_base in ("anacron", "anacron job", "cron-postfixadmin", "charlieroot") and CRON_HARD_FAIL_RE.search(
            body[:2000]
        ):
            return RouteDecision(
                lane="immediate",
                category="cron_logs",
                status="fail",
                host=host,
                detail=f"Cron/system error on {host}: {subj[:80]}",
                storm_key=storm_key,
                escalate_reason="Hard system failure detected in cron/daily output",
            )
        return RouteDecision(
            lane="digest",
            category="cron_logs",
            status="ok",
            host=host,
            detail=f"{email_obj.folder_basename} report ({host})",
            storm_key=storm_key,
        )

    # 11. Daily Open Ports scan -> Digest warning
    if OPEN_PORTS_RE.match(subj):
        return RouteDecision(
            lane="digest",
            category="security_notices",
            status="warn",
            host=host,
            detail="Daily Open Ports Alert report",
            storm_key=storm_key,
        )

    # 12. Uptime Up/Down monitoring folders
    uptime_folders = {f.lower() for f in routing.get("uptime_monitor_folders", ["uptimemonitor"])}
    if folder_base in uptime_folders:
        if PKW_UP_RE.search(subj):
            return RouteDecision(
                lane="digest",
                category="infra_alerts",
                status="ok",
                host=host,
                detail=f"Recovered: {subj[:80]}",
                storm_key=storm_key,
            )
        if PKW_DOWN_RE.search(subj):
            return RouteDecision(
                lane="immediate",
                category="infra_alerts",
                status="fail",
                host=host,
                detail=f"Site down: {subj[:80]}",
                storm_key=storm_key,
                escalate_reason="Site down monitoring alert",
            )

    # 13. Routine client SSL issues -> Digest (keep critical/expiration SSL alerts in Lane 3)
    if folder_base == "ssl" and SSL_ROUTINE_RE.search(subj):
        return RouteDecision(
            lane="digest",
            category="ssl_notices",
            status="warn",
            host=host,
            detail=subj[:90],
            storm_key=storm_key,
        )

    # 14. [RESOLVED] alerts & low-priority ALERTS & recovered BFD flaps -> Digest
    if "[resolved]" in subj.lower() or BFD_RECOVERED_RE.search(subj):
        return RouteDecision(
            lane="digest",
            category="infra_alerts",
            status="ok",
            host=host,
            detail=f"Resolved: {subj[:80]}",
            storm_key=storm_key,
        )

    if folder_base == "alerts" and "[low priority]" in subj.lower():
        return RouteDecision(
            lane="digest",
            category="infra_alerts",
            status="warn",
            host=host,
            detail=f"Low-priority alert: {subj[:80]}",
            storm_key=storm_key,
        )

    # 15. Everything else (non-ticket INBOX, non-k8s ALERTS, critical SSL, Shifts, etc.) -> Immediate LLM triage
    return RouteDecision(
        lane="immediate",
        category="infra_alerts" if folder_base in ("alerts", "ssl") else "general",
        status="warn",
        host=host,
        detail=f"[{email_obj.folder_basename}] {subj[:80]}",
        storm_key=storm_key,
    )
