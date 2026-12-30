"""Automated unit tests for tb-watcher (pure local, touches zero real Thunderbird/Obsidian files)."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from mbox_tailer import (
    ParsedEmail,
    StateDB,
    bootstrap_offsets,
    discover_mbox_files,
    read_last_n_from_mbox,
    read_new_messages,
)
from reporter import (
    append_storm_hit,
    build_obsidian_uri,
    prune_old_alerts,
    render_daily_digest,
    render_obsidian_markdown,
    should_emit_alert,
    stitch_decision,
    write_obsidian_alert,
)
from router import route_email
from sanitizer import REDACTED_SECRET, TokenVault, load_redact_dictionary, scrub_secrets_only
from triage_agy import TriageDecision, triage_batch_with_agy


class TestSanitizerAndStitcher(unittest.TestCase):
    def test_round_trip_entities_and_daemon_role_preservation(self) -> None:
        vault = TokenVault(custom_terms=[("CORP", "ExampleCorp Ltd"), ("CLIENT", "Acme GmbH")])
        raw_text = (
            "Alert from root@web04.corp-demo.net to alice.smith@acme-client.org about ExampleCorp Ltd "
            "and Acme GmbH: host web04.corp-demo.net (10.20.30.40, public 93.184.216.34) "
            "reached 98% disk on /home/alice/backups. See https://monitor.corp-demo.net/check?id=99 "
            "and Ticket#2026122010042. Repeat host: web04.corp-demo.net."
        )
        scrubbed = vault.sanitize(raw_text)

        # Corporate/sensitive values must NOT appear in scrubbed output
        for sensitive in [
            "web04.corp-demo.net",
            "alice.smith@acme-client.org",
            "ExampleCorp Ltd",
            "Acme GmbH",
            "10.20.30.40",
            "93.184.216.34",
            "https://monitor.corp-demo.net/check?id=99",
            "Ticket#2026122010042",
            "/home/alice/",
        ]:
            self.assertNotIn(sensitive, scrubbed, f"Leaked sensitive value: {sensitive}")

        # Daemon role should stay readable as root@<<HOST_1>> and match standalone host token
        self.assertIn("root@<<HOST_1>>", scrubbed)
        # Both private and public IP categories distinguished
        self.assertIn("<<PRIV_IP_1>>", scrubbed)
        self.assertIn("<<PUB_IP_1>>", scrubbed)
        # Same host mapped consistently to same token
        host_token = [k for k, v in vault.token_map.items() if v == "web04.corp-demo.net"]
        self.assertEqual(host_token, ["<<HOST_1>>"])

        # Simulate LLM returning summary using verbatim AND slightly altered tokens
        llm_output = (
            f"Disk full on {host_token[0]} ([PRIV_IP_1], PUB_IP_1) reported by <<EMAIL_1>> "
            f"for <<CORP_1>> / {{CLIENT_1}} under TICKET_1 via <<URL_1>> in /home/<<USER_1>>/backups."
        )
        stitched = vault.rehydrate(llm_output)
        self.assertIn("web04.corp-demo.net", stitched)
        self.assertIn("10.20.30.40", stitched)
        self.assertIn("93.184.216.34", stitched)
        self.assertIn("alice.smith@acme-client.org", stitched)
        self.assertIn("ExampleCorp Ltd", stitched)
        self.assertIn("Acme GmbH", stitched)
        self.assertIn("Ticket#2026122010042", stitched)
        self.assertIn("https://monitor.corp-demo.net/check?id=99", stitched)
        self.assertIn("/home/alice/backups", stitched)
        # No leftover placeholders
        self.assertNotRegex(stitched, r"<<[A-Z_]+_\d+>>")

    def test_secrets_are_never_restored(self) -> None:
        vault = TokenVault()
        raw_text = (
            "Authorization: Bearer super_secret_token_99999\n"
            "smtp_password=MyUltraSecretPass123!\n"
            "api_key: sk-1234567890abcdefghijklmnop\n"
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtestkey\n-----END RSA PRIVATE KEY-----\n"
            "Host failed: db01.corp-demo.net"
        )
        scrubbed = vault.sanitize(raw_text)
        for secret in [
            "super_secret_token_99999",
            "MyUltraSecretPass123!",
            "sk-1234567890abcdefghijklmnop",
            "MIIEowIBAAKCAQEAtestkey",
        ]:
            self.assertNotIn(secret, scrubbed)

        self.assertIn(REDACTED_SECRET, scrubbed)
        # Re-hydrating must restore host, but NEVER restore secrets
        stitched = vault.rehydrate(scrubbed)
        self.assertIn("db01.corp-demo.net", stitched)
        self.assertIn(REDACTED_SECRET, stitched)
        self.assertNotIn("MyUltraSecretPass123!", stitched)
        self.assertNotIn("super_secret_token_99999", stitched)

    def test_technical_strings_not_mangled(self) -> None:
        vault = TokenVault()
        raw_text = (
            "Failed to restart nginx.service at 18:45:00 due to error in /etc/nginx/nginx.conf "
            "and libssl.so with php8.2 backup.tar.gz"
        )
        scrubbed = vault.sanitize(raw_text)
        for tech in ["nginx.service", "18:45:00", "nginx.conf", "libssl.so", "backup.tar.gz"]:
            self.assertIn(tech, scrubbed, f"Technical token wrongly redacted: {tech}")

    def test_load_redact_dictionary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "dict.txt"
            p.write_text("# comment\nCORP:Alpha Corp\nBeta\n\n", encoding="utf-8")
            entries = load_redact_dictionary(p)
            self.assertEqual(entries, [("CORP", "Alpha Corp"), ("TERM", "Beta")])

    def test_sender_display_name_dotless_daemon_and_folder_sanitization(self) -> None:
        import tb_watcher
        from router import RouteDecision

        em = ParsedEmail(
            msg_key="mid:<leak-check@test>",
            message_id="<leak-check@test>",
            folder_label="mail.corp-demo.net/Backups/Other Backups",
            folder_basename="Other Backups",
            mbox_path="/tmp/mbox",
            sender="Jane Example <jane.example@acme-client.org>",
            to="ops@corp-demo.net",
            subject="Cron <root@shortbox> issue reported by Jane Example",
            date_raw="Mon, 21 Dec 2026 16:00:00 +0200",
            date_iso="2026-12-21T16:00:00+02:00",
            body_text="Hi, Jane Example here. Please check root@shortbox right away.",
        )
        route = RouteDecision(
            lane="immediate",
            category="ssh_root_logins",
            status="fail",
            host="shortbox",
            detail="detail",
            storm_key="k",
            escalate_reason="SSH login for root from external IP 93.184.216.34",
        )
        payload, vault = tb_watcher.prepare_sanitized_item(0, em, route, [], 4000)

        # Folder account prefix stripped; no corp domain leaked
        self.assertEqual(payload["folder"], "Backups/Other Backups")
        self.assertNotIn("corp-demo.net", payload["folder"])
        # Human display name stripped from From AND dynamically masked in subject/body
        self.assertEqual(payload["from"], "<<EMAIL_1>>")
        self.assertNotIn("Jane Example", payload["from"])
        self.assertNotIn("Jane Example", payload["subject"])
        self.assertNotIn("Jane Example", payload["body"])
        # Dotless daemon host scrubbed
        self.assertNotIn("root@shortbox", payload["subject"])
        self.assertNotIn("root@shortbox", payload["body"])
        self.assertIn("root@<<HOST_1>>", payload["subject"])
        # escalate_reason IP scrubbed
        self.assertNotIn("93.184.216.34", payload["escalate_reason"])
        self.assertIn("<<PUB_IP_1>>", payload["escalate_reason"])
        # Round-trip stitching restores everything cleanly
        self.assertIn("Jane Example", vault.rehydrate(payload["body"]))
        self.assertIn("root@shortbox", vault.rehydrate(payload["subject"]))

        # Generic daemon display name still keeps technical role safely
        v2 = TokenVault()
        self.assertEqual(
            v2.sanitize_sender("Cron Daemon <root@bak01.corp-demo.net>"),
            "Cron Daemon <root@<<HOST_1>>>",
        )

        # SSH key fingerprints scrub reversibly to <<SSH_FP_1>> and stitch back cleanly
        v3 = TokenVault()
        fp = "SHA256:TestFingerprintAbCdEfGhIjKlMnOpQrStUvWxYz01234"
        line = f"Accepted publickey for root from 10.0.0.5 ssh2: ED25519 {fp}"
        scrubbed_fp = v3.sanitize(line)
        self.assertNotIn(fp, scrubbed_fp)
        self.assertIn("<<SSH_FP_1>>", scrubbed_fp)
        self.assertIn(fp, v3.rehydrate(scrubbed_fp))


class TestMboxTailer(unittest.TestCase):
    def _make_mbox_entry(
        self,
        mid: str,
        subject: str,
        body: str,
        sender: str = "alerts@example.com",
        mozilla_status: str = "0001",
    ) -> bytes:
        return (
            f"From - Sun Dec 20 18:00:00 2026\n"
            f"X-Mozilla-Status: {mozilla_status}\n"
            f"Message-ID: {mid}\n"
            f"From: {sender}\n"
            f"To: admin@example.com\n"
            f"Date: Sun, 20 Dec 2026 18:00:00 +0200\n"
            f"Subject: {subject}\n"
            f"Content-Type: text/plain; charset=utf-8\n\n"
            f"{body}\n\n"
        ).encode("utf-8")

    def test_incremental_tail_deleted_skip_and_compaction_dedup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            profile = Path(tmp) / "profile"
            mail_dir = profile / "Mail" / "Local Folders"
            mail_dir.mkdir(parents=True)
            alerts_mbox = mail_dir / "ALERTS"
            trash_mbox = mail_dir / "Trash"
            msf_file = mail_dir / "ALERTS.msf"

            alerts_mbox.write_bytes(
                self._make_mbox_entry("<old-1@test>", "Old alert", "Historical alert body")
            )
            trash_mbox.write_bytes(
                self._make_mbox_entry("<trash-1@test>", "Trashed", "Should not be watched")
            )
            msf_file.write_text("mork index", encoding="utf-8")

            folders = discover_mbox_files(
                profile, ["ImapMail", "Mail"], ["Trash", "Junk"], [".msf"]
            )
            self.assertEqual(len(folders), 1)
            self.assertEqual(folders[0][1], "Local Folders/ALERTS")

            state = StateDB(Path(tmp) / "state.db")
            try:
                # 1. Bootstrap EOF: old message must NOT be returned
                self.assertEqual(bootstrap_offsets(folders, state), 1)
                self.assertEqual(read_new_messages(folders, state), [])

                # 2. Append 1 live message + 1 Mozilla-deleted message
                with alerts_mbox.open("ab") as fh:
                    fh.write(
                        self._make_mbox_entry("<new-1@test>", "Disk 95% full", "Host web01 /var 95%")
                    )
                    fh.write(
                        self._make_mbox_entry(
                            "<del-1@test>",
                            "Deleted msg",
                            "Already deleted",
                            mozilla_status="0009",
                        )
                    )

                new_msgs = read_new_messages(folders, state)
                self.assertEqual(len(new_msgs), 1)
                self.assertEqual(new_msgs[0].message_id, "<new-1@test>")
                state.mark_seen(new_msgs[0])

                # 3. Simulate Thunderbird folder compaction (new inode + smaller size, keeping <new-1> + adding <new-2>)
                compacted_tmp = mail_dir / "ALERTS.compacted"
                compacted_tmp.write_bytes(
                    self._make_mbox_entry("<new-1@test>", "Disk 95% full", "Host web01 /var 95%")
                    + self._make_mbox_entry("<new-2@test>", "RAID degraded", "3WARE port 2 failed")
                )
                os.replace(compacted_tmp, alerts_mbox)

                after_compact = read_new_messages(folders, state)
                self.assertEqual([m.message_id for m in after_compact], ["<new-2@test>"])

                # 4. read_last_n_from_mbox works cleanly
                last_one = read_last_n_from_mbox(alerts_mbox, "Local Folders/ALERTS", 1)
                self.assertEqual([m.message_id for m in last_one], ["<new-2@test>"])
            finally:
                state.close()


class TestReporterAndFallback(unittest.TestCase):
    def test_markdown_stitching_and_obsidian_uri(self) -> None:
        vault = TokenVault()
        em = ParsedEmail(
            msg_key="mid:<abc@test>",
            message_id="<abc@test>",
            folder_label="Local Folders/ALERTS",
            folder_basename="ALERTS",
            mbox_path="/tmp/ALERTS",
            sender="root@web04.corp-demo.net",
            to="ops@corp-demo.net",
            subject="Disk critical on web04.corp-demo.net",
            date_raw="Sun, 20 Dec 2026 18:10:00 +0200",
            date_iso="2026-12-20T18:10:00+02:00",
            body_text="Host web04.corp-demo.net (10.1.2.3) /var is 98% full. db_pass=TopSecret999",
        )
        vault.sanitize(em.sender)
        vault.sanitize(em.subject)
        vault.sanitize(em.body_text)

        raw_decision = TriageDecision(
            email_index=0,
            severity="critical",
            should_notify=True,
            title="Disk 98% full on <<HOST_1>>",
            why_important="<<HOST_1>> (<<PRIV_IP_1>>) is close to disk exhaustion.",
            summary=["Partition /var on <<HOST_1>> reached 98%."],
            recommended_actions=["SSH to <<HOST_1>> and run df -h /var"],
        )
        stitched = stitch_decision(raw_decision, vault)
        self.assertTrue(should_emit_alert(stitched, "important"))

        with tempfile.TemporaryDirectory() as tmp:
            vault_root = Path(tmp) / "myvault"
            alerts_dir = vault_root / "11. Mail Alerts"
            note_path = write_obsidian_alert(alerts_dir, em, stitched, vault)
            content = note_path.read_text(encoding="utf-8")

            self.assertIn("# [CRITICAL] Disk 98% full on web04.corp-demo.net", content)
            self.assertIn("web04.corp-demo.net (10.1.2.3)", content)
            self.assertIn("SSH to web04.corp-demo.net", content)
            self.assertIn(REDACTED_SECRET, content)
            self.assertNotIn("TopSecret999", content)
            self.assertNotRegex(content, r"<<(?!REDACTED_SECRET>>)[A-Z_]+_\d+>>")

            uri = build_obsidian_uri("myvault", alerts_dir, note_path)
            self.assertTrue(uri.startswith("obsidian://open?vault=myvault&file=11.%20Mail%20Alerts%2F"))

    def test_agy_failure_fallback_for_critical_folder(self) -> None:
        batch = [
            {
                "email_index": 0,
                "folder": "Local Folders/ALERTS",
                "folder_basename": "ALERTS",
                "subject": "Host down <<HOST_1>>",
                "body": "Down",
            },
            {
                "email_index": 1,
                "folder": "Local Folders/LogWatch",
                "folder_basename": "LogWatch",
                "subject": "Daily digest",
                "body": "OK",
            },
        ]
        decisions = triage_batch_with_agy(
            sanitized_batch=batch,
            prompt_path=ROOT / "prompt.txt",
            schema_path=ROOT / "schema.json",
            agy_binary="/nonexistent/agy-binary",
            critical_fallback_folders={"ALERTS"},
        )
        self.assertEqual(len(decisions), 2)
        self.assertEqual(decisions[0].severity, "critical")
        self.assertTrue(decisions[0].should_notify)
        self.assertTrue(decisions[0].is_fallback)
        self.assertEqual(decisions[1].severity, "info")
        self.assertFalse(decisions[1].should_notify)


class TestRouterDigestAndStorm(unittest.TestCase):
    def _cfg(self) -> dict:
        return {
            "drop_subject_regex": [
                r"\[Ticket#\d+\]",
                r"OOM2? killed a pod",
                r"\(k8s-[a-z0-9_-]+:",
            ],
            "routing": {
                "storm_cooldown_minutes": 60,
                "drop_body_regex": ["View in Alertmanager"],
                "always_immediate_folders": ["Compromised Mail Acc", "3WARE"],
                "backup_folders": ["Other Backups", "Cron-Dumps"],
                "routine_log_folders": ["LogWatch", "anacron", "MAILER-DEAMON"],
                "known_ssh_ips": [],
            },
        }

    def _email(self, folder: str, subject: str, body: str, sender: str = "root@srv01.corp-demo.net") -> ParsedEmail:
        base = folder.split("/")[-1]
        return ParsedEmail(
            msg_key=f"mid:<{abs(hash(folder + subject + body))}@test>",
            message_id="<id@test>",
            folder_label=folder,
            folder_basename=base,
            mbox_path="/tmp/mbox",
            sender=sender,
            to="ops@corp-demo.net",
            subject=subject,
            date_raw="Mon, 21 Dec 2026 09:00:00 +0200",
            date_iso="2026-12-21T09:00:00+02:00",
            body_text=body,
        )

    def test_pipeline_heartbeat_vs_failure(self) -> None:
        cfg = self._cfg()
        ok_em = self._email(
            "Local Folders/Pipeline",
            "Pipeline Outbound PIPE-OUT-1797786287",
            "Verification payload: PIPE-OUT-1797786287",
        )
        r_ok = route_email(ok_em, cfg)
        self.assertEqual(r_ok.lane, "digest")
        self.assertEqual(r_ok.category, "pipeline")
        self.assertEqual(r_ok.status, "ok")
        self.assertTrue(r_ok.is_pipeline_heartbeat)

        fail_em = self._email(
            "Local Folders/Pipeline",
            "Pipeline Outbound delivery failure",
            "Connection timed out sending verification probe",
        )
        r_fail = route_email(fail_em, cfg)
        self.assertEqual(r_fail.lane, "immediate")
        self.assertEqual(r_fail.status, "fail")

    def test_backup_ok_vs_fail_and_benign_deprecation(self) -> None:
        cfg = self._cfg()
        ok_em = self._email(
            "mail.corp-demo.net/Backups/Other Backups",
            "Cron <root@bak01> /etc/scripts/rsshpt.sh root@192.168.10.20:22 1",
            "HOSTNAME: web01.corp-demo.net\nDEPRECATION WARNING: rails timezone\nTARDUMP FINISHED",
        )
        r_ok = route_email(ok_em, cfg)
        self.assertEqual(r_ok.lane, "digest")
        self.assertEqual(r_ok.category, "backups")
        self.assertEqual(r_ok.status, "ok")
        self.assertEqual(r_ok.host, "web01.corp-demo.net")

        fail_em = self._email(
            "mail.corp-demo.net/Backups/Other Backups",
            "Cron <root@bak01> /etc/scripts/rsshpt.sh root@192.168.10.20:22 1",
            "HOSTNAME: web01.corp-demo.net\nrsync error: No space left on device (28)",
        )
        r_fail = route_email(fail_em, cfg)
        self.assertEqual(r_fail.lane, "immediate")
        self.assertEqual(r_fail.category, "backups")
        self.assertEqual(r_fail.status, "fail")

    def test_diskstatus_smart_passed_vs_failed(self) -> None:
        cfg = self._cfg()
        ok_em = self._email(
            "Local Folders/Cron/diskstatus",
            "Cron <root@storage01> /usr/local/etc/scripts/diskstatus",
            "Status =>/dev/ada0:\nSMART overall-health self-assessment test result: PASSED\nError reporting for => ada0",
        )
        r_ok = route_email(ok_em, cfg)
        self.assertEqual(r_ok.lane, "digest")
        self.assertEqual(r_ok.status, "ok")

        bad_em = self._email(
            "Local Folders/Cron/diskstatus",
            "Cron <root@storage01> /usr/local/etc/scripts/diskstatus",
            "Status =>/dev/ada0:\nSMART overall-health self-assessment test result: FAILED",
        )
        r_bad = route_email(bad_em, cfg)
        self.assertEqual(r_bad.lane, "immediate")
        self.assertEqual(r_bad.status, "fail")

    def test_ssh_root_login_private_vs_external_and_drops(self) -> None:
        cfg = self._cfg()
        priv_ssh = self._email(
            "mail.corp-demo.net/INBOX",
            "lfd on ns04.corp-demo.net: SSH login alert for user root from 192.168.10.25 (-)",
            "Accepted publickey for root from 192.168.10.25",
        )
        r_priv = route_email(priv_ssh, cfg)
        self.assertEqual(r_priv.lane, "digest")
        self.assertEqual(r_priv.category, "ssh_root_logins")
        self.assertEqual(r_priv.status, "ok")

        ext_ssh = self._email(
            "mail.corp-demo.net/INBOX",
            "lfd on ns04.corp-demo.net: SSH login alert for user root from 93.184.216.34 (-)",
            "Accepted password for root from 93.184.216.34",
        )
        r_ext = route_email(ext_ssh, cfg)
        self.assertEqual(r_ext.lane, "immediate")
        self.assertEqual(r_ext.status, "fail")

        # Explicitly allowlisted safe public IP in known_ssh_ips stays in digest for both lfd & cpanel
        cfg_safe = self._cfg()
        cfg_safe["routing"]["known_ssh_ips"] = ["198.51.100.42"]
        safe_lfd = self._email(
            "mail.corp-demo.net/INBOX",
            "lfd on ns04.corp-demo.net: SSH login alert for user root from 198.51.100.42 (-)",
            "Accepted publickey for root from 198.51.100.42",
        )
        self.assertEqual(route_email(safe_lfd, cfg_safe).lane, "digest")
        safe_cpanel = self._email(
            "Local Folders/temp/cpanel",
            "[srv01.corp-demo.net] Root Login from 198.51.100.42",
            "Root login from 198.51.100.42",
        )
        self.assertEqual(route_email(safe_cpanel, cfg_safe).lane, "digest")

        ticket = self._email("mail.corp-demo.net/INBOX", "Re: [Ticket#123456] Request failed", "Client reply")
        self.assertEqual(route_email(ticket, cfg).lane, "drop")

        k8s = self._email("Local Folders/ALERTS", "[5/5] : OOM2 killed a pod (k8s-prod:critical)", "View in Alertmanager")
        self.assertEqual(route_email(k8s, cfg).lane, "drop")

    def test_ssl_routine_to_digest_vs_expiration_immediate(self) -> None:
        cfg = self._cfg()
        routine_ssl = self._email("Local Folders/SSL", "SSL issue for shop-demo.org", "Auto-renew check failed")
        r_routine = route_email(routine_ssl, cfg)
        self.assertEqual(r_routine.lane, "digest")
        self.assertEqual(r_routine.category, "ssl_notices")
        self.assertEqual(r_routine.status, "warn")

        mismatch_ssl = self._email("Local Folders/SSL", "SSL renew mismatch", "Mismatch detected")
        self.assertEqual(route_email(mismatch_ssl, cfg).lane, "digest")

        critical_ssl = self._email("Local Folders/SSL", "[CRITICAL][HIGH] NginxSslExpiration", "Wildcard cert expires in 5 days")
        self.assertEqual(route_email(critical_ssl, cfg).lane, "immediate")

    def test_cross_folder_backups_cpanel_and_daily_runs(self) -> None:
        cfg = self._cfg()
        vz_ok = self._email("mail.corp-demo.net/INBOX", "vzdump backup status (kvm01.corp-demo.net): backup successful", "All VMs OK")
        r_vz = route_email(vz_ok, cfg)
        self.assertEqual(r_vz.lane, "digest")
        self.assertEqual(r_vz.category, "backups")
        self.assertEqual(r_vz.host, "kvm01.corp-demo.net")

        vz_fail = self._email("mail.corp-demo.net/INBOX", "vzdump backup status (kvm01.corp-demo.net): backup failed", "Error 28")
        self.assertEqual(route_email(vz_fail, cfg).lane, "immediate")

        etcd_ok = self._email("mail.corp-demo.net/INBOX", "etcd01.corp-demo.net etcd backups", "Snapshot created cleanly")
        self.assertEqual(route_email(etcd_ok, cfg).lane, "digest")

        no_route = self._email("mail.corp-demo.net/Backups/Other Backups", "Cron <root@bak01> /etc/scripts/rsshpt.sh root@10.0.0.5:22 1", "ssh: connect to host 10.0.0.5 port 22: No route to host")
        r_nr = route_email(no_route, cfg)
        self.assertEqual(r_nr.lane, "immediate")
        self.assertIn("No route to host", r_nr.escalate_reason)

        daily = self._email("mail.corp-demo.net/INBOX", "gw02.corp-demo.net daily run output", "Checking disk status: OK")
        self.assertEqual(route_email(daily, cfg).lane, "digest")

        apt_drop = self._email("Local Folders/UNSORTED EMAILS", "Cron <root@node01> sleep $(grep -m5 -ao '[0-1][0-2][0-9]' /dev/urandom)", "packages")
        self.assertEqual(route_email(apt_drop, cfg).lane, "drop")

        lve_drop = self._email("Local Folders/temp/cpanel", "[srv01.corp-demo.net] The application lvemanager has been registered with AppConfig", "ok")
        self.assertEqual(route_email(lve_drop, cfg).lane, "drop")

        p0f_flap = self._email("Local Folders/temp/cpanel", "[srv01.corp-demo.net] FAILED: p0f (10.0.0.5)", "p0f down")
        self.assertEqual(route_email(p0f_flap, cfg).lane, "digest")

        exim_fail = self._email("Local Folders/temp/cpanel", "[srv01.corp-demo.net] FAILED: exim (10.0.0.5)", "exim failed to restart")
        self.assertEqual(route_email(exim_fail, cfg).lane, "immediate")

        open_ports = self._email("Local Folders/ALERTS", "Open Ports Alert", "IP PORT\n10.0.0.5 21")
        self.assertEqual(route_email(open_ports, cfg).lane, "digest")

        gitlab_ok = self._email(
            "mail.corp-demo.net/Backups/Other Backups",
            "Cron <root@gitlab> /etc/scripts/gitlab_backup.sh",
            "DEPRECATION WARNING: rails\n2026-12-21 01:53:44 UTC -- Backup 1797816664_2026_12_21_19.6.4 is done.",
        )
        self.assertEqual(route_email(gitlab_ok, cfg).lane, "digest")

        pkg_ver = self._email("Local Folders/UNSORTED EMAILS", "Cron <root@gw01> /usr/sbin/pkg update; /usr/sbin/pkg version -vl '<'", "curl <")
        self.assertEqual(route_email(pkg_ver, cfg).lane, "digest")

        deb_sec = self._email("mail.corp-demo.net/INBOX", "Debian security status of dns2.corp-demo.net", "Packages ok")
        self.assertEqual(route_email(deb_sec, cfg).lane, "digest")

        # Cross-folder fixes from real watcher.log audit
        wazuh_proc = self._email("mail.corp-demo.net/INBOX", "lfd on srv01.corp-demo.net: Suspicious process running under user wazuh", "PID 451")
        self.assertEqual(route_email(wazuh_proc, cfg).lane, "digest")
        node_exp = self._email("mail.corp-demo.net/INBOX", "lfd on srv01.corp-demo.net: Suspicious process running under user node_exporter", "PID 247")
        self.assertEqual(route_email(node_exp, cfg).lane, "digest")
        bad_proc = self._email("mail.corp-demo.net/INBOX", "lfd on srv01.corp-demo.net: Suspicious process running under user nobody", "PID 999")
        self.assertEqual(route_email(bad_proc, cfg).lane, "immediate")

        redir = self._email("mail.corp-demo.net/INBOX", "[INFO] www redirects create @ node04.corp-demo.net", "created")
        self.assertEqual(route_email(redir, cfg).lane, "drop")
        static_w = self._email("mail.corp-demo.net/INBOX", "[STATIC WEB] created for demo.org", "done")
        self.assertEqual(route_email(static_w, cfg).lane, "drop")
        lw = self._email("mail.corp-demo.net/INBOX", "Logwatch for srv01.corp-demo.net (Linux)", "normal")
        self.assertEqual(route_email(lw, cfg).lane, "digest")
        lc = self._email("mail.corp-demo.net/INBOX", "srv01.corp-demo.net 2026-12-21 15:02 +0100 System Events", "This email is sent by logcheck.", sender="logcheck@srv01.corp-demo.net")
        self.assertEqual(route_email(lc, cfg).lane, "digest")
        cphulk = self._email("mail.corp-demo.net/INBOX", "[srv01.corp-demo.net] cPHulk blocked brute force", "blocked")
        self.assertEqual(route_email(cphulk, cfg).lane, "digest")
        resolved = self._email("Local Folders/ALERTS", "[5/5] [RESOLVED] datacenter humidifier", "resolved")
        self.assertEqual(route_email(resolved, cfg).lane, "digest")

        # Cross-folder WHM root login in INBOX honors known_ssh_ips
        cfg_safe = self._cfg()
        cfg_safe["routing"]["known_ssh_ips"] = ["198.51.100.42"]
        whm_inbox = self._email("mail.corp-demo.net/INBOX", "WHM/cPanel root login alert on srv01.corp-demo.net from 198.51.100.42", "Root login")
        self.assertEqual(route_email(whm_inbox, cfg_safe).lane, "digest")

        # Dynamic firewall table-only drift -> digest; real ipfw/files change -> immediate
        fw_tbl = self._email("mail.corp-demo.net/INBOX", "[fw gw01] #56 change: files:0 ipfw:0 pf:0 tables:1 other:0", "table cs_own_app")
        self.assertEqual(route_email(fw_tbl, cfg).lane, "digest")
        fw_real = self._email("mail.corp-demo.net/INBOX", "[fw gw01] #57 change: files:1 ipfw:1 pf:0 tables:0 other:0", "ipfw rule added")
        self.assertEqual(route_email(fw_real, cfg).lane, "immediate")

        # Daily report mailbox digest -> digest
        rep_dig = self._email("mail.corp-demo.net/INBOX", "Report mailboxes, daily digest 2026-12-29: 149 rule matches", "summary")
        self.assertEqual(route_email(rep_dig, cfg).lane, "digest")

    def test_intra_batch_storm_dedup_and_boot_gap_fast_forward(self) -> None:
        from datetime import datetime, timedelta, timezone
        from unittest.mock import patch
        import logging, time
        import tb_watcher
        from triage_agy import TriageDecision

        with tempfile.TemporaryDirectory() as tmp:
            state = StateDB(Path(tmp) / "state.db")
            try:
                now_iso = datetime.now().astimezone().isoformat(timespec="seconds")
                em1 = self._email("Local Folders/ALERTS", "[fw gw01] #31 change: files:1 ipfw:1 pf:0 tables:0 other:0", "rule change 1")
                em2 = self._email("Local Folders/ALERTS", "[fw gw01] #32 change: files:1 ipfw:1 pf:0 tables:0 other:0", "rule change 2")
                em1.date_iso = now_iso
                em2.date_iso = now_iso
                em2.msg_key = "mid:<second-dup@test>"

                cfg = self._cfg()
                cfg.update({
                    "state_dir": tmp,
                    "redact_dictionary_path": str(Path(tmp) / "none.txt"),
                    "notify_min_severity": "important",
                    "max_emails_per_agy_batch": 8,
                    "obsidian": {"vault_name": "myvault", "alerts_dir": str(Path(tmp) / "alerts")},
                    "agy": {"binary": "agy", "model": "gemini-4-carbon-low", "timeout_seconds": 30},
                    "limits": {"max_email_age_minutes": 25, "skip_backlog_after_gap_minutes": 35, "max_llm_calls_per_run": 2, "max_llm_calls_per_day": 15},
                    "digest": {"write_on_once": False},
                    "pipeline_watchdog": {"enabled": False},
                })
                logger = logging.getLogger("test-intra-storm")
                fake_dec = [TriageDecision(0, "info", False, "t", "w", [], [])]
                with patch("tb_watcher.triage_batch_with_agy", return_value=fake_dec) as mock_agy:
                    tb_watcher.process_emails_live([em1, em2], cfg, logger, state=state, force_notify=False)
                    self.assertEqual(mock_agy.call_count, 1)
                    # Only 1 of the 2 duplicate #31/#32 alerts should reach agy -p
                    sent_batch = mock_agy.call_args.kwargs["sanitized_batch"]
                    self.assertEqual(len(sent_batch), 1)
            finally:
                state.close()

        # Verify cmd_once fast-forwards without calling agy when last_run_ts > 35m ago
        with tempfile.TemporaryDirectory() as tmp:
            profile = Path(tmp) / "profile"
            mail_dir = profile / "Mail" / "Local Folders"
            mail_dir.mkdir(parents=True)
            mbox = mail_dir / "ALERTS"
            mbox.write_bytes(
                b"From - Tue Dec 29 09:00:00 2026\nMessage-ID: <boot1@test>\nFrom: a@b.org\n"
                b"Date: Tue, 29 Dec 2026 09:10:00 +0200\nSubject: Critical outage\n\nDown\n\n"
            )
            state_dir = Path(tmp) / "state"
            st = StateDB(state_dir / "state.db")
            st.set_offset(str(mbox), mbox.stat().st_ino, 0)
            st.set_meta("last_run_ts", str(time.time() - 7200))  # 2h gap (laptop was off)
            st.close()

            cfg = self._cfg()
            cfg.update({
                "thunderbird_profile": str(profile),
                "watch_roots": ["Mail"],
                "exclude_folder_names": [],
                "exclude_extensions": [".msf"],
                "state_dir": str(state_dir),
                "redact_dictionary_path": str(Path(tmp) / "none.txt"),
                "obsidian": {"vault_name": "myvault", "alerts_dir": str(Path(tmp) / "alerts")},
                "agy": {"binary": "agy", "model": "gemini-4-carbon-low", "timeout_seconds": 30},
                "limits": {"max_email_age_minutes": 25, "skip_backlog_after_gap_minutes": 35, "max_llm_calls_per_run": 2, "max_llm_calls_per_day": 15},
            })
            logger = logging.getLogger("test-boot-gap")
            with patch("tb_watcher.process_emails_live") as mock_live:
                rc = tb_watcher.cmd_once(cfg, logger, limit=None, force_notify=False)
                self.assertEqual(rc, 0)
                mock_live.assert_not_called()
            # Offset should now be fast-forwarded to EOF
            st2 = StateDB(state_dir / "state.db")
            self.assertEqual(st2.get_offset(str(mbox))[1], mbox.stat().st_size)
            st2.close()

    def test_stale_backlog_cutoff_and_daily_llm_cap(self) -> None:
        from datetime import datetime, timedelta, timezone
        from unittest.mock import patch
        import logging
        import tb_watcher

        with tempfile.TemporaryDirectory() as tmp:
            state = StateDB(Path(tmp) / "state.db")
            try:
                old_dt = (datetime.now(timezone.utc) - timedelta(hours=10)).isoformat(timespec="seconds")
                stale_em = self._email("Local Folders/ALERTS", "Old outage from days off", "Server down")
                stale_em.date_iso = old_dt

                cfg = self._cfg()
                cfg.update({
                    "state_dir": tmp,
                    "redact_dictionary_path": str(Path(tmp) / "none.txt"),
                    "notify_min_severity": "important",
                    "max_emails_per_agy_batch": 6,
                    "obsidian": {"vault_name": "myvault", "alerts_dir": str(Path(tmp) / "alerts")},
                    "agy": {"binary": "agy", "model": "gemini-4-carbon-low", "timeout_seconds": 30},
                    "limits": {"max_email_age_hours": 3, "max_llm_calls_per_run": 2, "max_llm_calls_per_day": 1},
                    "digest": {"write_on_once": False},
                    "pipeline_watchdog": {"enabled": False},
                })
                logger = logging.getLogger("test-stale")
                with patch("tb_watcher.triage_batch_with_agy") as mock_agy:
                    tb_watcher.process_emails_live([stale_em], cfg, logger, state=state, force_notify=False)
                    mock_agy.assert_not_called()

                # Daily cap: pre-fill today's call count to 1 == cap, fresh email must NOT call agy
                today = datetime.now().astimezone().strftime("%Y-%m-%d")
                state.increment_llm_calls(today, 1)
                fresh_em = self._email("Local Folders/ALERTS", "Fresh alert hitting cap", "Disk 99%")
                fresh_em.date_iso = datetime.now().astimezone().isoformat(timespec="seconds")
                with patch("tb_watcher.triage_batch_with_agy") as mock_agy:
                    tb_watcher.process_emails_live([fresh_em], cfg, logger, state=state, force_notify=False)
                    mock_agy.assert_not_called()
            finally:
                state.close()

    def test_retention_pruner_preserves_pinned_notes(self) -> None:
        from datetime import datetime, timezone

        with tempfile.TemporaryDirectory() as tmp:
            alerts = Path(tmp) / "Mail Alerts"
            old_dir = alerts / "2026-12-01"
            old_pinned_dir = alerts / "2026-12-05"
            recent_dir = alerts / "2026-12-20"
            for d in (old_dir, old_pinned_dir, recent_dir):
                d.mkdir(parents=True)

            (old_dir / "old_alert.md").write_text("---\nstatus: unread\n---\n# Old\n", encoding="utf-8")
            (old_pinned_dir / "unpinned.md").write_text("---\nstatus: unread\n---\n# Gone\n", encoding="utf-8")
            (old_pinned_dir / "pinned.md").write_text("---\nstatus: pinned\n---\n# Keep me\n", encoding="utf-8")
            (recent_dir / "fresh.md").write_text("---\nstatus: unread\n---\n# Fresh\n", encoding="utf-8")

            ref_now = datetime(2026, 12, 21, 12, 0, tzinfo=timezone.utc)
            stats = prune_old_alerts(alerts, retention_days=7, dry_run=False, today=ref_now)
            self.assertEqual(stats["deleted_files"], 2)
            self.assertEqual(stats["deleted_dirs"], 1)
            self.assertEqual(stats["preserved_pinned"], 1)
            self.assertFalse(old_dir.exists())
            self.assertFalse((old_pinned_dir / "unpinned.md").exists())
            self.assertTrue((old_pinned_dir / "pinned.md").exists())
            self.assertTrue((recent_dir / "fresh.md").exists())

    def test_daily_digest_and_storm_hit_append(self) -> None:
        events = [
            {
                "event_iso": "2026-12-21T08:00:00+02:00",
                "lane": "digest",
                "category": "backups",
                "status": "ok",
                "host": "web01.corp-demo.net",
                "folder": "Backups/Other Backups",
                "subject": "rsshpt",
                "detail": "Backup OK on web01.corp-demo.net",
                "note_name": "",
            },
            {
                "event_iso": "2026-12-21T08:15:00+02:00",
                "lane": "immediate",
                "category": "backups",
                "status": "fail",
                "host": "db02.corp-demo.net",
                "folder": "Backups/Other Backups",
                "subject": "rsshpt fail",
                "detail": "Backup failed on db02.corp-demo.net (No space left)",
                "note_name": "081500_critical_backup-failed-db02",
            },
        ]
        md = render_daily_digest("2026-12-21", events, pipeline_last_seen_iso="2026-12-21T09:00:00+02:00")
        self.assertIn("Verdict: 1 Failure(s) / Escalation(s) Detected", md)
        self.assertIn("1/2 OK", md)
        self.assertIn("[[081500_critical_backup-failed-db02]]", md)

        with tempfile.TemporaryDirectory() as tmp:
            note = Path(tmp) / "alert.md"
            note.write_text("# [CRITICAL] Test Alert\n", encoding="utf-8")
            self.assertTrue(append_storm_hit(note, 2, "2026-12-21T09:05:00+02:00", "Host down"))
            self.assertTrue(append_storm_hit(note, 3, "2026-12-21T09:10:00+02:00", "Host down"))
            txt = note.read_text(encoding="utf-8")
            self.assertIn("Occurrence **#2**", txt)
            self.assertIn("Occurrence **#3**", txt)


if __name__ == "__main__":
    unittest.main()
