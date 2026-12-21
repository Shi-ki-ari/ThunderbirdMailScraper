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
    build_obsidian_uri,
    render_obsidian_markdown,
    should_emit_alert,
    stitch_decision,
    write_obsidian_alert,
)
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


if __name__ == "__main__":
    unittest.main()
