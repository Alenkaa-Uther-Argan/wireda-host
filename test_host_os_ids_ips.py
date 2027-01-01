from pathlib import Path
import tempfile
from typing import List, Tuple
import unittest

from host_ids_ips import (
    FirewallBackend,
    HostAuthEvent,
    HostBruteForceConfig,
    HostIDSIPS,
    canonicalize_ip,
    parse_linux_auth_log_line,
    parse_windows_security_xml,
    parse_windows_security_xml_with_cursor,
)


class FakeFirewallBackend(FirewallBackend):
    """Fake Firewall untuk memverifikasi blokir & auto-unban HIPS tanpa mengubah firewall host asli."""
    def __init__(self):
        self.blocked: set[str] = set()
        self.history: List[Tuple[str, str]] = []

    def block_ip(self, ip: str) -> bool:
        self.blocked.add(ip)
        self.history.append(("BLOCK", ip))
        return True

    def unblock_ip(self, ip: str) -> bool:
        self.blocked.discard(ip)
        self.history.append(("UNBLOCK", ip))
        return True


SAMPLE_WINDOWS_4625_XML = """<?xml version="1.0" encoding="utf-8"?>
<Events>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System>
    <Provider Name='Microsoft-Windows-Security-Auditing'/>
    <EventID>4625</EventID>
    <TimeCreated SystemTime='2026-12-31T13:15:00.0000000Z'/>
    <EventRecordID>9001</EventRecordID>
  </System>
  <EventData>
    <Data Name='TargetUserName'>Administrator</Data>
    <Data Name='Status'>0xc000006d</Data>
    <Data Name='SubStatus'>0xc000006a</Data>
    <Data Name='LogonType'>10</Data>
    <Data Name='IpAddress'>203.0.113.88</Data>
    <Data Name='IpPort'>51234</Data>
  </EventData>
</Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System>
    <EventID>4625</EventID>
    <TimeCreated SystemTime='2026-12-31T13:15:02.0000000Z'/>
    <EventRecordID>9002</EventRecordID>
  </System>
  <EventData>
    <Data Name='TargetUserName'>ghost_user</Data>
    <Data Name='Status'>0xc000006d</Data>
    <Data Name='SubStatus'>0xc0000064</Data>
    <Data Name='LogonType'>3</Data>
    <Data Name='IpAddress'>::ffff:203.0.113.88</Data>
  </EventData>
</Event>
</Events>"""


class TestHostParsersAndAdversarialInputs(unittest.TestCase):
    def test_parses_windows_xml_with_xml_prolog_and_unwraps_ipv4_mapped_ipv6(self):
        events = parse_windows_security_xml(SAMPLE_WINDOWS_4625_XML)
        self.assertEqual(len(events), 2)
        self.assertEqual(events[0].record_id, 9001)
        self.assertEqual(events[0].source_ip, "203.0.113.88")
        self.assertTrue(events[0].user_exists)

        self.assertEqual(events[1].record_id, 9002)
        self.assertEqual(events[1].source_ip, "203.0.113.88")
        self.assertFalse(events[1].user_exists)

    def test_rejects_xml_doctype_entity_expansion_bombs(self):
        malicious_xml = """<!DOCTYPE lolz [<!ENTITY lol "lol">]><Events></Events>"""
        events, max_id = parse_windows_security_xml_with_cursor(malicious_xml)
        self.assertEqual(events, [])
        self.assertEqual(max_id, 0)

    def test_advances_cursor_even_when_all_windows_events_are_local_noise(self):
        # CRITICAL-05: 100 event lokal (IpAddress='-') tidak boleh membuat cursor last_id macet
        local_batch = """<Events>
        <Event><System><EventID>4624</EventID><EventRecordID>5501</EventRecordID></System>
          <EventData><Data Name='TargetUserName'>SYSTEM</Data><Data Name='IpAddress'>-</Data></EventData></Event>
        <Event><System><EventID>4624</EventID><EventRecordID>5600</EventRecordID></System>
          <EventData><Data Name='TargetUserName'>LOCAL</Data><Data Name='IpAddress'>127.0.0.1</Data></EventData></Event>
        </Events>"""
        events, max_id = parse_windows_security_xml_with_cursor(local_batch)
        self.assertEqual(events, [])
        self.assertEqual(max_id, 5600)

    def test_defeats_openssh_username_from_ip_log_injection_and_handles_spaces(self):
        # CRITICAL-02 (CVE-2013-2178 class): Penyerang (198.51.100.99) memakai username "admin from 8.8.8.8"
        injected_line = (
            "Dec 31 20:11:01 prod-srv sshd[1240]: "
            "Failed password for invalid user admin from 8.8.8.8 from 198.51.100.99 port 44112 ssh2"
        )
        ev = parse_linux_auth_log_line(injected_line, year=2026)
        self.assertIsNotNone(ev)
        # Wajib menangkap IP asli penyerang (198.51.100.99), BUKAN korban 8.8.8.8!
        self.assertEqual(ev.source_ip, "198.51.100.99")
        self.assertEqual(ev.username, "admin from 8.8.8.8")
        self.assertFalse(ev.user_exists)

        # Username dengan spasi biasa tidak boleh lolos dari deteksi
        space_user_line = (
            "Dec 31 20:11:02 prod-srv sshd[1241]: "
            "Failed password for invalid user guest account from 198.51.100.99 port 44113 ssh2"
        )
        ev2 = parse_linux_auth_log_line(space_user_line, year=2026)
        self.assertIsNotNone(ev2)
        self.assertEqual(ev2.source_ip, "198.51.100.99")
        self.assertEqual(ev2.username, "guest account")

    def test_defeats_pam_ruser_rhost_spoofing_and_avoids_sshd_triple_counting(self):
        # 1) pam_unix(sshd:auth) harus diabaikan karena sshd sudah mencatat baris Failed password tersendiri
        sshd_pam = (
            "Dec 31 20:11:01 srv sshd[1240]: pam_unix(sshd:auth): authentication failure; "
            "logname= uid=0 euid=0 tty=ssh ruser= rhost=198.51.100.33  user=root"
        )
        self.assertIsNone(parse_linux_auth_log_line(sshd_pam, year=2026))

        # 2) PAM service lain (misal vsftpd) dengan ruser palsu berisi "rhost=8.8.8.8" wajib mengambil rhost asli di ujung
        spoofed_pam = (
            "Dec 31 20:11:05 srv vsftpd[2200]: pam_unix(vsftpd:auth): authentication failure; "
            "logname= uid=0 euid=0 tty=ftp ruser=evil rhost=8.8.8.8 rhost=198.51.100.77  user=ftpadmin"
        )
        ev_pam = parse_linux_auth_log_line(spoofed_pam, year=2026)
        self.assertIsNotNone(ev_pam)
        self.assertEqual(ev_pam.source_ip, "198.51.100.77")
        self.assertEqual(ev_pam.username, "ftpadmin")

    def test_canonicalizes_ip_and_rejects_ipv6_scope_id(self):
        self.assertEqual(canonicalize_ip("2001:0db8::0001"), "2001:db8::1")
        self.assertIsNone(canonicalize_ip("fe80::1%eth0"))


class TestHostIDSIPSBehavior(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.alert_path = Path(self.tmp_dir.name) / "alerts_host.jsonl"
        self.fw = FakeFirewallBackend()
        self.cfg = HostBruteForceConfig(
            mode="ips",
            ip_fast_threshold=4.5,
            spray_distinct_users=5,
            enumeration_threshold=4,
            distributed_user_threshold=6.0,
            base_ban_seconds=60,
            alert_cooldown_seconds=15.0,
            whitelist=["127.0.0.0/8", "::1", "10.10.0.1"],
            alert_log_path=str(self.alert_path),
            quiet=True,
        )
        self.engine = HostIDSIPS(self.cfg, firewall_backend=self.fw)

    def tearDown(self):
        self.tmp_dir.cleanup()

    def test_blocks_rdp_brute_force_coalesces_alerts_and_auto_unbans_after_ttl(self):
        base_ts = 1_000_000.0
        alerts = []
        for i in range(8):
            ev = HostAuthEvent(
                timestamp=base_ts + i * 0.5,
                source_ip="203.0.113.19",
                username="Administrator",
                success=False,
                user_exists=True,
                service="RDP-Interactive",
                os_family="windows",
            )
            alerts.extend(self.engine.process_event(ev))

        bf_alerts = [a for a in alerts if a.rule_name == "HOST_SINGLE_IP_BRUTE_FORCE"]
        self.assertEqual(len(bf_alerts), 1)
        self.assertIn("203.0.113.19", self.fw.blocked)

        unbanned = self.engine.cleanup_expired_bans(now=base_ts + 75.0)
        self.assertIn("203.0.113.19", unbanned)
        self.assertNotIn("203.0.113.19", self.fw.blocked)

    def test_two_ssh_typos_with_multiline_openssh_logs_do_not_falsely_ban_admin(self):
        # Req-10: 2 kali salah ketik password di OpenSSH menghasilkan Invalid user + pam_unix + Failed password
        lines = [
            "Dec 31 20:15:01 srv sshd[101]: Invalid user adm_typo from 198.51.100.20 port 50001 ssh2",
            "Dec 31 20:15:01 srv sshd[101]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=198.51.100.20",
            "Dec 31 20:15:01 srv sshd[101]: Failed password for invalid user adm_typo from 198.51.100.20 port 50001 ssh2",
            "Dec 31 20:15:05 srv sshd[102]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=198.51.100.20  user=root",
            "Dec 31 20:15:05 srv sshd[102]: Failed password for root from 198.51.100.20 port 50002 ssh2",
        ]
        for line in lines:
            ev = parse_linux_auth_log_line(line, year=2026)
            if ev:
                self.engine.process_event(ev)

        self.assertNotIn("198.51.100.20", self.fw.blocked)

    def test_detects_ssh_account_enumeration_and_spraying(self):
        base_ts = 2_000_000.0
        alerts = []
        for idx, ghost in enumerate(["postgres", "jenkins", "git", "hadoop", "oracle"]):
            ev = HostAuthEvent(
                timestamp=base_ts + idx * 15.0,
                source_ip="198.51.100.60",
                username=ghost,
                success=False,
                user_exists=False,
                service="SSH",
                os_family="linux",
            )
            alerts.extend(self.engine.process_event(ev))

        rules = {a.rule_name for a in alerts}
        self.assertIn("HOST_ACCOUNT_ENUMERATION", rules)
        self.assertIn("HOST_PASSWORD_SPRAYING", rules)
        self.assertIn("198.51.100.60", self.fw.blocked)

    def test_detects_host_compromise_including_gmsa_machine_account_after_failures(self):
        ids_cfg = HostBruteForceConfig(
            mode="ids",
            ip_fast_threshold=4.0,
            alert_log_path=str(self.alert_path),
            quiet=True,
        )
        ids_engine = HostIDSIPS(ids_cfg, firewall_backend=self.fw)
        base_ts = 3_000_000.0
        for i in range(4):
            ids_engine.process_event(HostAuthEvent(
                timestamp=base_ts + i * 1.0,
                source_ip="198.51.100.123",
                username="SVC_SQL$",
                success=False,
                service="SMB/Network/RDP-NLA",
            ))

        comp_alerts = ids_engine.process_event(HostAuthEvent(
            timestamp=base_ts + 5.0,
            source_ip="198.51.100.123",
            username="SVC_SQL$",
            success=True,
            service="SMB/Network/RDP-NLA",
        ))
        self.assertTrue(any(a.rule_name == "HOST_COMPROMISE_FAIL_THEN_SUCCESS" for a in comp_alerts))
        self.assertEqual(len(self.fw.blocked), 0)

    def test_prevents_log_command_injection_and_protects_whitelist(self):
        base_ts = 4_000_000.0
        for i in range(6):
            res = self.engine.process_event(HostAuthEvent(
                timestamp=base_ts + i,
                source_ip="10.0.0.9 & net user hacker P@ss /add",
                username="$(whoami)",
                success=False,
                service="SSH",
            ))
            self.assertEqual(res, [])
        self.assertEqual(len(self.fw.blocked), 0)

        for i in range(8):
            self.engine.process_event(HostAuthEvent(
                timestamp=base_ts + i,
                source_ip="::ffff:10.10.0.1",
                username="root",
                success=False,
                service="SSH",
            ))
        self.assertNotIn("10.10.0.1", self.fw.blocked)


if __name__ == "__main__":
    unittest.main()
