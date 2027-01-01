#!/usr/bin/env python3
"""
Simulator Serangan Brute Force Level Host / Sistem Operasi (Modul 2)
--------------------------------------------------------------------
Mendemonstrasikan cara kerja HIDS & HIPS secara aman (menggunakan Dry-Run Firewall Recorder
agar tidak memodifikasi aturan firewall mesin lokal Anda selama simulasi):
1. Serangan RDP Brute Force pada Windows Event ID 4625 -> Blokir Windows Firewall + Auto-Unban.
2. Enumerasi & Password Spraying SSH pada Linux auth.log -> Blokir Firewall.
3. Korelasi Kompromi Host (Event 4625 diikuti Event 4624 Successful RDP Logon) -> Alert CRITICAL.
"""

from pathlib import Path
from typing import List

from host_ids_ips import (
    FirewallBackend,
    HostBruteForceConfig,
    HostIDSIPS,
    parse_linux_auth_log_line,
    parse_windows_security_xml,
)


class SimulationFirewallRecorder(FirewallBackend):
    def __init__(self):
        self.active_rules: set[str] = set()
        self.commands_executed: List[str] = []

    def block_ip(self, ip: str) -> bool:
        self.active_rules.add(ip)
        cmd_preview = f'netsh advfirewall firewall add rule name="HIPS_BF_BLOCK_{ip}" dir=in action=block remoteip={ip}'
        self.commands_executed.append(cmd_preview)
        print(f"    [HIPS FIREWALL EXEC] {cmd_preview}")
        return True

    def unblock_ip(self, ip: str) -> bool:
        self.active_rules.discard(ip)
        cmd_preview = f'netsh advfirewall firewall delete rule name="HIPS_BF_BLOCK_{ip}"'
        self.commands_executed.append(cmd_preview)
        print(f"    [HIPS AUTO-UNBAN]    {cmd_preview}")
        return True


def make_win_event_xml(event_id: int, record_id: int, ts_sec: int, user: str, ip: str, logon_type: int = 10, sub_status: str = "0xc000006a") -> str:
    return f"""
    <Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
      <System>
        <EventID>{event_id}</EventID>
        <TimeCreated SystemTime='2026-12-31T13:20:{ts_sec:02d}.000000Z'/>
        <EventRecordID>{record_id}</EventRecordID>
      </System>
      <EventData>
        <Data Name='TargetUserName'>{user}</Data>
        <Data Name='LogonType'>{logon_type}</Data>
        <Data Name='SubStatus'>{sub_status}</Data>
        <Data Name='IpAddress'>{ip}</Data>
      </EventData>
    </Event>
    """


def run_simulation() -> None:
    out_dir = Path(__file__).resolve().parent / "sim_output"
    out_dir.mkdir(exist_ok=True)
    alert_file = out_dir / "alerts_host_sim.jsonl"
    if alert_file.exists():
        alert_file.unlink()

    fw_sim = SimulationFirewallRecorder()
    cfg = HostBruteForceConfig(
        mode="ips",
        ip_fast_threshold=4.5,
        spray_distinct_users=5,
        enumeration_threshold=4,
        base_ban_seconds=60,
        alert_log_path=str(alert_file),
    )
    engine = HostIDSIPS(cfg, firewall_backend=fw_sim)

    print("=" * 78)
    print("SIMULASI MODUL 2: HOST / OS BRUTE-FORCE HIDS + HIPS (Windows & Linux)")
    print("=" * 78)

    print("\n[Skenario 1] Serangan RDP Brute Force pada Windows (Event ID 4625, LogonType=10)")
    last_ts = 0.0
    for i in range(5):
        xml_chunk = make_win_event_xml(4625, 1000 + i, i + 1, "Administrator", "203.0.113.91", logon_type=10)
        for ev in parse_windows_security_xml(xml_chunk):
            last_ts = ev.timestamp
            engine.process_event(ev)

    print("\n[*] Simulasi Waktu Berlalu +90 Detik (Verifikasi Auto-Unban TTL HIPS)...")
    engine.cleanup_expired_bans(now=last_ts + 90.0)

    print("\n[Skenario 2] Enumerasi & Password Spraying SSH pada Linux (/var/log/auth.log)")
    ssh_users = ["oracle", "postgres", "jenkins", "git", "ansible"]
    for idx, usr in enumerate(ssh_users):
        line = f"Dec 31 20:25:1{idx} ubuntu-prod sshd[410{idx}]: Failed password for invalid user {usr} from 198.51.100.45 port 5521{idx} ssh2"
        ev = parse_linux_auth_log_line(line, year=2026)
        if ev:
            engine.process_event(ev)

    print("\n[Skenario 3] Korelasi Kompromi RDP (4x Event 4625 Gagal -> 1x Event 4624 Sukses!)")
    for i in range(4):
        xml_fail = make_win_event_xml(4625, 2000 + i, 30 + i, "backup_admin", "198.51.100.222", logon_type=10)
        for ev in parse_windows_security_xml(xml_fail):
            engine.process_event(ev)

    xml_success = make_win_event_xml(4624, 2005, 36, "backup_admin", "198.51.100.222", logon_type=10)
    for ev in parse_windows_security_xml(xml_success):
        engine.process_event(ev)

    print("\n" + "-" * 78)
    print(f"[+] File Alert Host JSONL tersimpan di: {alert_file}")
    print(f"[+] Total IP masih diblokir saat ini   : {sorted(fw_sim.active_rules)}")


if __name__ == "__main__":
    run_simulation()
