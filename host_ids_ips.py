#!/usr/bin/env python3
"""
MODUL 2: Host / Sistem Operasi Brute-Force HIDS & HIPS (100% Standalone / Mandiri - Hardened V2)
------------------------------------------------------------------------------------------------
Mendukung:
1. Windows Security Event Log (Event ID 4625 & 4624) untuk RDP, SMB, dan Network Logon
   dengan analisis SubStatus (0xC0000064 vs 0xC000006A), proteksi XML Entity Expansion,
   anti-livelock cursor EventRecordID, dan deteksi Event Log Cleared.
2. Linux Authentication Log (/var/log/auth.log atau /var/log/secure) dengan regex OpenSSH & PAM
   ter-anchor ketat (anti-log-injection CVE-2013-2178 class & anti-triple-counting), serta
   pelacakan rotasi log berbasis inode.
3. Host IPS (HIPS): Pemblokiran IP otomatis via Windows Firewall (`netsh advfirewall`) atau
   Linux Firewall (`iptables` / `ip6tables`) di luar state lock, lengkap dengan kanonikalisasi IP,
   Whitelist, Exponential Backoff, dan Auto-Unban TTL.
"""

from __future__ import annotations

import argparse
from collections import OrderedDict
from dataclasses import asdict, dataclass, field
from datetime import datetime
import ipaddress
import json
import math
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import threading
import time
from typing import Dict, Iterable, List, Optional, Set, Tuple, Union
import xml.etree.ElementTree as ET


# =====================================================================
# Konstanta Konfigurasi & Heuristik
# =====================================================================

PRIVILEGED_ACCOUNTS: Set[str] = {
    "administrator",
    "admin",
    "root",
    "guest",
    "sa",
    "postgres",
    "mysql",
    "oracle",
    "backup",
}

WINDOWS_LOGON_TYPE_MAP: Dict[str, str] = {
    "2": "Console-Interactive",
    "3": "SMB/Network/RDP-NLA",
    "4": "Batch",
    "5": "Service",
    "7": "Unlock",
    "8": "NetworkCleartext",
    "10": "RDP-Interactive",
    "11": "CachedInteractive",
}

MAX_LOG_LINE_LENGTH = 8192
MAX_XML_BATCH_BYTES = 4_194_304
MAX_TRACKED_SET_ITEMS = 500
MAX_BACKOFF_SHIFT = 16
COMPROMISE_FAST_RATIO = 0.80
COMPROMISE_SLOW_RATIO = 1.50

_CTRL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_XML_PROLOG_RE = re.compile(r"^\s*<\?xml[^>]*\?>\s*", re.IGNORECASE)

LINUX_FAST_PRECHECK_TOKENS = (
    "sshd",
    "Failed password",
    "Invalid user",
    "Accepted ",
    "authentication failure",
)

SYSLOG_PREFIX_RE = re.compile(
    r"^(?:(?P<iso>\d{4}-\d{2}-\d{2}T\S+)|(?P<bsd>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}))"
    r"\s+\S+\s+(?P<proc>[a-zA-Z0-9_./-]+)(?:\[\d+\])?:\s+(?P<msg>.*)$"
)

# Regex OpenSSH ter-anchor penuh ke akhir baris (`port \d+`) untuk mencegah injeksi username `admin from 8.8.8.8`
SSH_FAILED_RE = re.compile(
    r"^Failed password for (?P<inv>invalid user )?(?P<user>.+?) "
    r"from (?P<ip>[0-9a-fA-F:.]+) port \d+(?: ssh\d+)?\s*$"
)
SSH_INVALID_USER_RE = re.compile(
    r"^Invalid user (?P<user>.+?) from (?P<ip>[0-9a-fA-F:.]+) port \d+(?: ssh\d+)?\s*$"
)
SSH_ACCEPTED_RE = re.compile(
    r"^Accepted (?:password|publickey|keyboard-interactive(?:/pam)?) "
    r"for (?P<user>.+?) from (?P<ip>[0-9a-fA-F:.]+) port \d+(?: ssh\d+)?\s*$"
)
# Greedy `ruser=.*` ter-anchor ke akhir baris memastikan `rhost=` terakhir (milik PAM asli) yang diambil
PAM_FAILURE_RE = re.compile(
    r"^pam_unix\((?P<svc>[a-zA-Z0-9_.-]+):auth\): authentication failure;.*"
    r"\brhost=(?P<ip>[0-9a-fA-F:.]+)(?:\s+user=(?P<user>\S+))?\s*$"
)

IPNetworkType = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]


# =====================================================================
# Model Data
# =====================================================================

@dataclass
class HostAuthEvent:
    timestamp: float
    source_ip: str
    username: str
    success: bool
    user_exists: bool = True
    service: str = "SSH"
    os_family: str = "linux"
    record_id: int = 0
    sub_status: str = ""
    enumeration_only: bool = False


@dataclass
class HostAlert:
    timestamp: float
    severity: str               # LOW, MEDIUM, HIGH, CRITICAL
    rule_name: str
    source_ip: str
    target_user: str
    service: str
    risk_score: float
    action_taken: str
    message: str
    metadata: dict = field(default_factory=dict)


@dataclass
class HostBanRecord:
    ip: str
    banned_at: float
    expires_at: float
    offenses: int
    reason: str


@dataclass
class HostBruteForceConfig:
    mode: str = "ids"                       # "ids" atau "ips"
    os_target: str = "auto"                 # "auto", "windows", "linux"
    fast_tau_seconds: float = 60.0
    slow_tau_seconds: float = 1800.0
    ip_fast_threshold: float = 5.0
    spray_distinct_users: int = 5
    enumeration_threshold: int = 4
    distributed_user_threshold: float = 8.0
    distributed_min_ips: int = 4
    base_ban_seconds: int = 300
    max_ban_seconds: int = 86400
    alert_cooldown_seconds: float = 15.0
    max_tracked_keys: int = 50_000
    whitelist: List[str] = field(default_factory=lambda: ["127.0.0.0/8", "::1"])
    alert_log_path: str = "alerts_host.jsonl"
    quiet: bool = False


# =====================================================================
# Utilitas Validasi IP & Sanitasi Terminal
# =====================================================================

def sanitize_display_text(val: str, max_len: int = 160) -> str:
    cleaned = _CTRL_CHAR_RE.sub(lambda m: f"\\x{ord(m.group(0)):02x}", str(val))
    return cleaned[:max_len]


def canonicalize_ip(ip_str: str) -> Optional[str]:
    if not ip_str or "%" in ip_str:
        return None
    try:
        addr = ipaddress.ip_address(ip_str.strip())
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
            addr = addr.ipv4_mapped
        return addr.compressed
    except ValueError:
        return None


def is_valid_ip(ip_str: str) -> bool:
    return canonicalize_ip(ip_str) is not None


def _compile_networks(entries: Iterable[str]) -> List[IPNetworkType]:
    nets: List[IPNetworkType] = []
    for raw in entries:
        item = raw.strip()
        if not item or "%" in item:
            continue
        nets.append(ipaddress.ip_network(item, strict=False))
    return nets


def _ip_in_networks(canonical_ip_str: str, nets: List[IPNetworkType]) -> bool:
    addr = ipaddress.ip_address(canonical_ip_str)
    return any(addr in net for net in nets)


# =====================================================================
# Backend Eksekutor Firewall OS (Windows netsh & Linux iptables/ip6tables)
# =====================================================================

class FirewallBackend:
    """Antarmuka abstrak eksekutor Firewall OS (mudah diuji & aman dari command injection)."""
    def block_ip(self, ip: str) -> bool:
        raise NotImplementedError

    def unblock_ip(self, ip: str) -> bool:
        raise NotImplementedError


class WindowsNetshFirewall(FirewallBackend):
    RULE_PREFIX = "HIPS_BF_BLOCK_"

    def block_ip(self, ip: str) -> bool:
        canon = canonicalize_ip(ip)
        if not canon:
            return False
        cmd = [
            "netsh", "advfirewall", "firewall", "add", "rule",
            f"name={self.RULE_PREFIX}{canon}",
            "dir=in", "action=block", f"remoteip={canon}",
        ]
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=6, shell=False)
            return res.returncode == 0
        except (OSError, subprocess.SubprocessError):
            return False

    def unblock_ip(self, ip: str) -> bool:
        canon = canonicalize_ip(ip)
        if not canon:
            return False
        cmd = [
            "netsh", "advfirewall", "firewall", "delete", "rule",
            f"name={self.RULE_PREFIX}{canon}",
        ]
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=6, shell=False)
            return res.returncode == 0
        except (OSError, subprocess.SubprocessError):
            return False


class LinuxIptablesFirewall(FirewallBackend):
    def block_ip(self, ip: str) -> bool:
        canon = canonicalize_ip(ip)
        if not canon:
            return False
        addr = ipaddress.ip_address(canon)
        bin_name = "ip6tables" if addr.version == 6 else "iptables"
        cmd = [bin_name, "-w", "2", "-I", "INPUT", "-s", canon, "-j", "DROP"]
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=6, shell=False)
            return res.returncode == 0
        except (OSError, subprocess.SubprocessError):
            return False

    def unblock_ip(self, ip: str) -> bool:
        canon = canonicalize_ip(ip)
        if not canon:
            return False
        addr = ipaddress.ip_address(canon)
        bin_name = "ip6tables" if addr.version == 6 else "iptables"
        try:
            removed = False
            for _ in range(4):
                res = subprocess.run(
                    [bin_name, "-w", "2", "-D", "INPUT", "-s", canon, "-j", "DROP"],
                    capture_output=True, text=True, timeout=6, shell=False,
                )
                if res.returncode != 0:
                    break
                removed = True
            return removed
        except (OSError, subprocess.SubprocessError):
            return False


def build_default_firewall(os_target: str = "auto") -> FirewallBackend:
    resolved = platform.system().lower() if os_target == "auto" else os_target.lower()
    if resolved == "windows":
        return WindowsNetshFirewall()
    return LinuxIptablesFirewall()


# =====================================================================
# Parser Log Windows Event XML & Linux Auth Log
# =====================================================================

def _strip_xml_ns(tag: str) -> str:
    return tag.split("}", 1)[-1] if "}" in tag else tag


def _parse_iso_timestamp(iso_str: str) -> float:
    if not iso_str:
        return time.time()
    clean = iso_str.strip()
    if clean.endswith("Z"):
        clean = clean[:-1] + "+00:00"
    m = re.match(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?(.*)$", clean)
    if m:
        base, frac, tz = m.groups()
        frac_part = f".{frac[:6]}" if frac else ""
        clean = f"{base}{frac_part}{tz}"
    try:
        return datetime.fromisoformat(clean).timestamp()
    except ValueError:
        return time.time()


def parse_windows_security_xml_with_cursor(
    xml_text: str,
    include_local: bool = False,
) -> Tuple[List[HostAuthEvent], int]:
    """
    Mengurai XML Windows Security Event Log (EventID 4625 & 4624) dan mengembalikan
    `(events, max_record_id_seen)` agar poller tidak pernah macet pada batch event lokal.
    """
    if not xml_text or len(xml_text) > MAX_XML_BATCH_BYTES:
        return [], 0

    upper_head = xml_text[:4096].upper()
    if "<!DOCTYPE" in upper_head or "<!ENTITY" in upper_head:
        return [], 0

    stripped = _XML_PROLOG_RE.sub("", xml_text).strip()
    if not stripped:
        return [], 0
    if not stripped.startswith("<Events"):
        stripped = f"<Events>{stripped}</Events>"

    try:
        root = ET.fromstring(stripped)
    except (ET.ParseError, RecursionError):
        return [], 0

    events: List[HostAuthEvent] = []
    max_record_id = 0

    for ev_elem in root:
        if _strip_xml_ns(ev_elem.tag) != "Event":
            continue

        event_id = 0
        record_id = 0
        ts = time.time()
        data_fields: Dict[str, str] = {}

        for section in ev_elem:
            sec_name = _strip_xml_ns(section.tag)
            if sec_name == "System":
                for child in section:
                    cname = _strip_xml_ns(child.tag)
                    if cname == "EventID" and child.text:
                        try:
                            event_id = int(child.text.strip())
                        except ValueError:
                            event_id = 0
                    elif cname == "EventRecordID" and child.text:
                        try:
                            record_id = int(child.text.strip())
                            if record_id > max_record_id:
                                max_record_id = record_id
                        except ValueError:
                            record_id = 0
                    elif cname == "TimeCreated":
                        ts = _parse_iso_timestamp(child.attrib.get("SystemTime", ""))
            elif sec_name == "EventData":
                for d in section:
                    if _strip_xml_ns(d.tag) == "Data":
                        key = d.attrib.get("Name", "")
                        data_fields[key] = (d.text or "").strip()

        if event_id not in (4624, 4625):
            continue

        raw_ip = data_fields.get("IpAddress", "").strip()
        if not include_local and raw_ip in ("", "-"):
            continue
        canon_ip = canonicalize_ip(raw_ip)
        if not canon_ip:
            continue
        if not include_local and canon_ip in ("127.0.0.1", "::1"):
            continue

        username = data_fields.get("TargetUserName", "").strip()
        logon_type = data_fields.get("LogonType", "3")
        service = WINDOWS_LOGON_TYPE_MAP.get(logon_type, f"LogonType-{logon_type}")
        sub_status = data_fields.get("SubStatus", "").lower()
        user_exists = (sub_status != "0xc0000064")

        events.append(HostAuthEvent(
            timestamp=ts,
            source_ip=canon_ip,
            username=username,
            success=(event_id == 4624),
            user_exists=user_exists,
            service=service,
            os_family="windows",
            record_id=record_id,
            sub_status=sub_status,
        ))

    return events, max_record_id


def parse_windows_security_xml(xml_text: str, include_local: bool = False) -> List[HostAuthEvent]:
    events, _ = parse_windows_security_xml_with_cursor(xml_text, include_local=include_local)
    return events


def parse_linux_auth_log_line(line: str, year: Optional[int] = None) -> Optional[HostAuthEvent]:
    """Mengurai baris /var/log/auth.log atau /var/log/secure secara aman dari log injection."""
    if not line:
        return None
    bounded = line[:MAX_LOG_LINE_LENGTH].strip()
    if not bounded or not any(tok in bounded for tok in LINUX_FAST_PRECHECK_TOKENS):
        return None

    now_wall = time.time()
    ts = now_wall
    msg = bounded

    m_pre = SYSLOG_PREFIX_RE.match(bounded)
    if m_pre:
        msg = m_pre.group("msg").strip()
        if m_pre.group("iso"):
            ts = _parse_iso_timestamp(m_pre.group("iso"))
        elif m_pre.group("bsd"):
            local_year = year if year is not None else datetime.now().year
            try:
                parsed_ts = datetime.strptime(f"{local_year} {m_pre.group('bsd')}", "%Y %b %d %H:%M:%S").timestamp()
                if year is None and parsed_ts > now_wall + 86400:
                    parsed_ts = datetime.strptime(
                        f"{local_year - 1} {m_pre.group('bsd')}", "%Y %b %d %H:%M:%S"
                    ).timestamp()
                ts = parsed_ts
            except ValueError:
                ts = now_wall

    m = SSH_FAILED_RE.match(msg)
    if m:
        canon_ip = canonicalize_ip(m.group("ip"))
        if canon_ip:
            return HostAuthEvent(
                timestamp=ts,
                source_ip=canon_ip,
                username=m.group("user"),
                success=False,
                user_exists=(m.group("inv") is None),
                service="SSH",
                os_family="linux",
            )

    m = SSH_INVALID_USER_RE.match(msg)
    if m:
        canon_ip = canonicalize_ip(m.group("ip"))
        if canon_ip:
            # Ditandai enumeration_only=True agar tidak menggandakan fast_score bila diikuti baris Failed password
            return HostAuthEvent(
                timestamp=ts,
                source_ip=canon_ip,
                username=m.group("user"),
                success=False,
                user_exists=False,
                service="SSH",
                os_family="linux",
                enumeration_only=True,
            )

    m = SSH_ACCEPTED_RE.match(msg)
    if m:
        canon_ip = canonicalize_ip(m.group("ip"))
        if canon_ip:
            return HostAuthEvent(
                timestamp=ts,
                source_ip=canon_ip,
                username=m.group("user"),
                success=True,
                user_exists=True,
                service="SSH",
                os_family="linux",
            )

    m = PAM_FAILURE_RE.match(msg)
    if m:
        # Abaikan pam_unix(sshd:auth) karena OpenSSH sudah menulis baris Failed password eksplisit
        if m.group("svc").lower() == "sshd":
            return None
        canon_ip = canonicalize_ip(m.group("ip"))
        if canon_ip:
            return HostAuthEvent(
                timestamp=ts,
                source_ip=canon_ip,
                username=m.group("user") or "<unknown>",
                success=False,
                user_exists=True,
                service=f"PAM-{m.group('svc')}",
                os_family="linux",
            )

    return None


# =====================================================================
# Penyimpanan State Terpisah untuk IP dan Username (Bounded LRU)
# =====================================================================

class _HostIPState:
    __slots__ = ("fast_score", "slow_score", "last_ts", "distinct_users", "nonexistent_users", "cooldowns")

    def __init__(self, ts: float):
        self.fast_score: float = 0.0
        self.slow_score: float = 0.0
        self.last_ts: float = ts
        self.distinct_users: Dict[str, float] = {}
        self.nonexistent_users: Dict[str, float] = {}
        self.cooldowns: Dict[str, float] = {}

    def update(
        self,
        ts: float,
        weight: float,
        fast_tau: float,
        slow_tau: float,
        username: str = "",
        user_exists: bool = True,
    ) -> None:
        if ts >= self.last_ts:
            dt = ts - self.last_ts
            self.fast_score = self.fast_score * math.exp(-dt / fast_tau) + weight
            self.slow_score = self.slow_score * math.exp(-dt / slow_tau) + weight
            self.last_ts = ts
        else:
            age = self.last_ts - ts
            self.fast_score += weight * math.exp(-age / fast_tau)
            self.slow_score += weight * math.exp(-age / slow_tau)

        cutoff = self.last_ts - slow_tau
        self.distinct_users = {u: t for u, t in self.distinct_users.items() if t >= cutoff}
        self.nonexistent_users = {u: t for u, t in self.nonexistent_users.items() if t >= cutoff}

        eff_ts = min(ts, self.last_ts)
        if eff_ts >= cutoff and username:
            if username in self.distinct_users or len(self.distinct_users) < MAX_TRACKED_SET_ITEMS:
                self.distinct_users[username] = max(eff_ts, self.distinct_users.get(username, -1e9))
            if not user_exists:
                if username in self.nonexistent_users or len(self.nonexistent_users) < MAX_TRACKED_SET_ITEMS:
                    self.nonexistent_users[username] = max(eff_ts, self.nonexistent_users.get(username, -1e9))

    def decayed_scores(self, now: float, fast_tau: float, slow_tau: float) -> Tuple[float, float]:
        dt = max(0.0, now - self.last_ts)
        return (
            self.fast_score * math.exp(-dt / fast_tau),
            self.slow_score * math.exp(-dt / slow_tau),
        )


class _HostUserState:
    __slots__ = ("fast_score", "slow_score", "last_ts", "distinct_ips", "cooldowns")

    def __init__(self, ts: float):
        self.fast_score: float = 0.0
        self.slow_score: float = 0.0
        self.last_ts: float = ts
        self.distinct_ips: Dict[str, float] = {}
        self.cooldowns: Dict[str, float] = {}

    def update(self, ts: float, weight: float, fast_tau: float, slow_tau: float, source_ip: str) -> None:
        if ts >= self.last_ts:
            dt = ts - self.last_ts
            self.fast_score = self.fast_score * math.exp(-dt / fast_tau) + weight
            self.slow_score = self.slow_score * math.exp(-dt / slow_tau) + weight
            self.last_ts = ts
        else:
            age = self.last_ts - ts
            self.fast_score += weight * math.exp(-age / fast_tau)
            self.slow_score += weight * math.exp(-age / slow_tau)

        cutoff = self.last_ts - slow_tau
        self.distinct_ips = {ip: t for ip, t in self.distinct_ips.items() if t >= cutoff}
        eff_ts = min(ts, self.last_ts)
        if eff_ts >= cutoff and (source_ip in self.distinct_ips or len(self.distinct_ips) < MAX_TRACKED_SET_ITEMS):
            self.distinct_ips[source_ip] = max(eff_ts, self.distinct_ips.get(source_ip, -1e9))

    def decayed_scores(self, now: float, fast_tau: float, slow_tau: float) -> Tuple[float, float]:
        dt = max(0.0, now - self.last_ts)
        return (
            self.fast_score * math.exp(-dt / fast_tau),
            self.slow_score * math.exp(-dt / slow_tau),
        )


class _HostBoundedMap:
    def __init__(self, capacity: int, factory):
        self.capacity = max(16, capacity)
        self._factory = factory
        self._store: OrderedDict = OrderedDict()

    def get_or_create(self, key: str, ts: float):
        if key in self._store:
            self._store.move_to_end(key)
            return self._store[key]
        if len(self._store) >= self.capacity:
            self._store.popitem(last=False)
        st = self._factory(ts)
        self._store[key] = st
        return st

    def get(self, key: str):
        return self._store.get(key)


# =====================================================================
# Mesin Utama Host IDS & IPS (HIDS/HIPS)
# =====================================================================

class HostIDSIPS:
    """Mesin utama Deteksi (HIDS) & Pencegahan Aktif Firewall (HIPS) tingkat Sistem Operasi."""

    def __init__(
        self,
        config: Optional[HostBruteForceConfig] = None,
        firewall_backend: Optional[FirewallBackend] = None,
    ):
        self.config = config or HostBruteForceConfig()
        if self.config.fast_tau_seconds <= 0 or self.config.slow_tau_seconds <= 0:
            raise ValueError("fast_tau_seconds dan slow_tau_seconds harus > 0.")

        self.firewall = firewall_backend or build_default_firewall(self.config.os_target)
        self._lock = threading.RLock()
        self._io_lock = threading.Lock()
        self._ip_store = _HostBoundedMap(self.config.max_tracked_keys, _HostIPState)
        self._user_store = _HostBoundedMap(self.config.max_tracked_keys, _HostUserState)
        self._active_bans: Dict[str, HostBanRecord] = {}
        self._offense_history: OrderedDict[str, Tuple[int, float]] = OrderedDict()
        self._whitelist_nets = _compile_networks(self.config.whitelist)

    def is_whitelisted(self, ip_str: str) -> bool:
        canon = canonicalize_ip(ip_str)
        if not canon:
            return False
        return _ip_in_networks(canon, self._whitelist_nets)

    def is_ip_blocked(self, ip_str: str, now: Optional[float] = None) -> bool:
        canon = canonicalize_ip(ip_str)
        if not canon:
            return False
        now_ts = time.time() if now is None else now
        should_unblock = False
        with self._lock:
            rec = self._active_bans.get(canon)
            if not rec:
                return False
            if now_ts >= rec.expires_at:
                self._active_bans.pop(canon, None)
                ip_st = self._ip_store.get(canon)
                if ip_st:
                    ip_st.distinct_users.clear()
                    ip_st.nonexistent_users.clear()
                    ip_st.fast_score = 0.0
                should_unblock = True
                blocked = False
            else:
                blocked = True
        if should_unblock:
            self.firewall.unblock_ip(canon)
        return blocked

    def _cooldown_ready(self, cooldown_map: Dict[str, float], rule_name: str, now: float) -> bool:
        last_ts = cooldown_map.get(rule_name, -1e12)
        if now - last_ts >= self.config.alert_cooldown_seconds:
            cooldown_map[rule_name] = now
            return True
        return False

    def process_event(self, event: HostAuthEvent) -> List[HostAlert]:
        canon_ip = canonicalize_ip(event.source_ip)
        if not canon_ip:
            return []

        norm_user = event.username.strip().lower()
        safe_user = sanitize_display_text(norm_user or "<unknown>")
        safe_service = sanitize_display_text(event.service, max_len=48)
        ts = event.timestamp

        alerts: List[HostAlert] = []
        pending_ban: Optional[Tuple[str, int, str]] = None  # (ip, duration, reason)

        with self._lock:
            if event.success:
                comp = self._check_compromise_locked(canon_ip, norm_user, safe_user, safe_service, ts)
                if comp:
                    alerts.append(comp)
            else:
                alerts, pending_ban = self._process_failure_locked(
                    event, canon_ip, norm_user, safe_user, safe_service, ts
                )

        # Eksekusi pemblokiran Firewall OS di luar self._lock agar tidak menahan thread lain
        if pending_ban is not None:
            ban_ip, duration, reason = pending_ban
            ok = self.firewall.block_ip(ban_ip)
            with self._lock:
                if ok:
                    offenses = self._increment_offense_locked(ban_ip, ts)
                    self._active_bans[ban_ip] = HostBanRecord(
                        ip=ban_ip,
                        banned_at=ts,
                        expires_at=ts + duration,
                        offenses=offenses,
                        reason=reason,
                    )
                    final_action = f"FIREWALL_BLOCKED_{duration}S"
                else:
                    final_action = "FIREWALL_BLOCK_FAILED_CHECK_ADMIN_PRIVILEGES"
            for a in alerts:
                if a.action_taken == "PENDING_FIREWALL_BLOCK":
                    a.action_taken = final_action

        for alert in alerts:
            self._record_alert(alert)

        return alerts

    def _check_compromise_locked(
        self,
        canon_ip: str,
        norm_user: str,
        safe_user: str,
        safe_service: str,
        ts: float,
    ) -> Optional[HostAlert]:
        ip_st = self._ip_store.get(canon_ip)
        usr_st = self._user_store.get(norm_user) if norm_user else None

        # Abaikan logon akun mesin AD normal (SERVER01$) HANYA bila tidak ada riwayat gagal login sebelumnya
        if norm_user.endswith("$") and ip_st is None and usr_st is None:
            return None

        ip_fast, ip_slow = (
            ip_st.decayed_scores(ts, self.config.fast_tau_seconds, self.config.slow_tau_seconds)
            if ip_st else (0.0, 0.0)
        )
        usr_fast, _ = (
            usr_st.decayed_scores(ts, self.config.fast_tau_seconds, self.config.slow_tau_seconds)
            if usr_st else (0.0, 0.0)
        )

        if (
            ip_fast >= self.config.ip_fast_threshold * COMPROMISE_FAST_RATIO
            or ip_slow >= self.config.ip_fast_threshold * COMPROMISE_SLOW_RATIO
            or usr_fast >= self.config.distributed_user_threshold * COMPROMISE_FAST_RATIO
        ):
            return HostAlert(
                timestamp=ts,
                severity="CRITICAL",
                rule_name="HOST_COMPROMISE_FAIL_THEN_SUCCESS",
                source_ip=canon_ip,
                target_user=safe_user,
                service=safe_service,
                risk_score=98.0,
                action_taken="CRITICAL_ALERT_CHECK_ACTIVE_SESSION",
                message=(
                    f"KOMPROMI HOST TERDETEKSI: Login {safe_service} SUKSES ke akun '{safe_user}' "
                    f"dari {canon_ip} setelah rentetan gagal login (ip_fast={ip_fast:.2f})!"
                ),
                metadata={"ip_fast_score": round(ip_fast, 2), "user_fast_score": round(usr_fast, 2)},
            )
        return None

    def _process_failure_locked(
        self,
        event: HostAuthEvent,
        canon_ip: str,
        norm_user: str,
        safe_user: str,
        safe_service: str,
        ts: float,
    ) -> Tuple[List[HostAlert], Optional[Tuple[str, int, str]]]:
        alerts: List[HostAlert] = []
        pending_ban: Optional[Tuple[str, int, str]] = None

        if event.enumeration_only:
            weight = 0.25
        else:
            weight = 1.0 + (0.35 if not event.user_exists else 0.0) + (0.25 if norm_user in PRIVILEGED_ACCOUNTS else 0.0)

        ip_st: _HostIPState = self._ip_store.get_or_create(canon_ip, ts)
        ip_st.update(
            ts=ts,
            weight=weight,
            fast_tau=self.config.fast_tau_seconds,
            slow_tau=self.config.slow_tau_seconds,
            username=norm_user,
            user_exists=event.user_exists,
        )

        usr_st: Optional[_HostUserState] = None
        if norm_user and not event.enumeration_only:
            usr_st = self._user_store.get_or_create(norm_user, ts)
            usr_st.update(
                ts=ts,
                weight=1.0,
                fast_tau=self.config.fast_tau_seconds,
                slow_tau=self.config.slow_tau_seconds,
                source_ip=canon_ip,
            )

        distinct_users = len(ip_st.distinct_users)
        enum_count = len(ip_st.nonexistent_users)

        # Rule 1: Single-IP Host Brute Force
        if ip_st.fast_score >= self.config.ip_fast_threshold:
            risk = min(96.0, 60.0 + ip_st.fast_score * 4.5)
            action, ban_plan = self._plan_hips_ban_locked(canon_ip, "HOST_SINGLE_IP_BRUTE_FORCE", ts)
            if ban_plan and pending_ban is None:
                pending_ban = ban_plan
            cd_ok = self._cooldown_ready(ip_st.cooldowns, "HOST_SINGLE_IP_BRUTE_FORCE", ts)
            if ban_plan is not None or cd_ok:
                alerts.append(HostAlert(
                    timestamp=ts,
                    severity="HIGH",
                    rule_name="HOST_SINGLE_IP_BRUTE_FORCE",
                    source_ip=canon_ip,
                    target_user=safe_user,
                    service=safe_service,
                    risk_score=round(risk, 1),
                    action_taken=action,
                    message=f"Brute Force {safe_service} dari {canon_ip} terhadap akun '{safe_user}' (skor={ip_st.fast_score:.2f}).",
                    metadata={"fast_score": round(ip_st.fast_score, 2), "sub_status": event.sub_status},
                ))

        # Rule 2: Host Account Enumeration
        if enum_count >= self.config.enumeration_threshold:
            action, ban_plan = self._plan_hips_ban_locked(canon_ip, "HOST_ACCOUNT_ENUMERATION", ts)
            if ban_plan and pending_ban is None:
                pending_ban = ban_plan
            cd_ok = self._cooldown_ready(ip_st.cooldowns, "HOST_ACCOUNT_ENUMERATION", ts)
            if ban_plan is not None or cd_ok:
                alerts.append(HostAlert(
                    timestamp=ts,
                    severity="HIGH",
                    rule_name="HOST_ACCOUNT_ENUMERATION",
                    source_ip=canon_ip,
                    target_user=safe_user,
                    service=safe_service,
                    risk_score=85.0,
                    action_taken=action,
                    message=(
                        f"Enumerasi Akun OS ({safe_service}): IP {canon_ip} mencoba {enum_count} "
                        f"username yang tidak ada di sistem."
                    ),
                    metadata={"nonexistent_users_tried": enum_count},
                ))

        # Rule 3: Host Password Spraying
        if distinct_users >= self.config.spray_distinct_users:
            action, ban_plan = self._plan_hips_ban_locked(canon_ip, "HOST_PASSWORD_SPRAYING", ts)
            if ban_plan and pending_ban is None:
                pending_ban = ban_plan
            cd_ok = self._cooldown_ready(ip_st.cooldowns, "HOST_PASSWORD_SPRAYING", ts)
            if ban_plan is not None or cd_ok:
                alerts.append(HostAlert(
                    timestamp=ts,
                    severity="HIGH",
                    rule_name="HOST_PASSWORD_SPRAYING",
                    source_ip=canon_ip,
                    target_user=safe_user,
                    service=safe_service,
                    risk_score=88.0,
                    action_taken=action,
                    message=(
                        f"Password Spraying Host ({safe_service}): IP {canon_ip} gagal masuk ke "
                        f"{distinct_users} akun OS berbeda."
                    ),
                    metadata={"distinct_users": distinct_users},
                ))

        # Rule 4: Distributed Brute Force terhadap 1 Akun OS
        if usr_st is not None:
            distinct_ips = len(usr_st.distinct_ips)
            if (
                usr_st.fast_score >= self.config.distributed_user_threshold
                and distinct_ips >= self.config.distributed_min_ips
                and self._cooldown_ready(usr_st.cooldowns, "HOST_DISTRIBUTED_BRUTE_FORCE", ts)
            ):
                alerts.append(HostAlert(
                    timestamp=ts,
                    severity="HIGH",
                    rule_name="HOST_DISTRIBUTED_BRUTE_FORCE",
                    source_ip=canon_ip,
                    target_user=safe_user,
                    service=safe_service,
                    risk_score=87.0,
                    action_taken="ALERT_ADMIN_RESTRICT_SERVICE_EXPOSURE",
                    message=(
                        f"Serangan {safe_service} terdistribusi pada akun OS '{safe_user}' "
                        f"dari {distinct_ips} IP berbeda!"
                    ),
                    metadata={"distinct_ips": distinct_ips, "user_fast_score": round(usr_st.fast_score, 2)},
                ))

        return alerts, pending_ban

    def _peek_next_duration_locked(self, canon_ip: str, now: float) -> int:
        prev = self._offense_history.get(canon_ip)
        count = 0
        if prev is not None:
            prev_count, last_ts = prev
            if now - last_ts <= (2 * self.config.max_ban_seconds):
                count = prev_count
        shift = min(count, MAX_BACKOFF_SHIFT)
        return min(self.config.max_ban_seconds, self.config.base_ban_seconds * (1 << shift))

    def _increment_offense_locked(self, canon_ip: str, now: float) -> int:
        prev = self._offense_history.get(canon_ip)
        if prev is not None:
            count, last_ts = prev
            if now - last_ts > (2 * self.config.max_ban_seconds):
                count = 0
            new_count = count + 1
            self._offense_history.move_to_end(canon_ip)
        else:
            if len(self._offense_history) >= self.config.max_tracked_keys:
                self._offense_history.popitem(last=False)
            new_count = 1
        self._offense_history[canon_ip] = (new_count, now)
        return new_count

    def _plan_hips_ban_locked(self, canon_ip: str, reason: str, now: float) -> Tuple[str, Optional[Tuple[str, int, str]]]:
        if self.config.mode != "ips":
            return "ALERT_ONLY_HIDS_MODE", None
        if _ip_in_networks(canon_ip, self._whitelist_nets):
            return "WHITELISTED_NO_FIREWALL_BAN", None

        existing = self._active_bans.get(canon_ip)
        if existing and now < existing.expires_at:
            return f"ALREADY_FIREWALL_BANNED_UNTIL_{int(existing.expires_at)}", None

        duration = self._peek_next_duration_locked(canon_ip, now)
        return "PENDING_FIREWALL_BLOCK", (canon_ip, duration, reason)

    def cleanup_expired_bans(self, now: Optional[float] = None) -> List[str]:
        now_ts = time.time() if now is None else now
        expired_ips: List[str] = []
        with self._lock:
            expired_ips = [ip for ip, rec in self._active_bans.items() if now_ts >= rec.expires_at]
            for ip in expired_ips:
                self._active_bans.pop(ip, None)
                ip_st = self._ip_store.get(ip)
                if ip_st:
                    ip_st.distinct_users.clear()
                    ip_st.nonexistent_users.clear()
                    ip_st.fast_score = 0.0
        for ip in expired_ips:
            self.firewall.unblock_ip(ip)
        return expired_ips

    def clear_all_active_bans(self) -> List[str]:
        """Membersihkan seluruh aturan firewall sementara saat daemon dimatikan agar tidak tertinggal permanen."""
        with self._lock:
            all_ips = list(self._active_bans.keys())
            self._active_bans.clear()
        for ip in all_ips:
            self.firewall.unblock_ip(ip)
        return all_ips

    def _record_alert(self, alert: HostAlert) -> None:
        if not self.config.quiet:
            ts_str = datetime.fromtimestamp(alert.timestamp).strftime("%Y-%m-%d %H:%M:%S")
            print(
                f"[{ts_str}] [{alert.severity}] {alert.rule_name} | Service={alert.service} "
                f"| IP={alert.source_ip} | User={alert.target_user} | Action={alert.action_taken}\n"
                f"    -> {alert.message}",
                flush=True,
            )
        if not self.config.alert_log_path:
            return

        out_path = Path(self.config.alert_log_path)
        if out_path.is_symlink():
            return
        with self._io_lock:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
            try:
                fd = os.open(str(out_path), flags, 0o600)
                with os.fdopen(fd, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(asdict(alert), ensure_ascii=False) + "\n")
            except OSError:
                pass


# =====================================================================
# Live Collectors (Windows Event Poller & Linux Inode-Safe Tailer)
# =====================================================================

def _get_latest_windows_security_record_id() -> int:
    cmd = ["wevtutil", "qe", "Security", "/c:1", "/rd:true", "/f:xml"]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=6, shell=False)
    except (OSError, subprocess.SubprocessError) as exc:
        raise PermissionError(f"Gagal menjalankan wevtutil: {exc}") from exc
    if res.returncode != 0:
        raise PermissionError(
            "Gagal membaca Windows Security Event Log. Jalankan terminal sebagai Administrator."
        )
    m = re.search(r"<EventRecordID>(\d+)</EventRecordID>", res.stdout)
    return int(m.group(1)) if m else 0


def poll_windows_security_events(engine: HostIDSIPS, poll_interval: float = 2.0) -> None:
    """Memantau Windows Security Event Log (4625 & 4624) secara inkremental, bebas livelock & mendeteksi log clear."""
    last_id = _get_latest_windows_security_record_id()
    print(
        f"[*] Host IDS/IPS ({engine.config.mode.upper()}) memantau Windows Security Event Log mulai RecordID > {last_id}",
        flush=True,
    )

    while True:
        engine.cleanup_expired_bans()
        query = f"*[System[((EventID=4625 or EventID=4624) and EventRecordID>{last_id})]]"
        cmd = ["wevtutil", "qe", "Security", f"/q:{query}", "/f:xml", "/c:100"]
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=8, shell=False)
        except (OSError, subprocess.SubprocessError) as exc:
            print(f"[!] Peringatan wevtutil timeout/error: {exc}", file=sys.stderr, flush=True)
            time.sleep(poll_interval)
            continue

        if res.returncode == 0 and res.stdout.strip():
            events, batch_max_id = parse_windows_security_xml_with_cursor(res.stdout)
            if batch_max_id > last_id:
                last_id = batch_max_id
            for ev in events:
                engine.process_event(ev)
        else:
            # Cek apakah Security Event Log baru saja dihapus/di-clear (EventRecordID kembali kecil)
            try:
                latest_now = _get_latest_windows_security_record_id()
                if 0 < latest_now < last_id:
                    print(
                        f"[CRITICAL] Windows Security Event Log terdeteksi di-reset ({last_id} -> {latest_now})!",
                        file=sys.stderr,
                        flush=True,
                    )
                    last_id = 0
            except PermissionError:
                pass
        time.sleep(poll_interval)


def tail_linux_auth_log(log_path: str, engine: HostIDSIPS, poll_interval: float = 0.5) -> None:
    """Memantau file /var/log/auth.log secara real-time (tahan logrotate inode & baris parsial)."""
    path = Path(log_path)
    print(f"[*] Host IDS/IPS ({engine.config.mode.upper()}) memantau Linux auth log: {path}", flush=True)

    offset = 0
    last_inode: Optional[Tuple[int, int]] = None
    if path.exists():
        st = path.stat()
        offset = st.st_size
        last_inode = (st.st_dev, st.st_ino) if st.st_ino else None

    while True:
        engine.cleanup_expired_bans()
        if path.exists():
            st = path.stat()
            cur_inode = (st.st_dev, st.st_ino) if st.st_ino else None
            if (cur_inode and last_inode and cur_inode != last_inode) or st.st_size < offset:
                offset = 0
            last_inode = cur_inode

            if st.st_size > offset:
                with path.open("rb") as fh:
                    fh.seek(offset)
                    chunk = fh.read()
                last_nl = chunk.rfind(b"\n")
                if last_nl != -1:
                    complete_bytes = chunk[: last_nl + 1]
                    offset += len(complete_bytes)
                    for raw_line in complete_bytes.splitlines():
                        line = raw_line.decode("utf-8", errors="replace")
                        ev = parse_linux_auth_log_line(line)
                        if ev:
                            engine.process_event(ev)
        time.sleep(poll_interval)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Modul 2: Host/OS Brute-Force HIDS & HIPS (Mandiri)")
    parser.add_argument("--mode", choices=["ids", "ips"], default="ids", help="ids (deteksi) atau ips (blokir firewall OS)")
    parser.add_argument("--os", choices=["auto", "windows", "linux"], default="auto", help="Target sistem operasi")
    parser.add_argument("--auth-log", default="/var/log/auth.log", help="Path file auth.log untuk mode Linux")
    parser.add_argument("--ban-seconds", type=int, default=300, help="Durasi blokir firewall awal dalam detik")
    parser.add_argument("--whitelist", default="127.0.0.0/8,::1", help="Daftar IP/CIDR whitelist dipisah koma")
    parser.add_argument("--alert-log", default="alerts_host.jsonl", help="Path output alert JSONL")
    parser.add_argument("--keep-bans-on-exit", action="store_true", help="Jangan hapus aturan blokir sementara saat skrip dihentikan")
    args = parser.parse_args(argv)

    if args.ban_seconds <= 0:
        parser.error("--ban-seconds harus lebih besar dari 0.")

    os_choice = platform.system().lower() if args.os == "auto" else args.os
    whitelist = [x.strip() for x in args.whitelist.split(",") if x.strip()]
    try:
        _compile_networks(whitelist)
    except ValueError as exc:
        parser.error(f"Format IP/CIDR pada --whitelist tidak valid: {exc}")

    cfg = HostBruteForceConfig(
        mode=args.mode,
        os_target=os_choice,
        base_ban_seconds=args.ban_seconds,
        whitelist=whitelist,
        alert_log_path=args.alert_log,
    )
    engine = HostIDSIPS(cfg)

    try:
        if os_choice == "windows":
            poll_windows_security_events(engine)
        else:
            tail_linux_auth_log(args.auth_log, engine)
    except PermissionError as exc:
        print(f"[!] Error Hak Akses: {exc}", file=sys.stderr, flush=True)
        return 1
    except KeyboardInterrupt:
        print("\n[*] Menghentikan Host IDS/IPS...", flush=True)
    finally:
        if cfg.mode == "ips" and not args.keep_bans_on_exit:
            cleaned = engine.clear_all_active_bans()
            if cleaned:
                print(f"[*] Membersihkan {len(cleaned)} aturan blokir sementara dari Firewall OS.", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
