# Host / OS Brute-Force HIDS & HIPS (`host_ids_ips.py`)

[![CI](https://github.com/Alenkaa-Uther-Argan/host-os-bruteforce-ids-ips/actions/workflows/ci.yml/badge.svg)](https://github.com/Alenkaa-Uther-Argan/host-os-bruteforce-ids-ips/actions/workflows/ci.yml)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)
![Dependencies: Zero](https://img.shields.io/badge/dependencies-zero%20(stdlib)-brightgreen.svg)
![Platform: Windows | Linux](https://img.shields.io/badge/platform-Windows%20%7C%20Linux-informational.svg)

Sistem **Host Intrusion Detection System (HIDS)** dan **Host Intrusion Prevention System (HIPS)** mandiri berbasis Python (100% *Python Standard Library*, tanpa dependensi eksternal) untuk mendeteksi dan memblokir serangan *brute force* di tingkat Sistem Operasi pada **Windows** (RDP, SMB, Local/Network Auth) dan **Linux** (OpenSSH & PAM).

---

## Daftar Isi
- [Arsitektur & Sumber Telemetri](#arsitektur--sumber-telemetri)
- [Aturan Deteksi (HIDS)](#aturan-deteksi-hids)
- [Keamanan HIPS & Mitigasi Eksploitasi](#keamanan-hips--mitigasi-eksploitasi)
- [Instalasi & Persyaratan](#instalasi--persyaratan)
- [Panduan Penggunaan CLI](#panduan-penggunaan-cli)
- [Format Output Alert (JSONL)](#format-output-alert-jsonl)
- [Pengujian & Simulasi Serangan](#pengujian--simulasi-serangan)

---

## Arsitektur & Sumber Telemetri

```mermaid
flowchart LR
    subgraph OS["Sumber Log Sistem Operasi"]
        W["Windows Security Event Log (4625 & 4624 via wevtutil XML)"]
        L["Linux Auth Log (/var/log/auth.log & /var/log/secure)"]
    end
    W --> P["Parser Anti-Injection & Kanonikalisasi IP"]
    L --> P
    P --> E["Dual-Horizon Host Correlation Engine"]
    E --> A["HIDS: Console + alerts_host.jsonl (0600)"]
    E --> F["HIPS: netsh advfirewall / iptables / ip6tables + Auto-Unban TTL"]
```

### Pemetaan Telemetri Windows & Linux
- **Windows Security Event Log:**
  - `Event ID 4625` (*Failed Logon*): Mengekstrak `IpAddress`, `TargetUserName`, `LogonType` (`10` = RDP Interactive, `3` = SMB / Network / RDP-NLA), dan `SubStatus` (`0xC0000064` = akun tidak terdaftar vs `0xC000006A` = password salah).
  - `Event ID 4624` (*Successful Logon*): Digunakan untuk mendeteksi keberhasilan jebolnya akun (*compromise*) setelah rentetan kegagalan.
- **Linux Authentication Log:**
  - Mendeteksi kegagalan password OpenSSH (`Failed password`), pemindaian user tidak valid (`Invalid user`), keberhasilan login (`Accepted password/publickey`), serta kegagalan autentikasi modul `pam_unix` layanan lain (seperti `vsftpd`, `dovecot`, dll.).

Penjelasan mendalam mengenai desain keamanan internal tersedia di [docs/ARCHITECTURE_AND_SECURITY.md](./docs/ARCHITECTURE_AND_SECURITY.md).

---

## Aturan Deteksi (HIDS)

| Nama Rule | Severity | Skenario Serangan yang Dideteksi | Aksi Rekomendasi / HIPS |
| :--- | :---: | :--- | :--- |
| `HOST_SINGLE_IP_BRUTE_FORCE` | `HIGH` | Serangan gagal login cepat pada RDP/SMB/SSH dari satu IP (dengan bobot ekstra bila mengincar akun *privileged* seperti `Administrator`, `root`, `postgres`, `sa`). | Blokir IP di Firewall OS (`Exponential Backoff`) |
| `HOST_ACCOUNT_ENUMERATION` | `HIGH` | Satu IP mencoba `>= 4` nama akun yang tidak ada di sistem (`0xC0000064` atau `invalid user`). | Blokir IP di Firewall OS (`Exponential Backoff`) |
| `HOST_PASSWORD_SPRAYING` | `HIGH` | Satu IP mencoba masuk ke `>= 5` akun OS berbeda dalam jendela waktu 30 menit. | Blokir IP di Firewall OS (`Exponential Backoff`) |
| `HOST_DISTRIBUTED_BRUTE_FORCE` | `HIGH` | Satu akun OS diserang secara terdistribusi dari `>= 4` IP berbeda. | Peringatan Admin untuk membatasi eksposur port/VPN (tidak mengunci akun OS) |
| `HOST_COMPROMISE_FAIL_THEN_SUCCESS` | `CRITICAL` | Login OS **berhasil** (`Event 4624` atau SSH `Accepted`) dari IP atau pada akun yang baru saja mengalami *brute force*. | Peringatan Kritis Pemeriksaan Sesi Aktif |

---

## Keamanan HIPS & Mitigasi Eksploitasi

- **Kebal terhadap OpenSSH Username Log Injection (Kelas CVE-2013-2178):** Protokol SSH mengizinkan spasi pada nama user. Seluruh regex OpenSSH dan PAM di-*anchor* secara ketat hingga ujung baris (`from <ip> port <port>`), sehingga penyerang yang login dengan username `"admin from 8.8.8.8"` tidak dapat menipu HIPS agar memblokir `8.8.8.8`.
- **Kebal terhadap OS Command Injection:** Tidak pernah menggunakan `shell=True`. Setiap IP divalidasi dan dikanonikalisasi melalui `ipaddress.ip_address()` (serta menolak `%scope_id`) sebelum diteruskan sebagai array argumen ke `netsh`, `iptables`, atau `ip6tables`.
- **Anti-Livelock & Deteksi Tampering Windows Event Log:** Cursor `EventRecordID` selalu dimajukan melewati batch event sistem lokal (`127.0.0.1` / `-`), menolak bom XML `DOCTYPE`/`ENTITY`, serta mendeteksi jika log keamanan Windows dihapus (`EventRecordID` ter-reset).
- **Anti-Triple-Counting Linux PAM:** Mengabaikan duplikasi baris `pam_unix(sshd:auth)` agar pengguna sah yang salah mengetik password SSH dua kali tidak langsung terblokir.
- **Pembersihan Aturan Firewall Saat Berhenti:** Saat daemon dihentikan (`Ctrl+C`), aturan blokir sementara otomatis dibersihkan dari Firewall OS (kecuali flag `--keep-bans-on-exit` diberikan).

---

## Instalasi & Persyaratan

- **Python:** Versi `3.10` atau lebih baru (tanpa pustaka pihak ketiga).
- **Hak Akses:**
  - **Windows:** Jalankan PowerShell / CMD sebagai **Administrator** untuk membaca channel `Security` via `wevtutil` dan mengelola aturan `netsh advfirewall`.
  - **Linux:** Membutuhkan akses baca ke `/var/log/auth.log` (grup `adm`/`systemd-journal`) untuk mode `ids`, dan akses `root` (`CAP_NET_ADMIN`) untuk mode `ips` (`iptables`/`ip6tables`).

---

## Panduan Penggunaan CLI

| Argumen CLI | Default | Deskripsi |
| :--- | :--- | :--- |
| `--mode {ids,ips}` | `ids` | `ids` hanya mendeteksi & mencatat alert; `ips` memblokir IP di Firewall OS. |
| `--os {auto,windows,linux}` | `auto` | Deteksi OS otomatis atau pilih manual target pemantauan. |
| `--auth-log PATH` | `/var/log/auth.log` | Lokasi file log autentikasi pada sistem Linux. |
| `--ban-seconds SEC` | `300` | Durasi blokir awal di Firewall OS dalam detik (*Exponential Backoff*). |
| `--whitelist LIST` | `127.0.0.0/8,::1` | Daftar IP/CIDR admin yang dilindungi agar tidak pernah diblokir. |
| `--alert-log PATH` | `alerts_host.jsonl` | File keluaran log alert JSON Lines (`0600`). |
| `--keep-bans-on-exit` | `False` | Biarkan aturan blokir yang sedang aktif tetap berada di Firewall saat skrip keluar. |

### Contoh Perintah

```powershell
# Windows (jalankan PowerShell sebagai Administrator)
python host_ids_ips.py --mode ids --os windows
python host_ids_ips.py --mode ips --os windows --ban-seconds 600 --whitelist 127.0.0.0/8,::1,192.168.1.50
```

```bash
# Linux (jalankan sebagai root untuk mode IPS)
sudo python3 host_ids_ips.py --mode ips --os linux --auth-log /var/log/auth.log --ban-seconds 600
```

---

## Format Output Alert (JSONL)

```json
{
  "timestamp": 1798723204.0,
  "severity": "HIGH",
  "rule_name": "HOST_SINGLE_IP_BRUTE_FORCE",
  "source_ip": "203.0.113.91",
  "target_user": "administrator",
  "service": "RDP-Interactive",
  "risk_score": 82.0,
  "action_taken": "FIREWALL_BLOCKED_60S",
  "message": "Brute Force RDP-Interactive dari 203.0.113.91 terhadap akun 'administrator' (skor=4.88).",
  "metadata": {
    "fast_score": 4.88,
    "sub_status": "0xc000006a"
  }
}
```

---

## Pengujian & Simulasi Serangan

Simulasi menggunakan *Dry-Run Firewall Recorder* sehingga aman dijalankan tanpa mengubah aturan firewall asli komputer Anda:

```bash
# Menjalankan 11 unit & adversarial security tests
python -m unittest discover -s . -p "test_*.py" -v

# Menjalankan simulasi serangan RDP Windows & SSH Linux
python simulate_host_attack.py
```
