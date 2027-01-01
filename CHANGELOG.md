# Changelog — Host / OS Brute-Force HIDS & HIPS

## [2.0.0] - 2027-01-01
### Security
- Meng-*anchor* seluruh regex OpenSSH dan PAM ke ujung baris log untuk menutup celah injeksi username `from <victim_ip>` (kelas CVE-2013-2178) serta manipulasi field `ruser=`.
- Menambahkan penolakan `<!DOCTYPE` / `<!ENTITY` pada parser XML Windows, kanonikalisasi IPv4/IPv6 (menolak `%scope_id` & konversi `::ffff:`), sanitasi karakter kontrol terminal, dan izin file alert `0600` anti-symlink.

### Fixed
- Memperbaiki potensi *cursor livelock* `EventRecordID` pada poller Windows saat menerima >100 event lokal berturut-turut, serta menambahkan deteksi *Security Event Log Cleared* dan dukungan prolog `<?xml ...?>`.
- Mengeliminasi penghitungan ganda/tiga kali lipat pada kombinasi log `Invalid user` + `pam_unix(sshd:auth)` + `Failed password` di Linux.
- Menambahkan dukungan `ip6tables` untuk pemblokiran penyerang IPv6 di Linux, penanganan `subprocess.TimeoutExpired`, *alert cooldown*, dan pembersihan aturan blokir sementara saat daemon dimatikan.

## [1.0.0] - 2026-12-31
### Added
- Rilis awal HIDS & HIPS mandiri untuk Windows Security Event Log (`4625`/`4624`) dan Linux `auth.log` dengan integrasi Firewall OS.
