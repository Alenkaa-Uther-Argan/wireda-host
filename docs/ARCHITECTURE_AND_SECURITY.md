# Arsitektur Internal & Keamanan: Modul Host/OS HIDS & HIPS

Dokumen ini mendokumentasikan mekanisme internal dan perlindungan keamanan di dalam `host_ids_ips.py`.

## 1. Akuisisi Inkremental Windows Security Event Log Tanpa Livelock

Pada server Windows aktif, ratusan `Event ID 4624` dihasilkan setiap menit oleh layanan sistem lokal (`IpAddress = "-"` atau `127.0.0.1`) dan akun komputer Active Directory (`WORKSTATION01$`).
- Fungsi `parse_windows_security_xml_with_cursor()` mencatat `max_record_id` tertinggi dari **seluruh** elemen `<Event>` di dalam batch XML *sebelum* memfilter event lokal, sehingga query `EventRecordID > last_id` berikutnya selalu bergerak maju.
- Jika query mengembalikan hasil kosong, poller memeriksa `EventRecordID` terbaru di sistem. Bila nilainya lebih kecil dari `last_id`, sistem mendeteksi bahwa *Security Event Log* baru saja dihapus (*cleared*), mencetak peringatan kritis ke `stderr`, dan menyetel ulang cursor ke `0`.
- Parser menolak payload XML yang mengandung deklarasi `<!DOCTYPE` atau `<!ENTITY` untuk mencegah serangan *XML Entity Expansion (Billion Laughs)*.

## 2. Anchoring Ketat Regex OpenSSH & Deduplikasi Multi-Baris PAM

1. **Pencegahan Framing IP Pihak Ketiga:**
   OpenSSH mencatat kegagalan login dengan format `Failed password for [invalid user ]<user> from <ip> port <port> ssh2`. Karena `<user>` dapat berisi teks `"admin from 8.8.8.8"`, regex wajib di-*anchor* hingga `from (?P<ip>[0-9a-fA-F:.]+) port \d+(?: ssh\d+)?\s*$` agar hanya mencocokkan alamat IP soket asli yang ditulis oleh daemon `sshd`. Hal serupa diterapkan pada `PAM_FAILURE_RE` untuk mencocokkan atribut `rhost=` paling akhir, bukan isi `ruser=` yang dikendalikan penyerang.
2. **Penanganan Multi-Baris pada Satu Percobaan SSH:**
   Pada konfigurasi standar OpenSSH + PAM Linux, satu percobaan gagal menghasilkan baris `Invalid user` (untuk user tak terdaftar), `pam_unix(sshd:auth): authentication failure`, dan `Failed password`. Modul ini mengabaikan `pam_unix(sshd:auth)` dan memberi bobot ringan (`enumeration_only=True`, bobot `0.25`) pada `Invalid user` agar admin yang salah ketik tidak terblokir prematur, sembari tetap mendeteksi pemindaian akun pada server SSH *pubkey-only* (yang hanya mencatat `Invalid user` tanpa `Failed password`).

## 3. Manajemen Siklus Hidup Aturan Firewall (IPv4 & IPv6)

- Di Windows, blokir diterapkan melalui `netsh advfirewall firewall add rule name=HIPS_BF_BLOCK_<IP> ...`.
- Di Linux, backend otomatis memilih `iptables -w 2` untuk IPv4 dan `ip6tables -w 2` untuk IPv6, serta mengulang penghapusan (`-D`) saat *unban* untuk memastikan tidak ada aturan duplikat yang tertinggal.
- Seluruh pemanggilan `subprocess.run` dieksekusi di luar `self._lock` dengan tangkapan `(OSError, subprocess.SubprocessError)` sehingga *lock contention* pada `xtables` atau keterlambatan `netsh` tidak pernah menghentikan proses HIDS/HIPS.
