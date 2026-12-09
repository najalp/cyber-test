# Cyber Security Recruitment Workspace

Workspace seleksi anggota komunitas Cyber Security berbasis **Flask + SQLite + Docker + WebSocket**.
Peserta dapat mengerjakan kuis pilihan ganda, menyelesaikan 20 tugas praktik Linux melalui
terminal browser, dan panitia dapat memantau serta mengekspor hasil seleksi.

> Status sandbox saat ini ditampilkan pada footer aplikasi (`docker`, `local`, atau `disabled`).
> Jangan menjalankan mode `local` di server produksi.

---

## 1. Fitur

- **Question Bank** — 20 soal (9 Linux Fundamentals + 11 Cyber Security Fundamentals), penilaian di server.
- **20 Tugas CLI** — `pwd`, `whoami`, `hostname`, `uname -a`, `date`, `cal`, `ls`, `ls -la`, `cd ~`,
  `cd /`, `mkdir`, `cd`, `touch`, `echo`/redirection, `cat`, `cp`, `mv`, `head`, `ip addr`, `ping`.
- **Browser Terminal** — PTY interaktif via WebSocket (xterm.js) dengan output real-time.
- **Automatic Scoring** — memeriksa kondisi file/direktori, isi file, dan output perintah;
  status `belum`, `dijalankan`, `lulus`, `gagal`.
- **Candidate Management** — registrasi, login, dashboard progres.
- **Admin Dashboard** — daftar peserta, nilai kuis/praktik/manual, detail, reset terminal, ekspor CSV.
- **Persistensi** — hasil tersimpan di SQLite meskipun browser ditutup atau peserta logout.
- **Keamanan dasar** — password hash, CSRF token, rate limit login, session cookie HttpOnly,
  container non-root, network none, batas CPU/RAM/PID, cap-drop, no-new-privileges.

---

## 2. Struktur Proyek

```
Projects/
├── app.py                  # Aplikasi Flask + route + Socket.IO terminal
├── database.py             # Skema, migrasi, dan seluruh query SQLite
├── terminal_manager.py     # Container Docker, PTY, parsing perintah, penilaian tugas
├── Dockerfile.terminal     # Image sandbox terminal peserta
├── requirements.txt
├── .env.example
├── data/
│   ├── cli_tasks.json      # 20 tugas praktik Linux
│   └── quiz_questions.json # 20 soal pilihan ganda
├── templates/              # Halaman Jinja2
├── static/
│   ├── css/style.css
│   ├── js/quiz.js
│   ├── js/terminal.js
│   └── vendor/             # xterm.js, addon-fit, socket.io client (offline)
├── tests/test_app.py
└── database.db             # Dibuat otomatis saat aplikasi pertama dijalankan
```

---

## 3. Persyaratan Sistem

- Python **3.10+** (diuji pada Python 3.15).
- Docker Engine + akses `docker` oleh user aplikasi (untuk mode sandbox Docker).
- Linux server (Ubuntu/Debian disarankan).
- Port HTTP (default `5000`) dan WebSocket.

---

## 4. Instalasi Python

```bash
cd ~/Projects
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
```

---

## 5. Instalasi Docker (produksi)

```bash
sudo apt update
sudo apt install -y docker.io
sudo systemctl enable --now docker
sudo usermod -aG docker "$USER"
# logout/login agar grup docker aktif
docker info
```

Build image sandbox terminal:

```bash
cd ~/Projects
docker build -t cyber-terminal:latest -f Dockerfile.terminal .
```

Uji image:

```bash
docker run --rm -it --network none --read-only \
  --tmpfs /home/participant:rw,exec,size=32m,uid=1000,gid=1000 \
  --user participant cyber-terminal:latest bash --noprofile --norc -i
# di dalam container:
pwd && whoami && cal && ip addr && ping -c 2 127.0.0.1
```

> `cal` disediakan oleh paket `util-linux-misc` pada Alpine.

---

## 6. Konfigurasi Environment

Salin contoh konfigurasi:

```bash
cp .env.example .env
```

| Variabel | Default | Keterangan |
|---|---|---|
| `SECRET_KEY` | file `.secret_key` | Kunci session; wajib diganti di produksi. |
| `ADMIN_EMAIL` | wajib diisi saat admin awal dibuat | Email admin awal. |
| `ADMIN_PASSWORD` | wajib diisi saat admin awal dibuat | Password admin awal yang kuat. |
| `DATABASE_PATH` | `./database.db` | Lokasi file SQLite. |
| `TERMINAL_IMAGE` | `cyber-terminal:latest` | Nama image sandbox. |
| `SOCKETIO_ASYNC_MODE` | `eventlet` | `eventlet` atau `threading`. |
| `SESSION_COOKIE_SECURE` | `0` | Set `1` bila memakai HTTPS. |
| `TRUST_PROXY` | `0` | Set `1` bila di belakang Nginx agar IP asli terbaca (ProxyFix). |
| `ALLOW_INSECURE_LOCAL_TERMINAL` | `0` | **Hanya pengembangan**; menjalankan shell di host. |

Aplikasi tidak membaca `.env` otomatis. Ekspor variabel sebelum menjalankan, misalnya:

```bash
set -a; source .env; set +a
```

---

## 7. Pembuatan Database

Database dibuat dan dimigrasikan otomatis saat aplikasi pertama kali dijalankan:

```bash
python app.py
```

Atau inisialisasi manual:

```bash
python -c "import database; database.init_db(); print('database siap')"
```

Catatan migrasi:
- Skema lama yang tidak memiliki kolom `password_hash` / `is_admin` akan dibangun ulang otomatis.
- File database lama disalin menjadi `database.db.legacy-<timestamp>.bak`.
- Akun admin awal dibuat jika belum ada admin.

Tidak ada kredensial admin default. Isi `ADMIN_EMAIL` dan `ADMIN_PASSWORD`
di environment sebelum menjalankan aplikasi untuk pertama kali.

---

## 8. Menjalankan Aplikasi

### Pengembangan

```bash
source .venv/bin/activate
python app.py
```

Buka <http://127.0.0.1:5000>.

### Produksi (Ubuntu/Debian)

Jangan memakai `flask run` / `app.run` untuk publik. Gunakan Gunicorn + Eventlet:

```bash
source .venv/bin/activate
gunicorn --worker-class eventlet -w 1 --bind 127.0.0.1:5000 \
  --timeout 120 --access-logfile - app:app
```

> Gunakan **1 worker** karena sesi terminal aktif disimpan di memori proses.
> Untuk skala lebih besar, pindahkan state terminal ke Redis dan gunakan message queue.

### systemd

`/etc/systemd/system/cyber-recruit.service`:

```ini
[Unit]
Description=Cyber Security Recruitment Workspace
After=network.target docker.service

[Service]
User=www-data
Group=docker
WorkingDirectory=/opt/cyber-recruit
EnvironmentFile=/opt/cyber-recruit/.env
ExecStart=/opt/cyber-recruit/.venv/bin/gunicorn \
  --worker-class eventlet -w 1 --bind 127.0.0.1:5000 \
  --timeout 120 app:app
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now cyber-recruit
sudo systemctl status cyber-recruit
```

---

## 9. Nginx, HTTPS, dan Firewall

`/etc/nginx/sites-available/cyber-recruit`:

```nginx
server {
    listen 80;
    server_name seleksi.example.com;

    location / {
        proxy_pass http://127.0.0.1:5000;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;

        # WebSocket
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
    }
}
```

```bash
sudo ln -s /etc/nginx/sites-available/cyber-recruit /etc/nginx/sites-enabled/
sudo nginx -t && sudo systemctl reload nginx
sudo apt install -y certbot python3-certbot-nginx
sudo certbot --nginx -d seleksi.example.com
```

Setelah HTTPS aktif, set `SESSION_COOKIE_SECURE=1` di `.env` dan restart service.

Firewall:

```bash
sudo ufw allow OpenSSH
sudo ufw allow 'Nginx Full'
sudo ufw enable
```

Jangan membuka port Docker/container ke publik.

---

## 10. Membuat Akun Peserta

- Peserta dapat mendaftar sendiri melalui `<domain>/register`.
- Atau buat lewat Python:

```python
import database
database.init_db()
cid, err = database.create_candidate(
    "Nama Peserta", "peserta@example.com", "0812xxxx", "github-user", "PasswordKuat!"
)
print(cid, err)
```

---

## 11. Dashboard Admin dan Hasil Seleksi

- Admin login → otomatis diarahkan ke `/admin`.
- Tabel menampilkan nilai kuis, praktik, jumlah tugas lulus, nilai manual, total, dan persentase.
- Klik **Detail** untuk melihat jawaban kuis, status 20 tugas, dan riwayat 50 perintah terakhir.
- Nilai manual (0–100) disimpan per peserta dan hanya dapat diubah oleh admin terautentikasi.
- **Ekspor CSV** tersedia di `/admin/export.csv`.

### Reset Container

- Dari halaman detail peserta, klik **Reset Terminal Peserta**.
- Atau dari terminal peserta, tombol **Reset Container** akan menghapus container lama dan membuat baru
  (file di dalam sandbox ikut terhapus; nilai yang sudah lulus tetap tersimpan).

---

## 12. Backup dan Restore Database

```bash
# Backup
sqlite3 database.db ".backup 'backup-$(date +%F).db'"

# Alternatif saat SQLite CLI tidak tersedia
python - <<'PY'
import sqlite3
src = sqlite3.connect("database.db")
dst = sqlite3.connect("backup.db")
src.backup(dst)
dst.close(); src.close()
PY

# Restore
sudo systemctl stop cyber-recruit
cp backup.db database.db
sudo systemctl start cyber-recruit
```

Backup juga file `.env` dan image Docker (`docker save cyber-terminal:latest -o terminal-image.tar`).

---

## 13. Pengujian

```bash
source .venv/bin/activate
python -m py_compile app.py database.py terminal_manager.py
python -m unittest discover -s tests -v
```

Test mencakup registrasi, login peserta/admin, penilaian kuis, validasi, CSRF, dashboard admin,
nilai manual, ekspor CSV, alur WebSocket terminal, dan 20 tugas CLI (mode lokal).

Uji Docker (wajib dicoba pada server yang memiliki Docker):

```bash
docker build -t cyber-terminal:latest -f Dockerfile.terminal .
# login sebagai peserta, buka /terminal, selesaikan 20 tugas
```

---

## 14. Troubleshooting

| Gejala | Penyebab / Solusi |
|---|---|
| Footer menampilkan `Sandbox: disabled` | Docker tidak terdeteksi. Jalankan `docker info`; pastikan user ada di grup `docker`; restart service. |
| `permission denied /var/run/docker.sock` | `sudo usermod -aG docker $USER`, lalu logout/login. |
| Terminal menampilkan `Sesi terminal tidak aktif` | Container berhenti. Klik **Reset Container**. |
| `cal: not found` di image lama | Rebuild image; paket `util-linux-misc` sudah ditambahkan. |
| WebSocket gagal di belakang Nginx | Pastikan header `Upgrade`/`Connection` dan `proxy_read_timeout` diset. |
| Nilai tugas tidak bertambah | Jalankan perintah dengan benar, lalu klik **Cek Tugas**. Periksa output dan direktori kerja. |
| Database terkunci | Pastikan hanya satu proses penulis; SQLite memakai WAL + busy timeout 5 detik. |
| Lupa password admin | Set `ADMIN_EMAIL`/`ADMIN_PASSWORD` baru dan hapus baris admin lama, atau reset hash lewat Python. |

---

## 15. Risiko Keamanan yang Masih Ada

1. **User aplikasi yang dapat mengakses Docker daemon setara root.** Batasi user service dan socket Docker.
2. **Sandbox Docker bukan jaminan mutlak.** Kernel host, Docker daemon, dan konfigurasi image tetap
   menjadi permukaan serangan. Isolasi terbaik memakai VM/ microVM atau platform sandbox khusus.
3. **`--cap-add NET_RAW`** diperlukan agar `ping` berfungsi. Kemampuan ini masih dapat dipakai untuk
   aktivitas jaringan lokal di dalam container (tanpa akses internet karena `--network none`).
4. **State sesi terminal disimpan di memori proses.** Restart Gunicorn akan memutus sesi; gunakan
   satu worker atau state store eksternal untuk skala besar.
5. **Rate limit login disimpan di memori** dan akan reset saat proses restart.
6. **Mode lokal tidak aman.** `ALLOW_INSECURE_LOCAL_TERMINAL=1` menjalankan shell di host dan hanya
   boleh untuk pengembangan.
7. **Belum ada audit log admin terpisah.** Perubahan nilai manual mencatat `graded_by` dan waktu,
   tetapi aktivitas admin lain belum diaudit.
8. **CSRF token disimpan di session cookie** (bertanda tangan), bukan di server-side store.
9. **Docker tidak tersedia pada lingkungan pengujian ini**, sehingga pengujian container nyata
   (build, isolasi antar-peserta, reset container) belum dilakukan. Lihat `IMPLEMENTATION_REPORT.md`.

---

## 16. Lokasi Data

| Data | Lokasi |
|---|---|
| Database SQLite | `./database.db` (atau `DATABASE_PATH`) |
| Backup database lama | `database.db.legacy-<timestamp>.bak` |
| Secret key otomatis | `./.secret_key` |
| File tugas & soal | `./data/cli_tasks.json`, `./data/quiz_questions.json` |
| Log container | `docker logs cyber_term_<candidate_id>` |

---

## 17. Perintah Ringkas Server

```bash
cd ~/Projects
source .venv/bin/activate
set -a; source .env; set +a
docker build -t cyber-terminal:latest -f Dockerfile.terminal .
gunicorn --worker-class eventlet -w 1 --bind 127.0.0.1:5000 --timeout 120 app:app
```
