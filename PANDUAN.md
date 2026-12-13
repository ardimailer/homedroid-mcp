# Homedroid MCP: panduan pasang

Server ini membuat Claude bisa menjalankan perintah di HP Homedroid lewat custom connector. Siapa pun yang mau masuk harus login dengan password (dan kode 2FA kalau diaktifkan).

## Cara kerjanya

1. Server jalan di Alpine Homedroid dan hanya mendengar di `127.0.0.1:8787`, jadi tidak terbuka langsung ke jaringan.
2. Cloudflare Tunnel meneruskan `https://mcp.domainmu.com` ke `localhost:8787`.
3. Claude memanggil `https://mcp.domainmu.com/mcp`. Karena belum punya token, Claude membuka halaman login di browsermu.
4. Setelah password (dan kode 2FA) benar, Claude dapat token. Token berlaku 1 jam dan diperbarui otomatis, maksimal 30 hari tanpa login ulang.

Tool yang tersedia:

- `run_command`: jalankan perintah shell (ada batas waktu dan batas panjang output)
- `read_file`, `write_file`, `list_dir`: baca, tulis, dan lihat isi folder, hanya di dalam `BASE_DIR`
- `system_status`: uptime, memori, disk

Setiap panggilan tool, login, dan login gagal dicatat di `data/audit.log`.

## Yang perlu disiapkan

- Homedroid dengan Alpine sudah bisa dibuka (`alpine` dari terminal atau SSH port 8022)
- Domain yang dikelola di Cloudflare, untuk alamat tunnel yang tetap. Jangan pakai quick tunnel `trycloudflare.com`, karena alamatnya berubah setiap kali jalan dan login akan rusak.

## Langkah 1: pasang dengan satu perintah

Masuk ke HP lewat SSH (atau terminal Homedroid), lalu ke Alpine:

```sh
ssh -p 8022 <ip-hp>
alpine
```

Tempel perintah ini di terminal Alpine (ganti alamatnya dengan hostname tunnel-mu):

```sh
wget -qO- https://raw.githubusercontent.com/ardimailer/homedroid-mcp/main/install.sh | PUBLIC_URL=https://mcp.domainmu.com sh
```

Installer akan:

1. Memasang Node.js dan npm lewat `apk` kalau belum ada
2. Mengunduh kode ke `~/apps/homedroid-mcp`
3. Memasang dependensi
4. Membuat `.env` dengan password acak dan kunci 2FA (password hanya disimpan sebagai hash)
5. Menjalankan server di `127.0.0.1:8787`

Di akhir, installer menampilkan **password login** dan **kunci 2FA** satu kali saja. Simpan password di pengelola password, dan masukkan kunci 2FA ke Google Authenticator atau Aegis (pilih "masukkan kunci penyiapan").

Kalau `PUBLIC_URL` tidak diisi, installer akan menanyakannya.

Untuk update ke versi terbaru, jalankan perintah yang sama lagi. File `.env` dan folder `data/` tidak disentuh.

## Cara lain: jalankan lewat Homedroid Deployments

Selain `start.sh`, server bisa dijalankan sebagai Deployment di Homedroid, supaya diawasi dan dinyalakan ulang otomatis oleh Homedroid:

- Sumber: From Git, repo `ardimailer/homedroid-mcp`, branch `main`
- Perintah build: `npm ci --omit=dev`
- Perintah start: `node server.js`
- Environment:
  - `ENV_FILE=/root/apps/homedroid-mcp/.env` (pakai `.env` yang dibuat installer)
  - `DATA_DIR=/root/apps/homedroid-mcp/data` (supaya token dan log tidak hilang saat redeploy)

Homedroid Deployments mengisi `HOST=0.0.0.0` ke environment. Server sengaja mengabaikan `HOST` dan memakai `MCP_HOST` (bawaan `127.0.0.1`), jadi tetap hanya bisa dicapai lewat tunnel. Jangan isi `MCP_HOST=0.0.0.0` kecuali kamu memang mau server terbuka di jaringan lokal.

Homedroid juga bisa mengisi `PORT`. Kalau begitu, server memakai port itu, bukan 8787. Cek baris `Homedroid MCP jalan di http://127.0.0.1:...` di log Deployment, dan arahkan Cloudflare Tunnel ke port yang tertulis di sana.

Kalau memakai Deployment, jangan jalankan `start.sh` juga, supaya tidak ada dua server yang berebut port.

## Mengatur ulang (opsional)

Pengaturan ada di `~/apps/homedroid-mcp/.env`. Setelah mengubahnya, jalankan `./stop.sh` lalu `./start.sh` di folder itu.

- Ganti password: `echo -n 'password-baru-yang-panjang' | node server.js hash-password`, lalu salin hasilnya ke `LOGIN_PASSWORD_HASH`.
- Ganti kunci 2FA: `node server.js totp-setup`, lalu salin `TOTP_SECRET` ke `.env`.
- `BASE_DIR` menentukan folder yang boleh disentuh tool file (bawaan: folder home).
- `MCP_HOST` menentukan alamat yang didengar server (bawaan `127.0.0.1`). Variabel `HOST` diabaikan.

Server ikut mati kalau aplikasi Homedroid dimatikan Android. Izinkan Homedroid jalan di latar belakang (setelan baterai, dan di Samsung tambahkan ke "Never sleeping apps"). Setelah HP restart, jalankan `~/apps/homedroid-mcp/start.sh` lagi. Log ada di `~/apps/homedroid-mcp/data/server.log`.

## Langkah 2: sambungkan Cloudflare Tunnel

Di dashboard Homedroid (port 8800), buka bagian Cloudflare Tunnel atau Domains, lalu buat hostname yang mengarah ke port lokal:

- Hostname: `mcp.domainmu.com`
- Service: `http://localhost:8787`

Tes dari laptop atau HP lain:

```sh
curl https://mcp.domainmu.com/health
curl -i -X POST https://mcp.domainmu.com/mcp
```

Yang pertama harus `{"ok":true}`. Yang kedua harus `401 Unauthorized`, tanda kuncinya bekerja.

Jangan pasang Cloudflare Access atau "Bot Fight Mode" di hostname ini, karena server Claude tidak bisa melewatinya. Pengamannya sudah ada di login server ini.

## Langkah 3: tambahkan ke Claude

Di Claude: Settings > Plugins > Add custom connector (atau Settings > Connectors, tergantung tampilan aplikasimu).

- Nama: Homedroid
- URL: `https://mcp.domainmu.com/mcp`
- Client ID dan secret: kosongkan

Klik Connect. Halaman login Homedroid MCP akan terbuka. Pastikan halaman itu menyebut tujuan `claude.ai`, lalu masukkan password dan kode 2FA. Setelah itu tool Homedroid muncul di Claude.

## Keamanan

- `run_command` sama kuatnya dengan akses SSH ke Alpine. Batasan folder `BASE_DIR` hanya berlaku untuk tool file, bukan untuk perintah shell. Kalau cuma butuh baca/tulis file, set `ALLOW_SHELL=false`.
- Server hanya menerima alamat balik (redirect) ke `claude.ai`, `claude.com`, dan `localhost` (untuk Claude Code). Aplikasi lain tidak bisa mendaftar.
- Login gagal 5 kali dalam 15 menit membuat login terkunci 15 menit.
- Token disimpan dalam bentuk hash di `data/tokens.json`, dan semua file di `data/` hanya bisa dibaca pemiliknya.
- Opsional: isi `MCP_IP_ALLOWLIST=160.79.104.0/21` supaya `/mcp` hanya menerima panggilan dari server Claude. Claude Code dari laptopmu lalu perlu IP-nya ditambahkan juga.
- Periksa `data/audit.log` sesekali, terutama baris `login_failed`.

## Mencabut akses

Cabut semua token (misalnya kalau curiga ada yang bocor):

```sh
cd ~/apps/homedroid-mcp
./stop.sh
node server.js revoke-all
./start.sh
```

Setelah itu Claude harus login ulang. Ganti juga password dan `TOTP_SECRET` kalau curiga keduanya bocor.

Mematikan total: `./stop.sh`, lalu hapus hostname di Cloudflare Tunnel, dan hapus connector di Claude.

## Kalau ada masalah

- Claude bilang "Couldn't reach the MCP server": cek `curl https://mcp.domainmu.com/health`, dan pastikan `PUBLIC_URL` di `.env` sama persis dengan alamat tunnel.
- Login berhasil tapi Claude gagal: lihat `data/server.log` dan `data/audit.log`.
- Kode 2FA selalu salah: jam HP harus akurat (aktifkan waktu otomatis).
- Perintah yang butuh input interaktif (misalnya `vi`) akan berhenti karena timeout. Pakai perintah yang langsung selesai.
