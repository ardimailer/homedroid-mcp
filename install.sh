#!/bin/sh
# Installer Homedroid MCP. Jalankan di terminal Alpine Homedroid:
#   wget -qO- https://raw.githubusercontent.com/ardimailer/homedroid-mcp/main/install.sh | sh
# Jalankan lagi kapan saja untuk update; .env dan data/ tidak disentuh.
# Opsi lewat variabel: PUBLIC_URL=https://mcp.domainmu.com  BASE_DIR=/root  INSTALL_DIR=~/apps/homedroid-mcp
set -eu

REPO="${HDMCP_REPO:-ardimailer/homedroid-mcp}"
BRANCH="${HDMCP_BRANCH:-main}"
TARBALL_URL="${HDMCP_TARBALL_URL:-https://codeload.github.com/$REPO/tar.gz/refs/heads/$BRANCH}"
INSTALL_DIR="${INSTALL_DIR:-$HOME/apps/homedroid-mcp}"

say() { printf '\n== %s\n' "$*"; }
die() { printf '\nGAGAL: %s\n' "$*" >&2; exit 1; }

ask() { # ask "pertanyaan" -> jawaban (baca dari terminal walau script dipipe)
  ans=""
  { printf '%s ' "$1" > /dev/tty; read -r ans < /dev/tty; } 2>/dev/null || ans=""""
  printf '%s' "$ans"
}

say "1/5 Cek Node.js"
if ! command -v node >/dev/null 2>&1 || ! command -v npm >/dev/null 2>&1; then
  command -v apk >/dev/null 2>&1 || die "Node.js belum ada dan apk tidak ditemukan. Jalankan ini di dalam Alpine (ketik: alpine)."
  apk update && apk add nodejs npm
fi
node -e 'process.exit(Number(process.versions.node.split(".")[0]) >= 18 ? 0 : 1)' || die "Butuh Node.js 18 atau lebih baru (sekarang $(node -v))."
echo "Node $(node -v), npm $(npm -v)"

say "2/5 Unduh kode ke $INSTALL_DIR"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
if command -v curl >/dev/null 2>&1; then
  curl -fsSL "$TARBALL_URL" -o "$TMP/src.tar.gz"
else
  wget -qO "$TMP/src.tar.gz" "$TARBALL_URL"
fi
mkdir -p "$TMP/x" && tar xzf "$TMP/src.tar.gz" -C "$TMP/x"
SRC="$(find "$TMP/x" -maxdepth 2 -name server.js -exec dirname {} \; | head -n1)"
[ -n "$SRC" ] || die "server.js tidak ada di arsip yang diunduh."
mkdir -p "$INSTALL_DIR"
for f in server.js package.json package-lock.json .env.example start.sh stop.sh PANDUAN.md install.sh; do
  [ -f "$SRC/$f" ] && cp "$SRC/$f" "$INSTALL_DIR/$f"
done
chmod +x "$INSTALL_DIR/start.sh" "$INSTALL_DIR/stop.sh" "$INSTALL_DIR/install.sh" 2>/dev/null || true
cd "$INSTALL_DIR"

say "3/5 Pasang dependensi"
npm ci --omit=dev --no-audit --no-fund

FIRST_INSTALL=0
if [ ! -f .env ]; then
  FIRST_INSTALL=1
  say "4/5 Buat .env, password, dan 2FA"
  url="${PUBLIC_URL:-}"
  [ -n "$url" ] || url="$(ask 'Alamat Cloudflare Tunnel (contoh https://mcp.domainmu.com):')"
  case "$url" in https://*) ;; *) die "Alamat harus diawali https:// . Ulangi dengan: PUBLIC_URL=https://... sh install.sh" ;; esac
  url="${url%/}"; url="${url%/mcp}"
  PASSWORD="$(node -e 'const c=require("crypto");const a="ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";let s="";for(const b of c.randomBytes(24))s+=a[b%a.length];console.log(s)')"
  HASH="$(printf '%s' "$PASSWORD" | node server.js hash-password)"
  TOTP_OUT="$(node server.js totp-setup)"
  TOTP_SECRET="$(printf '%s\n' "$TOTP_OUT" | sed -n 's/^TOTP_SECRET=//p')"
  OTPAUTH="$(printf '%s\n' "$TOTP_OUT" | grep '^otpauth://')"
  umask 077
  sed -e "s|^PUBLIC_URL=.*|PUBLIC_URL=$url|" \
      -e "s|^LOGIN_PASSWORD_HASH=.*|LOGIN_PASSWORD_HASH=$HASH|" \
      -e "s|^TOTP_SECRET=.*|TOTP_SECRET=$TOTP_SECRET|" \
      -e "s|^BASE_DIR=.*|BASE_DIR=${BASE_DIR:-$HOME}|" \
      .env.example > .env
  chmod 600 .env
else
  say "4/5 .env sudah ada, dipakai apa adanya"
fi

say "5/5 Jalankan server"
./stop.sh >/dev/null 2>&1 || true
sleep 1
./start.sh
sleep 3
if (command -v curl >/dev/null 2>&1 && curl -fs http://127.0.0.1:8787/health) || wget -qO- http://127.0.0.1:8787/health 2>/dev/null; then
  echo
  echo "Server jalan di 127.0.0.1:8787."
else
  echo "Server belum menjawab. Lihat log: tail -n 50 $INSTALL_DIR/data/server.log"
fi

if [ "$FIRST_INSTALL" = 1 ]; then
  cat <<EOF

=========================================================
 SIMPAN INI SEKARANG. Password tidak akan ditampilkan lagi.

 Password login : $PASSWORD
 Kunci 2FA      : $TOTP_SECRET
   (masukkan ke Google Authenticator / Aegis: "masukkan kunci penyiapan")
 URI 2FA        : $OTPAUTH

 Langkah berikutnya:
 1. Di dashboard Homedroid, Cloudflare Tunnel: arahkan hostname
    ${url#https://} ke http://localhost:8787
 2. Di Claude, tambahkan custom connector dengan URL:
    $url/mcp
 3. Login dengan password dan kode 2FA di atas.
=========================================================
EOF
fi
