# homedroid-mcp

MCP server kecil untuk HP yang menjalankan [Homedroid](https://github.com/sudiptacmd/homedroid) (Alpine Linux), supaya Claude bisa menjalankan perintah di HP lewat custom connector. Akses dikunci dengan login OAuth (password dan 2FA).

Pasang di terminal Alpine Homedroid:

```sh
wget -qO- https://raw.githubusercontent.com/ardimailer/homedroid-mcp/main/install.sh | PUBLIC_URL=https://mcp.domainmu.com sh
```

Lalu arahkan Cloudflare Tunnel `mcp.domainmu.com` ke `http://localhost:8787`, dan tambahkan `https://mcp.domainmu.com/mcp` sebagai custom connector di Claude.

Panduan lengkap dan catatan keamanan: [PANDUAN.md](PANDUAN.md).

Tool: `run_command`, `read_file`, `write_file`, `list_dir`, `system_status`.

Repo ini hanya berisi kode. Password, kunci 2FA, token, dan log tersimpan di HP (`.env` dan `data/`) dan tidak pernah masuk ke git.
