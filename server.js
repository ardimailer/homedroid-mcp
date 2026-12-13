#!/usr/bin/env node
// Homedroid MCP: MCP server kecil untuk HP Homedroid (Alpine), dikunci dengan login OAuth.
// Jalankan: node server.js            (server)
//           node server.js hash-password   (buat LOGIN_PASSWORD_HASH dari stdin)
//           node server.js totp-setup      (buat TOTP_SECRET untuk 2FA)
//           node server.js revoke-all      (hapus semua token & client, lalu restart server)

import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import express from 'express';
import { z } from 'zod';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { mcpAuthRouter, getOAuthProtectedResourceMetadataUrl } from '@modelcontextprotocol/sdk/server/auth/router.js';
import { requireBearerAuth } from '@modelcontextprotocol/sdk/server/auth/middleware/bearerAuth.js';
import {
  InvalidGrantError,
  InvalidTokenError,
  InvalidClientMetadataError,
  InvalidTargetError,
} from '@modelcontextprotocol/sdk/server/auth/errors.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

// ---------------------------------------------------------------------------
// Config (.env sederhana, tanpa dependensi tambahan)
// ---------------------------------------------------------------------------
function loadEnvFile(file) {
  if (!fs.existsSync(file)) return;
  for (const raw of fs.readFileSync(file, 'utf8').split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const i = line.indexOf('=');
    if (i < 0) continue;
    const key = line.slice(0, i).trim();
    let val = line.slice(i + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) val = val.slice(1, -1);
    if (process.env[key] === undefined) process.env[key] = val;
  }
}
loadEnvFile(process.env.ENV_FILE || path.join(__dirname, '.env'));

const env = (k, d) => (process.env[k] !== undefined && process.env[k] !== '' ? process.env[k] : d);
const CFG = {
  publicUrl: env('PUBLIC_URL', ''),
  // HOST sengaja diabaikan: Homedroid Deployments mengisi HOST=0.0.0.0. Pakai MCP_HOST kalau perlu.
  host: env('MCP_HOST', '127.0.0.1'),
  port: Number(env('PORT', '8787')),
  baseDir: path.resolve(env('BASE_DIR', os.homedir())),
  allowShell: env('ALLOW_SHELL', 'true') === 'true',
  cmdTimeoutMs: Number(env('CMD_TIMEOUT_SECONDS', '60')) * 1000,
  cmdTimeoutMaxMs: Number(env('CMD_TIMEOUT_MAX_SECONDS', '600')) * 1000,
  maxOutput: Number(env('MAX_OUTPUT_BYTES', '100000')),
  maxReadBytes: Number(env('MAX_READ_BYTES', '200000')),
  accessTtl: Number(env('ACCESS_TOKEN_TTL_SECONDS', '3600')),
  refreshTtl: Number(env('REFRESH_TOKEN_TTL_DAYS', '30')) * 86400,
  dataDir: path.resolve(__dirname, env('DATA_DIR', 'data')),
  passwordHash: env('LOGIN_PASSWORD_HASH', ''),
  password: env('LOGIN_PASSWORD', ''),
  totpSecret: env('TOTP_SECRET', ''),
  allowedRedirects: env(
    'ALLOWED_REDIRECT_URIS',
    'https://claude.ai/api/mcp/auth_callback,https://claude.com/api/mcp/auth_callback'
  ).split(',').map(s => s.trim()).filter(Boolean),
  allowLoopbackRedirect: env('ALLOW_LOOPBACK_REDIRECT', 'true') === 'true',
  ipAllowlist: env('MCP_IP_ALLOWLIST', '').split(',').map(s => s.trim()).filter(Boolean),
  maxLoginFails: Number(env('MAX_LOGIN_FAILS', '5')),
  lockMinutes: Number(env('LOCK_MINUTES', '15')),
};

// ---------------------------------------------------------------------------
// Utilitas
// ---------------------------------------------------------------------------
const sha256 = s => crypto.createHash('sha256').update(s).digest('hex');
const randomToken = (n = 32) => crypto.randomBytes(n).toString('base64url');
const nowSec = () => Math.floor(Date.now() / 1000);

function ensureDataDir() {
  fs.mkdirSync(CFG.dataDir, { recursive: true, mode: 0o700 });
}

function writeJsonSecure(file, obj) {
  const tmp = file + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(obj, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, file);
}

function readJson(file, fallback) {
  try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch { return fallback; }
}

function audit(event) {
  try {
    ensureDataDir();
    const line = JSON.stringify({ t: new Date().toISOString(), ...event }) + '\n';
    fs.appendFileSync(path.join(CFG.dataDir, 'audit.log'), line, { mode: 0o600 });
  } catch (e) {
    console.error('audit log gagal:', e.message);
  }
}

// Password: format "scrypt$<salt hex>$<hash hex>"
function hashPassword(pw) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(pw, salt, 64);
  return `scrypt$${salt.toString('hex')}$${hash.toString('hex')}`;
}
function verifyPassword(pw, stored) {
  const [alg, saltHex, hashHex] = String(stored).split('$');
  if (alg !== 'scrypt' || !saltHex || !hashHex) return false;
  const expected = Buffer.from(hashHex, 'hex');
  const got = crypto.scryptSync(String(pw), Buffer.from(saltHex, 'hex'), expected.length);
  return crypto.timingSafeEqual(expected, got);
}

// TOTP (RFC 6238, SHA1, 6 digit, 30 detik)
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function base32Encode(buf) {
  let bits = 0, value = 0, out = '';
  for (const b of buf) {
    value = (value << 8) | b; bits += 8;
    while (bits >= 5) { out += B32[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}
function base32Decode(str) {
  const s = str.replace(/=+$/, '').replace(/\s/g, '').toUpperCase();
  let bits = 0, value = 0; const out = [];
  for (const c of s) {
    const i = B32.indexOf(c);
    if (i < 0) throw new Error('TOTP_SECRET bukan base32');
    value = (value << 5) | i; bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 255); bits -= 8; }
  }
  return Buffer.from(out);
}
function totpAt(secret, counter) {
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(counter));
  const h = crypto.createHmac('sha1', base32Decode(secret)).update(buf).digest();
  const off = h[h.length - 1] & 15;
  const code = ((h.readUInt32BE(off) & 0x7fffffff) % 1_000_000).toString().padStart(6, '0');
  return code;
}
let lastTotpCounter = -1;
function verifyTotp(secret, code) {
  const c = String(code || '').replace(/\s/g, '');
  if (!/^\d{6}$/.test(c)) return false;
  const counter = Math.floor(Date.now() / 30000);
  for (const d of [-1, 0, 1]) {
    const ctr = counter + d;
    if (ctr <= lastTotpCounter) continue; // cegah kode dipakai ulang
    if (crypto.timingSafeEqual(Buffer.from(totpAt(secret, ctr)), Buffer.from(c))) {
      lastTotpCounter = ctr;
      return true;
    }
  }
  return false;
}

// IPv4 CIDR sederhana untuk MCP_IP_ALLOWLIST
function ipInCidr(ip, cidr) {
  const [range, bitsStr] = cidr.split('/');
  const bits = bitsStr === undefined ? 32 : Number(bitsStr);
  const toInt = a => a.split('.').reduce((acc, o) => (acc << 8) + Number(o), 0) >>> 0;
  if (!/^\d+\.\d+\.\d+\.\d+$/.test(ip) || !/^\d+\.\d+\.\d+\.\d+$/.test(range)) return ip === range;
  const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
  return (toInt(ip) & mask) === (toInt(range) & mask);
}
function clientIp(req) {
  // cloudflared mengirim CF-Connecting-IP. Server hanya bind ke 127.0.0.1,
  // jadi header ini hanya bisa datang dari tunnel di HP sendiri.
  return String(req.headers['cf-connecting-ip'] || req.ip || '').replace(/^::ffff:/, '');
}

function escapeHtml(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

// ---------------------------------------------------------------------------
// Perintah CLI
// ---------------------------------------------------------------------------
const cmd = process.argv[2];
if (cmd === 'hash-password') {
  const input = fs.readFileSync(0, 'utf8').replace(/\r?\n$/, '');
  if (input.length < 12) {
    console.error('Password minimal 12 karakter.');
    process.exit(1);
  }
  console.log(hashPassword(input));
  process.exit(0);
}
if (cmd === 'totp-setup') {
  const secret = base32Encode(crypto.randomBytes(20));
  const label = encodeURIComponent('Homedroid MCP');
  console.log('Tambahkan ke .env:');
  console.log(`TOTP_SECRET=${secret}`);
  console.log('\nMasukkan ke Google Authenticator / Aegis (pilih "masukkan kunci"):');
  console.log(secret);
  console.log('\nAtau pakai URI ini untuk QR:');
  console.log(`otpauth://totp/${label}?secret=${secret}&issuer=${label}&digits=6&period=30`);
  process.exit(0);
}
if (cmd === 'revoke-all') {
  ensureDataDir();
  writeJsonSecure(path.join(CFG.dataDir, 'tokens.json'), { access: {}, refresh: {} });
  writeJsonSecure(path.join(CFG.dataDir, 'clients.json'), {});
  audit({ type: 'revoke_all' });
  console.log('Semua token dan client dihapus. Restart server supaya berlaku.');
  process.exit(0);
}
if (cmd && cmd !== 'serve') {
  console.error(`Perintah tidak dikenal: ${cmd}`);
  process.exit(1);
}

// ---------------------------------------------------------------------------
// Validasi config
// ---------------------------------------------------------------------------
function fail(msg) { console.error('CONFIG ERROR: ' + msg); process.exit(1); }
if (!CFG.publicUrl) fail('PUBLIC_URL belum diisi (contoh: https://hp.domainmu.com)');
let PUBLIC;
try { PUBLIC = new URL(CFG.publicUrl); } catch { fail('PUBLIC_URL tidak valid'); }
if (PUBLIC.protocol !== 'https:' && !['localhost', '127.0.0.1'].includes(PUBLIC.hostname)) fail('PUBLIC_URL harus https');
PUBLIC = new URL(PUBLIC.origin + '/'); // hanya origin
const MCP_URL = new URL('/mcp', PUBLIC);

if (!CFG.passwordHash) {
  if (!CFG.password) fail('Isi LOGIN_PASSWORD_HASH (disarankan) atau LOGIN_PASSWORD');
  if (CFG.password.length < 12) fail('LOGIN_PASSWORD minimal 12 karakter');
  CFG.passwordHash = hashPassword(CFG.password);
  CFG.password = '';
}
if (CFG.totpSecret) { try { base32Decode(CFG.totpSecret); } catch (e) { fail(e.message); } }
if (!['127.0.0.1', 'localhost', '::1'].includes(CFG.host)) {
  console.warn(`PERINGATAN: MCP_HOST=${CFG.host}. Server bisa diakses dari jaringan, bukan hanya lewat tunnel.`);
}
fs.mkdirSync(CFG.baseDir, { recursive: true });
const BASE_REAL = fs.realpathSync(CFG.baseDir);
ensureDataDir();

// ---------------------------------------------------------------------------
// Penyimpanan client & token (file JSON, token disimpan sebagai hash)
// ---------------------------------------------------------------------------
const CLIENTS_FILE = path.join(CFG.dataDir, 'clients.json');
const TOKENS_FILE = path.join(CFG.dataDir, 'tokens.json');
const MAX_CLIENTS = 50;

const clients = readJson(CLIENTS_FILE, {});
const tokens = readJson(TOKENS_FILE, { access: {}, refresh: {} });
const saveClients = () => writeJsonSecure(CLIENTS_FILE, clients);
const saveTokens = () => writeJsonSecure(TOKENS_FILE, tokens);

function pruneTokens() {
  const t = nowSec();
  let changed = false;
  for (const kind of ['access', 'refresh']) {
    for (const [h, v] of Object.entries(tokens[kind])) {
      if (v.expiresAt < t) { delete tokens[kind][h]; changed = true; }
    }
  }
  if (changed) saveTokens();
}
pruneTokens();
setInterval(pruneTokens, 10 * 60 * 1000).unref();

const LOOPBACK = new Set(['localhost', '127.0.0.1', '[::1]']);
function redirectAllowed(uri) {
  if (CFG.allowedRedirects.includes(uri)) return true;
  if (!CFG.allowLoopbackRedirect) return false;
  try {
    const u = new URL(uri);
    return u.protocol === 'http:' && LOOPBACK.has(u.hostname) && u.pathname === '/callback';
  } catch { return false; }
}

const clientsStore = {
  getClient(id) { return clients[id]; },
  registerClient(client) {
    const uris = client.redirect_uris || [];
    if (!uris.length || !uris.every(redirectAllowed)) {
      audit({ type: 'register_rejected', redirect_uris: uris });
      throw new InvalidClientMetadataError('redirect_uri tidak diizinkan oleh server ini');
    }
    const id = crypto.randomUUID();
    const full = { ...client, client_id: id, client_id_issued_at: nowSec() };
    clients[id] = full;
    const ids = Object.keys(clients);
    if (ids.length > MAX_CLIENTS) {
      ids.sort((a, b) => clients[a].client_id_issued_at - clients[b].client_id_issued_at);
      for (const old of ids.slice(0, ids.length - MAX_CLIENTS)) delete clients[old];
    }
    saveClients();
    audit({ type: 'client_registered', client_id: id, client_name: client.client_name, redirect_uris: uris });
    return full;
  },
};

// Permintaan login yang sedang menunggu password & kode yang sudah terbit
const pending = new Map(); // id -> { clientId, params, expires }
const codes = new Map();   // code -> { clientId, codeChallenge, redirectUri, scopes, expires }
setInterval(() => {
  const t = Date.now();
  for (const [k, v] of pending) if (v.expires < t) pending.delete(k);
  for (const [k, v] of codes) if (v.expires < t) codes.delete(k);
}, 60 * 1000).unref();

function checkResource(resource) {
  if (resource && resource.href !== MCP_URL.href && resource.href !== PUBLIC.href) {
    throw new InvalidTargetError(`resource harus ${MCP_URL.href}`);
  }
}

function issueTokens(clientId, scopes) {
  const access = randomToken();
  const refresh = randomToken();
  const t = nowSec();
  tokens.access[sha256(access)] = { clientId, scopes, expiresAt: t + CFG.accessTtl };
  tokens.refresh[sha256(refresh)] = { clientId, scopes, expiresAt: t + CFG.refreshTtl };
  saveTokens();
  return {
    access_token: access,
    token_type: 'bearer',
    expires_in: CFG.accessTtl,
    refresh_token: refresh,
    scope: scopes.join(' ') || undefined,
  };
}

const provider = {
  get clientsStore() { return clientsStore; },

  async authorize(client, params, res) {
    checkResource(params.resource);
    const id = randomToken(24);
    pending.set(id, { clientId: client.client_id, params, expires: Date.now() + 10 * 60 * 1000 });
    res.status(200).type('html').send(loginPage({ id, client, redirectUri: params.redirectUri }));
  },

  async challengeForAuthorizationCode(client, code) {
    const c = codes.get(code);
    if (!c || c.clientId !== client.client_id || c.expires < Date.now()) throw new InvalidGrantError('Kode tidak valid');
    return c.codeChallenge;
  },

  async exchangeAuthorizationCode(client, code, _verifier, redirectUri, resource) {
    const c = codes.get(code);
    codes.delete(code); // sekali pakai
    if (!c || c.clientId !== client.client_id || c.expires < Date.now()) throw new InvalidGrantError('Kode tidak valid');
    if (redirectUri && redirectUri !== c.redirectUri) throw new InvalidGrantError('redirect_uri tidak cocok');
    checkResource(resource);
    audit({ type: 'token_issued', client_id: client.client_id, via: 'authorization_code' });
    return issueTokens(client.client_id, c.scopes);
  },

  async exchangeRefreshToken(client, refreshToken, scopes, resource) {
    const h = sha256(refreshToken);
    const r = tokens.refresh[h];
    if (!r || r.clientId !== client.client_id || r.expiresAt < nowSec()) throw new InvalidGrantError('Refresh token tidak valid');
    checkResource(resource);
    delete tokens.refresh[h]; // rotasi refresh token
    const useScopes = scopes && scopes.length ? scopes.filter(s => r.scopes.includes(s)) : r.scopes;
    return issueTokens(client.client_id, useScopes);
  },

  async verifyAccessToken(token) {
    const a = tokens.access[sha256(token)];
    if (!a || a.expiresAt < nowSec()) throw new InvalidTokenError('Token tidak valid atau kedaluwarsa');
    return { token, clientId: a.clientId, scopes: a.scopes, expiresAt: a.expiresAt, resource: MCP_URL };
  },

  async revokeToken(client, { token }) {
    const h = sha256(token);
    for (const kind of ['access', 'refresh']) {
      if (tokens[kind][h] && tokens[kind][h].clientId === client.client_id) delete tokens[kind][h];
    }
    saveTokens();
    audit({ type: 'token_revoked', client_id: client.client_id });
  },
};

// ---------------------------------------------------------------------------
// Halaman login
// ---------------------------------------------------------------------------
function loginPage({ id, client, redirectUri, error }) {
  let host = '';
  try { host = new URL(redirectUri).host; } catch {}
  const loopback = LOOPBACK.has(host.split(':')[0]);
  return `<!doctype html><html lang="id"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex">
<title>Login Homedroid MCP</title>
<style>
body{font-family:system-ui,sans-serif;background:#f4f4f5;color:#18181b;display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0;padding:16px}
.card{background:#fff;border-radius:12px;padding:24px;max-width:380px;width:100%;box-shadow:0 1px 3px rgba(0,0,0,.1)}
h1{font-size:20px;margin:0 0 8px}p{font-size:14px;line-height:1.5;color:#52525b}
label{display:block;font-size:14px;margin:12px 0 4px}input{width:100%;box-sizing:border-box;padding:10px;border:1px solid #d4d4d8;border-radius:8px;font-size:16px}
button{margin-top:16px;width:100%;padding:12px;border:0;border-radius:8px;background:#18181b;color:#fff;font-size:16px;cursor:pointer}
.err{background:#fef2f2;color:#991b1b;padding:8px 12px;border-radius:8px;font-size:14px}
.warn{background:#fffbeb;color:#92400e;padding:8px 12px;border-radius:8px;font-size:13px}
code{background:#f4f4f5;padding:1px 4px;border-radius:4px}
</style></head><body><div class="card">
<h1>Login Homedroid MCP</h1>
<p>Aplikasi <b>${escapeHtml(client.client_name || 'tanpa nama')}</b> minta akses untuk menjalankan perintah di HP ini.
Setelah login, kamu akan dikirim ke <code>${escapeHtml(host)}</code>.</p>
${loopback ? '<p class="warn">Alamat tujuan adalah komputer lokal (localhost). Lanjutkan hanya kalau kamu sendiri yang sedang menyambungkan Claude Code.</p>' : ''}
${error ? `<p class="err">${escapeHtml(error)}</p>` : ''}
<form method="post" action="/login" autocomplete="off">
<input type="hidden" name="req" value="${escapeHtml(id)}">
<label for="pw">Password</label>
<input id="pw" name="password" type="password" required autofocus>
${CFG.totpSecret ? '<label for="otp">Kode 2FA (6 angka)</label><input id="otp" name="otp" inputmode="numeric" pattern="[0-9 ]*" required>' : ''}
<button type="submit">Izinkan</button>
</form></div></body></html>`;
}

// Pembatas percobaan login (global, karena semua lewat satu tunnel)
const loginFails = []; // timestamps
let lockedUntil = 0;

// ---------------------------------------------------------------------------
// Path helper untuk tool file
// ---------------------------------------------------------------------------
async function resolveSafe(p, { mustExist = true } = {}) {
  const abs = path.resolve(BASE_REAL, p || '.');
  let real;
  try {
    real = await fsp.realpath(abs);
  } catch (e) {
    if (mustExist || e.code !== 'ENOENT') throw new Error(`Tidak ditemukan: ${p}`);
    const parentReal = await fsp.realpath(path.dirname(abs)).catch(() => { throw new Error(`Folder induk tidak ada: ${path.dirname(abs)}`); });
    real = path.join(parentReal, path.basename(abs));
  }
  if (real !== BASE_REAL && !real.startsWith(BASE_REAL + path.sep)) {
    throw new Error(`Di luar folder yang diizinkan (${BASE_REAL})`);
  }
  return real;
}

function runShell(command, cwd, timeoutMs) {
  return new Promise(resolve => {
    const child = spawn('/bin/sh', ['-c', command], { cwd, env: process.env, detached: true });
    let out = Buffer.alloc(0), err = Buffer.alloc(0), truncated = false;
    const cap = (buf, chunk) => {
      if (buf.length >= CFG.maxOutput) { truncated = true; return buf; }
      const room = CFG.maxOutput - buf.length;
      if (chunk.length > room) truncated = true;
      return Buffer.concat([buf, chunk.subarray(0, room)]);
    };
    child.stdout.on('data', d => { out = cap(out, d); });
    child.stderr.on('data', d => { err = cap(err, d); });
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      try { process.kill(-child.pid, 'SIGKILL'); } catch { try { child.kill('SIGKILL'); } catch {} }
    }, timeoutMs);
    child.on('error', e => { clearTimeout(timer); resolve({ code: -1, stdout: '', stderr: e.message, timedOut, truncated }); });
    child.on('close', code => {
      clearTimeout(timer);
      resolve({ code, stdout: out.toString('utf8'), stderr: err.toString('utf8'), timedOut, truncated });
    });
  });
}

const text = s => ({ content: [{ type: 'text', text: s }] });
const errText = s => ({ content: [{ type: 'text', text: s }], isError: true });

// ---------------------------------------------------------------------------
// MCP server & tools
// ---------------------------------------------------------------------------
function buildMcpServer(auth) {
  const server = new McpServer({ name: 'homedroid-mcp', version: '1.0.0' });
  const who = auth?.clientId;

  const wrap = (name, fn, summarize) => async args => {
    const started = Date.now();
    try {
      const res = await fn(args);
      audit({ type: 'tool', tool: name, client_id: who, args: summarize(args), ok: !res.isError, ms: Date.now() - started });
      return res;
    } catch (e) {
      audit({ type: 'tool', tool: name, client_id: who, args: summarize(args), ok: false, error: e.message });
      return errText(`Gagal: ${e.message}`);
    }
  };

  if (CFG.allowShell) {
    server.registerTool('run_command', {
      title: 'Jalankan perintah shell',
      description: `Run a shell command (/bin/sh -c) on the Homedroid phone's Alpine Linux. Default working directory: ${BASE_REAL}. Default timeout ${CFG.cmdTimeoutMs / 1000}s, output capped at ${CFG.maxOutput} bytes. Avoid interactive commands.`,
      inputSchema: {
        command: z.string().min(1).describe('Shell command to run'),
        cwd: z.string().optional().describe(`Working directory, relative to ${BASE_REAL} or absolute inside it`),
        timeout_seconds: z.number().int().positive().optional().describe(`Timeout in seconds (max ${CFG.cmdTimeoutMaxMs / 1000})`),
      },
      annotations: { destructiveHint: true, openWorldHint: true },
    }, wrap('run_command', async ({ command, cwd, timeout_seconds }) => {
      const dir = await resolveSafe(cwd || '.');
      const t = Math.min((timeout_seconds ? timeout_seconds * 1000 : CFG.cmdTimeoutMs), CFG.cmdTimeoutMaxMs);
      const r = await runShell(command, dir, t);
      const parts = [`exit_code: ${r.code}${r.timedOut ? ' (dihentikan karena timeout)' : ''}${r.truncated ? ' (output dipotong)' : ''}`];
      if (r.stdout) parts.push(`--- stdout ---\n${r.stdout}`);
      if (r.stderr) parts.push(`--- stderr ---\n${r.stderr}`);
      const res = text(parts.join('\n'));
      if (r.code !== 0) res.isError = true;
      return res;
    }, a => ({ command: String(a.command).slice(0, 500), cwd: a.cwd, timeout_seconds: a.timeout_seconds })));
  }

  server.registerTool('read_file', {
    title: 'Baca file',
    description: `Read a text file inside ${BASE_REAL}. Returns at most ${CFG.maxReadBytes} bytes.`,
    inputSchema: {
      path: z.string().describe(`File path, relative to ${BASE_REAL} or absolute inside it`),
      offset: z.number().int().min(0).optional().describe('Byte offset to start reading from'),
    },
    annotations: { readOnlyHint: true },
  }, wrap('read_file', async ({ path: p, offset = 0 }) => {
    const real = await resolveSafe(p);
    const st = await fsp.stat(real);
    if (!st.isFile()) return errText('Bukan file biasa');
    const fh = await fsp.open(real, 'r');
    try {
      const len = Math.max(0, Math.min(CFG.maxReadBytes, st.size - offset));
      const buf = Buffer.alloc(len);
      await fh.read(buf, 0, len, offset);
      const more = offset + len < st.size ? `\n\n[dipotong: ${st.size} byte total, baca lagi dengan offset=${offset + len}]` : '';
      return text(buf.toString('utf8') + more);
    } finally { await fh.close(); }
  }, a => ({ path: a.path, offset: a.offset })));

  server.registerTool('write_file', {
    title: 'Tulis file',
    description: `Create or overwrite (or append to) a text file inside ${BASE_REAL}. Parent folders are created if missing.`,
    inputSchema: {
      path: z.string().describe(`File path, relative to ${BASE_REAL} or absolute inside it`),
      content: z.string().describe('Text content'),
      append: z.boolean().optional().describe('Append instead of overwrite'),
    },
    annotations: { destructiveHint: true },
  }, wrap('write_file', async ({ path: p, content, append }) => {
    const abs = path.resolve(BASE_REAL, p);
    if (abs !== BASE_REAL && !abs.startsWith(BASE_REAL + path.sep)) return errText(`Di luar folder yang diizinkan (${BASE_REAL})`);
    // cek folder terdekat yang sudah ada (bisa saja symlink keluar) sebelum membuat folder baru
    let anc = path.dirname(abs);
    while (!fs.existsSync(anc)) anc = path.dirname(anc);
    await resolveSafe(anc);
    await fsp.mkdir(path.dirname(abs), { recursive: true });
    const real = await resolveSafe(p, { mustExist: false });
    if (append) await fsp.appendFile(real, content); else await fsp.writeFile(real, content);
    return text(`OK: ${Buffer.byteLength(content)} byte ${append ? 'ditambahkan ke' : 'ditulis ke'} ${real}`);
  }, a => ({ path: a.path, bytes: Buffer.byteLength(a.content || ''), append: !!a.append })));

  server.registerTool('list_dir', {
    title: 'Lihat isi folder',
    description: `List a directory inside ${BASE_REAL} (name, type, size, modified time).`,
    inputSchema: { path: z.string().optional().describe(`Folder path, default ${BASE_REAL}`) },
    annotations: { readOnlyHint: true },
  }, wrap('list_dir', async ({ path: p }) => {
    const real = await resolveSafe(p || '.');
    const entries = await fsp.readdir(real, { withFileTypes: true });
    const rows = [];
    for (const e of entries.slice(0, 1000)) {
      let size = '', mtime = '';
      try { const st = await fsp.lstat(path.join(real, e.name)); size = st.size; mtime = st.mtime.toISOString(); } catch {}
      const type = e.isDirectory() ? 'dir' : e.isSymbolicLink() ? 'link' : e.isFile() ? 'file' : 'other';
      rows.push(`${type}\t${size}\t${mtime}\t${e.name}`);
    }
    const more = entries.length > 1000 ? `\n[${entries.length - 1000} entri lagi tidak ditampilkan]` : '';
    return text(`${real}\ntype\tsize\tmodified\tname\n${rows.join('\n')}${more}`);
  }, a => ({ path: a.path })));

  server.registerTool('system_status', {
    title: 'Status HP',
    description: 'Show uptime, load, memory and disk usage of the Homedroid phone.',
    inputSchema: {},
    annotations: { readOnlyHint: true },
  }, wrap('system_status', async () => {
    const mb = n => `${Math.round(n / 1048576)} MB`;
    const df = await runShell(`df -h ${JSON.stringify(BASE_REAL)} 2>&1`, BASE_REAL, 10000);
    return text([
      `hostname: ${os.hostname()}`,
      `platform: ${os.platform()} ${os.release()} ${os.arch()}`,
      `uptime: ${Math.round(os.uptime() / 60)} menit`,
      `load: ${os.loadavg().map(n => n.toFixed(2)).join(' ')}`,
      `memori: ${mb(os.totalmem() - os.freemem())} terpakai dari ${mb(os.totalmem())}`,
      `node: ${process.version}, server uptime ${Math.round(process.uptime() / 60)} menit`,
      `base_dir: ${BASE_REAL}`,
      `--- disk ---\n${df.stdout.trim()}`,
    ].join('\n'));
  }, () => ({})));

  return server;
}

// ---------------------------------------------------------------------------
// HTTP app
// ---------------------------------------------------------------------------
const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 'loopback');

app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'");
  next();
});

app.get('/health', (_req, res) => res.json({ ok: true }));

app.use(mcpAuthRouter({
  provider,
  issuerUrl: PUBLIC,
  resourceServerUrl: MCP_URL,
  resourceName: 'Homedroid MCP',
  clientRegistrationOptions: { clientSecretExpirySeconds: 0 },
}));

app.post('/login', express.urlencoded({ extended: false, limit: '8kb' }), (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  const ip = clientIp(req);
  const p = pending.get(String(req.body.req || ''));
  if (!p || p.expires < Date.now()) {
    return res.status(400).type('html').send('<p>Permintaan login kedaluwarsa. Ulangi dari Claude.</p>');
  }
  const client = clients[p.clientId];
  if (!client) return res.status(400).type('html').send('<p>Client tidak dikenal. Ulangi dari Claude.</p>');

  const t = Date.now();
  if (lockedUntil > t) {
    audit({ type: 'login_blocked', ip });
    return res.status(429).type('html').send(loginPage({ id: req.body.req, client, redirectUri: p.params.redirectUri,
      error: `Terlalu banyak percobaan gagal. Coba lagi setelah ${Math.ceil((lockedUntil - t) / 60000)} menit.` }));
  }

  const pwOk = verifyPassword(String(req.body.password || ''), CFG.passwordHash);
  const otpOk = pwOk && (!CFG.totpSecret || verifyTotp(CFG.totpSecret, req.body.otp));
  if (!pwOk || !otpOk) {
    loginFails.push(t);
    while (loginFails.length && loginFails[0] < t - CFG.lockMinutes * 60000) loginFails.shift();
    if (loginFails.length >= CFG.maxLoginFails) { lockedUntil = t + CFG.lockMinutes * 60000; loginFails.length = 0; }
    audit({ type: 'login_failed', ip, client_id: p.clientId, reason: !pwOk ? 'password' : 'otp' });
    return res.status(401).type('html').send(loginPage({ id: req.body.req, client, redirectUri: p.params.redirectUri,
      error: 'Password atau kode 2FA salah.' }));
  }

  pending.delete(req.body.req);
  const code = randomToken();
  codes.set(code, {
    clientId: p.clientId,
    codeChallenge: p.params.codeChallenge,
    redirectUri: p.params.redirectUri,
    scopes: p.params.scopes || [],
    expires: Date.now() + 5 * 60 * 1000,
  });
  audit({ type: 'login_ok', ip, client_id: p.clientId });
  const target = new URL(p.params.redirectUri);
  target.searchParams.set('code', code);
  if (p.params.state !== undefined) target.searchParams.set('state', p.params.state);
  res.redirect(302, target.href);
});

const ipGuard = (req, res, next) => {
  if (!CFG.ipAllowlist.length) return next();
  const ip = clientIp(req);
  if (CFG.ipAllowlist.some(c => ipInCidr(ip, c))) return next();
  audit({ type: 'ip_blocked', ip, path: req.path });
  res.status(403).json({ error: 'forbidden' });
};

const bearer = requireBearerAuth({
  verifier: provider,
  resourceMetadataUrl: getOAuthProtectedResourceMetadataUrl(MCP_URL),
  expectedResource: MCP_URL,
});

app.post('/mcp', ipGuard, bearer, express.json({ limit: '5mb' }), async (req, res) => {
  const server = buildMcpServer(req.auth);
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
  res.on('close', () => { transport.close(); server.close(); });
  try {
    await server.connect(transport);
    await transport.handleRequest(req, res, req.body);
  } catch (e) {
    console.error('MCP error:', e);
    if (!res.headersSent) res.status(500).json({ jsonrpc: '2.0', error: { code: -32603, message: 'Internal error' }, id: null });
  }
});
const methodNotAllowed = (_req, res) =>
  res.status(405).set('Allow', 'POST').json({ jsonrpc: '2.0', error: { code: -32000, message: 'Method not allowed' }, id: null });
app.get('/mcp', ipGuard, bearer, methodNotAllowed);
app.delete('/mcp', ipGuard, bearer, methodNotAllowed);

app.use((_req, res) => res.status(404).json({ error: 'not_found' }));

app.listen(CFG.port, CFG.host, () => {
  console.log(`Homedroid MCP jalan di http://${CFG.host}:${CFG.port}`);
  console.log(`URL connector untuk Claude: ${MCP_URL.href}`);
  console.log(`Folder file: ${BASE_REAL} | shell: ${CFG.allowShell ? 'aktif' : 'mati'} | 2FA: ${CFG.totpSecret ? 'aktif' : 'mati'}`);
  audit({ type: 'server_start', host: CFG.host, port: CFG.port });
  jalankanAutostart();
});

// Jalankan setiap skrip *.sh di AUTOSTART_DIR (default /root/autostart) saat server start,
// misalnya untuk menyalakan bot lain yang ikut mati kalau server ini restart.
function jalankanAutostart() {
  const dir = process.env.AUTOSTART_DIR || '/root/autostart';
  let files = [];
  try { files = fs.readdirSync(dir).filter((f) => f.endsWith('.sh')).sort(); } catch { return; }
  const env = { ...process.env };
  for (const k of ['PORT', 'HOST', 'ENV_FILE', 'DATA_DIR', 'MCP_HOST']) delete env[k];
  for (const f of files) {
    try {
      const child = spawn('setsid', ['/bin/sh', path.join(dir, f)], { detached: true, stdio: 'ignore', env });
      child.on('error', () => {});
      child.unref();
      audit({ type: 'autostart', file: f });
    } catch {}
  }
}
