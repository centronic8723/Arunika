// Arunika: Legenda Lembah Naga
// Server game: file statis, akun + simpan progres, dan dunia bersama (pemain, monster, bos, kebun, waktu).
const express = require('express');
const http = require('http');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const { WebSocketServer } = require('ws');
let Pool = null;
try { Pool = require('pg').Pool; } catch (e) { /* pg opsional */ }

/* ---------------- penyimpanan akun ---------------- */
const DB_URL = process.env.DATABASE_URL || '';
const DATA_FILE = path.join(__dirname, 'data.json');
const SECRET = process.env.SESSION_SECRET || crypto.createHash('sha256').update('arunika|' + (DB_URL || __dirname)).digest('hex');
let pool = null;
let mem = { users: {} };
let memDirty = false;

async function initStore() {
  if (DB_URL && Pool) {
    const local = /localhost|127\.0\.0\.1|railway\.internal/.test(DB_URL);
    pool = new Pool({ connectionString: DB_URL, ssl: local ? false : { rejectUnauthorized: false }, max: 5 });
    await pool.query('CREATE TABLE IF NOT EXISTS arunika_users (name TEXT PRIMARY KEY, display TEXT NOT NULL, pass TEXT NOT NULL, save JSONB, updated TIMESTAMPTZ DEFAULT now())');
    await pool.query('CREATE TABLE IF NOT EXISTS arunika_race (name TEXT PRIMARY KEY, ms INTEGER NOT NULL)');
    console.log('Akun disimpan di Postgres');
  } else {
    try { mem = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8')); } catch (e) { mem = { users: {} }; }
    console.log('PERINGATAN: DATABASE_URL belum diisi. Akun disimpan di file sementara dan bisa hilang saat deploy ulang.');
    setInterval(() => { if (memDirty) { memDirty = false; fs.writeFile(DATA_FILE, JSON.stringify(mem), () => {}); } }, 5000);
  }
}
async function getUser(key) {
  if (pool) { const r = await pool.query('SELECT name, display, pass, save FROM arunika_users WHERE name=$1', [key]); return r.rows[0] || null; }
  return mem.users[key] || null;
}
async function createUser(key, display, pass) {
  if (pool) { await pool.query('INSERT INTO arunika_users (name, display, pass) VALUES ($1,$2,$3)', [key, display, pass]); return; }
  mem.users[key] = { name: key, display, pass, save: null }; memDirty = true;
}
async function setSave(key, save) {
  if (pool) { await pool.query('UPDATE arunika_users SET save=$2, updated=now() WHERE name=$1', [key, JSON.stringify(save)]); return; }
  if (mem.users[key]) { mem.users[key].save = save; memDirty = true; }
}
async function raceTop() {
  if (pool) { const r = await pool.query('SELECT name, ms FROM arunika_race ORDER BY ms ASC LIMIT 10'); return r.rows; }
  return Object.entries(mem.race || {}).map(([name, ms]) => ({ name, ms })).sort((a, b) => a.ms - b.ms).slice(0, 10);
}
async function raceSet(name, ms) {
  if (pool) { await pool.query('INSERT INTO arunika_race (name, ms) VALUES ($1,$2) ON CONFLICT (name) DO UPDATE SET ms = LEAST(arunika_race.ms, EXCLUDED.ms)', [name, ms]); return; }
  mem.race = mem.race || {}; if (!mem.race[name] || ms < mem.race[name]) { mem.race[name] = ms; memDirty = true; }
}
function hashPass(pw) { const salt = crypto.randomBytes(16).toString('hex'); return salt + ':' + crypto.scryptSync(pw, salt, 32).toString('hex'); }
function checkPass(pw, stored) {
  const [salt, hash] = String(stored).split(':'); if (!salt || !hash) return false;
  const a = Buffer.from(hash, 'hex'), b = crypto.scryptSync(pw, salt, 32);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
function makeToken(key) {
  const body = Buffer.from(key).toString('base64url') + '.' + (Date.now() + 30 * 864e5);
  return body + '.' + crypto.createHmac('sha256', SECRET).update(body).digest('base64url');
}
function readToken(tok) {
  const p = String(tok || '').split('.'); if (p.length !== 3) return null;
  const sig = crypto.createHmac('sha256', SECRET).update(p[0] + '.' + p[1]).digest('base64url');
  const a = Buffer.from(sig), b = Buffer.from(p[2]);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  if (!(Number(p[1]) > Date.now())) return null;
  try { return Buffer.from(p[0], 'base64url').toString(); } catch (e) { return null; }
}

/* ---------------- http ---------------- */
const app = express();
app.set('trust proxy', true);
app.use(express.json({ limit: '32kb' }));
app.use(express.static(path.join(__dirname, 'public'), { maxAge: 0 }));
app.get('/health', (req, res) => res.send('ok'));
app.get('/api/ping', (req, res) => res.json({ ok: true, accounts: true, permanent: !!pool }));

const tries = new Map();
setInterval(() => tries.clear(), 60000);
function limited(req, res) {
  const n = (tries.get(req.ip) || 0) + 1; tries.set(req.ip, n);
  if (n > 12) { res.status(429).json({ error: 'Terlalu banyak percobaan. Tunggu 1 menit.' }); return true; }
  return false;
}
const wrap = (fn) => (req, res) => fn(req, res).catch((e) => { console.error(e); res.status(500).json({ error: 'Server bermasalah, coba lagi.' }); });

app.post('/api/register', wrap(async (req, res) => {
  if (limited(req, res)) return;
  const display = String((req.body && req.body.name) || '').trim(), pass = String((req.body && req.body.pass) || '');
  if (!/^[A-Za-z0-9_]{3,14}$/.test(display)) return res.status(400).json({ error: 'Nama 3-14 karakter: huruf, angka, atau garis bawah.' });
  if (pass.length < 4 || pass.length > 40) return res.status(400).json({ error: 'Kata sandi minimal 4 karakter.' });
  const key = display.toLowerCase();
  if (await getUser(key)) return res.status(409).json({ error: 'Nama sudah dipakai. Pilih nama lain atau tekan Masuk.' });
  await createUser(key, display, hashPass(pass));
  res.json({ token: makeToken(key), name: display });
}));
app.post('/api/login', wrap(async (req, res) => {
  if (limited(req, res)) return;
  const key = String((req.body && req.body.name) || '').trim().toLowerCase(), pass = String((req.body && req.body.pass) || '');
  const u = await getUser(key);
  if (!u || !checkPass(pass, u.pass)) return res.status(401).json({ error: 'Nama atau kata sandi salah.' });
  res.json({ token: makeToken(key), name: u.display, save: u.save || null });
}));
app.post('/api/load', wrap(async (req, res) => {
  const key = readToken(req.body && req.body.token);
  const u = key && await getUser(key);
  if (!u) return res.status(401).json({ error: 'Sesi habis, masuk lagi.' });
  res.json({ name: u.display, save: u.save || null });
}));
app.post('/api/save', wrap(async (req, res) => {
  const key = readToken(req.body && req.body.token);
  if (!key) return res.status(401).json({ error: 'Sesi habis, masuk lagi.' });
  const save = req.body.save;
  if (!save || typeof save !== 'object' || Array.isArray(save) || JSON.stringify(save).length > 16000) return res.status(400).json({ error: 'Data simpanan tidak valid.' });
  await setSave(key, save);
  res.json({ ok: true });
}));

app.get('/api/race', wrap(async (req, res) => res.json({ top: await raceTop() })));

/* ---------------- dunia bersama ---------------- */
const LAKE = { x: -58, z: -34 };
const lakeR = (a) => 21 + 3 * Math.sin(3 * a + .5) + 1.6 * Math.sin(5 * a + 1.3);
const lakeD = (x, z) => Math.hypot(x - LAKE.x, z - LAKE.z) - lakeR(Math.atan2(z - LAKE.z, x - LAKE.x));
const coast = (x) => { x = Math.max(-140, Math.min(140, x)); return 96 + 5 * Math.sin(x * .05 + 2) + 2 * Math.sin(x * .21); };
const walkable = (x, z) => Math.abs(x) <= 116 && z >= -116 && lakeD(x, z) >= .8 && z <= coast(x) - 1;
// peta tabrakan (pohon, rumah, lampu, dll.), sama dengan yang dipakai game di browser
const COLS = {"c":[-23,-1,1.5,-29.3,-7.66,0.48,-27.72,0.33,0.5,-18.65,-6.88,0.25,-46.6,16.28,0.66,-44.43,31.57,0.56,-1.5,15.5,1.6,-6.31,9.12,0.65,-2.33,9.1,0.58,-5.58,30.07,0.61,8.21,9.48,0.7,12.62,9.98,0.53,12.02,21.89,0.53,2.88,-19.5,0.25,-91.2,18.34,0.56,-80,22.5,1.6,-76.42,15.4,0.66,-74.2,29.76,0.5,-86.86,1.8,0.25,-77.55,4.72,0.25,-28.72,-82.15,0.53,-19.99,-87.21,0.67,-14.73,-83.6,0.47,-9.22,-69.79,0.6,-112.51,-66.44,0.57,-105.77,-69.05,0.56,-99.16,-61.32,0.25,-97.54,-49.89,0.25,-99.23,-53.29,0.64,-103.02,-51.34,0.68,-69.98,-93.06,0.6,-56,-89.5,1.6,-57.2,-94.79,0.63,-50.48,-82.48,0.66,23.69,-55.99,0.53,21.75,-40.03,0.69,17.55,-43.63,0.67,11.06,-84.42,0.49,-14.63,-3.38,0.55,-85.2,-92.04,0.9,-90.74,-84.74,0.9,-107.83,-86.89,0.9,-111.38,-95.34,0.9,-115.64,-102.85,0.51,-108.68,-104.1,0.9,-111.97,-110.57,0.67,-100.97,-109.07,0.9,-91.88,-107.92,0.9,-85.65,-101.2,0.9,60,-30,3.4,57,-37,0.2,40,-66,6.5,41.47,-79.51,0.59,109.01,-24.25,0.48,36,-41.5,1.6,97.19,-59.67,0.63,46,-103.5,1.6,55.3,5.64,0.25,56,-50,0.2,58,-63,0.2,58.89,-59.72,0.25,56.32,-62.3,0.25,57.5,-50,0.2,67.5,-37,0.2,79.2,-47.32,0.47,70,-64,0.2,68.5,-50,0.2,80,-62,0.2,77.07,-51.53,0.56,58,-76,0.2,59.9,-73.33,0.25,46,-52,0.2,50.2,-22.3,0.25,65.2,-22.75,0.25,-72,57.19,0.62,-93.63,76.74,0.65,-90.52,88.29,0.66,-54.53,72.41,0.25,-55.88,78.46,0.57,-38.6,52.4,0.2,-33.4,52.4,0.2,-38.6,57.6,0.2,-33.4,57.6,0.2,-20.6,73.4,0.2,-20.6,78.6,0.2,-24.36,72.55,0.56,-15.4,73.4,0.2,-15.4,78.6,0.2,5.4,51.4,0.2,5.4,56.6,0.2,10.6,51.4,0.2,14.52,56.01,0.6,10.6,56.6,0.2,41.4,51.4,0.2,46.6,51.4,0.2,41.4,56.6,0.2,46.6,56.6,0.2,40.42,61.71,0.25,71.4,51.4,0.2,69.08,49.06,0.45,71.4,56.6,0.2,76.6,51.4,0.2,76.6,56.6,0.2,1.4,75.4,0.2,6.6,75.4,0.2,1.4,80.6,0.2,6.6,80.6,0.2,41.4,75.4,0.2,46.6,75.4,0.2,41.4,80.6,0.2,46.6,80.6,0.2,46.53,85.65,0.47,73.4,75.4,0.2,78.6,75.4,0.2,73.4,80.6,0.2,78.6,80.6,0.2,78.44,83.83,0.52,-68.6,77.4,0.2,-69.69,72.62,0.25,-68.6,82.6,0.2,-69.34,85.53,0.59,-63.4,77.4,0.2,-63.4,82.6,0.2,-62.79,86.08,0.53,-13.82,66.76,0.25,-8.96,70.71,0.53,34,74,0.6,35.4,74.6,0.48,34.6,74.2,0.42,33.08,74.04,0.59,58,72,0.55,59.2,72.6,0.55,60.41,74.07,0.45,-28,72,0.55,-27.14,68.4,0.25,-31.8,70.21,0.52,-30,82,4.2,-49.45,57.43,0.53,54.44,58.12,0.25,-2.75,-4.88,0.25,10.66,-9.15,0.25,27.03,-6.87,0.25,33.99,-22.15,0.25,-9.67,23.96,0.25,-5.47,37.65,0.25,-9.86,54.53,0.25,-14.81,49.55,0.56,-36.21,5.56,0.25,-36.6,0.98,0.51,-50.43,12.44,0.25,-62.87,9.88,0.25,-102.36,-5.22,0.25,-105.17,-20.08,0.25,-95.78,-33.89,0.25,-82.56,-56.77,0.25,-75.26,-70.55,0.25,-60.38,-64.49,0.25,-44.83,-69.13,0.25,-31.17,-60.69,0.25,-22.97,-46.92,0.25,-19.76,-31.39,0.25,-18.27,-26.78,0.67,68.25,-89.14,0.25,74.67,-26.22,0.25,57.76,-7.37,0.25,62.19,20.2,0.25,63.6,34.18,0.25,56.67,49.9,0.25,-99.48,61.55,0.25,-85.46,62.45,0.25,-40,70.33,0.25,-0.89,67.09,0.25,0.28,71.09,0.48,27.71,72.64,0.25,28.54,77.38,0.51,69.48,66.91,0.25,25.2,85.79,0.25,5.83,-34.35,0.25,4.49,-37.84,0.61,-102.61,-78.07,0.25,76.76,19.3,0.61,79.12,23.57,0.6,-82.82,-109.5,0.7,8.29,-109.82,0.47,3.52,-106.67,0.71,101.66,21.81,0.72,103.93,18.36,0.61,-86.62,-46.13,0.6,-19.27,-94.09,0.51,73.01,-86.17,0.61,115.63,-100.17,0.66,19.12,-75.74,0.47,19.74,-80.22,0.51,107.59,9.96,0.57,110.05,16.24,0.71,-86.25,-35.32,0.69,-82.31,-39.2,0.58,39.34,-50.08,0.58,-8.01,-36.63,0.7,-12.95,-34.71,0.47,43.65,-85.69,0.54,-88.48,-114.62,0.59,-92.71,-115.42,0.6,-87.44,-21.81,0.71,-95.05,-21.64,0.55,-83.27,-18.7,0.69,-21.71,-109.78,0.65,-15.99,-112.4,0.55,110.44,37.92,0.48,-7.43,-55.29,0.5,-88.18,-29.76,0.63,4.12,-71.69,0.67,0.24,-77.57,0.66,-31.8,-115.04,0.59,-25.31,-113.57,0.7,-70.63,-101.51,0.54,-66.47,-103.38,0.57,-28.14,33.26,0.73,-32.43,37.96,0.53,-29.61,15.05,0.6,21.16,39.81,0.71,-73.22,-82.79,0.62,97.96,26.57,0.57,101.62,28.33,0.52,107.19,26.62,0.6,-8.71,-99.75,0.52,-5.18,-11.97,0.68,-1.98,-8.95,0.61,95.48,10.58,0.47,94.74,16.04,0.69,5.68,-100.48,0.58,-38.32,-9.07,0.53,-32.94,-8.78,0.67,-34.19,-14.67,0.55,-0.22,-115.27,0.65,32.86,27.45,0.54,39.93,28.13,0.56,-24.53,29.58,0.74,-20.58,24.61,0.56,-19.6,32.6,0.68,-37.68,-107.98,0.62,-107.55,40.08,0.64,-39.77,-51.1,0.55,-58.04,-5.81,0.55,-63.62,-7.4,0.63,-89.73,-13.58,0.6,14.86,-22.2,0.72,-106.54,-13.85,0.55,28.94,-23.94,0.58,-31.07,-108.59,0.54,-35.41,-45.52,0.7,-109.24,-74,0.67,-46.45,-97.26,0.48,-40.82,-100.31,0.62,110.7,-72.64,0.52,104.76,-76.19,0.61,70.29,-2.75,0.47,-3.26,-98.04,0.54,-74.24,45.78,0.66,-79.76,43.4,0.66,2.27,-55.32,0.64,20.55,14.56,0.68,22.92,-88.33,0.51,-10.52,-115.71,0.59,94.47,-0.68,0.68,-11.45,-41.93,0.56,24.72,-81.67,0.53,-64.05,-110.15,0.55,-68.88,-108.7,0.52,-59.56,-108.06,0.66,-79,-76.92,0.51,-9.84,-60.36,0.69,24.78,11.89,0.68,-62.24,23.34,0.68,-56.86,26.71,0.71,115.39,-42.68,0.49,66.11,27.92,0.51,-1.2,-41.49,0.72,-6.86,-44.45,0.69,102.54,34.41,0.55,-38.75,33.39,0.69,-108.77,22.72,0.7,-108.47,16.4,0.63,-104.94,-113.75,0.71,28.29,-108.84,0.57,27.09,-101.21,0.58,-64.77,-76.6,0.49,-69.84,-75.48,0.73,50.84,-102.4,0.53,42.67,21.3,0.54,-115.72,-84.6,0.66,18.13,-108.88,0.57,20.84,-103.92,0.65,20.02,-19.32,0.51,21.51,-70.63,0.67,15.6,-66.7,0.48,-96.8,32.61,0.69,-103.22,30.1,0.6,-99.7,36.7,0.47,-8.9,-109.39,0.57,-15.29,-106.22,0.48,54.21,-89.61,0.73,52.35,-94.7,0.72,84.52,19.87,0.54,69.02,-103.76,0.63,80.73,30.58,0.65,-78.94,-90.48,0.67,-65.03,41.2,0.73,-114.3,16.98,0.53,-112.79,21.78,0.53,72.96,3.04,0.59,78.2,8.48,0.59,-115.98,-69.95,0.67,-19.86,-13.67,0.65,-75.69,37.96,0.63,-112.3,-40.96,0.48,-113.31,-47.27,0.72,-108.23,-46.07,0.6,-53.11,-115.67,0.48,-92.06,38.29,0.49,-100.61,7.49,0.59,53.34,36.82,0.64,-43.83,-77.76,0.5,19.54,-29.84,0.63,-57.12,-99.68,0.48,-113.66,-25.16,0.52,-109.43,-28.47,0.53,-25.6,21.22,0.52,37.88,16.92,0.65,12.61,-70.39,0.65,6.94,3.41,0.52,44.32,31.78,0.54,115.17,-11.71,0.5,112.8,-14.87,0.57,35.5,-7.83,0.57,86.14,36.25,0.52,-26.47,-101.16,0.59,-28.34,-95.89,0.69,-56.69,-113.4,0.49,108.87,-110.4,0.7,105.59,-70.27,0.54,-65.77,16.91,0.62,-5.86,-76.22,0.67,14.02,-28.03,0.68,27.29,3.48,0.65,-93.58,-78.14,0.63,-91.44,-72.32,0.56,-43.15,-82.35,0.49,-40.91,-86.27,0.54,99.59,9.96,0.63,74.34,-9.73,0.53,77.22,14.96,0.69,-110.54,11.23,0.54,-44.13,-14.5,0.6,-52.92,19.35,0.55,54.13,-37.02,0.57,-75.17,-99.88,0.51,-68.64,-2.51,0.48,72.41,-115.1,0.64,31.41,42.31,0.59,-89.75,-66.52,0.65,-113.05,-16.38,0.58,54.16,-80.54,0.73,-114.95,33.34,0.5,-114.4,27.13,0.5,-84.87,42.34,0.71,68.88,3.89,0.54,3.91,-61.36,0.62,99.59,-83.48,0.57,43.99,8.55,0.48,11.57,36.16,0.56,-6.76,-66.88,0.74,114.87,-82.96,0.61,98.92,-105.98,0.64,-50.38,-108.35,0.56,-115.42,-36.65,0.67,-84.91,-79.71,0.58,-9.39,-8.89,0.6,27.02,20.79,0.67,70.91,21.38,0.51,-58.91,36.38,0.48,76.55,-93.75,0.64,-20.27,-56.25,0.48,9.31,-113.57,0.6,-75.18,-56.77,0.51,76.72,35.59,0.73,71.82,33.3,0.56,-70.51,25.79,0.51,-2.75,-105.1,0.52,-115.91,-62.84,0.57,92.79,25.84,0.72,89.79,78.6,0.63,97.67,92.71,0.59,-104.54,82.27,0.52,-17.19,83.83,0.63,-21.44,50.23,0.65,74.64,44.31,0.55,-105.26,74.97,0.52,-112.11,76.64,0.61,-113.32,64.43,0.61,-118.71,57.62,0.58,-119.9,72.63,0.75,-118.52,66.33,0.77,-118.68,73.08,0.72,109.26,55.55,0.57,110.06,49.79,0.67,110.62,61.6,0.58,-44.15,48.3,0.66,-9.71,93.01,0.59,54.81,75.48,0.52,111.37,89.3,0.49,108.43,93.87,0.45,113.32,75.35,0.54,119.48,74.12,0.63,-86.3,52.45,0.6,-51.4,46.52,0.67,-110.68,55.76,0.56,11.34,91.7,0.63,59.67,81.64,0.5,-16.77,92.26,0.55,-22.63,90.71,0.56,-103.19,50.38,0.51,32.78,85.67,0.6,-50.29,90.31,0.48,54.21,45.03,0.58,66.09,84.42,0.53,113.41,81.3,0.55,-88.71,58.26,0.65,101.44,56.16,0.55,97.47,52.08,0.59,-18.07,68.53,0.58,-99.28,86.12,0.47,83.99,85.42,0.47,37.99,90.28,0.57,-27.2,56.69,0.51,-94.8,48.54,0.52,-109.18,69.41,0.5,107.93,70.07,0.49,-24.2,45.34,0.52,-1.01,88.06,0.62,-3.72,93.34,0.67,113.08,66.9,0.51,36.36,53.01,0.61,69.44,74.8,0.46,62.27,88.68,0.56,4.08,94.95,0.56,-108.3,90.22,0.46,-121.26,91.31,0.69,-119.43,92.24,0.77,-120.81,87.91,0.57,-126.27,91.19,0.73,-124.65,92.71,0.61,131.34,69.75,0.55,128.44,71.25,0.72,120.84,74.64,0.6,127.39,73.29,0.79,122.27,78.08,0.57,-126.87,80.31,0.72,-125.07,78.67,0.61,-120.86,59.17,0.55,-127.37,62.35,0.78,133.43,90.27,0.56,132,92.57,0.64,132.87,94.79,0.79,130.41,87.57,0.63,127.84,93.12,0.62,130.55,86.1,0.74,129.05,84.46,0.71,127.39,85.79,0.71,130.49,81.29,0.79,-129.13,92.05,0.73,-130.72,95.56,0.56,-135.71,89.28,0.74,-134.59,76.78,0.77,-135.62,79.79,0.68,120.38,52.89,0.7,-130.75,64.45,0.74,-133.68,68.21,0.69,120.88,68.01,0.73,134.49,74.49,0.7,132.95,62.69,0.6,124.79,93.36,0.58],"b":[-38,20,4.25,3.75,1,0,2,20,4.75,3.75,0,1,-6,-24,4.75,3.75,1,0,-50,-2,3.75,3.25,0,1,-84,26,4.25,3.75,1,0,-78,-4,3.75,3.45,0,1,-20,-74,4.75,3.75,1,0,-106,-60,4.25,3.75,0,1,-60,-86,4.25,3.75,1,0,14,-52,3.95,3.75,0,1,2,-88,4.75,3.75,1,0,-28,-22,1.15,0.45,0,1,-14,-2,1.15,0.45,0.9211,-0.3894,88,-72,6,2.8,0.9394,0.3429,96,-34,8,0.15,1,0,88,-48,3.95,3.75,0,1,88,-28,6,0.15,0,-1,91,-22,3,0.15,1,0,104,-28,6,0.15,0,-1,101,-22,3,0.15,1,0,32,-38,4.25,3.75,1,0,108,-58,3.75,3.75,1,0,42,-100,4.25,3.75,1,0,88,-102,4.75,3.75,0,1,104,-6,4.75,3.75,1,0,46,-4,3.75,3.45,0,1,55,-44,2.1,1.3,0,1,55.5,-56,2.1,1.3,0,1,70.5,-42,2.1,1.3,0,-1,69,-36,1.15,0.45,0,-1,71,-58,2.1,1.3,0,-1,52,-24,1.15,0.45,0.8253,0.5646,68,-22,1.15,0.45,0.8253,-0.5646,-62,56,4.2,3.7,1,0,26,54,3.7,3.7,1,0,88,54,4.7,3.7,1,0,-84,80,3.7,3.7,0,1,-46,82,4.2,3.7,1,0,104,80,3.9,3.7,0,1,-36,55,1.4,0.8,1,0,-18,76,1.4,0.8,1,0,-10,72,1.3,0.9,0.9553,0.2955,8,54,1.4,0.8,1,0,12,62.5,1.15,0.45,1,0,44,54,1.4,0.8,1,0,74,54,1.4,0.8,1,0,4,78,1.4,0.8,1,0,44,78,1.4,0.8,1,0,76,78,1.4,0.8,1,0,-66,80,1.4,0.8,1,0,-52,62,1.15,0.45,1,0,54,57,1.15,0.45,1,0,90,70,1.15,0.45,-1,0]};
const GC = 8, cgrid = new Map();
function reg(o) { for (let i = Math.floor((o.x - o.br) / GC); i <= Math.floor((o.x + o.br) / GC); i++) for (let j = Math.floor((o.z - o.br) / GC); j <= Math.floor((o.z + o.br) / GC); j++) { const k = i + ',' + j; let a = cgrid.get(k); if (!a) cgrid.set(k, a = []); a.push(o); } }
for (let i = 0; i < COLS.c.length; i += 3) reg({ t: 0, x: COLS.c[i], z: COLS.c[i + 1], r: COLS.c[i + 2], br: COLS.c[i + 2] });
for (let i = 0; i < COLS.b.length; i += 6) reg({ t: 1, x: COLS.b[i], z: COLS.b[i + 1], hw: COLS.b[i + 2], hd: COLS.b[i + 3], c: COLS.b[i + 4], s: COLS.b[i + 5], br: Math.hypot(COLS.b[i + 2], COLS.b[i + 3]) });
const clampN = (v, a, b) => (v < a ? a : v > b ? b : v);
// dorong titik p keluar dari benda padat; hasilnya monster menyusur di samping rintangan
function resolve(p, rad) {
  for (let it = 0; it < 2; it++) {
    const cx = Math.floor(p.x / GC), cz = Math.floor(p.z / GC);
    for (let i = -1; i <= 1; i++) for (let j = -1; j <= 1; j++) {
      const a = cgrid.get((cx + i) + ',' + (cz + j)); if (!a) continue;
      for (const o of a) {
        const dx = p.x - o.x, dz = p.z - o.z;
        if (o.t === 0) { const d = Math.hypot(dx, dz), m = o.r + rad; if (d < m) { if (d > 1e-4) { const f = (m - d) / d; p.x += dx * f; p.z += dz * f; } else p.x += m; } }
        else {
          const lx = dx * o.c - dz * o.s, lz = dx * o.s + dz * o.c, qx = clampN(lx, -o.hw, o.hw), qz = clampN(lz, -o.hd, o.hd), ex = lx - qx, ez = lz - qz, d = Math.hypot(ex, ez);
          let px = 0, pz = 0;
          if (d < 1e-5) { const ax = o.hw - Math.abs(lx), az = o.hd - Math.abs(lz); if (ax < az) px = (lx < 0 ? -1 : 1) * (ax + rad); else pz = (lz < 0 ? -1 : 1) * (az + rad); }
          else if (d < rad) { px = ex / d * (rad - d); pz = ez / d * (rad - d); } else continue;
          p.x += px * o.c + pz * o.s; p.z += -px * o.s + pz * o.c;
        }
      }
    }
  }
}
const _p = { x: 0, z: 0 };
// gerakkan monster ke (nx,nz) dengan tabrakan; mengembalikan jarak yang benar-benar ditempuh
function moveMob(m, nx, nz) {
  if (!walkable(nx, nz)) return 0;
  _p.x = nx; _p.z = nz; resolve(_p, .6);
  if (!walkable(_p.x, _p.z)) return 0;
  const d = Math.hypot(_p.x - m.x, _p.z - m.z); m.x = _p.x; m.z = _p.z; return d;
}
const ZONES = [[18, -100, 12], [-102, 36, 11], [108, 26, 9], [-96, -66, 9], [-104, 86, 7], [70, -108, 8]];
const rnd = (a, b) => a + Math.random() * (b - a);
const dayF = (tod) => { const el = Math.sin((tod - 6) / 12 * Math.PI), d = Math.min(1, Math.max(0, (el + .12) / .42)); return d * d * (3 - 2 * d); };

const W = { tod: 8.5, day: 1, rain: 0, rainT: 150 };
const plots = new Array(9).fill(1);
let mobs = [], mobId = 1, spawnT = 3, evT = 600, evK = 1;
const EVS = [[60, -18, 'Air Mancur'], [-18, 12, 'Alun Desa'], [30, 62, 'Pantai Kelapa'], [-30, -12, 'Tepi Danau']];
const mkBoss = (k, x, z, hp, leash, slam, rsp) => ({ k, hx: x, hz: z, x, z, hp, max: hp, leash, slam, rsp, dead: false, respawn: 0, cd: 2, tele: 0, shot: 2, h: .8, hit: new Set() });
const boss = mkBoss(0, -98, -96, 6000, 15, 45, 300);   // Raja Bara
const boss2 = mkBoss(1, -62, 188, 9000, 13, 55, 420);   // Ratu Salju di Pulau Beku

const MAX_PLAYERS = 40;
const players = new Map();
let nextId = 1;
const num = (v, min, max) => (typeof v === 'number' && isFinite(v) ? Math.min(max, Math.max(min, v)) : 0);
const clean = (v, len) => String(v == null ? '' : v).replace(/[\u0000-\u001f<>]/g, '').trim().slice(0, len);
const send = (p, o) => { if (p.ws.readyState === 1) p.ws.send(typeof o === 'string' ? o : JSON.stringify(o)); };
const cast = (o) => { const s = JSON.stringify(o); for (const p of players.values()) send(p, s); };

function nearest(x, z, R) {
  let best = null, bd = R;
  for (const p of players.values()) { if (!p.ok || p.m >= 2) continue; const d = Math.hypot(p.x - x, p.z - z); if (d < bd) { bd = d; best = p; } }
  return best ? { p: best, d: bd } : null;
}
function tick() {
  const dt = .1;
  W.tod += dt * 24 / 540; if (W.tod >= 24) { W.tod -= 24; W.day++; }
  W.rainT -= dt; if (W.rainT <= 0) { if (W.rain) { W.rain = 0; W.rainT = rnd(120, 260); } else { W.rain = 1; W.rainT = rnd(45, 90); } }
  for (let i = 0; i < plots.length; i++) if (plots[i] < 1) plots[i] = Math.min(1, plots[i] + dt / 70);
  let any = false; for (const p of players.values()) if (p.ok) { any = true; break; }
  if (!any) return;

  // event dunia berkala: hujan koin dan serbuan bayangan, bergantian
  evT -= dt;
  if (evT <= 0) {
    evT = 900; evK = 1 - evK;
    if (evK === 0) { const e = EVS[Math.floor(Math.random() * EVS.length)]; cast({ t: 'ev', k: 0, x: e[0], z: e[1], n: e[2] }); }
    else {
      const z = ZONES[Math.floor(Math.random() * ZONES.length)];
      for (let i = 0; i < 6; i++) for (let k = 0; k < 12; k++) {
        const a = Math.random() * 6.283, d = Math.random() * z[2], x = z[0] + Math.cos(a) * d, zz = z[1] + Math.sin(a) * d;
        if (walkable(x, zz)) { _p.x = x; _p.z = zz; resolve(_p, .7); mobs.push({ id: mobId++, x: _p.x, z: _p.z, hx: z[0], hz: z[1], rad: z[2], tx: _p.x, tz: _p.z, hp: 40, cd: 1, wait: 1, h: 0, stuck: 0 }); break; }
      }
      cast({ t: 'ev', k: 1, x: z[0], z: z[1], n: 'tepi hutan' });
    }
  }
  // muncul monster
  spawnT -= dt;
  if (spawnT <= 0) {
    spawnT = 3.5;
    const cap = dayF(W.tod) < .4 ? 10 : 6;
    if (mobs.length < cap) {
      const z = ZONES[Math.floor(Math.random() * ZONES.length)];
      let far = true; for (const p of players.values()) if (p.ok && Math.hypot(p.x - z[0], p.z - z[1]) < 26) far = false;
      if (far) for (let k = 0; k < 12; k++) {
        const a = Math.random() * 6.283, d = Math.random() * z[2], x = z[0] + Math.cos(a) * d, zz = z[1] + Math.sin(a) * d;
        if (walkable(x, zz)) { _p.x = x; _p.z = zz; resolve(_p, .7); mobs.push({ id: mobId++, x: _p.x, z: _p.z, hx: z[0], hz: z[1], rad: z[2], tx: _p.x, tz: _p.z, hp: 40, cd: 1, wait: 1, h: 0, stuck: 0 }); break; }
      }
    }
  }
  // monster
  for (const m of mobs) {
    m.cd -= dt;
    const t = nearest(m.x, m.z, 13);
    if (t) {
      const dx = t.p.x - m.x, dz = t.p.z - m.z, d = t.d || .001;
      if (d > 1.5) moveMob(m, m.x + dx / d * 4.3 * dt, m.z + dz / d * 4.3 * dt);
      m.h = Math.atan2(dx, dz);
      if (d < 1.95 && m.cd <= 0 && t.p.m === 0) { m.cd = 1.3; send(t.p, { t: 'hu', d: 7 + Math.floor(Math.random() * 5) }); }
    } else if (m.wait > 0) {
      m.wait -= dt;
      if (m.wait <= 0) for (let k = 0; k < 8; k++) { const a = Math.random() * 6.283, d = Math.random() * m.rad, x = m.hx + Math.cos(a) * d, z = m.hz + Math.sin(a) * d; if (walkable(x, z)) { m.tx = x; m.tz = z; break; } }
    } else {
      const dx = m.tx - m.x, dz = m.tz - m.z, d = Math.hypot(dx, dz);
      if (d < .4 || m.stuck > .8) { m.wait = rnd(1.5, 5); m.stuck = 0; }
      else { const mv = moveMob(m, m.x + dx / d * 1.3 * dt, m.z + dz / d * 1.3 * dt); m.stuck = mv < 1.3 * dt * .35 ? m.stuck + dt : 0; m.h = Math.atan2(dx, dz); }
    }
  }
  bossTick(boss, dt); bossTick(boss2, dt);
}
function bossTick(b, dt) {
  if (b.dead) { b.respawn -= dt; if (b.respawn <= 0) { b.dead = false; b.hp = b.max; b.x = b.hx; b.z = b.hz; b.hit.clear(); } return; }
  const t = nearest(b.x, b.z, 24);
  if (t) {
    const dx = t.p.x - b.x, dz = t.p.z - b.z, d = t.d || .001;
    b.h = Math.atan2(dx, dz);
    if (d > 4 && b.tele <= 0) { const nx = b.x + dx / d * 2.7 * dt, nz = b.z + dz / d * 2.7 * dt; if (Math.hypot(nx - b.hx, nz - b.hz) < b.leash) { b.x = nx; b.z = nz; } }
    b.cd -= dt; b.shot -= dt;
    if (b.tele > 0) {
      b.tele -= dt;
      if (b.tele <= 0) { cast({ t: 'sl', k: b.k, x: +b.x.toFixed(1), z: +b.z.toFixed(1) }); for (const p of players.values()) if (p.ok && p.m < 2 && Math.hypot(p.x - b.x, p.z - b.z) < 6) send(p, { t: 'hu', d: b.slam }); }
    } else if (d < 5.2 && b.cd <= 0) { b.cd = 2.4; b.tele = .7; }
    else if (d >= 5.2 && b.shot <= 0) { b.shot = b.hp < b.max * .4 ? 1.3 : 2.2; cast({ t: 'fb', k: b.k, x: +b.x.toFixed(1), z: +b.z.toFixed(1), tx: +t.p.x.toFixed(1), tz: +t.p.z.toFixed(1) }); }
  } else if (!nearest(b.x, b.z, 44) && b.hp < b.max) { b.hp = Math.min(b.max, b.hp + 60 * dt); b.x += (b.hx - b.x) * dt; b.z += (b.hz - b.z) * dt; if (b.hp >= b.max) b.hit.clear(); }
}
setInterval(tick, 100);

const bossSnap = (b) => [+b.x.toFixed(2), +b.z.toFixed(2), Math.ceil(b.hp), b.tele > 0 ? 1 : 0, b.dead ? 1 : 0, +b.h.toFixed(2)];
// kirim keadaan dunia 8x per detik
setInterval(() => {
  if (!players.size) return;
  const list = [];
  for (const p of players.values()) if (p.ok) list.push([p.id, p.n, p.l, +p.x.toFixed(2), +p.z.toFixed(2), +p.y.toFixed(2), +p.h.toFixed(2), +p.s.toFixed(1), p.m, p.o || 0]);
  cast({
    t: 's', p: list,
    m: mobs.map((m) => [m.id, +m.x.toFixed(2), +m.z.toFixed(2), Math.ceil(m.hp), +m.h.toFixed(2)]),
    b: bossSnap(boss), b2: bossSnap(boss2),
    w: [+W.tod.toFixed(3), W.day, W.rain],
    g: plots.map((g) => +g.toFixed(2)),
  });
}, 125);

const server = http.createServer(app);
const wss = new WebSocketServer({ server, path: '/ws', maxPayload: 1024 });
wss.on('connection', (ws) => {
  if (players.size >= MAX_PLAYERS) { ws.close(1013, 'penuh'); return; }
  const p = { id: nextId++, ws, n: 'Tamu', l: 0, x: -14, z: 8, y: 0, h: 0, s: 0, m: 0, ok: false, last: Date.now(), chatAt: 0, emoAt: 0, giveAt: 0, o: 0, hits: 0, msgs: 0 };
  players.set(p.id, p);
  send(p, { t: 'hi', id: p.id });

  ws.on('message', (buf) => {
    p.last = Date.now();
    if (++p.msgs > 45) return;                 // batas pesan per detik
    let d;
    try { d = JSON.parse(buf.toString()); } catch (e) { return; }
    if (!d || typeof d !== 'object') return;
    if (d.t === 'j') {
      p.n = clean(d.n, 14) || 'Tamu'; p.l = num(d.l, 0, 65535) | 0; p.o = num(d.o, 0, 99) | 0; p.ok = true;
      const key = d.tk ? readToken(d.tk) : null;   // akun dipakai untuk papan balap
      if (key) getUser(key).then((u) => { if (u) { p.acct = u.display; p.n = u.display; } }).catch(() => {});
    } else if (d.t === 'u') {
      p.x = num(d.x, -140, 140); p.z = num(d.z, -140, 230); p.y = num(d.y, -2, 20);
      p.h = num(d.h, -10, 10); p.s = num(d.s, 0, 40); p.m = num(d.m, 0, 4) | 0;
    } else if (d.t === 'h') {                   // pemain memukul monster / bos
      if (!p.ok || ++p.hits > 14) return;
      const dmg = Math.round(num(d.d, 1, 400));
      if (d.i === 'b' || d.i === 'b2') {
        const B = d.i === 'b' ? boss : boss2;
        if (B.dead || Math.hypot(p.x - B.x, p.z - B.z) > 40) return;
        B.hp -= dmg; B.hit.add(p.id);
        if (B.hp <= 0) { B.dead = true; B.respawn = B.rsp; B.tele = 0; cast({ t: 'bk', k: B.k, ids: [...B.hit] }); B.hit.clear(); }
      } else {
        const m = mobs.find((q) => q.id === d.i); if (!m || Math.hypot(p.x - m.x, p.z - m.z) > 40) return;
        m.hp -= dmg;
        const dx = m.x - p.x, dz = m.z - p.z, l = Math.hypot(dx, dz) || 1, nx = m.x + dx / l * .9, nz = m.z + dz / l * .9;
        moveMob(m, nx, nz);
        if (m.hp <= 0) { mobs = mobs.filter((q) => q !== m); cast({ t: 'k', i: m.id, by: p.id, x: +m.x.toFixed(1), z: +m.z.toFixed(1) }); }
      }
    } else if (d.t === 'hv') {                  // panen kebun bersama
      const i = num(d.i, 0, plots.length - 1) | 0;
      if (plots[i] >= 1) { plots[i] = 0; send(p, { t: 'hv', i }); }
    } else if (d.t === 'rs') {                  // mulai balapan: waktu dihitung server
      if (p.m === 1 && Math.hypot(p.x + 14, p.z - 26) < 16) p.raceT = Date.now();
    } else if (d.t === 'rf') {                  // finish balapan
      const ms = p.raceT ? Date.now() - p.raceT : 0; p.raceT = 0;
      if (ms < 12000 || ms > 3600000 || Math.hypot(p.x + 14, p.z - 26) > 16) return;
      (async () => { if (p.acct) await raceSet(p.acct, ms); send(p, { t: 'rr', ms, top: await raceTop() }); })().catch(() => {});
    } else if (d.t === 'tr') {                  // tawaran tukar barang
      const now = Date.now(); if (now - p.giveAt < 350 || !p.ok) return; p.giveAt = now;
      const q = players.get(d.to | 0); if (!q || !q.ok || q === p || Math.hypot(q.x - p.x, q.z - p.z) > 10) return;
      const K = ['c10', 'c50', 'f', 'r', 'p']; if (!K.includes(d.g) || !K.includes(d.w) || d.g === d.w) return;
      send(q, { t: 'tr', from: p.id, n: p.n, g: d.g, w: d.w, v: Math.round(num(d.v, 1, 300)) });
    } else if (d.t === 'ta') {                  // jawaban tawaran tukar
      const q = players.get(d.to | 0); if (!q || !q.ok || q === p) return;
      send(q, { t: 'ta', from: p.id, ok: d.ok ? 1 : 0, v: Math.round(num(d.v, 1, 300)) });
    } else if (d.t === 'o') {                   // ganti pakaian
      p.o = num(d.o, 0, 99) | 0;
    } else if (d.t === 'g') {                   // beri barang ke pemain di dekatnya
      const now = Date.now(); if (now - p.giveAt < 350 || !p.ok) return; p.giveAt = now;
      const q = players.get(d.to | 0); if (!q || !q.ok || q === p || Math.hypot(q.x - p.x, q.z - p.z) > 10) return;
      const k = String(d.k); if (!['c', 'f', 'r', 'p'].includes(k)) return;
      const n = k === 'c' ? Math.round(num(d.n, 1, 100)) : k === 'f' ? Math.round(num(d.n, 1, 300)) : 1;
      send(q, { t: 'g', from: p.n, k, n });
    } else if (d.t === 'e') {                   // emote
      const now = Date.now(); if (now - p.emoAt < 500) return; p.emoAt = now;
      cast({ t: 'e', id: p.id, k: num(d.k, 0, 3) | 0 });
    } else if (d.t === 'c') {
      const now = Date.now(); if (now - p.chatAt < 800) return; p.chatAt = now;
      const m = clean(d.m, 80); if (m) cast({ t: 'c', id: p.id, n: p.n, m });
    }
  });
  ws.on('close', () => players.delete(p.id));
  ws.on('error', () => players.delete(p.id));
});
setInterval(() => {
  const now = Date.now();
  for (const p of players.values()) { p.msgs = 0; p.hits = 0; if (now - p.last > 45000) { try { p.ws.terminate(); } catch (e) {} players.delete(p.id); } }
}, 1000);

const PORT = process.env.PORT || 3000;
initStore()
  .catch((e) => { console.error('Database gagal dibuka, akun pakai file sementara:', e.message); pool = null; })
  .then(() => server.listen(PORT, '0.0.0.0', () => console.log('Arunika jalan di port ' + PORT)));
