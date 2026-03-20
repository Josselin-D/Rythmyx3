const express  = require('express');
const multer   = require('multer');
const bcrypt   = require('bcryptjs');
const jwt      = require('jsonwebtoken');
const cors     = require('cors');
const path     = require('path');
const fs       = require('fs');
const crypto   = require('crypto');
const initSql  = require('sql.js');

const app  = express();
const PORT = process.env.PORT || 3000;
const SECRET = process.env.JWT_SECRET || 'rhythmix_secret_dev';
const DATA_DIR   = path.join(__dirname, 'data');
const UPLOAD_DIR = path.join(DATA_DIR, 'uploads');
const DB_FILE    = path.join(DATA_DIR, 'rhythmix.db');
[DATA_DIR, UPLOAD_DIR].forEach(d => { if (!fs.existsSync(d)) fs.mkdirSync(d, { recursive: true }); });

// ── DB ────────────────────────────────────────────────────────────────
let db;
async function initDb() {
  const SQL = await initSql();
  db = fs.existsSync(DB_FILE)
    ? new SQL.Database(fs.readFileSync(DB_FILE))
    : new SQL.Database();
  db.run(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      email TEXT NOT NULL UNIQUE,
      username TEXT NOT NULL,
      password TEXT NOT NULL,
      created_at INTEGER DEFAULT (strftime('%s','now'))
    );
    CREATE TABLE IF NOT EXISTS tracks (
      id TEXT PRIMARY KEY,
      user_id INTEGER NOT NULL,
      name TEXT NOT NULL,
      artist TEXT NOT NULL DEFAULT 'Inconnu',
      duration INTEGER DEFAULT 0,
      play_count INTEGER DEFAULT 0,
      file_name TEXT NOT NULL,
      mime_type TEXT DEFAULT 'audio/mpeg',
      color TEXT DEFAULT '#7b6cff',
      added_at INTEGER DEFAULT (strftime('%s','now'))
    );
    CREATE TABLE IF NOT EXISTS playlists (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      name TEXT NOT NULL,
      created_at INTEGER DEFAULT (strftime('%s','now')),
      UNIQUE(user_id, name)
    );
    CREATE TABLE IF NOT EXISTS playlist_tracks (
      playlist_id INTEGER NOT NULL,
      track_id TEXT NOT NULL,
      position INTEGER DEFAULT 0,
      PRIMARY KEY(playlist_id, track_id)
    );
  `);
  save();
  setInterval(save, 15000);
}
const save = () => { try { fs.writeFileSync(DB_FILE, Buffer.from(db.export())); } catch(e) {} };
const run  = (s, p=[]) => { db.run(s, p); save(); };
const get  = (s, p=[]) => { const st=db.prepare(s); st.bind(p); if(st.step()){const r=st.getAsObject(); st.free(); return r;} st.free(); return null; };
const all  = (s, p=[]) => { const r=[],st=db.prepare(s); st.bind(p); while(st.step()) r.push(st.getAsObject()); st.free(); return r; };
const ins  = (s, p=[]) => { run(s,p); return get('SELECT last_insert_rowid() as id').id; };

// ── Auth ──────────────────────────────────────────────────────────────
const sign    = id => jwt.sign({ sub: id }, SECRET, { expiresIn: '30d' });
const auth    = (req, res, next) => {
  const t = (req.headers.authorization||'').replace('Bearer ','') || req.query.auth;
  if (!t) return res.status(401).json({ error: 'Non authentifie' });
  try { req.uid = jwt.verify(t, SECRET).sub; next(); }
  catch { res.status(401).json({ error: 'Token invalide' }); }
};

// ── Multer ────────────────────────────────────────────────────────────
const storage = multer.diskStorage({
  destination: (_, __, cb) => cb(null, UPLOAD_DIR),
  filename:    (_, file, cb) => cb(null, crypto.randomUUID() + path.extname(file.originalname).toLowerCase()),
});
const up = multer({ storage, limits: { fileSize: 80*1024*1024 },
  fileFilter: (_,file,cb) => cb(null, /\.(mp3|flac|wav|ogg|m4a|aac|opus)$/i.test(file.originalname))
});

// ── Helpers ───────────────────────────────────────────────────────────
const COLORS = ['#7b6cff','#e8c547','#ff5f7e','#4ade80','#38bdf8','#fb923c','#a78bfa','#34d399'];
const color  = () => COLORS[Math.floor(Math.random()*COLORS.length)];
const parse  = fn => { const b=fn.replace(/\.[^.]+$/,''), m=b.match(/^(.+?)\s*[-–—]\s*(.+)$/); return m?{artist:m[1].trim(),name:m[2].trim()}:{artist:'Inconnu',name:b}; };
const plWithTracks = id => { const p=get('SELECT * FROM playlists WHERE id=?',[id]); if(!p) return null; return {...p, tracks:all(`SELECT t.* FROM tracks t JOIN playlist_tracks pt ON pt.track_id=t.id WHERE pt.playlist_id=? ORDER BY pt.position`,[id])}; };

// ── Middleware ────────────────────────────────────────────────────────
app.use(cors({ origin:'*' }));
app.use(express.json());

// ── Frontend (inline) ─────────────────────────────────────────────────
const HTML = fs.readFileSync(path.join(__dirname, 'index.html'), 'utf8');
app.get('/', (_, res) => res.send(HTML));

// ══════════════════════════════════════════════════════════════════════
// ROUTES
// ══════════════════════════════════════════════════════════════════════

// Auth
app.post('/api/auth/register', async (req,res) => {
  const {email,username,password} = req.body||{};
  if (!email||!username||!password) return res.status(400).json({error:'Champs manquants'});
  if (password.length<6) return res.status(400).json({error:'Mot de passe trop court'});
  if (get('SELECT id FROM users WHERE LOWER(email)=LOWER(?)',[email])) return res.status(409).json({error:'Email deja utilise'});
  const id = ins('INSERT INTO users(email,username,password) VALUES(?,?,?)',[email.trim().toLowerCase(),username.trim(),await bcrypt.hash(password,10)]);
  res.json({ token:sign(id), user:get('SELECT id,email,username FROM users WHERE id=?',[id]) });
});

app.post('/api/auth/login', async (req,res) => {
  const {email,password} = req.body||{};
  const u = get('SELECT * FROM users WHERE LOWER(email)=LOWER(?)',[email||'']);
  if (!u || !await bcrypt.compare(password||'', u.password)) return res.status(401).json({error:'Email ou mot de passe incorrect'});
  res.json({ token:sign(u.id), user:{id:u.id,email:u.email,username:u.username} });
});

app.get('/api/auth/me', auth, (req,res) => {
  const u = get('SELECT id,email,username FROM users WHERE id=?',[req.uid]);
  u ? res.json(u) : res.status(404).json({error:'Introuvable'});
});

// Tracks
app.get('/api/tracks', auth, (req,res) => res.json(all('SELECT * FROM tracks WHERE user_id=? ORDER BY added_at DESC',[req.uid])));

app.post('/api/tracks', auth, up.array('files',50), (req,res) => {
  const created = (req.files||[]).map(file => {
    const {name,artist} = parse(file.originalname);
    const id = path.basename(file.filename, path.extname(file.filename));
    run('INSERT INTO tracks(id,user_id,name,artist,file_name,mime_type,color) VALUES(?,?,?,?,?,?,?)',
        [id,req.uid,name,artist,file.filename,file.mimetype||'audio/mpeg',color()]);
    return get('SELECT * FROM tracks WHERE id=?',[id]);
  });
  res.status(201).json(created);
});

app.get('/api/tracks/:id/stream', auth, (req,res) => {
  const t = get('SELECT * FROM tracks WHERE id=? AND user_id=?',[req.params.id,req.uid]);
  if (!t) return res.status(404).json({error:'Introuvable'});
  const fp = path.join(UPLOAD_DIR, t.file_name);
  if (!fs.existsSync(fp)) return res.status(404).json({error:'Fichier manquant'});
  const stat = fs.statSync(fp), size = stat.size, range = req.headers.range;
  if (range) {
    const [s,e] = range.replace(/bytes=/,'').split('-');
    const start=parseInt(s), end=e?parseInt(e):size-1;
    res.writeHead(206,{'Content-Range':`bytes ${start}-${end}/${size}`,'Accept-Ranges':'bytes','Content-Length':end-start+1,'Content-Type':t.mime_type});
    fs.createReadStream(fp,{start,end}).pipe(res);
  } else {
    res.writeHead(200,{'Content-Length':size,'Content-Type':t.mime_type,'Accept-Ranges':'bytes'});
    fs.createReadStream(fp).pipe(res);
  }
});

app.post('/api/tracks/:id/play', auth, (req,res) => {
  run('UPDATE tracks SET play_count=play_count+1 WHERE id=? AND user_id=?',[req.params.id,req.uid]);
  res.json({ play_count: get('SELECT play_count FROM tracks WHERE id=?',[req.params.id])?.play_count||0 });
});

app.delete('/api/tracks/:id', auth, (req,res) => {
  const t = get('SELECT * FROM tracks WHERE id=? AND user_id=?',[req.params.id,req.uid]);
  if (!t) return res.status(404).json({error:'Introuvable'});
  const fp = path.join(UPLOAD_DIR,t.file_name);
  if (fs.existsSync(fp)) fs.unlinkSync(fp);
  run('DELETE FROM tracks WHERE id=?',[req.params.id]);
  res.json({ok:true});
});

// Playlists
app.get('/api/playlists', auth, (req,res) => res.json(all('SELECT * FROM playlists WHERE user_id=? ORDER BY created_at DESC',[req.uid]).map(p=>plWithTracks(p.id))));

app.post('/api/playlists', auth, (req,res) => {
  const {name} = req.body||{};
  if (!name?.trim()) return res.status(400).json({error:'Nom requis'});
  if (get('SELECT id FROM playlists WHERE user_id=? AND LOWER(name)=LOWER(?)',[req.uid,name.trim()])) return res.status(409).json({error:'Existe deja'});
  const id = ins('INSERT INTO playlists(user_id,name) VALUES(?,?)',[req.uid,name.trim()]);
  res.status(201).json(plWithTracks(id));
});

app.patch('/api/playlists/:id', auth, (req,res) => {
  const {name} = req.body||{};
  if (!name?.trim()) return res.status(400).json({error:'Nom requis'});
  const pl = get('SELECT * FROM playlists WHERE id=? AND user_id=?',[req.params.id,req.uid]);
  if (!pl) return res.status(404).json({error:'Introuvable'});
  if (get('SELECT id FROM playlists WHERE user_id=? AND LOWER(name)=LOWER(?) AND id!=?',[req.uid,name.trim(),req.params.id])) return res.status(409).json({error:'Nom deja pris'});
  run('UPDATE playlists SET name=? WHERE id=?',[name.trim(),req.params.id]);
  res.json(plWithTracks(Number(req.params.id)));
});

app.delete('/api/playlists/:id', auth, (req,res) => {
  const pl = get('SELECT * FROM playlists WHERE id=? AND user_id=?',[req.params.id,req.uid]);
  if (!pl) return res.status(404).json({error:'Introuvable'});
  run('DELETE FROM playlist_tracks WHERE playlist_id=?',[req.params.id]);
  run('DELETE FROM playlists WHERE id=?',[req.params.id]);
  res.json({ok:true});
});

app.post('/api/playlists/:id/tracks', auth, (req,res) => {
  const {track_id} = req.body||{};
  const pl = get('SELECT * FROM playlists WHERE id=? AND user_id=?',[req.params.id,req.uid]);
  const tr = get('SELECT * FROM tracks WHERE id=? AND user_id=?',[track_id,req.uid]);
  if (!pl||!tr) return res.status(404).json({error:'Introuvable'});
  if (!get('SELECT 1 FROM playlist_tracks WHERE playlist_id=? AND track_id=?',[pl.id,track_id])) {
    const pos = get('SELECT MAX(position) as m FROM playlist_tracks WHERE playlist_id=?',[pl.id]);
    run('INSERT INTO playlist_tracks(playlist_id,track_id,position) VALUES(?,?,?)',[pl.id,track_id,(pos?.m??-1)+1]);
  }
  res.json(plWithTracks(pl.id));
});

app.delete('/api/playlists/:id/tracks/:tid', auth, (req,res) => {
  const pl = get('SELECT * FROM playlists WHERE id=? AND user_id=?',[req.params.id,req.uid]);
  if (!pl) return res.status(404).json({error:'Introuvable'});
  run('DELETE FROM playlist_tracks WHERE playlist_id=? AND track_id=?',[pl.id,req.params.tid]);
  res.json(plWithTracks(pl.id));
});

// ── Start ─────────────────────────────────────────────────────────────
initDb().then(() => app.listen(PORT, () => console.log('Rhythmix OK -> http://localhost:' + PORT)));
