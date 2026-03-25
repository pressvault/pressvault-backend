const express    = require('express');
const Database   = require('better-sqlite3');
const cors       = require('cors');
const basicAuth  = require('express-basic-auth');
const bcrypt     = require('bcryptjs');
const jwt        = require('jsonwebtoken');
const { v4: uuid } = require('uuid');
const path       = require('path');

const app  = express();
const PORT = process.env.PORT || 3000;

// ── ENV CONFIG ──
const ADMIN_USER     = process.env.ADMIN_USER     || 'pressvault';
const ADMIN_PASS     = process.env.ADMIN_PASS     || 'change_me_now';
const JWT_SECRET     = process.env.JWT_SECRET     || 'pv_jwt_secret_change_this';
const CALENDLY_TOKEN = process.env.CALENDLY_TOKEN || ''; // your Calendly API token
const SITE_URL       = process.env.SITE_URL       || 'https://thepressvault.com';

// ── DATABASE ──
const db = new Database(process.env.DB_PATH || './pressvault.db');
db.exec(`
  CREATE TABLE IF NOT EXISTS submissions (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    created   TEXT    DEFAULT (datetime('now')),
    name      TEXT,
    email     TEXT,
    phone     TEXT,
    niche     TEXT,
    goal      TEXT,
    outlets   TEXT,
    timeline  TEXT,
    volume    TEXT,
    ip        TEXT,
    user_id   TEXT
  );

  CREATE TABLE IF NOT EXISTS accounts (
    id         TEXT    PRIMARY KEY,
    created    TEXT    DEFAULT (datetime('now')),
    name       TEXT    NOT NULL,
    email      TEXT    UNIQUE NOT NULL,
    password   TEXT    NOT NULL,
    company    TEXT,
    niche      TEXT,
    verified   INTEGER DEFAULT 0,
    token      TEXT,
    last_login TEXT
  );

  CREATE TABLE IF NOT EXISTS bookings (
    id           TEXT    PRIMARY KEY,
    created      TEXT    DEFAULT (datetime('now')),
    invitee_name TEXT,
    invitee_email TEXT,
    event_name   TEXT,
    start_time   TEXT,
    join_url     TEXT,
    status       TEXT    DEFAULT 'active',
    submission_id INTEGER,
    source       TEXT    DEFAULT 'calendly'
  );
`);

app.use(cors({ origin: '*' }));
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname, 'public')));

// ── MIDDLEWARE: verify JWT ──
function authJWT(req, res, next) {
  const token = (req.headers.authorization || '').replace('Bearer ', '');
  if (!token) return res.status(401).json({ error: 'Unauthorized' });
  try { req.user = jwt.verify(token, JWT_SECRET); next(); }
  catch(e) { return res.status(401).json({ error: 'Invalid token' }); }
}

// ══════════════════════════════════════════════════
//  QUIZ SUBMISSIONS
// ══════════════════════════════════════════════════

app.post('/api/submit', (req, res) => {
  const { name, email, phone, niche, goal, outlets, timeline, volume, user_id } = req.body;
  if (!email) return res.status(400).json({ error: 'Email required' });
  const ip = req.headers['x-forwarded-for'] || req.socket.remoteAddress || '';
  const result = db.prepare(`
    INSERT INTO submissions (name,email,phone,niche,goal,outlets,timeline,volume,ip,user_id)
    VALUES (?,?,?,?,?,?,?,?,?,?)
  `).run(name||'', email, phone||'', niche||'', goal||'',
    Array.isArray(outlets) ? outlets.join(', ') : (outlets||''),
    timeline||'', volume||'', ip, user_id||null);
  res.json({ ok: true, id: result.lastInsertRowid });
});

app.get('/api/submissions',
  basicAuth({ users: { [ADMIN_USER]: ADMIN_PASS }, challenge: true }),
  (req, res) => res.json(db.prepare('SELECT * FROM submissions ORDER BY id DESC').all())
);

app.delete('/api/submissions/:id',
  basicAuth({ users: { [ADMIN_USER]: ADMIN_PASS }, challenge: true }),
  (req, res) => {
    db.prepare('DELETE FROM submissions WHERE id=?').run(req.params.id);
    res.json({ ok: true });
  }
);

// ══════════════════════════════════════════════════
//  USER ACCOUNTS
// ══════════════════════════════════════════════════

// Register
app.post('/api/accounts/register', async (req, res) => {
  const { name, email, password, company, niche } = req.body;
  if (!name || !email || !password) return res.status(400).json({ error: 'Name, email and password required' });
  if (password.length < 8) return res.status(400).json({ error: 'Password must be at least 8 characters' });
  const existing = db.prepare('SELECT id FROM accounts WHERE email=?').get(email);
  if (existing) return res.status(409).json({ error: 'Email already registered' });
  const hashed = await bcrypt.hash(password, 10);
  const id = uuid();
  const verifyToken = uuid();
  db.prepare(`INSERT INTO accounts (id,name,email,password,company,niche,token) VALUES (?,?,?,?,?,?,?)`)
    .run(id, name, email, hashed, company||'', niche||'', verifyToken);
  res.json({ ok: true, message: 'Account created. Please verify your email.' });
});

// Login
app.post('/api/accounts/login', async (req, res) => {
  const { email, password } = req.body;
  const user = db.prepare('SELECT * FROM accounts WHERE email=?').get(email);
  if (!user) return res.status(401).json({ error: 'Invalid email or password' });
  const valid = await bcrypt.compare(password, user.password);
  if (!valid) return res.status(401).json({ error: 'Invalid email or password' });
  db.prepare("UPDATE accounts SET last_login=datetime('now') WHERE id=?").run(user.id);
  const token = jwt.sign({ id: user.id, email: user.email, name: user.name }, JWT_SECRET, { expiresIn: '30d' });
  res.json({ ok: true, token, user: { id: user.id, name: user.name, email: user.email, niche: user.niche, company: user.company } });
});

// Get my profile
app.get('/api/accounts/me', authJWT, (req, res) => {
  const user = db.prepare('SELECT id,name,email,company,niche,created,last_login FROM accounts WHERE id=?').get(req.user.id);
  if (!user) return res.status(404).json({ error: 'Not found' });
  const subs = db.prepare('SELECT * FROM submissions WHERE user_id=? ORDER BY id DESC').all(req.user.id);
  res.json({ user, submissions: subs });
});

// Update profile
app.put('/api/accounts/me', authJWT, (req, res) => {
  const { name, company, niche } = req.body;
  db.prepare('UPDATE accounts SET name=?,company=?,niche=? WHERE id=?').run(name, company, niche, req.user.id);
  res.json({ ok: true });
});

// Admin: all accounts
app.get('/api/accounts',
  basicAuth({ users: { [ADMIN_USER]: ADMIN_PASS }, challenge: true }),
  (req, res) => res.json(db.prepare('SELECT id,name,email,company,niche,created,last_login FROM accounts ORDER BY created DESC').all())
);

// ══════════════════════════════════════════════════
//  CALENDLY WEBHOOK
// ══════════════════════════════════════════════════

app.post('/webhooks/calendly', (req, res) => {
  const event = req.body;
  res.sendStatus(200); // always ack fast

  if (!event || !event.event) return;
  const { event: eventType, payload } = event;

  if (eventType === 'invitee.created') {
    const invitee = payload.invitee || {};
    const scheduled = payload.event || {};
    const id = uuid();
    db.prepare(`
      INSERT OR IGNORE INTO bookings (id,invitee_name,invitee_email,event_name,start_time,join_url,status,source)
      VALUES (?,?,?,?,?,?,?,?)
    `).run(id, invitee.name||'', invitee.email||'', scheduled.name||'Strategy Call',
           scheduled.start_time||new Date().toISOString(),
           scheduled.location?.join_url || '',
           'active', 'calendly');
  }

  if (eventType === 'invitee.canceled') {
    const invitee = payload.invitee || {};
    db.prepare("UPDATE bookings SET status='cancelled' WHERE invitee_email=?").run(invitee.email||'');
  }
});

// Admin: get all bookings
app.get('/api/bookings',
  basicAuth({ users: { [ADMIN_USER]: ADMIN_PASS }, challenge: true }),
  (req, res) => res.json(db.prepare('SELECT * FROM bookings ORDER BY start_time DESC').all())
);

// Manually add a booking (from admin)
app.post('/api/bookings',
  basicAuth({ users: { [ADMIN_USER]: ADMIN_PASS }, challenge: true }),
  (req, res) => {
    const { invitee_name, invitee_email, event_name, start_time, join_url } = req.body;
    const id = uuid();
    db.prepare(`INSERT INTO bookings (id,invitee_name,invitee_email,event_name,start_time,join_url,source) VALUES (?,?,?,?,?,?,?)`)
      .run(id, invitee_name, invitee_email, event_name||'Strategy Call', start_time, join_url||'', 'manual');
    res.json({ ok: true, id });
  }
);

// ══════════════════════════════════════════════════
//  LIVE SSE STREAM
// ══════════════════════════════════════════════════

app.get('/live',
  basicAuth({ users: { [ADMIN_USER]: ADMIN_PASS }, challenge: true }),
  (req, res) => {
    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Connection', 'keep-alive');

    const push = () => {
      const today = new Date().toISOString().slice(0,10);
      const subs  = db.prepare('SELECT * FROM submissions ORDER BY id DESC LIMIT 50').all();
      const books = db.prepare("SELECT * FROM bookings WHERE status='active' ORDER BY start_time DESC LIMIT 20").all();
      const accts = db.prepare('SELECT COUNT(*) as c FROM accounts').get();
      const stats = {
        total:    subs.length,
        today:    subs.filter(r => r.created && r.created.startsWith(today)).length,
        asap:     subs.filter(r => r.timeline && r.timeline.toLowerCase().includes('asap')).length,
        campaign: subs.filter(r => r.volume && r.volume.toLowerCase().includes('campaign')).length,
        accounts: accts.c,
        bookings: books.length,
        subs, books
      };
      res.write('data: ' + JSON.stringify(stats) + '\n\n');
    };

    push();
    const iv = setInterval(push, 5000);
    req.on('close', () => clearInterval(iv));
  }
);

// ══════════════════════════════════════════════════
//  ADMIN DASHBOARD (full page)
// ══════════════════════════════════════════════════

app.get('/admin',
  basicAuth({ users: { [ADMIN_USER]: ADMIN_PASS }, challenge: true }),
  (req, res) => res.sendFile(path.join(__dirname, 'public', 'admin.html'))
);

app.get('/', (req, res) => res.json({ status: 'PressVault API v2 running' }));

app.listen(PORT, () => console.log(`PressVault backend v2 on port ${PORT}`));
