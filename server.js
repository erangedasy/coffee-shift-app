'use strict';
// Cafe schedule server – no dependencies. Run: node server.js
// Env / args: PORT --port (3000), HOST --host (0.0.0.0), DATA_DIR --data (./data: login, sessions, backups),
//   SCHEDULE_FILE --file (the schedule data file; default ./schedule.json, or <DATA_DIR>/schedule.json when DATA_DIR is set)
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto'), os = require('os');

const arg = n => { const i = process.argv.indexOf('--' + n); return i > 0 ? process.argv[i + 1] : undefined; };
const PORT = +(arg('port') || process.env.PORT) || 3000;
const HOST = arg('host') || process.env.HOST || '0.0.0.0';
const DATA = path.resolve(arg('data') || process.env.DATA_DIR || path.join(__dirname, 'data'));
const FILE = path.resolve(arg('file') || process.env.SCHEDULE_FILE || ((arg('data') || process.env.DATA_DIR) ? path.join(DATA, 'schedule.json') : path.join(__dirname, 'schedule.json')));
// Behind a hosting proxy (Render, Fly, Railway…): read the client IP / protocol from the proxy headers.
const TRUST_PROXY = process.env.TRUST_PROXY === '1';
const SESSION_DAYS = 30;
fs.mkdirSync(path.join(DATA, 'backups'), { recursive: true });

const F = { state: path.join(DATA, 'state.json'), meta: path.join(DATA, 'meta.json'), auth: path.join(DATA, 'auth.json'), sess: path.join(DATA, 'sessions.json') };
const readJ = (f, d) => { try { return JSON.parse(fs.readFileSync(f, 'utf8')); } catch { return d; } };
const writeJ = (f, o) => { const t = f + '.tmp'; fs.writeFileSync(t, JSON.stringify(o)); fs.renameSync(t, f); };

let store = { rev: 0, data: null };                            // { rev, data }  data = the app state, kept in FILE (schedule.json)
let auth = readJ(F.auth, { manager: null, pins: {} });        // manager: {salt,hash}; pins: { empId: {salt,hash} }
let sessions = readJ(F.sess, {});                             // sha256(token) -> { role, empId, exp }

// Hosted first run: set ADMIN_PASSWORD once in the host's secret settings; it becomes the manager password
// only if none exists yet (change it later in the app). Locally, first-run setup happens in the browser instead.
if (!auth.manager && process.env.ADMIN_PASSWORD) {
  if (process.env.ADMIN_PASSWORD.length < 8) console.error('ADMIN_PASSWORD must be at least 8 characters – ignored');
  else {
    const salt = crypto.randomBytes(16).toString('hex');
    auth.manager = { salt, hash: crypto.scryptSync(process.env.ADMIN_PASSWORD, salt, 64).toString('hex') };
    writeJ(F.auth, auth); console.log('Manager password set from ADMIN_PASSWORD.');
  }
}

/* ---------- crypto ---------- */
const hashPw = (pw, salt = crypto.randomBytes(16).toString('hex')) => ({ salt, hash: crypto.scryptSync(String(pw), salt, 64).toString('hex') });
const checkPw = (pw, rec) => {
  if (!rec) return false;
  const h = crypto.scryptSync(String(pw), rec.salt, 64);
  return crypto.timingSafeEqual(h, Buffer.from(rec.hash, 'hex'));
};
const sha = t => crypto.createHash('sha256').update(t).digest('hex');

/* ---------- sessions ---------- */
function newSession(res, req, role, empId) {
  const token = crypto.randomBytes(32).toString('base64url');
  sessions[sha(token)] = { role, empId: empId || null, exp: Date.now() + SESSION_DAYS * 864e5 };
  writeJ(F.sess, sessions);
  const secure = isHttps(req) ? '; Secure' : '';
  res.setHeader('Set-Cookie', `sid=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${SESSION_DAYS * 86400}${secure}`);
}
function getToken(req) { const m = /(?:^|;\s*)sid=([^;]+)/.exec(req.headers.cookie || ''); return m ? m[1] : null; }
function currentUser(req) {
  const t = getToken(req); if (!t) return null;
  const s = sessions[sha(t)];
  if (!s || s.exp < Date.now()) return null;
  if (s.role === 'emp') {
    const e = store.data?.emps?.find(x => x.id === s.empId);
    if (!e || !e.active || !auth.pins[s.empId]) return null;   // deactivated / PIN removed => logged out
    return { role: 'emp', empId: e.id, name: e.name };
  }
  return { role: 'mgr', name: 'מנהל' };
}
function dropSessions(pred) { for (const k in sessions) if (pred(sessions[k])) delete sessions[k]; writeJ(F.sess, sessions); }
setInterval(() => { dropSessions(s => s.exp < Date.now()); for (const [ip, f] of fails) if (Date.now() - f.t > 15 * 60e3) fails.delete(ip); }, 3600e3).unref();

/* ---------- login rate limit ---------- */
const fails = new Map();
const limited = ip => { const f = fails.get(ip); return f && f.n >= 8 && Date.now() - f.t < 15 * 60e3; };
const fail = ip => { const f = fails.get(ip); const fresh = !f || Date.now() - f.t > 15 * 60e3; fails.set(ip, { n: fresh ? 1 : f.n + 1, t: fresh ? Date.now() : f.t }); };

/* ---------- helpers ---------- */
const proxied = req => TRUST_PROXY && !!req.headers['x-forwarded-for'];
const isLocal = req => !proxied(req) && ['127.0.0.1', '::1', '::ffff:127.0.0.1'].includes(req.socket.remoteAddress);
// The proxy appends the real client address as the LAST x-forwarded-for entry; earlier entries can be forged.
const clientIp = req => proxied(req) ? req.headers['x-forwarded-for'].split(',').map(s => s.trim()).filter(Boolean).pop() : req.socket.remoteAddress;
const isHttps = req => TRUST_PROXY && String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim() === 'https';
const addDays = (ymd, n) => { const d = new Date(ymd + 'T00:00:00Z'); d.setUTCDate(d.getUTCDate() + n); return d.toISOString().slice(0, 10); };
function send(res, code, obj) {
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(JSON.stringify(obj));
}
function body(req) {
  return new Promise((ok, bad) => {
    let n = 0; const chunks = [];
    req.on('data', c => { n += c.length; if (n > 5e6) { bad(Object.assign(new Error('too large'), { code: 413 })); req.destroy(); } else chunks.push(c); });
    req.on('end', () => { try { ok(chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {}); } catch { bad(Object.assign(new Error('bad json'), { code: 400 })); } });
  });
}
// What an employee may see, per the manager's "staff view" settings:
// published weeks only, chosen departments only (own shifts always), never internal notes / phones / hidden departments.
function forEmployee(d, empId) {
  if (!d) return null;
  const st = d.staff || { depts: (d.depts || []).map(x => x.id), dayNotes: true, notes: true, hours: true, others: true };
  const weeks = Object.keys(d.pub || {});
  const inPub = date => weeks.some(w => date >= w && date <= addDays(w, 6));
  const notHidden = new Set((d.depts || []).filter(x => !x.hidden).map(x => x.id));
  const staffDept = new Set(st.depts.filter(id => notHidden.has(id)));
  const asg = (d.asg || []).filter(a => inPub(a.date) && notHidden.has(a.deptId) &&
      (a.empId === empId || (st.others && staffDept.has(a.deptId))))
    .map(a => {
      const own = a.empId === empId;
      const out = { ...a, inote: '' };
      if (!st.notes && !own) out.note = '';
      if (!st.hours && !own) { out.start = a.start; out.end = ''; out.toClose = false; }   // keep start for ordering, drop end
      return out;
    });
  return {
    v: d.v, settings: d.settings, pub: d.pub || {}, staff: { ...st, depts: [...staffDept] },
    share: { depts: [], days: [0, 1, 2, 3, 4, 5], dayNotes: false, notes: false, hours: false },
    depts: (d.depts || []).filter(x => notHidden.has(x.id)).map(x => ({ ...x, minPerDay: 0 })),
    emps: (d.emps || []).map(e => ({ id: e.id, name: e.name, phone: '', deptIds: [], active: e.active })),
    asg,
    dayNotes: st.dayNotes ? Object.fromEntries(Object.entries(d.dayNotes || {}).filter(([k]) => inPub(k))) : {},
    dayNotesInt: {},
  };
}
const validState = d => d && typeof d === 'object' && d.v === 1 && Array.isArray(d.depts) && Array.isArray(d.emps) && Array.isArray(d.asg) && d.settings;

/* ---------- the data file (schedule.json) ----------
   Plain app state, same format as "ייצוא JSON" in the app, so it can be opened, backed up or edited by hand.
   The revision counter lives in DATA/meta.json. Edits made to the file while the server runs are picked up. */
let fileM = 0, badM = 0;
function writeData(d) {
  const t = FILE + '.tmp'; fs.writeFileSync(t, JSON.stringify(d, null, 1)); fs.renameSync(t, FILE);
  fileM = fs.statSync(FILE).mtimeMs;
}
function readData() {
  const d = JSON.parse(fs.readFileSync(FILE, 'utf8').replace(/^\uFEFF/, ''));
  if (!validState(d)) throw new Error('not a schedule file');
  delete d.exportedAt; return d;
}
function loadStore() {
  const rev = readJ(F.meta, { rev: 0 }).rev || 0;
  if (fs.existsSync(FILE)) {
    try { const data = readData(); fileM = fs.statSync(FILE).mtimeMs; return { rev, data }; }
    catch (e) { console.error(`\nהקובץ ${FILE} פגום ולא נטען (${e.message}). תקנו אותו או החליפו בגיבוי מ-${path.join(DATA, 'backups')}.\n`); process.exit(1); }
  }
  const old = readJ(F.state, null);                                  // older versions kept everything in DATA/state.json
  if (old && validState(old.data)) { writeData(old.data); writeJ(F.meta, { rev: old.rev }); console.log('Moved data from state.json to ' + FILE); return { rev: old.rev, data: old.data }; }
  return { rev, data: null };                                         // empty: the manager's first login fills it with demo data
}
function syncFromDisk() {
  let m; try { m = fs.statSync(FILE).mtimeMs; } catch { return; }
  if (m === fileM || m === badM) return;
  try { const data = readData(); fileM = m; store = { rev: store.rev + 1, data }; writeJ(F.meta, { rev: store.rev }); console.log('schedule.json השתנה בדיסק – נטען מחדש'); }
  catch (e) { badM = m; console.error('schedule.json השתנה אבל אינו תקין – ממשיכים עם הגרסה הקודמת: ' + e.message); }
}
store = loadStore();

/* ---------- routes ---------- */
async function api(req, res, url) {
  const p = url.pathname, m = req.method, ip = clientIp(req);
  if (m !== 'GET' && !(req.headers['content-type'] || '').startsWith('application/json')) return send(res, 415, { error: 'json only' });
  syncFromDisk();
  const user = currentUser(req);

  if (p === '/api/ping') return send(res, 200, { app: 'cafe-schedule' });

  if (p === '/api/session' && m === 'GET') {
    const employees = (store.data?.emps || []).filter(e => e.active && auth.pins[e.id]).map(e => ({ id: e.id, name: e.name }));
    return send(res, 200, { user, setupNeeded: !auth.manager, canSetup: !auth.manager && isLocal(req), employees, businessName: store.data?.settings?.businessName || '', logo: store.data?.settings?.logo || '' });
  }

  if (p === '/api/setup' && m === 'POST') {
    if (auth.manager) return send(res, 409, { error: 'כבר הוגדר' });
    if (!isLocal(req)) return send(res, 403, { error: 'ההגדרה הראשונית אפשרית רק מהמחשב שמריץ את השרת' });
    const b = await body(req);
    if (String(b.password || '').length < 6) return send(res, 400, { error: 'סיסמה של 6 תווים לפחות' });
    auth.manager = hashPw(b.password); writeJ(F.auth, auth);
    newSession(res, req, 'mgr');
    return send(res, 200, { user: { role: 'mgr', name: 'מנהל' } });
  }

  if (p === '/api/login' && m === 'POST') {
    if (limited(ip)) return send(res, 429, { error: 'יותר מדי ניסיונות. נסו שוב בעוד 15 דקות' });
    const b = await body(req);
    if (b.role === 'mgr') {
      if (!checkPw(b.password || '', auth.manager)) { fail(ip); return send(res, 401, { error: 'סיסמה שגויה' }); }
      fails.delete(ip); newSession(res, req, 'mgr');
      return send(res, 200, { user: { role: 'mgr', name: 'מנהל' } });
    }
    const e = store.data?.emps?.find(x => x.id === b.empId && x.active);
    if (!e || !checkPw(b.pin || '', auth.pins[e.id])) { fail(ip); return send(res, 401, { error: 'קוד שגוי' }); }
    fails.delete(ip); newSession(res, req, 'emp', e.id);
    return send(res, 200, { user: { role: 'emp', empId: e.id, name: e.name } });
  }

  if (p === '/api/logout' && m === 'POST') {
    const t = getToken(req); if (t) { delete sessions[sha(t)]; writeJ(F.sess, sessions); }
    res.setHeader('Set-Cookie', 'sid=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0');
    return send(res, 200, { ok: true });
  }

  if (!user) return send(res, 401, { error: 'נדרשת התחברות' });

  if (p === '/api/rev' && m === 'GET') return send(res, 200, { rev: store.rev });

  if (p === '/api/state' && m === 'GET') {
    if (user.role === 'mgr') return send(res, 200, { rev: store.rev, data: store.data, pinSet: Object.keys(auth.pins) });
    return send(res, 200, { rev: store.rev, data: forEmployee(store.data, user.empId) });
  }

  if (user.role !== 'mgr') return send(res, 403, { error: 'למנהל בלבד' });

  if (p === '/api/state' && m === 'PUT') {
    const b = await body(req);
    if (b.rev !== store.rev) return send(res, 409, { error: 'conflict', rev: store.rev, data: store.data, pinSet: Object.keys(auth.pins) });
    if (!validState(b.data)) return send(res, 400, { error: 'מבנה נתונים לא תקין' });
    delete b.data.exportedAt;
    store = { rev: store.rev + 1, data: b.data };
    writeData(store.data); writeJ(F.meta, { rev: store.rev });
    const day = path.join(DATA, 'backups', new Date().toISOString().slice(0, 10) + '.json');
    if (!fs.existsSync(day)) writeJ(day, store.data);                // one snapshot per day (same format as schedule.json)
    const ids = new Set(b.data.emps.map(e => e.id));                  // forget PINs of deleted employees
    let changed = false; for (const id in auth.pins) if (!ids.has(id)) { delete auth.pins[id]; changed = true; }
    if (changed) writeJ(F.auth, auth);
    return send(res, 200, { rev: store.rev });
  }

  if (p === '/api/pin' && m === 'POST') {
    const b = await body(req);
    if (!b.empId) return send(res, 400, { error: 'חסר עובד' });
    if (!b.pin) { delete auth.pins[b.empId]; dropSessions(s => s.empId === b.empId); }
    else if (!/^\d{4,8}$/.test(b.pin)) return send(res, 400, { error: 'קוד של 4–8 ספרות' });
    else auth.pins[b.empId] = hashPw(b.pin);
    writeJ(F.auth, auth);
    return send(res, 200, { pinSet: Object.keys(auth.pins) });
  }

  if (p === '/api/password' && m === 'POST') {
    const b = await body(req);
    if (!checkPw(b.old || '', auth.manager)) return send(res, 401, { error: 'הסיסמה הנוכחית שגויה' });
    if (String(b.password || '').length < 6) return send(res, 400, { error: 'סיסמה של 6 תווים לפחות' });
    auth.manager = hashPw(b.password); writeJ(F.auth, auth);
    const mine = sha(getToken(req));
    for (const k in sessions) if (sessions[k].role === 'mgr' && k !== mine) delete sessions[k];  // log out other manager devices
    writeJ(F.sess, sessions);
    return send(res, 200, { ok: true });
  }

  return send(res, 404, { error: 'not found' });
}

const INDEX = path.join(__dirname, 'index.html');
const server = http.createServer(async (req, res) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'same-origin');
  res.setHeader('X-Frame-Options', 'DENY');
  const url = new URL(req.url, 'http://x');
  if (TRUST_PROXY && String(req.headers['x-forwarded-proto'] || '').startsWith('http') && !isHttps(req) && url.pathname !== '/api/ping') {
    res.writeHead(301, { Location: 'https://' + req.headers.host + req.url }); return res.end();   // force HTTPS
  }
  if (isHttps(req)) res.setHeader('Strict-Transport-Security', 'max-age=31536000');
  try {
    if (url.pathname.startsWith('/api/')) return await api(req, res, url);
    if (req.method === 'GET' && (url.pathname === '/' || url.pathname === '/index.html')) {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache',
        'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data: blob:; connect-src 'self' https://*.supabase.co; frame-ancestors 'none'; base-uri 'none'; form-action 'self'" });
      return fs.createReadStream(INDEX).pipe(res);
    }
    send(res, 404, { error: 'not found' });
  } catch (e) {
    if (!res.headersSent) send(res, e.code || 500, { error: e.code ? e.message : 'שגיאת שרת' });
    if (!e.code) console.error(e);
  }
});

server.listen(PORT, HOST, () => {
  console.log(`\nסידור עבודה – השרת פועל`);
  console.log(`  במחשב הזה:  http://localhost:${PORT}`);
  if (HOST === '0.0.0.0') for (const ifs of Object.values(os.networkInterfaces())) for (const i of ifs || [])
    if (i.family === 'IPv4' && !i.internal) console.log(`  בנייד (אותה רשת Wi-Fi):  http://${i.address}:${PORT}`);
  if (!auth.manager) console.log(`\n  כניסה ראשונה: פתחו את http://localhost:${PORT} במחשב הזה והגדירו סיסמת מנהל.`);
  console.log(`  קובץ הנתונים: ${FILE}`);
  console.log(`  כניסות וגיבויים: ${DATA}\n`);
});
