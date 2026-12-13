import express from 'express';
import cookieParser from 'cookie-parser';
import cors from 'cors';
import { DatabaseSync } from 'node:sqlite';
import { randomBytes, scrypt as scryptCallback, timingSafeEqual, createHmac } from 'node:crypto';
import { promisify } from 'node:util';
import { mkdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';

const scrypt = promisify(scryptCallback);
const app = express();
const port = Number(process.env.PORT || 3100);
const sessionSecret = process.env.SESSION_SECRET || '';
const dbPath = resolve(process.env.DATABASE_PATH || './data/leadlurex.db');
mkdirSync(dirname(dbPath), { recursive: true });
const db = new DatabaseSync(dbPath);
db.exec('PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;');
db.exec(`CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY,email TEXT NOT NULL UNIQUE,name TEXT NOT NULL,password_hash TEXT NOT NULL,plan TEXT NOT NULL DEFAULT 'free',created_at TEXT NOT NULL DEFAULT (datetime('now')));
CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY,user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,expires_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS saved_leads(user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,lead_id TEXT NOT NULL,payload TEXT NOT NULL,created_at TEXT NOT NULL DEFAULT (datetime('now')),PRIMARY KEY(user_id,lead_id));
CREATE TABLE IF NOT EXISTS searches(id TEXT PRIMARY KEY,user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,query TEXT NOT NULL,result_count INTEGER NOT NULL,created_at TEXT NOT NULL DEFAULT (datetime('now')));
CREATE INDEX IF NOT EXISTS idx_sessions_exp ON sessions(expires_at);CREATE INDEX IF NOT EXISTS idx_searches_user ON searches(user_id,created_at);`);

app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use(cors({ origin: process.env.APP_ORIGIN || 'http://localhost:5173', credentials: true }));
app.use(express.json({ limit: '32kb' }));
app.use(cookieParser());
const limits = new Map<string, { count: number; start: number }>();
app.use('/api', (req, res, next) => {
  const key = req.ip || 'unknown', now = Date.now(), entry = limits.get(key);
  if (!entry || now - entry.start > 60000) limits.set(key, { count: 1, start: now });
  else if (++entry.count > 120) return res.status(429).json({ error: 'Too many requests. Try again shortly.' });
  next();
});
if (!sessionSecret || sessionSecret.length < 32) console.warn('SESSION_SECRET is unset or too short; set a random secret of at least 32 characters before deployment.');
const cookieName = 'll_session';
const digest = (s: string) => createHmac('sha256', sessionSecret || 'development-only-change-me').update(s).digest('hex');
function isRecord(value: unknown): value is Record<string, any> { return typeof value === 'object' && value !== null && !Array.isArray(value); }
function authInput(value: unknown, registration = false) {
  if (!isRecord(value)) return null;
  const email = typeof value.email === 'string' ? value.email.trim().toLowerCase() : '';
  const password = typeof value.password === 'string' ? value.password : '';
  const name = typeof value.name === 'string' ? value.name.trim() : '';
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254 || password.length < 8 || password.length > 128) return null;
  if (registration && (name.length < 2 || name.length > 80)) return null;
  return { email, password, name };
}
function optionalUser(req: express.Request) {
  const token = req.cookies?.[cookieName];
  if (!token) return null;
  return (db.prepare('SELECT u.id,u.email,u.name,u.plan FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>?').get(digest(token), Date.now()) as { id: string; email: string; name: string; plan: string } | undefined) || null;
}
function requireUser(req: express.Request, res: express.Response, next: express.NextFunction) {
  const user = optionalUser(req);
  if (!user) return res.status(401).json({ error: 'Sign in to use your workspace.' });
  (req as any).user = user;
  next();
}
function issueSession(userId: string, res: express.Response) {
  const token = randomBytes(32).toString('base64url'), expires = Date.now() + 30 * 86400000;
  db.prepare('INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)').run(digest(token), userId, expires);
  res.cookie(cookieName, token, { httpOnly: true, secure: process.env.NODE_ENV === 'production', sameSite: 'lax', path: '/', maxAge: 30 * 86400000 });
}

app.get('/api/health', (_req, res) => res.json({ ok: true, providers: { googlePlaces: !!process.env.GOOGLE_PLACES_API_KEY, gemini: !!process.env.GEMINI_API_KEY, shopify: !!(process.env.SHOPIFY_PLUS_CHECKOUT_URL && process.env.SHOPIFY_WEBHOOK_SECRET) } }));
app.get('/api/auth/me', (req, res) => { const u = optionalUser(req); res.json({ user: u ? { email: u.email, name: u.name, plan: u.plan } : null }); });
app.post('/api/auth/register', async (req, res) => {
  const p = authInput(req.body, true);
  if (!p) return res.status(400).json({ error: 'Enter a valid name, email, and password of at least 8 characters.' });
  const id = randomBytes(16).toString('hex'), salt = randomBytes(16).toString('hex');
  const hash = await scrypt(p.password, salt, 64) as Buffer;
  try { db.prepare('INSERT INTO users(id,email,name,password_hash) VALUES(?,?,?,?)').run(id, p.email, p.name, `${salt}:${hash.toString('hex')}`); }
  catch { return res.status(409).json({ error: 'An account with this email already exists.' }); }
  issueSession(id, res);
  res.status(201).json({ user: { email: p.email, name: p.name, plan: 'free' } });
});
app.post('/api/auth/login', async (req, res) => {
  const p = authInput(req.body);
  if (!p) return res.status(400).json({ error: 'Enter a valid email and password.' });
  const u = db.prepare('SELECT id,email,name,password_hash,plan FROM users WHERE email=?').get(p.email) as { id: string; email: string; name: string; password_hash: string; plan: string } | undefined;
  if (!u) return res.status(401).json({ error: 'Email or password is incorrect.' });
  const [salt, old] = u.password_hash.split(':');
  const check = await scrypt(p.password, salt, 64) as Buffer, stored = Buffer.from(old, 'hex');
  if (check.length !== stored.length || !timingSafeEqual(check, stored)) return res.status(401).json({ error: 'Email or password is incorrect.' });
  issueSession(u.id, res);
  res.json({ user: { email: u.email, name: u.name, plan: u.plan } });
});
app.post('/api/auth/logout', (req, res) => {
  const token = req.cookies?.[cookieName];
  if (token) db.prepare('DELETE FROM sessions WHERE token_hash=?').run(digest(token));
  res.clearCookie(cookieName, { httpOnly: true, secure: process.env.NODE_ENV === 'production', sameSite: 'lax', path: '/' });
  res.json({ ok: true });
});

async function interpretQuery(query: string) {
  if (!process.env.GEMINI_API_KEY) return { searchQuery: query, terms: query };
  const model = process.env.GEMINI_MODEL || 'gemini-2.0-flash';
  try {
    const r = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent?key=${encodeURIComponent(process.env.GEMINI_API_KEY)}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ systemInstruction: { parts: [{ text: 'Extract the business type and geographic area from the user search. Return only JSON with keys searchQuery and terms. searchQuery must be a concise query for Google Places text search. terms is a short label. Never add facts or invent locations.' }] }, contents: [{ parts: [{ text: query }] }], generationConfig: { responseMimeType: 'application/json', temperature: 0 } }) });
    if (!r.ok) throw Error('Gemini request failed');
    const j: any = await r.json(), o = JSON.parse(j.candidates?.[0]?.content?.parts?.[0]?.text || '{}');
    return { searchQuery: String(o.searchQuery || query).slice(0, 400), terms: String(o.terms || query).slice(0, 100) };
  } catch { return { searchQuery: query, terms: query }; }
}
async function placesSearch(query: string) {
  if (!process.env.GOOGLE_PLACES_API_KEY) throw Error('Business search is not configured yet. Add a restricted Google Places API key (Places API (New)) to GOOGLE_PLACES_API_KEY. No sample or invented businesses are shown.');
  const r = await fetch('https://places.googleapis.com/v1/places:searchText', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Goog-Api-Key': process.env.GOOGLE_PLACES_API_KEY, 'X-Goog-FieldMask': 'places.id,places.displayName,places.formattedAddress,places.primaryTypeDisplayName,places.nationalPhoneNumber,places.websiteUri,places.googleMapsUri,places.businessStatus,places.editorialSummary' }, body: JSON.stringify({ textQuery: query, pageSize: 20 }) });
  if (!r.ok) throw Error(r.status === 429 ? 'Business directory rate limit reached. Try again later.' : `Business provider returned an error (${r.status}). Check the API key and Places API access.`);
  const d: any = await r.json();
  return (d.places || []).map((p: any) => ({ id: String(p.id), name: p.displayName?.text || 'Not Available', website: p.websiteUri || '', industry: p.primaryTypeDisplayName?.text || '', location: p.formattedAddress || '', address: p.formattedAddress || '', phone: p.nationalPhoneNumber || '', email: '', employees: '', source: 'Google Places', status: p.businessStatus || 'Provider listing · not independently verified', summary: p.editorialSummary?.text || '', score: null }));
}
app.post('/api/leads/search', requireUser, async (req, res) => {
  const user = (req as any).user as { id: string; plan: string }, query = isRecord(req.body) && typeof req.body.query === 'string' ? req.body.query.trim() : '';
  if (query.length < 3 || query.length > 500) return res.status(400).json({ error: 'Add a clear business search of at least 3 characters.' });
  if (user.plan !== 'plus') { const today = new Date().toISOString().slice(0, 10); const count = (db.prepare('SELECT COUNT(*) AS n FROM searches WHERE user_id=? AND created_at>=?').get(user.id, today) as { n: number }).n; if (count >= 1) return res.status(403).json({ error: 'You’ve reached today’s free search. Come back tomorrow or explore Plus for more room to discover.' }); }
  try { const parsed = await interpretQuery(query); let leads = await placesSearch(parsed.searchQuery); if (user.plan !== 'plus') leads = leads.slice(0, 10); db.prepare('INSERT INTO searches(id,user_id,query,result_count) VALUES(?,?,?,?)').run(randomBytes(12).toString('hex'), user.id, query, leads.length); res.json({ leads, message: leads.length ? `Found ${leads.length} businesses from Google Places.` : 'No matching business listings found. Try a broader search.' }); }
  catch (e) { res.status(503).json({ error: e instanceof Error ? e.message : 'Business discovery is temporarily unavailable.' }); }
});
app.get('/api/leads/saved', requireUser, (req, res) => { const u = (req as any).user; const rows = db.prepare('SELECT payload,created_at FROM saved_leads WHERE user_id=? ORDER BY created_at DESC').all(u.id) as { payload: string; created_at: string }[]; res.json({ leads: rows.map(r => ({ ...JSON.parse(r.payload), savedAt: r.created_at })) }); });
app.post('/api/leads/save', requireUser, (req, res) => {
  const u = (req as any).user, lead = isRecord(req.body) && isRecord(req.body.lead) ? req.body.lead : null;
  if (!lead || typeof lead.id !== 'string' || !lead.id.trim() || lead.id.length > 300 || typeof lead.name !== 'string' || !lead.name.trim() || lead.name.length > 200) return res.status(400).json({ error: 'Business record is invalid.' });
  const existing = (db.prepare('SELECT COUNT(*) AS n FROM saved_leads WHERE user_id=?').get(u.id) as { n: number }).n;
  if (u.plan !== 'plus' && existing >= 25) return res.status(403).json({ error: 'Your free plan holds up to 25 saved businesses. Explore Plus to keep building your pipeline.' });
  db.prepare('INSERT OR IGNORE INTO saved_leads(user_id,lead_id,payload) VALUES(?,?,?)').run(u.id, lead.id, JSON.stringify(lead)); res.status(201).json({ ok: true });
});
app.delete('/api/leads/saved/:id', requireUser, (req, res) => { const u = (req as any).user; db.prepare('DELETE FROM saved_leads WHERE user_id=? AND lead_id=?').run(u.id, req.params.id); res.json({ ok: true }); });
app.get('/api/searches', requireUser, (req, res) => { const u = (req as any).user; res.json({ searches: db.prepare('SELECT id,query,result_count,created_at FROM searches WHERE user_id=? ORDER BY created_at DESC LIMIT 50').all(u.id) }); });
app.post('/api/ai/outreach', requireUser, async (req, res) => {
  if (!process.env.GEMINI_API_KEY) return res.status(503).json({ error: 'AI outreach needs a server-side GEMINI_API_KEY.' });
  const body = req.body, business = isRecord(body) && typeof body.business === 'string' ? body.business : '', lead = isRecord(body) && isRecord(body.lead) ? body.lead : null;
  if (business.length > 1200 || !lead || typeof lead.name !== 'string' || lead.name.length > 200) return res.status(400).json({ error: 'Provide your business and a valid prospect.' });
  const model = process.env.GEMINI_MODEL || 'gemini-2.0-flash';
  try { const r = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent?key=${encodeURIComponent(process.env.GEMINI_API_KEY)}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ systemInstruction: { parts: [{ text: 'Write a concise, personalized B2B cold email using only facts in provided input. Never invent personal names, contact details, or business claims. If prospect context is limited, use a neutral but relevant opening. Return JSON with subject, opening, message, callToAction.' }] }, contents: [{ parts: [{ text: JSON.stringify({ business, lead }) }] }], generationConfig: { responseMimeType: 'application/json', temperature: 0.6 } }) }); if (!r.ok) throw Error(); const d: any = await r.json(); res.json(JSON.parse(d.candidates[0].content.parts[0].text)); }
  catch { res.status(503).json({ error: 'Outreach generation is temporarily unavailable.' }); }
});
app.post('/api/billing/checkout', requireUser, (_req, res) => { if (!process.env.SHOPIFY_PLUS_CHECKOUT_URL) return res.status(503).json({ error: 'Shopify checkout is not configured. Set up Shopify subscriptions, a hosted checkout URL, and verified subscription webhooks first.' }); res.json({ url: process.env.SHOPIFY_PLUS_CHECKOUT_URL }); });
app.post('/api/webhooks/shopify', express.raw({ type: 'application/json', limit: '1mb' }), (req, res) => {
  const secret = process.env.SHOPIFY_WEBHOOK_SECRET, signature = req.get('x-shopify-hmac-sha256'); if (!secret || !signature) return res.status(503).send('Shopify webhook is not configured');
  const expected = createHmac('sha256', secret).update(req.body).digest('base64'), a = Buffer.from(expected), b = Buffer.from(signature);
  if (a.length !== b.length || !timingSafeEqual(a, b)) return res.status(401).send('Invalid signature');
  res.status(202).send('Verified webhook received; subscription mapping requires a configured billing contract.');
});
app.use((err: unknown, _req: express.Request, res: express.Response, next: express.NextFunction) => { console.error('API request failed:', err); if (res.headersSent) return next(err); res.status(500).json({ error: 'Server error. Please try again.' }); });
app.use(express.static(resolve('dist')));
app.get('*all', (req, res, next) => { if (req.path.startsWith('/api/')) return next(); res.sendFile(resolve('dist/index.html')); });
app.listen(port, () => console.log(`LeadLurex server listening on http://localhost:${port}`));
