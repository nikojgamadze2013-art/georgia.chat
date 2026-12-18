const express = require('express'), { DatabaseSync } = require('node:sqlite'), crypto = require('crypto'), path = require('path');
const db = new DatabaseSync(process.env.DB_PATH || path.join(__dirname, 'database.db'));
db.exec(`
CREATE TABLE IF NOT EXISTS accounts(id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, salt TEXT NOT NULL, hash TEXT NOT NULL, avatar TEXT, bio TEXT DEFAULT '', created INTEGER);
CREATE TABLE IF NOT EXISTS tokens(token TEXT PRIMARY KEY, user_id INTEGER);
CREATE TABLE IF NOT EXISTS friends(user_id INTEGER, friend_id INTEGER, PRIMARY KEY(user_id, friend_id));
CREATE TABLE IF NOT EXISTS messages(id INTEGER PRIMARY KEY AUTOINCREMENT, from_id INTEGER, to_id INTEGER, text TEXT, created INTEGER);
CREATE TABLE IF NOT EXISTS likes(post_id INTEGER, user_id INTEGER, PRIMARY KEY(post_id, user_id));
CREATE TABLE IF NOT EXISTS comments(id INTEGER PRIMARY KEY AUTOINCREMENT, post_id INTEGER, user_id INTEGER, text TEXT, created INTEGER);
CREATE TABLE IF NOT EXISTS posts(id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, text TEXT, image TEXT, created INTEGER);
`);
for (const m of ["ALTER TABLE accounts ADD COLUMN banner TEXT","ALTER TABLE accounts ADD COLUMN views INTEGER DEFAULT 0","ALTER TABLE posts ADD COLUMN kind TEXT DEFAULT 'post'","ALTER TABLE posts ADD COLUMN video_id INTEGER"]) { try { db.exec(m); } catch {} }
db.exec(`
CREATE TABLE IF NOT EXISTS videos(id INTEGER PRIMARY KEY AUTOINCREMENT, mime TEXT, data BLOB);
CREATE TABLE IF NOT EXISTS saves(user_id INTEGER, post_id INTEGER, PRIMARY KEY(user_id, post_id));
CREATE TABLE IF NOT EXISTS pages(id INTEGER PRIMARY KEY AUTOINCREMENT, owner_id INTEGER, name TEXT, descr TEXT, created INTEGER);
CREATE TABLE IF NOT EXISTS page_follows(page_id INTEGER, user_id INTEGER, PRIMARY KEY(page_id, user_id));
`);
const app = express();
app.use(express.json({ limit: '3mb' }));
app.use(express.static(path.join(__dirname, 'public')));
const hash = (p, s) => crypto.scryptSync(p, s, 32).toString('hex');
const wrap = f => (q, r) => { try { f(q, r); } catch (e) { r.status(400).json({ error: e.message }); } };
const err = (r, c, m) => r.status(c).json({ error: m });
function auth(q, r, n) {
  const t = (q.headers.authorization || '').replace('Bearer ', '');
  const row = db.prepare('SELECT user_id FROM tokens WHERE token=?').get(t);
  if (!row) return err(r, 401, 'გაიარეთ ავტორიზაცია');
  q.uid = row.user_id; q.tok = t; n();
}
const login = uid => { const t = crypto.randomBytes(24).toString('hex'); db.prepare('INSERT INTO tokens VALUES(?,?)').run(t, uid); return t; };
const isFriend = (a, b) => !!db.prepare('SELECT 1 FROM friends WHERE user_id=? AND friend_id=?').get(a, b);

app.post('/api/register', wrap((q, r) => {
  const u = (q.body.username || '').trim(), p = q.body.password || '';
  if (u.length < 3 || u.length > 20) return err(r, 400, 'სახელი: 3-20 სიმბოლო');
  if (p.length < 6) return err(r, 400, 'პაროლი: მინიმუმ 6 სიმბოლო');
  if (db.prepare('SELECT 1 FROM accounts WHERE username=?').get(u)) return err(r, 400, 'ეს სახელი დაკავებულია');
  const salt = crypto.randomBytes(16).toString('hex');
  const id = db.prepare('INSERT INTO accounts(username,salt,hash,created) VALUES(?,?,?,?)').run(u, salt, hash(p, salt), Date.now()).lastInsertRowid;
  r.json({ token: login(id) });
}));
app.post('/api/login', wrap((q, r) => {
  const a = db.prepare('SELECT * FROM accounts WHERE username=?').get((q.body.username || '').trim());
  if (!a || a.hash !== hash(q.body.password || '', a.salt)) return err(r, 401, 'არასწორი სახელი ან პაროლი');
  r.json({ token: login(a.id) });
}));
app.get('/video/:id', (q, r) => {
  const v = db.prepare('SELECT mime,data FROM videos WHERE id=?').get(+q.params.id);
  if (!v) return r.sendStatus(404);
  const b = Buffer.from(v.data), n = b.length, m = /bytes=(\d*)-(\d*)/.exec(q.headers.range || '');
  if (m) { const st = +m[1] || 0, en = m[2] ? Math.min(+m[2], n - 1) : n - 1;
    r.status(206).set({ 'Content-Range': `bytes ${st}-${en}/${n}`, 'Accept-Ranges': 'bytes', 'Content-Length': en - st + 1, 'Content-Type': v.mime }).end(b.subarray(st, en + 1)); }
  else r.set({ 'Content-Type': v.mime, 'Content-Length': n, 'Accept-Ranges': 'bytes' }).end(b);
});
app.use('/api', auth);
app.get('/api/me', (q, r) => r.json(db.prepare('SELECT id,username,avatar,banner,bio,views FROM accounts WHERE id=?').get(q.uid)));
app.put('/api/me', wrap((q, r) => {
  const { avatar, bio, banner } = q.body;
  if (banner !== undefined) db.prepare('UPDATE accounts SET banner=? WHERE id=?').run(String(banner).slice(0, 700000), q.uid);
  if (avatar !== undefined) db.prepare('UPDATE accounts SET avatar=? WHERE id=?').run(String(avatar).slice(0, 400000), q.uid);
  if (bio !== undefined) db.prepare('UPDATE accounts SET bio=? WHERE id=?').run(String(bio).slice(0, 200), q.uid);
  r.json({ ok: 1 });
}));
app.post('/api/logout', (q, r) => { db.prepare('DELETE FROM tokens WHERE token=?').run(q.tok); r.json({ ok: 1 }); });
app.get('/api/users', (q, r) => r.json(db.prepare(
  `SELECT a.id,a.username,a.avatar,a.bio,EXISTS(SELECT 1 FROM friends f WHERE f.user_id=? AND f.friend_id=a.id) AS friend
   FROM accounts a WHERE a.id!=? AND a.username LIKE ? ORDER BY a.id DESC LIMIT 50`).all(q.uid, q.uid, '%' + (q.query.q || '') + '%')));
app.get('/api/friends', (q, r) => r.json(db.prepare(
  'SELECT a.id,a.username,a.avatar,a.bio,1 AS friend FROM friends f JOIN accounts a ON a.id=f.friend_id WHERE f.user_id=?').all(q.uid)));
app.post('/api/friends/:id', wrap((q, r) => {
  const f = +q.params.id;
  if (f === q.uid || !db.prepare('SELECT 1 FROM accounts WHERE id=?').get(f)) return err(r, 400, 'არასწორი მომხმარებელი');
  if (isFriend(q.uid, f)) db.prepare('DELETE FROM friends WHERE (user_id=? AND friend_id=?) OR (user_id=? AND friend_id=?)').run(q.uid, f, f, q.uid);
  else { const i = db.prepare('INSERT OR IGNORE INTO friends VALUES(?,?)'); i.run(q.uid, f); i.run(f, q.uid); }
  r.json({ friend: isFriend(q.uid, f) });
}));
app.get('/api/messages/:id', (q, r) => {
  const o = +q.params.id;
  r.json(db.prepare('SELECT id,from_id,text,created FROM messages WHERE (from_id=? AND to_id=?) OR (from_id=? AND to_id=?) ORDER BY id DESC LIMIT 100').all(q.uid, o, o, q.uid).reverse());
});
app.post('/api/messages/:id', wrap((q, r) => {
  const o = +q.params.id, t = (q.body.text || '').trim().slice(0, 1000);
  if (!t) return err(r, 400, 'ცარიელი შეტყობინება');
  if (!isFriend(q.uid, o)) return err(r, 403, 'ჯერ დაამატეთ მეგობრად');
  db.prepare('INSERT INTO messages(from_id,to_id,text,created) VALUES(?,?,?,?)').run(q.uid, o, t, Date.now());
  r.json({ ok: 1 });
}));
app.get('/api/posts', (q, r) => {
  let w = 'p.kind=?', a = [q.query.kind === 'reel' ? 'reel' : 'post'];
  if (q.query.saved) { w = 'p.id IN (SELECT post_id FROM saves WHERE user_id=?)'; a = [q.uid]; }
  else if (q.query.user) { w += ' AND p.user_id=?'; a.push(+q.query.user); }
  r.json(db.prepare(`SELECT p.id,p.user_id,p.text,p.image,p.video_id,p.created,a.username,a.avatar,
   (SELECT COUNT(*) FROM likes l WHERE l.post_id=p.id) AS likes,
   EXISTS(SELECT 1 FROM likes l WHERE l.post_id=p.id AND l.user_id=?) AS liked,
   EXISTS(SELECT 1 FROM saves s WHERE s.post_id=p.id AND s.user_id=?) AS saved,
   (SELECT COUNT(*) FROM comments c WHERE c.post_id=p.id) AS ccount
   FROM posts p JOIN accounts a ON a.id=p.user_id WHERE ${w} ORDER BY p.id DESC LIMIT 40`).all(q.uid, q.uid, ...a));
});
app.post('/api/posts/:id/like', (q, r) => {
  const id = +q.params.id;
  if (db.prepare('SELECT 1 FROM likes WHERE post_id=? AND user_id=?').get(id, q.uid)) db.prepare('DELETE FROM likes WHERE post_id=? AND user_id=?').run(id, q.uid);
  else db.prepare('INSERT INTO likes VALUES(?,?)').run(id, q.uid);
  r.json({ liked: !!db.prepare('SELECT 1 FROM likes WHERE post_id=? AND user_id=?').get(id, q.uid), count: db.prepare('SELECT COUNT(*) AS n FROM likes WHERE post_id=?').get(id).n });
});
app.get('/api/posts/:id/comments', (q, r) => r.json(db.prepare(
  'SELECT c.id,c.user_id,c.text,c.created,a.username,a.avatar FROM comments c JOIN accounts a ON a.id=c.user_id WHERE c.post_id=? ORDER BY c.id').all(+q.params.id)));
app.post('/api/posts/:id/comments', wrap((q, r) => {
  const t = (q.body.text || '').trim().slice(0, 500);
  if (!t) return err(r, 400, 'ცარიელი კომენტარი');
  db.prepare('INSERT INTO comments(post_id,user_id,text,created) VALUES(?,?,?,?)').run(+q.params.id, q.uid, t, Date.now());
  r.json({ ok: 1 });
}));
app.post('/api/posts', wrap((q, r) => {
  const t = (q.body.text || '').trim().slice(0, 1000), img = q.body.image ? String(q.body.image).slice(0, 1500000) : null;
  if (!t && !img) return err(r, 400, 'დაწერეთ რამე ან დაამატეთ ფოტო');
  db.prepare('INSERT INTO posts(user_id,text,image,created) VALUES(?,?,?,?)').run(q.uid, t, img, Date.now());
  r.json({ ok: 1 });
}));
app.delete('/api/posts/:id', (q, r) => { const d = db.prepare('DELETE FROM posts WHERE id=? AND user_id=?').run(+q.params.id, q.uid); if (d.changes) { db.prepare('DELETE FROM likes WHERE post_id=?').run(+q.params.id); db.prepare('DELETE FROM comments WHERE post_id=?').run(+q.params.id); db.prepare('DELETE FROM saves WHERE post_id=?').run(+q.params.id); db.exec('DELETE FROM videos WHERE id NOT IN (SELECT video_id FROM posts WHERE video_id IS NOT NULL)'); } r.json({ ok: 1 }); });
app.post('/api/posts/:id/save', (q, r) => {
  const id = +q.params.id, has = db.prepare('SELECT 1 FROM saves WHERE user_id=? AND post_id=?').get(q.uid, id);
  if (has) db.prepare('DELETE FROM saves WHERE user_id=? AND post_id=?').run(q.uid, id); else db.prepare('INSERT INTO saves VALUES(?,?)').run(q.uid, id);
  r.json({ saved: !has });
});
app.post('/api/posts/:id/share', wrap((q, r) => {
  const p = db.prepare('SELECT p.*,a.username FROM posts p JOIN accounts a ON a.id=p.user_id WHERE p.id=?').get(+q.params.id);
  if (!p) return err(r, 404, 'პოსტი ვერ მოიძებნა');
  db.prepare("INSERT INTO posts(user_id,text,image,video_id,kind,created) VALUES(?,?,?,?,'post',?)").run(q.uid, ('🔁 ' + p.username + ': ' + (p.text || '')).slice(0, 1000), p.image, p.video_id, Date.now());
  r.json({ ok: 1 });
}));
app.post('/api/reels', express.raw({ type: '*/*', limit: '12mb' }), wrap((q, r) => {
  const mime = q.headers['content-type'] || '';
  if (!mime.startsWith('video/') || !q.body || !q.body.length) return err(r, 400, 'აირჩიეთ ვიდეო ფაილი');
  const vid = db.prepare('INSERT INTO videos(mime,data) VALUES(?,?)').run(mime, q.body).lastInsertRowid;
  db.prepare("INSERT INTO posts(user_id,text,kind,video_id,created) VALUES(?,?,'reel',?,?)").run(q.uid, String(q.query.t || '').slice(0, 300), vid, Date.now());
  r.json({ ok: 1 });
}));
app.get('/api/users/:id', (q, r) => {
  const id = +q.params.id, u = db.prepare('SELECT id,username,avatar,banner,bio,views FROM accounts WHERE id=?').get(id);
  if (!u) return err(r, 404, 'მომხმარებელი ვერ მოიძებნა');
  if (id !== q.uid) db.prepare('UPDATE accounts SET views=COALESCE(views,0)+1 WHERE id=?').run(id);
  r.json({ ...u, views: u.views || 0, friends: db.prepare('SELECT COUNT(*) AS n FROM friends WHERE user_id=?').get(id).n, friend: isFriend(q.uid, id) ? 1 : 0 });
});
app.get('/api/pages', (q, r) => r.json(db.prepare(
  `SELECT g.id,g.name,g.descr,a.username AS owner,(SELECT COUNT(*) FROM page_follows f WHERE f.page_id=g.id) AS followers,
   EXISTS(SELECT 1 FROM page_follows f WHERE f.page_id=g.id AND f.user_id=?) AS followed
   FROM pages g JOIN accounts a ON a.id=g.owner_id ORDER BY followed DESC, g.id DESC`).all(q.uid)));
app.post('/api/pages', wrap((q, r) => {
  const n = (q.body.name || '').trim().slice(0, 40);
  if (!n) return err(r, 400, 'შეიყვანეთ გვერდის სახელი');
  const id = db.prepare('INSERT INTO pages(owner_id,name,descr,created) VALUES(?,?,?,?)').run(q.uid, n, String(q.body.descr || '').slice(0, 120), Date.now()).lastInsertRowid;
  db.prepare('INSERT INTO page_follows VALUES(?,?)').run(id, q.uid); r.json({ ok: 1 });
}));
app.post('/api/pages/:id/follow', (q, r) => {
  const id = +q.params.id;
  if (db.prepare('SELECT 1 FROM page_follows WHERE page_id=? AND user_id=?').get(id, q.uid)) db.prepare('DELETE FROM page_follows WHERE page_id=? AND user_id=?').run(id, q.uid);
  else db.prepare('INSERT INTO page_follows VALUES(?,?)').run(id, q.uid);
  r.json({ ok: 1 });
});
app.post('/api/password', wrap((q, r) => {
  const a = db.prepare('SELECT * FROM accounts WHERE id=?').get(q.uid), n = q.body.new || '';
  if (a.hash !== hash(q.body.old || '', a.salt)) return err(r, 400, 'ძველი პაროლი არასწორია');
  if (n.length < 6) return err(r, 400, 'ახალი პაროლი: მინიმუმ 6 სიმბოლო');
  const sl = crypto.randomBytes(16).toString('hex');
  db.prepare('UPDATE accounts SET salt=?,hash=? WHERE id=?').run(sl, hash(n, sl), q.uid); r.json({ ok: 1 });
}));
app.listen(process.env.PORT || 3000, () => console.log('Georgian Chat გაშვებულია'));
