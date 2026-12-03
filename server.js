/*
 * MediChain 로컬 원장 서버 (Node.js 기본 모듈만 사용, 추가 설치 없음)
 *  - 이 폴더의 화면 파일(index.html 등)을 제공합니다.
 *  - /api : 문서 읽기·쓰기·조회·잠금(lease)  /api/events : 변경 알림(SSE)
 *  - 데이터는 data/store.json 에 저장되고, 원장 블록은 data/ledger.jsonl 에도 덧붙여 기록됩니다.
 *
 * 실행:  node server.js            → http://localhost:8080
 *        PORT=9000 node server.js   → 포트 변경
 *        node server.js --lan       → 같은 망의 다른 PC에서도 접속 허용 (아래 README 주의사항 참고)
 */
'use strict';
const http = require('http');
const fs = require('fs');
const path = require('path');

const ROOT = __dirname;
const DATA = path.join(ROOT, 'data');
const STORE = path.join(DATA, 'store.json');
const LEDGER_LOG = path.join(DATA, 'ledger.jsonl');
const PORT = Number(process.env.PORT) || 8080;
const HOST = process.argv.includes('--lan') ? '0.0.0.0' : '127.0.0.1';
const MAX_BODY = 2 * 1024 * 1024;
const MAX_DOC = 256 * 1024;

fs.mkdirSync(DATA, { recursive: true });

/* ---------- 저장소 ---------- */
let docs = new Map(); // path -> { data, version, updatedAt }
try {
  const raw = JSON.parse(fs.readFileSync(STORE, 'utf8'));
  for (const [k, v] of Object.entries(raw.docs || {})) docs.set(k, v);
  console.log(`[store] ${docs.size}개 문서를 불러왔습니다`);
} catch (e) {
  if (e.code !== 'ENOENT') { console.error('[store] store.json 을 읽지 못했습니다:', e.message); process.exit(1); }
  console.log('[store] 새 데이터 폴더로 시작합니다');
}
let dirty = false, saving = false;
function scheduleSave() { dirty = true; }
setInterval(() => {
  if (!dirty || saving) return;
  saving = true; dirty = false;
  const tmp = STORE + '.tmp';
  const body = JSON.stringify({ savedAt: new Date().toISOString(), docs: Object.fromEntries(docs) });
  fs.writeFile(tmp, body, err => {
    if (err) { console.error('[store] 저장 실패:', err.message); saving = false; dirty = true; return; }
    fs.rename(tmp, STORE, err2 => { if (err2) { console.error('[store] 저장 실패:', err2.message); dirty = true; } saving = false; });
  });
}, 1000);
function flushSync() {
  try { fs.writeFileSync(STORE, JSON.stringify({ savedAt: new Date().toISOString(), docs: Object.fromEntries(docs) })); } catch (_) {}
}
process.on('SIGINT', () => { flushSync(); console.log('\n[store] 저장 후 종료합니다'); process.exit(0); });
process.on('SIGTERM', () => { flushSync(); process.exit(0); });

const leases = new Map(); // path -> { holder, exp }

/* ---------- 경로 규칙 (아티팩트 DB와 같은 문법) ---------- */
const SEG = /^[A-Za-z0-9_\-.~:@+ㄱ-힝]{1,200}$/;
function segs(p) {
  if (typeof p !== 'string' || !p || p.length > 1000) throw bad('경로가 올바르지 않습니다');
  const s = p.split('/');
  if (s.length > 16 || s.some(x => !SEG.test(x) || x === '.' || x === '..')) throw bad('경로가 올바르지 않습니다: ' + p);
  return s;
}
const docPath = p => { if (segs(p).length % 2) throw bad('문서 경로는 짝수 개 구간이어야 합니다: ' + p); return p; };
const collPath = p => { if (!(segs(p).length % 2)) throw bad('컬렉션 경로는 홀수 개 구간이어야 합니다: ' + p); return p; };
function bad(message, code = 'invalid_argument') { const e = new Error(message); e.code = code; return e; }

const clone = v => JSON.parse(JSON.stringify(v));
function merge(dst, src) {
  for (const [k, v] of Object.entries(src)) {
    if (v && typeof v === 'object' && !Array.isArray(v) && dst[k] && typeof dst[k] === 'object' && !Array.isArray(dst[k])) merge(dst[k], v);
    else dst[k] = v;
  }
  return dst;
}
function checkBody(d) {
  if (!d || typeof d !== 'object' || Array.isArray(d)) throw bad('문서 내용은 객체여야 합니다');
  if (JSON.stringify(d).length > MAX_DOC) throw bad('문서가 256KB를 넘습니다');
}

/* ---------- 변경 알림 (SSE) ---------- */
const clients = new Set();
function notify(p) {
  const msg = `data: ${JSON.stringify({ path: p })}\n\n`;
  for (const res of clients) res.write(msg);
}
setInterval(() => { for (const res of clients) res.write(': ping\n\n'); }, 20000);

function write(p, data) {
  const cur = docs.get(p);
  docs.set(p, { data, version: (cur ? cur.version : 0) + 1, updatedAt: Date.now() });
  if (p.startsWith('ledger/') && !cur) fs.appendFile(LEDGER_LOG, JSON.stringify(data) + '\n', () => {});
  scheduleSave(); notify(p);
}

/* ---------- 조회 ---------- */
const OPS = {
  '==': (a, b) => a === b, '!=': (a, b) => a !== b, '<': (a, b) => a < b, '<=': (a, b) => a <= b, '>': (a, b) => a > b, '>=': (a, b) => a >= b,
  'in': (a, b) => Array.isArray(b) && b.includes(a), 'not-in': (a, b) => Array.isArray(b) && !b.includes(a),
  'array-contains': (a, b) => Array.isArray(a) && a.includes(b)
};
function query({ collection, where = [], orderBy = null, limit = null }) {
  collPath(collection);
  const depth = collection.split('/').length + 1, pre = collection + '/';
  if (where.length > 10) throw bad('필터는 10개까지입니다');
  let out = [];
  for (const [k, v] of docs) {
    if (!k.startsWith(pre) || k.split('/').length !== depth) continue;
    const d = v.data;
    if (where.every(([f, op, val]) => { if (!OPS[op]) throw bad('지원하지 않는 연산자: ' + op); return OPS[op](d[f], val); })) out.push({ id: k.slice(pre.length), data: d, version: v.version });
  }
  if (orderBy) {
    const [f, dir] = orderBy, m = dir === 'desc' ? -1 : 1;
    out.sort((a, b) => { const x = a.data[f], y = b.data[f]; if (x === undefined) return 1; if (y === undefined) return -1; return (x > y ? 1 : x < y ? -1 : 0) * m; });
  } else out.sort((a, b) => (a.id > b.id ? 1 : -1));
  if (limit != null) { if (!(limit >= 1 && limit <= 1000)) throw bad('limit 은 1~1000 입니다'); out = out.slice(0, limit); }
  return out;
}

/* ---------- API ---------- */
function handle(b) {
  switch (b.op) {
    case 'get': { const v = docs.get(docPath(b.path)); return v ? { exists: true, data: v.data, version: v.version } : { exists: false }; }
    case 'set': { docPath(b.path); checkBody(b.data); write(b.path, clone(b.data)); return { ok: true }; }
    case 'update': {
      docPath(b.path); checkBody(b.data);
      const cur = docs.get(b.path); if (!cur) throw bad('없는 문서는 update 할 수 없습니다: ' + b.path);
      const next = merge(clone(cur.data), clone(b.data)); checkBody(next); write(b.path, next); return { ok: true };
    }
    case 'delete': { docPath(b.path); if (docs.delete(b.path)) { scheduleSave(); notify(b.path); } return { ok: true }; }
    case 'acquire': {
      docPath(b.path);
      const now = Date.now(), ttl = Math.min(600000, Math.max(1000, Number(b.ttlMs) || 30000)), l = leases.get(b.path);
      if (l && l.exp > now && l.holder !== b.holder) return { acquired: false, expiresAt: new Date(l.exp).toISOString() };
      leases.set(b.path, { holder: String(b.holder), exp: now + ttl });
      if (b.data && typeof b.data === 'object') { const cur = docs.get(b.path); write(b.path, merge(cur ? clone(cur.data) : {}, clone(b.data))); }
      return { acquired: true, holder: String(b.holder), expiresAt: new Date(now + ttl).toISOString() };
    }
    case 'query': return { docs: query(b) };
    default: throw bad('알 수 없는 작업: ' + b.op);
  }
}

/* ---------- 정적 파일 ---------- */
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.json': 'application/json', '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon' };
function serveStatic(req, res) {
  let rel = decodeURIComponent(new URL(req.url, 'http://x').pathname);
  if (rel === '/') rel = '/index.html';
  const file = path.normalize(path.join(ROOT, rel));
  if (!file.startsWith(ROOT + path.sep) || file.startsWith(DATA + path.sep) || path.basename(file).startsWith('.') || path.basename(file) === 'server.js') { res.writeHead(404); return res.end('Not found'); }
  fs.readFile(file, (err, buf) => {
    if (err) { res.writeHead(404); return res.end('Not found'); }
    res.writeHead(200, { 'Content-Type': TYPES[path.extname(file)] || 'application/octet-stream', 'Cache-Control': 'no-store' });
    res.end(buf);
  });
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://x');
  if (url.pathname === '/api/events' && req.method === 'GET') {
    res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-store', Connection: 'keep-alive' });
    res.write(': connected\n\n'); clients.add(res);
    req.on('close', () => clients.delete(res));
    return;
  }
  if (url.pathname === '/api' && req.method === 'POST') {
    let size = 0; const chunks = [];
    req.on('data', c => { size += c.length; if (size > MAX_BODY) { req.destroy(); } else chunks.push(c); });
    req.on('end', () => {
      let out, status = 200;
      try { out = handle(JSON.parse(Buffer.concat(chunks).toString('utf8'))); }
      catch (e) { status = e.code === 'invalid_argument' ? 400 : 500; out = { error: { code: e.code || 'unavailable', message: e.message } }; }
      res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify(out));
    });
    return;
  }
  if (req.method === 'GET') return serveStatic(req, res);
  res.writeHead(405); res.end();
});
server.listen(PORT, HOST, () => {
  console.log(`MediChain 로컬 원장 서버 실행 중 → http://localhost:${PORT}`);
  console.log(`  운영 콘솔 /index.html · 수령처 앱 /app.html · 기사용 /driver.html · 규제기관 /regulator.html`);
  if (HOST === '0.0.0.0') console.log('  [주의] --lan 모드: 같은 망의 누구나 접속·기록할 수 있습니다. 다른 PC에서는 HTTPS가 아니면 해시·서명 기능이 동작하지 않습니다.');
  console.log('  종료: Ctrl+C (종료 시 데이터를 저장합니다)');
});
