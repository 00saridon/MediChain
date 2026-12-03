/* MediChain 로컬 연결 모듈
   claude.ai 아티팩트의 claude.use('db') / claude.use('downloads') 와 같은 사용법을
   로컬 서버(server.js)로 제공합니다. lib.js 와 화면 코드는 그대로 씁니다. */
(() => {
  if (window.claude && window.claude.use) return; // 아티팩트 안에서는 플랫폼 것을 그대로 사용
  const SEG = /^[A-Za-z0-9_\-.~:@+ㄱ-힝]{1,200}$/;
  const check = (p, even) => {
    const s = String(p).split('/');
    if (!p || s.some(x => !SEG.test(x)) || (s.length % 2 === 0) !== even) throw new TypeError((even ? '문서' : '컬렉션') + ' 경로가 올바르지 않습니다: ' + p);
  };
  async function api(body) {
    let r;
    try { r = await fetch('/api', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }); }
    catch (_) { const e = new Error('로컬 서버에 연결할 수 없습니다'); e.code = 'unavailable'; throw e; }
    const j = await r.json().catch(() => ({}));
    if (!r.ok || j.error) { const e = new Error((j.error && j.error.message) || '요청 실패'); e.code = (j.error && j.error.code) || 'unavailable'; throw e; }
    return j;
  }
  const meta = { fromCache: false, hasPendingWrites: false };
  const snap = (path, exists, data) => ({ id: path.split('/').pop(), exists, data: () => (exists ? data : undefined), metadata: meta });

  /* 변경 알림 구독: 서버가 바뀐 문서 경로를 보내면 관련 구독만 다시 읽음 */
  const subs = new Set();
  let es = null;
  function stream() {
    if (es) return;
    es = new EventSource('/api/events');
    es.onmessage = e => { let p; try { p = JSON.parse(e.data).path; } catch (_) { return; } for (const s of subs) s.hit(p); };
    es.onopen = () => { for (const s of subs) s.run(); }; // 재연결 시 전부 다시 읽기
  }
  const parent = p => p.split('/').slice(0, -1).join('/');
  function subscribe(match, read, next, error) {
    stream();
    let t = null, alive = true;
    const run = async () => { try { const v = await read(); if (alive) next(v); } catch (e) { if (alive && error) error(e); } };
    const s = { hit: p => { if (match(p)) { clearTimeout(t); t = setTimeout(run, 40); } }, run };
    subs.add(s); run();
    return () => { alive = false; subs.delete(s); clearTimeout(t); };
  }

  function docRef(path) {
    check(path, true);
    const ref = {
      id: path.split('/').pop(), path,
      async get() { const r = await api({ op: 'get', path }); return snap(path, r.exists, r.data); },
      async set(data) { await api({ op: 'set', path, data }); },
      async update(data) { await api({ op: 'update', path, data }); },
      async delete() { await api({ op: 'delete', path }); },
      acquire(o) { return api(Object.assign({ op: 'acquire', path }, o)); },
      onSnapshot(next, error) { return subscribe(p => p === path, () => ref.get(), next, error); },
      collection(sub) { return coll(path + '/' + sub); }
    };
    return ref;
  }
  function coll(path, q) {
    check(path, false);
    q = q || { where: [], orderBy: null, limit: null };
    const self = {
      path,
      doc(id) { return docRef(path + '/' + (id || (Date.now().toString(36) + Math.random().toString(36).slice(2, 10)))); },
      where(f, op, v) { return coll(path, Object.assign({}, q, { where: q.where.concat([[f, op, v]]) })); },
      orderBy(f, dir) { return coll(path, Object.assign({}, q, { orderBy: [f, dir || 'asc'] })); },
      limit(n) { return coll(path, Object.assign({}, q, { limit: n })); },
      async get() {
        const r = await api(Object.assign({ op: 'query', collection: path }, q));
        const docs = r.docs.map(d => snap(path + '/' + d.id, true, d.data));
        return { docs, size: docs.length, empty: !docs.length, docChanges: () => [], metadata: meta };
      },
      onSnapshot(next, error) { return subscribe(p => parent(p) === path, () => self.get(), next, error); },
      async add(data) { const r = self.doc(); await r.set(data); return r; }
    };
    return self;
  }
  const db = { doc: docRef, collection: p => coll(p) };

  /* 파일 저장: 브라우저 다운로드 */
  const downloads = {
    async save({ filename, data }) {
      const blob = data instanceof Blob ? data : new Blob([data], { type: 'application/octet-stream' });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob); a.download = filename || 'download';
      document.body.appendChild(a); a.click();
      setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1500);
    }
  };
  window.claude = { use: async name => (name === 'db' ? db : name === 'downloads' ? downloads : null) };
})();
