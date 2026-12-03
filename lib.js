/* MediChain v2 공통 계층
   설계서 반영: 역할 기반 로그인, 체인코드(권한·상태 전이 검사), EPCIS 2.0 원본은 오프체인(epcis),
   원장(ledger)에는 이벤트 해시·조직(MSP)·보증 조직만 기록, 온도는 15분(6회 측정) 구간 머클 루트로 앵커링.
   ※ 프로토타입: Fabric 네트워크 대신 공유 DB + 잠금(lease)으로 원장을 흉내 냅니다. */
window.MC = (() => {
  const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const ZERO = '0x' + '0'.repeat(64);
  const tab = 't' + Math.random().toString(36).slice(2, 10);
  const pad = n => String(n).padStart(10, '0');
  const sleep = ms => new Promise(r => setTimeout(r, ms));
  const uuid = () => (crypto.randomUUID ? crypto.randomUUID() : 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, c => { const r = Math.random() * 16 | 0; return (c === 'x' ? r : (r & 3 | 8)).toString(16); }));
  async function sha(s) {
    const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s));
    return '0x' + [...new Uint8Array(buf)].map(x => x.toString(16).padStart(2, '0')).join('');
  }
  /* 키 순서를 고정한 JSON: 같은 이벤트는 어디서 계산해도 같은 해시 */
  const canon = v => {
    if (v === null || typeof v !== 'object') return JSON.stringify(v);
    if (Array.isArray(v)) return '[' + v.map(canon).join(',') + ']';
    return '{' + Object.keys(v).filter(k => v[k] !== undefined).sort().map(k => JSON.stringify(k) + ':' + canon(v[k])).join(',') + '}';
  };
  const b64 = buf => btoa(String.fromCharCode(...new Uint8Array(buf)));
  const unb64 = t => Uint8Array.from(atob(t), c => c.charCodeAt(0));
  async function verifySig(jwk, msg, sig) {
    try {
      const k = await crypto.subtle.importKey('jwk', { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y }, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
      return await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, k, unb64(sig), new TextEncoder().encode(msg));
    } catch (_) { return false; }
  }
  /* ---------- GS1 DataMatrix 해석 (01 GTIN · 17 유효기간 · 10 로트 · 21 일련번호) ---------- */
  const gtinDigit = b13 => { let t = 0; b13.split('').reverse().forEach((x, i) => { t += Number(x) * (i % 2 ? 1 : 3); }); return String((10 - t % 10) % 10); };
  const gtinCheck = g => /^\d{14}$/.test(g) && gtinDigit(g.slice(0, 13)) === g[13];
  const GS = '\x1d';
  const GS1 = {
    FIXED: { '00': 18, '01': 14, '02': 14, '11': 6, '12': 6, '13': 6, '15': 6, '16': 6, '17': 6, '20': 2 },
    VAR: { '10': 20, '21': 20, '22': 20, '30': 8, '37': 8, '240': 30, '241': 30, '250': 30, '251': 30, '400': 30, '7003': 10 },
    /* 스캐너 설정: 심볼 식별자(]d2) 앞붙임, 그룹 구분자(GS)는 '|'로 치환 — '<GS>', '^]', 실제 GS 문자도 허용 */
    norm(raw) { let t = String(raw || '').trim().replace(/^\](d2|C1|Q3)/, ''); t = t.replace(/<GS>|\^\]|\|/g, GS); return t.replace(/^\x1d+/, ''); },
    parse(raw) {
      const out = { ai: {}, errors: [], raw: String(raw || '').trim() };
      if (/^\(\d{2,4}\)/.test(out.raw)) { const re = /\((\d{2,4})\)([^(]*)/g; let m; while ((m = re.exec(out.raw))) out.ai[m[1]] = m[2].trim(); }
      else {
        const t = GS1.norm(out.raw); let i = 0;
        while (i < t.length) {
          if (t[i] === GS) { i++; continue; }
          let ai = null;
          for (const L of [2, 3, 4]) { const c = t.slice(i, i + L); if (GS1.FIXED[c] != null || GS1.VAR[c] != null) { ai = c; break; } }
          if (!ai) { out.errors.push('알 수 없는 응용식별자'); out.rest = t.slice(i); break; }
          i += ai.length;
          if (GS1.FIXED[ai] != null) { out.ai[ai] = t.slice(i, i + GS1.FIXED[ai]); i += GS1.FIXED[ai]; }
          else { let j = t.indexOf(GS, i); if (j < 0) j = t.length; const v = t.slice(i, j); if (v.length > GS1.VAR[ai]) out.errors.push('(' + ai + ') 길이 초과'); out.ai[ai] = v; i = j + 1; }
        }
      }
      out.gtin = out.ai['01'] || null; out.exp = out.ai['17'] || null; out.lot = out.ai['10'] || null; out.serial = out.ai['21'] || null;
      out.ok = !!(out.gtin && /^\d{14}$/.test(out.gtin));
      if (out.gtin && !out.ok) out.errors.push('GTIN 형식 오류');
      out.gtinValid = out.ok && gtinCheck(out.gtin);
      if (out.exp && !/^\d{6}$/.test(out.exp)) out.errors.push('유효기간 형식 오류');
      return out;
    },
    build({ gtin, exp, lot, serial }) { return ']d201' + gtin + '17' + exp + '10' + lot + '|21' + serial; },
    expOf: s => { const m = String(s.exp || '').match(/^(\d{4})\.(\d{2})/); return m ? m[1].slice(2) + m[2] : null; }
  };
  const bbody = b => JSON.stringify([b.no, b.ts, b.type, b.ship, b.eventId, b.eventHash, b.msp, b.role, b.endorse, b.prev]);
  const fmt = {
    sh: h => h ? String(h).slice(0, 8) + '…' + String(h).slice(-4) : '—',
    hm: t => new Date(t).toLocaleTimeString('ko-KR', { hour12: false, hour: '2-digit', minute: '2-digit' }),
    tm: t => new Date(t).toLocaleTimeString('ko-KR', { hour12: false }),
    dt: t => new Date(t).toLocaleString('ko-KR', { hour12: false, month: 'numeric', day: 'numeric', hour: '2-digit', minute: '2-digit' })
  };

  /* ---------- 계정(데모용 SSO 디렉터리) ---------- */
  const ACCOUNTS = [
    { id: 'ops-kim', name: '김관제', role: 'ops', msp: 'OperatorMSP', org: 'ODIN 운영센터', title: '관제원' },
    { id: 'qa-lee', name: '이품질', role: 'qa', msp: 'OperatorMSP', org: 'ODIN 운영센터', title: '품질책임자' },
    { id: 'qa-park', name: '박품질', role: 'qa', msp: 'OperatorMSP', org: 'ODIN 운영센터', title: '품질책임자' },
    { id: 'mfr-a', name: '최출하', role: 'mfr', msp: 'MfrAMSP', org: '제조사 A', title: '출하 담당' },
    { id: 'mfr-b', name: '정출하', role: 'mfr', msp: 'MfrBMSP', org: '제조사 B', title: '출하 담당' },
    { id: 'drv-hanbit', name: '오기사', role: 'driver', msp: 'HanbitMSP', org: '한빛콜드로지스', title: '운송 기사' },
    { id: 'drv-medi', name: '윤기사', role: 'driver', msp: 'MediTransMSP', org: '메디트랜스', title: '운송 기사' },
    { id: 'rcv-pnuh', name: '김약사', role: 'receiver', msp: 'ReceiverMSP', org: '부산대학교병원 약제부', title: '약제 담당' },
    { id: 'rcv-gangnam', name: '한약사', role: 'receiver', msp: 'ReceiverMSP', org: '서울 강남약국', title: '약사' },
    { id: 'rcv-sev', name: '서약사', role: 'receiver', msp: 'ReceiverMSP', org: '세브란스병원 약제부', title: '약제 담당' },
    { id: 'rcv-ulsan', name: '남주무관', role: 'receiver', msp: 'ReceiverMSP', org: '울산 남구보건소', title: '예방접종 담당' },
    { id: 'reg-1', name: '감사관', role: 'regulator', msp: 'RegulatorMSP', org: '규제기관(예시)', title: '조회 전용' }
  ];
  const SYSTEM = { id: 'system', name: 'IoT 게이트웨이', role: 'system', msp: 'OperatorMSP', org: 'IoT 수집 서비스', title: '자동' };
  const ROLE_NAME = { ops: '관제원', qa: '품질책임자', mfr: '제조·수입사', driver: '운송 기사', receiver: '수령기관', regulator: '규제기관', system: '시스템' };
  const APPS = [
    { href: 'index.html', name: '운영 콘솔', roles: ['ops', 'qa', 'mfr'] },
    { href: 'driver.html', name: '기사용 모바일', roles: ['driver'] },
    { href: 'app.html', name: '수령처 앱', roles: ['receiver'] },
    { href: 'regulator.html', name: '규제기관 콘솔', roles: ['regulator'] }
  ];
  /* 체인코드 권한표 (설계서 '역할 기반 인증·권한' 표) */
  const PERM = {
    create: ['mfr'], handoff: ['driver'], depart: ['driver'], arrive: ['driver'], receive: ['receiver'],
    quarantine: ['ops'], ack: ['ops'], judge: ['qa'], correct: ['ops', 'qa'], propose: ['qa'], approve: ['qa'],
    inject: ['ops', 'qa'], tamper: ['qa'], seed: ['ops', 'qa'], report: ['receiver'], cert: ['receiver']
  };
  const can = (u, a) => !!u && (PERM[a] || []).includes(u.role);
  const inScope = (u, s) => {
    if (!u || !s) return false;
    if (['ops', 'qa', 'regulator', 'system'].includes(u.role)) return true;
    if (u.role === 'mfr') return s.mfr === u.org;
    if (u.role === 'driver') return s.carrier === u.org;
    if (u.role === 'receiver') return s.place === u.org;
    return false;
  };
  function login({ roles, title, onUser }) {
    let u = null;
    try { u = ACCOUNTS.find(a => a.id === localStorage.getItem('mc-user')) || null; } catch (_) {}
    if (u && roles.includes(u.role)) { onUser(u); return; }
    const box = document.createElement('div');
    box.id = 'mc-login';
    box.setAttribute('role', 'dialog');
    const list = ACCOUNTS.filter(a => roles.includes(a.role));
    box.innerHTML = `<div class="lg-in">
      <div class="lg-brand"><span class="lg-mark" aria-hidden="true"></span>MEDICHAIN</div>
      <h1>${esc(title)} 로그인</h1>
      <p class="lg-sub">데모용 SSO입니다. 실서비스에서는 기관 SSO(OIDC)와 조직 인증서로 대체됩니다.</p>
      <div class="lg-list">${list.map(a => `<button class="lg-acc" data-acc="${esc(a.id)}"><span class="lg-av" aria-hidden="true">${esc(a.name.slice(0, 1))}</span><span class="lg-tx"><b>${esc(a.name)} · ${esc(a.title)}</b><small>${esc(a.org)} · <span class="mono">${esc(a.msp)}</span></small></span><span class="lg-go" aria-hidden="true">→</span></button>`).join('')}</div>
      <div class="lg-apps"><span>다른 앱 (데모 이동용)</span>${APPS.map(p => `<a href="${p.href}">${p.name}</a>`).join('')}</div></div>`;
    box.addEventListener('click', e => {
      const b = e.target.closest('[data-acc]'); if (!b) return;
      const acc = ACCOUNTS.find(a => a.id === b.dataset.acc);
      try { localStorage.setItem('mc-user', acc.id); } catch (_) {}
      box.remove(); onUser(acc);
    });
    document.body.appendChild(box);
  }
  function logout() { try { localStorage.removeItem('mc-user'); } catch (_) {} location.reload(); }

  /* ---------- 쓰기 재시도 ---------- */
  async function w(fn) {
    for (let i = 0; ; i++) {
      try { return await fn(); }
      catch (e) { if (i < 4 && e && (e.code === 'resource_exhausted' || e.code === 'unavailable')) { await sleep(400 * (i + 1) + Math.random() * 300); continue; } throw e; }
    }
  }
  /* ---------- 원장(append-only, 잠금 후 연결) ---------- */
  let chainQ = Promise.resolve();
  function append(db, e) {
    const run = async () => {
      for (let i = 0; i < 30; i++) {
        const head = db.doc('meta2/head');
        const r = await w(() => head.acquire({ holder: tab, ttlMs: 3000 }));
        if (r.acquired) {
          const h = await w(() => head.get());
          const hd = h.exists && h.data().hash ? h.data() : { no: 1290000, hash: ZERO };
          const b = { no: hd.no + 1, ts: e.ts || Date.now(), type: String(e.type), ship: String(e.ship), eventId: String(e.eventId), eventHash: String(e.eventHash), msp: String(e.msp), role: String(e.role), endorse: e.endorse.map(String), prev: hd.hash };
          b.hash = await sha(bbody(b));
          await w(() => db.doc('ledger/' + pad(b.no)).set(b));
          await w(() => head.set({ no: b.no, hash: b.hash }));
          return b;
        }
        await sleep(250 + Math.random() * 400);
      }
      throw new Error('원장 잠금을 얻지 못했습니다');
    };
    const p = chainQ.then(run, run);
    chainQ = p.catch(() => {});
    return p;
  }
  const uniq = a => [...new Set(a)];
  /* 이벤트 원본 저장 → 운송 상태 갱신 → 원장에 해시 기록 */
  async function commit(db, u, { type, ship, doc, shipSet, shipUpdate, ts, endorse }) {
    const eventId = doc.eventID.replace('urn:uuid:', '');
    const hash = await sha(canon(doc));
    await w(() => db.doc('epcis/' + eventId).set({ id: eventId, ship: ship || '—', type, hash, doc, at: ts || Date.now() }));
    if (shipSet) await w(() => db.doc('shipments/' + ship).set(shipSet));
    else if (shipUpdate) await w(() => db.doc('shipments/' + ship).update(shipUpdate));
    return append(db, { type, ship: ship || '—', eventId, eventHash: hash, msp: u.msp, role: u.role, endorse: endorse || uniq([u.msp, 'OperatorMSP']), ts });
  }
  /* EPCIS 2.0 ObjectEvent (JSON-LD) */
  function ev(s, u, ts, bizStep, disposition, ext) {
    const d = {
      '@context': 'https://ref.gs1.org/standards/epcis/2.0.0/epcis-context.jsonld',
      type: 'ObjectEvent', eventID: 'urn:uuid:' + uuid(),
      eventTime: new Date(ts).toISOString(), eventTimeZoneOffset: '+09:00', action: 'OBSERVE',
      bizStep, disposition,
      'medichain:actor': { msp: u.msp, role: u.role, org: u.org }
    };
    if (s) {
      d.quantityList = [{ epcClass: `https://id.gs1.org/01/${s.gtin}/10/${s.lot}`, quantity: s.qty }];
      d['medichain:shipment'] = s.id;
    }
    return Object.assign(d, ext || {});
  }
  const fail = m => { const e = new Error(m); e.userMsg = m; throw e; };

  /* ---------- 체인코드 액션 ---------- */
  const FLOW = {
    handoff: { from: 0, to: 1, type: '인수인계 서명', step: 'accepting', disp: 'in_transit' },
    depart: { from: 1, to: 2, type: '운송 시작', step: 'departing', disp: 'in_transit' },
    arrive: { from: 2, to: 3, type: '도착', step: 'arriving', disp: 'in_transit' }
  };
  const A = {};
  A.create = async (db, u, f, ts) => {
    if (!can(u, 'create')) fail('제조·수입사만 로트를 등록할 수 있습니다');
    ts = ts || Date.now();
    const kpisPayload = { gtin: f.gtin, lot: f.lot, qty: f.qty, from: u.org, to: f.place };
    const s = {
      id: f.id, drug: f.drug, gtin: f.gtin, lot: f.lot, exp: f.exp, qty: f.qty, rule: f.rule, grade: f.grade, min: f.min, max: f.max, mins: f.mins,
      from: f.from, to: f.to, place: f.place, carrier: f.carrier, mfr: u.org, veh: f.veh || '—', device: f.device || ('TL-' + f.id.slice(-4)),
      st: 0, prog: 0, temp: f.temp, hist: [f.temp], excOpen: null, excMin: 0, exc: [], alert: null, quar: false, quality: 'none',
      signer: null, recvQty: null, eta: f.eta || ts + 6 * 3600e3, bias: f.bias || 0, win: null,
      kpis: { receipt: 'KPIS-' + String(ts).slice(-8), at: ts, hash: await sha(canon(kpisPayload)) }
    };
    const serials = Array.from({ length: Math.min(s.qty, 2000) }, (_, i) => 'S' + String(ts).slice(-6) + String(i + 1).padStart(5, '0'));
    s.serialHash = await sha(canon(serials));
    await w(() => db.doc('serials/' + s.id).set({ ship: s.id, gtin: s.gtin, lot: s.lot, list: serials, hash: s.serialHash }));
    const d1 = ev(s, u, ts, 'commissioning', 'active', { ilmd: { 'cbvmda:lotNumber': s.lot, 'cbvmda:itemExpirationDate': s.exp } });
    await commit(db, u, { type: '로트 등록', ship: s.id, doc: d1, shipSet: s, ts });
    const d2 = ev(s, u, ts + 60000, 'shipping', 'in_transit', {
      bizTransactionList: [{ type: 'urn:medichain:btt:kpis', bizTransaction: 'urn:medichain:kpis:' + s.kpis.receipt }],
      'medichain:kpisHash': s.kpis.hash, 'medichain:destination': s.place, 'medichain:carrier': s.carrier,
      'medichain:serialCount': serials.length, 'medichain:serialListHash': s.serialHash
    });
    await commit(db, u, { type: '출고 등록', ship: s.id, doc: d2, ts: ts + 60000 });
    return s;
  };
  A.move = async (db, u, s, k, ts, extra) => {
    const f = FLOW[k];
    if (!can(u, k)) fail('운송 기사만 처리할 수 있습니다');
    if (!inScope(u, s)) fail('자사 배정 운송이 아닙니다');
    if (s.st !== f.from) fail('현재 상태에서는 처리할 수 없습니다');
    if (s.quar) fail('격리된 운송입니다');
    ts = ts || Date.now();
    const up = { st: f.to };
    if (k === 'handoff') up.veh = (extra && extra.veh) || (s.veh !== '—' ? s.veh : '배차 차량');
    if (k === 'arrive') up.prog = 1;
    const d = ev(s, u, ts, f.step, f.disp, { 'medichain:vehicle': up.veh || s.veh, 'medichain:device': s.device });
    return commit(db, u, { type: f.type, ship: s.id, doc: d, shipUpdate: up, ts });
  };
  /* 수령 서명: 이 PC의 기관 인증서(꺼낼 수 없는 키)로 이벤트에 서명하고, 체인코드가 인증서·서명을 검사 */
  A.receive = async (db, u, s, { qty, name, inspection, signer, offlineAt }, ts, seed) => {
    if (!can(u, 'receive')) fail('수령기관만 서명할 수 있습니다');
    if (!inScope(u, s)) fail('귀 기관의 입고 건이 아닙니다');
    if (s.st !== 3) fail('도착 후에만 서명할 수 있습니다');
    if (s.quar) fail('격리 중에는 서명할 수 없습니다');
    if (s.quality === 'requested') fail('품질 판정이 끝나야 서명할 수 있습니다');
    ts = ts || Date.now();
    const ext = { 'medichain:receivedQuantity': qty, 'medichain:signer': name, 'medichain:mismatch': qty !== s.qty, 'medichain:inspection': inspection || null };
    if (offlineAt) ext['medichain:offlineSignedAt'] = new Date(offlineAt).toISOString();
    const d = ev(s, u, ts, 'receiving', 'in_progress', ext);
    if (!seed) {
      if (!signer) fail('이 PC에 등록된 기관 인증서가 있어야 서명할 수 있습니다');
      const msg = canon(d);
      const { certId, sig } = await signer(msg);
      const c = await w(() => db.doc('certs/' + certId).get());
      if (!c.exists || c.data().revoked || c.data().account !== u.id) fail('유효한 기관 인증서가 아닙니다 (폐기되었거나 등록되지 않음)');
      if (!await verifySig(c.data().jwk, msg, sig)) fail('서명 검증에 실패했습니다');
      d['medichain:signature'] = { certId, alg: 'ES256', sig };
    }
    return commit(db, u, { type: '수령 서명', ship: s.id, doc: d, shipUpdate: { st: 4, signer: name, recvQty: qty }, ts });
  };
  A.report = async (db, u, s, { kind, note, photoHash }) => {
    if (!can(u, 'report')) fail('수령기관만 신고할 수 있습니다');
    if (!inScope(u, s)) fail('귀 기관의 입고 건이 아닙니다');
    const ts = Date.now();
    const d = ev(s, u, ts, 'inspecting', s.st === 4 ? 'in_progress' : 'in_transit', { 'medichain:issue': kind, 'medichain:note': note, 'medichain:photoSha256': photoHash || null });
    return commit(db, u, { type: '불일치·파손 신고', ship: s.id, doc: d, shipUpdate: { issues: (s.issues || 0) + 1 }, ts });
  };
  A.quarantine = async (db, u, s, reason, auto) => {
    if (!auto && !can(u, 'quarantine')) fail('관제원만 격리를 지시할 수 있습니다');
    if (s.quar) fail('이미 격리된 운송입니다');
    const ts = Date.now();
    const d = ev(s, u, ts, 'holding', 'non_sellable_other', { 'medichain:reason': reason, 'medichain:auto': !!auto });
    return commit(db, u, { type: auto ? '자동 격리' : '격리 지시', ship: s.id, doc: d, shipUpdate: { quar: true }, ts });
  };
  A.ack = async (db, u, s) => {
    if (!can(u, 'ack')) fail('관제원만 경보를 확인할 수 있습니다');
    const ts = Date.now();
    const d = ev(s, u, ts, 'inspecting', 'in_transit', { 'medichain:ack': true });
    return commit(db, u, { type: '경보 확인', ship: s.id, doc: d, shipUpdate: { alert: Object.assign({}, s.alert, { ack: true }) }, ts });
  };
  A.judge = async (db, u, s, pass, note) => {
    if (!can(u, 'judge')) fail('품질책임자만 판정할 수 있습니다');
    if (s.quality !== 'requested') fail('판정 요청이 없는 운송입니다');
    const ts = Date.now();
    const d = ev(s, u, ts, 'inspecting', pass ? 'in_transit' : 'non_sellable_other', { 'medichain:qualityResult': pass ? 'pass' : 'fail', 'medichain:note': note || '' });
    return commit(db, u, { type: pass ? '품질 판정(사용 가능)' : '품질 판정(사용 불가)', ship: s.id, doc: d, shipUpdate: pass ? { quality: 'pass' } : { quality: 'fail', quar: true }, ts });
  };
  /* EPCIS 오류 선언: 원래 이벤트는 그대로 두고 정정 이벤트를 새로 남김 */
  A.correct = async (db, u, block, reason) => {
    if (!can(u, 'correct')) fail('운영센터만 정정할 수 있습니다');
    const ts = Date.now();
    const d = ev(null, u, ts, 'void_shipping', 'unknown', {
      'medichain:shipment': block.ship,
      errorDeclaration: { declarationTime: new Date(ts).toISOString(), reason: 'incorrect_data', correctiveEventIDs: [] },
      'medichain:correctsEventID': 'urn:uuid:' + block.eventId, 'medichain:correctsBlock': block.no, 'medichain:note': reason
    });
    return commit(db, u, { type: '정정(오류 선언)', ship: block.ship, doc: d, ts });
  };
  /* 2인 승인 */
  A.propose = async (db, u, p) => {
    if (!can(u, 'propose')) fail('품질책임자만 요청할 수 있습니다');
    const id = 'P-' + Date.now().toString(36);
    await w(() => db.doc('proposals/' + id).set(Object.assign({ id, by: u.id, byName: u.name, at: Date.now(), status: 'pending' }, p)));
    return id;
  };
  A.approve = async (db, u, p, ok, ships) => {
    if (!can(u, 'approve')) fail('품질책임자만 승인할 수 있습니다');
    if (p.by === u.id) fail('요청자 본인은 승인할 수 없습니다 (2인 승인)');
    if (p.status !== 'pending') fail('이미 처리된 요청입니다');
    await w(() => db.doc('proposals/' + p.id).update({ status: ok ? 'approved' : 'rejected', approver: u.name, doneAt: Date.now() }));
    if (!ok) return;
    const ts = Date.now();
    const approvals = [p.byName, u.name];
    if (p.kind === 'rule') {
      const up = {}; up[p.field] = p.value;
      await w(() => db.doc('ruleset/' + p.target).update(up));
      for (const s of ships.filter(x => x.rule === p.target && x.st < 4)) await w(() => db.doc('shipments/' + s.id).update(up));
      const d = ev(null, u, ts, 'inspecting', 'active', { 'medichain:rule': p.target, 'medichain:change': { field: p.field, value: p.value }, 'medichain:approvals': approvals, 'medichain:reason': p.reason });
      return commit(db, u, { type: '규칙 변경', ship: p.target, doc: d, ts, endorse: ['OperatorMSP'] });
    }
    if (p.kind === 'release') {
      const s = ships.find(x => x.id === p.target); if (!s) fail('운송을 찾을 수 없습니다');
      const d = ev(s, u, ts, 'inspecting', 'active', { 'medichain:approvals': approvals, 'medichain:reason': p.reason });
      return commit(db, u, { type: '격리 해제', ship: s.id, doc: d, shipUpdate: { quar: false, quality: s.quality === 'fail' ? 'fail' : s.quality }, ts, endorse: ['OperatorMSP'] });
    }
  };

  /* ---------- 온도: 기기 서명 + 머클 루트 ---------- */
  const readingSig = (device, t, v) => sha('device-key:' + device + '|' + t + '|' + v); // 시뮬레이션용 기기 서명
  async function merkle(values) {
    let lv = [];
    for (const r of values) lv.push(await sha(canon(r)));
    if (!lv.length) return ZERO;
    while (lv.length > 1) {
      const nx = [];
      for (let i = 0; i < lv.length; i += 2) nx.push(await sha(lv[i] + (lv[i + 1] || lv[i])));
      lv = nx;
    }
    return lv[0];
  }
  async function anchor(db, s, rdoc) {
    const root = await merkle(rdoc.values);
    await w(() => db.doc('readings/' + rdoc.id).update({ root, closed: true }));
    return append(db, { type: '온도 로그 앵커링', ship: s.id, eventId: 'readings/' + rdoc.id, eventHash: root, msp: 'OperatorMSP', role: 'system', endorse: ['OperatorMSP', 'IoTGatewayMSP'] });
  }

  /* ---------- 검증 ---------- */
  async function verifyBlocks(blocks) {
    for (let i = 0; i < blocks.length; i++) {
      const b = blocks[i];
      if (await sha(bbody(b)) !== b.hash) return { ok: false, at: b.no, why: '블록 내용과 해시 불일치' };
      const p = blocks[i - 1];
      if (p && p.no === b.no - 1 && b.prev !== p.hash) return { ok: false, at: b.no, why: '이전 블록 연결 끊김' };
    }
    return { ok: true, n: blocks.length };
  }
  /* 블록 1개를 오프체인 원본과 대조 */
  async function verifyAgainst(db, b) {
    if (await sha(bbody(b)) !== b.hash) return { ok: false, why: '블록 해시 불일치' };
    if (b.eventId.startsWith('readings/')) {
      const r = await db.doc(b.eventId).get();
      if (!r.exists) return { ok: false, why: '온도 원본 없음' };
      const rd = r.data();
      for (const x of rd.values) if (await readingSig(rd.device, x.t, x.v) !== x.sig) return { ok: false, why: '기기 서명 불일치' };
      return (await merkle(rd.values)) === b.eventHash ? { ok: true, kind: 'temp', n: rd.values.length } : { ok: false, why: '온도 원본이 머클 루트와 다름' };
    }
    const e = await db.doc('epcis/' + b.eventId).get();
    if (!e.exists) return { ok: false, why: 'EPCIS 원본 없음' };
    const doc = e.data().doc;
    if ((await sha(canon(doc))) !== b.eventHash) return { ok: false, why: 'EPCIS 원본이 원장 해시와 다름' };
    const sg = doc['medichain:signature'];
    if (sg) {
      const d2 = Object.assign({}, doc); delete d2['medichain:signature'];
      const c = await db.doc('certs/' + sg.certId).get();
      if (!c.exists || !await verifySig(c.data().jwk, canon(d2), sg.sig)) return { ok: false, why: '기관 서명 불일치' };
      return { ok: true, kind: 'event', signed: true, cert: sg.certId };
    }
    return { ok: true, kind: 'event' };
  }
  async function verifyShipment(db, id) {
    const snap = await db.collection('ledger').where('ship', '==', id).get();
    const bl = snap.docs.map(d => d.data()).sort((a, b) => a.no - b.no);
    const res = [];
    for (const b of bl) res.push(Object.assign({ b }, await verifyAgainst(db, b)));
    return { ok: res.length > 0 && res.every(r => r.ok), items: res };
  }

  /* ---------- 기관 인증서 (데모: 브라우저 IndexedDB에 꺼낼 수 없는 키로 보관) ---------- */
  const KS = {
    db: null,
    async open() { if (this.db) return this.db; this.db = await new Promise((res, rej) => { const r = indexedDB.open('medichain-keys', 1); r.onupgradeneeded = () => r.result.createObjectStore('k'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); }); return this.db; },
    async op(mode, fn) { const d = await this.open(); return new Promise((res, rej) => { const t = d.transaction('k', mode); const q = fn(t.objectStore('k')); t.oncomplete = () => res(q && q.result); t.onerror = () => rej(t.error); }); },
    get(id) { return this.op('readonly', st => st.get(id)); }, put(id, v) { return this.op('readwrite', st => st.put(v, id)); }, del(id) { return this.op('readwrite', st => st.delete(id)); }
  };
  let memKeys = {};
  async function loadCert(u) { try { return (await KS.get('acct:' + u.id)) || memKeys[u.id] || null; } catch (_) { return memKeys[u.id] || null; } }
  async function registerCert(db, u, label) {
    if (!can(u, 'cert')) fail('수령기관 계정만 등록할 수 있습니다');
    const kp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
    const jwk = await crypto.subtle.exportKey('jwk', kp.publicKey);
    const certId = 'CERT-' + u.id + '-' + Date.now().toString(36);
    await w(() => db.doc('certs/' + certId).set({ id: certId, account: u.id, name: u.name, org: u.org, msp: u.msp, jwk: { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y }, label: label || '이 PC', at: Date.now(), revoked: false }));
    const rec = { certId, key: kp.privateKey, at: Date.now() };
    let persisted = true;
    try { await KS.put('acct:' + u.id, rec); } catch (_) { persisted = false; memKeys[u.id] = rec; }
    return { certId, persisted };
  }
  async function revokeCert(db, u, certId) {
    await w(() => db.doc('certs/' + certId).update({ revoked: true, revokedAt: Date.now() }));
    try { await KS.del('acct:' + u.id); } catch (_) {}
    delete memKeys[u.id];
  }
  const signerFor = rec => async msg => ({ certId: rec.certId, sig: b64(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, rec.key, new TextEncoder().encode(msg))) });

  /* ---------- 온도 로거 기록 ---------- */
  async function loggerRecords(db, shipId) {
    const snap = await db.collection('readings').where('ship', '==', shipId).get();
    const all = [];
    snap.docs.forEach(d => { const r = d.data(); for (const v of r.values) all.push({ t: v.t, v: v.v, sig: v.sig, device: r.device }); });
    return all.sort((a, b) => a.t - b.t);
  }
  const loggerCSV = rows => 'time,epoch_ms,temp_c,device,signature\n' + rows.map(r => [new Date(r.t).toISOString(), r.t, r.v, r.device, r.sig].join(',')).join('\n');
  function parseLoggerCSV(text) {
    return String(text || '').split(/\r?\n/).map(l => l.trim()).filter(l => l && !/^time,/.test(l)).map(l => { const c = l.split(','); return { t: Number(c[1]), v: Number(c[2]), device: c[3], sig: c[4] }; }).filter(r => isFinite(r.t) && isFinite(r.v));
  }
  async function loggerCompare(db, shipId, rows) {
    const wins = (await db.collection('readings').where('ship', '==', shipId).get()).docs.map(d => d.data()).filter(r => r.closed && r.values.length).sort((a, b) => a.values[0].t - b.values[0].t);
    const led = (await db.collection('ledger').where('ship', '==', shipId).get()).docs.map(d => d.data()).filter(b => b.eventId.startsWith('readings/'));
    const byT = new Map(rows.map(r => [r.t, r]));
    const res = [];
    for (const wd of wins) {
      const b = led.find(x => x.eventId === 'readings/' + wd.id);
      const base = { id: wd.id, from: wd.values[0].t, to: wd.values[wd.values.length - 1].t, block: b ? b.no : null };
      const fv = wd.values.map(v => byT.get(v.t));
      if (fv.some(x => !x)) { res.push(Object.assign(base, { status: 'missing' })); continue; }
      let sigOk = true;
      for (const x of fv) if (await readingSig(x.device || wd.device, x.t, x.v) !== x.sig) sigOk = false;
      const root = await merkle(fv.map(x => ({ t: x.t, v: x.v, sig: x.sig })));
      res.push(Object.assign(base, { status: !b ? 'noanchor' : (root === b.eventHash && sigOk ? 'ok' : 'mismatch'), sigOk }));
    }
    return res;
  }

  /* ---------- 데모 시나리오 (원장이 비어 있을 때 한 번) ---------- */
  const RULES = [
    { id: 'R-01', name: 'mRNA 백신', grade: 1, min: 2, max: 8, mins: 10, on: true },
    { id: 'R-02', name: '인슐린(사용 시 실온 가능)', grade: 2, min: 2, max: 8, mins: 30, on: true },
    { id: 'R-03', name: '항체·바이오의약품(냉장)', grade: 1, min: 2, max: 8, mins: 15, on: true },
    { id: 'R-04', name: '일반 백신', grade: 1, min: 2, max: 8, mins: 15, on: true },
    { id: 'R-05', name: '실온 의약품', grade: 3, min: 1, max: 25, mins: 60, on: true }
  ];
  async function seedScenario(db, progress) {
    const acc = id => ACCOUNTS.find(a => a.id === id);
    for (const r of RULES) await w(() => db.doc('ruleset/' + r.id).set(r));
    const now = Date.now(), H = 3600e3;
    const L = [
      ['SHP-24120118', 'mRNA 백신', '08801234000118', 'V2311', '2027.06', 200, 'R-01', '평택', '부산', '부산대학교병원 약제부', '한빛콜드로지스', 'mfr-a', 'drv-hanbit', 2, 4.2, .62, 0],
      ['SHP-24120126', '에타너셉트 50mg', '08801234000126', 'ET1121', '2027.09', 30, 'R-03', '인천', '부산', '부산대학교병원 약제부', '한빛콜드로지스', 'mfr-b', 'drv-hanbit', 3, 5.4, 1, 0],
      ['SHP-24120130', '독감 백신 4가', '08801234000130', 'FL2413', '2026.06', 150, 'R-04', '평택', '부산', '부산대학교병원 약제부', '메디트랜스', 'mfr-a', 'drv-medi', 1, 5.0, 0, 0],
      ['SHP-24120117', '인슐린 글라진 100U', '08801234000117', 'IG2410-07', '2027.10', 120, 'R-02', '오송', '서울', '서울 강남약국', '메디트랜스', 'mfr-b', 'drv-medi', 2, 7.4, .5, 1],
      ['SHP-24120115', '트라스투주맙 150mg', '08801234000115', 'TZ0931', '2027.01', 40, 'R-03', '인천', '서울', '세브란스병원 약제부', '한빛콜드로지스', 'mfr-b', 'drv-hanbit', 2, 5.1, .4, 0],
      ['SHP-24120121', '독감 백신 4가', '08801234000121', 'FL2412', '2026.06', 500, 'R-04', '평택', '울산', '울산 남구보건소', '메디트랜스', 'mfr-a', 'drv-medi', 0, 5.0, 0, 0],
      ['SHP-24120104', '독감 백신 4가', '08801234000104', 'FL2411', '2026.06', 300, 'R-04', '평택', '울산', '울산 남구보건소', '메디트랜스', 'mfr-a', 'drv-medi', 3, 6.0, 1, 0],
      ['SHP-24120099', '아달리무맙 40mg', '08801234000099', 'AD2207', '2027.03', 60, 'R-03', '평택', '부산', '부산대학교병원 약제부', '한빛콜드로지스', 'mfr-b', 'drv-hanbit', 4, 4.0, 1, 0]
    ];
    let i = 0;
    for (let [id, drug, gtin, lot, exp, qty, rule, from, to, place, carrier, mfr, drv, st, temp, prog, bias] of L) {
      const r = RULES.find(x => x.id === rule), base = now - (20 - i) * H;
      gtin = gtin.slice(0, 13) + gtinDigit(gtin.slice(0, 13));
      const s = await A.create(db, acc(mfr), { id, drug, gtin, lot, exp, qty, rule, grade: r.grade, min: r.min, max: r.max, mins: r.mins, from, to, place, carrier, temp, bias, eta: now + (1 - prog) * 4 * H + (st < 2 ? 6 * H : 0) }, base);
      const steps = ['handoff', 'depart', 'arrive'];
      for (let k = 0; k < Math.min(st, 3); k++) {
        await A.move(db, acc(drv), Object.assign({}, s, { st: k }), steps[k], base + (k + 1) * 1.2 * H, { veh: carrier === '한빛콜드로지스' ? '경기 81바 2210' : '경기 12가 3456' });
      }
      if (st >= 2 && st < 3) await w(() => db.doc('shipments/' + id).update({ prog }));
      if (st === 4) {
        const rc = ACCOUNTS.find(a => a.role === 'receiver' && a.org === place);
        await A.receive(db, rc, Object.assign({}, s, { st: 3 }), { qty, name: rc.name, inspection: null }, base + 6 * H, true);
      }
      i++; if (progress) progress(i, L.length);
    }
  }

  return { GS1, gtinCheck, gtinDigit, verifySig, loadCert, registerCert, revokeCert, signerFor, loggerRecords, loggerCSV, parseLoggerCSV, loggerCompare, esc, sha, canon, bbody, fmt, ACCOUNTS, SYSTEM, ROLE_NAME, APPS, PERM, can, inScope, login, logout, w, append, commit, ev, A, FLOW, readingSig, merkle, anchor, verifyBlocks, verifyAgainst, verifyShipment, seedScenario, RULES, pad, tab, sleep };
})();
