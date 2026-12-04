/* Portfel PWA - interfejs, szyfrowanie, przechowywanie danych. */
(function () {
  'use strict';
  const C = window.Calc;
  const $ = s => document.querySelector(s);
  const enc = new TextEncoder(), dec = new TextDecoder();
  const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const PLN = new Intl.NumberFormat('pl-PL', { style: 'currency', currency: 'PLN' });
  const N2 = new Intl.NumberFormat('pl-PL', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
  const N4 = new Intl.NumberFormat('pl-PL', { maximumFractionDigits: 6 });
  const money = v => PLN.format(v || 0);
  const pct = v => v == null ? '–' : (v * 100).toLocaleString('pl-PL', { minimumFractionDigits: 2, maximumFractionDigits: 2 }) + '%';
  const sign = v => v > 0.004 ? 'pos' : v < -0.004 ? 'neg' : '';
  const today = () => { const d = new Date(); return new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 10); };
  const uid = () => Date.now().toString(36) + Math.random().toString(36).slice(2, 8);
  const rand = n => crypto.getRandomValues(new Uint8Array(n));
  const b64 = buf => { const b = new Uint8Array(buf); let s = ''; for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]); return btoa(s); };
  const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  const num = C.num;

  const ACCOUNT_TYPES = { IKE: 'IKE', IKZE: 'IKZE', MAKL: 'Rachunek maklerski', OBL: 'Obligacje skarbowe' };
  const CLASSES = ['Akcje', 'ETF akcyjny', 'ETF obligacyjny', 'Obligacje korporacyjne', 'Obligacje skarbowe', 'Złoto i surowce', 'Gotówka', 'Inne'];
  const CURRENCIES = ['PLN', 'USD', 'EUR', 'GBP', 'CHF'];
  const TX_TYPES = {
    DEP: 'Wpłata', WDR: 'Wypłata', BUY: 'Kupno', SELL: 'Sprzedaż', DIV: 'Dywidenda', INT: 'Odsetki',
    FEE: 'Opłata / podatek', BOND: 'Zakup obligacji skarbowych', BRED: 'Wykup obligacji'
  };

  function toast(msg, ms) {
    const t = $('#toast'); t.textContent = msg; t.hidden = false;
    clearTimeout(toast.h); toast.h = setTimeout(() => { t.hidden = true; }, ms || 2800);
  }

  /* ---------- IndexedDB ---------- */
  const DB = {
    db: null,
    open() {
      return new Promise((res, rej) => {
        const r = indexedDB.open('portfel', 1);
        r.onupgradeneeded = () => r.result.createObjectStore('kv');
        r.onsuccess = () => { this.db = r.result; res(); };
        r.onerror = () => rej(r.error);
      });
    },
    get(k) {
      return new Promise((res, rej) => {
        const r = this.db.transaction('kv').objectStore('kv').get(k);
        r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error);
      });
    },
    set(k, v) {
      return new Promise((res, rej) => {
        const tx = this.db.transaction('kv', 'readwrite'); tx.objectStore('kv').put(v, k);
        tx.oncomplete = () => res(); tx.onerror = () => rej(tx.error);
      });
    },
    clear() {
      return new Promise((res, rej) => {
        const tx = this.db.transaction('kv', 'readwrite'); tx.objectStore('kv').clear();
        tx.oncomplete = () => res(); tx.onerror = () => rej(tx.error);
      });
    }
  };

  /* ---------- Kryptografia ----------
     DEK (losowy klucz AES-GCM 256) szyfruje dane.
     DEK jest opakowany (wrapKey) kluczem z PIN-u (PBKDF2) oraz opcjonalnie kluczem z biometrii (WebAuthn PRF + HKDF). */
  const PBKDF2_ITER = 600000;
  let DEK = null;     // klucz w pamieci tylko po odblokowaniu
  let vault = null;   // {v, pin:{salt,iv,wrapped}, prf:{credId,salt,iv,wrapped}|null}
  let S = null;       // stan aplikacji (odszyfrowany)

  async function pinKey(pin, salt) {
    const base = await crypto.subtle.importKey('raw', enc.encode(pin), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: PBKDF2_ITER, hash: 'SHA-256' }, base,
      { name: 'AES-GCM', length: 256 }, false, ['wrapKey', 'unwrapKey']);
  }
  async function prfKey(prfOut) {
    const base = await crypto.subtle.importKey('raw', prfOut, 'HKDF', false, ['deriveKey']);
    return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: enc.encode('portfel-prf-v1') }, base,
      { name: 'AES-GCM', length: 256 }, false, ['wrapKey', 'unwrapKey']);
  }
  async function wrap(kek) {
    const iv = rand(12);
    const w = await crypto.subtle.wrapKey('raw', DEK, kek, { name: 'AES-GCM', iv });
    return { iv: b64(iv), wrapped: b64(w) };
  }
  async function unwrap(kek, o) {
    return crypto.subtle.unwrapKey('raw', unb64(o.wrapped), kek, { name: 'AES-GCM', iv: unb64(o.iv) },
      { name: 'AES-GCM' }, true, ['encrypt', 'decrypt']);
  }
  async function encryptState(key, state) {
    const iv = rand(12);
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(JSON.stringify(state)));
    return { iv: b64(iv), ct: b64(ct) };
  }
  async function decryptState(key, o) {
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(o.iv) }, key, unb64(o.ct));
    return JSON.parse(dec.decode(pt));
  }
  async function save() {
    if (!DEK || !S) return;
    await DB.set('data', await encryptState(DEK, S));
  }

  function emptyState() {
    return {
      v: 1,
      accounts: [
        { id: uid(), name: 'IKE', type: 'IKE' }, { id: uid(), name: 'IKZE', type: 'IKZE' },
        { id: uid(), name: 'Rachunek maklerski', type: 'MAKL' }, { id: uid(), name: 'Obligacje skarbowe', type: 'OBL' }
      ],
      instruments: [], txs: [], fx: {}, inflation: {},
      settings: { proxy: '', autolockMin: 3, lastPriceUpdate: null }
    };
  }

  async function setupPin(pin) {
    DEK = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
    const salt = rand(16);
    vault = { v: 1, pin: Object.assign({ salt: b64(salt) }, await wrap(await pinKey(pin, salt))), prf: null };
    S = emptyState();
    await DB.set('vault', vault);
    await save();
  }
  async function unlockPin(pin) {
    const key = await unwrap(await pinKey(pin, unb64(vault.pin.salt)), vault.pin);
    const data = await DB.get('data');
    S = await decryptState(key, data);
    DEK = key;
  }
  async function changePin(pin) {
    const salt = rand(16);
    vault.pin = Object.assign({ salt: b64(salt) }, await wrap(await pinKey(pin, salt)));
    await DB.set('vault', vault);
  }

  /* ---------- Biometria: WebAuthn + PRF ---------- */
  function prfSupported() { return !!(window.PublicKeyCredential && navigator.credentials && window.isSecureContext); }
  async function prfEval(credId, salt) {
    const a = await navigator.credentials.get({ publicKey: {
      challenge: rand(32), rpId: location.hostname, timeout: 60000, userVerification: 'required',
      allowCredentials: [{ type: 'public-key', id: credId }],
      extensions: { prf: { eval: { first: salt } } }
    } });
    const r = a.getClientExtensionResults();
    const out = r && r.prf && r.prf.results && r.prf.results.first;
    if (!out) throw new Error('Urządzenie nie zwróciło klucza PRF. Biometria z szyfrowaniem nie jest obsługiwana.');
    return out;
  }
  async function enableBiometrics() {
    if (!prfSupported()) throw new Error('Ta przeglądarka nie obsługuje WebAuthn.');
    const cred = await navigator.credentials.create({ publicKey: {
      rp: { name: 'Portfel', id: location.hostname },
      user: { id: rand(16), name: 'portfel', displayName: 'Portfel' },
      challenge: rand(32),
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
      authenticatorSelection: { authenticatorAttachment: 'platform', residentKey: 'required', userVerification: 'required' },
      timeout: 60000,
      extensions: { prf: {} }
    } });
    const ext = cred.getClientExtensionResults();
    if (!ext || !ext.prf || ext.prf.enabled === false) throw new Error('Passkey nie obsługuje PRF. Biometria z szyfrowaniem nie jest dostępna na tym urządzeniu.');
    const credId = new Uint8Array(cred.rawId), salt = rand(32);
    const out = await prfEval(credId, salt);
    vault.prf = Object.assign({ credId: b64(credId), salt: b64(salt) }, await wrap(await prfKey(out)));
    await DB.set('vault', vault);
  }
  async function unlockBio() {
    const out = await prfEval(unb64(vault.prf.credId), unb64(vault.prf.salt));
    const key = await unwrap(await prfKey(out), vault.prf);
    S = await decryptState(key, await DB.get('data'));
    DEK = key;
  }

  /* ---------- Ekran blokady ---------- */
  function lock() {
    DEK = null; S = null;
    $('#app').hidden = true; $('#lock').hidden = false;
    if ($('#dlg').open) $('#dlg').close();
    renderLock();
  }
  function afterUnlock() {
    $('#lock').hidden = true; $('#app').hidden = false;
    S.settings = Object.assign({ proxy: '', autolockMin: 3 }, S.settings || {});
    if (navigator.storage && navigator.storage.persist) navigator.storage.persist().catch(() => {});
    touch(); render();
  }
  function renderLock() {
    const b = $('#lock-body');
    if (!vault) {
      b.innerHTML = `<p class="muted">Ustaw PIN (min. 6 cyfr). PIN szyfruje dane i kopie zapasowe. Nie da się go odzyskać.</p>
        <input id="p1" type="password" inputmode="numeric" autocomplete="new-password" placeholder="PIN">
        <input id="p2" type="password" inputmode="numeric" autocomplete="new-password" placeholder="Powtórz PIN">
        <div class="err" id="lerr"></div>
        <button class="btn block" id="lgo">Utwórz portfel</button>
        <p class="small muted">Masz kopię zapasową? <a href="#" id="limp">Przywróć z pliku</a></p>`;
      $('#lgo').onclick = async () => {
        const p1 = $('#p1').value, p2 = $('#p2').value;
        if (!/^\d{6,}$/.test(p1)) return void ($('#lerr').textContent = 'PIN musi mieć min. 6 cyfr.');
        if (p1 !== p2) return void ($('#lerr').textContent = 'PIN-y są różne.');
        $('#lgo').disabled = true; $('#lerr').textContent = 'Tworzę klucze…';
        await setupPin(p1); afterUnlock();
        if (prfSupported()) toast('Biometrię włączysz w Ustawieniach.', 4000);
      };
      $('#limp').onclick = e => { e.preventDefault(); importBackup(); };
      return;
    }
    b.innerHTML = `${vault.prf ? '<button class="btn block" id="lbio">&#128070; Odblokuj biometrią</button><p class="muted small">albo wpisz PIN</p>' : ''}
      <input id="p1" type="password" inputmode="numeric" autocomplete="current-password" placeholder="PIN">
      <div class="err" id="lerr"></div>
      <button class="btn ${vault.prf ? 'sec' : ''} block" id="lgo">Odblokuj PIN-em</button>`;
    const go = async () => {
      $('#lgo').disabled = true; $('#lerr').textContent = 'Sprawdzam…';
      try { await unlockPin($('#p1').value); afterUnlock(); }
      catch (e) { $('#lerr').textContent = 'Błędny PIN.'; $('#lgo').disabled = false; $('#p1').value = ''; }
    };
    $('#lgo').onclick = go;
    $('#p1').onkeydown = e => { if (e.key === 'Enter') go(); };
    if (vault.prf) $('#lbio').onclick = async () => {
      try { await unlockBio(); afterUnlock(); }
      catch (e) { $('#lerr').textContent = e.name === 'NotAllowedError' ? 'Anulowano. Użyj PIN-u.' : (e.message || 'Błąd biometrii.'); }
    };
  }

  /* ---------- Automatyczna blokada ---------- */
  let lastTouch = Date.now(), hiddenAt = 0;
  function touch() { lastTouch = Date.now(); }
  ['pointerdown', 'keydown', 'scroll'].forEach(ev => document.addEventListener(ev, touch, { passive: true }));
  document.addEventListener('visibilitychange', () => {
    if (!S) return;
    if (document.hidden) hiddenAt = Date.now();
    else if (Date.now() - hiddenAt > num(S.settings.autolockMin) * 60000) lock();
  });
  setInterval(() => { if (S && Date.now() - lastTouch > num(S.settings.autolockMin) * 60000) lock(); }, 15000);

  /* ---------- Kopia zapasowa ---------- */
  async function exportBackup() {
    if (!vault || !DEK) return;
    await save();
    const payload = { app: 'portfel-pwa', v: 1, created: new Date().toISOString(), pin: vault.pin, iter: PBKDF2_ITER, data: await DB.get('data') };
    const name = 'portfel-kopia-' + today() + '.json';
    const file = new File([JSON.stringify(payload)], name, { type: 'application/json' });
    if (navigator.canShare && navigator.canShare({ files: [file] })) {
      try { await navigator.share({ files: [file], title: 'Portfel – kopia zaszyfrowana' }); return; }
      catch (e) { if (e.name === 'AbortError') return; }
    }
    const a = document.createElement('a'); a.href = URL.createObjectURL(file); a.download = name; a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 5000);
  }
  function importBackup() {
    const inp = document.createElement('input'); inp.type = 'file'; inp.accept = 'application/json,.json';
    inp.onchange = async () => {
      const f = inp.files[0]; if (!f) return;
      let p;
      try { p = JSON.parse(await f.text()); if (p.app !== 'portfel-pwa') throw 0; }
      catch (e) { return toast('To nie jest plik kopii Portfela.'); }
      const pin = prompt('Podaj PIN, którym zaszyfrowano kopię:');
      if (!pin) return;
      try {
        const key = await unwrap(await pinKey(pin, unb64(p.pin.salt)), p.pin);
        const st = await decryptState(key, p.data);
        if (S && !confirm('Zastąpić obecne dane danymi z kopii z ' + (p.created || '').slice(0, 10) + '?')) return;
        DEK = key; S = st;
        vault = { v: 1, pin: p.pin, prf: null };
        await DB.set('vault', vault); await save();
        toast('Przywrócono dane. Włącz ponownie biometrię w Ustawieniach.', 4500);
        afterUnlock();
      } catch (e) { toast('Błędny PIN albo uszkodzony plik.'); }
    };
    inp.click();
  }

  /* ---------- Notowania (Stooq) ---------- */
  function proxied(url) { const p = (S.settings.proxy || '').trim(); return p ? p + encodeURIComponent(url) : url; }
  async function stooqClose(sym) {
    const url = 'https://stooq.com/q/l/?s=' + encodeURIComponent(sym.toLowerCase()) + '&f=sd2c&h&e=csv';
    const r = await fetch(proxied(url), { cache: 'no-store' });
    if (!r.ok) throw new Error('HTTP ' + r.status);
    const lines = (await r.text()).trim().split(/\r?\n/);
    const cols = (lines[1] || '').split(',');
    const close = parseFloat(cols[2]);
    if (!isFinite(close)) throw new Error('brak danych dla ' + sym);
    return { price: close, date: cols[1] };
  }
  async function refreshPrices() {
    const used = new Set();
    const jobs = [];
    for (const i of S.instruments) {
      if (i.currency && i.currency !== 'PLN') used.add(i.currency);
      if (!i.stooq) continue;
      jobs.push(stooqClose(i.stooq).then(r => { i.price = r.price; i.priceDate = r.date; return true; }).catch(e => i.symbol + ': ' + e.message));
    }
    for (const c of used) {
      jobs.push(stooqClose(c.toLowerCase() + 'pln').then(r => { S.fx[c] = { rate: r.price, date: r.date }; return true; }).catch(e => c + 'PLN: ' + e.message));
    }
    if (!jobs.length) return toast('Brak instrumentów z symbolem Stooq.');
    toast('Pobieram notowania…', 10000);
    const res = await Promise.all(jobs);
    const errs = res.filter(x => x !== true);
    S.settings.lastPriceUpdate = new Date().toISOString();
    await save(); render();
    if (errs.length === res.length) toast('Nie pobrano notowań. Sprawdź proxy w Ustawieniach (CORS). ' + errs[0], 7000);
    else if (errs.length) toast('Pobrano ' + (res.length - errs.length) + ' z ' + res.length + '. Błędy: ' + errs.join('; '), 7000);
    else toast('Notowania zaktualizowane.');
  }

  /* ---------- Widoki ---------- */
  let tab = 'dash';
  const TITLES = { dash: 'Pulpit', tx: 'Transakcje', inst: 'Instrumenty', an: 'Analiza', set: 'Ustawienia' };
  const accName = id => { const a = S.accounts.find(x => x.id === id); return a ? a.name : '?'; };
  const instOf = id => S.instruments.find(x => x.id === id);

  function render() {
    if (!S) return;
    $('#title').textContent = TITLES[tab];
    document.querySelectorAll('.tabs button').forEach(b => b.classList.toggle('on', b.dataset.tab === tab));
    const v = $('#view');
    v.innerHTML = ({ dash: viewDash, tx: viewTx, inst: viewInst, an: viewAn, set: viewSet })[tab]();
    window.scrollTo(0, 0);
  }

  function viewDash() {
    const R = C.compute(S, today());
    const upd = S.settings.lastPriceUpdate ? new Date(S.settings.lastPriceUpdate).toLocaleString('pl-PL') : 'nigdy';
    let h = `<div class="card"><h2>Wartość wszystkich kont</h2>
      <p class="hero num">${money(R.total)}</p>
      <div class="kpis">
        <div class="kpi"><div class="l">Zysk (wartość − wpłaty netto)</div><div class="v num ${sign(R.gain)}">${money(R.gain)}</div></div>
        <div class="kpi"><div class="l">XIRR (roczna stopa zwrotu)</div><div class="v num ${sign(R.xirr)}">${pct(R.xirr)}</div></div>
      </div>
      <div class="btns"><button class="btn sec" data-act="prices">&#8635; Odśwież notowania</button></div>
      <p class="small muted">Ostatnia aktualizacja cen: ${esc(upd)}</p></div>`;
    h += '<div class="card"><h2>Konta</h2>';
    for (const a of R.accounts) {
      h += `<div class="row"><div class="main"><b>${esc(a.account.name)}</b><span class="small muted">${esc(ACCOUNT_TYPES[a.account.type] || '')} · XIRR <span class="${sign(a.xirr)}">${pct(a.xirr)}</span></span></div>
        <div class="right"><b class="num">${money(a.value)}</b><div class="small num ${sign(a.gain)}">${a.gain >= 0 ? '+' : ''}${money(a.gain)}</div></div></div>`;
      for (const w of a.warnings) h += `<div class="warn">${esc(w)}</div>`;
    }
    h += '</div>';
    if (!S.txs.length) h += `<div class="card"><p>Zacznij od wpłaty na konto, potem dodaj zakupy. Przycisk <b>+</b> jest na karcie Transakcje.</p></div>`;
    return h;
  }

  function txLabel(t) {
    const I = instOf(t.instrumentId);
    switch (t.type) {
      case 'BUY': case 'SELL': return `${TX_TYPES[t.type]} ${esc(I ? I.symbol : '?')} · ${N4.format(num(t.qty))} × ${N2.format(num(t.price))} ${esc(I ? I.currency : '')}`;
      case 'BOND': return `Obligacje ${esc(t.bond.series || t.bond.kind)} · ${num(t.qty)} szt.`;
      case 'BRED': { const L = S.txs.find(x => x.id === t.lotId); return `Wykup ${esc(L ? (L.bond.series || L.bond.kind) : '?')} · ${num(t.qty)} szt.`; }
      default: return TX_TYPES[t.type] + (I ? ' ' + esc(I.symbol) : '') + (t.note ? ' · ' + esc(t.note) : '');
    }
  }
  function txCash(t) {
    const q = num(t.qty), p = num(t.price), fx = num(t.fx) || 1, fee = num(t.fee), a = num(t.amount);
    return ({ DEP: a, WDR: -a, DIV: a, INT: a, FEE: -a, BUY: -(q * p * fx + fee), SELL: q * p * fx - fee, BOND: -q * p, BRED: a })[t.type] || 0;
  }
  function viewTx() {
    const list = [...S.txs].sort((a, b) => b.date.localeCompare(a.date) || (b.id > a.id ? 1 : -1));
    let h = '<div class="card">';
    if (!list.length) h += '<p class="muted">Brak transakcji.</p>';
    for (const t of list) {
      const c = txCash(t);
      h += `<div class="row click" data-act="edit-tx" data-id="${t.id}"><div class="main"><b>${txLabel(t)}</b>
        <span class="small muted">${t.date} · ${esc(accName(t.accountId))}</span></div>
        <div class="right num ${sign(c)}">${c >= 0 ? '+' : ''}${money(c)}</div></div>`;
    }
    return h + '</div><button class="btn fab" data-act="new-tx" aria-label="Dodaj transakcję">+</button>';
  }

  function viewInst() {
    let h = '<div class="card">';
    if (!S.instruments.length) h += '<p class="muted">Dodaj akcje i ETF-y, które masz w portfelu. Obligacje skarbowe dodajesz od razu jako transakcję.</p>';
    for (const i of S.instruments) {
      h += `<div class="row click" data-act="edit-inst" data-id="${i.id}"><div class="main"><b>${esc(i.symbol)}</b>
        <span class="small muted">${esc(i.name || '')} · ${esc(i.cls)}${i.stooq ? ' · Stooq: ' + esc(i.stooq) : ''}</span></div>
        <div class="right"><b class="num">${i.price != null && i.price !== '' ? N2.format(num(i.price)) + ' ' + esc(i.currency) : '–'}</b>
        <div class="small muted">${esc(i.priceDate || '')}</div></div></div>`;
    }
    const fx = Object.entries(S.fx || {});
    if (fx.length) h += '<p class="small muted">Kursy: ' + fx.map(([c, o]) => esc(c) + ' ' + N4.format(o.rate) + ' (' + esc(o.date || '') + ')').join(', ') + '</p>';
    return h + `<div class="btns"><button class="btn sec" data-act="prices">&#8635; Odśwież notowania</button></div></div>
      <button class="btn fab" data-act="new-inst" aria-label="Dodaj instrument">+</button>`;
  }

  function bars(rows, total) {
    return rows.map(r => {
      const share = total > 0 ? Math.max(0, r.value) / total : 0;
      return `<div class="bar"><div class="lbl"><span>${esc(r.key)}</span><span class="num">${money(r.value)} · ${(share * 100).toFixed(1).replace('.', ',')}%</span></div>
        <div class="track"><div class="fill" style="width:${(share * 100).toFixed(2)}%"></div></div></div>`;
    }).join('');
  }
  function viewAn() {
    const R = C.compute(S, today());
    const total = R.items.reduce((s, x) => s + Math.max(0, x.value), 0);
    const byAcc = C.groupBy(R.items.map(x => Object.assign({}, x, { acc: accName(x.accountId) })), 'acc');
    let h = `<div class="card"><h2>Stopa zwrotu na kontach</h2><div class="scroll"><table>
      <tr><th>Konto</th><th>Wartość</th><th>Wpłaty netto</th><th>Zysk</th><th>XIRR</th></tr>`;
    for (const a of R.accounts) h += `<tr><td>${esc(a.account.name)}</td><td class="num">${money(a.value)}</td><td class="num">${money(a.deposits - a.withdrawals)}</td>
      <td class="num ${sign(a.gain)}">${money(a.gain)}</td><td class="num ${sign(a.xirr)}">${pct(a.xirr)}</td></tr>`;
    h += `<tr><th>Razem</th><th class="num">${money(R.total)}</th><th class="num">${money(R.deposits - R.withdrawals)}</th><th class="num">${money(R.gain)}</th><th class="num">${pct(R.xirr)}</th></tr>
      </table></div><p class="small muted">XIRR liczy wpłaty i wypłaty z datami. Nie uwzględnia ulgi podatkowej IKZE.</p></div>`;
    h += `<div class="card"><h2>Alokacja: klasy aktywów</h2>${bars(C.groupBy(R.items, 'cls'), total) || '<p class="muted">Brak danych.</p>'}</div>`;
    h += `<div class="card"><h2>Alokacja: konta</h2>${bars(byAcc, total)}</div>`;
    h += `<div class="card"><h2>Alokacja: waluty</h2>${bars(C.groupBy(R.items, 'cur'), total)}</div>`;
    const pos = [];
    for (const a of R.accounts) for (const p of a.positions) pos.push(Object.assign({ acc: a.account.name }, p));
    if (pos.length) {
      h += `<div class="card"><h2>Pozycje</h2><div class="scroll"><table><tr><th>Instrument</th><th>Ilość</th><th>Koszt</th><th>Wartość</th><th>Wynik</th></tr>`;
      for (const p of pos.sort((a, b) => b.value - a.value)) h += `<tr><td>${esc(p.instrument.symbol)}<div class="small muted">${esc(p.acc)}</div></td><td class="num">${N4.format(p.qty)}</td>
        <td class="num">${money(p.cost)}</td><td class="num">${money(p.value)}</td><td class="num ${sign(p.value - p.cost)}">${p.cost > 0 ? pct(p.value / p.cost - 1) : '–'}</td></tr>`;
      h += '</table></div></div>';
    }
    if (R.bondRows.length) {
      h += `<div class="card"><h2>Obligacje skarbowe</h2><div class="scroll"><table><tr><th>Seria</th><th>Szt.</th><th>Okres</th><th>Oproc.</th><th>Wartość</th></tr>`;
      let est = false;
      for (const b of R.bondRows) {
        const u = b.unit; est = est || u.estimated;
        h += `<tr><td>${esc(b.tx.bond.series || b.tx.bond.kind)}<div class="small muted">${esc(accName(b.accountId))} · ${b.tx.date}</div></td><td class="num">${b.qty}</td>
          <td class="num">${u.matured ? 'wykup' : u.period + '/' + u.periods}</td><td class="num">${pct(u.rate)}${u.estimated ? '*' : ''}</td><td class="num">${money(b.value)}</td></tr>`;
      }
      h += `</table></div><p class="small muted">Wartość brutto: bez podatku Belki i bez opłaty za wcześniejszy wykup. Obligacje COI/ROR/DOR – wartość zawiera wypłacone odsetki.${est ? ' * oprocentowanie szacowane (brak inflacji w tabeli albo brak stawki okresu) – uzupełnij w Ustawieniach albo w transakcji.' : ''}</p></div>`;
    }
    return h;
  }

  function viewSet() {
    const infl = Object.keys(S.inflation || {}).sort().map(k => k + ';' + String(S.inflation[k]).replace('.', ',')).join('\n');
    let h = `<div class="card"><h2>Bezpieczeństwo</h2>
      <div class="row"><div class="main"><b>Biometria</b><span class="small muted">${vault.prf ? 'Włączona (klucz PRF szyfruje dane)' : 'Wyłączona'}</span></div>
        <button class="btn ${vault.prf ? 'sec' : ''}" data-act="${vault.prf ? 'bio-off' : 'bio-on'}">${vault.prf ? 'Wyłącz' : 'Włącz'}</button></div>
      <div class="row"><div class="main"><b>PIN</b><span class="small muted">Szyfruje dane i kopie zapasowe</span></div><button class="btn sec" data-act="pin">Zmień</button></div>
      <label class="f">Automatyczna blokada po (min)<input id="s-lock" type="number" min="1" max="60" value="${esc(S.settings.autolockMin)}"></label></div>`;
    h += `<div class="card"><h2>Kopia zapasowa</h2>
      <p class="small muted">Plik jest zaszyfrowany PIN-em. Wybierz „Dysk” w menu udostępniania, aby zapisać kopię na koncie Google.</p>
      <div class="btns"><button class="btn" data-act="export">Eksportuj kopię</button><button class="btn sec" data-act="import">Przywróć z pliku</button></div></div>`;
    h += `<div class="card"><h2>Konta</h2>`;
    for (const a of S.accounts) h += `<div class="row click" data-act="edit-acc" data-id="${a.id}"><div class="main"><b>${esc(a.name)}</b><span class="small muted">${esc(ACCOUNT_TYPES[a.type])}</span></div><span class="muted">&#9998;</span></div>`;
    h += `<div class="btns"><button class="btn sec" data-act="new-acc">+ Dodaj konto</button></div></div>`;
    h += `<div class="card"><h2>Notowania</h2>
      <label class="f">Adres proxy (opcjonalnie, np. https://twoj-worker.workers.dev/?url=)<input id="s-proxy" value="${esc(S.settings.proxy)}" placeholder="puste = bezpośrednio"></label>
      <p class="small muted">Stooq może blokować zapytania z przeglądarki (CORS). Wtedy użyj proxy z pliku worker.js (instrukcja w README).</p></div>`;
    h += `<div class="card"><h2>Inflacja r/r (GUS), %</h2>
      <p class="small muted">Jeden wiersz: RRRR-MM;wartość, np. 2025-10;2,8. Aplikacja liczy z niej oprocentowanie EDO, COI, ROS, ROD od 2. okresu.</p>
      <label class="f"><textarea id="s-infl" spellcheck="false">${esc(infl)}</textarea></label></div>`;
    h += `<div class="btns"><button class="btn block" data-act="save-set">Zapisz ustawienia</button></div>
      <div class="card" style="margin-top:12px"><h2>Strefa niebezpieczna</h2><button class="btn danger" data-act="wipe">Usuń wszystkie dane z telefonu</button></div>`;
    return h;
  }

  /* ---------- Okna dialogowe ---------- */
  let dlgHandler = null;
  function openDlg(html, handler) {
    $('#dlg-form').innerHTML = html; dlgHandler = handler;
    if (!$('#dlg').open) $('#dlg').showModal();
  }
  $('#dlg-form').addEventListener('submit', async e => {
    e.preventDefault();
    const act = e.submitter ? e.submitter.value : 'ok';
    if (act === 'cancel') return $('#dlg').close();
    const fd = Object.fromEntries(new FormData($('#dlg-form')).entries());
    try {
      const keep = await dlgHandler(act, fd);
      if (!keep) { $('#dlg').close(); await save(); render(); }
    } catch (err) { toast(err.message || String(err), 5000); }
  });
  const field = (label, name, val, attrs) => `<label class="f">${label}<input name="${name}" value="${esc(val == null ? '' : val)}" ${attrs || ''}></label>`;
  const select = (label, name, val, opts, attrs) => `<label class="f">${label}<select name="${name}" ${attrs || ''}>${opts.map(([k, v]) => `<option value="${esc(k)}" ${String(k) === String(val) ? 'selected' : ''}>${esc(v)}</option>`).join('')}</select></label>`;
  const btns = (del) => `<div class="btns"><button class="btn" value="ok">Zapisz</button><button class="btn sec" value="cancel" formnovalidate>Anuluj</button>${del ? '<button class="btn danger" value="del" formnovalidate>Usuń</button>' : ''}</div>`;
  const dec2 = 'inputmode="decimal" autocomplete="off"';

  function txForm(t, isNew) {
    const accOpts = S.accounts.map(a => [a.id, a.name]);
    const acc = S.accounts.find(a => a.id === t.accountId) || S.accounts[0];
    t.accountId = acc ? acc.id : '';
    let h = `<h3>${isNew ? 'Nowa transakcja' : 'Edycja transakcji'}</h3>`;
    h += select('Typ', 'type', t.type, Object.entries(TX_TYPES), 'data-rerender');
    h += field('Data', 'date', t.date, 'type="date" required');
    h += select('Konto', 'accountId', t.accountId, accOpts, 'data-rerender');
    if (['BUY', 'SELL'].includes(t.type)) {
      if (!S.instruments.length) h += '<div class="warn">Najpierw dodaj instrument na karcie Instrumenty.</div>';
      h += select('Instrument', 'instrumentId', t.instrumentId, S.instruments.map(i => [i.id, i.symbol + (i.name ? ' – ' + i.name : '') + ' (' + i.currency + ')']), 'required');
      h += field('Ilość', 'qty', t.qty, dec2 + ' required');
      h += field('Cena za sztukę (w walucie instrumentu)', 'price', t.price, dec2 + ' required');
      h += field('Kurs waluty do PLN (1 dla PLN)', 'fx', t.fx == null ? 1 : t.fx, dec2);
      h += field('Prowizja (PLN)', 'fee', t.fee || 0, dec2);
    } else if (t.type === 'BOND') {
      const b = t.bond || {};
      h += select('Rodzaj obligacji', 'kind', b.kind || 'EDO', Object.entries(C.BONDS).map(([k, v]) => [k, v.name]));
      h += field('Seria (np. EDO1236)', 'series', b.series, 'autocomplete="off"');
      h += field('Liczba obligacji (nominał 100 zł)', 'qty', t.qty, 'inputmode="numeric" required');
      h += field('Cena za sztukę (100 albo 99,90 przy zamianie)', 'price', t.price == null ? 100 : t.price, dec2);
      h += field('Oprocentowanie 1. okresu (%)', 'firstRate', b.firstRate, dec2 + ' required');
      h += field('Marża ponad inflację (%) – dla EDO/COI/ROS/ROD', 'margin', b.margin, dec2);
      h += field('Oprocentowanie kolejnych okresów (%), rozdziel średnikiem – opcjonalnie', 'rates', (b.rates || []).join('; '), 'autocomplete="off"');
      if (isNew) h += `<label class="chk"><input type="checkbox" name="extDep" ${acc && acc.type === 'OBL' ? 'checked' : ''}> Dodaj wpłatę tej samej kwoty (pieniądze z zewnątrz)</label>`;
    } else if (t.type === 'BRED') {
      const lots = S.txs.filter(x => x.type === 'BOND' && x.accountId === t.accountId);
      if (!lots.length) h += '<div class="warn">Na tym koncie nie ma obligacji.</div>';
      h += select('Partia obligacji', 'lotId', t.lotId, lots.map(l => [l.id, (l.bond.series || l.bond.kind) + ' z ' + l.date + ' (' + l.qty + ' szt.)']), 'required');
      h += field('Liczba wykupionych obligacji', 'qty', t.qty, 'inputmode="numeric" required');
      h += field('Kwota otrzymana na konto (PLN)', 'amount', t.amount, dec2 + ' required');
    } else {
      h += field('Kwota (PLN)', 'amount', t.amount, dec2 + ' required');
      if (['DIV', 'INT', 'FEE'].includes(t.type) && S.instruments.length) h += select('Instrument (opcjonalnie)', 'instrumentId', t.instrumentId || '', [['', '–']].concat(S.instruments.map(i => [i.id, i.symbol])));
    }
    h += field('Notatka', 'note', t.note, 'autocomplete="off"');
    if (['DEP', 'WDR'].includes(t.type)) h += '<p class="small muted">Wpłaty i wypłaty to przepływy z zewnątrz. Od nich liczy się XIRR.</p>';
    h += btns(!isNew);
    openDlg(h, async (act, fd) => {
      if (act === 'del') {
        if (S.txs.some(x => x.type === 'BRED' && x.lotId === t.id)) throw new Error('Najpierw usuń wykupy tej partii.');
        S.txs = S.txs.filter(x => x.id !== t.id); return false;
      }
      const o = { id: t.id || uid(), type: fd.type, date: fd.date, accountId: fd.accountId, note: fd.note || '' };
      if (['BUY', 'SELL'].includes(o.type)) {
        if (!fd.instrumentId) throw new Error('Wybierz instrument.');
        Object.assign(o, { instrumentId: fd.instrumentId, qty: num(fd.qty), price: num(fd.price), fx: num(fd.fx) || 1, fee: num(fd.fee) });
      } else if (o.type === 'BOND') {
        const rates = (fd.rates || '').split(/[;\s]+/).map(s => s.trim()).filter(Boolean).map(num);
        Object.assign(o, { qty: Math.round(num(fd.qty)), price: num(fd.price) || 100,
          bond: { kind: fd.kind, series: (fd.series || '').trim().toUpperCase(), firstRate: num(fd.firstRate), margin: num(fd.margin), rates } });
        if (fd.extDep) S.txs.push({ id: uid(), type: 'DEP', date: o.date, accountId: o.accountId, amount: o.qty * o.price, note: 'Wpłata na ' + (o.bond.series || o.bond.kind) });
      } else if (o.type === 'BRED') {
        if (!fd.lotId) throw new Error('Wybierz partię obligacji.');
        Object.assign(o, { lotId: fd.lotId, qty: Math.round(num(fd.qty)), amount: num(fd.amount) });
      } else {
        Object.assign(o, { amount: num(fd.amount), instrumentId: fd.instrumentId || undefined });
      }
      const i = S.txs.findIndex(x => x.id === o.id);
      if (i >= 0) S.txs[i] = o; else S.txs.push(o);
      return false;
    });
    // przelicz formularz po zmianie typu albo konta
    $('#dlg-form').querySelectorAll('[data-rerender]').forEach(el => el.addEventListener('change', () => {
      const fd = Object.fromEntries(new FormData($('#dlg-form')).entries());
      const nt = Object.assign({}, t, fd);
      if (fd.kind) nt.bond = Object.assign({}, t.bond, { kind: fd.kind, series: fd.series, firstRate: fd.firstRate, margin: fd.margin });
      txForm(nt, isNew);
    }));
  }

  function instForm(i, isNew) {
    let h = `<h3>${isNew ? 'Nowy instrument' : 'Edycja instrumentu'}</h3>`;
    h += field('Symbol (np. CDR, VWRA, ETFBW20TR)', 'symbol', i.symbol, 'required autocomplete="off"');
    h += field('Nazwa', 'name', i.name, 'autocomplete="off"');
    h += select('Klasa aktywów', 'cls', i.cls || 'Akcje', CLASSES.map(c => [c, c]));
    h += select('Waluta notowań', 'currency', i.currency || 'PLN', CURRENCIES.map(c => [c, c]));
    h += field('Symbol w Stooq (np. cdr, vwra.uk, aapl.us) – puste = cena ręczna', 'stooq', i.stooq, 'autocomplete="off" autocapitalize="none"');
    h += field('Cena (ręcznie albo z Stooq)', 'price', i.price, dec2);
    const used = !isNew && S.txs.some(t => t.instrumentId === i.id);
    h += btns(!isNew && !used);
    openDlg(h, async (act, fd) => {
      if (act === 'del') { S.instruments = S.instruments.filter(x => x.id !== i.id); return false; }
      const o = Object.assign({}, i, { id: i.id || uid(), symbol: fd.symbol.trim().toUpperCase(), name: fd.name.trim(), cls: fd.cls, currency: fd.currency,
        stooq: fd.stooq.trim().toLowerCase(), price: fd.price === '' ? null : num(fd.price) });
      if (fd.price !== '' && num(fd.price) !== num(i.price)) o.priceDate = today();
      const k = S.instruments.findIndex(x => x.id === o.id);
      if (k >= 0) S.instruments[k] = o; else S.instruments.push(o);
      return false;
    });
  }

  function accForm(a, isNew) {
    const used = !isNew && S.txs.some(t => t.accountId === a.id);
    let h = `<h3>${isNew ? 'Nowe konto' : 'Edycja konta'}</h3>`;
    h += field('Nazwa (np. IKE XTB)', 'name', a.name, 'required');
    h += select('Rodzaj', 'type', a.type || 'MAKL', Object.entries(ACCOUNT_TYPES));
    if (used) h += '<p class="small muted">Konta z transakcjami nie można usunąć.</p>';
    h += btns(!isNew && !used);
    openDlg(h, async (act, fd) => {
      if (act === 'del') { S.accounts = S.accounts.filter(x => x.id !== a.id); return false; }
      const o = { id: a.id || uid(), name: fd.name.trim(), type: fd.type };
      const k = S.accounts.findIndex(x => x.id === o.id);
      if (k >= 0) S.accounts[k] = o; else S.accounts.push(o);
      return false;
    });
  }

  function pinForm() {
    let h = '<h3>Zmiana PIN-u</h3>' + field('Obecny PIN', 'old', '', 'type="password" inputmode="numeric" required') +
      field('Nowy PIN (min. 6 cyfr)', 'p1', '', 'type="password" inputmode="numeric" required') +
      field('Powtórz nowy PIN', 'p2', '', 'type="password" inputmode="numeric" required') +
      '<p class="small muted">Stare kopie zapasowe nadal otworzysz starym PIN-em.</p>' + btns(false);
    openDlg(h, async (act, fd) => {
      try { await unwrap(await pinKey(fd.old, unb64(vault.pin.salt)), vault.pin); } catch (e) { throw new Error('Błędny obecny PIN.'); }
      if (!/^\d{6,}$/.test(fd.p1)) throw new Error('PIN musi mieć min. 6 cyfr.');
      if (fd.p1 !== fd.p2) throw new Error('PIN-y są różne.');
      await changePin(fd.p1); toast('PIN zmieniony.'); return false;
    });
  }

  function parseInflation(text) {
    const o = {};
    for (const line of text.split(/\r?\n/)) {
      const m = line.trim().match(/^(\d{4})-(\d{1,2})\s*[;\t ]\s*(-?[\d.,]+)/);
      if (m) o[m[1] + '-' + m[2].padStart(2, '0')] = num(m[3]);
    }
    return o;
  }

  /* ---------- Akcje ---------- */
  document.addEventListener('click', async e => {
    const tb = e.target.closest('[data-tab]');
    if (tb) { tab = tb.dataset.tab; render(); return; }
    const el = e.target.closest('[data-act]');
    if (!el || !S && el.dataset.act !== 'lock') return;
    const id = el.dataset.id;
    try {
      switch (el.dataset.act) {
        case 'lock': lock(); break;
        case 'prices': await refreshPrices(); break;
        case 'new-tx': txForm({ type: 'DEP', date: today(), accountId: (S.accounts[0] || {}).id }, true); break;
        case 'edit-tx': txForm(JSON.parse(JSON.stringify(S.txs.find(t => t.id === id))), false); break;
        case 'new-inst': instForm({}, true); break;
        case 'edit-inst': instForm(S.instruments.find(i => i.id === id), false); break;
        case 'new-acc': accForm({}, true); break;
        case 'edit-acc': accForm(S.accounts.find(a => a.id === id), false); break;
        case 'pin': pinForm(); break;
        case 'export': await exportBackup(); break;
        case 'import': importBackup(); break;
        case 'bio-on': await enableBiometrics(); toast('Biometria włączona.'); render(); break;
        case 'bio-off': vault.prf = null; await DB.set('vault', vault); toast('Biometria wyłączona. Usuń passkey „Portfel” w Menedżerze haseł Google.', 5000); render(); break;
        case 'save-set':
          S.settings.autolockMin = Math.min(60, Math.max(1, Math.round(num($('#s-lock').value)) || 3));
          S.settings.proxy = $('#s-proxy').value.trim();
          S.inflation = parseInflation($('#s-infl').value);
          await save(); toast('Zapisano. Wpisy inflacji: ' + Object.keys(S.inflation).length + '.'); render(); break;
        case 'wipe':
          if (confirm('Usunąć wszystkie dane z tego telefonu? Bez kopii zapasowej nie da się ich odzyskać.') && confirm('Na pewno?')) {
            await DB.clear(); vault = null; lock();
          }
          break;
      }
    } catch (err) {
      toast(err.name === 'NotAllowedError' ? 'Operacja anulowana.' : (err.message || String(err)), 5000);
    }
  });

  /* ---------- Start ---------- */
  (async function init() {
    if ('serviceWorker' in navigator && location.protocol === 'https:') navigator.serviceWorker.register('sw.js').catch(() => {});
    if (!window.crypto || !crypto.subtle) {
      $('#lock-body').innerHTML = '<p class="err">Aplikacja wymaga HTTPS (Web Crypto). Otwórz ją przez adres https://.</p>'; return;
    }
    await DB.open();
    vault = (await DB.get('vault')) || null;
    renderLock();
  })();
})();
