/* Portfel PWA - interfejs, szyfrowanie, przechowywanie danych. */
(function () {
  'use strict';
  const C = window.Calc;
  const $ = s => document.querySelector(s);
  const enc = new TextEncoder(), dec = new TextDecoder();
  const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const PLN = new Intl.NumberFormat('pl-PL', { style: 'currency', currency: 'PLN' });
  const N2 = new Intl.NumberFormat('pl-PL', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
  const N4 = new Intl.NumberFormat('pl-PL', { maximumFractionDigits: 8 });
  const money = v => PLN.format(v || 0);
  const pct = v => v == null ? '–' : (v * 100).toLocaleString('pl-PL', { minimumFractionDigits: 2, maximumFractionDigits: 2 }) + '%';
  const sign = v => v > 0.004 ? 'pos' : v < -0.004 ? 'neg' : '';
  const today = () => { const d = new Date(); return new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 10); };
  const uid = () => Date.now().toString(36) + Math.random().toString(36).slice(2, 8);
  const rand = n => crypto.getRandomValues(new Uint8Array(n));
  const b64 = buf => { const b = new Uint8Array(buf); let s = ''; for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]); return btoa(s); };
  const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  const num = C.num;

  const APP_VERSION = '6 (2026-12-07)';
  const ACCOUNT_TYPES = { IKE: 'IKE', IKZE: 'IKZE', PPK: 'PPK', MAKL: 'Rachunek maklerski', OBL: 'Obligacje skarbowe' };
  const SRC = { EE: 'pracownik', ER: 'pracodawca', ST: 'państwo' };
  const CLASSES = ['Akcje', 'Obligacje', 'Rynek pieniężny', 'Mieszane', 'Złoto i surowce', 'Nieruchomości', 'Kryptowaluty', 'Inne'];
  const OLD_CLS = { 'ETF akcyjny': 'Akcje', 'ETF obligacyjny': 'Obligacje', 'Obligacje korporacyjne': 'Obligacje', 'Obligacje skarbowe': 'Obligacje', 'Gotówka': 'Rynek pieniężny' };
  const KIND_DEF_CLS = { STOCK: 'Akcje', ETF: 'Akcje', FUND: 'Mieszane', CRYPTO: 'Kryptowaluty' };
  const CURRENCIES = ['PLN', 'USD', 'EUR', 'GBP', 'CHF'];
  const TX_TYPES = {
    DEP: 'Wpłata', WDR: 'Wypłata', BUY: 'Kupno', SELL: 'Sprzedaż', DIV: 'Dywidenda', INT: 'Odsetki',
    FEE: 'Opłata / podatek', BOND: 'Zakup obligacji skarbowych', BRED: 'Wykup obligacji', PPK: 'Wpłata PPK z zakupem jednostek', OPEN: 'Bilans otwarcia'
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
    for (const i of S.instruments) { if (OLD_CLS[i.cls]) i.cls = OLD_CLS[i.cls]; if (!i.kind) i.kind = C.kindOf(i); }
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
  // Pobiera tekst: najpierw bezposrednio, przy bledzie (np. CORS) przez proxy z Ustawien.
  async function getText(url) {
    const proxy = (S.settings.proxy || '').trim();
    try {
      const r = await fetch(url, { cache: 'no-store' });
      if (r.ok) return await r.text();
      if (!proxy) throw new Error('HTTP ' + r.status);
    } catch (e) { if (!proxy) throw e; }
    const r = await fetch(proxy + encodeURIComponent(url), { cache: 'no-store' });
    if (!r.ok) throw new Error('HTTP ' + r.status);
    return r.text();
  }
  const KNF = 'https://wybieramfundusze-api.knf.gov.pl';
  async function knfSearch(q) {
    const j = JSON.parse(await getText(KNF + '/v1/subfunds?size=30&search=' + encodeURIComponent(q)));
    return (j.content || []).map(o => ({ id: o.subfundId != null ? o.subfundId : o.id, name: o.name || o.subfundName || o.fullName || ('subfundusz ' + (o.subfundId || o.id)) }));
  }
  async function knfPrice(i) {
    let url = KNF + '/v1/valuations/units?size=5&sort=date,desc&subfundId=' + encodeURIComponent(i.knf);
    url += i.knfUnit ? '&unit=' + encodeURIComponent(i.knfUnit) : '&isPrimary=true';
    const j = JSON.parse(await getText(url));
    const v = (j.content || []).filter(x => isFinite(parseFloat(x.valuation))).sort((a, b) => String(b.date).localeCompare(String(a.date)))[0];
    if (!v) throw new Error('brak wyceny w KNF');
    i.price = parseFloat(v.valuation); i.priceDate = String(v.date).slice(0, 10); if (v.currency) i.currency = v.currency;
    return true;
  }
  // Wycena jednostki z dnia d albo ostatnia wczesniejsza (do 14 dni wstecz).
  async function knfPriceAt(i, d) {
    const from = C.fd(C.addMonths(C.pd(d), 0)); const f2 = new Date(C.pd(d).getTime() - 14 * 864e5).toISOString().slice(0, 10);
    let url = KNF + '/v1/valuations/units?size=20&sort=date,desc&subfundId=' + encodeURIComponent(i.knf) + '&fromDate=' + f2 + '&toDate=' + from;
    url += i.knfUnit ? '&unit=' + encodeURIComponent(i.knfUnit) : '&isPrimary=true';
    const j = JSON.parse(await getText(url));
    const v = (j.content || []).filter(x => isFinite(parseFloat(x.valuation)) && String(x.date).slice(0, 10) <= d).sort((a, b) => String(b.date).localeCompare(String(a.date)))[0];
    if (!v) throw new Error('brak wyceny w KNF dla tej daty');
    return { price: parseFloat(v.valuation), date: String(v.date).slice(0, 10), currency: v.currency };
  }
  async function stooqClose(sym) {
    const url = 'https://stooq.com/q/l/?s=' + encodeURIComponent(sym.toLowerCase()) + '&f=sd2c&h&e=csv';
    const lines = (await getText(url)).trim().split(/\r?\n/);
    const cols = (lines[1] || '').split(',');
    const close = parseFloat(cols[2]);
    if (!isFinite(close)) throw new Error('brak danych dla ' + sym);
    return { price: close, date: cols[1] };
  }
  async function coingecko(list) {
    const ids = [...new Set(list.map(i => i.cg.toLowerCase()))].join(',');
    const j = JSON.parse(await getText('https://api.coingecko.com/api/v3/simple/price?ids=' + encodeURIComponent(ids) + '&vs_currencies=pln')), miss = [];
    for (const i of list) {
      const v = j[i.cg.toLowerCase()];
      if (v && isFinite(v.pln)) { i.price = v.pln; i.currency = 'PLN'; i.priceDate = today(); } else miss.push(i.symbol);
    }
    if (miss.length) throw new Error('brak kursu dla ' + miss.join(', '));
    return true;
  }
  async function refreshPrices() {
    const used = new Set();
    const jobs = [];
    const cg = S.instruments.filter(i => i.kind === 'CRYPTO' && i.cg);
    if (cg.length) jobs.push(coingecko(cg).catch(e => 'CoinGecko: ' + e.message));
    for (const i of S.instruments) {
      if (i.kind === 'CRYPTO') continue;
      if (i.currency && i.currency !== 'PLN') used.add(i.currency);
      if (i.kind === 'FUND' && i.knf) { jobs.push(knfPrice(i).catch(e => i.symbol + ': ' + e.message)); continue; }
      if (!i.stooq) continue;
      jobs.push(stooqClose(i.stooq).then(r => { i.price = r.price; i.priceDate = r.date; return true; }).catch(e => i.symbol + ': ' + e.message));
    }
    for (const c of used) {
      jobs.push(stooqClose(c.toLowerCase() + 'pln').then(r => { S.fx[c] = { rate: r.price, date: r.date }; return true; }).catch(e => c + 'PLN: ' + e.message));
    }
    if (!jobs.length) return toast('Brak walorów z symbolem Stooq, KNF albo CoinGecko.');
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
  let tab = 'dash', curAcc = null;
  const TITLES = { dash: 'Pulpit', acc: 'Konto', tx: 'Transakcje', inst: 'Walory', an: 'Analiza', set: 'Ustawienia' };
  const accName = id => { const a = S.accounts.find(x => x.id === id); return a ? a.name : '?'; };
  const instOf = id => S.instruments.find(x => x.id === id);

  function render() {
    if (!S) return;
    if (tab === 'acc' && !S.accounts.some(a => a.id === curAcc)) tab = 'dash';
    $('#title').textContent = tab === 'acc' ? accName(curAcc) : TITLES[tab];
    document.querySelectorAll('.tabs button').forEach(b => b.classList.toggle('on', b.dataset.tab === (tab === 'acc' ? 'dash' : tab)));
    const v = $('#view');
    v.innerHTML = ({ dash: viewDash, acc: viewAcc, tx: viewTx, inst: viewInst, an: viewAn, set: viewSet })[tab]();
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
      h += `<div class="row click" data-act="open-acc" data-id="${a.account.id}"><div class="main"><b>${esc(a.account.name)}</b><span class="small muted">${esc(ACCOUNT_TYPES[a.account.type] || '')} · XIRR <span class="${sign(a.xirr)}">${pct(a.xirr)}</span></span></div>
        <div class="right"><b class="num">${money(a.value)}</b><div class="small num ${sign(a.gain)}">${a.gain >= 0 ? '+' : ''}${money(a.gain)}</div></div></div>`;
      for (const w of a.warnings) h += `<div class="warn">${esc(w)}</div>`;
    }
    h += '</div>';
    if (!S.txs.length) h += `<div class="card"><p>Dotknij konta, aby dodać wpłatę i walory (akcje, ETF, fundusze, obligacje skarbowe, kryptowaluty).</p></div>`;
    return h;
  }

  function viewAcc() {
    const R = C.compute(S, today());
    const a = R.accounts.find(x => x.account.id === curAcc);
    const acc = a.account;
    let h = `<button class="btn sec" data-act="back">&#8592; Pulpit</button>
      <div class="card" style="margin-top:10px"><h2>${esc(ACCOUNT_TYPES[acc.type])}</h2><p class="hero num">${money(a.value)}</p>
      <div class="kpis"><div class="kpi"><div class="l">Zysk</div><div class="v num ${sign(a.gain)}">${money(a.gain)}</div></div>
      <div class="kpi"><div class="l">XIRR</div><div class="v num ${sign(a.xirr)}">${pct(a.xirr)}</div></div></div>
      ${acc.type === 'PPK' ? `<div class="kpis"><div class="kpi"><div class="l">Zysk od Twoich wpłat</div><div class="v num ${sign(a.ownGain)}">${money(a.ownGain)}</div></div>
        <div class="kpi"><div class="l">XIRR od Twoich wpłat</div><div class="v num ${sign(a.ownXirr)}">${pct(a.ownXirr)}</div></div>
        <div class="kpi"><div class="l">Wpłaty: Ty / pracodawca / państwo</div><div class="v num small">${money(a.src.EE)} / ${money(a.src.ER)} / ${money(a.src.ST)}</div></div>
        <div class="kpi"><div class="l">Kwota przy zwrocie (szacunek)</div><div class="v num">${a.refund != null ? money(a.refund) : '–'}</div></div></div>
        <p class="small muted">Zwrot przed 60. r.ż.: bez dopłat państwa, 30% części od pracodawcy trafia do ZUS, 19% podatku od zysku. Szacunek proporcjonalny do wpłat.</p>` : ''}
      <div class="btns">${acc.type === 'PPK' ? '<button class="btn" data-act="acc-ppk">+ Wpłata PPK</button>' : '<button class="btn" data-act="acc-buy">+ Kup walor</button><button class="btn" data-act="acc-bond">+ Obligacje skarbowe</button>'}
      <button class="btn sec" data-act="acc-open">Bilans otwarcia</button>
      <button class="btn sec" data-act="acc-dep">Wpłata</button><button class="btn sec" data-act="acc-other">Inna operacja</button>
      <button class="btn sec" data-act="prices">&#8635; Odśwież wyceny</button></div></div>`;
    for (const w of a.warnings) h += `<div class="warn">${esc(w)}</div>`;
    if ((acc.type === 'IKE' || acc.type === 'IKZE') && a.positions.some(p => p.instrument.kind === 'CRYPTO'))
      h += '<div class="warn">Kryptowaluty nie mogą być na IKE/IKZE. Sprawdź, czy wybrano właściwe konto.</div>';
    const groups = {};
    for (const p of a.positions) (groups[p.kind] = groups[p.kind] || []).push(p);
    const order = Object.values(C.KINDS);
    for (const k of Object.keys(groups).sort((x, y) => order.indexOf(x) - order.indexOf(y))) {
      const list = groups[k].sort((x, y) => y.value - x.value);
      h += `<div class="card"><h2>${esc(k)} · ${money(list.reduce((s, p) => s + p.value, 0))}</h2>`;
      for (const p of list) {
        const I = p.instrument, res = p.value - p.cost;
        h += `<div class="row click" data-act="pos" data-id="${I.id}"><div class="main"><b>${esc(I.symbol)}</b>
          <span class="small muted">${[esc(I.name || ''), N4.format(p.qty) + (I.kind === 'FUND' ? ' j.u.' : ''), esc(p.note || '')].filter(Boolean).join(' · ')}</span></div>
          <div class="right"><b class="num">${money(p.value)}</b><div class="small num ${sign(res)}">${p.cost > 0 ? pct(p.value / p.cost - 1) : ''}</div></div></div>`;
      }
      h += '</div>';
    }
    const bonds = R.bondRows.filter(b => b.accountId === curAcc);
    if (bonds.length) {
      h += `<div class="card"><h2>${esc(C.RETAIL)} · ${money(bonds.reduce((s, b) => s + b.value, 0))}</h2>`;
      for (const b of bonds) h += `<div class="row click" data-act="edit-tx" data-id="${b.tx.id}"><div class="main"><b>${esc(b.tx.bond.series || b.tx.bond.kind)}</b>
        <span class="small muted">${b.qty} szt. · od ${b.tx.date} · ${b.unit.matured ? 'do wykupu' : 'okres ' + b.unit.period + '/' + b.unit.periods} · ${pct(b.unit.rate)}${b.unit.estimated ? '*' : ''}</span></div>
        <div class="right"><b class="num">${money(b.value)}</b><div class="small num ${sign(b.value - b.cost)}">${pct(b.value / b.cost - 1)}</div></div></div>`;
      h += '</div>';
    }
    h += `<div class="card"><div class="row"><div class="main"><b>Gotówka</b></div><div class="right num ${a.cash < 0 ? 'neg' : ''}">${money(a.cash)}</div></div></div>`;
    const txs = S.txs.filter(t => t.accountId === curAcc).sort((x, y) => y.date.localeCompare(x.date)).slice(0, 10);
    if (txs.length) {
      h += '<div class="card"><h2>Ostatnie operacje</h2>';
      for (const t of txs) { const c = txCash(t); h += `<div class="row click" data-act="edit-tx" data-id="${t.id}"><div class="main"><b>${txLabel(t)}</b><span class="small muted">${t.date}</span></div>${cashCell(t, c)}</div>`; }
      h += '</div>';
    }
    return h;
  }

  function txLabel(t) {
    const I = instOf(t.instrumentId);
    switch (t.type) {
      case 'BUY': case 'SELL': return `${TX_TYPES[t.type]} ${esc(I ? I.symbol : '?')} · ${N4.format(num(t.qty))} × ${N4.format(num(t.price))} ${esc(I ? I.currency : '')}`;
      case 'BOND': return `Obligacje ${esc(t.bond.series || t.bond.kind)} · ${num(t.qty)} szt.`;
      case 'OPEN': return `Bilans otwarcia ${esc(I ? I.symbol : '?')} · ${N4.format(num(t.qty))}`;
      case 'BRED': { const L = S.txs.find(x => x.id === t.lotId); return `Wykup ${esc(L ? (L.bond.series || L.bond.kind) : '?')} · ${num(t.qty)} szt.`; }
      default: return TX_TYPES[t.type] + (t.type === 'DEP' && t.src && t.src !== 'EE' ? ' (' + SRC[t.src] + ')' : '') + (I ? ' ' + esc(I.symbol) : '') + (t.note ? ' · ' + esc(t.note) : '');
    }
  }
  function txCash(t) {
    const q = num(t.qty), fx = num(t.fx) || 1, fee = num(t.fee), a = num(t.amount), ac = num(t.accrued);
    const p = ['BUY', 'SELL'].includes(t.type) ? C.unitValue(instOf(t.instrumentId), t.price) : num(t.price);
    return ({ DEP: a, WDR: -a, DIV: a, INT: a, FEE: -a, BUY: -(q * p * fx + fee + ac), SELL: q * p * fx - fee + ac, BOND: -q * p, BRED: a })[t.type] || 0;
  }
  function cashCell(t, c) {
    if (t.type === 'OPEN') return `<div class="right num muted">${money(num(t.amount))}</div>`;
    return `<div class="right num ${sign(c)}">${c >= 0 ? '+' : ''}${money(c)}</div>`;
  }
  function viewTx() {
    const list = [...S.txs].sort((a, b) => b.date.localeCompare(a.date) || (b.id > a.id ? 1 : -1));
    let h = '<div class="card">';
    if (!list.length) h += '<p class="muted">Brak transakcji.</p>';
    for (const t of list) {
      const c = txCash(t);
      h += `<div class="row click" data-act="edit-tx" data-id="${t.id}"><div class="main"><b>${txLabel(t)}</b>
        <span class="small muted">${t.date} · ${esc(accName(t.accountId))}</span></div>
        ${cashCell(t, c)}</div>`;
    }
    return h + '</div><button class="btn fab" data-act="new-tx" aria-label="Dodaj transakcję">+</button>';
  }

  function viewInst() {
    let h = '<div class="card">';
    if (!S.instruments.length) h += '<p class="muted">Lista walorów (akcje, ETF, fundusze, kryptowaluty). Obligacje skarbowe dodajesz w koncie przyciskiem „+ Obligacje skarbowe”. Walor dodasz też wprost przy zakupie na koncie.</p>';
    for (const i of S.instruments) {
      h += `<div class="row click" data-act="edit-inst" data-id="${i.id}"><div class="main"><b>${esc(i.symbol)}</b>
        <span class="small muted">${esc(C.KINDS[i.kind] || '')} · ${esc(i.cls)}${i.stooq ? ' · Stooq: ' + esc(i.stooq) : ''}${i.cg ? ' · CoinGecko: ' + esc(i.cg) : ''}</span></div>
        <div class="right"><b class="num">${i.price != null && i.price !== '' ? N4.format(num(i.price)) + ' ' + esc(i.currency) : '–'}</b>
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
    h += `<div class="card"><h2>Alokacja: rodzaje walorów</h2>${bars(C.groupBy(R.items, 'kind'), total)}</div>`;
    h += `<div class="card"><h2>Alokacja: konta</h2>${bars(byAcc, total)}</div>`;
    h += `<div class="card"><h2>Alokacja: waluty</h2>${bars(C.groupBy(R.items, 'cur'), total)}</div>`;
    const pos = [];
    for (const a of R.accounts) for (const p of a.positions) pos.push(Object.assign({ acc: a.account.name }, p));
    if (pos.length) {
      h += `<div class="card"><h2>Pozycje</h2><div class="scroll"><table><tr><th>Instrument</th><th>Ilość</th><th>Koszt</th><th>Wartość</th><th>Wynik</th></tr>`;
      for (const p of pos.sort((a, b) => b.value - a.value)) h += `<tr><td>${esc(p.instrument.symbol)}<div class="small muted">${esc(p.acc)} · ${esc(p.kind)}</div></td><td class="num">${N4.format(p.qty)}</td>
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
      <p class="small muted" style="text-align:center">Portfel, wersja ${APP_VERSION}</p>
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
      if (!keep || typeof keep === 'function') { $('#dlg').close(); await save(); render(); }
      if (typeof keep === 'function') keep();
    } catch (err) { toast(err.message || String(err), 5000); }
  });
  const field = (label, name, val, attrs) => `<label class="f">${label}<input name="${name}" value="${esc(val == null ? '' : val)}" ${attrs || ''}></label>`;
  const select = (label, name, val, opts, attrs) => `<label class="f">${label}<select name="${name}" ${attrs || ''}>${opts.map(([k, v]) => `<option value="${esc(k)}" ${String(k) === String(val) ? 'selected' : ''}>${esc(v)}</option>`).join('')}</select></label>`;
  const btns = (del) => `<div class="btns"><button class="btn" value="ok">Zapisz</button><button class="btn sec" value="cancel" formnovalidate>Anuluj</button>${del ? '<button class="btn danger" value="del" formnovalidate>Usuń</button>' : ''}</div>`;
  const dec2 = 'inputmode="decimal" autocomplete="off"';

  function lastPpkFund(accId) {
    const b = S.txs.filter(t => t.accountId === accId && (t.type === 'BUY' || t.type === 'OPEN')).sort((x, y) => y.date.localeCompare(x.date))[0];
    return b ? b.instrumentId : '';
  }
  function txForm(t, isNew) {
    const accOpts = S.accounts.map(a => [a.id, a.name]);
    const acc = S.accounts.find(a => a.id === t.accountId) || S.accounts[0];
    t.accountId = acc ? acc.id : '';
    let h = `<h3>${isNew ? 'Nowa transakcja' : 'Edycja transakcji'}</h3>`;
    h += select('Typ', 'type', t.type, Object.entries(TX_TYPES).filter(([k]) => k !== 'PPK' || isNew), 'data-rerender');
    h += field('Data', 'date', t.date, 'type="date" required');
    h += select('Konto', 'accountId', t.accountId, accOpts, 'data-rerender');
    if (t.type === 'OPEN') {
      const I = instOf(t.instrumentId);
      const opts = [['', '– wybierz –']].concat(S.instruments.map(i => [i.id, i.symbol + (i.name ? ' – ' + i.name : '') + ' (' + (C.KINDS[i.kind] || '') + ')']), [['__new', '+ Nowy walor…']]);
      h += select('Walor', 'instrumentId', t.instrumentId || '', opts, 'data-inst required');
      h += field(I && I.kind === 'FUND' ? 'Liczba jednostek na dzień bilansu' : 'Ilość na dzień bilansu', 'qty', t.qty, dec2 + ' required');
      h += field('Suma wpłat na ten walor (PLN) – z historii TFI / domu maklerskiego', 'amount', t.amount, dec2);
      if (acc && acc.type === 'PPK') {
        h += field('W tym: Twoje wpłaty (PLN)', 'srcEE', t.srcEE, dec2);
        h += field('W tym: wpłaty pracodawcy (PLN)', 'srcER', t.srcER, dec2);
        h += field('W tym: dopłaty państwa (PLN)', 'srcST', t.srcST, dec2);
      }
      h += '<p class="small muted">Data = dzień pierwszej wpłaty (albo środek okresu wpłat). Dokładniejszy XIRR: dodaj kilka bilansów, np. jeden na każdy rok, z sumą wpłat z tego roku i jednostkami nabytymi w tym roku. Puste pole sumy wpłat = aplikacja przyjmie wartość z dnia bilansu i policzy zysk dopiero od tej daty.</p>';
    }
    if (t.type === 'PPK' || (t.type === 'DEP' && acc && acc.type === 'PPK'))
      h += select('Źródło wpłaty', 'src', t.src || 'EE', Object.entries(SRC));
    if (['BUY', 'SELL', 'PPK'].includes(t.type)) {
      const I = instOf(t.instrumentId);
      const opts = [['', '– wybierz –']].concat(S.instruments.map(i => [i.id, i.symbol + (i.name ? ' – ' + i.name : '') + ' (' + (C.KINDS[i.kind] || '') + ', ' + i.currency + ')']), [['__new', '+ Nowy walor…']]);
      h += select('Walor', 'instrumentId', t.instrumentId || '', opts, 'data-inst required');
      const buy = t.type !== 'SELL';
      h += field(t.type === 'PPK' ? 'Kwota wpłaty (PLN)' : buy ? 'Kwota zakupu (PLN, z prowizją)' : 'Kwota otrzymana (PLN, po prowizji)', 'amount', t.amount, dec2 + (t.type === 'PPK' ? ' required' : ''));
      h += field(I && I.kind === 'FUND' ? 'Liczba jednostek uczestnictwa' : I && I.kind === 'CRYPTO' ? 'Ilość (np. 0,0125)' : 'Ilość', 'qty', t.qty, dec2);
      h += field(I && I.kind === 'FUND' ? 'Wycena jednostki (' + I.currency + ')' : 'Cena za jednostkę (' + (I ? I.currency : 'waluta waloru') + ')', 'price', t.price, dec2);
      if (I && I.kind === 'FUND' && I.knf) h += '<div class="btns"><button type="button" class="btn sec" id="knf-day">Pobierz wycenę z KNF z dnia transakcji</button></div><p class="small muted" id="knf-day-info"></p>';
      h += '<p class="small muted">Wpisz 2 z 3 pól: kwota, ilość, cena. Trzecie aplikacja obliczy sama.</p>';
      if (!I || I.currency !== 'PLN') h += field('Kurs waluty do PLN (1 dla PLN)', 'fx', t.fx == null ? (I && S.fx[I.currency] ? S.fx[I.currency].rate : 1) : t.fx, dec2);
      if (t.type !== 'PPK') h += field('Prowizja (PLN)', 'fee', t.fee || 0, dec2);
      if (I && I.kind === 'CRYPTO' && acc && (acc.type === 'IKE' || acc.type === 'IKZE')) h += '<div class="warn">Kryptowalut nie można trzymać na IKE/IKZE.</div>';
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
    } else if (t.type !== 'OPEN') {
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
      if (o.type === 'DEP' && fd.src) o.src = fd.src;
      if (o.type === 'OPEN') {
        if (!fd.instrumentId || fd.instrumentId === '__new') throw new Error('Wybierz walor.');
        if (!(num(fd.qty) > 0)) throw new Error('Podaj liczbę jednostek.');
        let amount = num(fd.amount);
        if (!(amount > 0)) {
          // brak kwoty: wartosc z dnia bilansu (KNF z tej daty, inaczej biezaca cena waloru)
          const OI = instOf(fd.instrumentId);
          let px = null;
          if (OI && OI.kind === 'FUND' && OI.knf) { try { px = (await knfPriceAt(OI, o.date)).price; } catch (e) { /* nizej */ } }
          if (px == null && OI && OI.price != null && OI.price !== '') px = num(OI.price) * (OI.currency === 'PLN' ? 1 : ((S.fx[OI.currency] || {}).rate || 1));
          if (px == null) throw new Error('Brak wyceny z dnia bilansu. Wpisz kwotę zainwestowaną albo cenę w walorze.');
          amount = Math.round(num(fd.qty) * px * 100) / 100;
          o.note = (o.note ? o.note + ' · ' : '') + 'wartość z dnia bilansu';
        }
        Object.assign(o, { instrumentId: fd.instrumentId, qty: num(fd.qty), amount });
        if (fd.srcEE !== undefined) Object.assign(o, { srcEE: num(fd.srcEE), srcER: num(fd.srcER), srcST: num(fd.srcST) });
        const k = S.txs.findIndex(x => x.id === o.id);
        if (k >= 0) S.txs[k] = o; else S.txs.push(o);
        return false;
      }
      if (['BUY', 'SELL', 'PPK'].includes(o.type)) {
        if (!fd.instrumentId || fd.instrumentId === '__new') throw new Error('Wybierz walor.');
        const fx = num(fd.fx) || 1, fee = num(fd.fee), sgn = o.type === 'SELL' ? 1 : -1;
        let qty = fd.qty === '' ? null : num(fd.qty), price = fd.price === '' ? null : num(fd.price);
        const amt = fd.amount === '' || fd.amount == null ? null : num(fd.amount);
        const net = amt == null ? null : amt + sgn * fee; // kwota bez prowizji, w PLN
        const FI = instOf(fd.instrumentId);
        if (price == null && FI && FI.kind === 'FUND' && FI.knf) {
          // brak wyceny w formularzu: pobierz z KNF z dnia transakcji
          try { price = (await knfPriceAt(FI, o.date)).price; }
          catch (e) { if (!qty) throw new Error('Nie pobrano wyceny z KNF (' + e.message + '). Wpisz liczbę jednostek z historii TFI.'); }
        }
        if (price == null && qty && net != null) price = net / qty / fx;
        else if (qty == null && price && net != null) qty = net / price / fx;
        if (!qty || price == null) throw new Error(FI && FI.kind === 'FUND' && !FI.knf
          ? 'Podaj kwotę i liczbę jednostek (z historii TFI) albo połącz fundusz z KNF w Walory → fundusz → Szukaj.'
          : 'Podaj 2 z 3 pól: kwota, ilość, cena.');
        Object.assign(o, { instrumentId: fd.instrumentId, qty, price, fx, fee });
        if (o.type === 'PPK') {
          // Wplata PPK = wplata ze zrodla + zakup jednostek za te sama kwote.
          const amt = num(fd.amount);
          S.txs.push({ id: uid(), type: 'DEP', src: fd.src || 'EE', date: o.date, accountId: o.accountId, amount: amt, note: o.note });
          o.type = 'BUY'; o.price = amt / qty / fx;
        }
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
    // przelicz formularz po zmianie typu, konta albo waloru
    const current = () => {
      const fd = Object.fromEntries(new FormData($('#dlg-form')).entries());
      const nt = Object.assign({}, t, fd);
      if (fd.kind) nt.bond = Object.assign({}, t.bond, { kind: fd.kind, series: fd.series, firstRate: fd.firstRate, margin: fd.margin });
      return nt;
    };
    $('#dlg-form').querySelectorAll('[data-rerender]').forEach(el => el.addEventListener('change', () => txForm(current(), isNew)));
    // auto-przeliczenie liczby jednostek z kwoty i ceny
    const fq = $('#dlg-form');
    if (['BUY', 'SELL', 'PPK'].includes(t.type) && fq.elements['amount'] && fq.elements['price']) {
      let auto = !fq.elements['qty'].value;
      const recalc = () => {
        const a = fq.elements['amount'].value, p = num(fq.elements['price'].value), fx = fq.elements['fx'] ? num(fq.elements['fx'].value) || 1 : 1;
        const fee = fq.elements['fee'] ? num(fq.elements['fee'].value) : 0;
        if (!auto || a === '' || !(p > 0)) return;
        const net = num(a) + (t.type === 'SELL' ? fee : -fee);
        fq.elements['qty'].value = String(Math.round(net / p / fx * 1e6) / 1e6).replace('.', ',');
      };
      fq.elements['qty'].addEventListener('input', () => { auto = !fq.elements['qty'].value; });
      ['amount', 'price', 'fee', 'fx'].forEach(n => fq.elements[n] && fq.elements[n].addEventListener('input', recalc));
      fq.addEventListener('knfprice', recalc);
    }
    const kd = $('#knf-day');
    if (kd) {
      const I = instOf(t.instrumentId), f = $('#dlg-form');
      const get = async () => {
        const d = f.elements['date'].value; if (!d) return;
        $('#knf-day-info').textContent = 'Pobieram wycenę z ' + d + '…';
        try {
          const v = await knfPriceAt(I, d);
          f.elements['price'].value = String(v.price).replace('.', ',');
          f.dispatchEvent(new Event('knfprice'));
          $('#knf-day-info').textContent = 'Wycena ' + v.price + ' ' + (v.currency || '') + ' z dnia ' + v.date + '.';
        } catch (e) { $('#knf-day-info').textContent = 'Nie pobrano wyceny: ' + e.message; }
      };
      kd.onclick = get;
      f.elements['date'].addEventListener('change', get);
      if (isNew && !t.price) get();
    }
    const sel = $('#dlg-form [data-inst]');
    if (sel) sel.addEventListener('change', () => {
      const nt = current(); delete nt.fx;
      if (sel.value === '__new') { nt.instrumentId = ''; instForm({}, true, o => txForm(Object.assign(nt, { instrumentId: o.id }), isNew)); }
      else txForm(nt, isNew);
    });
  }

  function instForm(i, isNew, onDone) {
    const kind = i.kind || 'STOCK';
    let h = `<h3>${isNew ? 'Nowy walor' : 'Edycja waloru'}</h3>`;
    h += select('Rodzaj waloru', 'kind', kind, Object.entries(C.KINDS), 'data-rerender');
    if (kind === 'CRYPTO') {
      h += field('Symbol (np. BTC, ETH)', 'symbol', i.symbol, 'required autocomplete="off"');
      h += field('Nazwa', 'name', i.name, 'autocomplete="off"');
      h += field('Identyfikator CoinGecko (np. bitcoin, ethereum, solana)', 'cg', i.cg, 'autocomplete="off" autocapitalize="none"');
      h += field('Cena za 1 jednostkę w PLN (ręcznie albo z CoinGecko)', 'price', i.price, dec2);
      h += '<p class="small muted">Identyfikator znajdziesz w adresie strony monety na coingecko.com, np. coingecko.com/pl/waluty/<b>bitcoin</b>.</p>';
    } else {
      h += field(kind === 'FUND' ? 'Skrót (np. nazwa subfunduszu)' : 'Symbol (np. CDR, VWRA, ETFBW20TR)', 'symbol', i.symbol, 'required autocomplete="off"');
      h += field('Nazwa', 'name', i.name, 'autocomplete="off"');
      h += select('Klasa aktywów', 'cls', i.cls || KIND_DEF_CLS[kind], CLASSES.filter(c => c !== 'Kryptowaluty').map(c => [c, c]));
      h += select('Waluta', 'currency', i.currency || 'PLN', CURRENCIES.map(c => [c, c]));
      if (kind === 'FUND') {
        h += `<label class="f">Wycena z KNF – wpisz nazwę funduszu (np. Skarbiec Akcja)<div style="display:flex;gap:6px;margin-top:4px">
          <input id="knf-q" autocomplete="off" style="flex:1;padding:10px;border-radius:10px;border:1px solid var(--line);background:var(--bg);color:var(--ink)">
          <button type="button" class="btn sec" id="knf-go">Szukaj</button></div></label>
          <div id="knf-res"></div>
          <input type="hidden" name="knf" value="${esc(i.knf || '')}">
          ${field('Kategoria jednostki (np. A; puste = podstawowa)', 'knfUnit', i.knfUnit, 'autocomplete="off"')}
          <p class="small muted" id="knf-cur">${i.knf ? 'Wybrano subfundusz KNF nr ' + esc(i.knf) : 'Bez wyboru z KNF wycenę wpisujesz ręcznie.'}</p>`;
      } else h += field('Symbol w Stooq (np. cdr, vwra.uk, aapl.us) – puste = cena ręczna', 'stooq', i.stooq, 'autocomplete="off" autocapitalize="none"');
      h += field(kind === 'FUND' ? 'Wycena jednostki uczestnictwa' : 'Cena (ręcznie albo ze Stooq)', 'price', i.price, dec2);
    }
    const used = !isNew && S.txs.some(t => t.instrumentId === i.id);
    h += btns(!isNew && !used);
    openDlg(h, async (act, fd) => {
      if (act === 'del') { S.instruments = S.instruments.filter(x => x.id !== i.id); return false; }
      const sym = (fd.symbol || '').trim().toUpperCase();
      if (!sym) throw new Error('Podaj symbol.');
      const o = Object.assign({}, i, { id: i.id || uid(), kind: fd.kind, symbol: sym, name: (fd.name || '').trim(),
        price: fd.price === '' || fd.price == null ? null : num(fd.price) });
      if (fd.kind === 'CRYPTO') Object.assign(o, { cls: 'Kryptowaluty', currency: 'PLN', cg: (fd.cg || '').trim().toLowerCase(), stooq: '' });
      else Object.assign(o, { cls: fd.cls, currency: fd.currency, stooq: (fd.stooq || '').trim().toLowerCase(), cg: '',
        knf: fd.kind === 'FUND' ? (fd.knf || '') : '', knfUnit: fd.kind === 'FUND' ? (fd.knfUnit || '').trim().toUpperCase() : '' });
      if (o.price != null && num(o.price) !== num(i.price)) o.priceDate = today();
      const k = S.instruments.findIndex(x => x.id === o.id);
      if (k >= 0) S.instruments[k] = o; else S.instruments.push(o);
      return onDone ? () => onDone(o) : false;
    });
    $('#dlg-form [data-rerender]').addEventListener('change', () => {
      const fd = Object.fromEntries(new FormData($('#dlg-form')).entries());
      instForm(Object.assign({}, i, fd, { cls: fd.kind !== kind ? undefined : fd.cls }), isNew, onDone);
    });
    const go = $('#knf-go');
    if (go) {
      const run = async () => {
        const q = $('#knf-q').value.trim(); if (q.length < 3) return toast('Wpisz min. 3 znaki.');
        $('#knf-res').innerHTML = '<p class="small muted">Szukam w KNF…</p>';
        try {
          const list = await knfSearch(q);
          $('#knf-res').innerHTML = list.length ? list.map(x => `<div class="row click" data-knf="${esc(x.id)}" data-name="${esc(x.name)}"><span>${esc(x.name)}</span><span class="muted">wybierz</span></div>`).join('') : '<p class="small muted">Nic nie znaleziono.</p>';
        } catch (e) {
          $('#knf-res').innerHTML = '<p class="small neg">Błąd KNF: ' + esc(e.message) + '. Jeśli to CORS – ustaw proxy w Ustawieniach.</p>';
        }
      };
      go.onclick = run;
      $('#knf-q').onkeydown = e => { if (e.key === 'Enter') { e.preventDefault(); run(); } };
      $('#knf-res').onclick = async e => {
        const r = e.target.closest('[data-knf]'); if (!r) return;
        const f = $('#dlg-form');
        f.elements['knf'].value = r.dataset.knf;
        if (!f.elements['name'].value) f.elements['name'].value = r.dataset.name;
        if (!f.elements['symbol'].value) f.elements['symbol'].value = r.dataset.name.replace(/\(.*\)/, '').trim().slice(0, 30).toUpperCase();
        $('#knf-res').innerHTML = '';
        $('#knf-cur').textContent = 'Wybrano: ' + r.dataset.name + '. Pobieram wycenę…';
        try {
          const tmp = { knf: f.elements['knf'].value, knfUnit: f.elements['knfUnit'].value.trim().toUpperCase() };
          await knfPrice(tmp);
          f.elements['price'].value = String(tmp.price).replace('.', ',');
          $('#knf-cur').textContent = 'Wybrano: ' + r.dataset.name + '. Wycena ' + tmp.price + ' ' + (tmp.currency || '') + ' z ' + tmp.priceDate + '.';
        } catch (err) { $('#knf-cur').textContent = 'Wybrano: ' + r.dataset.name + '. Wyceny nie pobrano (' + err.message + ').'; }
      };
    }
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
        case 'open-acc': curAcc = id; tab = 'acc'; render(); break;
        case 'back': tab = 'dash'; render(); break;
        case 'acc-buy': txForm({ type: 'BUY', date: today(), accountId: curAcc }, true); break;
        case 'acc-bond': txForm({ type: 'BOND', date: today(), accountId: curAcc }, true); break;
        case 'acc-open': txForm({ type: 'OPEN', date: today(), accountId: curAcc }, true); break;
        case 'acc-dep': txForm({ type: 'DEP', date: today(), accountId: curAcc }, true); break;
        case 'acc-ppk': txForm({ type: 'PPK', src: 'EE', date: today(), accountId: curAcc, instrumentId: lastPpkFund(curAcc) }, true); break;
        case 'acc-other': txForm({ type: 'SELL', date: today(), accountId: curAcc }, true); break;
        case 'pos': instForm(S.instruments.find(i => i.id === id), false); break;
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
