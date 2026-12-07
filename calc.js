/* Portfel - obliczenia: obligacje skarbowe, XIRR, wycena kont, alokacja.
   Plik dziala w przegladarce (window.Calc) i w Node (module.exports). */
(function (g) {
  'use strict';

  function pd(s) { const [y, m, d] = s.split('-').map(Number); return new Date(Date.UTC(y, m - 1, d)); }
  function fd(dt) { return dt.toISOString().slice(0, 10); }
  function addMonths(dt, n) {
    const y = dt.getUTCFullYear(), m = dt.getUTCMonth() + n, d = dt.getUTCDate();
    const last = new Date(Date.UTC(y, m + 1, 0)).getUTCDate();
    return new Date(Date.UTC(y, m, Math.min(d, last)));
  }
  function r2(x) { return Math.round(x * 100) / 100; }
  function num(x) { const v = typeof x === 'string' ? parseFloat(x.replace(',', '.')) : +x; return isFinite(v) ? v : 0; }

  // Obligacje skarbowe detaliczne. months = czas zycia, per = dlugosc okresu odsetkowego,
  // cap = kapitalizacja (true) albo wyplata odsetek (false), idx = sposob wyznaczania oprocentowania.
  const BONDS = {
    OTS: { name: 'OTS 3-miesięczne, stałe', months: 3, per: 3, cap: true, idx: 'fixed' },
    ROR: { name: 'ROR roczne, zmienne, wypłata co miesiąc', months: 12, per: 1, cap: false, idx: 'nbp' },
    DOR: { name: 'DOR 2-letnie, zmienne, wypłata co miesiąc', months: 24, per: 1, cap: false, idx: 'nbp' },
    TOS: { name: 'TOS 3-letnie, stałe, kapitalizacja', months: 36, per: 12, cap: true, idx: 'fixed' },
    COI: { name: 'COI 4-letnie, inflacja, wypłata co rok', months: 48, per: 12, cap: false, idx: 'cpi' },
    ROS: { name: 'ROS 6-letnie rodzinne, inflacja', months: 72, per: 12, cap: true, idx: 'cpi' },
    EDO: { name: 'EDO 10-letnie, inflacja, kapitalizacja', months: 120, per: 12, cap: true, idx: 'cpi' },
    ROD: { name: 'ROD 12-letnie rodzinne, inflacja', months: 144, per: 12, cap: true, idx: 'cpi' }
  };

  // Rodzaje walorow (typ instrumentu). Klasa aktywow jest osobnym polem (cls).
  const KINDS = { STOCK: 'Akcje', ETF: 'ETF', FUND: 'Fundusze inwestycyjne', CRYPTO: 'Kryptowaluty' };
  const RETAIL = 'Obligacje skarbowe detaliczne';
  function kindOf(I) { return I && I.kind ? I.kind : (I && /ETF/.test(I.cls || '') ? 'ETF' : 'STOCK'); }
  // Wartosc 1 sztuki z ceny: obligacje notowane maja cene w % nominalu.
  function unitValue(I, price) { return kindOf(I) === 'BOND' ? num(I.nominal || 1000) * num(price) / 100 : num(price); }
  // Odsetki narosle na 1 sztuke obligacji notowanej (w walucie instrumentu), metoda dni rzeczywiste / dlugosc okresu.
  function accrued(I, asOfStr) {
    if (kindOf(I) !== 'BOND' || !I.maturity || !num(I.coupon)) return 0;
    const f = Math.max(1, Math.round(num(I.freq) || 1)), step = 12 / f, asOf = pd(asOfStr), mat = pd(I.maturity);
    if (asOf >= mat) return 0;
    let k = 0, next = mat, prev = addMonths(mat, -step);
    while (prev > asOf && k < 2000) { k++; next = prev; prev = addMonths(mat, -(k + 1) * step); }
    return num(I.nominal || 1000) * num(I.coupon) / 100 / f * (asOf - prev) / (next - prev);
  }

  /* Wartosc 1 obligacji (nominal 100 zl) na dzien asOf.
     lot: {kind, date, firstRate (%), margin (%), rates: [% dla okresu 2, 3, ...]}
     inflation: {'RRRR-MM': inflacja r/r w %}.
     Dla obligacji z wyplata odsetek wartosc zawiera juz wyplacone odsetki (paid). */
  function bondValue(lot, asOfStr, inflation) {
    const def = BONDS[lot.kind];
    const first = num(lot.firstRate) / 100;
    if (!def) return { value: 100, base: 100, paid: 0, rate: first, estimated: true, matured: false };
    const start = pd(lot.date), asOf = pd(asOfStr);
    if (asOf < start) return { value: 100, base: 100, paid: 0, rate: first, estimated: false, matured: false };
    const n = def.months / def.per, extra = lot.rates || [];
    let base = 100, paid = 0, estimated = false, lastRate = first;
    for (let i = 0; i < n; i++) {
      const ps = addMonths(start, i * def.per), pe = addMonths(start, (i + 1) * def.per);
      let r;
      if (i === 0) r = first;
      else if (extra[i - 1] !== undefined && extra[i - 1] !== null && extra[i - 1] !== '' && isFinite(num(extra[i - 1]))) r = num(extra[i - 1]) / 100;
      else if (def.idx === 'fixed') r = first;
      else if (def.idx === 'cpi') {
        // Inflacja r/r z miesiaca 2 miesiace przed pierwszym miesiacem okresu odsetkowego.
        const key = addMonths(new Date(Date.UTC(ps.getUTCFullYear(), ps.getUTCMonth(), 1)), -2).toISOString().slice(0, 7);
        const inf = inflation ? inflation[key] : undefined;
        if (inf !== undefined && inf !== null && inf !== '') r = (Math.max(0, num(inf)) + num(lot.margin)) / 100;
        else { r = lastRate; estimated = true; }
      } else { r = lastRate; estimated = true; }
      lastRate = r;
      const full = r2(base * r * def.per / 12);
      if (pe <= asOf) {
        if (def.cap) base = r2(base + full); else paid = r2(paid + full);
      } else {
        const frac = (asOf - ps) / (pe - ps);
        return { value: base + full * frac + paid, base, paid, rate: r, estimated, matured: false, periodEnd: fd(pe), period: i + 1, periods: n };
      }
    }
    return { value: base + paid, base, paid, rate: lastRate, estimated, matured: true, periodEnd: fd(addMonths(start, def.months)), period: n, periods: n };
  }

  /* XIRR: flows = [{d:'RRRR-MM-DD', a: kwota}] z perspektywy inwestora
     (wplata < 0, wyplata i wartosc koncowa > 0). Zwraca stope roczna albo null. */
  function xirr(flows) {
    const f = flows.filter(x => x.a !== 0).map(x => ({ t: pd(x.d).getTime(), a: x.a })).sort((a, b) => a.t - b.t);
    if (f.length < 2 || !f.some(x => x.a > 0) || !f.some(x => x.a < 0)) return null;
    const t0 = f[0].t;
    if ((f[f.length - 1].t - t0) / 864e5 < 1) return null;
    const npv = r => f.reduce((s, x) => s + x.a / Math.pow(1 + r, (x.t - t0) / 864e5 / 365), 0);
    let lo = -0.9999, hi = 1;
    let flo = npv(lo), fhi = npv(hi);
    while (flo * fhi > 0 && hi < 1e6) { hi *= 4; fhi = npv(hi); }
    if (flo * fhi > 0) return null;
    for (let i = 0; i < 300; i++) {
      const mid = (lo + hi) / 2, fm = npv(mid);
      if (Math.abs(fm) < 1e-9) return mid;
      if (flo * fm < 0) { hi = mid; fhi = fm; } else { lo = mid; flo = fm; }
    }
    return (lo + hi) / 2;
  }

  /* Wycena wszystkich kont na dzien today. */
  function compute(state, today) {
    const inst = {};
    for (const i of state.instruments) inst[i.id] = i;
    const fxOf = c => (!c || c === 'PLN') ? 1 : (state.fx && state.fx[c] && state.fx[c].rate) || null;
    const acc = {};
    for (const a of state.accounts) acc[a.id] = { account: a, cash: 0, positions: {}, bonds: {}, flows: [], ownFlows: [], src: { EE: 0, ER: 0, ST: 0 }, deposits: 0, withdrawals: 0, warnings: [] };
    const txs = [...state.txs].sort((a, b) => a.date.localeCompare(b.date));
    for (const t of txs) {
      const A = acc[t.accountId];
      if (!A || t.date > today) continue;
      const amount = num(t.amount), qty = num(t.qty), price = num(t.price), fx = num(t.fx) || 1, fee = num(t.fee);
      switch (t.type) {
        case 'DEP': {
          // src: EE = pracownik (domyslnie), ER = pracodawca, ST = panstwo (PPK)
          const src = t.src || 'EE';
          A.cash += amount; A.deposits += amount; A.flows.push({ d: t.date, a: -amount });
          A.src[src] = (A.src[src] || 0) + amount;
          if (src === 'EE') A.ownFlows.push({ d: t.date, a: -amount });
          break;
        }
        case 'OPEN': {
          // Bilans otwarcia: walor posiadany przed startem ewidencji. Kwota zainwestowana = wplata + zakup (gotowka bez zmian).
          const parts = { EE: num(t.srcEE), ER: num(t.srcER), ST: num(t.srcST) };
          const sum = parts.EE + parts.ER + parts.ST;
          if (!(sum > 0)) parts.EE = amount; else if (Math.abs(sum - amount) > 0.01) parts.EE += amount - sum;
          A.deposits += amount; A.flows.push({ d: t.date, a: -amount });
          for (const k in parts) A.src[k] += parts[k];
          if (parts.EE) A.ownFlows.push({ d: t.date, a: -parts.EE });
          const p = A.positions[t.instrumentId] || (A.positions[t.instrumentId] = { qty: 0, cost: 0 });
          p.qty += qty; p.cost += amount; break;
        }
        case 'WDR': A.cash -= amount; A.withdrawals += amount; A.flows.push({ d: t.date, a: amount }); A.ownFlows.push({ d: t.date, a: amount }); break;
        case 'DIV': case 'INT': A.cash += amount; break;
        case 'FEE': A.cash -= amount; break;
        case 'BUY': {
          const cost = qty * unitValue(inst[t.instrumentId], price) * fx + fee + num(t.accrued);
          A.cash -= cost;
          const p = A.positions[t.instrumentId] || (A.positions[t.instrumentId] = { qty: 0, cost: 0 });
          p.qty += qty; p.cost += cost; p.lastFx = fx; break;
        }
        case 'SELL': {
          const p = A.positions[t.instrumentId] || (A.positions[t.instrumentId] = { qty: 0, cost: 0 });
          const avg = p.qty > 0 ? p.cost / p.qty : 0;
          p.cost -= avg * qty; p.qty -= qty;
          A.cash += qty * unitValue(inst[t.instrumentId], price) * fx - fee + num(t.accrued); break;
        }
        case 'BOND': A.cash -= qty * price; A.bonds[t.id] = { tx: t, qty, cost: qty * price }; break;
        case 'BRED': {
          const b = A.bonds[t.lotId];
          if (b && b.qty > 0) { const avg = b.cost / b.qty; b.cost -= avg * qty; b.qty -= qty; }
          A.cash += amount; break;
        }
      }
    }
    const items = []; // do alokacji: {accountId, cls, cur, value}
    const res = { accounts: [], items, total: 0, deposits: 0, withdrawals: 0, flows: [], bondRows: [], warnings: [] };
    for (const id in acc) {
      const A = acc[id];
      let value = A.cash;
      const posRows = [];
      if (Math.abs(A.cash) > 0.004) items.push({ accountId: id, cls: 'Gotówka', kind: 'Gotówka', cur: 'PLN', value: A.cash });
      if (A.cash < -0.01) A.warnings.push('Ujemna gotówka – dodaj wpłatę przed zakupem.');
      for (const iid in A.positions) {
        const p = A.positions[iid];
        if (Math.abs(p.qty) < 1e-9) continue;
        const I = inst[iid] || { symbol: '?', name: '?', cls: 'Inne', currency: 'PLN' };
        const rate = fxOf(I.currency), hasPrice = I.price != null && I.price !== '';
        const unit = hasPrice ? unitValue(I, I.price) + accrued(I, today) : 0;
        let v, note = '';
        if (hasPrice && rate) v = p.qty * unit * rate;
        else if (hasPrice && p.lastFx) { v = p.qty * unit * p.lastFx; note = 'kurs ' + I.currency + ' z ostatniej transakcji'; }
        else { v = p.cost; note = !hasPrice ? 'brak ceny – wycena po koszcie' : 'brak kursu ' + I.currency + ' – wycena po koszcie'; A.warnings.push(I.symbol + ': ' + note); }
        value += v;
        const kind = KINDS[kindOf(I)];
        posRows.push({ instrument: I, kind, qty: p.qty, cost: p.cost, value: v, note });
        items.push({ accountId: id, cls: I.cls || 'Inne', kind, cur: I.currency || 'PLN', value: v });
      }
      for (const lid in A.bonds) {
        const b = A.bonds[lid];
        if (b.qty <= 0) continue;
        const bv = bondValue(b.tx.bond ? Object.assign({ date: b.tx.date }, b.tx.bond) : { kind: '?', date: b.tx.date }, today, state.inflation);
        const v = b.qty * bv.value;
        value += v;
        const row = { accountId: id, tx: b.tx, qty: b.qty, cost: b.cost, unit: bv, value: v };
        res.bondRows.push(row);
        items.push({ accountId: id, cls: 'Obligacje', kind: RETAIL, cur: 'PLN', value: v });
      }
      const flows = A.flows.concat(value > 0 ? [{ d: today, a: value }] : []);
      const r = { account: A.account, cash: A.cash, value, deposits: A.deposits, withdrawals: A.withdrawals,
        gain: value - A.deposits + A.withdrawals, xirr: xirr(flows), positions: posRows, warnings: A.warnings, src: A.src };
      if (A.account.type === 'PPK') {
        // Zysk i XIRR liczone od wplat wlasnych: wplaty pracodawcy i panstwa sa czescia zysku.
        r.ownGain = value - A.src.EE + A.withdrawals;
        r.ownXirr = xirr(A.ownFlows.concat(value > 0 ? [{ d: today, a: value }] : []));
        // Szacunek zwrotu (wyplaty przed 60. r.z.): czesc panstwa przepada, 30% czesci pracodawcy idzie do ZUS,
        // 19% podatku od zysku z czesci wyplacanej. Czesci wartosci proporcjonalne do wplat ze zrodel.
        const c = A.src.EE + A.src.ER + A.src.ST;
        if (c > 0 && value > 0) {
          const vEE = value * A.src.EE / c, vER = value * A.src.ER / c;
          const paid = vEE + 0.7 * vER, base = A.src.EE + 0.7 * A.src.ER;
          r.refund = paid - 0.19 * Math.max(0, paid - base);
        }
      }
      res.accounts.push(r);
      res.total += value; res.deposits += A.deposits; res.withdrawals += A.withdrawals;
      res.flows.push(...A.flows);
    }
    res.gain = res.total - res.deposits + res.withdrawals;
    res.xirr = xirr(res.flows.concat(res.total > 0 ? [{ d: today, a: res.total }] : []));
    return res;
  }

  function groupBy(items, key) {
    const m = {};
    for (const it of items) m[it[key]] = (m[it[key]] || 0) + it.value;
    return Object.entries(m).map(([k, v]) => ({ key: k, value: v })).sort((a, b) => b.value - a.value);
  }

  const api = { KINDS, RETAIL, kindOf, unitValue, accrued, BONDS, bondValue, xirr, compute, groupBy, addMonths, pd, fd, num };
  if (typeof module !== 'undefined' && module.exports) module.exports = api; else g.Calc = api;
})(typeof window !== 'undefined' ? window : globalThis);
