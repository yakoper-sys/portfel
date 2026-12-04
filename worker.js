// Cloudflare Worker - proxy CORS tylko dla Stooq, API KNF (wyceny funduszy) i CoinGecko.
// Adres do Ustawien w aplikacji: https://<nazwa>.<konto>.workers.dev/?url=
export default {
  async fetch(req) {
    if (req.method === 'OPTIONS') return new Response(null, { headers: cors() });
    const u = new URL(req.url).searchParams.get('url');
    if (!u) return new Response('missing url', { status: 400, headers: cors() });
    let t;
    try { t = new URL(u); } catch (e) { return new Response('bad url', { status: 400, headers: cors() }); }
    if (t.protocol !== 'https:' || !['stooq.com', 'stooq.pl', 'wybieramfundusze-api.knf.gov.pl', 'api.coingecko.com'].includes(t.hostname)) return new Response('forbidden', { status: 403, headers: cors() });
    const r = await fetch(t.toString(), { headers: { 'User-Agent': 'Mozilla/5.0' }, cf: { cacheTtl: 300 } });
    return new Response(await r.text(), { status: r.status, headers: Object.assign(cors(), { 'Content-Type': r.headers.get('Content-Type') || 'text/plain; charset=utf-8' }) });
  }
};
function cors() { return { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Methods': 'GET, OPTIONS' }; }
