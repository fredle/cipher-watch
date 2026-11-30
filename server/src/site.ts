// The public product page at / and its images, plus /download, which
// always leads to the newest signed installer.

import { readFileSync } from 'node:fs';
import { join } from 'node:path';

/** GitHub serves the newest release's asset at this fixed address. */
export const LATEST_INSTALLER =
  'https://github.com/fredle/cipher-watch/releases/latest/download/CipherWatch-win-Setup.exe';

const PUBLIC_DIR = join(import.meta.dirname, '..', 'public');

const TYPES: Record<string, string> = { '.png': 'image/png', '.webp': 'image/webp' };

/** The page's images, read once at start-up. */
export function loadAssets(): Map<string, { type: string; body: Buffer }> {
  const assets = new Map<string, { type: string; body: Buffer }>();
  for (const name of ['icon.png', 'overview.webp', 'detail.webp']) {
    try {
      const ext = name.slice(name.lastIndexOf('.'));
      assets.set('/' + name, { type: TYPES[ext]!, body: readFileSync(join(PUBLIC_DIR, name)) });
    } catch {
      // A missing image leaves a gap on the page, not a crash.
    }
  }
  return assets;
}

export type PageOptions = {
  /** Shown under the download button, e.g. "0.1.1"; empty hides it. */
  version: string;
  /** The Microsoft Store listing, once the app is live; empty hides it. */
  storeUrl: string;
  /** Whether "Buy Pro" goes anywhere yet. */
  onSale: boolean;
};

function esc(s: string): string {
  return s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
}

export function productPage(o: PageOptions): string {
  const version = o.version ? `<p class="small">Version ${esc(o.version)} · Windows 10 and 11, 64-bit · signed installer</p>` : '<p class="small">Windows 10 and 11, 64-bit · signed installer</p>';
  const store = o.storeUrl
    ? `<a class="button secondary" href="${esc(o.storeUrl)}">Get it from the Microsoft Store</a>`
    : '';
  const buy = o.onSale
    ? `<a class="button" href="/buy">Buy Pro · £9.99</a>`
    : `<span class="button disabled">Pro coming soon</span>`;
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Cipher Watch: see which apps would be exposed if RSA were broken</title>
<meta name="description" content="Cipher Watch shows which apps on your Windows PC use encryption that would stay private if RSA were ever broken, and which do not. Free, with an optional Pro upgrade.">
<link rel="icon" href="/icon.png">
<style>${STYLE}</style>
</head>
<body>
<header class="wrap top">
  <a class="brand" href="/"><img src="/icon.png" alt="" width="36" height="36">Cipher Watch</a>
  <nav><a href="#how">How it works</a><a href="#pro">Pro</a><a href="https://github.com/fredle/cipher-watch/blob/main/PRIVACY.md">Privacy</a></nav>
</header>

<main>
<section class="wrap hero">
  <div>
    <h1>See which apps on your PC would be exposed if RSA were ever broken.</h1>
    <p class="lead">Cipher Watch reads the opening handshake of your PC's own connections and gives every app, and every site it talks to, a plain verdict: <b class="safe">quantum safe</b>, <b class="fine">fine today</b> or <b class="exposed">exposed</b>.</p>
    <div class="actions">
      <a class="button" href="/download">Download for Windows</a>
      ${store}
    </div>
    ${version}
  </div>
  <img class="shot" src="/overview.webp" width="1100" height="738" alt="Cipher Watch showing 3 of 21 apps made exposed connections, with a three-part bar and a list of apps with verdicts">
</section>

<section class="band" id="how">
  <div class="wrap">
    <h2>Why it matters</h2>
    <p class="measure">Most traffic is protected with public-key cryptography such as RSA. Anyone can record encrypted traffic today and keep it. If a future quantum computer breaks RSA, recordings of connections that used the older kind of key exchange could be read. Connections that use the newer, hybrid kind stay private. There is no confirmed break today; Cipher Watch shows where you stand.</p>
    <div class="cards">
      <div class="card"><span class="pill safe">Quantum safe</span><p>A hybrid key exchange. Recorded traffic stays private even if RSA and elliptic curves are broken.</p></div>
      <div class="card"><span class="pill fine">Fine today</span><p>A modern key exchange with no known practical attack, but a quantum computer could break it.</p></div>
      <div class="card"><span class="pill exposed">Exposed</span><p>Readable if RSA is broken, or already using something weak, such as an old TLS version.</p></div>
    </div>
  </div>
</section>

<section class="wrap split">
  <img class="shot" src="/detail.webp" width="1100" height="738" alt="One app opened in Cipher Watch, with each connection, the reason for its verdict and what you can do">
  <div>
    <h2>Plain reasons, not jargon</h2>
    <ul class="ticks">
      <li>A headline answer and a three-part bar before any list.</li>
      <li>Open any app to see each connection, why it got its verdict and what you can do.</li>
      <li>Real app names and icons, and site names instead of addresses where known.</li>
      <li>Reads handshakes only: it decrypts nothing, blocks nothing and uploads nothing.</li>
      <li>Starts without administrator rights; Windows asks only when you click Start watching.</li>
      <li>No driver, no Windows service, no account, no telemetry.</li>
    </ul>
  </div>
</section>

<section class="band" id="pro">
  <div class="wrap pricing">
    <div class="plan">
      <h3>Free</h3>
      <p class="price">£0</p>
      <ul class="ticks"><li>Live view of your PC's connections, per app and per site</li><li>All three verdicts with plain reasons</li><li>Filter to exposed connections</li><li>Sample data to look around first</li></ul>
      <a class="button secondary" href="/download">Download</a>
    </div>
    <div class="plan featured">
      <h3>Pro</h3>
      <p class="price">£9.99 <span>one-time</span></p>
      <ul class="ticks"><li>History between sessions</li><li>Alerts when an app makes an exposed connection</li><li>Reports as CSV or HTML</li><li>Certificate details</li><li>Runs in the notification area and can start with Windows</li></ul>
      ${buy}
      <p class="small">Secure checkout by Stripe. Your key appears straight after payment and works offline, on any PC you use.</p>
    </div>
  </div>
</section>
</main>

<footer class="wrap foot">
  <p>Cipher Watch is made by Highbough (FBL Consulting Ltd, company 12924799, England).</p>
  <p><a href="https://github.com/fredle/cipher-watch/blob/main/PRIVACY.md">Privacy policy</a> · <a href="https://github.com/fredle/cipher-watch/issues">Support</a> · <a href="https://github.com/fredle/cipher-watch">Source</a></p>
</footer>
</body>
</html>`;
}

const STYLE = `
:root{--accent:#4a3ba6;--accent-soft:#ece9fb;--text:#1d1b2e;--muted:#5d5a72;--bg:#f6f5fb;--card:#fff;--line:#e3e0f0;
--safe:#1e7a4c;--safe-bg:#e3f4ea;--fine:#22617f;--fine-bg:#e2eff6;--exposed:#b3322c;--exposed-bg:#fbe7e5}
*{box-sizing:border-box}
body{margin:0;font:17px/1.6 "Segoe UI",system-ui,-apple-system,sans-serif;color:var(--text);background:var(--bg)}
a{color:var(--accent)}
.wrap{max-width:1120px;margin:0 auto;padding:0 24px}
.top{display:flex;align-items:center;justify-content:space-between;padding-top:20px;padding-bottom:20px}
.brand{display:flex;align-items:center;gap:10px;font-weight:600;font-size:19px;color:var(--text);text-decoration:none}
.brand img{border-radius:8px}
nav a{margin-left:22px;color:var(--muted);text-decoration:none;font-size:15px}
nav a:hover{color:var(--text)}
h1{font-size:clamp(30px,4vw,44px);line-height:1.15;margin:0 0 16px;letter-spacing:-.01em}
h2{font-size:28px;margin:0 0 14px}
h3{margin:0;font-size:20px}
.lead{font-size:19px;color:var(--muted);margin:0 0 26px}
.safe{color:var(--safe)}.fine{color:var(--fine)}.exposed{color:var(--exposed)}
.hero{display:grid;grid-template-columns:1fr 1.15fr;gap:48px;align-items:center;padding-top:32px;padding-bottom:64px}
.actions{display:flex;flex-wrap:wrap;gap:12px;margin-bottom:10px}
.button{display:inline-block;background:var(--accent);color:#fff;text-decoration:none;font-weight:600;padding:12px 22px;border-radius:8px}
.button:hover{background:#3c2f8c}
.button.secondary{background:var(--card);color:var(--accent);border:1px solid var(--line)}
.button.secondary:hover{background:var(--accent-soft)}
.button.disabled{background:var(--line);color:var(--muted)}
.small{font-size:14px;color:var(--muted);margin:8px 0 0}
.shot{width:100%;height:auto;border-radius:12px;border:1px solid var(--line);box-shadow:0 10px 30px rgba(40,30,110,.10);background:#fff}
.band{background:var(--card);border-top:1px solid var(--line);border-bottom:1px solid var(--line);padding:56px 0}
.measure{max-width:760px;color:var(--muted);margin:0 0 28px}
.cards{display:grid;grid-template-columns:repeat(3,1fr);gap:16px}
.card{border:1px solid var(--line);border-radius:12px;padding:18px 20px;background:var(--bg)}
.card p{margin:10px 0 0;color:var(--muted);font-size:16px}
.pill{display:inline-block;font-size:14px;font-weight:600;padding:3px 10px;border-radius:999px}
.pill.safe{background:var(--safe-bg)}.pill.fine{background:var(--fine-bg)}.pill.exposed{background:var(--exposed-bg)}
.split{display:grid;grid-template-columns:1.15fr 1fr;gap:48px;align-items:center;padding-top:64px;padding-bottom:64px}
.ticks{list-style:none;padding:0;margin:0}
.ticks li{padding-left:28px;position:relative;margin:0 0 10px}
.ticks li:before{content:"";position:absolute;left:4px;top:.55em;width:10px;height:6px;border-left:2px solid var(--accent);border-bottom:2px solid var(--accent);transform:rotate(-45deg)}
.pricing{display:grid;grid-template-columns:1fr 1fr;gap:20px;max-width:860px}
.plan{border:1px solid var(--line);border-radius:14px;padding:26px;background:var(--bg);display:flex;flex-direction:column;gap:14px}
.plan.featured{border-color:var(--accent);background:var(--card);box-shadow:0 0 0 3px var(--accent-soft)}
.plan .ticks{flex:1}
.price{font-size:32px;font-weight:700;margin:0}.price span{font-size:16px;font-weight:400;color:var(--muted)}
.plan .button{text-align:center}
.foot{padding-top:28px;padding-bottom:40px;color:var(--muted);font-size:14px}
.foot p{margin:4px 0}
.brand,nav a{white-space:nowrap}
@media (max-width:860px){.hero,.split,.pricing{grid-template-columns:1fr}.cards{grid-template-columns:1fr}nav a{margin-left:14px}}
@media (max-width:520px){nav a:first-child{display:none}}
`;
