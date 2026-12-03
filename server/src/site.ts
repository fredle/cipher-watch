// The public product page at /, the download page at /get and the images.
// /download and /download/mac stay plain redirects to the installers: receipts
// and licence emails link to them.

import { readFileSync } from 'node:fs';
import { join } from 'node:path';

/** The newest signed installer, kept at a fixed name in the R2 update feed. */
export const LATEST_INSTALLER = 'https://dl.highbough.org/cipher-watch/updates/CipherWatch-win-Setup.exe';

/** The notarized Mac disk image, hosted on R2. Bump the version folder when a new one is uploaded. */
export const MAC_INSTALLER = 'https://dl.highbough.org/cipher-watch-mac/0.1.0/CipherWatch-Mac.dmg';

const PUBLIC_DIR = join(import.meta.dirname, '..', 'public');

const TYPES: Record<string, string> = { '.png': 'image/png', '.webp': 'image/webp' };

/** The page's images, read once at start-up. */
export function loadAssets(): Map<string, { type: string; body: Buffer }> {
  const assets = new Map<string, { type: string; body: Buffer }>();
  for (const name of ['icon.png', 'overview.webp', 'detail.webp', 'og.png']) {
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
  /** After the organisations form: thanks, or ask to check the email. */
  interest?: '' | 'thanks' | 'check';
};

function interestNote(state: '' | 'thanks' | 'check'): string {
  if (state === 'thanks') return '<p class="note ok" role="status">Thank you. We will be in touch.</p>';
  if (state === 'check') return '<p class="note bad" role="alert">Please enter a valid work email address.</p>';
  return '';
}

function esc(s: string): string {
  return s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
}

export const SITE = 'https://cipherwatch.highbough.org';

const TITLE = 'Cipher Watch: which of your apps can be recorded now and read later? (Windows and Mac)';
const DESCRIPTION =
  'Encrypted traffic recorded today could be read once quantum computers arrive. Cipher Watch shows which apps on your PC or Mac are quantum safe and which are not. Free.';

type HeadOptions = { title: string; description: string; path: string; json?: unknown };

function head(o: HeadOptions): string {
  const url = SITE + o.path;
  const ld = o.json ? `\n<script type="application/ld+json">${JSON.stringify(o.json).replace(/</g, '\\u003c')}</script>` : '';
  return `<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${esc(o.title)}</title>
<meta name="description" content="${esc(o.description)}">
<link rel="canonical" href="${url}">
<link rel="icon" href="/icon.png">
<meta property="og:type" content="website">
<meta property="og:site_name" content="Cipher Watch">
<meta property="og:title" content="${esc(o.title)}">
<meta property="og:description" content="${esc(o.description)}">
<meta property="og:url" content="${url}">
<meta property="og:image" content="${SITE}/og.png">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta property="og:image:alt" content="Cipher Watch: recorded today, read later. Which of your apps allow it?">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="${esc(o.title)}">
<meta name="twitter:description" content="${esc(o.description)}">
<meta name="twitter:image" content="${SITE}/og.png">${ld}
<style>${STYLE}</style>`;
}

function topBar(): string {
  return `<header class="wrap top">
  <a class="brand" href="/"><img src="/icon.png" alt="" width="36" height="36">Cipher Watch</a>
  <nav><a href="/#why">Why now</a><a href="/#pro">Pro</a><a href="/#faq">FAQ</a><a href="/#enterprise">Organisations</a><a href="/privacy">Privacy</a></nav>
</header>`;
}

function footer(): string {
  return `<footer class="wrap foot">
  <p>Cipher Watch is made by Highbough (FBL Consulting Ltd, company 12924799, England).</p>
  <p><a href="/privacy">Privacy policy</a> · <!--email_off--><a href="mailto:support@highbough.org">Support: support@highbough.org</a><!--/email_off--></p>
</footer>`;
}

const FAQ: { q: string; a: string }[] = [
  {
    q: 'Has anyone actually broken encryption?',
    a: 'No. Nobody has publicly broken RSA, elliptic curves or AES. What changed in 2026 is the estimate of what it would take, and the deadlines the largest companies set in response. The risk is to traffic recorded now and opened later.',
  },
  {
    q: 'Who would bother recording my traffic?',
    a: 'Anyone on the path can: a network operator, a compromised router, a state. Bulk collection is cheap and needs no target. OpenSSH 10.1 now warns when a connection does not use a post-quantum key exchange, "due to the risk of store now, decrypt later attacks" (<a href="https://www.openssh.org/txt/release-10.1">release notes, October 2025</a>).',
  },
  {
    q: "Isn't my browser already safe?",
    a: 'Mostly. Recent versions of all major browsers use quantum-safe key exchange when the site supports it (<a href="https://blog.cloudflare.com/pq-2025/">Cloudflare, 2025</a>). Your other apps (mail, sync, chat, updaters, VPN clients, anything using Windows\' own networking) often do not, and you cannot see which without looking at the handshake. That is what Cipher Watch does.',
  },
  {
    q: 'Is AI making this worse?',
    a: 'AI systems found twelve flaws in OpenSSL in one release in January 2026, some present since 1998 (<a href="https://www.schneier.com/blog/archives/2026/02/ai-found-twelve-new-vulnerabilities-in-openssl.html">Schneier</a>), and in July 2026 Anthropic reported that its Mythos model found new mathematical attacks on two encryption designs (<a href="https://www.anthropic.com/news/discovering-cryptographic-weaknesses">Anthropic</a>). Neither result breaks encryption in use today, but old and weak settings have less margin every year. Cipher Watch marks those red.',
  },
  {
    q: 'Does Cipher Watch protect me?',
    a: 'No, and be wary of anything that says it can. It shows which apps and services are behind, tells you what you can do about each, and (Pro) alerts you when a new one appears. It decrypts nothing, blocks nothing and uploads nothing. A "quantum safe" verdict also says nothing about metadata leaks or malware.',
  },
  {
    q: 'What can I do about an app that is not quantum safe?',
    a: 'Update it; on Windows, switch on quantum-safe key exchange (one setting, off by default: <a href="https://techcommunity.microsoft.com/blog/post-quantum-crypto-tech-blog/windows-tls-1-3-and-post-quantum-crypto-faq/4556389">Microsoft explains how</a>); for a service you pay for, ask when they will support it. For a business, the exported report is a starting inventory for the cryptography inventory that UK, EU and US guidance asks organisations to build.',
  },
];

export function productPage(o: PageOptions): string {
  const version = o.version ? `<p class="small">Version ${esc(o.version)} · Windows 10 and 11, 64-bit · signed installer</p>` : '<p class="small">Windows 10 and 11, 64-bit · signed installer</p>';
  const store = o.storeUrl
    ? `<a class="button secondary" href="${esc(o.storeUrl)}">Get it from the Microsoft Store</a>`
    : '';
  const buy = o.onSale
    ? `<a class="button" href="/buy">Buy Pro · £9.99</a>`
    : `<a class="button secondary" href="/#enterprise">Pro coming soon: leave your email</a>`;
  const json = {
    '@context': 'https://schema.org',
    '@type': 'SoftwareApplication',
    name: 'Cipher Watch',
    applicationCategory: 'SecurityApplication',
    operatingSystem: 'Windows 10, Windows 11, macOS 14',
    description: DESCRIPTION,
    url: SITE + '/',
    image: SITE + '/og.png',
    publisher: { '@type': 'Organization', name: 'FBL Consulting Ltd' },
    offers: { '@type': 'Offer', price: '0', priceCurrency: 'GBP' },
  };
  const faq = FAQ.map((f) => `<details><summary>${esc(f.q)}</summary><p>${f.a}</p></details>`).join('\n');
  return `<!doctype html>
<html lang="en">
<head>
${head({ title: TITLE, description: DESCRIPTION, path: '/', json })}
</head>
<body>
${topBar()}

<main>
<section class="wrap hero">
  <div>
    <h1>Your encrypted traffic can be recorded today and read later. See which apps are letting that happen.</h1>
    <p class="lead">Quantum computers are expected to break the key exchange most apps still use. <a href="https://blog.google/innovation-and-ai/technology/safety-security/cryptography-migration-timeline/">Google</a> and <a href="https://blog.cloudflare.com/post-quantum-roadmap">Cloudflare</a> plan to be off it by 2029; the US government's deadline for its own systems is <a href="https://blog.cloudflare.com/post-quantum-eo-2026">2030</a>. Cipher Watch shows, app by app, what on your PC is already <b class="safe">quantum safe</b> and what can still be <b class="fine">harvested</b>.</p>
    <div class="actions">
      <a class="button" href="/get">Check my PC free</a>
      <a class="button secondary" href="/get#mac">Download for Mac</a>
      ${store}
    </div>
    <p class="small">Free. No account. Decrypts nothing, uploads nothing.</p>
    ${version}
  </div>
  <img class="shot" src="/overview.webp" width="1100" height="738" alt="Cipher Watch showing 3 of 21 apps made exposed connections, with a three-part bar and a list of apps with verdicts">
</section>

<section class="band trust" aria-label="About the app">
  <div class="wrap facts">
    <p><b>Signed</b> by FBL Consulting Ltd, a registered English company. The Mac app is notarized by Apple.</p>
    <p><b>No telemetry, no account.</b> Findings stay on your computer. <a href="/privacy">Read the privacy policy</a>.</p>
    <p><b>No driver, no Windows service.</b> It reads handshakes only: nothing is decrypted or blocked.</p>
  </div>
</section>

<section class="wrap why" id="why">
  <h2>Someone may already have a copy.</h2>
  <p class="measure">Encrypted traffic can be copied off the network by anyone it passes through and stored for as long as they like. Standards bodies call this "harvest now, decrypt later", and it is the reason the deadlines below exist. Recording costs almost nothing. The only missing piece is a quantum computer large enough to open it.</p>
  <h3 class="sub">The dates are real, and they have moved closer.</h3>
  <ul class="timeline">
    <li><b>March 2026.</b> Google set 2029 as its own deadline for moving to post-quantum cryptography (<a href="https://blog.google/innovation-and-ai/technology/safety-security/cryptography-migration-timeline/">"Quantum frontiers may be closer than they appear"</a>). Google researchers also published an estimate that breaking 256-bit elliptic-curve encryption would take under 500,000 physical qubits, about twenty times fewer than before (<a href="https://research.google/blog/safeguarding-cryptocurrency-by-disclosing-quantum-vulnerabilities-responsibly/">Google Research</a>). No such machine exists.</li>
    <li><b>April 2026.</b> Cloudflare set the same target: "fully post-quantum (PQ) secure" by 2029. It added that IBM Quantum Safe's CTO "can't rule out quantum 'moonshot attacks' on high value targets" (<a href="https://blog.cloudflare.com/post-quantum-roadmap">Cloudflare</a>).</li>
    <li><b>June 2026.</b> US Executive Order 14412 gave federal high-value systems until 31 December 2030 to move to post-quantum key establishment (<a href="https://blog.cloudflare.com/post-quantum-eo-2026">summary</a>). It binds federal agencies, not home users.</li>
    <li><b>October 2026.</b> NIST published the final version of its report on moving off quantum-vulnerable cryptography (<a href="https://csrc.nist.gov/pubs/ir/8547/final">NIST IR 8547</a>).</li>
    <li><b>Expert view.</b> The Global Risk Institute's survey of experts puts a code-breaking quantum computer within ten years as "quite possible (28-49%)" (<a href="https://globalriskinstitute.org/publication/quantum-threat-timeline-report-2025b/">GRI</a>).</li>
  </ul>
  <h3 class="sub">The fix exists. Most software has not switched it on.</h3>
  <p class="measure">Over 65% of human traffic to Cloudflare already uses the new quantum-safe key exchange (<a href="https://blog.cloudflare.com/post-quantum-roadmap">Cloudflare, April 2026</a>). Windows supports it since mid-2026, but not by default: Microsoft's own FAQ says "you must enable it" (<a href="https://techcommunity.microsoft.com/blog/post-quantum-crypto-tech-blog/windows-tls-1-3-and-post-quantum-crypto-faq/4556389">Microsoft</a>). So on a typical PC your browser can look fine while other apps are still in the queue.</p>
  <p class="measure strong">Nobody has broken this encryption yet. The point is that what you send this year has to stay private for longer than that. Cipher Watch shows you what would.</p>
  <div class="cards">
    <div class="card"><span class="pill safe">Quantum safe</span><p>A hybrid key exchange. Recorded traffic should stay private even if RSA and elliptic curves are broken.</p></div>
    <div class="card"><span class="pill fine">Harvestable</span><p>Safe from today's computers. Anyone recording it now could read it once quantum computers arrive. (Current versions label this "fine today".)</p></div>
    <div class="card"><span class="pill exposed">Exposed</span><p>Uses encryption that is weak already, or that gives up everything recorded the moment RSA falls.</p></div>
  </div>
</section>

<section class="band">
  <div class="wrap split flat">
    <img class="shot" src="/detail.webp" width="1100" height="738" alt="One app opened in Cipher Watch, with each connection, the reason for its verdict and what you can do">
    <div>
      <h2>Plain reasons, not jargon</h2>
      <ul class="ticks">
        <li>A headline answer and a three-part bar before any list.</li>
        <li>Open any app to see each connection, why it got its verdict and what you can do.</li>
        <li>Real app names and icons, and site names instead of addresses where known.</li>
        <li>Reads handshakes only: it decrypts nothing, blocks nothing and uploads nothing.</li>
        <li>Windows: starts without administrator rights; Windows asks only when you click Start watching.</li>
        <li>Its own network calls are a daily update check and an optional certificate probe you can switch off.</li>
      </ul>
    </div>
  </div>
</section>

<section class="wrap pro" id="pro">
  <h2>Pro: know the moment something changes</h2>
  <p class="measure">Free shows you one minute of your PC. Apps change with every update, so Pro keeps watching, remembers what it saw and tells you when a new app starts sending traffic that could be read later.</p>
  <div class="pricing">
    <div class="plan">
      <h3>Free</h3>
      <p class="price">£0</p>
      <ul class="ticks"><li>Live view of your PC's connections, per app and per site</li><li>All three verdicts with plain reasons</li><li>Filter to exposed connections</li><li>Sample data to look around first</li></ul>
      <a class="button secondary" href="/get">Download free</a>
    </div>
    <div class="plan featured">
      <h3>Pro</h3>
      <p class="price">£9.99 <span>one-time</span></p>
      <ul class="ticks"><li><b>History between sessions:</b> see what changed since last week</li><li><b>Alerts</b> when an app makes an exposed connection</li><li><b>Reports as CSV or HTML:</b> hand them to whoever asks for a cryptography inventory</li><li><b>Certificate details</b> for each site</li><li><b>Runs in the notification area</b> and can start with Windows</li></ul>
      ${buy}
      <p class="small">Secure checkout by Stripe. Your key appears straight after payment and works offline, on any PC you use. Pay once; no subscription.</p>
    </div>
  </div>
</section>

<section class="band" id="faq">
  <div class="wrap faq">
    <h2>Questions</h2>
    ${faq}
  </div>
</section>

<section class="wrap enterprise" id="enterprise">
  <div>
    <p class="eyebrow">Early access</p>
    <h2>Cipher Watch for organisations</h2>
    <p class="measure">The desktop app answers the question for one PC. The organisations edition answers it for a whole fleet: where is your organisation still using RSA and classical key exchange, and what should be fixed first? It is for IT and security teams planning a post-quantum migration or preparing for an audit, and it is designed to be running in an afternoon and readable by people who are not cryptographers.</p>
    <div class="cards two">
      <div class="card"><h3>One inventory</h3><p>Collectors on laptops, servers and the network send handshake metadata to one server you host. It joins them into views by application, device, server and team, each with the same three verdicts as the desktop app.</p></div>
      <div class="card"><h3>What to fix first</h3><p>Exposed connections are ranked by how many devices and how much traffic they affect, and your own services are kept apart from third-party ones, because only yours can be fixed directly.</p></div>
      <div class="card"><h3>Proof of progress</h3><p>A trend of each verdict over time shows a migration moving, and inventory reports in CSV and HTML compare two dates for an auditor.</p></div>
      <div class="card"><h3>Your data stays yours</h3><p>Self-hosted. Metadata only: nothing is decrypted, no payload is stored, and findings attach to devices, not people. Collectors only connect out, to your server.</p></div>
    </div>
    <h3 class="sub">Roadmap</h3>
    <ol class="roadmap">
      <li><b>Windows fleet</b>: an endpoint agent deployed with Intune, Group Policy or any RMM, the central server and console, and CSV export. <span class="tag">In development</span></li>
      <li><b>Network view</b>: a Linux network sensor on a mirror port or tap that also sees unmanaged devices, plus trends and alerts.</li>
      <li><b>Servers and cloud</b>: Linux workload agents, AWS and Google Cloud traffic mirroring, and a read-only scanner for load balancer and gateway settings.</li>
      <li><b>Enterprise fit</b>: single sign-on, roles, audit log, PDF reports, Kubernetes and macOS agents.</li>
    </ol>
    <p class="small">Priced per device per year, with a free tier for small fleets. Not sold through the Microsoft Store.</p>
  </div>
  <form class="interest" method="post" action="/interest">
    ${interestNote(o.interest ?? '')}
    <h3>Join early access</h3>
    <p class="small">Tell us about your organisation and we will be in touch as each phase is ready.</p>
    <label>Work email<input type="email" name="email" required maxlength="200" autocomplete="email"></label>
    <label>Organisation<input type="text" name="organisation" maxlength="200" autocomplete="organization"></label>
    <label>Roughly how many devices?<select name="devices"><option value="">Choose</option><option>Under 50</option><option>50 to 500</option><option>500 to 5,000</option><option>Over 5,000</option></select></label>
    <label>Anything else?<textarea name="note" rows="3" maxlength="2000" placeholder="For example: an audit date, cloud providers, or the phase you need first"></textarea></label>
    <label class="trap" aria-hidden="true">Website<input type="text" name="website" tabindex="-1" autocomplete="off"></label>
    <button class="button" type="submit">Register interest</button>
    <p class="small">We use these details only to contact you about Cipher Watch for organisations, and delete them on request.</p>
  </form>
</section>
</main>

${footer()}
</body>
</html>`;
}

/** The download landing page at /get. /download and /download/mac stay direct downloads. */
export function downloadPage(o: PageOptions): string {
  const title = 'Download Cipher Watch for Windows and Mac';
  const description =
    'Download Cipher Watch free for Windows 10/11 or macOS 14 and see which of your apps send traffic that could be recorded now and read later by a quantum computer.';
  const store = o.storeUrl
    ? `<p><a class="button secondary" href="${esc(o.storeUrl)}">Get it from the Microsoft Store</a></p>`
    : '';
  const buy = o.onSale
    ? `<a class="button" href="/buy">Buy Pro · £9.99 once</a>`
    : `<a class="button secondary" href="/#enterprise">Pro coming soon: leave your email</a>`;
  const ver = o.version ? ` Version ${esc(o.version)}.` : '';
  return `<!doctype html>
<html lang="en">
<head>
${head({ title, description, path: '/get' })}
</head>
<body>
${topBar()}
<main>
<section class="wrap getintro">
  <h1>Check which of your apps can be recorded now and read later.</h1>
  <p class="lead">Free. It takes about a minute: install, click Start watching, use your computer as normal, and read the verdicts.</p>
</section>

<section class="wrap getgrid">
  <div class="plan featured" id="windows">
    <h2>Windows</h2>
    <p class="small">Windows 10 and 11, 64-bit. Signed by FBL Consulting Ltd.${ver}</p>
    <p><a class="button" href="/download">Download for Windows</a></p>
    ${store}
    <h3 class="sub">About the administrator prompt</h3>
    <p>Cipher Watch starts without administrator rights, and has a demo mode with sample data that needs none. When you click <b>Start watching</b>, Windows shows an administrator prompt, because Windows allows reading a PC's network handshakes only with administrator rights. Say yes to see your own apps. Say no and nothing changes.</p>
    <p>It installs no driver and no Windows service. It reads the opening handshake of each connection, and decrypts, blocks and uploads nothing.</p>
  </div>
  <div class="plan" id="mac">
    <h2>Mac</h2>
    <p class="small">macOS 14 or later, Apple silicon and Intel. Notarized by Apple.</p>
    <p><a class="button" href="/download/mac">Download for Mac</a></p>
    <h3 class="sub">About the permission prompt</h3>
    <p>The Mac app watches connections with a network filter (a macOS system extension) that you allow in System Settings. It passes every connection through unchanged and does not decrypt, block, slow or change any traffic.</p>
  </div>
</section>

<section class="band">
  <div class="wrap pro">
    <h2>After the first minute: Pro</h2>
    <p class="measure">Free shows you what your apps are doing right now. Pro keeps watching, remembers what it saw, and tells you the moment a new app starts sending traffic that could be read later. It also exports a CSV or HTML report you can hand to whoever asks for a cryptography inventory.</p>
    <ul class="ticks"><li>History between sessions</li><li>Alerts when an app makes an exposed connection</li><li>Reports as CSV or HTML, and certificate details</li><li>Runs in the notification area and can start with Windows</li></ul>
    <p class="price">£9.99 <span>one-time, no subscription</span></p>
    <p>${buy}</p>
    <p class="small">Secure checkout by Stripe. Your key appears straight after payment and works offline, on any PC you use.</p>
  </div>
</section>

<section class="wrap why">
  <p class="measure">Not sure why this matters? <a href="/#why">Read why now</a>, or <a href="/#faq">see the questions people ask</a>. No account, no telemetry. <a href="/privacy">Privacy policy</a>.</p>
</section>
</main>
${footer()}
</body>
</html>`;
}

export function sitemapXml(): string {
  const urls = ['/', '/get', '/privacy'];
  return `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${urls
    .map((u) => `  <url><loc>${SITE}${u}</loc></url>`)
    .join('\n')}\n</urlset>\n`;
}

export function robotsTxt(): string {
  return `User-agent: *\nAllow: /\nDisallow: /admin/\nDisallow: /thanks\nSitemap: ${SITE}/sitemap.xml\n`;
}

const EXTRA_STYLE = `
.trust{padding:22px 0}.facts{display:grid;grid-template-columns:repeat(3,1fr);gap:24px}.facts p{margin:0;font-size:15px;color:var(--muted)}.facts b{color:var(--text)}
.why{padding-top:56px;padding-bottom:40px}.timeline{margin:0 0 8px;padding-left:20px;max-width:820px;color:var(--muted)}.timeline li{margin:0 0 10px}.timeline b{color:var(--text)}
.strong{color:var(--text);font-weight:600;margin-top:8px}.why .cards{margin-top:24px}
.split.flat{padding-top:0;padding-bottom:0}
.pro{padding-top:56px;padding-bottom:56px}.pro .pricing{max-width:860px;margin-top:20px}
.faq{max-width:820px}details{border:1px solid var(--line);border-radius:10px;background:var(--bg);padding:12px 18px;margin:0 0 10px}summary{cursor:pointer;font-weight:600}details p{color:var(--muted);margin:10px 0 2px}
.getintro{padding-top:24px}.getgrid{display:grid;grid-template-columns:1.2fr 1fr;gap:20px;padding-bottom:48px;align-items:start}.getgrid .plan p{margin:0}
@media (max-width:860px){.facts,.getgrid{grid-template-columns:1fr}}
`;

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
.enterprise{display:grid;grid-template-columns:1.5fr 1fr;gap:40px;align-items:start;padding-top:64px;padding-bottom:64px}
.eyebrow{display:inline-block;margin:0 0 10px;font-size:13px;font-weight:600;letter-spacing:.04em;text-transform:uppercase;color:var(--accent);background:var(--accent-soft);padding:3px 10px;border-radius:999px}
.cards.two{grid-template-columns:1fr 1fr}
.card h3{font-size:17px}
.sub{margin:32px 0 10px;font-size:18px}
.roadmap{margin:0;padding-left:22px;color:var(--muted)}
.roadmap li{margin:0 0 8px}.roadmap b{color:var(--text)}
.tag{display:inline-block;font-size:12px;font-weight:600;color:var(--accent);background:var(--accent-soft);padding:1px 8px;border-radius:999px;margin-left:4px}
.interest{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:24px;display:flex;flex-direction:column;gap:12px;position:sticky;top:20px}
.interest label{display:flex;flex-direction:column;gap:4px;font-size:15px;font-weight:600}
.interest input,.interest select,.interest textarea{font:inherit;font-weight:400;font-size:16px;padding:9px 11px;border:1px solid var(--line);border-radius:8px;background:var(--bg);color:var(--text)}
.interest input:focus,.interest select:focus,.interest textarea:focus{outline:2px solid var(--accent);outline-offset:0;border-color:var(--accent)}
.interest button{border:0;cursor:pointer;font:inherit;font-weight:600}
.trap{position:absolute;left:-9999px;width:1px;height:1px;overflow:hidden}
.note{margin:0;padding:10px 12px;border-radius:8px;font-size:15px}
.note.ok{background:var(--safe-bg);color:var(--safe)}.note.bad{background:var(--exposed-bg);color:var(--exposed)}
.foot{padding-top:28px;padding-bottom:40px;color:var(--muted);font-size:14px}
.foot p{margin:4px 0}
.brand,nav a{white-space:nowrap}
@media (max-width:860px){.hero,.split,.pricing,.enterprise{grid-template-columns:1fr}.cards,.cards.two{grid-template-columns:1fr}nav a{margin-left:14px}.interest{position:static}}
@media (max-width:520px){nav a:first-child,nav a:nth-child(2){display:none}}
${EXTRA_STYLE}`;
