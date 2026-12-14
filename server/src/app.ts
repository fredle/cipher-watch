import type { IncomingMessage, ServerResponse } from 'node:http';
import { randomInt, timingSafeEqual } from 'node:crypto';
import type { KeyObject } from 'node:crypto';
import { dayOf, signLicence } from './licence.ts';
import { verifyStripeSignature } from './stripe.ts';
import { LATEST_INSTALLER, MAC_INSTALLER, downloadPage, loadAssets, loadLocalPages, loadSitemap, productPage, robotsTxt, sitemapXml } from './site.ts';
import { privacyPage } from './privacy.ts';
import type { Store } from './store.ts';
import { Analytics } from './analytics.ts';
import { CIPHER_WATCH_METRICS } from './metrics.ts';

export type Config = {
  /** Stripe Payment Link the app's "Buy Pro" sends people to (https://buy.stripe.com/...). */
  paymentLinkUrl: string;
  /** Its id (plink_...). Checkout sessions from other links on the account are ignored. */
  paymentLinkId: string;
  /** The webhook endpoint's signing secret (whsec_...). */
  webhookSecret: string;
  /** Bearer token for the support lookup. Empty disables it. */
  adminToken: string;
  signingKey: KeyObject;
  store: Store;
  /** The Microsoft Store listing once the app is live; empty hides the button. */
  storeUrl?: string;
  /** The newest released version, for the product page; may be empty. */
  latestVersion?: () => string;
  /** Usage metrics; defaults to a throwaway in-memory one (tests). */
  analytics?: Analytics;
  /** ANALYTICS_TOKEN: bearer token for GET /internal/analytics (404 when unset). */
  analyticsToken?: string;
};

type Session = {
  id?: string;
  payment_link?: string | null;
  payment_status?: string;
  customer_details?: { email?: string | null; name?: string | null } | null;
};

const MAX_BODY = 512 * 1024;

// All routes. Kept apart from main.ts so tests can call it without a socket.
export function makeHandler(cfg: Config) {
  const assets = loadAssets();
  const localPages = loadLocalPages(() => cfg.latestVersion?.() ?? '');
  const sitemap = loadSitemap();
  const analytics = cfg.analytics ?? new Analytics(':memory:', { app: 'cipher-watch', metrics: CIPHER_WATCH_METRICS });
  analytics.gauge('licences_total', () => cfg.store.licenceCount());
  analytics.gauge('interest_total', () => cfg.store.allInterestCount());
  const count = (key: string) => analytics.count(key);
  // Every request feeds the HTTP health numbers (not the analytics route itself).
  return analytics.wrap(async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    if (analytics.serve(req, res, cfg.analyticsToken)) return;
    const url = new URL(req.url ?? '/', 'http://localhost');
    const path = url.pathname;

    // The static pages in 14 languages. English with ?interest= (the form's answer) is the live render below.
    // English is also live-rendered when the Store link or Pro sale is not configured (tests, local runs): the
    // snapshot has both switched on.
    const snapshotLive = !!cfg.storeUrl && !!cfg.paymentLinkUrl;
    const englishLive = (path === '/' || path === '/get') && !snapshotLive;
    const local = req.method === 'GET' && !(path === '/' && url.searchParams.has('interest')) && !englishLive ? localPages.get(path) : undefined;
    if (local) {
      if (local.kind === 'product') count('product_views');
      else if (local.kind === 'get') count('download_page_views');
      return page(res, local.render());
    }

    if (req.method === 'GET' && path === '/') {
      count('product_views');
      return page(
        res,
        productPage({
          version: cfg.latestVersion?.() ?? '',
          storeUrl: cfg.storeUrl ?? '',
          onSale: !!cfg.paymentLinkUrl,
          interest: url.searchParams.get('interest') === 'thanks' ? 'thanks' : url.searchParams.get('interest') === 'check' ? 'check' : '',
        }),
      );
    }

    if (req.method === 'GET' && path === '/get') {
      count('download_page_views');
      return page(res, downloadPage({ version: cfg.latestVersion?.() ?? '', storeUrl: cfg.storeUrl ?? '', onSale: !!cfg.paymentLinkUrl }));
    }

    if (req.method === 'GET' && path === '/privacy') return page(res, privacyPage());

    // The Store listing's support URL: one support page for every Highbough app.
    if ((req.method === 'GET' || req.method === 'HEAD') && path === '/support') {
      res.writeHead(302, { location: 'https://highbough.org/support/cipher-watch', 'cache-control': 'public, max-age=3600' });
      return void res.end();
    }

    if (req.method === 'GET' && path === '/sitemap.xml') {
      res.writeHead(200, { 'content-type': 'application/xml; charset=utf-8', 'cache-control': 'public, max-age=3600' });
      return void res.end(sitemap ?? sitemapXml());
    }

    if (req.method === 'GET' && path === '/robots.txt') {
      res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'public, max-age=3600' });
      return void res.end(robotsTxt());
    }

    if (req.method === 'POST' && path === '/interest') {
      const body = await readBody(req, 8 * 1024);
      const form = new URLSearchParams(body?.toString('utf8') ?? '');
      const field = (k: string, max: number) => (form.get(k) ?? '').trim().slice(0, max);
      const email = field('email', 200);
      // "website" is a hidden field people never fill in; bots do.
      if (field('website', 200)) return count('interest_rejected'), redirect(res, '/?interest=thanks#enterprise');
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return count('interest_rejected'), redirect(res, '/?interest=check#enterprise');
      // A crude ceiling so a flood can't fill the disk.
      if (cfg.store.interestCount(new Date(Date.now() - 86_400_000).toISOString()) >= 200) {
        count('interest_rejected');
        return redirect(res, '/?interest=thanks#enterprise');
      }
      cfg.store.addInterest({
        email,
        organisation: field('organisation', 200),
        devices: field('devices', 40),
        note: field('note', 2000),
        createdAt: new Date().toISOString(),
      });
      count('interest_submitted');
      return redirect(res, '/?interest=thanks#enterprise');
    }

    if (req.method === 'GET' && path === '/download') {
      count('downloads_win');
      res.writeHead(302, { location: LATEST_INSTALLER, 'cache-control': 'no-store' });
      return void res.end();
    }

    if (req.method === 'GET' && path === '/download/mac') {
      count('downloads_mac');
      res.writeHead(302, { location: MAC_INSTALLER, 'cache-control': 'no-store' });
      return void res.end();
    }

    const asset = req.method === 'GET' ? assets.get(path) : undefined;
    if (asset) {
      res.writeHead(200, { 'content-type': asset.type, 'cache-control': 'public, max-age=86400' });
      return void res.end(asset.body);
    }

    if (req.method === 'GET' && path === '/healthz') return json(res, 200, { ok: true });

    if (req.method === 'GET' && path === '/buy') {
      if (!cfg.paymentLinkUrl) return json(res, 503, { error: 'not on sale yet' });
      count('buy_clicks');
      res.writeHead(302, { location: cfg.paymentLinkUrl, 'cache-control': 'no-store' });
      return void res.end();
    }

    if (req.method === 'POST' && path === '/stripe/webhook') {
      const body = await readBody(req);
      if (!body) return count('webhooks_rejected'), json(res, 413, { error: 'too large' });
      const sigHeader = req.headers['stripe-signature'];
      if (!verifyStripeSignature(body, Array.isArray(sigHeader) ? sigHeader[0] : sigHeader, cfg.webhookSecret)) {
        count('webhooks_rejected');
        return json(res, 400, { error: 'bad signature' });
      }
      count('webhooks_ok');
      const event = JSON.parse(body.toString('utf8')) as { type?: string; data?: { object?: Session } };
      if (event.type === 'checkout.session.completed' || event.type === 'checkout.session.async_payment_succeeded') {
        const s = event.data?.object ?? {};
        if (s.id && s.payment_link === cfg.paymentLinkId && s.payment_status === 'paid') issue(cfg, s, analytics);
      }
      return json(res, 200, { received: true });
    }

    if (req.method === 'GET' && path === '/thanks') {
      const sessionId = url.searchParams.get('session_id') ?? '';
      const found = /^cs_[A-Za-z0-9_]{10,200}$/.test(sessionId) ? cfg.store.bySession(sessionId) : undefined;
      count(found ? 'thanks_key_shown' : 'thanks_waiting');
      return html(res, found ? thanksPage(found.licence) : waitingPage());
    }

    if (req.method === 'GET' && path === '/admin/interest') {
      if (!authorised(req, cfg.adminToken)) return json(res, 401, { error: 'unauthorised' });
      count('admin_lookups');
      return json(res, 200, cfg.store.allInterest());
    }

    if (req.method === 'GET' && path === '/admin/licences') {
      if (!authorised(req, cfg.adminToken)) return json(res, 401, { error: 'unauthorised' });
      count('admin_lookups');
      const email = url.searchParams.get('email') ?? '';
      return json(res, 200, cfg.store.byEmail(email));
    }

    json(res, 404, { error: 'not found' });
  });
}

/** Makes and stores the key for a paid session, once. */
export function issue(cfg: Config, s: Session, analytics?: Analytics) {
  const existing = cfg.store.bySession(s.id!);
  if (existing) return existing;
  let keyId = 0;
  do keyId = randomInt(1, 0xffffffff); while (cfg.store.keyIdTaken(keyId));
  const now = new Date();
  const name = (s.customer_details?.name ?? '').trim();
  const licence = signLicence(cfg.signingKey, { keyId, issuedDay: dayOf(now), expiresDay: null, label: name });
  analytics?.count('licences_issued');
  return cfg.store.save({
    sessionId: s.id!,
    keyId,
    licence,
    email: (s.customer_details?.email ?? '').trim(),
    name,
    issuedAt: now.toISOString(),
  });
}

function authorised(req: IncomingMessage, token: string): boolean {
  if (!token) return false;
  const got = Buffer.from((req.headers.authorization ?? '').replace(/^Bearer /, ''));
  const want = Buffer.from(token);
  return got.length === want.length && timingSafeEqual(got, want);
}

function redirect(res: ServerResponse, location: string): void {
  res.writeHead(303, { location, 'cache-control': 'no-store' });
  res.end();
}

async function readBody(req: IncomingMessage, max = MAX_BODY): Promise<Buffer | null> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    size += (chunk as Buffer).length;
    if (size > max) return null;
    chunks.push(chunk as Buffer);
  }
  return Buffer.concat(chunks);
}

export function json(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' });
  res.end(JSON.stringify(body));
}

function page(res: ServerResponse, body: string): void {
  res.writeHead(200, {
    'content-type': 'text/html; charset=utf-8',
    'cache-control': 'public, max-age=300',
    'referrer-policy': 'strict-origin-when-cross-origin',
    'x-content-type-options': 'nosniff',
    'content-security-policy':
      "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
  });
  res.end(body);
}

function html(res: ServerResponse, body: string): void {
  res.writeHead(200, {
    'content-type': 'text/html; charset=utf-8',
    'cache-control': 'no-store',
    'referrer-policy': 'no-referrer',
    'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'",
  });
  res.end(body);
}

const STYLE = `body{font:16px/1.5 "Segoe UI",system-ui,sans-serif;background:#f4f3fa;color:#1d1b2e;margin:0;display:grid;place-items:center;min-height:100vh}
main{background:#fff;border-radius:12px;padding:32px;max-width:560px;margin:16px;box-shadow:0 1px 3px #0001}
h1{font-size:22px;margin:0 0 8px}code{display:block;font:15px/1.6 Consolas,monospace;background:#f4f3fa;border-radius:8px;padding:12px;word-break:break-all;margin:16px 0}
button{background:#4a3ba6;color:#fff;border:0;border-radius:6px;padding:8px 16px;font:inherit;cursor:pointer}p.small{color:#5d5a72;font-size:14px}`;

function thanksPage(licence: string): string {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Your Cipher Watch Pro key</title><style>${STYLE}</style></head>
<body><main><h1>Thank you. Here is your Pro key.</h1>
<p>In Cipher Watch, open <b>Unlock Pro</b>, paste this key and click <b>Unlock Pro</b>.</p>
<code id="k">${licence}</code>
<button onclick="navigator.clipboard.writeText(document.getElementById('k').textContent);this.textContent='Copied'">Copy key</button>
<p class="small">Keep this key: save it or bookmark this page. It works offline on any PC you use. Lost it? Reply to your Stripe receipt and we will send it again.</p>
</main></body></html>`;
}

function waitingPage(): string {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="refresh" content="3"><title>Finishing your purchase</title><style>${STYLE}</style></head>
<body><main><h1>Finishing your purchase…</h1><p>Your key appears here as soon as the payment is confirmed. This usually takes a few seconds.</p>
<p class="small">If nothing appears after a minute, reply to your Stripe receipt and we will send your key.</p></main></body></html>`;
}
