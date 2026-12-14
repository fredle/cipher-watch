import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { makeHandler, type Config } from '../src/app.ts';
import { signLicence, signingKeyFromHex, truncateLabel } from '../src/licence.ts';
import { stripeSignatureHeader, verifyStripeSignature } from '../src/stripe.ts';
import { Store } from '../src/store.ts';

// Throwaway key (32 bytes of 0x07); not the release key.
const TEST_KEY = signingKeyFromHex('07'.repeat(32));

// Made by the app's own tools/licence-keygen with the same throwaway key:
//   licence-keygen sign --key <0x07 x 32> --tier pro --id 305419896 --issued 2026-11-30 --label "Ada Lovelace"
const VECTOR_LABELLED =
  'CW1-AEARE-NCWPA-AAAUJ-TAAAA-AAAMI-FSGCI-CMN53-GK3DB-MNS6R-JCWAE-DNFM5-233G2-4MMH4-2ZKUB-E6KXV-HDHLJ-WGWUQ-BXEEG-5ROKW-VJCAE-JVFU6-HVATP-D34QG-YN22K-6MZUR-Z7GDT-7FK2Y-CHSPQ-DYZJB-A';
//   licence-keygen sign ... --id 1 --issued 2026-11-30 --expires 2027-01-31 --label ""
const VECTOR_EXPIRING =
  'CW1-AEAQA-AAAAE-AAAUJ-TAAAF-C4IAV-XRMXR-I3VLK-LO3TZ-VMQUD-YL74M-U2L6K-ZU5DM-TAS62-KCLPM-3DISR-GHDTM-FLQOL-P6V2V-3DGJ7-IOHNX-EKIRR-GG2UB-DMMNK-SBRLZ-2UBMO-BY';

const day = (s: string) => Math.floor(Date.parse(s + 'T00:00:00Z') / 86_400_000);

test('signs keys byte-for-byte like the app', () => {
  assert.equal(
    signLicence(TEST_KEY, { keyId: 305419896, issuedDay: day('2026-11-30'), expiresDay: null, label: 'Ada Lovelace' }),
    VECTOR_LABELLED,
  );
  assert.equal(
    signLicence(TEST_KEY, { keyId: 1, issuedDay: day('2026-11-30'), expiresDay: day('2027-01-31'), label: '' }),
    VECTOR_EXPIRING,
  );
});

test('labels are cut to 24 bytes on a character boundary', () => {
  assert.equal(truncateLabel('a'.repeat(30)), 'a'.repeat(24));
  assert.equal(Buffer.byteLength(truncateLabel('é'.repeat(20))), 24);
  assert.equal(truncateLabel('Zoë'), 'Zoë');
});

test('stripe signatures: valid, tampered, stale', () => {
  const body = Buffer.from('{"x":1}');
  const t = 1_800_000_000;
  const header = stripeSignatureHeader(body, 'whsec_test', t);
  assert.ok(verifyStripeSignature(body, header, 'whsec_test', t + 10));
  assert.ok(!verifyStripeSignature(Buffer.from('{"x":2}'), header, 'whsec_test', t));
  assert.ok(!verifyStripeSignature(body, header, 'whsec_other', t));
  assert.ok(!verifyStripeSignature(body, header, 'whsec_test', t + 301));
  assert.ok(!verifyStripeSignature(body, undefined, 'whsec_test', t));
});

async function withServer(fn: (base: string, cfg: Config) => Promise<void>) {
  const cfg: Config = {
    paymentLinkUrl: 'https://buy.stripe.com/test_abc',
    paymentLinkId: 'plink_cw',
    webhookSecret: 'whsec_test',
    adminToken: 'admin-secret',
    signingKey: TEST_KEY,
    store: new Store(null),
  };
  const handle = makeHandler(cfg);
  const server = createServer((req, res) => void handle(req, res));
  await new Promise<void>((resolve) => server.listen(0, resolve));
  try {
    await fn(`http://127.0.0.1:${(server.address() as AddressInfo).port}`, cfg);
  } finally {
    server.close();
  }
}

function webhook(base: string, event: unknown, secret = 'whsec_test') {
  const body = Buffer.from(JSON.stringify(event));
  return fetch(`${base}/stripe/webhook`, {
    method: 'POST',
    headers: { 'stripe-signature': stripeSignatureHeader(body, secret, Math.floor(Date.now() / 1000)) },
    body,
  });
}

const paidEvent = (id: string, link = 'plink_cw', status = 'paid') => ({
  type: 'checkout.session.completed',
  data: { object: { id, payment_link: link, payment_status: status, customer_details: { email: 'ada@example.com', name: 'Ada Lovelace' } } },
});

test('healthz and buy redirect', async () => {
  await withServer(async (base) => {
    assert.deepEqual(await (await fetch(`${base}/healthz`)).json(), { ok: true });
    const res = await fetch(`${base}/buy`, { redirect: 'manual' });
    assert.equal(res.status, 302);
    assert.equal(res.headers.get('location'), 'https://buy.stripe.com/test_abc');
  });
});

test('a paid session gets exactly one key, shown on the thanks page', async () => {
  await withServer(async (base, cfg) => {
    const sid = 'cs_test_a1b2c3d4e5f6';
    let page = await (await fetch(`${base}/thanks?session_id=${sid}`)).text();
    assert.match(page, /Finishing your purchase/);

    assert.equal((await webhook(base, paidEvent(sid))).status, 200);
    assert.equal((await webhook(base, paidEvent(sid))).status, 200);
    const rows = cfg.store.byEmail('ADA@example.com');
    assert.equal(rows.length, 1);
    assert.match(rows[0].licence, /^CW1-/);

    page = await (await fetch(`${base}/thanks?session_id=${sid}`)).text();
    assert.ok(page.includes(rows[0].licence));
  });
});

test('ignores bad signatures, other payment links and unpaid sessions', async () => {
  await withServer(async (base, cfg) => {
    assert.equal((await webhook(base, paidEvent('cs_test_bad_signature1'), 'whsec_wrong')).status, 400);
    await webhook(base, paidEvent('cs_test_other_link_123', 'plink_other'));
    await webhook(base, paidEvent('cs_test_unpaid_123456', 'plink_cw', 'unpaid'));
    assert.equal(cfg.store.byEmail('ada@example.com').length, 0);
  });
});

test('support lookup needs the admin token', async () => {
  await withServer(async (base) => {
    await webhook(base, paidEvent('cs_test_lookup_123456'));
    assert.equal((await fetch(`${base}/admin/licences?email=ada@example.com`)).status, 401);
    const ok = await fetch(`${base}/admin/licences?email=ada@example.com`, { headers: { authorization: 'Bearer admin-secret' } });
    assert.equal((await ok.json()).length, 1);
  });
});

test('translated pages are served with the version filled in', async () => {
  await withServer(async (base) => {
    for (const [path, lang] of [['/de/', 'de'], ['/ja/get', 'ja'], ['/zh-hant/privacy', 'zh-Hant']] as const) {
      const r = await fetch(`${base}${path}`);
      assert.equal(r.status, 200, path);
      const text = await r.text();
      assert.match(text, new RegExp(`<html[^>]*lang="${lang}"`), path);
      assert.ok(!text.includes('{{version}}'), path);
    }
  });
});

test('product page, download redirect and images', async () => {
  await withServer(async (base) => {
    const home = await fetch(`${base}/`);
    assert.equal(home.status, 200);
    const text = await home.text();
    assert.match(text, /Check my PC free/);
    assert.match(text, /href="\/buy"/);
    assert.match(text, /property="og:image" content="https:\/\/cipherwatch\.highbough\.org\/og\.png"/);
    assert.match(text, /rel="canonical"/);
    assert.ok(!text.includes('Microsoft Store</a>'), 'no Store button until STORE_URL is set');
    const dl = await fetch(`${base}/download`, { redirect: 'manual' });
    assert.equal(dl.status, 302);
    assert.match(dl.headers.get('location') ?? '', /^https:\/\/dl\.highbough\.org\/cipher-watch\/updates\/CipherWatch-win-Setup\.exe$/);
    assert.match(text, /Download for Mac/);
    const get = await (await fetch(`${base}/get`)).text();
    assert.match(get, /administrator prompt/);
    assert.match(get, /href="\/download"/);
    assert.match(await (await fetch(`${base}/sitemap.xml`)).text(), /<loc>https:\/\/cipherwatch\.highbough\.org\/get<\/loc>/);
    assert.match(await (await fetch(`${base}/robots.txt`)).text(), /Sitemap:/);
    assert.equal((await fetch(`${base}/og.png`)).status, 200);
    const mac = await fetch(`${base}/download/mac`, { redirect: 'manual' });
    assert.equal(mac.status, 302);
    assert.match(mac.headers.get('location') ?? '', /CipherWatch-Mac.dmg$/);
    const icon = await fetch(`${base}/icon.png`);
    assert.equal(icon.status, 200);
    assert.equal(icon.headers.get('content-type'), 'image/png');
  });
});

test('organisations interest form stores a valid entry and refuses bad ones', async () => {
  await withServer(async (base, cfg) => {
    const post = (fields: Record<string, string>) =>
      fetch(`${base}/interest`, { method: 'POST', body: new URLSearchParams(fields), redirect: 'manual' });
    let res = await post({ email: 'not-an-email' });
    assert.equal(res.status, 303);
    assert.match(res.headers.get('location') ?? '', /interest=check/);
    res = await post({ email: 'it@example.org', organisation: 'Example Ltd', devices: '50 to 500', website: 'spam' });
    assert.match(res.headers.get('location') ?? '', /interest=thanks/);
    assert.equal(cfg.store.allInterest().length, 0, 'the hidden field catches bots');
    res = await post({ email: 'it@example.org', organisation: 'Example Ltd', devices: '50 to 500', note: 'Audit in June' });
    assert.match(res.headers.get('location') ?? '', /interest=thanks/);
    const rows = cfg.store.allInterest();
    assert.equal(rows.length, 1);
    assert.equal(rows[0].organisation, 'Example Ltd');
    assert.equal((await fetch(`${base}/admin/interest`)).status, 401);
    const thanks = await (await fetch(`${base}/?interest=thanks`)).text();
    assert.match(thanks, /Thank you\. We will be in touch\./);
  });
});

test('privacy policy page', async () => {
  await withServer(async (base) => {
    const res = await fetch(`${base}/privacy`);
    assert.equal(res.status, 200);
    const text = await res.text();
    assert.match(text, /<h1>Cipher Watch privacy policy<\/h1>/);
    assert.match(text, /mailto:support@highbough\.org/);
    assert.ok(!text.includes('github.com'), 'policy no longer points at GitHub');
  });
});

test('support URL redirects to the shared support page', async () => {
  await withServer(async (base) => {
    const res = await fetch(`${base}/support`, { redirect: 'manual' });
    assert.equal(res.status, 302);
    assert.equal(res.headers.get('location'), 'https://highbough.org/support/cipher-watch');
  });
});

test('analytics: instrumented routes count, and /internal/analytics reports them', async () => {
  const { Analytics } = await import('../src/analytics.ts');
  const { CIPHER_WATCH_METRICS } = await import('../src/metrics.ts');
  const analytics = new Analytics(':memory:', { app: 'cipher-watch', metrics: CIPHER_WATCH_METRICS, log: () => {} });
  const cfg: Config = {
    paymentLinkUrl: 'https://buy.stripe.com/test_abc',
    paymentLinkId: 'plink_cw',
    webhookSecret: 'whsec_test',
    adminToken: 'admin-secret',
    signingKey: TEST_KEY,
    store: new Store(null),
    analytics,
    analyticsToken: 'an-secret',
  };
  const handle = makeHandler(cfg);
  const server = createServer((req, res) => void handle(req, res));
  await new Promise<void>((resolve) => server.listen(0, resolve));
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  try {
    await fetch(`${base}/`);
    await fetch(`${base}/download`, { redirect: 'manual' });
    await fetch(`${base}/buy`, { redirect: 'manual' });
    await fetch(`${base}/stripe/webhook`, { method: 'POST', body: '{}' });
    const bad = await fetch(`${base}/internal/analytics`, { headers: { authorization: 'Bearer nope' } });
    assert.equal(bad.status, 401);
    const ok = await fetch(`${base}/internal/analytics`, { headers: { authorization: 'Bearer an-secret' } });
    assert.equal(ok.status, 200);
    const r = (await ok.json()) as { totals: Record<string, { today: number }>; gauges: Record<string, number> };
    assert.equal(r.totals.product_views!.today, 1);
    assert.equal(r.totals.downloads_win!.today, 1);
    assert.equal(r.totals.buy_clicks!.today, 1);
    assert.equal(r.totals.webhooks_rejected!.today, 1);
    assert.equal(r.gauges.licences_total, 0);
  } finally {
    server.close();
  }
});
