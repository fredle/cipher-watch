import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';
import { makeHandler } from './app.ts';
import { signingKeyFromHex } from './licence.ts';
import { Store } from './store.ts';
import { Analytics } from './analytics.ts';
import { CIPHER_WATCH_METRICS } from './metrics.ts';
import { join } from 'node:path';
import { mkdirSync } from 'node:fs';

const port = Number(process.env.PORT ?? 8080);
const keyFile = process.env.LICENCE_KEY_FILE ?? '/run/secrets/licence-signing.key';

// The newest release's version for the product page, read from the R2 update
// feed (the GitHub repo is private) and refreshed hourly.
let latestVersion = '';
async function refreshVersion(): Promise<void> {
  try {
    const res = await fetch('https://dl.highbough.org/cipher-watch/updates/releases.win.json');
    if (res.ok) {
      const feed = (await res.json()) as { Assets?: { Version?: string; Type?: string }[] };
      const versions = (feed.Assets ?? []).filter((a) => a.Type === 'Full' && a.Version).map((a) => a.Version!);
      const newest = versions.sort((a, b) => a.localeCompare(b, undefined, { numeric: true })).pop();
      if (newest) latestVersion = newest;
    }
  } catch {
    // Keep the last known version.
  }
}
void refreshVersion();
setInterval(() => void refreshVersion(), 3_600_000).unref();

const dataDir = process.env.DATA_DIR ?? './data';
mkdirSync(dataDir, { recursive: true });
const analytics = new Analytics(join(dataDir, 'analytics.db'), { app: 'cipher-watch', metrics: CIPHER_WATCH_METRICS });

const handle = makeHandler({
  analytics,
  analyticsToken: process.env.ANALYTICS_TOKEN,
  storeUrl: process.env.STORE_URL ?? '',
  latestVersion: () => latestVersion,
  paymentLinkUrl: process.env.STRIPE_PAYMENT_LINK_URL ?? '',
  paymentLinkId: process.env.STRIPE_PAYMENT_LINK_ID ?? '',
  webhookSecret: process.env.STRIPE_WEBHOOK_SECRET ?? '',
  adminToken: process.env.ADMIN_TOKEN ?? '',
  signingKey: signingKeyFromHex(readFileSync(keyFile, 'utf8')),
  store: new Store(dataDir),
});

const server = createServer((req, res) => {
  handle(req, res).catch((err: unknown) => {
    console.error(err);
    if (!res.headersSent) res.writeHead(500, { 'content-type': 'application/json' });
    res.end('{"error":"internal"}');
  });
});

server.listen(port, () => console.log(`listening on :${port}`));
for (const sig of ['SIGTERM', 'SIGINT'] as const) {
  process.on(sig, () => server.close(() => {
      analytics.close();
      process.exit(0);
    }));
}
