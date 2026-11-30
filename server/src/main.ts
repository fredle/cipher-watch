import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';
import { makeHandler } from './app.ts';
import { signingKeyFromHex } from './licence.ts';
import { Store } from './store.ts';

const port = Number(process.env.PORT ?? 8080);
const keyFile = process.env.LICENCE_KEY_FILE ?? '/run/secrets/licence-signing.key';

// The newest release's version for the product page, refreshed hourly.
let latestVersion = '';
async function refreshVersion(): Promise<void> {
  try {
    const res = await fetch('https://api.github.com/repos/fredle/cipher-watch/releases/latest', {
      headers: { accept: 'application/vnd.github+json', 'user-agent': 'cipher-watch-licence-server' },
    });
    if (res.ok) latestVersion = String(((await res.json()) as { tag_name?: string }).tag_name ?? '').replace(/^v/, '');
  } catch {
    // Keep the last known version.
  }
}
void refreshVersion();
setInterval(() => void refreshVersion(), 3_600_000).unref();

const handle = makeHandler({
  storeUrl: process.env.STORE_URL ?? '',
  latestVersion: () => latestVersion,
  paymentLinkUrl: process.env.STRIPE_PAYMENT_LINK_URL ?? '',
  paymentLinkId: process.env.STRIPE_PAYMENT_LINK_ID ?? '',
  webhookSecret: process.env.STRIPE_WEBHOOK_SECRET ?? '',
  adminToken: process.env.ADMIN_TOKEN ?? '',
  signingKey: signingKeyFromHex(readFileSync(keyFile, 'utf8')),
  store: new Store(process.env.DATA_DIR ?? './data'),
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
  process.on(sig, () => server.close(() => process.exit(0)));
}
