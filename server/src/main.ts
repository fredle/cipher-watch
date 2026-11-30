import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';
import { makeHandler } from './app.ts';
import { signingKeyFromHex } from './licence.ts';
import { Store } from './store.ts';

const port = Number(process.env.PORT ?? 8080);
const keyFile = process.env.LICENCE_KEY_FILE ?? '/run/secrets/licence-signing.key';

const handle = makeHandler({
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
