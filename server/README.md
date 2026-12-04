# Cipher Watch server

The backend for Cipher Watch: Node 24 running TypeScript directly (type
stripping, so no enums, namespaces or parameter properties) with no build step.

- `npm install`, then `npm test` and `npx tsc` (type check only).
- `npm start` listens on `PORT` (default 8080). `GET /healthz` answers `{"ok":true}`.
- Settings come from environment variables. On the host they live in
  `/srv/apps/cipher-watch/deploy/.env` (see `deploy/app.env.example`).
- Persistent data goes under `DATA_DIR` (`/data` in the container, a named volume).
- Secret files (keys) go in `/srv/apps/cipher-watch/deploy/secrets/` on the host and
  appear read-only under `/run/secrets/` in the container.

## Deploy

From app-factory: `./factory.ps1 deploy cipher-watch`. It packs this folder (never
`.env`, secrets, `node_modules` or databases), copies it to the shared backend
host over IAP and runs `deploy/install.sh` there. That rebuilds the container
and routes `APP_DOMAIN` to it with automatic HTTPS.

The first deploy stops after creating `deploy/.env` on the host. Fill it in
(`./factory.ps1 host` prints the SSH command), point the domain's DNS A record
at the host's IP, and deploy again.

## Analytics

`src/analytics.ts` (a verbatim copy of the template's) keeps daily counters in `analytics.db`
next to `licences.db`, and serves them at `GET /internal/analytics` with
`Authorization: Bearer $ANALYTICS_TOKEN` (404 when unset). The admin dashboard collects it
over the docker network as `http://cipher-watch:8080`. `install.sh` creates the host-wide token
(`/srv/apps/.analytics-token`) and writes it into `deploy/.env`. The metrics are defined in
`src/metrics.ts`: page views, downloads, buy clicks, licences issued, Stripe webhook outcomes,
thanks-page results, organisation enquiries and admin lookups, plus gauges for total licences
and enquiries. No emails, keys or session ids are recorded.
