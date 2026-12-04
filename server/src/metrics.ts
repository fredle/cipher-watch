// What Cipher Watch reports to the admin dashboard (see analytics.ts and README "Analytics").
import type { MetricDef } from './analytics.ts';

export const CIPHER_WATCH_METRICS: MetricDef[] = [
  { key: 'product_views', label: 'Product page views', kind: 'counter', description: 'GET / on the site.' },
  { key: 'download_page_views', label: 'Download page views', kind: 'counter', description: 'GET /get.' },
  { key: 'downloads_win', label: 'Windows downloads', kind: 'counter', description: 'GET /download redirects to the installer.' },
  { key: 'downloads_mac', label: 'Mac downloads', kind: 'counter', description: 'GET /download/mac redirects to the disk image.' },
  { key: 'buy_clicks', label: 'Buy clicks', kind: 'counter', description: 'GET /buy redirects to the Stripe Payment Link.' },
  { key: 'licences_issued', label: 'Licences issued', kind: 'counter', description: 'New Pro keys made from a paid Stripe session (repeats excluded).' },
  { key: 'thanks_key_shown', label: 'Thanks page: key shown', kind: 'counter', description: '/thanks showed a key.' },
  { key: 'thanks_waiting', label: 'Thanks page: waiting', kind: 'counter', description: '/thanks had no key yet (webhook not arrived or bad session id).' },
  { key: 'webhooks_ok', label: 'Stripe webhooks accepted', kind: 'counter', description: 'Signed webhook events received.' },
  { key: 'webhooks_rejected', label: 'Stripe webhooks rejected', kind: 'counter', description: 'Bad signature or too large.' },
  { key: 'interest_submitted', label: 'Organisation enquiries', kind: 'counter', description: 'Valid enquiries stored (spam and invalid excluded).' },
  { key: 'interest_rejected', label: 'Enquiries rejected', kind: 'counter', description: 'Honeypot, invalid email or daily cap.' },
  { key: 'admin_lookups', label: 'Admin lookups', kind: 'counter', description: 'Authorised support lookups.' },
  { key: 'licences_total', label: 'Licences', kind: 'gauge', description: 'Keys issued so far.' },
  { key: 'interest_total', label: 'Enquiries', kind: 'gauge', description: 'Organisation enquiries stored.' },
];
