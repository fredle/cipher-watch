# Cipher Watch - spec (prototype)

Consumer Windows app. Watches the PC's own network handshakes and shows, per
app and per endpoint, whether the encryption in use would survive a break of
RSA / classical public-key crypto. Plain verdicts, no jargon up front.

Prototype lives in app-factory/prototypes/cipher-watch; it becomes its own
repo when it goes through the factory. Deviations from the template rules,
both required by the product: capture needs admin rights, and the app makes
probe connections (below).

## Verdicts (one per connection, worst wins per endpoint and per app)

| Verdict | Meaning | Triggers |
|---|---|---|
| `QuantumSafe` | Recorded traffic stays private even if RSA and elliptic curves break | Hybrid/PQ key exchange (X25519MLKEM768 0x11EC, SecP256r1MLKEM768 0x11EB, SecP384r1MLKEM1024 0x11ED, X25519Kyber768Draft00 0x6399; SSH mlkem768x25519-sha256, sntrup761x25519-sha512*) |
| `FineToday` (shown as "Harvestable" since 0.1.3; the serialised name stays `fine_today`) | No known practical attack; anyone recording it now could read it once quantum computers arrive | Classical ECDHE/DHE key exchange (TLS 1.3 classical groups, TLS 1.2 ECDHE_*/DHE_* suites, SSH curve25519/ecdh/dh-group14+) |
| `Exposed` | Recorded traffic becomes readable if RSA breaks, or is weak already | TLS_RSA_* key transport, TLS < 1.2, SSL, export/NULL/RC4/3DES suites, RSA cert key < 2048 bits, SSH dh-group1 / rsa1024 kex |
| `Unknown` | Encrypted but handshake not understood / not seen | everything else on a watched port |

Each classical connection also carries `blame` (0.1.3): `client` when the
ClientHello offered no post-quantum group (TLS/QUIC) or the SSH client listed
no post-quantum kex (or put a classical one first that the server also had),
`server` when the client offered one and the server chose classical. Absent
when the key exchange is post-quantum or the client's offer was not seen.

Separate from the verdict, each connection carries `auth`: the server's
identity key type and size (RSA-2048, ECDSA-P256, Ed25519, ML-DSA...) when
known. An RSA or ECDSA identity key is a note ("could be impersonated after a
break; past traffic unaffected"), never a reason for `Exposed` on its own
unless the key is under 2048 bits.

## Engine (portable Rust, no Windows APIs, fully unit-tested on Linux)

`engine/` (crate `cipher_watch_engine`):
- `model.rs` - `Verdict`, `Protocol` (Tls, Quic, Ssh), `KeyExchange`, `AuthKey`,
  `Finding { protocol, version, server_name (SNI), remote: SocketAddr, local_port, key_exchange, cipher, auth, verdict, reasons: Vec<String> (plain English), first_seen, last_seen }`.
  All `serde` Serialize/Deserialize.
- `tls.rs` - parse ClientHello (SNI, offered groups, ALPN, supported_versions),
  ServerHello (chosen version incl. supported_versions, cipher suite, key_share
  group, HelloRetryRequest), TLS 1.2 Certificate message (leaf public key
  algorithm and size, signature algorithm) and ServerKeyExchange named curve.
  Handles records split across TCP segments and several handshake messages per record.
- `quic.rs` - QUIC v1 (and v2 if cheap) Initial packets: derive initial keys
  from the DCID, remove header protection, decrypt, reassemble CRYPTO frames,
  hand the ClientHello / ServerHello to `tls.rs`.
- `ssh.rs` - banner + SSH_MSG_KEXINIT from both sides; negotiate kex and
  host-key algorithm per RFC 4253 (first client algorithm the server also lists).
- `flow.rs` - `Tracker`: fed raw IPv4/IPv6 packets (starting at the IP header)
  with a timestamp and direction-agnostic; does minimal TCP reassembly of the
  first few KB of each direction, UDP for QUIC, and emits `Finding` updates.
  Bounded memory (drop a flow once classified or after N bytes / timeout).
- `classify.rs` - pure function from parsed handshake facts to `Verdict` + reasons.
- `probe.rs` - for a TLS 1.3 endpoint whose certificate is encrypted on the
  wire: open a second connection and send a hand-built TLS 1.2-only
  ClientHello (with SNI, ECDHE-RSA and ECDHE-ECDSA suites) and read the
  plaintext Certificate message to learn the identity key type. No crypto
  library needed. Cached per (host, port); rate limited; can be switched off.
- `store.rs` - in-memory aggregate: findings grouped by app and by endpoint,
  with counts and worst verdict; JSON persistence of history under
  `settings::data_dir()`.

Public entry points the rest of the app uses: `Tracker::new()`,
`Tracker::on_packet(&[u8], Instant/SystemTime) -> Vec<FindingUpdate>`,
`probe::probe_cert(host, addr) -> Result<AuthKey>`, `Store`.

## Windows layer (`src/capture/`, `#[cfg(windows)]`; a stub elsewhere)

- Packet capture without a third-party driver: raw socket per local interface
  address with `SIO_RCVALL` (IPv4 and IPv6). Needs elevation.
- Attribution: map (protocol, local addr, local port) to PID with
  `GetExtendedTcpTable` / `GetExtendedUdpTable`, refreshed on demand and
  cached; PID to exe path and friendly name (file description from version
  info), plus the exe icon if cheap.
- Elevation: the app starts unelevated; "Start watching" relaunches the same
  exe elevated (`ShellExecuteW` `runas`) with a flag. Fine for the prototype.
- A demo source (`--demo`) that replays bundled sample findings, so the UI can
  be shown and screenshotted without capture.

## Licence / paywall (`src/licence.rs`)

- Offline-verified licence key: Ed25519 signature over a small payload
  (tier, issued date, optional expiry, key id). Public key compiled in. Key is
  pasted into the app and stored in the data dir.
- `tools/licence-keygen` (separate small binary, never shipped) creates the
  keypair and signs keys. The payment provider (to be chosen) calls this from a
  webhook later.
- Free: live view of current connections with verdicts, per app and endpoint.
- Pro: history beyond the current session, alerts when an app makes an
  `Exposed` connection, exportable report (CSV + HTML), certificate probe
  details, running in the tray in the background.
- Locked features stay visible with a quiet "Pro" pill and one "Unlock Pro"
  action; never nag.

## UI (`src/app.rs`, template theme rules in CLAUDE.md apply)

- Header: one-line overall state ("3 apps made exposed connections today") and
  the watch/pause primary button.
- Segmented control: Apps | Endpoints. Each row: icon/name, count, verdict
  pill (three colours + neutral). Expanding a row lists its connections with
  the plain-English reasons and the technical detail (suite, group, key type)
  in muted text.
- Filter to "Exposed only". Empty state before first watch explains the admin prompt.
- Pro screen: paste key, state of the licence.

## Non-goals

No blocking or firewalling, no decrypting traffic, no cloud upload, no
telemetry, no VPN/tunnel inspection, no scanning of files/keys on disk.

## Quality bar

The owner wants this to be the most polished app the factory has shipped.
Beyond CLAUDE.md's design rules:

- First run tells a story in three beats: what the app looks for, why it asks
  for admin each time watching starts, then live results appearing as connections happen.
- One headline answer before any list: a single sentence and a three-part
  bar (safe / harvestable / exposed) the eye lands on first.
- Motion is small and purposeful: new rows ease in, verdict changes
  cross-fade, the watching state has a quiet live indicator. Nothing bounces,
  nothing loops for decoration. 60 fps with thousands of findings (virtualised
  rows, no per-frame allocation in lists).
- Every row is recognisable at a glance: the app's real icon and friendly
  name, not `chrome.exe`; endpoints by site name, not IP, where known.
- Every verdict answers "so what?" in one plain sentence and "what can I do?"
  where there is an action (update the app, nothing to do, contact the service).
- Keyboard and screen-reader usable: full tab order, visible focus, verdicts
  never conveyed by colour alone (shape or label too), text scales with
  Windows' setting.
- States are all designed: not yet watching, waiting for first connection,
  watching, paused, admin refused, capture failed, locked Pro feature.
- Both themes hold up in screenshots at 100% and 150% scale.
- The Pro prompt is the calmest screen in the app.

## Enterprise edition

A centrally collected edition is specified in `ENTERPRISE_SPEC.md`. It
constrains this app in two ways: `engine/` (crate `cipher_watch_engine`) stays a self-contained library
with no UI or Windows dependency, and `Finding` is a stable, versioned record.
