# Cipher Watch

See which apps on your PC use encryption that would fail if RSA were ever broken.

Cipher Watch passively reads the handshakes of your PC's own network
connections (TLS, QUIC and SSH) and shows, per application and per server,
one of three verdicts: quantum safe, harvestable, or exposed. There is no
confirmed break of RSA; the verdicts say what would hold if one happened. It
decrypts nothing, blocks nothing and uploads nothing. It is not antivirus, a
firewall or a VPN, and it does not protect or fix anything.

**Status: preparing the first release** for the Microsoft Store. The
specification is in `SPEC.md`. The portable engine (handshake parsing,
classification, certificate probe) is in `engine/`, the Windows app in
`src/`, and the licence server that sells Pro keys through Stripe in
`server/`. The Store listing text is in `STORE_LISTING.md`.

## Verdicts

- Quantum safe: hybrid or post-quantum key exchange, so recorded traffic stays private even if RSA and elliptic curves break.
- Harvestable: a classical key exchange. Anyone recording the traffic now could read it once quantum computers break it (harvest now, decrypt later). No computer can today.
- Exposed: readable if RSA breaks, or weak already (old TLS, RSA key transport, short keys).

## Free and Pro

Free: live view of current connections, per app and per server.
Pro: history, alerts, export, certificate details and running in the tray.
Pro costs GBP 9.99, one-time, bought through Stripe Checkout ("Buy Pro" in
the app). The licence key is verified offline on your PC.

## Install

Not yet available. When released: Microsoft Store, or the installer from
GitHub Releases (a per-user install that updates itself; no administrator
rights needed to install).

## Administrator rights

The app starts without them. Windows requires them for packet capture, so it
asks only when you click Start watching. No driver and no Windows service are
installed. `--demo` shows sample data without elevation.

## Where data lives

`%LOCALAPPDATA%\CipherWatch`: settings, the licence key and, with Pro, history.
Delete the folder to remove it.

## Privacy

No telemetry, no accounts. The app makes two kinds of network call: the
update check (about daily, GitHub Releases) and an optional certificate
probe (a second connection to a server your PC already contacted, to read its
public certificate type; can be switched off). Full text: `PRIVACY.md`.

## Build

```text
cargo build --release
cargo test --release
cargo run --release -- --shots target/shots
```

## Not built yet

Windows capture layer, final UI, icon, screenshot scenes, release licence key
pair, payment provider, in-app demo entry point. See
`store/SUBMISSION_CHECKLIST.md`.
