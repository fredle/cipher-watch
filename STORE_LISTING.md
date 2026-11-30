# Cipher Watch - Store listing

Text for Partner Center. The same text, in the format the factory tooling
reads, is in `store/listings/en-us.json`; keep the two in step.
Placeholders are marked `[TO DECIDE: ...]`.

## Product name

Cipher Watch

(Working name. The owner must reserve it in Partner Center; alternatives are in
`store/SUBMISSION_CHECKLIST.md`, section F.)

## Short description

See which apps on your PC use encryption that would fail if RSA were ever broken.

(79 characters)

## Description

Most of what your PC sends over the internet is encrypted with public-key cryptography such as RSA. If RSA and similar methods are ever broken by a future quantum computer, traffic that someone recorded earlier could be read later, unless the connection used a newer, quantum-safe key exchange. There is no confirmed break today. This app shows you which of your apps already use the newer kind and which still do not.

Cipher Watch passively reads the handshakes of your PC's own network connections (TLS, QUIC and SSH) and gives each app, and each site or server it talks to, one of three plain verdicts:

Quantum safe: the connection used a hybrid key exchange, so recorded traffic should stay private even if RSA and elliptic curves are broken.
Fine today: a normal modern key exchange. No known practical attack, but a quantum computer could break it.
Exposed: the connection would become readable if RSA is broken, or it uses something weak already, such as an old TLS version.

A headline sentence and a three-part bar come first, so you get the answer before the list. Open any app to see its connections, the reason for each verdict in plain English, and the technical detail in smaller text if you want it.

What it does not do: it does not decrypt anything, block anything, fix anything or upload anything. It reports; it does not protect. It is not antivirus, a firewall or a VPN.

It starts without administrator rights. Windows requires them for packet capture, so the app asks for permission only when you click Start watching. It installs no driver and no Windows service. There is a demo mode with sample data that needs no elevation.

Free: the live view of current connections, per app and per site.
Pro: history between sessions, alerts when an app makes an exposed connection, exportable reports, certificate details and running in the tray. Pro is unlocked with a licence key bought outside the Store. [TO DECIDE: price and where the key is sold]

No accounts, no telemetry, no ads. Findings stay on your PC. The app makes two kinds of network request of its own: a daily update check, and an optional certificate probe, which opens a second connection to a server your PC has already contacted to read its public certificate type. The probe can be switched off.

(2284 characters)

## Product features

- Live view of your PC's TLS, QUIC and SSH connections, per application and per site or server
- Three plain verdicts: quantum safe, fine today, exposed
- A headline answer and a three-part bar before any list
- Every verdict comes with a plain-English reason, and technical detail in smaller text
- Shows real app names and icons, and site names instead of addresses where known
- Filter to exposed connections only
- Reads handshakes only: decrypts nothing, blocks nothing, uploads nothing
- Starts without administrator rights; asks only when you click Start watching
- No driver and no Windows service installed
- Demo mode with sample data that needs no elevation
- Optional certificate probe, which you can switch off
- Pro: history between sessions
- Pro: alerts when an app makes an exposed connection
- Pro: export a report as CSV or HTML
- Pro: certificate details and running in the tray
- Pro unlocked by a licence key checked offline on your PC
- No accounts, no ads, no telemetry
- Light and dark themes, keyboard and screen reader friendly

## Search terms

- quantum safe
- post-quantum
- encryption checker
- TLS monitor
- network handshake
- RSA exposure
- crypto audit

## Category and subcategory

Utilities & tools. [TO DECIDE: subcategory - pick the closest security or networking subcategory Partner Center offers at submission time; the list was not checked from here.]

## Privacy

Stored on your PC, in `%LOCALAPPDATA%\CipherWatch`: your settings, your licence key if you enter one, and (Pro) the history of findings. A finding is the app name, the server name and address, the protocol, the key exchange and the verdict. Nothing is stored in the free live view beyond the current session. Packet contents are not stored; only handshake facts are read.

Network calls the app makes itself: (1) an update check about once a day against GitHub Releases, which carries no information about you; (2) an optional certificate probe, a second connection to a server your PC has already contacted, to read that server's public certificate type. The probe can be switched off. [TO DECIDE: is the probe on or off by default]

The licence key is verified offline on your PC. No accounts, no telemetry, no analytics, no ads. Nothing captured is uploaded. Full policy: [TO DECIDE: privacy policy URL, e.g. the hosted PRIVACY.md].

## Screenshots

Scenes in `store/shots.json` (the UI pass implements them; the accent colour there is a placeholder).

1. `1-overview` - "See which apps are exposed": One sentence and a three-part bar first, then every app on your PC with a plain verdict.
2. `2-app-detail` - "Plain reasons for every verdict": Open an app to see each connection, why it got its verdict and what you can do about it.
3. `3-endpoints` - "Check every site an app uses": Switch to endpoints and filter to exposed only to see exactly where older encryption is still in use.
4. `4-history` - "Pro: history, alerts and reports": Pro keeps history between sessions, flags new exposed connections and exports a report.
