# Cipher Watch - Store listing

Text for Partner Center. The same text, in the format the factory tooling
reads, is in `store/listings/en-us.json`; keep the two in step.

## Product name

Cipher Watch

(Working name. The owner must reserve it in Partner Center; alternatives are in
`store/SUBMISSION_CHECKLIST.md`, section F.)

## Short description

Your encrypted traffic can be recorded today and read later. See which apps on your PC are letting that happen.

(111 characters)

## Description

Your encrypted traffic can be recorded today and read later. Cipher Watch shows which apps on your PC are letting that happen.

The key exchange most apps still use is expected to fall to quantum computers, and the biggest internet companies have set 2029 as their deadline to replace it. The US government's deadline for its own high-value systems is the end of 2030. Anyone who records encrypted traffic now could read it once quantum computers arrive. Nobody has broken this encryption yet; the point is that what you send this year has to stay private for longer than that. Cipher Watch shows, app by app, what on your PC is already quantum safe and what can still be harvested.

Cipher Watch passively reads the handshakes of your PC's own network connections (TLS, QUIC and SSH) and gives each app, and each site or server it talks to, one of three plain verdicts:

Quantum safe: the connection used a hybrid post-quantum key exchange, so traffic recorded today should stay private after quantum computers arrive.
Harvestable: safe from today's computers, but anyone recording it now could read it once quantum computers arrive.
Exposed: the encryption is weak already, or gives up everything recorded the moment RSA falls.

The answer comes first: how many of your apps are sending traffic that could be read later, and what share of your connections can be harvested today. Open any app to see each connection, the reason for its verdict in plain English, and who held back quantum-safe encryption: the app didn't ask for it, or the server said no. Each app then says what you can do: update it, switch on the Windows setting that is off by default (Cipher Watch shows the exact command), or ask the service when it will switch quantum-safe encryption on.

Does Cipher Watch protect me? No, and be wary of anything that says it can. It shows which apps and services are behind, tells you what you can do about each, and (Pro) alerts you when an app makes a new exposed connection. It decrypts nothing, blocks nothing, changes no settings and uploads nothing. It reports; it does not protect. It is not antivirus, a firewall or a VPN.

It starts without administrator rights. Windows requires them for packet capture, so the app asks for permission only when you click Start watching. It installs no driver and no Windows service. There is a demo mode with sample data that needs no elevation.

Free: the live view of current connections, per app and per site, with verdicts, reasons and what you can do.
Pro: history between sessions, alerts when an app makes an exposed connection, exportable reports (HTML and CSV), a readiness report with a score mapped to the 2029 and 2030 deadlines and a JSON inventory, certificate details and running in the tray. Asked for a cryptography inventory? Pro exports one. Pro is an optional upgrade, bought through a secure third-party checkout in your browser and unlocked with a licence key. Everything else is free.

No accounts, no telemetry, no ads. Findings stay on your PC. The app makes two kinds of network request of its own: a daily update check, and an optional certificate probe, which opens a second connection to a server your PC has already contacted to read its public certificate type. The probe can be switched off.

(3278 characters)

## What's new in 0.1.5

Version 0.1.5: "Fine today" is now "Harvestable", shown in orange: anyone recording that traffic now could read it once quantum computers arrive. The headline counts every app sending traffic that could be read later. Each connection shows whether the app or the server held back quantum-safe encryption, with what you can do, including the Windows setting that is off by default. Pro adds a readiness report and score mapped to the 2029 and 2030 deadlines, with a JSON inventory. New: a Feedback link in the footer to send us a note, and, after you have used it for a while, one quiet line asking for a Store review.

## Product features

- Live view of your PC's TLS, QUIC and SSH connections, per application and per site or server
- Three plain verdicts: quantum safe, harvestable, exposed
- The answer first: how many apps send traffic that could be read later
- Shows who held back quantum-safe encryption: the app didn't ask, or the server said no
- What you can do for each app, including the Windows setting that is off by default
- Every verdict comes with a plain-English reason, and technical detail in smaller text
- Shows real app names and icons, and site names instead of addresses where known
- Filter to exposed connections only
- Reads handshakes only: decrypts nothing, blocks nothing, uploads nothing
- Starts without administrator rights; asks only when you click Start watching
- No driver and no Windows service installed
- Demo mode with sample data that needs no elevation
- Optional certificate probe, which you can switch off
- Pro: history between sessions and alerts when an app makes an exposed connection
- Pro: export a report as CSV or HTML
- Pro: a readiness report and score mapped to the 2029 and 2030 deadlines, with a JSON inventory
- Pro: certificate details and running in the tray
- Pro unlocked by a licence key checked offline on your PC
- No accounts, no ads, no telemetry
- Light and dark themes, 14 languages, keyboard and screen reader friendly

## Search terms

- quantum safe
- post-quantum
- harvest now decrypt later
- encryption checker
- TLS monitor
- crypto inventory
- crypto audit

## Category and subcategory

Security, subcategory Personal Security (set in Partner Center on 2026-11-30).

## Privacy

Stored on your PC, in `%LOCALAPPDATA%\CipherWatch`: your settings, your licence key if you enter one, and (Pro) the history of findings. A finding is the app name, the server name and address, the protocol, the key exchange and the verdict. Nothing is stored in the free live view beyond the current session. Packet contents are not stored; only handshake facts are read.

Network calls the app makes itself: (1) an update check about once a day against the publisher's download server (dl.highbough.org), which carries no information about you; (2) an optional certificate probe, a second connection to a server your PC has already contacted, to read that server's public certificate type. The probe is on by default and can be switched off.

The licence key is verified offline on your PC. No accounts, no telemetry, no analytics, no ads. Nothing captured is uploaded. Full policy: https://cipherwatch.highbough.org/privacy

## Screenshots

Scenes in `store/shots.json`.

1. `1-overview` - "See which apps can be read later": The answer first: how many apps send traffic that could be read later, then every app with a plain verdict.
2. `2-app-detail` - "See who held it back": Open an app to see each connection, why it got its verdict, whether the app or the server held back quantum-safe encryption, and what you can do.
3. `3-endpoints` - "Check every site an app uses": Switch to sites and servers and filter to exposed only to see exactly where older encryption is still in use.
4. `4-history` - "Pro: history, alerts and reports": Pro keeps history between sessions, flags new exposed connections and exports a report and a readiness score.

Wording rules (market review, December 2026): no company names, no "your PC is exposed" as a blanket claim, keep "It reports; it does not protect", never say the app protects, decrypts or fixes anything.
