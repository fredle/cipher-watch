# Cipher Watch privacy policy

Last updated: 1 December 2026

Cipher Watch is published by FBL Consulting Ltd ("I", "the publisher").
This policy is published at
https://cipherwatch.highbough.org/privacy and in the app's
Microsoft Store listing.

In short: Cipher Watch looks at your PC's own network connections and keeps
the results on your PC. It has no account and no telemetry, and it sends
nothing about your connections or findings. The app contacts only the
publisher's download server (dl.highbough.org) to check for updates and,
only if you press Send in the feedback box, the publisher's feedback server
(feedback.highbough.org). The Pro key check is offline; the licence server
is used only when you buy Pro in your browser (see "Buying Pro" below).

## Cipher Watch for Mac

Everything below about what is read, what is not done and your data applies to the Mac edition too, with these differences.

- **How it watches.** The Mac app installs a network filter (a macOS system extension) that you allow in System Settings. The filter sees the first bytes of each connection, passes every connection through unchanged, and hands the handshake facts to the app. It does not decrypt, block, slow or change any traffic.
- **Where results are kept.** In memory, and in your Mac's Application Support folder (`Cipher Watch`) for your settings and history. Nothing is sent to the publisher or anyone else.
- **Network calls the app makes itself.** One kind: an optional certificate probe, a second connection to a server your Mac has already contacted, to read that server's public certificate type. It is on by default and can be switched off in Settings. The Mac App Store edition makes no update check (the App Store provides updates) and has no licence key or purchase: all features are included.
- **No accounts, no analytics, no ads.** The app collects no data about you.
- **Removing it.** Use Remove filter in Settings, then drag the app to the Bin. Delete the `Cipher Watch` folder in Application Support to remove saved history.

## What the app reads

When you click **Start watching**, the app reads the opening handshake of the
network connections made by your PC. These are the first messages of TLS
(used by websites and many apps), QUIC and SSH, in which the two sides agree
how to set up encryption. From each handshake it takes only the facts needed
for a verdict:

- which application made the connection (found through Windows' own
  connection tables),
- the server's name and address and the port,
- the protocol and version, the key exchange and cipher suite chosen,
- the type and size of the server's identity key, when it can be seen.

It does not decrypt anything, does not keep the contents of packets, does not
read your files or passwords, does not block or change any connection, and
does not look inside VPN or other tunnels.

## What is stored, and where

Everything is stored on your PC in `%LOCALAPPDATA%\CipherWatch`:

- your settings (for example the update preference, and whether the
  certificate probe is on),
- your Pro licence key, if you enter one,
- with Pro, a history of findings: application name, server name and
  address, protocol, key exchange, verdict and when it was seen.

The free live view keeps its results in memory for the current session.
None of this is sent to the publisher or to anyone else.

## Network calls the app makes itself

There are exactly three kinds.

1. **Update check.** When "Automatically update" is on, about once a day the
   app asks the publisher's download server (dl.highbough.org, hosted on
   Cloudflare R2) whether a newer version exists, and downloads it if so. The
   request contains no information about you or your connections. The server
   and Cloudflare may log your IP address as with any web request; see
   Cloudflare's own privacy statement. You can turn this off in the app.
2. **Certificate probe (optional).** For some connections the server's
   certificate is encrypted and cannot be read passively. The probe opens a
   second connection from your PC to a server your PC has already contacted,
   and reads the server's public certificate type. To that server it looks
   like another connection from your IP address, naming the same site your PC
   already asked for. Nothing about you, your other connections or your
   findings is sent. Probes are cached and rate limited, and you can switch
   the probe off in the app. It is on by default.

3. **Feedback note (optional).** Only if you open "What would make this better?" in the footer and press Send, the app posts your note, the app version, the app name and the platform (Windows) to the publisher's feedback service (feedback.highbough.org). No name, email, connection or finding is sent, and nothing is sent unless you press Send.

The app makes no other network calls.

## Licence key

Pro is unlocked with a licence key you buy outside the Microsoft Store. The
app checks the key on your PC by verifying a digital signature. This check is
offline: it does not contact any server, and nothing is sent when you enter or
use a key.

## Buying Pro

"Buy Pro" opens a checkout run by Stripe in your browser. Stripe collects
your payment details, email address and name under its own privacy policy
(stripe.com/privacy); the publisher never sees your card details. When the
payment succeeds, Stripe tells the publisher's licence server
(cipherwatch.highbough.org), which makes your key and keeps a record of: your
email address, the name you gave at checkout, the Stripe checkout reference,
the key and when it was issued. Your name is also written inside the key, so
the app can show who it is licensed to. The record is kept so a lost key can
be sent again and for the publisher's accounting obligations, and is not
used for marketing or shared with anyone else. To have it deleted, contact
the publisher; records needed for tax purposes are kept as long as the law
requires.

## Administrator rights

Windows allows packet capture only with administrator rights. The app starts
without them and asks Windows for them only when you click Start watching.
It installs no driver and no Windows service.

While you are watching, the app adds one Windows Firewall rule named
"Cipher Watch (watching)": inbound, TCP only, for the Cipher Watch program
itself. Without it, Windows Firewall hides the replies to your PC's own
connections from the capture on networks set to Public. Cipher Watch never
listens for connections, so the rule opens no port to other computers. It is
removed when you stop watching or close the app.

## What is not done

No telemetry, no analytics, no advertising, no accounts, no tracking, no
selling or sharing of data, and no upload of anything the app sees.

## Deleting your data

- Clear history: "Clear history" under More options (Pro).
- Remove everything: uninstall the app, then delete the folder
  `%LOCALAPPDATA%\CipherWatch`.
- Removing the licence key: delete it in the app, or delete the folder above.

Nothing the app sees is sent to the publisher, so there is no copy of it to
delete. If you bought Pro, see "Buying Pro" for the purchase record and how to
have it deleted.

## Children

The app is not directed at children and collects no personal information
from anyone.

## Changes

If this policy changes, the new version will be published at the same
address with a new date at the top.

## Contact

Questions, support and deletion requests: support@highbough.org
