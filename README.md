# Relayglass

A small file quarantine service for a home security lab. It holds every upload, scans it, refuses early downloads, and sends the evidence to Wazuh, a security monitoring tool.

[![Checks](https://github.com/Nabeelfarooqi/relayglass/actions/workflows/check.yml/badge.svg)](https://github.com/Nabeelfarooqi/relayglass/actions/workflows/check.yml)

![Two quarantined samples, 20 denied requests and the blocked fingerprint in the file inspector](docs/gateway-preview.png)

## The problem

A claims portal receives a document. The virus scanner goes offline, but a reviewer already has the link. Can they still download the file?

In Relayglass they can't. A file leaves only when all three of these are true:

1. ClamAV called it clean.
2. The request carries the reviewer code.
3. The stored bytes still match the ones that were scanned.

Anything else gets HTTP 423 Locked.

## Result

One drill pauses the scanner, uploads two harmless samples and requests their links 20 times. All 20 requests were refused. Wazuh raised the repeated-denial alert for both files and the blocklist alert only for the file that matched. The [incident report](soc/incident-001.md) has the timeline and what the evidence does not prove.

## How it works

```mermaid
flowchart LR
    up[Upload] --> q[(Quarantine)]
    q --> w[Scan worker]
    w <--> av[ClamAV]
    dl[Download request] --> gate{Clean, reviewer, same bytes?}
    q --> gate
    gate -->|yes| ok[File released]
    gate -->|no| no[423 Locked]
    gate --> log[Event log]
    w --> log
    log --> wz[Wazuh rules]
```

| File | Job |
| --- | --- |
| [src/server.mjs](src/server.mjs) | Uploads, downloads and the local API |
| [src/worker.mjs](src/worker.mjs) | Scans one file at a time and recovers after a crash |
| [src/release-policy.mjs](src/release-policy.mjs) | The release decision |
| [src/reviewer.mjs](src/reviewer.mjs) | Checks the reviewer code and limits guessing |
| [src/clamd.mjs](src/clamd.mjs) | Talks to the ClamAV daemon |
| [soc/gateway_rules.xml](soc/gateway_rules.xml) | Seven custom Wazuh rules |

The server uses only Node.js built-in modules, so there are no packages to install.

## Run it

You need Node.js 24 or later.

```bash
git clone https://github.com/Nabeelfarooqi/relayglass.git
cd relayglass
npm start
```

Open http://127.0.0.1:3100 and choose **Run drill**. On Windows you can double-click `Start-Gateway.cmd` instead.

The first start prints a reviewer code once. To replace it, stop the server, delete `~/.file-quarantine-gateway/reviewer` and start again.

By default, files are checked against a short training blocklist, which can block a file but never clear one. To release files, [turn on ClamAV](docs/clamav.md). Both ClamAV and the Wazuh replay need Docker.

More: [lab guide](docs/guide.md) · [Wazuh setup and rules](soc/README.md) · [phone view](docs/gateway-mobile.png)

## Design and threat model

- **Intake.** [src/server.mjs](src/server.mjs) streams up to 5 MiB per file, hashing the bytes as they arrive. The display name never selects a path. A random ID and a directory rename publish the payload and metadata together outside the website, following [OWASP file upload guidance](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html).
- **Worker.** [src/worker.mjs](src/worker.mjs) processes one job at a time. Pausing aborts the active attempt and requeues the file. An old attempt cannot commit a late result. The worker checks the recorded digest before and after scanning. Changed bytes produce an error. State updates replace the metadata file atomically.
- **Recovery.** A restart resumes queued and interrupted work. Pause lasts until resume or restart. Completed verdicts retain their original engine. Switching engines during pending work records an error for review. New uploads use the selected engine. Older v0.1 records receive their first digest at migration, which cannot establish what happened earlier.
- **Access.** A scan result alone never opens a file. The server also needs the reviewer code, and it hashes the stored bytes again before sending them. Everything else gets 423, and unknown IDs get 404. The browser only displays the decision.
- **Reviewer code.** It is random, shown once on first start, and saved only as a SHA-256 hash. Five wrong codes lock the check for 15 minutes. That also means someone with local access could lock the reviewer out on purpose.
- **Limits.** This single-process lab listens on loopback and trusts the local OS user, filesystem and scanner. Anyone with local access may be able to read storage or control the app. There is one shared reviewer code and no user accounts, encryption at rest, total disk quota, automatic deletion or immutable audit log. Each upload persists under `~/.file-quarantine-gateway/storage` with up to 50 recent history entries. Keep the project separate from production sites and real customer or patient information.

## Tests

Run `npm test` (or `node --test "test/*.test.mjs"` in PowerShell). Tests use temporary storage and local HTTP listeners. They exercise upload bounds, cancellation, concurrency, recovery, same-size file replacement, malformed scanner replies and late results from an interrupted scan. A separate test holds a scan open during 20 concurrent GET and HEAD requests. The release tests try a missing code, a wrong code, an infected file, a file swapped after its scan, and a request from another website.

[CI](.github/workflows/check.yml) runs the suite on Windows, macOS and Linux. It also checks the Windows launcher, the browser drill in Chrome, and a real ClamAV daemon using a temporary signature for random harmless bytes. Two isolated Wazuh tests cover the browser events and synthetic controls. The custom signature checks the integration. It cannot measure real-world antivirus accuracy.
