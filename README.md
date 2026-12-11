# File Quarantine Gateway

[![Checks](https://github.com/Nabeelfarooqi/relayglass/actions/workflows/check.yml/badge.svg)](https://github.com/Nabeelfarooqi/relayglass/actions/workflows/check.yml)

A claims portal receives a document. The scanner goes offline, but a reviewer already has the link. Can the reviewer still retrieve the document?

This local security project accepts real uploads, checks file fingerprints, records scan attempts and tests the download endpoint during an interruption. It also supports a local ClamAV daemon. **Version 0.2 keeps every file locked**, including files with a clean scanner result. Reviewer sign-in and controlled release are the next milestone.

[Read the measured incident report](soc/incident-001.md) · [Inspect the Wazuh rules](soc/gateway_rules.xml) · [Build the home SOC](soc/README.md)

![Two quarantined samples, 20 denied requests and the blocked fingerprint in the file inspector](docs/gateway-preview.png)

## Start on Windows

1. With [Node.js 24 or later](https://nodejs.org/en/download) installed, use **Code → Download ZIP** and **Extract All**. Keep an existing working copy separate so you preserve your edits.
2. Open the extracted project folder and double-click **Start-Gateway.cmd**. Leave the console open. If the browser does not open automatically, visit [127.0.0.1:3100](http://127.0.0.1:3100).
3. Click **Run drill**, then **Download evidence** and **Save timeline**. Use only harmless, fictional samples. Press **Ctrl+C** in the console to stop.

The default drill needs no Docker, API keys or npm packages. On macOS, Linux or Windows, you can also open a terminal in the project folder and run `node src/start.mjs`.

## Investigate with Wazuh

With Docker Desktop running Linux containers, double-click **Replay-Wazuh.cmd** after the drill. The manager tests your actual local gateway events against [five Wazuh rules](soc/gateway_rules.xml). Find the alert for five locked requests against a single file in 60 seconds, compare the file ID with your Markdown timeline and explain why this burst happened. [The home SOC guide](soc/README.md) covers replay, a negative control, a rule you can tune, response decisions and optional continuous monitoring in a lab VM.

## What the drill measures

The browser pauses the worker, sends two small text uploads and tries each direct URL five times. It resumes the worker, waits for both decisions and repeats those ten GETs. Each request is expected to receive HTTP 423 Locked. A timeout, redirect or unknown ID fails the check.

| Sample | Expected scan result | Reason |
| --- | --- | --- |
| flagged-demo.txt | Blocked | Its exact SHA-256 fingerprint is on the training blocklist. |
| artwork.txt | No match | No stored fingerprint matches. This says nothing about unknown threats. |

Download the JSON before leaving the page. Compare the file IDs, digests, histories and individual responses between phases. The export contains only the two drill records and their measurements. It is a browser-generated record, editable like any other JSON file. A successful run demonstrates denial in this build. Proving that access works **only** for the right reviewer requires a successful authorized download as a positive control in a future build.

## Write a detection rule of your own

1. Create a new, harmless text file in Notepad. Upload it and copy its 64-character SHA-256 from **File inspector**.
2. Stop the server. Add that digest as a second quoted entry inside the array in [src/blocked-hashes.mjs](src/blocked-hashes.mjs), keeping the original entry. Restart.
3. Rename the file without editing it. Upload this copy. Its new ID should have the same fingerprint and a **Blocked** verdict. The earlier result stays in history.
4. Change one letter, save and upload again. Compare the new digest and verdict. Explain why enforcing a filename rule would give different results.

## Test an actual scanner outage

Use [ClamAV setup and outage test](docs/clamav.md) for a real antivirus engine. In this mode the gateway sends only the file bytes over loopback. Stop the daemon while the gateway stays up, submit a new sample and inspect the error. Restart the daemon and retry. Check the attempt count, digest and direct URL. No scanner fallback occurs on a failed request.

## Design and threat model

- **Intake.** [src/server.mjs](src/server.mjs) streams up to 5 MiB per file, hashing the bytes as they arrive. The display name never selects a path. A random ID and a directory rename publish the payload and metadata together outside the website, following [OWASP file upload guidance](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html).
- **Worker.** [src/worker.mjs](src/worker.mjs) processes one job at a time. Pausing aborts the active attempt and requeues the file. An old attempt cannot commit a late result. The worker checks the recorded digest before and after scanning. Changed bytes produce an error. State updates replace the metadata file atomically.
- **Recovery.** A restart resumes queued and interrupted work. Pause lasts until resume or restart. Completed verdicts retain their original engine. Switching engines during pending work records an error for review. New uploads use the selected engine. Older v0.1 records receive their first digest at migration, which cannot establish what happened earlier.
- **Access.** A scan result describes the bytes at scan time. Download authorization is separate. Known IDs return 423 on GET and HEAD. Unknown IDs return 404. The browser only displays the decision. The server enforces it.
- **Limits.** This single-process lab listens on loopback and trusts the local OS user, filesystem and scanner. Anyone with local access may be able to read storage or control the app. There is no authentication, encryption at rest, total disk quota, automatic deletion or immutable audit log. Each upload persists under `~/.file-quarantine-gateway/storage` with up to 50 recent history entries. Keep the project separate from production sites and real customer or patient information.

## Verification

Run `npm test` (or `node --test "test/*.test.mjs"` in PowerShell). Tests use temporary storage and local HTTP listeners. They exercise upload bounds, cancellation, concurrency, recovery, same-size file replacement, malformed scanner replies and late results from an interrupted scan. A separate test holds a scan open during 20 concurrent GET and HEAD requests.

[CI](.github/workflows/check.yml) runs the suite on Windows, macOS and Linux. It also checks the Windows launcher, the browser drill in Chrome, and a real ClamAV daemon using a temporary signature for random harmless bytes. Two isolated Wazuh tests cover the browser events and synthetic controls. The custom signature checks the integration. It cannot measure real-world antivirus accuracy.

## Next build

| Session | Contribution | Evidence |
| --- | --- | --- |
| 15 minutes | Run the drill and add your own fingerprint. | Keep the JSON and compare the renamed and edited samples. |
| 30–45 minutes | Write `src/release-policy.mjs` and export `mayRelease({ scanStatus, reviewerAuthorized })`. | Run `npm run test:policy`. It intentionally needs your implementation. |
| 1 hour | Run ClamAV, stop it and recover. | Record the same file ID and SHA-256 across two attempts. |
| Next milestone | Add trusted reviewer identity, bind approval to the current bytes and enforce the policy in the download route. | Show that one authorized reviewer can retrieve the approved bytes while another is denied the same URL. |

The policy exercise accepts only a **clean** scan paired with the Boolean **true** for reviewer authorization. Deny other combinations, including a hash miss, an unavailable scanner or a string that looks like a Boolean. The exercise is separate from live downloads. Keep the route locked until the server can authenticate the reviewer and validate the actual bytes it is about to send.
