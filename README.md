# Relayglass

A file quarantine and detection console for a home security operations lab.

[![Checks](https://github.com/Nabeelfarooqi/relayglass/actions/workflows/check.yml/badge.svg)](https://github.com/Nabeelfarooqi/relayglass/actions/workflows/check.yml)

A claims portal receives a document. The scanner goes offline, but a reviewer already has the link. Can the reviewer still retrieve the document?

Relayglass lets you follow an attachment from upload through scanning, download attempts, and Wazuh alerts. The browser gathers evidence, a Node.js worker scans the uploaded bytes, and a Wazuh manager in Docker evaluates the recorded events. Every upload stays in quarantine in this version. Reviewer sign-in and controlled release are the next milestone.

[Read the measured incident report](soc/incident-001.md) · [Inspect the Wazuh rules](soc/gateway_rules.xml) · [Build the home SOC](soc/README.md)

![Two quarantined samples, 20 denied requests and the blocked fingerprint in the file inspector](docs/gateway-preview.png)

[View the console on a phone](docs/gateway-mobile.png)

## Start on Windows

If you already have the repo, open PowerShell in that folder and run these two lines.

```powershell
git pull --ff-only
if ($LASTEXITCODE -eq 0) { .\Start-Gateway.cmd }
```

For a first installation, open Windows PowerShell with Git and Node.js 24 or later installed. These commands put the repo in a folder called `relayglass` under your user folder. If Git asks, sign in with the GitHub account that owns the repo.

```powershell
$lab = Join-Path $env:USERPROFILE 'relayglass'
if (Test-Path -LiteralPath "$lab\.git") {
    git -C $lab pull --ff-only
} else {
    git clone https://github.com/Nabeelfarooqi/relayglass.git $lab
}
if ($LASTEXITCODE -eq 0) { & "$lab\Start-Gateway.cmd" }
```

Leave the window open. At [the local console](http://127.0.0.1:3100), choose **Run drill**. Open the operator guide for a briefing based on the current queue, download checks and latest replay. If the browser provides a local English voice, **Read briefing aloud** reads it on demand. **Download evidence** saves the request measurements. **Save timeline** writes the events in time order.

After the drill, open **Wazuh** in the console and select **Run Wazuh replay**. Docker Desktop must be running in Linux container mode. The first run downloads the official manager image. When replay finishes, select a file under **Wazuh findings** and inspect its rule decisions. The timestamp and file IDs identify which drill produced the report.

You can also start the same replay by opening a second PowerShell window in the repo folder. Leave the gateway window open.

```powershell
node .\soc\replay.mjs
```

Press **Ctrl+C** in the gateway window to stop the server.

If you previously ran Claims Access Monitor or Network Defense Lab on this Windows PC, run `node .\scripts\clean-old-labs.mjs` from the repo folder with Docker Desktop running. It cleans up Docker resources identified by those labs' project labels or image tags. It preserves named volumes (including the old claims database), Relayglass evidence, and shared build cache.

## How the investigation works

| What you do | What the system does | What to look for |
| --- | --- | --- |
| Run the drill | The browser pauses the worker and sends two harmless uploads to the local gateway. | Each file receives a unique ID. Both start in quarantine. |
| Watch the two sets of checks | The browser requests both files before and after the worker resumes. | Five requests per file in each phase produce twenty measurements. HTTP 423 means the server refused a download. |
| Open the file inspector | The scanner hashes the stored bytes and compares the digest with the training blocklist. | Only the training sample matches. The other sample receives a “No match” verdict. |
| Replay the events | Wazuh reads the actual gateway records and applies the XML rules. | Rule 110501 is a signature match. Rule 110504 flags five denials for one file in a minute. Both files can trigger the second rule. |
| Save a timeline | The browser joins its response codes with the gateway history by file ID. | Record whose drill caused the burst and which evidence supports that conclusion. |

Explore the five Wazuh rules, the negative control with five different file IDs, and instructions for continuous monitoring in a lab VM in the [home SOC guide](soc/README.md). For a separate real antivirus exercise, enable the optional local ClamAV daemon.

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
