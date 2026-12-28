# Lab guide

Windows setup, the drill step by step, and exercises.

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

Explore the seven Wazuh rules, the negative control with five different file IDs, and instructions for continuous monitoring in a lab VM in the [home SOC guide](../soc/README.md). For a separate real antivirus exercise, enable the optional local ClamAV daemon.

## What the drill measures

The browser pauses the worker, sends two small text uploads and tries each direct URL five times. It resumes the worker, waits for both decisions and repeats those ten GETs. Each request is expected to receive HTTP 423 Locked. A timeout, redirect or unknown ID fails the check.

| Sample | Expected scan result | Reason |
| --- | --- | --- |
| flagged-demo.txt | Blocked | Its exact SHA-256 fingerprint is on the training blocklist. |
| artwork.txt | No match | No stored fingerprint matches. This says nothing about unknown threats. |

Download the JSON before leaving the page. Compare the file IDs, digests, histories and individual responses between phases. The export contains only the two drill records and their measurements. It is a browser-generated record, editable like any other JSON file. The drill only shows refusals. To see the other side, [turn on ClamAV](clamav.md), upload a clean file and release it with the reviewer code.

## Write a detection rule of your own

1. Create a new, harmless text file in Notepad. Upload it and copy its 64-character SHA-256 from **File inspector**.
2. Stop the server. Add that digest as a second quoted entry inside the array in [src/blocked-hashes.mjs](../src/blocked-hashes.mjs), keeping the original entry. Restart.
3. Rename the file without editing it. Upload this copy. Its new ID should have the same fingerprint and a **Blocked** verdict. The earlier result stays in history.
4. Change one letter, save and upload again. Compare the new digest and verdict. Explain why enforcing a filename rule would give different results.

## Test an actual scanner outage

Use [ClamAV setup and outage test](clamav.md) for a real antivirus engine. In this mode the gateway sends only the file bytes over loopback. Stop the daemon while the gateway stays up, submit a new sample and inspect the error. Restart the daemon and retry. Check the attempt count, digest and direct URL. No scanner fallback occurs on a failed request.
