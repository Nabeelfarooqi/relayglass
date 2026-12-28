# Home SOC lab for a file upload service

A security operations center (SOC) needs to know when a sensitive attachment has drawn repeated access attempts. A security information and event management system (SIEM) lets the analyst group records and investigate them. Here the gateway makes the access decision. Wazuh observes those decisions. A 423 is a refusal, even when an alert has high priority.

## First investigation on Windows

1. Start the gateway with [Start-Gateway.cmd](../Start-Gateway.cmd). Click **Run drill** in the browser. Save **Download evidence** and **Save timeline**. The first gives you raw JSON and the second gives you a Markdown report.
2. With Docker Desktop running Linux containers, open **Wazuh** in the gateway and choose **Run Wazuh replay**. To run the same check from Windows Explorer, double-click [Replay-Wazuh.cmd](../Replay-Wazuh.cmd). The cross-platform command is `node soc/replay.mjs` with Node.js 24+. The first launch downloads the Wazuh manager image. The disposable container then runs with networking disabled and no published ports.
3. In the console, open **Wazuh findings**. Check the replay time, choose a file and match the ID beside rule **110504** to the timeline. Compare against **110501**. The same burst can happen for a file that has no fingerprint match. Why should an analyst investigate both?
4. Finish the analyst follow-up in the Markdown report. Record the UTC time, the ID, the number of refusals, the rule that fired, what you can prove and what you still need. Keep the samples quarantined.

The replay uses the latest two-upload pause cycle in the local gateway log. It checks the observed span is under 60 seconds and replays the relevant events through [wazuh-logtest](https://documentation.wazuh.com/current/user-manual/ruleset/testing.html) in one session. It runs at replay speed. It does not test live collection, the 60-second boundary or dashboard indexing. Run a fresh drill if the latest cycle was incomplete. The report uses the original times. The manager writes its latest completed decisions to `~/.file-quarantine-gateway/wazuh-report.json`. The browser reads that report and groups decisions by file. The PowerShell window also prints the event table.

## Read the rules

| Wazuh rule | Level | Event | Analyst question |
| --- | --- | --- | --- |
| 110500 | 3 | Base JSON gateway event | Did uploads and worker state changes arrive? |
| 110501 | 7 | Blocklist or antivirus match | Which engine matched, and was the sample expected? |
| 110502 | 5 | Scanner error | Did service availability or file integrity change? |
| 110503 | 3 | Gateway refused a known file with HTTP 423 | Which file was requested? |
| 110504 | 9 | Five denials of the same ID in 60 seconds | Did the test operator cause the burst, or is another source involved? |
| 110505 | 5 | A reviewer released a clean file | Was this release expected? |
| 110506 | 8 | Someone used a wrong reviewer code | Was it a typo, or is someone guessing? |

[The XML](gateway_rules.xml) uses a dynamic field named `qg_file_id`. The correlation must stay tied to that ID. In [the fixtures](fixtures.jsonl), the first four denials of one file should stay at level 3, and the fifth should escalate. The verification script adds a negative control with five different IDs. Run `node soc/replay.mjs --verify` to test the rule IDs and levels. The test uses only generated records.

**Your rule change.** In a separate working copy, choose a different threshold and predict how many denials will precede the first alert. Change only the frequency of 110504, then replay the same drill. Write down whether the alert moved as predicted. The verification command intentionally checks the original threshold. Restore that baseline after the comparison, or add tests for your new policy. A useful next test is one file with four denials and a second file with one.

## Add continuous monitoring in a lab VM

Use this phase when you want a running dashboard. It is separate from the local replay. Use a private lab network with a dedicated test Windows endpoint or VM. Review agent collection settings before enrollment because default endpoint telemetry can include activity beyond this application. Keep personal data, customer files and real medical records out of the lab.

1. Use the [official Wazuh VM](https://documentation.wazuh.com/current/deployment-options/virtual-machine/virtual-machine.html) or [single-host quickstart](https://documentation.wazuh.com/current/quickstart.html). For a small all-in-one installation the quickstart recommends 4 vCPUs, 8 GiB RAM and 50 GB storage. Restrict access to your lab and change any default credentials.
2. Use the dashboard to deploy a [Windows agent](https://documentation.wazuh.com/current/installation-guide/wazuh-agent/wazuh-agent-package-windows.html) to the test machine and confirm it is connected. Launch the gateway there once so it creates its log.
3. On the Wazuh manager, copy the XML into a new file under `/var/ossec/etc/rules/`. Confirm IDs 110500–110506 are free first. Keep existing rules intact. Validate and restart the lab manager as described in [custom rules](https://documentation.wazuh.com/current/user-manual/ruleset/rules/custom.html).

```bash
sudo /var/ossec/bin/wazuh-analysisd -t && sudo systemctl restart wazuh-manager
```

4. On the Windows endpoint, back up the agent configuration at `C:\Program Files (x86)\ossec-agent\ossec.conf`. Copy the exact **Wazuh event log** path printed by the launcher. In the existing `<ossec_config>` element add the following block with that path. Avoid using a profile variable that might resolve as the service account.

```xml
<localfile>
  <location>C:\Users\YOUR_LAB_USER\.file-quarantine-gateway\events.jsonl</location>
  <log_format>json</log_format>
</localfile>
```

5. Follow [Windows log collection](https://documentation.wazuh.com/current/user-manual/capabilities/log-data-collection/monitoring-log-files.html). In elevated PowerShell run `Restart-Service -Name wazuh`. Start a **new** drill. In the dashboard, filter for `rule.id:110504` and compare `data.qg_file_id` with the saved timeline. Check the endpoint, time range, agent status, input path and loaded rules if a match is missing. The [JSON decoder](https://documentation.wazuh.com/current/user-manual/ruleset/decoders/json-decoder.html) extracts fields from each line.
6. Verify time behavior live. Use a fresh upload and request its locked link four times. Wait more than 60 seconds and request once more. Check whether a burst alert appeared. Compare to five rapid denials on a second fresh ID. Preserve an alert and the negative test results.

## Decide what to do

The built-in drill deliberately produces a burst. The detector can be correct even when the activity is authorized. Check which operator initiated the exercise and compare the timestamps with the run. For an unexplained burst, keep access locked, preserve the records and request application identity and endpoint evidence. Everyone who releases files shares one reviewer code, so the log alone cannot identify a person. For a scan error, inspect worker health and integrity before retrying. Every successful download writes a `released` event (rule 110505). Treat one you did not expect as a separate incident.

The local log is JSON Lines. It omits filenames, contents, hashes and local paths. It still contains event and file IDs. It is editable, can grow without automatic rotation, and is not a tamper-proof audit trail. A failed write produces a console warning. Check for missing events before making claims about coverage.

## Portfolio evidence

Keep a short recording of the drill, one redacted Wazuh result, a before-and-after rule diff and your incident analysis. State whether you tested offline rule replay or live ingestion. Claim live SIEM monitoring only after confirming events in the running dashboard.
