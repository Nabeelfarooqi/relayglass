# Case 001 — Repeated requests for two quarantined attachments

**Disposition**  Authorized exercise. The observed requests were denied. No sampled response delivered an attachment.

**Evidence**  [Automated run 48831711356](https://github.com/Nabeelfarooqi/relayglass/actions/runs/48831711356) on December 11, 2026, at [revision a032068](https://github.com/Nabeelfarooqi/relayglass/commit/a032068c60434331d20a7ff9d3cc3c253fe42051). The [Chrome and replay job](https://github.com/Nabeelfarooqi/relayglass/actions/runs/48831711356/job/150147578713) exercised the actual browser and gateway, then passed the 26 file-related records to Wazuh 4.14.11. The [independent controls](https://github.com/Nabeelfarooqi/relayglass/actions/runs/48831711356/job/150147578532) used synthetic records.

## What happened

A browser test paused the worker, submitted two harmless samples, and requested their direct URLs ten times. It then resumed the worker and issued another ten requests. All 20 returned 423 Locked. Two file IDs appeared in the repeated-denial alerts, but only one triggered a signature match.

| UTC | Observation | Interpretation |
| --- | --- | --- |
| 17:02:44.179–44.189 | The gateway accepted two uploads. | Both IDs existed before the denials. |
| 17:02:44.306–44.925 | Four requests per file returned 423. | Rule 110503 recorded individual denials. |
| 17:02:45.127–45.128 | Each ID reached five denials. | Wazuh rule 110504 matched both IDs in replay. |
| 17:02:45.132–45.137 | Scanning resumed. Only the second ID matched rule 110501. | The first burst happened before the scanner produced the fingerprint decisions. |
| 17:02:45.290–46.102 | Ten more requests were denied. Each ID reached another five denials. | Both IDs triggered 110504 again. |

| File | Gateway ID | Fingerprint decision | Denials | Rule 110504 matches |
| --- | --- | --- | ---: | ---: |
| artwork.txt | `a453f0ea-696c-4e4e-b1d0-6d6d39d01593` | No match | 10 | 2 |
| flagged-demo.txt | `f208d516-ef17-4374-9bd9-b1ce76e43622` | Training match | 10 | 2 |

## Why the alert was valid

The rule asks whether one file drew repeated denials. It correctly detected that behavior, including on the sample without a fingerprint match. A separate replay of one denial each for five distinct IDs produced zero burst alerts. The authorized test explains the activity. The alert alone does not establish malicious intent or identify a requester.

## Response

Keep both files in quarantine, retain the request results and compare the file IDs with the test operator's run. For an unexpected burst, request identity and endpoint records before attributing it to a person. Investigate any unexpected 2xx response separately and stop release testing until the returned bytes and authorization decision have been reviewed.

## Limits

Every download in this version is locked by design. A successful positive control requires a future authenticated release path. Wazuh ran the rule engine in a disposable container with compressed replay timing. This run did not verify continuous ingestion, a live SIEM dashboard, or the exact 60-second boundary. No customer data or malware was used.

[Reproduce this exercise](README.md) · [View the browser output](https://github.com/Nabeelfarooqi/relayglass/blob/ba40362ff814db64ae856ee13f5912ee6c3d962b/docs/gateway-preview.png)
