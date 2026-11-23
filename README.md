# File Quarantine Gateway

A customer submits artwork and a reviewer gets a link. Should that link work while a security scan is pending? This standalone local starter implements the first boundary: accept an upload, keep its bytes private, and deny download even to someone who knows its exact URL.

## First run on Mac

Download the repository ZIP, extract it in Downloads and use Node.js 24:

```bash
cd "$HOME/Downloads/file-quarantine-gateway-main" && npm start
```

Open <http://127.0.0.1:3100>. Choose `examples/sample-artwork.txt` from this project folder. Click **Upload to quarantine**, then **Test download** in the review panel. The browser sends a real request for the displayed URL. Expect HTTP 423 (Locked). Opening that URL directly in another tab returns the same denial. Stop the local server with Control+C. To run the integration tests from the project folder:

```bash
npm test
```

## What's implemented

The Node server binds to the loopback interface. The intake endpoint accepts a file of up to 5 MiB. It writes the bytes into a private staging directory, records metadata, and publishes the completed file by renaming the directory. Browser assets are served from a small fixed list. Uploaded names are display labels; the server chooses random storage IDs. Files survive an application restart. Local storage is `~/.file-quarantine-gateway/storage`.

The current reviewer panel is a local demo without user accounts. Every accepted file stays quarantined. The direct download endpoint returns 423 for a known ID, including after a restart, and 404 for an unknown ID. The scanner, authentication and release workflow are future milestones. Use sample files for this local prototype.

| File | Role |
| --- | --- |
| `src/start.mjs` | Starts the server on localhost and chooses the private storage directory. |
| `src/server.mjs` | Receives uploads, enforces size and filename constraints, persists files and denies direct downloads. |
| `public/` | Browser intake, queue and direct download check. |
| `test/gateway.test.mjs` | Exercises the HTTP endpoints with temporary private storage and a real local listener. |
| `exercises/release-policy.test.mjs` | Accepts a learner-written policy when its decisions pass the cases below. |

## Your first implementation

Create `src/release-policy.mjs`. Export a function called `mayRelease` that accepts an object containing `scanStatus` and `reviewerAuthorized`, and returns a boolean. Use this decision table:

| Scanner verdict | Reviewer authorization | Release? |
| --- | --- | --- |
| clean | boolean true | Yes |
| clean | missing, false or any other value | No |
| pending, infected, error, missing or unfamiliar | any | No |

Run `npm run test:policy` while you work. Initially it prints the missing-file instruction. This is a stand-alone exercise. The live endpoint stays locked until later milestones have trusted sources for both the scan verdict and reviewer identity. Your first design note should explain what happens if the scanner stops before recording its verdict.

## Work timeline

| Suggested time | Build | Demonstrate |
| --- | --- | --- |
| First session | Run the gateway and write the release decision. | A direct link returns 423; the policy test passes for your implementation. |
| Week 1 | Integrate a scanner worker. Persist clean, infected and error outcomes against the exact file checked. | Compare a harmless file and a standard antivirus test file. Record the verdict and why the result belongs to that file. |
| Week 2 | Add reviewer authentication and enforce your release policy at download time. | An authorized reviewer downloads the clean file; another user with the same link gets a denial. |
| Week 3 | Stop the scanner during an upload, restart it, and repeatedly request the file throughout. Record status transitions and download results. | Publish your measured number of premature downloads, one failure you found and fixed, and a 45-second demo. |

The initial storage design follows OWASP's guidance to keep uploaded files outside the webroot. [OWASP File Upload Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html)
