# Try a real antivirus scanner

Use this optional mode on a trusted PC with Docker Desktop running Linux containers, Node.js 24 and about 4 GiB of RAM available for ClamAV. Stick to the bundled sample files. For the ordinary hash drill, Docker can stay off.

## Start from Windows PowerShell

Stop the gateway with Ctrl+C. Open PowerShell in the extracted project folder. Run the first command and allow a few minutes for Docker to download the image and load signatures.

```powershell
docker compose up -d --wait clamav
```

Once the container reports healthy, start the gateway in the same PowerShell window.

```powershell
$env:GATEWAY_SCANNER = "clamav"
node src/start.mjs
```

On macOS or Linux, use the same Docker command, then run `GATEWAY_SCANNER=clamav node src/start.mjs`.

Open [the local gateway](http://127.0.0.1:3100) and confirm the engine is ClamAV. Upload a fresh copy of `examples/sample-artwork.txt`. Look for a completed scan, then test its download. A clean scan means the daemon reported no detection with its current settings and signatures. The direct download should still return HTTP 423. To release the file, enter the reviewer code under **Release** in the file inspector.

## Make the scanner fail

1. In a second PowerShell window in the project folder, run `docker compose stop clamav`. Leave the Node server running.
2. Upload another sample. Confirm the scan shows an error and its direct download returns HTTP 423.
3. Run `docker compose up -d --wait clamav`. If startup fails, check `docker compose logs --tail 40 clamav` for signature download or memory issues.
4. Retry the failed scan in the browser. Compare the SHA-256, attempt count and event timestamps before and after recovery. The same bytes should get a fresh verdict.

To finish, press Ctrl+C in the gateway window and run `docker compose down`. The named volume retains downloaded signatures for your next session. Close that PowerShell window or run `Remove-Item Env:GATEWAY_SCANNER` to return to the default mode on the next launch.

## What the adapter verifies

`src/clamd.mjs` sends the bytes to the loopback port using [ClamAV's INSTREAM protocol](https://docs.clamav.net/manual/Usage/ClamdProtocol.html). The container receives no gateway storage mount. The client accepts one complete reply, caps the reply size at 1 KiB and imposes a 30-second deadline. Unexpected responses are errors. The protocol has no authentication or encryption, so keep the port on 127.0.0.1 and trust the other processes on the host. [ClamAV's container guide](https://docs.clamav.net/manual/Installing/Docker.html) covers signature storage and memory requirements.

## How to reproduce the integration test

On Linux with Docker and Node.js 24, run `bash scripts/test-clamd.sh`. The script starts an isolated instance of the real daemon with a single [SHA-256 signature](https://docs.clamav.net/manual/Signatures/HashSignatures.html) for 256 random bytes. It checks that the exact sample triggers a detection and a one-byte change does not. No malicious files are used. The script removes its test container and temporary files afterward. This checks the transport and verdict handling, without measuring detection quality on real threats.
