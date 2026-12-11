# Run in Windows CI. Only the launcher and its own child process are stopped.
$ErrorActionPreference = 'Stop'
$source = Split-Path -Parent $PSScriptRoot
$lab = Join-Path ([IO.Path]::GetTempPath()) ("Gateway test " + [guid]::NewGuid())
$launcher = $null
$originalProfile = $env:USERPROFILE

try {
    New-Item -ItemType Directory -Path $lab | Out-Null
    foreach ($item in 'Start-Gateway.cmd', 'src', 'public', 'examples') {
        Copy-Item -LiteralPath (Join-Path $source $item) -Destination $lab -Recurse
    }
    $env:USERPROFILE = $lab
    $launcher = Start-Process -FilePath $env:ComSpec -WorkingDirectory $lab -NoNewWindow -PassThru -ArgumentList '/d /c Start-Gateway.cmd --no-open'
    $env:USERPROFILE = $originalProfile
    $deadline = (Get-Date).AddSeconds(20)
    do {
        if ($launcher.HasExited) { throw "Launcher exited early with code $($launcher.ExitCode)." }
        try {
            $state = Invoke-RestMethod -Uri 'http://127.0.0.1:3100/api/files' -TimeoutSec 2 -UseBasicParsing
            break
        } catch {
            if ((Get-Date) -gt $deadline) { throw }
            Start-Sleep -Milliseconds 250
        }
    } while ($true)
    if ($state.worker.engine -ne 'sha256') { throw 'Unexpected gateway response.' }
    $listener = Get-NetTCPConnection -State Listen -LocalAddress 127.0.0.1 -LocalPort 3100
    $node = Get-CimInstance Win32_Process -Filter "ProcessId = $($listener.OwningProcess)"
    if ($node.ParentProcessId -ne $launcher.Id -or $node.CommandLine -match '--open') {
        throw 'The listener must belong to our launcher and run without opening a browser.'
    }
} finally {
    $env:USERPROFILE = $originalProfile
    if ($launcher -and !$launcher.HasExited) {
        taskkill.exe /PID $launcher.Id /T /F
        if (!$launcher.WaitForExit(5000)) { throw 'The launcher did not stop.' }
    }
    if (Test-Path -LiteralPath $lab) { Remove-Item -LiteralPath $lab -Recurse -Force }
}
if (Get-NetTCPConnection -State Listen -LocalAddress 127.0.0.1 -LocalPort 3100 -ErrorAction SilentlyContinue) {
    throw 'The gateway is still listening after the launcher was stopped.'
}
Write-Host 'Windows started and stopped the gateway from a folder with spaces.'
