# Only for disposable hosted Windows runners.
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') {
    throw 'Requires GitHub-hosted runner'
}
$exe = (Resolve-Path "$PSScriptRoot/../target/debug/portweave.exe").Path
$svc = New-Service -Name PortWeave -BinaryPathName ('"' + $exe + '" service') -StartupType Manual
try {
    foreach ($pass in 1..2) {
        Start-Service -InputObject $svc
        foreach ($query in 1..2) {
            Start-Sleep -Milliseconds 200
            $reply = & $exe status
            if ($LASTEXITCODE -ne 0 -or $reply -ne 'PortWeave/1 service=running forwarding=unavailable') {
                throw "Status check failed on pass $pass"
            }
            Write-Output $reply
        }
        Stop-Service -InputObject $svc
    }
} finally {
    $svc.Refresh()
    if ($svc.Status -ne 'Stopped') { Stop-Service -InputObject $svc }
    Remove-Service -Name PortWeave
}
