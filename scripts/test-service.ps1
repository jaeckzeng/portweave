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
    $key = 'HKLM:\SYSTEM\CurrentControlSet\Services\PortWeave'
    Start-Service iphlpsvc
    $target = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
    $target.Start()
    $port = $target.LocalEndpoint.Port
    $temp = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
    $temp.Start()
    $entry = $temp.LocalEndpoint.Port
    $temp.Stop()
    function Test-Startup([string]$expected) {
        Start-Service -Name PortWeave
        $result = & $exe status
        Write-Output $result
        if ($LASTEXITCODE -ne 0 -or $result -ne "PortWeave/1 service=running forwarding=$expected") {
            Get-ItemProperty $key | Select-Object Desired,Deployment | Out-Host
            netsh interface portproxy show all
            Get-NetTCPConnection -State Listen -LocalPort $entry -ErrorAction SilentlyContinue | Out-Host
            throw "Expected $expected"
        }
    }
    Set-ItemProperty $key Desired "$entry $port"
    foreach ($revision in 2,6) {
        Test-Startup installed
        if ((Get-ItemPropertyValue $key Deployment) -ne "$revision owned $entry $port") { throw 'Unexpected journal' }
        $client = [Net.Sockets.TcpClient]::new()
        $client.Connect('127.0.0.1',$entry)
        $client.GetStream().WriteByte(42)
        $server = $target.AcceptTcpClientAsync().WaitAsync([TimeSpan]::FromSeconds(5)).GetAwaiter().GetResult()
        $server.ReceiveTimeout = 5000
        if ($server.GetStream().ReadByte() -ne 42) { throw 'Payload mismatch' }
        $server.Dispose()
        $client.Dispose()
        Stop-Service PortWeave
    }
    $target.Stop()
    Set-ItemProperty $key Desired 'off'
    Test-Startup disabled
    Stop-Service PortWeave
    if ((Get-ItemPropertyValue $key Deployment) -ne '8 empty') { throw 'Removal not verified' }
    Set-ItemProperty $key Deployment "9 pending add $entry $port"
    Set-ItemProperty $key Desired "$entry $port"
    Test-Startup error-Uncertain
    Stop-Service PortWeave
    if ((Get-ItemPropertyValue $key Deployment) -ne "9 pending add $entry $port") { throw 'Uncertain journal changed' }
} finally {
    $svc.Refresh()
    if ($svc.Status -ne 'Stopped') { Stop-Service -InputObject $svc }
    Remove-Service -Name PortWeave
}
