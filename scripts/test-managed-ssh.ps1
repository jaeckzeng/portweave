param([string]$Exe,[string]$Reference,[string]$Identity)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') {
    throw 'Requires GitHub-hosted runner'
}
function Invoke-SSHControl([string[]]$Words) {
    $result = & $Exe ssh @Words
    if ($LASTEXITCODE) { throw "SSH management command failed ($($Words[0]))" }
    return $result
}
$work = Join-Path $env:RUNNER_TEMP ([guid]::NewGuid().ToString('N'))
New-Item -Type Directory $work | Out-Null
Set-Content "$work/identity.pub" $Identity -Encoding ascii
$peer = Start-Process python -ArgumentList @('-u',"`"$PSScriptRoot/ssh-tunnel-fixture.py`"","`"$work`"",'service') -NoNewWindow -PassThru
try {
    foreach ($i in 1..100) {
        if (Test-Path "$work/ready") { break }
        Start-Sleep -Milliseconds 100
    }
    $serverPort = [int](Get-Content "$work/ready")
    $fields = (Get-Content "$work/hosts").Split(' ')
    $temp = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
    $temp.Start()
    $entry = $temp.LocalEndpoint.Port
    $temp.Stop()
    Invoke-SSHControl @('client','system')
    Invoke-SSHControl @('profile','demo','127.0.0.1',"$serverPort",'fixture',$Reference,$fields[1],$fields[2])
    Invoke-SSHControl @('add','probe','demo','L',"127.0.0.1:$entry",'127.0.0.1:19876')
    Invoke-SSHControl @('start','probe')
    $lastPid = 0
    foreach ($pass in 1..3) {
        if ($pass -eq 3) {
            Invoke-SSHControl @('client','bundled')
            Restart-Service PortWeave
        }
        $source = if ($pass -eq 3) {'bundled'} else {'system'}
        $ready = $false
        foreach ($i in 1..60) {
            $lines = Invoke-SSHControl @('list')
            $line = $lines -match '^probe '
            if ($line -and $line[0] -match "client=$source pid=(\d+) signed=true listener_ready=true" -and [int]$Matches[1] -ne $lastPid) {
                $lastPid = [int]$Matches[1]
                $ready = $true
                break
            }
            Start-Sleep -Milliseconds 250
        }
        if (!$ready) { throw "Listener unavailable $lines" }
        $client = [Net.Sockets.TcpClient]::new('127.0.0.1',$entry)
        try {
            $client.ReceiveTimeout = 5000
            $client.GetStream().WriteByte(65)
            if ($client.GetStream().ReadByte() -ne 66) { throw 'Tunnel payload mismatch' }
        } finally { $client.Dispose() }
        Write-Output "SCM managed tunnel $source payload verified, pass $pass"
    }
    Invoke-SSHControl @('stop','probe')
    if (Get-Process -Id $lastPid -ErrorAction SilentlyContinue) { throw 'SSH process still running' }
    Invoke-SSHControl @('remove','probe')
} finally {
    if (!$peer.HasExited) { $peer.Kill() }
}
