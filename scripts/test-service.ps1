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
        $probe = & $exe vault-check
        Write-Output $probe
        $expectedProbe = if ($pass -eq 1) { "vault initialized" } else { "vault reopened" }
        if ($LASTEXITCODE -ne 0 -or $probe -ne $expectedProbe) { throw "Vault probe failed" }
        if ($pass -eq 1) {
            $env:PW_CHECK_SESSION='1'
            $capture = cargo test --locked -p portweave --bin portweave encrypted_import -- --ignored --nocapture
            if ($LASTEXITCODE) { throw 'Encrypted key import failed' }
            $summary = @($capture -match '^credential [0-9a-f]{32} ed25519 SHA256:')
            $fingerprint = @($capture -match '^expected SHA256:')
            if ($summary.Count -ne 1 -or $fingerprint.Count -ne 1 -or ($summary[0].Split(' ')[3] -cne $fingerprint[0].Split(' ')[1])) {
                throw 'Incorrect imported fingerprint'
            }
            $identity = @($capture -match "^identity ssh-ed25519 ")[0].Substring(9)
            $reference = $summary[0].Split(' ')[1]
            $sessionId = @($capture -match '^session credential ')[0].Split(' ')[2]
            if ($sessionId -eq $reference -or !((& $exe ssh keys) -match "^credential $sessionId .*managed=false unlocked=true$")) {throw 'Session key unavailable'}
        } else {
            $restored = & $exe key-info $reference
            if ($LASTEXITCODE -ne 0 -or $restored -cne $summary[0]) { throw 'Credential missing after restart' }
            if (!((& $exe ssh keys) -match "^credential $sessionId .*managed=false unlocked=false$")) {throw 'Session key did not lock'}
            $null = & $exe key-info $sessionId 2>$null
            if (!$LASTEXITCODE){throw 'Session secret retained'}
            & $exe ssh key-remove $sessionId
            if ($LASTEXITCODE){throw 'Locked credential deletion failed'}
            Write-Output 'Encrypted credential recovered and fingerprint matched after service restart'
        }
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
    # A same-target mapping without an ownership record must remain external.
    Set-ItemProperty $key Deployment '10 empty'
    netsh interface portproxy add v4tov4 listenaddress=127.0.0.1 listenport=$entry connectaddress=127.0.0.1 connectport=$port
    if ($LASTEXITCODE) { throw 'Cannot create external fixture' }
    try {
        Test-Startup error-Conflict
        Stop-Service PortWeave
        $table = 'HKLM:\SYSTEM\CurrentControlSet\Services\PortProxy\v4tov4\tcp'
        if ((Get-ItemPropertyValue $table "127.0.0.1/$entry") -ne "127.0.0.1/$port") { throw 'External rule changed' }
        if ((Get-ItemPropertyValue $key Deployment) -ne '10 empty') { throw 'External rule adopted' }
    } finally {
        netsh interface portproxy delete v4tov4 listenaddress=127.0.0.1 listenport=$entry
        if ($LASTEXITCODE) { throw 'Cannot remove fixture' }
    }
    Remove-ItemProperty $key Desired
    Remove-ItemProperty $key Deployment
    function Invoke-Rule([string[]]$Words) {
        $result = & $exe @Words
        if ($LASTEXITCODE) { throw "Command failed $Words" }
        return $result
    }
    function Wait-Rule([int]$Port, [string]$Expected) {
        foreach ($i in 1..30) {
            $lines = Invoke-Rule @('list')
            if ($lines -match "^127\.0\.0\.1:$Port .*config_state=Match listener_ready=$Expected ") { return }
            Start-Sleep -Milliseconds 250
        }
        throw "Rule timeout $lines"
    }
    $second = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
    $second.Start()
    $other = $second.LocalEndpoint.Port
    $second.Stop()
    Start-Service PortWeave
    foreach ($p in $entry,$other) {
        Invoke-Rule @('set',"$p","127.0.0.1:$port")
        Wait-Rule $p 'true'
    }
    Restart-Service PortWeave
    Wait-Rule $entry 'true'
    Wait-Rule $other 'true'
    & "$PSScriptRoot/test-mcp.ps1" -Exe $exe -Entry $entry
    & $exe set "0.0.0.0:$entry" "127.0.0.1:$port" 2>$null
    if (!$LASTEXITCODE) { throw 'Wildcard overlapped loopback entry' }
    $inventory = @(Invoke-Rule @('interfaces'))
    if ($inventory[0] -notmatch '^interfaces wifi=false ') { throw 'Unexpected default Wi-Fi policy' }
    $loop = @($inventory -match ' type=loopback .*addresses=.*127\.0\.0\.1/')
    if ($loop.Count -ne 1) { throw 'Loopback inventory unavailable' }
    $guid = $loop[0].Split(' ')[0]
    Invoke-Rule @('associate',"$entry","127.0.0.1:$port","$guid,wired,192.0.2.0/24,same,-")
    Wait-Rule $entry 'false'
    if (!((Invoke-Rule @('list')) -match 'blocked=LocalNetworkMismatch')) { throw 'Incorrect CIDR reason' }
    Wait-Rule $other 'true'
    Restart-Service PortWeave
    Wait-Rule $entry 'false'
    Wait-Rule $other 'true'
    Invoke-Rule @('associate',"$entry","127.0.0.1:$port","$guid,wired,127.0.0.0/8,same,-")
    Wait-Rule $entry 'true'
    Write-Output 'Associated rule withdrew and recovered independently'
    if(!((Invoke-Rule @('list')) -match "^127[.]0[.]0[.]1:$entry .*probe=false target_reachability=not_checked")){throw 'Probing on by default'}
    $fixture=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
    $fixture.Start()
    try {
        Invoke-Rule @('set',"$entry","127.0.0.1:$($fixture.LocalEndpoint.Port)",'probe=tcp')
        foreach($n in 1..40){
            $rows=Invoke-Rule @('list')
            if($rows -match "^127[.]0[.]0[.]1:$entry .*probe=true target_reachability=reachable"){break}
            Start-Sleep -Milliseconds 250
        }
        if(!$fixture.Pending() -or !($rows -match 'target_reachability=reachable')){throw 'Explicit TCP probe failed'}
    } finally {$fixture.Stop()}
    Invoke-Rule @('disable',"$entry")
    Wait-Rule $entry 'false'
    Wait-Rule $other 'true'
    Invoke-Rule @('enable',"$entry")
    Wait-Rule $entry 'true'
    foreach ($p in $entry,$other) {
        Invoke-Rule @('disable',"$p")
        Wait-Rule $p 'false'
        Invoke-Rule @('remove',"$p")
    }
    if ((Invoke-Rule @('list')) -ne 'rules') { throw 'Residual config' }
    Invoke-Rule @('label',$guid,'4c414e','74657374')
    if(!((Invoke-Rule @('interfaces')) -match "^$guid .*alias=4c414e purpose=74657374")){throw 'Adapter metadata unavailable'}
    Invoke-Rule @('priority',$guid,'10')
    Invoke-Rule @('group',"$entry",'auto',"first;127.0.0.1:$port;$guid,wired,127.0.0.0/8,same,-;off","invalid;127.0.0.1:$other;$guid,wired,192.0.2.0/24,same,-;off")
    Invoke-Rule @('enable',"$entry")
    Wait-Rule $entry 'true'
    if (!((Invoke-Rule @('list')) -match 'selected=first ')) { throw 'First eligible candidate not selected' }
    Invoke-Rule @('mode',"$entry",'lock:invalid')
    Wait-Rule $entry 'false'
    Restart-Service PortWeave
    Wait-Rule $entry 'false'
    if (!((Invoke-Rule @('list')) -match 'group=lock:invalid .*selected=- ')) { throw 'Invalid lock failed open' }
    Invoke-Rule @('mode',"$entry",'hold')
    Wait-Rule $entry 'true'
    Invoke-Rule @('disable',"$entry")
    Wait-Rule $entry 'false'
    Invoke-Rule @('remove',"$entry")
    Write-Output 'Group lock, restart and release verified'
    & "$PSScriptRoot/test-managed-ssh.ps1" -Exe $exe -Reference $reference -Identity $identity
    Stop-Service PortWeave
} finally {
    $svc.Refresh()
    if ($svc.Status -ne 'Stopped') { Stop-Service -InputObject $svc }
    Remove-Service -Name PortWeave
}
