# Disposable runner only. Probe identities request without supplying a signing key.
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') {
    throw 'Requires GitHub-hosted runner'
}
$dir = Join-Path $env:RUNNER_TEMP ([guid]::NewGuid().ToString('N'))
New-Item -Type Directory $dir | Out-Null
$archive = Join-Path $dir 'client.zip'
Invoke-WebRequest 'https://github.com/PowerShell/Win32-OpenSSH/releases/download/10.4.0.0p1-Preview/OpenSSH-Win64.zip' -OutFile $archive
if ((Get-FileHash $archive).Hash -ne 'b67ff8becd203502190ec42ac7787c24c2cd3325ed7700485fe7a1c83d2a7957') {
    throw 'Unexpected OpenSSH archive digest'
}
Expand-Archive $archive -DestinationPath $dir
$env:PYTHONNOUSERSITE = '1'
python -m pip install --quiet paramiko==4.0.0
if ($LASTEXITCODE) {throw 'Fixture dependency missing'}
$failures = 0
foreach ($client in "$env:SystemRoot\System32\OpenSSH\ssh.exe","$dir\OpenSSH-Win64\ssh.exe") {
    $name = 'PortWeaveProbe' + [guid]::NewGuid().ToString('N')
    $work = Join-Path $dir $name
    New-Item -Type Directory $work | Out-Null
    $pipe = [IO.Pipes.NamedPipeServerStream]::new($name,'InOut',1,'Byte',([IO.Pipes.PipeOptions]::Asynchronous -bor [IO.Pipes.PipeOptions]::CurrentUserOnly))
    $peer = $null
    $proc = $null
    try {
        & $client -V
        $peer = Start-Process python -ArgumentList @('-u',"`"$PSScriptRoot/ssh-fixture.py`"","`"$work`"") -NoNewWindow -PassThru
        foreach ($i in 1..100) {
            if (Test-Path "$work/port") {break}
            Start-Sleep -Milliseconds 100
        }
        $port = [int](Get-Content "$work/port")
        $waiting = $pipe.WaitForConnectionAsync()
        $info = [Diagnostics.ProcessStartInfo]::new($client)
        $info.UseShellExecute = $false
        $info.WorkingDirectory = $work
        $info.Environment['SSH_AUTH_SOCK'] = "\\.\pipe\$name"
        foreach ($word in @('-F','none','-N','-o','BatchMode=yes','-o','IdentityFile=none','-o','PreferredAuthentications=publickey','-o','StrictHostKeyChecking=yes','-o','GlobalKnownHostsFile=none','-o','UserKnownHostsFile=hosts','-o','ConnectTimeout=5','-p',"$port",'fixture@127.0.0.1')) {
            $info.ArgumentList.Add($word)
        }
        $proc = [Diagnostics.Process]::Start($info)
        if (!$waiting.Wait(8000)) {throw 'No private agent connection'}
        $buf = [byte[]]::new(5)
        $cts = [Threading.CancellationTokenSource]::new(3000)
        foreach ($frame in 1..2) {
            [void]$pipe.ReadExactlyAsync($buf,0,5,$cts.Token).AsTask().GetAwaiter().GetResult()
            if ($buf[4] -ne 27) { break }
            # OpenSSH may send session-bind before asking for identities.
            $size = [Net.IPAddress]::NetworkToHostOrder([BitConverter]::ToInt32($buf,0))
            if ($size -le 5 -or $size -gt 65536) { throw 'Invalid extension size' }
            $body = [byte[]]::new($size-1)
            [void]$pipe.ReadExactlyAsync($body,0,$body.Length,$cts.Token).AsTask().GetAwaiter().GetResult()
            $len = [Net.IPAddress]::NetworkToHostOrder([BitConverter]::ToInt32($body,0))
            if ($len -ne 24 -or [Text.Encoding]::ASCII.GetString($body,4,$len) -ne 'session-bind@openssh.com') { throw 'Unknown extension' }
            Write-Output 'Received session-bind request'
            # Empty test agent has no signing capability or extension support.
            $pipe.Write([byte[]](0,0,0,1,5))
        }
        if ([Convert]::ToHexString($buf) -ne '000000010B') {throw 'Expected SSH_AGENTC_REQUEST_IDENTITIES'}
        $pipe.Write([byte[]](0,0,0,5,12,0,0,0,0))
        Write-Output 'Private agent identities request confirmed'
    } catch {
        Write-Warning $_
        $failures++
    } finally {
        $pipe.Dispose()
        foreach ($p in $proc,$peer) {
            if ($p -and !$p.HasExited) { $p.Kill() }
        }
    }
}
if ($failures) {throw "$failures clients failed private agent compatibility checks"}

foreach ($client in "$env:SystemRoot\System32\OpenSSH\ssh.exe","$dir\OpenSSH-Win64\ssh.exe") {
    $env:PW_TEST_CLIENT = $client
    & $client -V
    cargo test --locked -p portweave --test ssh -- --ignored --nocapture
    if ($LASTEXITCODE) { throw 'Authenticated SSH tunnel verification failed' }
}
