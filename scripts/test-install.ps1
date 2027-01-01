param([Parameter(Mandatory)][string]$Stage)
$ErrorActionPreference='Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Requires disposable hosted runner' }
$exe=Join-Path $env:ProgramFiles 'PortWeave\portweave.exe'
$setup=Join-Path $Stage 'Setup.ps1'
$operatorPath='HKLM:\SYSTEM\CurrentControlSet\Services\PortWeave'
& $setup -Control CurrentUser
if((Get-ItemPropertyValue $operatorPath OperatorSid) -ne [Security.Principal.WindowsIdentity]::GetCurrent().User.Value){throw "Operator mismatch"}
$account=(Get-CimInstance Win32_Service -Filter "Name='PortWeave'").StartName
if($account -ine 'NT SERVICE\PortWeave'){throw 'Service account mismatch'}
$listener=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
$listener.Start()
$entry=$listener.LocalEndpoint.Port
$listener.Stop()
function Assert-Listening {
    foreach($index in 1..60){
        $rows=& $exe list
        if ($rows -match "^127\.0\.0\.1:$entry .*config_state=Match listener_ready=true "){return}
        Start-Sleep -Milliseconds 300
    }
    throw "Deployment did not recover ($rows)"
}
& $exe set "$entry" '192.0.2.1:80'
if ($LASTEXITCODE){throw 'Isolated Portproxy control failed'}
Assert-Listening
$privateFile=Join-Path $env:RUNNER_TEMP ([guid]::NewGuid().ToString('N')+'.json')
$publicFile=Join-Path $env:RUNNER_TEMP ([guid]::NewGuid().ToString('N')+'.json')
& $exe export $publicFile
if ($LASTEXITCODE -or (Get-Content -Raw $publicFile) -match '192.0.2.1') { throw 'Redaction failed' }
& $exe export --include-network $privateFile
if ($LASTEXITCODE) { throw 'Configuration backup failed' }
& $exe disable "$entry"
foreach($i in 1..50){
    if ((& $exe list) -match "config_state=Match listener_ready=false") {break}
    Start-Sleep -Milliseconds 250
}
& $exe remove "$entry"
if ($LASTEXITCODE) {throw 'Retiring a saved rule failed'}
& $exe import $privateFile
if ($LASTEXITCODE) {throw 'Import failed'}
Start-Sleep -Seconds 2
if (!((& $exe list) -match 'enabled=false .*listener_ready=false')){throw 'Import activated a rule'}
& $exe enable "$entry"
Assert-Listening
Write-Output 'Redaction and disabled restore verified'
& (Join-Path $Stage "observe-stability.ps1") -Listener "127.0.0.1:$entry" -Seconds 12
& $exe service restart
if ($LASTEXITCODE) {throw 'SCM restart failed'}
Assert-Listening
& $setup
Assert-Listening
if(!(Get-ItemPropertyValue $operatorPath OperatorSid)){throw 'Upgrade dropped explicit operator'}
$desktop=Join-Path $env:ProgramFiles 'PortWeave\portweave-desktop.exe'
Remove-Item -LiteralPath $desktop
& $setup -Action Repair -Control AdminsOnly
if(!(Test-Path $desktop) -or ((Get-Item -LiteralPath $operatorPath).GetValue("OperatorSid"))){throw 'Repair failed'}
Assert-Listening
& $setup -Action Repair
Assert-Listening
if(!((& $exe events) -match "tcp/127.0.0.1:$entry ")){throw 'Missing deployment transitions'}
if ((& $exe vault-check) -ne 'vault reopened') { throw 'Virtual account decryption failed' }
python -m pip install --quiet paramiko==4.0.0
if ($LASTEXITCODE){throw 'Missing SSH fixture dependency'}
$capture=cargo +stable test --release --locked -p portweave --bin portweave encrypted_import -- --ignored --nocapture
if ($LASTEXITCODE) {throw 'Encrypted import into installed virtual account failed'}
$reference=@($capture -match '^credential [0-9a-f]{32} ed25519 SHA256:')[0].Split(' ')[1]
$identity=@($capture -match '^identity ssh-ed25519 ')[0].Substring(9)
& "$PSScriptRoot/test-managed-ssh.ps1" -Exe $exe -Reference $reference -Identity $identity
& $setup -Action Uninstall
if (Get-Service PortWeave,PortWeaveRoutes -ErrorAction SilentlyContinue) {throw 'Service left behind'}
if (Test-Path $exe) {throw 'Program left behind'}
if (Get-NetTCPConnection -State Listen -LocalPort $entry -ErrorAction SilentlyContinue){throw 'Mapping left behind'}
Write-Output 'Fresh install, isolated deployment, repair, vault and uninstall verified'
