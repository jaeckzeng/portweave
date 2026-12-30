param([Parameter(Mandatory)][string]$Stage)
$ErrorActionPreference='Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Requires disposable hosted runner' }
$exe=Join-Path $env:ProgramFiles 'PortWeave\portweave.exe'
$setup=Join-Path $Stage 'Setup.ps1'
& $setup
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
& $exe service restart
if ($LASTEXITCODE) {throw 'SCM restart failed'}
Assert-Listening
& $setup -Action Repair
Assert-Listening
if ((& $exe vault-check) -ne 'vault reopened') { throw 'Virtual account decryption failed' }
& $setup -Action Uninstall
if (Get-Service PortWeave,PortWeaveRoutes -ErrorAction SilentlyContinue) {throw 'Service left behind'}
if (Test-Path $exe) {throw 'Program left behind'}
if (Get-NetTCPConnection -State Listen -LocalPort $entry -ErrorAction SilentlyContinue){throw 'Mapping left behind'}
Write-Output 'Fresh install, isolated deployment, repair, vault and uninstall verified'
