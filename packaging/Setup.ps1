#Requires -RunAsAdministrator
[CmdletBinding()]
param([ValidateSet('Install','Repair','Uninstall')][string]$Action='Install',
      [ValidateSet('Preserve','CurrentUser','AdminsOnly')][string]$Control='Preserve')
$ErrorActionPreference='Stop'
if (![Environment]::Is64BitProcess -or [Environment]::OSVersion.Platform -ne 'Win32NT') { throw 'Requires 64-bit Windows PowerShell' }
$base=[Environment]::GetFolderPath('ProgramFiles')
$folder=Join-Path $base 'PortWeave'
$cli=Join-Path $folder 'portweave.exe'
$engine='PortWeaveRoutes'
$app='PortWeave'
$servicePaths=@{PortWeave=('"'+$cli+'" service');PortWeaveRoutes=('"'+$cli+'" routes-service')}
$files=@('portweave.exe','portweave-desktop.exe','OpenSSH-Win64\ssh.exe','OpenSSH-Win64\libcrypto.dll','OpenSSH-Win64\LICENSE.txt','OpenSSH-Win64\NOTICE.txt')
$owned='PortWeave.v1'
$sc=Join-Path ([Environment]::SystemDirectory) 'sc.exe'
function Invoke-ScCommand([string[]]$Words) {
    $result = & $sc @Words
    if ($LASTEXITCODE -ne 0) { throw "Service operation failed $($Words[0]) ($result)" }
}
function Assert-Ordinary([string]$Path) {
    if ((Get-Item -Force -LiteralPath $Path).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected reparse point' }
}
function Assert-Install([string]$Path) {
    Assert-Ordinary $Path
    Assert-Ordinary (Join-Path $Path 'OpenSSH-Win64')
    $manifest=Join-Path $Path 'manifest.json'
    Assert-Ordinary $manifest
    $meta=Get-Content -LiteralPath $manifest -Raw | ConvertFrom-Json
    if ($meta.product -cne $owned) { throw 'Unexpected manifest' }
    foreach($file in $files) {
        $pathFile=Join-Path $Path $file
        Assert-Ordinary $pathFile
        if((Get-FileHash -LiteralPath $pathFile).Hash -ne $meta.hashes.$file) { throw "Integrity check failed for $file" }
    }
}
function Remove-ProductFiles([string]$Path) {
    Assert-Install $Path
    foreach($file in ($files+@('manifest.json'))) { Remove-Item -LiteralPath (Join-Path $Path $file) }
    [IO.Directory]::Delete((Join-Path $Path 'OpenSSH-Win64'))
    [IO.Directory]::Delete($Path)
}
function Start-Verified {
    Start-Service PortWeaveRoutes
    Start-Service PortWeave
    $status=& $cli status
    if ($LASTEXITCODE -or $status -notmatch 'forwarding=broker') { throw 'Unexpected account or service status' }
    $snapshot=& $cli snapshot
    if ($LASTEXITCODE -or !($snapshot -contains 'profiles')) { throw 'Service IPC not ready' }
    $vault=& $cli vault-check
    if ($LASTEXITCODE -or $vault -notmatch '^vault (initialized|reopened)$') { throw "Service profile verification failed ($vault)" }
    $client=& $cli ssh client
    if ($LASTEXITCODE) { throw 'Selected OpenSSH client unavailable' }
}
Assert-Ordinary $base
$existing=Test-Path -LiteralPath $folder
foreach($name in $app,$engine) {
    $svc=Get-CimInstance -ClassName Win32_Service -Filter "Name='$name'"
    if ($svc) {
        if (!$existing -or $svc.PathName -ine $servicePaths[$name] -or (Get-ItemPropertyValue "HKLM:\SYSTEM\CurrentControlSet\Services\$name" PortWeaveOwner) -cne $owned) { throw "Service ownership uncertain ($name)" }
    } elseif ($existing) { throw "Install directory or missing service cannot be claimed ($name)" }
}
$operatorPath='HKLM:\SYSTEM\CurrentControlSet\Services\PortWeave'
$operator=$null
if($Control -eq 'CurrentUser'){
    $operator=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    if($operator -notmatch '^S-1-5-21-\d+-\d+-\d+-\d+$'){throw 'Expected a Windows user account'}
    Write-Output "Full PortWeave control granted to the current account ($operator) on successful installation."
}
$damaged=$false
if($existing){
    $previousOperator=Get-ItemPropertyValue $operatorPath OperatorSid -ErrorAction SilentlyContinue
    Assert-Ordinary $folder
    $clientFolder=Join-Path $folder 'OpenSSH-Win64'
    if(Test-Path -LiteralPath $clientFolder){Assert-Ordinary $clientFolder}
    foreach($file in ($files+@('manifest.json'))){
        $current=Join-Path $folder $file
        if(Test-Path -LiteralPath $current){Assert-Ordinary $current}
    }
    try {Assert-Install $folder} catch {
        if($Action -ne 'Repair'){throw}
        $damaged=$true
    }
} elseif($Action -eq 'Repair'){throw 'Repair requires an existing installation'}
if($existing -and (Get-Process -Name portweave-desktop -ErrorAction SilentlyContinue)){throw 'Close the desktop application before maintenance'}
if($Action -eq 'Uninstall'){
    if(!$existing){throw 'No matching installation'}
    $null=& $cli retire
    if($LASTEXITCODE){throw 'Cannot confirm removal of managed mappings. Services and ownership records retained.'}
    Stop-Service PortWeave
    Stop-Service PortWeaveRoutes
    foreach($name in $app,$engine){Invoke-ScCommand @('delete',$name)}
    Remove-ProductFiles $folder
    Write-Output 'Uninstalled. Protected credentials and configuration retained for the same machine.'
    return
}
Assert-Install $PSScriptRoot
Write-Output $servicePaths[$app]
Write-Output 'Windows 服务已关联此安装目录。请勿直接移动、重命名或删除该目录。更换位置请通过安装程序迁移或重新注册服务。'
$staged=Join-Path $base ('PortWeave.stage-'+[guid]::NewGuid().ToString('N'))
$old=Join-Path $base ('PortWeave.previous-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $staged | Out-Null
New-Item -ItemType Directory -Path (Join-Path $staged 'OpenSSH-Win64') | Out-Null
foreach($file in ($files+@('manifest.json'))) {
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot $file) -Destination (Join-Path $staged $file)
}
Assert-Install $staged
if($existing){
    Stop-Service PortWeave
    Stop-Service PortWeaveRoutes
    [IO.Directory]::Move($folder,$old)
}
$created=@()
try {
    [IO.Directory]::Move($staged,$folder)
    if(!$existing){
        New-Service -Name $engine -BinaryPathName $servicePaths[$engine] -StartupType Automatic -DependsOn iphlpsvc | Out-Null
        $created+=$engine
        New-Service -Name $app -BinaryPathName $servicePaths[$app] -StartupType Automatic -DependsOn $engine | Out-Null
        $created+=$app
        Invoke-ScCommand @('config',$app,'obj=', 'NT SERVICE\PortWeave')
        foreach($name in $engine,$app){
            Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\$name" -Name PortWeaveOwner -Value $owned
            Invoke-ScCommand @('failure',$name,'reset=','86400','actions=','restart/5000/restart/15000/restart/60000')
            Invoke-ScCommand @('failureflag',$name,'1')
        }
    }
    $sid=([Security.Principal.NTAccount]::new('NT SERVICE','PortWeave')).Translate([Security.Principal.SecurityIdentifier]).Value
    Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\$engine" -Name ControllerSid -Value $sid
    foreach($name in $app,$engine){
        $path="HKLM:\SOFTWARE\$name"
        if(!(Test-Path $path)){New-Item -Path $path | Out-Null}
        $acl=Get-Acl $path
        $dacl='D:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)'
        if($name -eq $app){$dacl+="(A;CI;KA;;;$sid)"}
        $acl.SetSecurityDescriptorSddlForm($dacl,[Security.AccessControl.AccessControlSections]::Access)
        Set-Acl -Path $path -AclObject $acl
    }
    if($Control -eq 'CurrentUser'){
        Set-ItemProperty $operatorPath -Name OperatorSid -Value $operator
    } elseif($Control -eq 'AdminsOnly' -and $previousOperator) {
        Remove-ItemProperty $operatorPath -Name OperatorSid
    }
    Start-Verified
} catch {
    $reason=$_
    foreach($name in $app,$engine){Stop-Service $name -ErrorAction SilentlyContinue}
    foreach($name in $app,$engine){if($created -contains $name){Invoke-ScCommand @('delete',$name)}}
    if(Test-Path $folder){[IO.Directory]::Move($folder,$staged)}
    if($existing){
        if($previousOperator){Set-ItemProperty $operatorPath -Name OperatorSid -Value $previousOperator}
        else{Remove-ItemProperty $operatorPath -Name OperatorSid -ErrorAction SilentlyContinue}
        if($damaged){
            Write-Warning "Services stopped. Damaged files retained at $old. Re-run Repair using a verified package."
            [IO.Directory]::Move($staged,$folder)
        }else{
            [IO.Directory]::Move($old,$folder)
            Start-Verified
        }
    }
    throw $reason
}
if($damaged){Write-Warning "Damaged files retained for review at $old. Do not execute them."}
elseif($existing){Remove-ProductFiles $old}
Write-Output "Installed $folder"
