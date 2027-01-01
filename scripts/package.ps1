param([Parameter(Mandatory)][string]$Stage,[ValidateSet('debug','release')][string]$Profile='release')
$ErrorActionPreference='Stop'
if (Test-Path $Stage) { throw 'Choose a fresh package folder' }
New-Item -Type Directory $Stage | Out-Null
$root=Split-Path $PSScriptRoot
Copy-Item "$root/target/$Profile/portweave.exe" $Stage
Copy-Item "$root/desktop/src-tauri/target/$Profile/portweave-desktop.exe" $Stage
Copy-Item "$root/packaging/Setup.ps1" $Stage
Copy-Item "$root/docs/MCP.md" $Stage
Copy-Item "$root/docs/INSTALL.md" $Stage
Copy-Item "$PSScriptRoot/observe-stability.ps1" $Stage
& "$PSScriptRoot/prepare-openssh.ps1" -Stage $Stage
Remove-Item -LiteralPath (Join-Path $Stage 'client.zip')
$hashes=@{}
foreach($file in Get-ChildItem $Stage -File -Recurse){
    $hashes[[IO.Path]::GetRelativePath($Stage,$file.FullName)]=(Get-FileHash $file.FullName).Hash
}
$commit=git -C $root rev-parse HEAD
if($LASTEXITCODE){throw 'No Git revision'}
@{product='PortWeave.v1';version='0.1.0';revision=$commit;hashes=$hashes} | ConvertTo-Json | Set-Content (Join-Path $Stage 'manifest.json') -Encoding utf8
