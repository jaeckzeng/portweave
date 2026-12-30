# Fetch only into an empty build staging area. Installer ACLs are a separate step.
param([Parameter(Mandatory)][string]$Stage)
$ErrorActionPreference = 'Stop'
$archive = Join-Path $Stage 'client.zip'
$package = Join-Path $Stage 'OpenSSH-Win64'
if ((Test-Path $archive) -or (Test-Path $package)) { throw 'Use a fresh staging directory' }
Invoke-WebRequest 'https://github.com/PowerShell/Win32-OpenSSH/releases/download/10.4.0.0p1-Preview/OpenSSH-Win64.zip' -OutFile $archive
if ((Get-FileHash $archive).Hash -ne 'b67ff8becd203502190ec42ac7787c24c2cd3325ed7700485fe7a1c83d2a7957') {
    throw 'Unexpected OpenSSH archive digest'
}
$expected = @{
    'ssh.exe' = 'ee115a1b833261034dcb2e5b862e6571f6dcedc084c555ea0df45ae7fd42c5e0'
    'libcrypto.dll' = 'b4cbfd202d52ec0f094bfa328414c74b05b51234df95d2eb42e5fdb47160c9b5'
    'LICENSE.txt' = '568c41f330a50a7d2d2eba9d3f7807caaaf4e091705ab6652ec26a3f9d1acfdb'
    'NOTICE.txt' = '2cd5f5d0064bc909dfe0f0fc8f4787882c7c379f2730d89e5faa0c2bc57c620b'
}
New-Item -Type Directory $package | Out-Null
$zip = [IO.Compression.ZipFile]::OpenRead($archive)
try {
    foreach ($file in $expected.Keys) {
        $dest = Join-Path $package $file
        $entry = $zip.GetEntry("OpenSSH-Win64/$file")
        [IO.Compression.ZipFileExtensions]::ExtractToFile($entry,$dest)
        if ((Get-FileHash $dest).Hash -ne $expected[$file]) { throw "Invalid $file" }
    }
} finally {
    $zip.Dispose()
}
