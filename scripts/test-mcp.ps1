# Disposable hosted runner only. Never print the token or any network inventory.
param([string]$Exe,[int]$Entry)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Requires hosted runner' }
function Invoke-Control([string[]]$Words) {
    $reply = & $Exe mcp @Words
    if ($LASTEXITCODE) { throw "MCP command failed ($($Words[0]))" }
    return $reply
}
$port = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
$port.Start()
$address = $port.LocalEndpoint.ToString()
$port.Stop()
$uri = "http://$address/mcp"
$token = Invoke-Control @('rotate')
if ($token -notmatch '^[a-f0-9]{64}$') { throw 'Token generation failed' }
function Invoke-Read([int]$Expected,[string]$Tool = 'list_tunnels') {
    $payload = @{jsonrpc='2.0';id=7;method='tools/call';params=@{name=$Tool;arguments=@{}}} | ConvertTo-Json -Compress -Depth 5
    $argsHttp = @{
        Uri=$uri; Method='Post'; ContentType='application/json'; Body=$payload
        Headers=@{Authorization="Bearer $token";Accept='application/json, text/event-stream'}
        SkipHttpErrorCheck=$true; TimeoutSec=8; NoProxy=$true
    }
    $reply = Invoke-WebRequest @argsHttp
    if ($reply.StatusCode -ne $Expected) { throw "Unexpected HTTP status $($reply.StatusCode)" }
    if ($Expected -eq 200) {
        $rpc = $reply.Content | ConvertFrom-Json
        if ($rpc.id -ne 7 -or !$rpc.result) { throw 'Missing RPC result' }
        return $rpc.result.structuredContent
    }
}
$cert = $null
try {
    $null = Invoke-Control @('local',$address)
    if ((Invoke-Read 200).data.Count -ne 0) { throw 'Default grant leak' }
    $null = Invoke-Control @('grant',"tcp:$Entry")
    $state = Invoke-Read 200
    if ($state.data.Count -ne 1 -or $state.data[0].id -ne "tcp:$Entry") { throw 'Wrong resource scope' }
    $null = Invoke-Control @('revoke',"tcp:$Entry")
    if ((Invoke-Read 200).data.Count -ne 0) { throw 'Revocation failed' }
    $new = Invoke-Control @('rotate')
    Invoke-Read 401
    $token = $new
    Write-Output 'MCP HTTP resource isolation, revocation and rotation verified'
    $cert = New-SelfSignedCertificate -DnsName 'localhost' -CertStoreLocation 'Cert:\LocalMachine\My' -NotAfter (Get-Date).AddDays(1)
    $thumb = $cert.GetCertHashString([Security.Cryptography.HashAlgorithmName]::SHA256)
    $null = Invoke-Control @('lan',$address,'localhost',$thumb,'127.0.0.1/32')
    # Use a test-only trust store for this request, never install a root or skip peer checks.
    $pem = Join-Path $env:RUNNER_TEMP ([guid]::NewGuid().ToString('N')+'.crt')
    Set-Content -Path $pem -Value $cert.ExportCertificatePem() -Encoding ascii
    $tlsPort = $address.Split(':')[1]
    $env:PW_MCP_TEST_TOKEN=$token
    try {
        @'
import json, os, ssl, sys, http.client
ctx=ssl.create_default_context(cafile=sys.argv[1])
conn=http.client.HTTPSConnection("localhost", int(sys.argv[2]), context=ctx, timeout=8)
body=json.dumps(dict(jsonrpc="2.0",method="tools/list",id=8))
conn.request("POST","/mcp",body,{"Content-Type":"application/json","Authorization":"Bearer "+os.environ["PW_MCP_TEST_TOKEN"]})
reply=conn.getresponse()
assert reply.status==200
assert len(json.load(reply)["result"]["tools"])==5
conn.close()
'@ | python - $pem $tlsPort
        if ($LASTEXITCODE) { throw 'MCP TLS verification failed' }
    } finally {
        Remove-Item Env:PW_MCP_TEST_TOKEN
        Remove-Item $pem
    }
    Write-Output 'MCP SChannel TLS and tool list verified'
} finally {
    $null = Invoke-Control @('off')
    if ($cert) { Remove-Item "Cert:\LocalMachine\My\$($cert.Thumbprint)" -DeleteKey }
}
