# Read-only A20 observation for a dedicated stable IPv4 Windows rule.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][System.Net.IPEndPoint]$Listener,
    [ValidateRange(5,604800)][int]$Seconds=3600,
    [string]$Exe=(Join-Path $env:ProgramFiles 'PortWeave\portweave.exe')
)
$ErrorActionPreference='Stop'
if($Listener.AddressFamily -ne 'InterNetwork' -or !$Listener.Port){throw 'Expected an IPv4 listener'}
$watch=[Diagnostics.Stopwatch]::StartNew()
$counts=[ordered]@{samples=0;unavailable=0;stale=0;notReady=0;revisionChanges=0;clockGaps=0}
$revision=$null
$previous=$null
$pattern='^'+[regex]::Escape($Listener.ToString())+' '
while($watch.Elapsed.TotalSeconds -lt $Seconds){
    $now=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    if($null -ne $previous -and ($now-$previous -gt 5 -or $now -lt $previous)){$counts.clockGaps++}
    $previous=$now
    $counts.samples++
    $rows=@(& $Exe list 2>$null | Where-Object {$_ -match $pattern})
    if($LASTEXITCODE -or $rows.Count -ne 1){
        $counts.unavailable++
    }else{
        $fields=@{}
        foreach($word in $rows[0].Split(' ')){
            $pair=$word -split '=',2
            if($pair.Length -eq 2){$fields[$pair[0]]=$pair[1]}
        }
        $time=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
        if($fields.sampled -notmatch '^\d+$' -or $null -eq $fields.sampled -or [Math]::Abs($time-[long]$fields.sampled) -gt 4){
            $counts.stale++
        }
        if($fields.config_state -ne 'Match' -or $fields.listener_ready -ne 'true' -or
           $fields.external -ne 'false' -or $fields.error -ne 'None' -or $fields.revision -notmatch '^\d+$'){
            $counts.notReady++
        }else{
            if($null -ne $revision -and $revision -ne $fields.revision){$counts.revisionChanges++}
            $revision=$fields.revision
        }
    }
    Start-Sleep -Milliseconds 1000
}
$counts.elapsedSeconds=[int]$watch.Elapsed.TotalSeconds
$counts.osVersion=[Environment]::OSVersion.Version.ToString()
$counts | ConvertTo-Json -Compress
if($counts.unavailable -or $counts.stale -or $counts.notReady -or $counts.revisionChanges -or $counts.clockGaps){
    throw 'Stable listener check failed. Inspect local service events.'
}
