$ErrorActionPreference = 'Stop'
$updater = Join-Path $PSScriptRoot '..\scripts\Update-DNSBlocklist.ps1'
$root = Join-Path ([IO.Path]::GetTempPath()) ('dns-blocklist-update-test-' + [guid]::NewGuid().ToString('N'))

function Assert-Equal([object]$Actual, [object]$Expected, [string]$Message) {
    if ($Actual -cne $Expected) {
        throw "$Message (expected '$Expected', got '$Actual')"
    }
}

function Invoke-Update([hashtable]$Arguments) {
    & $updater @Arguments | Out-Null
}

function Read-NormalizedText([string]$Path) {
    return ([IO.File]::ReadAllText($Path) -replace "`r`n", "`n")
}

New-Item -ItemType Directory -Path $root | Out-Null
try {
    $destination = Join-Path $root 'feed.txt'
    $source = Join-Path $root 'source.txt'
    [IO.File]::WriteAllText($destination, "old.example`n", [Text.Encoding]::ASCII)
    [IO.File]::WriteAllText($source, "# comment`nBlocked.Example.`nblocked.example`nother.example`n",
                            [Text.Encoding]::ASCII)

    Invoke-Update @{ Destination=$destination; SourceFile=$source; MinEntries=1 }
    Assert-Equal (Read-NormalizedText $destination) "blocked.example`nother.example`n" `
        'Normalization and deduplication failed'
    $audit = "$destination.audit.jsonl"
    if (-not [IO.File]::Exists($audit) -or
        [IO.File]::ReadAllText($audit) -notmatch '"action":"replace"') {
        throw 'Successful update audit entry is missing.'
    }

    Invoke-Update @{ Destination=$destination; Rollback=$true }
    Assert-Equal (Read-NormalizedText $destination) "old.example`n" 'Rollback failed'

    [IO.File]::WriteAllText($destination, "old.example`n", [Text.Encoding]::ASCII)
    [IO.File]::WriteAllText($source, "bad..example`n", [Text.Encoding]::ASCII)
    $failed = $false
    try { Invoke-Update @{ Destination=$destination; SourceFile=$source; MinEntries=1 } }
    catch { $failed = $true }
    if (-not $failed) { throw 'Malformed input was accepted.' }
    Assert-Equal (Read-NormalizedText $destination) "old.example`n" `
        'Invalid update replaced the active list'

    foreach ($name in @('first.example', 'second.example')) {
        [IO.File]::WriteAllText($source, "$name`n", [Text.Encoding]::ASCII)
        Invoke-Update @{ Destination=$destination; SourceFile=$source; MinEntries=1 }
    }
    Invoke-Update @{ Destination=$destination; Rollback=$true }
    Assert-Equal (Read-NormalizedText $destination) "first.example`n" `
        'Rollback did not restore the last successful version'

    [IO.File]::WriteAllText($destination, "old.example`n", [Text.Encoding]::ASCII)
    $failed = $false
    try {
        Invoke-Update @{ Destination=$destination; SourceUrl=@('http://127.0.0.1/feed.txt') }
    } catch { $failed = $true }
    if (-not $failed) { throw 'Insecure HTTP source was accepted.' }
    Assert-Equal (Read-NormalizedText $destination) "old.example`n" `
        'Rejected HTTP source changed the active list'

    [IO.File]::WriteAllText($destination, "old.example`n", [Text.Encoding]::ASCII)
    [IO.File]::WriteAllText("$destination.previous", "backup.example`n", [Text.Encoding]::ASCII)
    [IO.File]::WriteAllText($source, "replacement.example`n", [Text.Encoding]::ASCII)
    $heldDestination = [IO.File]::Open(
        $destination, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    $failed = $false
    try {
        try { Invoke-Update @{ Destination=$destination; SourceFile=$source; MinEntries=1 } }
        catch { $failed = $true }
    } finally { $heldDestination.Dispose() }
    if (-not $failed) { throw 'Replacement succeeded while the active list denied delete sharing.' }
    Assert-Equal (Read-NormalizedText $destination) "old.example`n" `
        'Failed atomic replacement changed the active list'
    Assert-Equal (Read-NormalizedText "$destination.previous") "backup.example`n" `
        'Failed atomic replacement changed the rollback file'
    if (@(Get-ChildItem -LiteralPath $root -Filter 'feed.txt.next-*' -File).Count) {
        throw 'Failed atomic replacement left a staged list behind.'
    }

    [IO.File]::WriteAllText($source, "1.2.3.4`n2001:db8::1`nblocked.example`n",
                            [Text.Encoding]::ASCII)
    Invoke-Update @{ Destination=$destination; SourceFile=$source; MinEntries=1 }
    Assert-Equal (Read-NormalizedText $destination) "blocked.example`n" `
        'IP literals were not excluded from the domain list'

    Write-Output 'Blocklist updater normalization, rejection, atomic-preservation, and rollback checks passed.'
} finally {
    $safeRoot = [IO.Path]::GetFullPath($root)
    $tempRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
    if (-not $safeRoot.StartsWith($tempRoot, [StringComparison]::OrdinalIgnoreCase) -or
        -not ([IO.Path]::GetFileName($safeRoot)).StartsWith('dns-blocklist-update-test-')) {
        throw 'Unsafe test cleanup path.'
    }
    Remove-Item -LiteralPath $safeRoot -Recurse -Force
}
