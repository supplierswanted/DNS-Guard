param(
    [Parameter(Mandatory)][string]$Executable,
    [Parameter(Mandatory)][string]$Config
)
$ErrorActionPreference = 'Stop'
$Executable = (Resolve-Path -LiteralPath $Executable).Path
$Config = (Resolve-Path -LiteralPath $Config).Path
$root = Join-Path ([IO.Path]::GetTempPath()) ('dns-monitor-live-' + [guid]::NewGuid().ToString('N'))
$blocked = 'live-' + [guid]::NewGuid().ToString('N') + '.blocked.example'
$output = Join-Path $root 'monitor.out'
$errors = Join-Path $root 'monitor.err'
$monitor = $null
New-Item -ItemType Directory -Path $root | Out-Null
try {
    $monitor = Start-Process -FilePath $Executable -ArgumentList @("`"$Config`"") -PassThru `
        -WindowStyle Hidden -RedirectStandardOutput $output -RedirectStandardError $errors
    Start-Sleep -Seconds 1
    $monitor.Refresh()
    if ($monitor.HasExited) {
        $detail = if (Test-Path $errors) { [IO.File]::ReadAllText($errors) } else { '' }
        throw "Monitor exited early: $detail"
    }

    try {
        Resolve-DnsName -Name $blocked -Type A -ErrorAction SilentlyContinue | Out-Null
    } catch {
        Write-Verbose "The system resolver query returned an error: $($_.Exception.Message)"
    }

    $deadline = [DateTime]::UtcNow.AddSeconds(8)
    while ([DateTime]::UtcNow -lt $deadline) {
        $text = if (Test-Path $output) { [IO.File]::ReadAllText($output) } else { '' }
        if ($text.Contains("domain=$blocked ") -and $text.Contains('list=DENY')) {
            Write-Output 'Live Windows DNS Client DENY event observed.'
            return
        }
        $monitor.Refresh()
        if ($monitor.HasExited) { break }
        Start-Sleep -Milliseconds 100
    }
    $text = if (Test-Path $output) { [IO.File]::ReadAllText($output) } else { '' }
    $detail = if (Test-Path $errors) { [IO.File]::ReadAllText($errors) } else { '' }
    throw "No live DENY event for $blocked. Monitor output: $text; error: $detail"
} finally {
    if ($monitor) {
        $monitor.Refresh()
        if (-not $monitor.HasExited) {
            Stop-Process -Id $monitor.Id -Force
            [void]$monitor.WaitForExit(5000)
        }
        $monitor.Dispose()
    }
    $safeRoot = [IO.Path]::GetFullPath($root)
    $tempRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
    if (-not $safeRoot.StartsWith($tempRoot, [StringComparison]::OrdinalIgnoreCase) -or
        -not ([IO.Path]::GetFileName($safeRoot)).StartsWith('dns-monitor-live-')) {
        throw 'Unsafe monitor-test cleanup path.'
    }
    Remove-Item -LiteralPath $safeRoot -Recurse -Force
}
