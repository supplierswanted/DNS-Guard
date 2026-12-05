param(
    [Parameter(Mandatory)][string]$MonitorExecutable,
    [Parameter(Mandatory)][string]$Config,
    [switch]$AllowLiveNetworkRequest
)
$ErrorActionPreference = 'Stop'
if (-not $AllowLiveNetworkRequest) {
    throw 'This opt-in check opens a browser URL derived from the configured threat feed. Review it, then pass -AllowLiveNetworkRequest explicitly.'
}
$MonitorExecutable = (Resolve-Path -LiteralPath $MonitorExecutable).Path
$Config = (Resolve-Path -LiteralPath $Config).Path
$feed = Join-Path (Split-Path $Config) 'feed.txt'
$blockedParent = Get-Content -LiteralPath $feed | Where-Object {
    $_.Trim() -and -not $_.Trim().StartsWith('#')
} | Select-Object -First 1
if (-not $blockedParent) { throw 'The configured feed has no domain for the live browser check.' }
$blockedParent = $blockedParent.Trim().TrimEnd('.')
$programFilesX86 = ${env:ProgramFiles(x86)}
$browsers = @(
    @{ Name='Edge'; Executable=(Join-Path $programFilesX86 'Microsoft\Edge\Application\msedge.exe') },
    @{ Name='Firefox'; Executable=(Join-Path $env:ProgramFiles 'Mozilla Firefox\firefox.exe') }
)
$testedBrowsers = 0

foreach ($browser in $browsers) {
    if (-not (Test-Path -LiteralPath $browser.Executable -PathType Leaf)) {
        Write-Output "$($browser.Name): not installed at $($browser.Executable)"
        continue
    }

    $root = Join-Path ([IO.Path]::GetTempPath()) ('dns-browser-live-' + [guid]::NewGuid().ToString('N'))
    $output = Join-Path $root 'monitor.out'
    $errors = Join-Path $root 'monitor.err'
    $profile = Join-Path $root 'profile'
    $browserProcess = $null
    $monitor = $null
    New-Item -ItemType Directory -Path $profile -Force | Out-Null
    try {
        $blockedName = 'browser-' + [guid]::NewGuid().ToString('N') + '.' + $blockedParent
        $monitor = Start-Process -FilePath $MonitorExecutable `
            -ArgumentList @("`"$Config`"") -PassThru -WindowStyle Hidden `
            -RedirectStandardOutput $output -RedirectStandardError $errors
        Start-Sleep -Seconds 1
        $monitor.Refresh()
        if ($monitor.HasExited) { throw "$($browser.Name): DNS monitor exited before the query." }

        $url = "http://$blockedName/"
        if ($browser.Name -eq 'Edge') {
            $arguments = @('--headless=new', '--disable-gpu', '--no-first-run',
                           "--user-data-dir=`"$profile`"", '--dump-dom', $url)
        } else {
            $screenshot = Join-Path $root 'page.png'
            $arguments = @('-headless', '-no-remote', '-profile', "`"$profile`"",
                           '-screenshot', "`"$screenshot`"", $url)
        }
        $browserProcess = Start-Process -FilePath $browser.Executable -ArgumentList $arguments `
            -PassThru -WindowStyle Hidden
        if (-not $browserProcess.WaitForExit(15000)) {
            Stop-Process -Id $browserProcess.Id -Force
            [void]$browserProcess.WaitForExit(5000)
        }
        $browserProcess.Refresh()
        if (-not $browserProcess.HasExited) { throw "$($browser.Name): browser process did not stop." }

        $deadline = [DateTime]::UtcNow.AddSeconds(12)
        $line = $null
        while ([DateTime]::UtcNow -lt $deadline) {
            if (Test-Path $output) {
                $line = [IO.File]::ReadAllLines($output) |
                    Where-Object { $_.Contains("domain=$blockedName ") } |
                    Select-Object -First 1
                if ($line) { break }
            }
            Start-Sleep -Milliseconds 200
        }
        if (-not $line) {
            throw "$($browser.Name): no DNS event; browser DoH bypass or no lookup occurred."
        }
        if ($line -notmatch 'list=DENY') {
            throw "$($browser.Name): DNS event did not match the blocklist: $line"
        }
        $testedBrowsers++
        Write-Output "$($browser.Name): $line"
    } finally {
        foreach ($process in @($browserProcess, $monitor)) {
            if ($process) {
                $process.Refresh()
                if (-not $process.HasExited) {
                    Stop-Process -Id $process.Id -Force
                    [void]$process.WaitForExit(5000)
                }
                $process.Dispose()
            }
        }
        if ($testedBrowsers -eq 0) { throw 'No supported browser was installed; no live check was performed.' }
        $safeRoot = [IO.Path]::GetFullPath($root)
        $tempRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
        if (-not $safeRoot.StartsWith($tempRoot, [StringComparison]::OrdinalIgnoreCase) -or
            -not ([IO.Path]::GetFileName($safeRoot)).StartsWith('dns-browser-live-')) {
            throw 'Unsafe browser-test cleanup path.'
        }
        Remove-Item -LiteralPath $safeRoot -Recurse -Force
    }
}
