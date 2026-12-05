$ErrorActionPreference = 'Stop'
$manager = Join-Path $PSScriptRoot '..\dns-guard.ps1'

function Assert-Contains([string]$Text, [string]$Value, [string]$Message) {
    if (-not $Text.Contains($Value)) { throw "$Message (missing '$Value')" }
}

function Invoke-Manager([string[]]$Arguments) {
    $stdout = Join-Path ([IO.Path]::GetTempPath()) ('dns-manager-out-' + [guid]::NewGuid().ToString('N'))
    $stderr = Join-Path ([IO.Path]::GetTempPath()) ('dns-manager-err-' + [guid]::NewGuid().ToString('N'))
    try {
        $command = @('-NoProfile','-ExecutionPolicy','Bypass','-File',"`"$manager`"") + $Arguments
        $process = Start-Process -FilePath 'powershell.exe' -ArgumentList $command -PassThru -Wait `
            -WindowStyle Hidden -RedirectStandardOutput $stdout -RedirectStandardError $stderr
        $output = if (Test-Path $stdout) { [IO.File]::ReadAllText($stdout) } else { '' }
        $errors = if (Test-Path $stderr) { [IO.File]::ReadAllText($stderr) } else { '' }
        return @{ ExitCode=$process.ExitCode; Output=$output; Error=$errors }
    } finally {
        if (Test-Path $stdout) { Remove-Item -LiteralPath $stdout -Force }
        if (Test-Path $stderr) { Remove-Item -LiteralPath $stderr -Force }
    }
}

$statusResult = Invoke-Manager @('status')
if ($statusResult.ExitCode -ne 0) { throw "Read-only status failed: $($statusResult.Error)" }
$status = $statusResult.Output + $statusResult.Error
Assert-Contains $status 'RogerfabDNSGuard' 'Read-only status omitted the service name'

$unknown = Invoke-Manager @('unexpected')
if ($unknown.ExitCode -eq 0) { throw 'Unknown management action was accepted.' }

$install = Invoke-Manager @('install')
if ($install.ExitCode -eq 0) { throw 'Install without reviewed config unexpectedly succeeded.' }
$installMessage = $install.Error + $install.Output
if ($installMessage -notmatch 'Administrator|requires -Config|already installed') {
    throw "Install failed for an unexpected reason: $installMessage"
}

$parseErrors = $null
$tokens = $null
$scripts = @(
    $manager,
    (Join-Path $PSScriptRoot '..\scripts\Remove-DNSGuard.ps1'),
    (Join-Path $PSScriptRoot '..\scripts\Install-DNSGuard.ps1'),
    (Join-Path $PSScriptRoot '..\scripts\Update-DNSBlocklist.ps1')
)
foreach ($pathToScript in $scripts) {
    [void][Management.Automation.Language.Parser]::ParseFile(
        $pathToScript, [ref]$tokens, [ref]$parseErrors)
    if ($parseErrors.Count) {
        throw "PowerShell parse error in $pathToScript`: $($parseErrors[0].Message)"
    }
}

$managerText = [IO.File]::ReadAllText($manager)
foreach ($path in @(
    'SOFTWARE\Policies\Google\Chrome',
    'SOFTWARE\Policies\Microsoft\Edge',
    'SOFTWARE\Policies\BraveSoftware\Brave',
    'SOFTWARE\Policies\Opera Software\Opera',
    'SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS'
)) {
    Assert-Contains $managerText $path 'Managed browser policy inventory changed'
}
Assert-Contains $managerText "DnsOverHttpsMode'; Value='off'" 'Chromium DoH policy is missing'
if ($managerText.ToLowerInvariant().Contains('https interception')) {
    throw 'The manager must not claim or configure HTTPS interception.'
}
if (-not (Test-Path -LiteralPath (Join-Path $PSScriptRoot '..\scripts\Test-DNSGuardIntegrity.ps1'))) {
    throw 'Integrity check script is missing.'
}

Write-Output 'Read-only manager status, invalid command, install guard, script syntax, and policy inventory checks passed.'
