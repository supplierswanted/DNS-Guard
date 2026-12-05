$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '..\scripts\DNSGuardInstallConfig.psm1') -Force

$sample = @'
listen_ipv4=127.0.0.1
listen_port=5354
blocklist=blocked.txt
allowlist=allowed.txt
feedlist=feed.txt
'@
$installed = ConvertTo-DNSGuardInstalledConfig -Settings $sample
if ($installed -notmatch '(?m)^blocklist=ui\\blocked\.txt\r?$' -or
    $installed -notmatch '(?m)^allowlist=ui\\allowed\.txt\r?$' -or
    $installed -notmatch '(?m)^feedlist=feed\.txt\r?$') {
    throw 'Install config did not route UI rules to the isolated policy directory.'
}

$invalidInputs = @(
    $sample.Replace('blocklist=blocked.txt','blocklist=other.txt'),
    ($sample + "`nblocklist=blocked.txt`n"),
    $sample.Replace('allowlist=allowed.txt','allowlist=../allowed.txt')
)
foreach ($invalid in $invalidInputs) {
    $rejected = $false
    try { [void](ConvertTo-DNSGuardInstalledConfig -Settings $invalid) }
    catch { $rejected = $true }
    if (-not $rejected) { throw 'Unsafe or ambiguous install config was accepted.' }
}
Write-Output 'Installed list-path transformation and rejection checks passed.'
