Set-StrictMode -Version Latest

function ConvertTo-DNSGuardInstalledConfig {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Settings)

    foreach ($entry in @(
        @{ Key = 'blocklist'; Source = 'blocked.txt'; Target = 'ui\blocked.txt' },
        @{ Key = 'allowlist'; Source = 'allowed.txt'; Target = 'ui\allowed.txt' }
    )) {
        $keyPattern = "(?m)^[ `t]*$($entry.Key)[ `t]*="
        $sourcePattern = "(?m)^([ `t]*$($entry.Key)[ `t]*=[ `t]*)$([regex]::Escape($entry.Source))[ `t]*\r?$"
        if ([regex]::Matches($Settings,$keyPattern).Count -ne 1 -or
            [regex]::Matches($Settings,$sourcePattern).Count -ne 1) {
            throw "Install config must reference $($entry.Source) exactly once."
        }
        $Settings = [regex]::Replace($Settings,$sourcePattern,'${1}' + $entry.Target)
    }
    return $Settings
}

Export-ModuleMember -Function ConvertTo-DNSGuardInstalledConfig
