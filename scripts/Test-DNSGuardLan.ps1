[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string[]]$Server,
    [ValidateRange(1,65535)][int]$Port = 53,
    [string]$AllowedName = 'example.com',
    [string]$BlockedName = 'blocked.example'
)

$ErrorActionPreference = 'Stop'
$probe = Join-Path $PSScriptRoot 'Test-DNSGuard.ps1'
$results = [Collections.Generic.List[object]]::new()

foreach ($address in $Server) {
    foreach ($tcp in @($false,$true)) {
        foreach ($case in @(
            @{ Name = $AllowedName; Expected = @('NOERROR'); Case = 'allow' },
            @{ Name = $BlockedName; Expected = @('REFUSED','NXDOMAIN'); Case = 'block' }
        )) {
            try {
                $result = & $probe -Name $case.Name -Server $address -Port $Port -Tcp:$tcp
                $status = [string]$result.Status
                $ok = $case.Expected -contains $status
                $results.Add([pscustomobject]@{
                    Server = $address
                    Port = $Port
                    Transport = $result.Transport
                    Case = $case.Case
                    Name = $case.Name
                    Status = $status
                    Passed = $ok
                })
            } catch {
                $results.Add([pscustomobject]@{
                    Server = $address
                    Port = $Port
                    Transport = $(if ($tcp) { 'TCP' } else { 'UDP' })
                    Case = $case.Case
                    Name = $case.Name
                    Status = "ERROR: $($_.Exception.Message)"
                    Passed = $false
                })
            }
        }
    }
}

$results | Format-Table -AutoSize
if (@($results | Where-Object { -not $_.Passed }).Count -gt 0) {
    throw 'One or more LAN DNS checks failed.'
}
Write-Host "LAN DNS checks passed: $($results.Count)"
