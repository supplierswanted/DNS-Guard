[CmdletBinding(SupportsShouldProcess)]
param(
    [ValidateSet('Install','Remove','Status')]
    [string]$Action = 'Status',
    [Parameter(Mandatory=$false)]
    [string]$Executable,
    [string]$Config,
    [switch]$ConfirmInstall
)

$ErrorActionPreference = 'Stop'
if (-not $Executable) { $Executable = Join-Path (Split-Path -Parent $PSCommandPath) '..\build\Release\dns_guard.exe' }
$prefix = 'RogerfabDNSGuard-DNS'
$udpBlock = "$prefix-Block-UDP53"
$tcpBlock = "$prefix-Block-TCP53"

function Assert-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Administrator PowerShell is required for Windows Firewall policy changes.'
    }
}

function Get-OwnedRules {
    @(Get-NetFirewallRule -ErrorAction SilentlyContinue |
        Where-Object DisplayName -like "$prefix-*")
}

switch ($Action) {
    'Status' {
        Get-OwnedRules | Select-Object DisplayName, Enabled, Direction, Action, Profile
        break
    }
    'Remove' {
        Assert-Administrator
        if ($PSCmdlet.ShouldProcess($prefix, 'Remove Guard-owned DNS firewall rules')) {
            Get-OwnedRules | Remove-NetFirewallRule
            Write-Host 'Guard-owned DNS firewall rules removed.'
        }
        break
    }
    'Install' {
        Assert-Administrator
        $exe = [IO.Path]::GetFullPath($Executable)
        if (-not [IO.File]::Exists($exe)) { throw "Guard executable not found: $exe" }
        if (-not $Config) { throw 'Install requires -Config so encrypted upstream can be verified.' }
        $configPath = [IO.Path]::GetFullPath($Config)
        if (-not [IO.File]::Exists($configPath)) { throw "Guard configuration not found: $configPath" }
        $transport = ((Get-Content -LiteralPath $configPath) |
            Where-Object { $_ -match '^\s*upstream_transport\s*=\s*(\S+)' } |
            Select-Object -First 1)
        if (-not $transport -or $transport -notmatch '(?i)upstream_transport\s*=\s*doh\s*$') {
            throw 'Refusing DNS port blocking unless the Guard uses the implemented encrypted upstream_transport=doh.'
        }
        if (-not $ConfirmInstall) {
            throw 'Refusing to change the firewall without -ConfirmInstall.'
        }
        if (Get-OwnedRules) { throw 'Guard-owned DNS firewall rules already exist; remove them first.' }
        if ($PSCmdlet.ShouldProcess($prefix, 'Install Guard-owned DNS firewall rules')) {
            try {
                New-NetFirewallRule -DisplayName $udpBlock -Direction Outbound -Action Block `
                    -Protocol UDP -RemotePort 53 -Profile Any -ErrorAction Stop | Out-Null
                New-NetFirewallRule -DisplayName $tcpBlock -Direction Outbound -Action Block `
                    -Protocol TCP -RemotePort 53 -Profile Any -ErrorAction Stop | Out-Null
                Write-Host 'Guard-owned DNS firewall rules installed.'
            } catch {
                Get-OwnedRules | Remove-NetFirewallRule -ErrorAction SilentlyContinue
                throw
            }
        }
    }
}
