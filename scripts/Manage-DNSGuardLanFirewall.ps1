[CmdletBinding(SupportsShouldProcess)]
param(
    [ValidateSet('Plan','Install','Remove','Status')]
    [string]$Action = 'Plan',
    [Parameter(Mandatory=$true)][string]$Config,
    [ValidateSet('Domain,Private','Any')][string]$Profiles = 'Domain,Private',
    [switch]$Apply
)

$ErrorActionPreference = 'Stop'
$prefix = 'RogerfabDNSGuard-LAN'

function Assert-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Administrator PowerShell is required for firewall policy changes.'
    }
}

function Test-Cidr([string]$Value) {
    if ($Value -notmatch '^(.+)/([0-9]{1,3})$') { return $false }
    try { $address = [System.Net.IPAddress]::Parse($Matches[1]) } catch { return $false }
    $prefix = [int]$Matches[2]
    $max = if ($address.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) { 32 } else { 128 }
    return $prefix -ge 0 -and $prefix -le $max
}

function Read-Settings([string]$Path) {
    $values = @{}
    foreach ($line in Get-Content -LiteralPath ([IO.Path]::GetFullPath($Path))) {
        if ($line -match '^\s*([^#=\s]+)\s*=\s*(.*?)\s*$') { $values[$Matches[1]] = $Matches[2] }
    }
    if ($values.allow_lan -ne '1') { throw 'Config must set allow_lan=1.' }
    $clients = @()
    if ($values.allowed_clients) { $clients += $values.allowed_clients -split ',' | ForEach-Object Trim }
    if ($values.allowed_clients_ipv6) { $clients += $values.allowed_clients_ipv6 -split ',' | ForEach-Object Trim }
    $clients = @($clients | Where-Object { $_ })
    if (-not $clients) { throw 'Config must set allowed_clients or allowed_clients_ipv6.' }
    $invalid = @($clients | Where-Object { -not (Test-Cidr $_) })
    if ($invalid) { throw "Invalid client CIDR(s): $($invalid -join ', ')" }
    $port = if ($values.listen_port) { [int]$values.listen_port } else { 5353 }
    if ($port -lt 1 -or $port -gt 65535) { throw 'Invalid listen_port.' }
    [pscustomobject]@{ Port=$port; Clients=$clients }
}

function Get-OwnedRules { @(Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object DisplayName -like "$prefix-*") }

if ($Action -eq 'Status') {
    Get-OwnedRules | Select-Object DisplayName,Enabled,Direction,Action,Profile,PolicyStoreSource
    return
}
if ($Action -eq 'Remove') {
    Assert-Administrator
    if (-not $Apply) { throw 'Use -Apply to remove Guard-owned firewall rules.' }
    if ($PSCmdlet.ShouldProcess($prefix,'Remove Guard-owned LAN DNS rules')) { Get-OwnedRules | Remove-NetFirewallRule }
    return
}

$settings = Read-Settings $Config
if ($Action -eq 'Plan') {
    [pscustomobject]@{ Action='Install'; Port=$settings.Port; RemoteAddress=$settings.Clients; Profiles=$Profiles; RequiresAdministrator=$true }
    return
}
Assert-Administrator
if (-not $Apply) { throw 'Use -Apply to install Guard-owned firewall rules.' }
if (Get-OwnedRules) { throw 'Guard-owned LAN firewall rules already exist; remove them first.' }
try {
    foreach ($protocol in @('UDP','TCP')) {
        New-NetFirewallRule -DisplayName "$prefix-$protocol-$($settings.Port)" `
            -Direction Inbound -Action Allow -Protocol $protocol -LocalPort $settings.Port `
            -RemoteAddress $settings.Clients -Profile $Profiles -ErrorAction Stop | Out-Null
    }
} catch {
    Get-OwnedRules | Remove-NetFirewallRule -ErrorAction SilentlyContinue
    throw
}
Write-Host "Guard-owned LAN DNS rules installed for port $($settings.Port)."
