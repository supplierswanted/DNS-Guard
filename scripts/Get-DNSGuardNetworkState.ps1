[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'

function Get-VpnLikeAdapter([object]$Adapter) {
    $text = "$($Adapter.Name) $($Adapter.InterfaceDescription)"
    return $text -match '(?i)vpn|wireguard|openvpn|tap|tun|ppp|anyconnect|forti|globalprotect'
}

$errors = [System.Collections.Generic.List[string]]::new()
try {
    $adapters = @(Get-NetAdapter -ErrorAction Stop | Where-Object Status -ne 'Disabled' |
        Select-Object Name, InterfaceDescription, InterfaceIndex, Status, LinkSpeed, MacAddress)
    $dns = @(Get-DnsClientServerAddress -AddressFamily IPv4,IPv6 -ErrorAction Stop |
        Where-Object { $_.ServerAddresses.Count -gt 0 } |
        Select-Object InterfaceAlias, InterfaceIndex, AddressFamily, ServerAddresses)
    $routes = @(Get-NetRoute -AddressFamily IPv4,IPv6 -ErrorAction Stop |
        Where-Object { $_.State -eq 'Alive' -and $_.NextHop } |
        Select-Object DestinationPrefix, NextHop, InterfaceAlias, InterfaceIndex, RouteMetric)
} catch {
    $errors.Add($_.Exception.Message)
    $adapters = @(); $dns = @(); $routes = @()
}

[pscustomobject]@{
    VpnAdapters = @($adapters | Where-Object { Get-VpnLikeAdapter $_ })
    Adapters = $adapters
    DnsServers = $dns
    ActiveRoutes = $routes
    Errors = @($errors)
    GeneratedUtc = [DateTime]::UtcNow.ToString('o')
}
