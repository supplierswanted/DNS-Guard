[CmdletBinding()]
param([int]$Port = 5354)

$ErrorActionPreference = 'Continue'
$service = Get-Service -Name RogerfabDNSGuard -ErrorAction SilentlyContinue
$udp = @(Get-NetUDPEndpoint -LocalPort $Port -ErrorAction SilentlyContinue)
$tcp = @(Get-NetTCPConnection -LocalPort $Port -ErrorAction SilentlyContinue)
$ownerPids = @($udp.OwningProcess + $tcp.OwningProcess | Sort-Object -Unique | Where-Object { $_ })
$ownerDetails = @($ownerPids | ForEach-Object {
    Get-CimInstance Win32_Process -Filter "ProcessId = $_" -ErrorAction SilentlyContinue |
        Select-Object ProcessId,Name,ExecutablePath,CommandLine
})
$ownerServices = @($ownerPids | ForEach-Object {
    Get-CimInstance Win32_Service -Filter "ProcessId = $_" -ErrorAction SilentlyContinue |
        Select-Object Name,DisplayName,State,StartMode,ProcessId
})

[pscustomobject]@{
    Port = $Port
    ServiceStatus = if ($service) { $service.Status } else { 'NotInstalledOrInaccessible' }
    ServiceStartType = if ($service) { $service.StartType } else { 'Unknown' }
    UdpListeners = $udp.Count
    TcpListeners = $tcp.Count
    UdpOwners = @($udp | Select-Object -ExpandProperty OwningProcess -Unique)
    TcpOwners = @($tcp | Select-Object -ExpandProperty OwningProcess -Unique)
    OwnerDetails = $ownerDetails
    OwnerServices = $ownerServices
}

Write-Host "Read-only check completed. No service, firewall, DNS, or adapter settings were changed."
