[CmdletBinding()]
param([ValidateRange(1,65535)][int]$Port = 55353)

$ErrorActionPreference = 'Stop'
$udp = [System.Net.Sockets.UdpClient]::new()
$udp.Client.Bind([System.Net.IPEndPoint]::new([System.Net.IPAddress]::Loopback,$Port))
$remote = [System.Net.IPEndPoint]::new([System.Net.IPAddress]::Any,0)
Write-Host "Test DNS upstream listening on 127.0.0.1:$Port (Ctrl+C to stop)"

try {
    while ($true) {
        $packet = $udp.Receive([ref]$remote)
        if ($packet.Length -lt 12) { continue }

        $reply = [byte[]]::new($packet.Length)
        [Array]::Copy($packet,$reply,$packet.Length)
        $reply[2] = $reply[2] -bor 0x80 # QR: response
        $reply[3] = ($reply[3] -band 0x0F) -bor 0x80 # RA, preserve RCODE
        $reply[6] = 0; $reply[7] = 0 # ANCOUNT
        $reply[8] = 0; $reply[9] = 0 # NSCOUNT
        $reply[10] = 0; $reply[11] = 0 # ARCOUNT
        [void]$udp.Send($reply,$reply.Length,$remote)
    }
}
finally {
    $udp.Dispose()
}
