param([Parameter(Mandatory)][string]$Executable)
$ErrorActionPreference = 'Stop'
$tempRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$root = [IO.Path]::GetFullPath((Join-Path $tempRoot ("dns-guard-native-" + [guid]::NewGuid().ToString('N'))))
if (-not $root.StartsWith($tempRoot,[StringComparison]::OrdinalIgnoreCase) -or
    -not ([IO.Path]::GetFileName($root)).StartsWith('dns-guard-native-')) {
    throw 'Unsafe temporary test directory.'
}
$probe = Join-Path $PSScriptRoot '..\scripts\Test-DNSGuard.ps1'
$upstream = $null
$upstreamTcp = $null
$server = $null
function Read-Exactly($stream, [int]$count) {
    $buffer = [byte[]]::new($count)
    $offset = 0
    while ($offset -lt $count) {
        $read = $stream.Read($buffer,$offset,$count-$offset)
        if ($read -eq 0) { throw 'TCP DNS frame ended early.' }
        $offset += $read
    }
    return ,$buffer
}
function Answer($request) {
    $answer = [Collections.Generic.List[byte]]::new()
    $answer.AddRange([byte[]]$request)
    $answer[2] = 0x81; $answer[3] = 0x80; $answer[7] = 1
    $answer.AddRange([byte[]](0xc0,12,0,1,0,1,0,0,0,30,0,4,1,2,3,4))
    return ,$answer.ToArray()
}
New-Item -ItemType Directory -Path $root | Out-Null
try {
    $upstream = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([Net.IPAddress]::Loopback, 0))
    $upstream.Client.ReceiveTimeout = 2000
    $upstreamPort = ([Net.IPEndPoint]$upstream.Client.LocalEndPoint).Port
    $upstreamTcp = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,$upstreamPort)
    $upstreamTcp.Start()
    $reservation = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
    $reservation.Start()
    $port = ([Net.IPEndPoint]$reservation.LocalEndpoint).Port
    $reservation.Stop()
    if ($port -eq $upstreamPort) { throw 'Listener and upstream port collided.' }
    [IO.File]::WriteAllText((Join-Path $root 'blocked.txt'), "blocked.example`n")
    $config = Join-Path $root 'proxy.conf'
    [IO.File]::WriteAllText($config, "listen_port=$port`nlisten_ipv6_port=$port`nupstream_ipv4=127.0.0.1`nupstream_port=$upstreamPort`ntimeout_ms=500`nblocklist=blocked.txt`n")
    $server = Start-Process -FilePath $Executable -ArgumentList @("`"$config`"") -PassThru -WindowStyle Hidden
    $ready = $false
    for ($attempt = 0; $attempt -lt 30; $attempt++) {
        if ($server.HasExited) { throw "Guard exited with code $($server.ExitCode)." }
        try {
            $result = & $probe -Name blocked.example -Port $port
            if ($result.Status -eq 'REFUSED') { $ready = $true; break }
        } catch { Start-Sleep -Milliseconds 100 }
    }
    if (-not $ready) { throw 'Guard did not start on loopback.' }

    foreach ($address in @('127.0.0.1','::1')) {
        foreach ($tcp in @($false,$true)) {
            $result = & $probe -Name blocked.example -Server $address -Port $port -Tcp:$tcp
            if ($result.Status -ne 'REFUSED' -or $result.Answers -ne 0) {
                throw "Blocked DNS failed over $address TCP=$tcp."
            }
        }
    }

    $packet = [byte[]](0x12,0x34,1,0,0,1,0,0,0,0,0,0,7,97,108,108,111,119,101,100,
                       7,101,120,97,109,112,108,101,0,0,1,0,1)
    $client = [Net.Sockets.UdpClient]::new([Net.Sockets.AddressFamily]::InterNetwork)
    try {
        $client.Client.ReceiveTimeout = 2000
        $client.Connect('127.0.0.1',$port)
        [void]$client.Send($packet,$packet.Length)
        $peer = [Net.IPEndPoint]::new([Net.IPAddress]::Any,0)
        $forwarded = $upstream.Receive([ref]$peer)
        if ($forwarded.Length -ne $packet.Length -or $forwarded[2] -ne 1) {
            throw 'Allowed DNS query was not forwarded.'
        }
        $stale = Answer $forwarded
        $stale[0] = [byte]($stale[0] -bxor 1)
        [void]$upstream.Send($stale,$stale.Length,$peer)
        Start-Sleep -Milliseconds 50
        $bytes = Answer $forwarded
        [void]$upstream.Send($bytes,$bytes.Length,$peer)
        $replyPeer = [Net.IPEndPoint]::new([Net.IPAddress]::Any,0)
        $reply = $client.Receive([ref]$replyPeer)
        if ($reply.Length -ne $bytes.Length -or $reply[0] -ne 0x12 -or $reply[1] -ne 0x34 -or
            $reply[3] -ne 0x80 -or $reply[7] -ne 1) { throw 'Allowed DNS reply was invalid.' }

        $client.Client.ReceiveTimeout = 200
        [void]$client.Send([byte[]](0,1,2),3)
        try {
            [void]$client.Receive([ref]$replyPeer)
            throw 'Malformed DNS packet received a reply.'
        } catch [Net.Sockets.SocketException] {
            if ($_.Exception.SocketErrorCode -ne [Net.Sockets.SocketError]::TimedOut) { throw }
        }
    } finally { $client.Dispose() }

    $clientTcp = [Net.Sockets.TcpClient]::new()
    $forwardTcp = $null
    try {
        $tcpPacket = [byte[]]$packet.Clone()
        [Text.Encoding]::ASCII.GetBytes('passing').CopyTo($tcpPacket,13)
        $clientTcp.ReceiveTimeout = 2000
        $clientTcp.Connect('127.0.0.1',$port)
        $stream = $clientTcp.GetStream()
        $stream.Write([byte[]](0,$tcpPacket.Length),0,2)
        $stream.Write($tcpPacket,0,$tcpPacket.Length)
        $accept = $upstreamTcp.AcceptTcpClientAsync()
        if (-not $accept.Wait(2000)) { throw 'Allowed TCP query did not reach upstream.' }
        $forwardTcp = $accept.Result
        $forwardTcp.ReceiveTimeout = 2000
        $upstreamStream = $forwardTcp.GetStream()
        $length = Read-Exactly $upstreamStream 2
        $size = ($length[0] -shl 8) -bor $length[1]
        $forwarded = Read-Exactly $upstreamStream $size
        if ($size -ne $tcpPacket.Length -or $forwarded[2] -ne 1) {
            throw 'Allowed TCP DNS query was not forwarded.'
        }
        $bytes = Answer $forwarded
        $upstreamStream.Write([byte[]]([byte]($bytes.Length -shr 8),[byte]$bytes.Length),0,2)
        $upstreamStream.Write($bytes,0,$bytes.Length)
        $length = Read-Exactly $stream 2
        $size = ($length[0] -shl 8) -bor $length[1]
        $reply = Read-Exactly $stream $size
        if ($size -ne $bytes.Length -or $reply[0] -ne 0x12 -or $reply[1] -ne 0x34 -or
            $reply[3] -ne 0x80 -or $reply[7] -ne 1) { throw 'Allowed TCP DNS reply was invalid.' }
    } finally {
        if ($forwardTcp) { $forwardTcp.Dispose() }
        $clientTcp.Dispose()
    }
    Write-Output 'Native UDP/TCP IPv4/IPv6 block, UDP/TCP allow, and malformed-packet checks passed.'
} finally {
    if ($server) {
        $server.Refresh()
        if (-not $server.HasExited) { Stop-Process -Id $server.Id -Force; $server.WaitForExit() }
        $server.Dispose()
    }
    if ($upstream) { $upstream.Dispose() }
    if ($upstreamTcp) { $upstreamTcp.Stop() }
    Remove-Item -LiteralPath $root -Recurse -Force
}
