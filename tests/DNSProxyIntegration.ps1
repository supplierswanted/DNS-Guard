param([Parameter(Mandatory)][string]$Executable)
$ErrorActionPreference = 'Stop'
$Executable = (Resolve-Path -LiteralPath $Executable).Path
$root = Join-Path ([IO.Path]::GetTempPath()) ('dns-proxy-integration-' + [guid]::NewGuid().ToString('N'))

function New-DnsQuery([string]$Name, [int]$Id = 0x1234, [int]$Type = 1) {
    $packet = [Collections.Generic.List[byte]]::new()
    $packet.Add([byte](($Id -shr 8) -band 0xff))
    $packet.Add([byte]($Id -band 0xff))
    $packet.AddRange([byte[]](1,0,0,1,0,0,0,0,0,0))
    foreach ($label in $Name.TrimEnd('.').Split('.')) {
        $bytes = [Text.Encoding]::ASCII.GetBytes($label)
        if ($bytes.Length -lt 1 -or $bytes.Length -gt 63) { throw "Invalid test label: $label" }
        $packet.Add([byte]$bytes.Length)
        $packet.AddRange($bytes)
    }
    $packet.AddRange([byte[]](0,($Type -shr 8),($Type -band 0xff),0,1))
    return ,$packet.ToArray()
}

function New-DnsReply([byte[]]$Query, [bool]$Truncated = $false, [bool]$QuestionMismatch = $false) {
    $reply = [byte[]]$Query.Clone()
    $reply[2] = if ($Truncated) { 0x83 } else { 0x81 }
    $reply[3] = 0x80
    if ($QuestionMismatch) { $reply[13] = $reply[13] -bxor 1 }
    return ,$reply
}

function Get-FreeUdpPort {
    $socket = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([Net.IPAddress]::Loopback, 0))
    try { return ([Net.IPEndPoint]$socket.Client.LocalEndPoint).Port }
    finally { $socket.Dispose() }
}

function Start-Guard([int]$UpstreamPort, [int]$ListenPort, [int]$TimeoutMs = 400,
                     [int]$SecondaryPort = 0) {
    $runRoot = Join-Path $root "run-$ListenPort"
    New-Item -ItemType Directory -Path $runRoot | Out-Null
    Copy-Item -LiteralPath (Join-Path $root 'blocked.txt') -Destination $runRoot
    Copy-Item -LiteralPath (Join-Path $root 'allowed.txt') -Destination $runRoot
    $lines = @(
        'listen_ipv4=127.0.0.1',
        "listen_port=$ListenPort",
        'upstream_ipv4=127.0.0.1',
        "upstream_port=$UpstreamPort",
        "timeout_ms=$TimeoutMs",
        'workers=2',
        'queue_capacity=16',
        'blocklist=blocked.txt',
        'allowlist=allowed.txt'
    )
    if ($SecondaryPort) {
        $lines += 'secondary_upstream_ipv4=127.0.0.1'
        $lines += "secondary_upstream_port=$SecondaryPort"
    }
    $config = Join-Path $runRoot 'guard.conf'
    [IO.File]::WriteAllLines($config, $lines, [Text.Encoding]::ASCII)
    $stdout = Join-Path $runRoot 'guard.out'
    $stderr = Join-Path $runRoot 'guard.err'
    $process = Start-Process -FilePath $Executable -ArgumentList @("`"$config`"") `
        -PassThru -WindowStyle Hidden -RedirectStandardOutput $stdout -RedirectStandardError $stderr
    try {
        $ready = $false
        for ($attempt = 0; $attempt -lt 50; $attempt++) {
            $process.Refresh()
            if ($process.HasExited) {
                $detail = if (Test-Path $stderr) { Get-Content -LiteralPath $stderr -Raw } else { '' }
                throw "Guard exited with code $($process.ExitCode): $detail"
            }
            $probe = [Net.Sockets.TcpClient]::new()
            try {
                $probe.Connect('127.0.0.1', $ListenPort)
                $ready = $true
                break
            } catch {
                Start-Sleep -Milliseconds 100
            } finally { $probe.Dispose() }
        }
        if (-not $ready) { throw 'Guard did not open its loopback listener.' }
        return $process
    } catch {
        Stop-Guard $process
        throw
    }
}

function Stop-Guard($Process) {
    if ($null -eq $Process) { return }
    $Process.Refresh()
    if (-not $Process.HasExited) {
        Stop-Process -Id $Process.Id -Force
        if (-not $Process.WaitForExit(3000)) { throw 'Guard process did not stop.' }
    }
    $Process.Dispose()
}

function Read-Exact($Stream, [int]$Count) {
    $buffer = [byte[]]::new($Count)
    $offset = 0
    while ($offset -lt $Count) {
        $read = $Stream.Read($buffer, $offset, $Count - $offset)
        if ($read -eq 0) { throw 'TCP DNS frame ended early.' }
        $offset += $read
    }
    return ,$buffer
}

function Receive-UpstreamPacket($Socket, [ref]$Peer) {
    for ($retry = 0; $retry -lt 8; $retry++) {
        try { return ,$Socket.Receive($Peer) }
        catch [Net.Sockets.SocketException] {
            if ($_.Exception.SocketErrorCode -ne [Net.Sockets.SocketError]::ConnectionReset) { throw }
        }
    }
    throw 'Too many stale UDP connection-reset notifications.'
}

function Assert-Rcode([byte[]]$Packet, [int]$Expected, [string]$Context) {
    if ($Packet.Length -lt 12 -or (($Packet[3] -band 0x0f) -ne $Expected)) {
        $actual = if ($Packet.Length -ge 12) { $Packet[3] -band 0x0f } else { 'short response' }
        throw "$Context returned $actual; expected RCODE $Expected."
    }
}

function Assert-Question([byte[]]$Answer, [byte[]]$Query, [string]$Context) {
    if ($Answer.Length -lt $Query.Length) { throw "$Context returned a shortened question." }
    for ($index = 12; $index -lt $Query.Length; $index++) {
        if ($Answer[$index] -ne $Query[$index]) {
            throw "$Context returned a different DNS question."
        }
    }
}

New-Item -ItemType Directory -Path $root | Out-Null
$guard = $null
$secondaryGuard = $null
$upstreamUdp = $null
$upstreamTcp = $null
$secondaryUdp = $null
$stage = 'initializing'
try {
    [IO.File]::WriteAllText((Join-Path $root 'blocked.txt'), "blocked.example`n")
    [IO.File]::WriteAllText((Join-Path $root 'allowed.txt'), '')

    $upstreamTcp = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
    $upstreamTcp.Start()
    $upstreamPort = ([Net.IPEndPoint]$upstreamTcp.LocalEndpoint).Port
    $upstreamUdp = [Net.Sockets.UdpClient]::new(
        [Net.IPEndPoint]::new([Net.IPAddress]::Loopback, $upstreamPort))
    $upstreamUdp.Client.ReceiveTimeout = 2500
    $upstreamTcp.Server.ReceiveTimeout = 2500
    $listenPort = Get-FreeUdpPort
    $guard = Start-Guard $upstreamPort $listenPort

    $client = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([Net.IPAddress]::Loopback, 0))
    try {
        $client.Client.ReceiveTimeout = 2500
        $responsePeer = [Net.IPEndPoint]::new([Net.IPAddress]::Any, 0)
        $stage = 'wrong-question UDP correlation'
        $query = New-DnsQuery 'wrongquestion.example'
        [void]$client.Send($query, $query.Length, '127.0.0.1', $listenPort)
        $peer = [Net.IPEndPoint]::new([Net.IPAddress]::Any, 0)
        $forwarded = Receive-UpstreamPacket $upstreamUdp ([ref]$peer)
        $wrongQuestion = New-DnsReply $forwarded $false $true
        [void]$upstreamUdp.Send($wrongQuestion, $wrongQuestion.Length, $peer)
        $valid = New-DnsReply $forwarded
        [void]$upstreamUdp.Send($valid, $valid.Length, $peer)
        $response = $client.Receive([ref]$responsePeer)
        Assert-Rcode $response 0 'Wrong-question followed by valid UDP reply'
        Assert-Question $response $query 'Wrong-question retry'

        $stage = 'truncated UDP TCP fallback'
        $query = New-DnsQuery 'truncated.example'
        [void]$client.Send($query, $query.Length, '127.0.0.1', $listenPort)
        $forwarded = Receive-UpstreamPacket $upstreamUdp ([ref]$peer)
        $truncated = New-DnsReply $forwarded $true
        [void]$upstreamUdp.Send($truncated, $truncated.Length, $peer)
        $accept = $upstreamTcp.AcceptTcpClientAsync()
        if (-not $accept.Wait(2500)) { throw 'Truncated UDP reply did not retry over TCP.' }
        $tcpPeer = $accept.Result
        try {
            $stream = $tcpPeer.GetStream()
            $length = Read-Exact $stream 2
            $size = ($length[0] -shl 8) -bor $length[1]
            $tcpQuery = Read-Exact $stream $size
            $tcpReply = New-DnsReply $tcpQuery
            $frame = [byte[]]::new($tcpReply.Length + 2)
            $frame[0] = [byte]($tcpReply.Length -shr 8)
            $frame[1] = [byte]($tcpReply.Length -band 0xff)
            [Array]::Copy($tcpReply, 0, $frame, 2, $tcpReply.Length)
            $stream.Write($frame, 0, $frame.Length)
        } finally { $tcpPeer.Dispose() }
        $response = $client.Receive([ref]$responsePeer)
        Assert-Rcode $response 0 'TCP retry after truncated UDP reply'
        if ($response[2] -band 0x02) { throw 'Complete TCP response remained marked truncated.' }

        $stage = 'upstream timeout and late response'
        $query = New-DnsQuery 'timeout.example' 0x5432
        $client.Client.ReceiveTimeout = 2500
        [void]$client.Send($query, $query.Length, '127.0.0.1', $listenPort)
        $timedOutPeer = [Net.IPEndPoint]::new([Net.IPAddress]::Any, 0)
        $timedOutForwarded = Receive-UpstreamPacket $upstreamUdp ([ref]$timedOutPeer)
        $stage = 'waiting for SERVFAIL after upstream timeout'
        $response = $client.Receive([ref]$responsePeer)
        Assert-Rcode $response 2 'Upstream timeout'
        $late = New-DnsReply $timedOutForwarded
        [void]$upstreamUdp.Send($late, $late.Length, $timedOutPeer)

        $stage = 'query after a late response'
        $query = New-DnsQuery 'after-timeout.example' 0x5432
        [void]$client.Send($query, $query.Length, '127.0.0.1', $listenPort)
        $forwarded = Receive-UpstreamPacket $upstreamUdp ([ref]$peer)
        $valid = New-DnsReply $forwarded
        [void]$upstreamUdp.Send($valid, $valid.Length, $peer)
        $response = $client.Receive([ref]$responsePeer)
        Assert-Rcode $response 0 'Query after timeout'
        Assert-Question $response $query 'Query after late response'
    } finally { $client.Dispose() }

    $stage = 'secondary upstream failover'
    $secondaryUdp = [Net.Sockets.UdpClient]::new(
        [Net.IPEndPoint]::new([Net.IPAddress]::Loopback, 0))
    $secondaryUdp.Client.ReceiveTimeout = 2500
    $silentPrimaryPort = Get-FreeUdpPort
    $failoverPort = Get-FreeUdpPort
    $secondaryGuard = Start-Guard $silentPrimaryPort $failoverPort 250 `
        ([Net.IPEndPoint]$secondaryUdp.Client.LocalEndPoint).Port
    $client = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([Net.IPAddress]::Loopback, 0))
    try {
        $client.Client.ReceiveTimeout = 2500
        $query = New-DnsQuery 'failover.example'
        [void]$client.Send($query, $query.Length, '127.0.0.1', $failoverPort)
        $peer = [Net.IPEndPoint]::new([Net.IPAddress]::Any, 0)
        $forwarded = Receive-UpstreamPacket $secondaryUdp ([ref]$peer)
        $reply = New-DnsReply $forwarded
        [void]$secondaryUdp.Send($reply, $reply.Length, $peer)
        $responsePeer = [Net.IPEndPoint]::new([Net.IPAddress]::Any, 0)
        $response = $client.Receive([ref]$responsePeer)
        Assert-Rcode $response 0 'Secondary-upstream failover'
    } finally { $client.Dispose() }

    $stage = 'completed'
    Write-Output 'DNS integration checks passed: reply matching, truncation fallback, timeout/recovery, and secondary failover.'
} catch {
    throw "DNS integration phase '$stage' failed: $($_.Exception.Message)"
} finally {
    try { Stop-Guard $secondaryGuard }
    finally {
        try { Stop-Guard $guard }
        finally {
            if ($upstreamUdp) { $upstreamUdp.Dispose() }
            if ($upstreamTcp) { $upstreamTcp.Stop() }
            if ($secondaryUdp) { $secondaryUdp.Dispose() }
            $safeRoot = [IO.Path]::GetFullPath($root)
            $tempRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
            if (-not $safeRoot.StartsWith($tempRoot, [StringComparison]::OrdinalIgnoreCase) -or
                -not ([IO.Path]::GetFileName($safeRoot)).StartsWith('dns-proxy-integration-')) {
                throw 'Unsafe integration cleanup path.'
            }
            Remove-Item -LiteralPath $safeRoot -Recurse -Force
        }
    }
}
