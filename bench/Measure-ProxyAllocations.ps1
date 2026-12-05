param(
    [Parameter(Mandatory)][string]$Executable,
    [ValidateRange(1,100000)][int]$Requests = 1000,
    [ValidateRange(1,10)][int]$Repeats = 3
)
$ErrorActionPreference = 'Stop'
$Executable = (Resolve-Path -LiteralPath $Executable).Path
$root = Join-Path ([IO.Path]::GetTempPath()) ('dns-proxy-allocation-bench-' + [guid]::NewGuid().ToString('N'))

function New-DnsQuery([int]$Id, [string]$Name) {
    $packet = [Collections.Generic.List[byte]]::new()
    $packet.Add([byte](($Id -shr 8) -band 0xff))
    $packet.Add([byte]($Id -band 0xff))
    $packet.AddRange([byte[]](1,0,0,1,0,0,0,0,0,0))
    foreach ($label in $Name.Split('.')) {
        $bytes = [Text.Encoding]::ASCII.GetBytes($label)
        $packet.Add([byte]$bytes.Length)
        $packet.AddRange($bytes)
    }
    $packet.AddRange([byte[]](0,0,1,0,1))
    return ,$packet.ToArray()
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

function Stop-OwnedProcess($Process) {
    if ($null -eq $Process) { return }
    if (-not $Process.HasExited) {
        Stop-Process -Id $Process.Id -Force
        [void]$Process.WaitForExit(5000)
    }
    $Process.Dispose()
}

function Invoke-Scenario([bool]$Blocked, [int]$Repeat) {
    $runName = if ($Blocked) { 'blocked' } else { 'forward' }
    $runRoot = Join-Path $root ($runName + "-$Repeat")
    New-Item -ItemType Directory -Path $runRoot | Out-Null
    $upstream = $null
    $client = $null
    $process = $null
    try {
        $upstream = [Net.Sockets.UdpClient]::new(
            [Net.IPEndPoint]::new([Net.IPAddress]::Loopback, 0))
        $upstream.Client.ReceiveTimeout = 3000
        $upstreamPort = ([Net.IPEndPoint]$upstream.Client.LocalEndPoint).Port
        $reservation = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
        $reservation.Start()
        $listenPort = ([Net.IPEndPoint]$reservation.LocalEndpoint).Port
        $reservation.Stop()
        [IO.File]::WriteAllText((Join-Path $runRoot 'blocked.txt'),
            $(if ($Blocked) { "blocked.example`n" } else { '' }))
        [IO.File]::WriteAllText((Join-Path $runRoot 'allowed.txt'), '')
        $config = Join-Path $runRoot 'probe.conf'
        $settings = @(
            'listen_ipv4=127.0.0.1',
            "listen_port=$listenPort",
            'upstream_ipv4=127.0.0.1',
            "upstream_port=$upstreamPort",
            'timeout_ms=1000',
            'workers=4',
            'queue_capacity=64',
            'blocklist=blocked.txt',
            'allowlist=allowed.txt'
        )
        [IO.File]::WriteAllLines($config, $settings, [Text.Encoding]::ASCII)
        $startInfo = [Diagnostics.ProcessStartInfo]::new()
        $startInfo.FileName = $Executable
        $startInfo.Arguments = "`"$config`""
        $startInfo.UseShellExecute = $false
        $startInfo.CreateNoWindow = $true
        $startInfo.RedirectStandardInput = $true
        $startInfo.RedirectStandardOutput = $true
        $process = [Diagnostics.Process]::new()
        $process.StartInfo = $startInfo
        if (-not $process.Start()) { throw 'Allocation probe failed to start.' }
        $readyTask = $process.StandardOutput.ReadLineAsync()
        if (-not $readyTask.Wait(5000) -or $readyTask.Result -ne 'READY') {
            throw 'Allocation probe did not report readiness.'
        }

        $client = [Net.Sockets.UdpClient]::new(
            [Net.IPEndPoint]::new([Net.IPAddress]::Loopback, 0))
        $client.Client.ReceiveTimeout = 3000
        for ($index = 0; $index -lt $Requests; $index++) {
            $name = if ($Blocked) { 'blocked.example' } else { 'alloc.example' }
            $query = New-DnsQuery $index $name
            [void]$client.Send($query, $query.Length, '127.0.0.1', $listenPort)
            if (-not $Blocked) {
                $peer = [Net.IPEndPoint]::new([Net.IPAddress]::Any, 0)
                $forwarded = Receive-UpstreamPacket $upstream ([ref]$peer)
                $reply = [byte[]]$forwarded.Clone()
                $reply[2] = 0x81
                $reply[3] = 0x80
                [void]$upstream.Send($reply, $reply.Length, $peer)
            }
            $responsePeer = [Net.IPEndPoint]::new([Net.IPAddress]::Any, 0)
            $response = $client.Receive([ref]$responsePeer)
            $expected = if ($Blocked) { 5 } else { 0 }
            if ($response.Length -lt 12 -or $response[0] -ne $query[0] -or
                $response[1] -ne $query[1] -or ($response[3] -band 0x0f) -ne $expected) {
                throw "Allocation probe DNS response $index failed validation."
            }
        }
        $process.StandardInput.WriteLine()
        $process.StandardInput.Flush()
        if (-not $process.WaitForExit(10000)) { throw 'Allocation probe did not stop after the input signal.' }
        $stats = $process.StandardOutput.ReadToEnd().Trim()
        if ($process.ExitCode -ne 0 -or $stats -notmatch '^allocations=\d+ requested_bytes=\d+ buffers_65536=\d+$') {
            throw "Allocation probe failed: $stats"
        }
        $fields = @{}
        foreach ($field in ($stats -split '\s+')) {
            $key, $value = $field -split '=', 2
            $fields[$key] = [long]$value
        }
        return [pscustomobject]@{
            scenario = if ($Blocked) { 'blocked_udp' } else { 'forward_udp' }
            repeat = $Repeat
            requests = $Requests
            allocations = $fields.allocations
            requested_bytes = $fields.requested_bytes
            buffers_65536 = $fields.buffers_65536
        }
    } finally {
        Stop-OwnedProcess $process
        if ($client) { $client.Dispose() }
        if ($upstream) { $upstream.Dispose() }
    }
}

New-Item -ItemType Directory -Path $root | Out-Null
try {
    $results = [Collections.Generic.List[object]]::new()
    foreach ($blocked in @($false, $true)) {
        for ($repeat = 1; $repeat -le $Repeats; $repeat++) {
            $results.Add((Invoke-Scenario $blocked $repeat))
        }
    }
    [pscustomobject]@{
        method = 'Isolated allocation probe; sequential loopback UDP only; no external resolver traffic.'
        results = $results
    } | ConvertTo-Json -Depth 4
} finally {
    $safeRoot = [IO.Path]::GetFullPath($root)
    $tempRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
    if (-not $safeRoot.StartsWith($tempRoot, [StringComparison]::OrdinalIgnoreCase) -or
        -not ([IO.Path]::GetFileName($safeRoot)).StartsWith('dns-proxy-allocation-bench-')) {
        throw 'Unsafe allocation-benchmark cleanup path.'
    }
    Remove-Item -LiteralPath $safeRoot -Recurse -Force
}
