param(
    [Parameter(Mandatory)][string]$Executable,
    [ValidateRange(1,100000)][int]$Requests = 2000
)
$ErrorActionPreference = 'Stop'
$Executable = (Resolve-Path -LiteralPath $Executable).Path
$root = Join-Path ([IO.Path]::GetTempPath()) ('dns-proxy-forward-bench-' + [guid]::NewGuid().ToString('N'))

function New-DnsQuery([int]$Id) {
    $name = "bench$Id.example"
    $packet = [Collections.Generic.List[byte]]::new()
    $packet.Add([byte](($Id -shr 8) -band 0xff))
    $packet.Add([byte]($Id -band 0xff))
    $packet.AddRange([byte[]](1,0,0,1,0,0,0,0,0,0))
    foreach ($label in $name.Split('.')) {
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

function Get-Percentile([double[]]$Values, [double]$Fraction) {
    $sorted = @($Values | Sort-Object)
    if (-not $sorted.Count) { return 0.0 }
    $index = [int][Math]::Floor(($sorted.Count - 1) * $Fraction)
    return [double]$sorted[$index]
}

function Stop-OwnedProcess($Process) {
    if ($null -eq $Process) { return }
    $Process.Refresh()
    if (-not $Process.HasExited) {
        Stop-Process -Id $Process.Id -Force
        [void]$Process.WaitForExit(5000)
    }
    $Process.Dispose()
}

New-Item -ItemType Directory -Path $root | Out-Null
$guard = $null
$upstream = $null
$client = $null
try {
    $upstream = [Net.Sockets.UdpClient]::new(
        [Net.IPEndPoint]::new([Net.IPAddress]::Loopback, 0))
    $upstream.Client.ReceiveTimeout = 3000
    $upstreamPort = ([Net.IPEndPoint]$upstream.Client.LocalEndPoint).Port
    $reservation = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
    $reservation.Start()
    $listenPort = ([Net.IPEndPoint]$reservation.LocalEndpoint).Port
    $reservation.Stop()
    [IO.File]::WriteAllText((Join-Path $root 'blocked.txt'), '')
    [IO.File]::WriteAllText((Join-Path $root 'allowed.txt'), '')
    $config = Join-Path $root 'bench.conf'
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
    $guard = Start-Process -FilePath $Executable -ArgumentList @("`"$config`"") -PassThru `
        -WindowStyle Hidden -RedirectStandardOutput (Join-Path $root 'guard.out') `
        -RedirectStandardError (Join-Path $root 'guard.err')

    $ready = $false
    for ($attempt = 0; $attempt -lt 50; $attempt++) {
        $guard.Refresh()
        if ($guard.HasExited) {
            throw "Guard exited before measurement. $(Get-Content (Join-Path $root 'guard.err') -Raw)"
        }
        $probe = [Net.Sockets.TcpClient]::new()
        try { $probe.Connect('127.0.0.1', $listenPort); $ready = $true; break }
        catch { Start-Sleep -Milliseconds 100 }
        finally { $probe.Dispose() }
    }
    if (-not $ready) { throw 'Guard did not open its loopback listener.' }

    $client = [Net.Sockets.UdpClient]::new(
        [Net.IPEndPoint]::new([Net.IPAddress]::Loopback, 0))
    $client.Client.ReceiveTimeout = 3000
    $latencies = [Collections.Generic.List[double]]::new()
    $started = [Diagnostics.Stopwatch]::StartNew()
    for ($index = 0; $index -lt $Requests; $index++) {
        $query = New-DnsQuery $index
        $timer = [Diagnostics.Stopwatch]::StartNew()
        [void]$client.Send($query, $query.Length, '127.0.0.1', $listenPort)
        $peer = [Net.IPEndPoint]::new([Net.IPAddress]::Any, 0)
        $forwarded = Receive-UpstreamPacket $upstream ([ref]$peer)
        if ($forwarded.Length -lt 12) { throw 'Guard forwarded a truncated DNS query.' }
        $reply = [byte[]]$forwarded.Clone()
        $reply[2] = 0x81
        $reply[3] = 0x80
        [void]$upstream.Send($reply, $reply.Length, $peer)
        $responsePeer = [Net.IPEndPoint]::new([Net.IPAddress]::Any, 0)
        $response = $client.Receive([ref]$responsePeer)
        $timer.Stop()
        if ($response.Length -lt 12 -or $response[0] -ne $query[0] -or
            $response[1] -ne $query[1] -or -not ($response[2] -band 0x80) -or
            ($response[3] -band 0x0f) -ne 0) {
            throw "Forwarding response $index failed correlation or RCODE validation."
        }
        for ($offset = 12; $offset -lt $query.Length; $offset++) {
            if ($response[$offset] -ne $query[$offset]) {
                throw "Forwarding response $index returned a different question."
            }
        }
        $latencies.Add($timer.Elapsed.TotalMilliseconds)
    }
    $started.Stop()
    $guard.Refresh()
    if ($guard.HasExited) { throw "Guard exited during benchmark with code $($guard.ExitCode)." }
    $hasher = [Security.Cryptography.SHA256]::Create()
    try {
        $digest = [BitConverter]::ToString($hasher.ComputeHash([IO.File]::ReadAllBytes($Executable)))
        $sha = $digest.Replace('-', '').ToLowerInvariant()
    } finally { $hasher.Dispose() }
    [pscustomobject]@{
        workload = 'sequential IPv4 UDP forwarding to a loopback fake upstream'
        requests = $Requests
        successful = $latencies.Count
        failed = 0
        elapsed_seconds = [Math]::Round($started.Elapsed.TotalSeconds, 6)
        successful_per_second = [Math]::Round($Requests / $started.Elapsed.TotalSeconds, 2)
        latency_ms = @{
            p50 = [Math]::Round((Get-Percentile $latencies.ToArray() 0.50), 4)
            p95 = [Math]::Round((Get-Percentile $latencies.ToArray() 0.95), 4)
            p99 = [Math]::Round((Get-Percentile $latencies.ToArray() 0.99), 4)
        }
        executable_sha256 = $sha
        system_dns_changed = $false
        upstream = '127.0.0.1 fake peer; no public resolver traffic'
    } | ConvertTo-Json -Depth 4
} finally {
    Stop-OwnedProcess $guard
    if ($client) { $client.Dispose() }
    if ($upstream) { $upstream.Dispose() }
    $safeRoot = [IO.Path]::GetFullPath($root)
    $tempRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
    if (-not $safeRoot.StartsWith($tempRoot, [StringComparison]::OrdinalIgnoreCase) -or
        -not ([IO.Path]::GetFileName($safeRoot)).StartsWith('dns-proxy-forward-bench-')) {
        throw 'Unsafe benchmark cleanup path.'
    }
    Remove-Item -LiteralPath $safeRoot -Recurse -Force
}
