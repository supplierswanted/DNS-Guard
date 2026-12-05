param(
    [string]$Destination,
    [string[]]$SourceUrl,
    [string]$SourceFile,
    [ValidateSet('malware','phishing','ads_trackers','adult','social_media','gambling','newly_registered','cryptomining')]
    [string]$Category,
    [string]$Config,
    [string]$Executable,
    [switch]$AllConfiguredCategories,
    [ValidateRange(1,1000000)][int]$MinEntries = 100,
    [switch]$Rollback
)
$ErrorActionPreference = 'Stop'
function Get-Sha256([string]$Path) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $stream = [IO.File]::OpenRead($Path)
        try { return ([BitConverter]::ToString($sha.ComputeHash($stream))).Replace('-', '') }
        finally { $stream.Dispose() }
    } finally { $sha.Dispose() }
}
$categoryNames = @('malware','phishing','ads_trackers','adult','social_media','gambling',
                   'newly_registered','cryptomining')
if ($AllConfiguredCategories) {
    if ($Destination -or $Category -or $SourceFile -or $SourceUrl -or $Rollback -or
        -not $Config -or -not $Executable) {
        throw 'AllConfiguredCategories requires only Config and Executable.'
    }
    $configPath = (Resolve-Path -LiteralPath $Config).Path
    $exePath = (Resolve-Path -LiteralPath $Executable).Path
    & $exePath $configPath --check-config | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Current DNS configuration is invalid.' }
    $entries = @()
    $seenPaths = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($raw in [IO.File]::ReadAllLines($configPath)) {
        $line = $raw -replace '#.*$', ''
        if ($line -notmatch '^\s*category_([a-z_]+)\s*=\s*(.*?)\s*$') { continue }
        $name, $file = $Matches[1], $Matches[2]
        if ($name -notin $categoryNames -or $file -notmatch '^[a-zA-Z0-9_.-]+\.txt$' -or
            $file -in @('blocked.txt','allowed.txt','feed.txt') -or -not $seenPaths.Add($file)) {
            throw "Unsafe category update path: $file"
        }
        $destination = Join-Path (Split-Path $configPath) $file
        $entries += @{ Name=$name; Destination=$destination }
    }
    foreach ($entry in $entries) {
        & $PSCommandPath -Destination $entry.Destination -Category $entry.Name `
            -Config $configPath -Executable $exePath
    }
    Write-Host "Updated $($entries.Count) configured categories."
    return
}
if (-not $Destination) { throw 'Destination is required.' }
$target = (Resolve-Path -LiteralPath $Destination).Path
if ((Get-Item -LiteralPath $target).PSIsContainer) { throw 'Destination must be an existing file.' }
$previous = "$target.previous"

if ($Rollback) {
    if (-not [IO.File]::Exists($previous)) { throw 'No previous blocklist is available.' }
    $swap = "$target.swap-$([guid]::NewGuid().ToString('N'))"
    [IO.File]::Replace($previous, $target, $swap, $true)
    [IO.File]::Move($swap, $previous)
    $audit = "$target.audit.jsonl"
    $record = [ordered]@{
        utc = [DateTime]::UtcNow.ToString('o')
        action = 'rollback'
        destination = (Split-Path $target -Leaf)
        sha256 = Get-Sha256 $target
    }
    [IO.File]::AppendAllText($audit, ($record | ConvertTo-Json -Compress) + [Environment]::NewLine,
                            [Text.UTF8Encoding]::new($false))
    Write-Host 'Previous blocklist restored.'
    return
}
if ($SourceFile -and $SourceUrl) { throw 'Choose SourceFile or SourceUrl.' }
if ([bool]$Config -ne [bool]$Executable) { throw 'Config and Executable must be supplied together.' }
if (-not $SourceFile -and -not $SourceUrl) {
    $sources = @{
        malware = @('https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-domains-online.txt',
                    'https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/Lists/Malware')
        phishing = @('https://malware-filter.gitlab.io/malware-filter/phishing-filter-domains.txt')
        ads_trackers = @('https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/Lists/Ads',
                         'https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/Lists/Tracking')
        adult = @('https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/nsfw-onlydomains.txt')
        social_media = @('https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/social-onlydomains.txt')
        gambling = @('https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/gambling.mini-onlydomains.txt')
        newly_registered = @('https://cdn.jsdelivr.net/gh/hagezi/nrd@latest/domains/dga7.txt')
        cryptomining = @('https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/Lists/Cryptocurrency')
    }
    $SourceUrl = if ($Category) { $sources[$Category] } else { @(
        'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/fake-onlydomains.txt',
        'https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-domains-online.txt',
        'https://malware-filter.gitlab.io/malware-filter/phishing-filter-domains.txt') }
}
if ($SourceUrl.Count -gt 4) { throw 'At most four HTTPS sources are supported.' }

$utf8 = [Text.UTF8Encoding]::new($false, $true)
$seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
$client = $null
try {
    if (-not $SourceFile) {
        Add-Type -AssemblyName System.Net.Http
        $handler = [Net.Http.HttpClientHandler]::new()
        $handler.AllowAutoRedirect = $false
        $client = [Net.Http.HttpClient]::new($handler)
        $client.Timeout = [TimeSpan]::FromSeconds(20)
    }
    $inputs = if ($SourceFile) { @($SourceFile) } else { $SourceUrl }
    foreach ($input in $inputs) {
        if ($SourceFile) {
            $source = (Resolve-Path -LiteralPath $input).Path
            if ((Get-Item -LiteralPath $source).Length -gt 32MB) { throw 'Source file exceeds 32 MiB.' }
            $text = [IO.File]::ReadAllText($source, $utf8)
        } else {
            $uri = $null
            if (-not [Uri]::TryCreate($input, [UriKind]::Absolute, [ref]$uri) -or
                $uri.Scheme -ne 'https') { throw 'HTTPS source URL required.' }
            $response = $client.GetAsync($uri, [Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
            try {
                if (-not $response.IsSuccessStatusCode) { throw "HTTPS source returned $([int]$response.StatusCode)." }
                if ($response.Content.Headers.ContentLength -gt 32MB) { throw 'HTTPS source exceeds 32 MiB.' }
                $stream = $response.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
                $memory = [IO.MemoryStream]::new()
                $buffer = [byte[]]::new(8192)
                try {
                    while (($count = $stream.Read($buffer, 0, $buffer.Length)) -gt 0) {
                        if ($memory.Length + $count -gt 32MB) { throw 'HTTPS source exceeds 32 MiB.' }
                        $memory.Write($buffer, 0, $count)
                    }
                    $text = $utf8.GetString($memory.ToArray())
                } finally {
                    $memory.Dispose()
                    $stream.Dispose()
                }
            } finally { $response.Dispose() }
        }
        foreach ($raw in ($text -split '\r?\n')) {
            $domain = $raw.Trim().Trim([char]0xFEFF)
            if (-not $domain -or $domain.StartsWith('#') -or $domain.StartsWith('!')) { continue }
            if ($domain.EndsWith('.')) { $domain = $domain.Substring(0, $domain.Length - 1) }
            $domain = $domain.ToLowerInvariant()
            $address = $null
            if ([Net.IPAddress]::TryParse($domain, [ref]$address)) { continue }
            if ($domain.Length -gt 253 -or $domain -notmatch '^[a-z0-9_-]+(\.[a-z0-9_-]+)+$') {
                throw "Invalid domain in source: $domain"
            }
            foreach ($label in ($domain -split '\.')) {
                if ($label.Length -gt 63) { throw "Invalid domain label in source: $domain" }
            }
            [void]$seen.Add($domain)
            if ($seen.Count -gt 1000000) { throw 'Blocklist exceeds 1000000 domains.' }
        }
    }
    if ($seen.Count -lt $MinEntries) { throw "Source has fewer than $MinEntries domains." }
    [string[]]$sorted = @($seen)
    [Array]::Sort($sorted, [StringComparer]::Ordinal)
    $stage = "$target.next-$([guid]::NewGuid().ToString('N'))"
    try {
        [IO.File]::WriteAllLines($stage, $sorted, [Text.UTF8Encoding]::new($false))
        if ((Get-Item -LiteralPath $stage).Length -gt 64MB) { throw 'Blocklist exceeds 64 MiB.' }
        if ($Config) {
            $configPath = (Resolve-Path -LiteralPath $Config).Path
            $exePath = (Resolve-Path -LiteralPath $Executable).Path
            if (-not [string]::Equals((Split-Path $target), (Split-Path $configPath),
                                      [StringComparison]::OrdinalIgnoreCase)) {
                throw 'Config validation requires the list beside the configuration file.'
            }
            $lines = [IO.File]::ReadAllLines($configPath)
            $matchedPaths = 0
            for ($i = 0; $i -lt $lines.Length; $i++) {
                $line = $lines[$i] -replace '#.*$', ''
                if ($line -notmatch '^\s*(blocklist|allowlist|feedlist|category_[a-z_]+)\s*=\s*(.*?)\s*$') { continue }
                $key, $value = $Matches[1], $Matches[2]
                $listed = [IO.Path]::GetFullPath((Join-Path (Split-Path $configPath) $value))
                if ([string]::Equals($listed, $target, [StringComparison]::OrdinalIgnoreCase)) {
                    if ($Category -and $key -ne "category_$Category") {
                        throw 'Category does not match the destination configuration key.'
                    }
                    $lines[$i] = "$key=$(Split-Path $stage -Leaf)"
                    $matchedPaths++
                }
            }
            if ($matchedPaths -ne 1) { throw 'Destination must be referenced exactly once by the configuration.' }
            $checkPath = Join-Path (Split-Path $configPath) ('.dns-guard-check-' + [guid]::NewGuid().ToString('N') + '.conf')
            try {
                [IO.File]::WriteAllLines($checkPath, $lines, [Text.UTF8Encoding]::new($false))
                & $exePath $checkPath --check-config | Out-Null
                if ($LASTEXITCODE -ne 0) { throw 'Candidate list failed whole-configuration validation.' }
            } finally {
                if ([IO.File]::Exists($checkPath)) { [IO.File]::Delete($checkPath) }
            }
        }
        $candidateHash = Get-Sha256 $stage
        [IO.File]::Replace($stage, $target, $previous, $true)
        $audit = "$target.audit.jsonl"
        $record = [ordered]@{
            utc = [DateTime]::UtcNow.ToString('o')
            action = 'replace'
            destination = (Split-Path $target -Leaf)
            category = if ($Category) { $Category } else { 'feed' }
            sha256 = $candidateHash
            entries = $seen.Count
            sources = @($inputs).Count
        }
        [IO.File]::AppendAllText($audit, ($record | ConvertTo-Json -Compress) + [Environment]::NewLine,
                                [Text.UTF8Encoding]::new($false))
    } finally {
        if ([IO.File]::Exists($stage)) { [IO.File]::Delete($stage) }
    }
    Write-Host "Updated blocklist: $($seen.Count) domains. Previous version: $previous"
} finally {
    if ($client) { $client.Dispose() }
}
