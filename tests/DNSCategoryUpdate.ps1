param([Parameter(Mandatory)][string]$Executable)
$ErrorActionPreference = 'Stop'
$root = Join-Path ([IO.Path]::GetTempPath()) ('dns-category-update-' + [guid]::NewGuid().ToString('N'))
$updater = Join-Path $PSScriptRoot '..\scripts\Update-DNSBlocklist.ps1'
New-Item -ItemType Directory -Path $root | Out-Null
try {
    $feed = Join-Path $root 'feed.txt'
    $category = Join-Path $root 'adult.txt'
    $source = Join-Path $root 'source.txt'
    $config = Join-Path $root 'proxy.conf'
    [IO.File]::WriteAllText($feed, "old-feed.example`n")
    [IO.File]::WriteAllText($category, "old-category.example`n")
    [IO.File]::WriteAllText($source, "NEW-CATEGORY.EXAMPLE.`nnew-category.example`n")
    [IO.File]::WriteAllText($config, "upstream_ipv4=1.1.1.1`nfeedlist=feed.txt`ncategory_adult=adult.txt`n")
    & $updater -Destination $category -Category adult -SourceFile $source `
        -Config $config -Executable $Executable -MinEntries 1 | Out-Null
    if ((Get-Content -LiteralPath $category -Raw).Trim() -ne 'new-category.example') {
        throw 'Category update or deduplication failed.'
    }
    $failed = $false
    try {
        & $updater -Destination $category -Category malware -SourceFile $source `
            -Config $config -Executable $Executable -MinEntries 1 | Out-Null
    } catch { $failed = $true }
    if (-not $failed -or (Get-Content -LiteralPath $category -Raw).Trim() -ne 'new-category.example') {
        throw 'Mismatched category changed the active list.'
    }
    [IO.File]::WriteAllText($feed, "bad..example`n")
    [IO.File]::WriteAllText($source, "next-category.example`n")
    $failed = $false
    try {
        & $updater -Destination $category -Category adult -SourceFile $source `
            -Config $config -Executable $Executable -MinEntries 1 | Out-Null
    } catch { $failed = $true }
    if (-not $failed -or (Get-Content -LiteralPath $category -Raw).Trim() -ne 'new-category.example') {
        throw 'Invalid combined configuration changed the active category list.'
    }
    [IO.File]::WriteAllText($feed, "old-feed.example`n")
    & $updater -Destination $category -Rollback | Out-Null
    if ((Get-Content -LiteralPath $category -Raw).Trim() -ne 'old-category.example') {
        throw 'Category rollback failed.'
    }
    [IO.File]::WriteAllText($config, "upstream_ipv4=1.1.1.1`nfeedlist=feed.txt`n")
    & $updater -AllConfiguredCategories -Config $config -Executable $Executable | Out-Null
    if ((Get-Content -LiteralPath $category -Raw).Trim() -ne 'old-category.example') {
        throw 'Empty category schedule did not complete safely.'
    }
    [IO.File]::WriteAllText($config, "upstream_ipv4=1.1.1.1`ncategory_adult=adult.txt`ncategory_social_media=adult.txt`n")
    $failed = $false
    try { & $updater -AllConfiguredCategories -Config $config -Executable $Executable | Out-Null }
    catch { $failed = $true }
    if (-not $failed -or (Get-Content -LiteralPath $category -Raw).Trim() -ne 'old-category.example') {
        throw 'Duplicate category destination was updated.'
    }
} finally {
    $safeRoot = [IO.Path]::GetFullPath($root)
    $tempRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
    if (-not $safeRoot.StartsWith($tempRoot, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Unsafe test cleanup path.'
    }
    Remove-Item -LiteralPath $safeRoot -Recurse -Force
}
