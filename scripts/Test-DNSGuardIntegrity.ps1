[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Candidate,
    [string]$Manifest,
    [switch]$RequireSigned
)
$ErrorActionPreference = 'Stop'
$candidatePath = (Resolve-Path -LiteralPath $Candidate).Path
$hash = (Get-FileHash -LiteralPath $candidatePath -Algorithm SHA256).Hash
$signature = Get-AuthenticodeSignature -LiteralPath $candidatePath
if ($RequireSigned -and $signature.Status -ne 'Valid') {
    throw "Candidate signature is not valid: $($signature.Status)"
}
if ($Manifest) {
    $manifestPath = (Resolve-Path -LiteralPath $Manifest).Path
    $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
    if ($manifest.sha256 -ine $hash) { throw 'Candidate SHA-256 does not match the signed or trusted manifest.' }
}
[pscustomobject]@{
    Path=$candidatePath
    SHA256=$hash
    SignatureStatus=$signature.Status
    ManifestVerified=[bool]$Manifest
} | ConvertTo-Json -Compress
