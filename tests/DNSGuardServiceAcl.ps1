$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '..\scripts\DNSGuardServiceAcl.psm1') -Force

$identity = [Security.Principal.SecurityIdentifier]::new('S-1-5-21-100-200-300-1001')
$groupSids = @(
    [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'),
    [Security.Principal.SecurityIdentifier]::new('S-1-5-4'),
    [Security.Principal.SecurityIdentifier]::new('S-1-5-11')
)
$serviceSddl = 'D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)'
$updatedSddl = Add-DNSGuardServiceControlAccess -Sddl $serviceSddl `
    -Identity $identity -GroupSids $groupSids
if (-not (Test-DNSGuardServiceControlAccess -Sddl $updatedSddl -Identity $identity)) {
    throw 'The installer ACL did not grant the required service controls.'
}
if ((Add-DNSGuardServiceControlAccess -Sddl $updatedSddl -Identity $identity `
        -GroupSids $groupSids) -ne $updatedSddl) {
    throw 'Applying the service ACL grant twice was not idempotent.'
}

$before = [Security.AccessControl.CommonSecurityDescriptor]::new($false,$false,$serviceSddl)
$after = [Security.AccessControl.CommonSecurityDescriptor]::new($false,$false,$updatedSddl)
foreach ($knownSid in @('S-1-5-18','S-1-5-32-544','S-1-5-4','S-1-5-6')) {
    $sid = [Security.Principal.SecurityIdentifier]::new($knownSid)
    $oldMasks = @($before.DiscretionaryAcl | Where-Object SecurityIdentifier -EQ $sid |
        ForEach-Object AccessMask)
    $newMasks = @($after.DiscretionaryAcl | Where-Object SecurityIdentifier -EQ $sid |
        ForEach-Object AccessMask)
    if (($oldMasks -join ',') -ne ($newMasks -join ',')) {
        throw "Existing service rights changed for $knownSid."
    }
}

$added = @($after.DiscretionaryAcl | Where-Object SecurityIdentifier -EQ $identity)
if ($added.Count -ne 1 -or $added[0].AccessMask -ne 0x34) {
    throw 'The installer grant must contain only query-status, start, and stop rights.'
}

$group = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-545')
$deniedSddl = 'D:(D;;WP;;;BU)(A;;CCLCSWLOCRRC;;;IU)'
if (Test-DNSGuardServiceControlAccess -Sddl $deniedSddl -Identity $identity `
        -GroupSids @($group)) {
    throw 'A group deny ACE was incorrectly considered an effective grant.'
}
$denyRejected = $false
try {
    Add-DNSGuardServiceControlAccess -Sddl $deniedSddl -Identity $identity -GroupSids @($group)
} catch { $denyRejected = $true }
if (-not $denyRejected) { throw 'A group deny ACE was not surfaced as an installation error.' }

Write-Output 'Service-control ACL construction passed without modifying a live service.'
