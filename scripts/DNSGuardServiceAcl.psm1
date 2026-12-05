Set-StrictMode -Version Latest

$script:ManagerServiceAccess = 0x34

function Get-DNSGuardServiceControlMasks {
    param(
        [Parameter(Mandatory)][Security.AccessControl.CommonSecurityDescriptor]$Descriptor,
        [Parameter(Mandatory)][Security.Principal.SecurityIdentifier]$Identity,
        [Parameter(Mandatory)][AllowEmptyCollection()]
        [Security.Principal.SecurityIdentifier[]]$GroupSids
    )

    $allowed = 0
    $denied = 0
    if ($Descriptor.DiscretionaryAcl) {
        foreach ($ace in $Descriptor.DiscretionaryAcl) {
            if ($ace.SecurityIdentifier -eq $Identity -and
                $ace.AceQualifier -eq [Security.AccessControl.AceQualifier]::AccessAllowed) {
                $allowed = $allowed -bor $ace.AccessMask
            } elseif (($ace.SecurityIdentifier -eq $Identity -or
                       $GroupSids -contains $ace.SecurityIdentifier) -and
                      $ace.AceQualifier -eq [Security.AccessControl.AceQualifier]::AccessDenied) {
                $denied = $denied -bor $ace.AccessMask
            }
        }
    }
    return @{ Allowed = $allowed; Denied = $denied }
}

function Test-DNSGuardServiceControlAccess {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Sddl,
        [Parameter(Mandatory)][Security.Principal.SecurityIdentifier]$Identity,
        [AllowEmptyCollection()][Security.Principal.SecurityIdentifier[]]$GroupSids = @()
    )

    $descriptor = [Security.AccessControl.CommonSecurityDescriptor]::new($false,$false,$Sddl)
    $masks = Get-DNSGuardServiceControlMasks -Descriptor $descriptor `
        -Identity $Identity -GroupSids $GroupSids
    if (($masks.Denied -band $script:ManagerServiceAccess) -ne 0) { return $false }
    return ($masks.Allowed -band $script:ManagerServiceAccess) -eq $script:ManagerServiceAccess
}

function Add-DNSGuardServiceControlAccess {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Sddl,
        [Parameter(Mandatory)][Security.Principal.SecurityIdentifier]$Identity,
        [AllowEmptyCollection()][Security.Principal.SecurityIdentifier[]]$GroupSids = @()
    )

    $descriptor = [Security.AccessControl.CommonSecurityDescriptor]::new($false,$false,$Sddl)
    $masks = Get-DNSGuardServiceControlMasks -Descriptor $descriptor `
        -Identity $Identity -GroupSids $GroupSids
    if (($masks.Denied -band $script:ManagerServiceAccess) -ne 0) {
        throw 'Service DACL denies required manager rights to the installing user or one of its groups.'
    }
    if (($masks.Allowed -band $script:ManagerServiceAccess) -eq $script:ManagerServiceAccess) {
        return $Sddl
    }
    if (-not $descriptor.DiscretionaryAcl) {
        throw 'Cannot grant manager rights to a service with a null DACL.'
    }
    $descriptor.DiscretionaryAcl.AddAccess(
        [Security.AccessControl.AccessControlType]::Allow,
        $Identity,
        $script:ManagerServiceAccess,
        [Security.AccessControl.InheritanceFlags]::None,
        [Security.AccessControl.PropagationFlags]::None)
    $updated = $descriptor.GetSddlForm([Security.AccessControl.AccessControlSections]::All)
    if (-not (Test-DNSGuardServiceControlAccess -Sddl $updated -Identity $Identity `
            -GroupSids $GroupSids)) {
        throw 'Service DACL does not provide effective manager rights after the update.'
    }
    return $updated
}

Export-ModuleMember -Function Add-DNSGuardServiceControlAccess,Test-DNSGuardServiceControlAccess
