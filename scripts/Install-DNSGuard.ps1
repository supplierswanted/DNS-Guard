#Requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string]$Executable,
    [Parameter(Mandatory)][string]$Config
)
$ErrorActionPreference = 'Stop'
$serviceAclModule = Join-Path $PSScriptRoot 'DNSGuardServiceAcl.psm1'
Import-Module -Name $serviceAclModule -ErrorAction Stop
$binary = (Resolve-Path -LiteralPath $Executable).Path
$configFile = (Resolve-Path -LiteralPath $Config).Path
if ((Get-Item -LiteralPath $binary).PSIsContainer -or
    (Get-Item -LiteralPath $configFile).PSIsContainer) {
    throw 'Executable and Config must be files.'
}
if (Get-Service -Name RogerfabDNSGuard -ErrorAction SilentlyContinue) {
    throw 'RogerfabDNSGuard is already installed. Stop and remove it before reinstalling.'
}
$command = '"' + $binary + '" "' + $configFile + '" --service'
if ($PSCmdlet.ShouldProcess('RogerfabDNSGuard', 'Install manual-start service as LocalService')) {
    $account = [PSCredential]::new('NT AUTHORITY\LocalService', [Security.SecureString]::new())
    New-Service -Name RogerfabDNSGuard -BinaryPathName $command -StartupType Manual -Credential $account | Out-Null
    & sc.exe sidtype RogerfabDNSGuard restricted
    if ($LASTEXITCODE -ne 0) { throw 'Could not restrict the service SID.' }
    $managerToken = [Security.Principal.WindowsIdentity]::GetCurrent()
    $managerIdentity = $managerToken.User
    $managerGroups = @($managerToken.Groups)
    $descriptorOutput = & sc.exe sdshow RogerfabDNSGuard
    if ($LASTEXITCODE -ne 0) { throw 'Could not read the new service security descriptor.' }
    $descriptor = @($descriptorOutput | Where-Object { $_ -match '^(O:|G:|D:|S:)' } |
        Select-Object -First 1)
    if (-not $descriptor.Count) { throw 'Service returned an invalid security descriptor.' }
    $managerDescriptor = Add-DNSGuardServiceControlAccess `
        -Sddl $descriptor[0].Trim() -Identity $managerIdentity -GroupSids $managerGroups
    & sc.exe sdset RogerfabDNSGuard $managerDescriptor | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not grant the installing user minimal service-control rights.' }
    $verifiedOutput = & sc.exe sdshow RogerfabDNSGuard
    if ($LASTEXITCODE -ne 0) { throw 'Could not verify the service security descriptor.' }
    $verifiedDescriptor = @($verifiedOutput | Where-Object { $_ -match '^(O:|G:|D:|S:)' } |
        Select-Object -First 1)
    if (-not $verifiedDescriptor.Count -or
        -not (Test-DNSGuardServiceControlAccess -Sddl $verifiedDescriptor[0].Trim() `
            -Identity $managerIdentity -GroupSids $managerGroups)) {
        throw 'Service-control rights verification failed.'
    }
    & sc.exe failure RogerfabDNSGuard reset= 86400 actions= restart/5000/restart/5000/restart/5000
    if ($LASTEXITCODE -ne 0) { throw 'Could not configure SCM failure recovery.' }
    $directory = Split-Path -Parent $configFile
    $acl = Get-Acl -LiteralPath $directory
    $acl.SetAccessRuleProtection($true,$false)
    foreach ($identity in @('SYSTEM','BUILTIN\Administrators','NT SERVICE\RogerfabDNSGuard')) {
        $rule = [Security.AccessControl.FileSystemAccessRule]::new(
            $identity,'FullControl','ContainerInherit,ObjectInherit','None','Allow')
        $acl.SetAccessRule($rule)
    }
    $localService = [Security.AccessControl.FileSystemAccessRule]::new(
        'NT AUTHORITY\LOCAL SERVICE','ReadAndExecute,Read','ContainerInherit,ObjectInherit','None','Allow')
    $acl.SetAccessRule($localService)
    $managerRead = [Security.AccessControl.FileSystemAccessRule]::new(
        $managerIdentity,'ReadAndExecute','ContainerInherit,ObjectInherit','None','Allow')
    $acl.SetAccessRule($managerRead)
    Set-Acl -LiteralPath $directory -AclObject $acl

    $policyDirectory = Join-Path $directory 'ui'
    if (-not (Test-Path -LiteralPath $policyDirectory -PathType Container)) {
        New-Item -ItemType Directory -Path $policyDirectory -ErrorAction Stop | Out-Null
    }
    $policyAcl = Get-Acl -LiteralPath $policyDirectory
    $policyAcl.SetAccessRuleProtection($true,$false)
    foreach ($identity in @('SYSTEM','BUILTIN\Administrators')) {
        $rule = [Security.AccessControl.FileSystemAccessRule]::new(
            $identity,'FullControl','ContainerInherit,ObjectInherit','None','Allow')
        $policyAcl.SetAccessRule($rule)
    }
    foreach ($identity in @('NT SERVICE\RogerfabDNSGuard','NT AUTHORITY\LOCAL SERVICE')) {
        $rule = [Security.AccessControl.FileSystemAccessRule]::new(
            $identity,'ReadAndExecute,Read','ContainerInherit,ObjectInherit','None','Allow')
        $policyAcl.SetAccessRule($rule)
    }
    $managerModify = [Security.AccessControl.FileSystemAccessRule]::new(
        $managerIdentity,'Modify','ContainerInherit,ObjectInherit','None','Allow')
    $policyAcl.SetAccessRule($managerModify)
    Set-Acl -LiteralPath $policyDirectory -AclObject $policyAcl
    foreach ($file in @('blocked.txt','allowed.txt')) {
        $policyFile = Join-Path $policyDirectory $file
        if (-not (Test-Path -LiteralPath $policyFile -PathType Leaf)) {
            throw "UI policy list is missing: $policyFile"
        }
        $fileAcl = Get-Acl -LiteralPath $policyFile
        $fileAcl.SetAccessRuleProtection($true,$false)
        foreach ($identity in @('SYSTEM','BUILTIN\Administrators')) {
            $rule = [Security.AccessControl.FileSystemAccessRule]::new(
                $identity,'FullControl','None','None','Allow')
            $fileAcl.SetAccessRule($rule)
        }
        foreach ($identity in @('NT SERVICE\RogerfabDNSGuard','NT AUTHORITY\LOCAL SERVICE')) {
            $rule = [Security.AccessControl.FileSystemAccessRule]::new(
                $identity,'ReadAndExecute,Read','None','None','Allow')
            $fileAcl.SetAccessRule($rule)
        }
        $managerFileModify = [Security.AccessControl.FileSystemAccessRule]::new(
            $managerIdentity,'Modify','None','None','Allow')
        $fileAcl.SetAccessRule($managerFileModify)
        Set-Acl -LiteralPath $policyFile -AclObject $fileAcl
    }
    Write-Host 'Installed. The installing user can manage only the UI block/allow lists and start/stop the service.'
}
