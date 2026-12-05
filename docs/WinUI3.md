# DNS Guard WinUI 3 control app

The native C++/WinUI 3 app is in `app/WinUI3/DNSGuardControl`. It provides
service status and Start/Stop controls, Guard-managed block/allow rules, a
loopback DNS query check, read-only listener/upstream/feed information, and
Light/Dark/System themes. The window is scrollable and has a 760 by 560
preferred minimum size.

The Overview and Activity pages explicitly report that DNS counters and a
Guard event stream are not exposed. They do not fabricate query history. The
app only controls requests sent to DNS Guard's configured listener; it does not
change Windows DNS, firewall, browser policies, or other services.

## Prerequisites

- Visual Studio with the MSVC C++ desktop workload and Windows App SDK/WinUI 3
  C++ support.
- Windows SDK 10.0.26100 or a compatible later SDK.
- The project NuGet packages restored from `packages.config`.

The checked-in project enables C++/WinRT explicitly and uses a Release build
without debug PDB generation so it can be built cleanly with the installed VS
18 toolchain. Generated `x64` and `Generated Files` directories are disposable
and ignored by Git.

## Build and launch (unpackaged)

From `app\WinUI3\DNSGuardControl` in a Developer PowerShell for Visual Studio:

```powershell
msbuild .\DNSGuardControl.vcxproj /t:Restore /p:RestorePackagesConfig=true
msbuild .\DNSGuardControl.vcxproj /t:Build /p:Configuration=Release /p:Platform=x64
.\x64\Release\DNSGuardControl\DNSGuardControl.exe
```

The Release x64 project was verified with Visual Studio 18.12 and Windows SDK
10.0.26100.0 in this checkout.

The app must run unelevated. It requests only the service query/start/stop
rights granted by the service's ACL. An access-denied result is shown as an
error; do not elevate the UI or change the service ACL as a workaround.

## Using policy and DNS verification

Load the exact configuration file used by the installed service. The app
refuses to modify policy unless that configuration uses the Guard-managed
`ui\blocked.txt` and `ui\allowed.txt` lists. Domain inputs are validated and
the list replacement preserves the previous file on write failure. The proxy
reloads validated list changes automatically, normally within one second.

After Block or Unblock, select **Verify with DNS query**. The app sends one UDP
query to the configured IPv4 loopback listener and verifies the transaction ID
and question before displaying the RCODE and answer count. A response matching
the configured block response is evidence of the response shape only: an
upstream may return the same response, so this is not proof of the proxy's
internal policy decision. A stopped service, a listener on IPv6 only, or an
unavailable listener produces an explicit query error.

The Activity page remains unavailable until the service provides a
privacy-preserving event stream. Do not infer system-wide DNS or browser DoH
coverage from this UI.
