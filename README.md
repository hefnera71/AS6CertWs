# AS6CertWs

Stand-alone Automation Studio certificate-webservice example derived from A6CodeSamples.
Open [AS6CertWs.apj](AS6CertWs.apj) in Automation Studio 6. The retained target is
Config1 / X20CP1684, Automation Runtime 6.8.1.

## Contents

- [CertHandling](Logical/CertHandling/Package.pkg) groups the IEC library, its documentation,
  the RunCertWs task, and client scripts/documentation.
- [AI-TestSuite](Logical/CertHandling/AI-TestSuite/Package.pkg) is a separate package for the
  shell-based AI test utilities.
- [CertWsLib](Logical/CertHandling/CertWsLib/IEC.lby) includes its backend; there is no
  separate CertService task.
- [Library guide](Logical/CertHandling/CertWsLib/CertWsLibUserGuide.md).
- [PowerShell client guide](Logical/CertHandling/scripts/CertWsInterface.UserGuide.md).
- [Client regression tests](Logical/CertHandling/scripts/CertWsInterface.Tests.ps1).

RunCertWs is the only application task, in Cyclic#4. Only CertWsLib and its required
Automation Runtime libraries are included. RbacAuthWs, upload/download services, unrelated
sample programs, and the USB/FTP CrtHandler program are not included.

Hardware and Config1 settings are retained from the template. The software assignment
is deliberately reduced to the certificate demo. Inherited HTTPS, users, roles, firewall,
OPC UA, and hardware settings are not hardened or reconfigured for this example.
The hardware ConfigurationID retains its original template value.

## Build and run

With the Automation Studio CLI installed:

```powershell
as --project 'C:\projects\AS6CertWs\AS6CertWs.apj' build
as --project 'C:\projects\AS6CertWs\AS6CertWs.apj' build sim
```

The second command builds/transfers to local ARSim, not physical hardware.
Stop ARSim after use with `as --project 'C:\projects\AS6CertWs\AS6CertWs.apj' sim stop`.
Simulation mode may temporarily change hardware simulation settings; disable simulation
before transferring to real hardware.

The HTTPS resource is `certadmin.cgi`; each request uses an existing PLC username/password
with role `CERTWS_admin`. The `disableRbacAuth` input defaults to `FALSE`, preserving
username/password and role checks. Set it to `TRUE` only after configuring
**certificate-based TLS partner authentication on both sides (mutual TLS)**: the PLC
must authenticate the client certificate, and the client must authenticate the PLC certificate.
Anyone holding accepted certificates and their private keys can then administer the
certificate setup within the enabled action masks. **Use a dedicated TLS configuration
with dedicated certificates exclusively for certificate administration**, not certificates
shared with other services or users. The function block neither configures nor verifies mutual TLS.

UUID sessions and browser HTML mode require the separate
WsRbacAuthUpload implementation and are not provided by this project.
All certificate action masks are enabled, including destructive operations and private-key
export. SSL configuration management via ArSsl (operations 80-84: list, details, create,
modify, delete) is enabled through the `SslConfiguration` mask; create/modify/delete report
`warmRestartRequired` because the web, FTP, and OPC UA servers apply changed SSL
configurations only after a warm restart. PLC warm restart (operation 70) is a separate maintenance action and is disabled by
default; enabling it requires setting the `Maintenance` mask and explicitly confirming each
request. It is never triggered automatically by certificate changes. Before requesting it,
ensure file-writing function blocks have completed; the restart disconnects the client.

```powershell
.\Logical\CertHandling\scripts\CertWsInterface.ps1 -PlcAddress localhost `
    -Operation 60 -EthIfName IF2
```

Use the trust path and credentials of the target when prompted. A simulator-only test can
use `-SkipCertificateCheck`; never use it for an untrusted connection.

Run the mocked client tests independently of a PLC:

```powershell
Invoke-Pester .\Logical\CertHandling\scripts\CertWsInterface.Tests.ps1
```

Use [CertWsInterface.ps1](Logical/CertHandling/scripts/CertWsInterface.ps1) for certificate
operations, SSL configurations, and network readout. Its mocked tests validate client behavior only; they do not
replace testing against an authorized PLC or ARSim instance.

The project retains the original source licenses. No production readiness or live
hardware commissioning is implied by a successful build or ARSim test.
