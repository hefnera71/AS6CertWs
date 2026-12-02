# AS6CertWs

Stand-alone B&R Automation Studio 6 example for administering controller certificates
and TLS/SSL configurations over HTTPS. The project is derived from A6CodeSamples.

**Development example, not a production-ready security configuration.** Review the
code, TLS setup, users, roles, firewall and operation permissions before deployment.
Parts of the implementation and documentation were AI-generated.

## Current architecture

- Project: [AS6CertWs.apj](AS6CertWs.apj), target `Config1 / X20CP1684`.
- [RunCertWs](Logical/CertHandling/RunCertWs) is the only application task,
  currently assigned to **Cyclic#8** in [Cpu.sw](Physical/Config1/X20CP1684/Cpu.sw).
- Each `CertWebservice` instance owns its HTTP interface and asynchronous ArCert/ArSsl
  backend. No separate certificate-executor task or shared application globals are needed.
- The endpoint is `https://<controller>/certadmin.cgi`. It accepts URL-encoded **POST**
  requests and returns **JSON**, including Base64 data for exports.

The service provides 30 operations:

- Generate or replace self-signed identities; import and delete certificate/key pairs.
- Import, export, inspect and delete own and trusted certificates, private keys,
  certificate revocation lists, and certificate signing requests, as applicable.
- Read an Ethernet interface's hostname and IPv4 address without changing network settings.
- List, inspect, create, modify and delete runtime TLS/SSL configurations.
- Schedule an explicitly confirmed PLC warm restart when separately enabled.

See the [library guide](Logical/CertHandling/CertWsLib/CertWsLibUserGuide.md)
for operation numbers, parameters, responses and function-block inputs.

## Authentication and security

The sample settings are in [Init.st](Logical/CertHandling/RunCertWs/Init.st):

| Setting | Current sample value |
|---|---|
| HTTPS resource | `certadmin.cgi` |
| `disableRbacAuth` | `FALSE`: check username, password and role on each request |
| Required role | `CERTWS_admin` |
| Backend operation timeout | 300 seconds |
| Authentication block | 1 minute after 5 consecutive failed authentication/role checks |
| Certificate and SSL-configuration operation masks | All enabled, including deletion and private-key export |
| Maintenance mask | `0`: PLC warm restart disabled |

**Restrict `allowedOperations` before deployment**, especially private-key export,
deletion and SSL-configuration changes. An unconfigured mask denies its operations.
The inherited hardware and security configuration has not been hardened for this example.

### Certificate-only access

Setting `disableRbacAuth := TRUE` skips both username/password authentication and the
role check. Operation masks and per-operation confirmations still apply.

**TLS must then use certificate-based partner authentication on both sides (mutual TLS):**
the controller must require and validate the client certificate, and the client must
validate the controller certificate. Encryption or server-only authentication is insufficient.

Anyone holding accepted certificates and their private keys can administer the certificate
setup within the enabled operation masks, without a controller user account or role.
**Use a dedicated TLS configuration with dedicated certificates exclusively for
certificate administration**, rather than certificates or trust shared with other services
or general users. Configure and verify this before disabling RBAC; the function block
does not configure or verify mutual TLS.

## Build and simulate

Install compatible Automation Studio 6 tools and the `as` CLI. From the repository root:

```powershell
as --project '.\AS6CertWs.apj' build
```

To build and transfer to local ARSim, not physical hardware:

```powershell
as --project '.\AS6CertWs.apj' build sim
```

Stop the simulator after use:

```powershell
as --project '.\AS6CertWs.apj' sim stop
```

Simulation can change hardware simulation settings. Review and disable simulation mode
before any transfer to physical hardware. A successful build does not commission or
harden a controller.

## PowerShell client

[CertWsInterface.ps1](Logical/CertHandling/scripts/CertWsInterface.ps1) requires
PowerShell 5.1 or later and `curl.exe`. It supports an interactive menu or a single operation.
HTTPS server-certificate verification is enabled by default.

For the default RBAC-enabled sample:

```powershell
.\Logical\CertHandling\scripts\CertWsInterface.ps1 -PlcAddress plc.example.com `
    -Operation 60 -EthIfName IF2
```

Supply the controller's trust certificate/bundle and the authorized username/password
at the prompts. Use the actual Ethernet device name of the target.

`-Username` and `-Password` are optional and default to empty. If both are empty, the
client sends requests directly to the configured endpoint without login fields.
This only works when the controller permits certificate-only access as described above.
If either credential is supplied, both login fields are sent; an omitted counterpart is empty.

**The script does not select a TLS client certificate.** Certificate-only use therefore
requires client-certificate selection to be established separately in the TLS transport.
`-CaCertificateFile` configures server trust only, not client authentication.
Do not use `-SkipCertificateCheck` for certificate-only administration; reserve it for
isolated test systems.

The [client guide](Logical/CertHandling/scripts/CertWsInterface.UserGuide.md)
documents all parameters, secure credential handling, file defaults and examples.

## TLS changes and warm restart

Certificate-store changes can require a warm restart when the changed material is used
by an active TLS/SSL configuration. SSL clients use configuration changes on their next
connection; web, FTP and OPC UA servers apply them after a warm restart. Responses include
`warmRestartRequired` and, when applicable, `warmRestartNote`.

A restart is **never automatic** after a certificate operation. Operation 70 requires
both the Maintenance mask and `confirmReboot=true` (`-ConfirmReboot` in the client).
It sends an acceptance response before requesting the restart. Use it only in a safe
maintenance state after file-writing function blocks have completed; connections will drop.

## Verification and limitations

Latest local checks on 2026-12-02:

- Project build: **0 errors, 0 warnings**.
- Mocked PowerShell client regression tests: **29 passed, 0 failed**.

Run the client tests without contacting a controller:

```powershell
Invoke-Pester .\Logical\CertHandling\scripts\CertWsInterface.Tests.ps1
```

These tests cover client request construction and handling, not live controller
authentication, TLS handshakes or certificate-store changes. The current RBAC-bypass
path and SSL-configuration operations still require live validation on an authorized,
isolated test target. No production readiness or physical-hardware commissioning is implied.

[AI-TestSuite](Logical/CertHandling/AI-TestSuite) contains legacy shell-based live-test
utilities. They still contain `CertDemo` task/instance assumptions and require adaptation
before use with `RunCertWs`; they are not the current mocked client regression suite.

## Project resources

- [CertHandling package](Logical/CertHandling/Package.pkg)
- [CertWsLib library](Logical/CertHandling/CertWsLib/IEC.lby)
- [Library and HTTP interface guide](Logical/CertHandling/CertWsLib/CertWsLibUserGuide.md)
- [PowerShell client guide](Logical/CertHandling/scripts/CertWsInterface.UserGuide.md)
- [Client regression tests](Logical/CertHandling/scripts/CertWsInterface.Tests.ps1)
- [License](LICENSE)

The project retains its original source licenses.
