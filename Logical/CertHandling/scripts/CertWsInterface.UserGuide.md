# CertWsInterface.ps1 user guide

## 1. Purpose and requirements

[`CertWsInterface.ps1`](CertWsInterface.ps1) is a PowerShell HTTPS client for CertWsLib. It supports
all 30 certificate-management, SSL-configuration, network-information, and maintenance actions, either from a repeating
interactive menu or as a single command-line operation.

Requirements:

- PowerShell 5.1 or later and `curl.exe` available on PATH.
- A running, cyclically called CertWsLib webservice instance with HTTPS configured.
- An authorized PLC user, an existing authenticated RbacAuthWs session, or a PLC
  configured for direct access with `disableRbacAuth = TRUE` and mutual TLS.
- The requested action enabled in the PLC's `allowedOperations` configuration.
- Trust for the PLC's HTTPS certificate, through curl's default trust configuration or
  `-CaCertificateFile`.

The sample requires role `CERTWS_admin`. The PLC function block also supports
`disableRbacAuth = TRUE`, but only with **certificate-based TLS partner authentication on
both sides (mutual TLS)**. Anyone holding accepted certificates and their private keys can
then administer the certificate setup within the action masks. Use a **dedicated TLS
configuration with dedicated certificates exclusively for certificate administration**.
The function block does not configure or verify mutual TLS. Username and password are
optional; when both are empty, this script sends requests directly to the configured
webservice without login fields or an RBAC login call. This does not disable RBAC on the PLC.
The script does not expose a TLS client-certificate option; client-certificate selection
must be established separately in the TLS transport before using direct access. See the
[library security requirements](../CertWsLib/CertWsLibUserGuide.md#411-disabling-per-request-rbac).

The script does not configure or start the PLC service, obtain a session UUID, change
network settings, sign a CSR, or convert certificate file formats. See the
[CertWsLib user guide](../CertWsLib/CertWsLibUserGuide.md) for PLC configuration and HTTP details.

Examples below assume the current directory contains the script. Paths are relative to
the current PowerShell working directory, not automatically to the script directory.
Replace example addresses, interface names, object names, and paths with your own.

## 2. Interactive and single-operation modes

### Interactive menu

```powershell
.\CertWsInterface.ps1 -PlcAddress plc.example.com
```

Startup prompts for a trusted PEM certificate/bundle path (Enter uses default trust),
then optional username and password (Enter leaves each empty). The menu repeats until you enter `Q`. Select an operation
number and supply the requested values. An operation error is displayed and returns
you to the menu.

Values provided on the command line are reused for each menu operation. Values entered
at an operation's prompts are not retained for the next operation. Connection and login
information are collected at startup.

### One operation, allowing prompts

```powershell
.\CertWsInterface.ps1 -PlcAddress plc.example.com -Operation 50 -Name Machine.cer
```

The script runs once, prompting for missing required inputs, trust choice, and applicable
optional generation fields. For generation prompts, Enter accepts the displayed default
or omits an optional field. With `-Operation`, errors terminate the invocation with exit
code 1.

### Unattended operation

Use `-Operation` together with `-NonInteractive`. Missing required values cause an error
instead of a prompt. Optional values are omitted or use their defaults. Without a CA file,
curl's default trust configuration is used.

Obtain credentials before starting the unattended command, for example from an approved
secret store. For manual preparation:

```powershell
$credential = Get-Credential
$connection = @{
    PlcAddress = 'plc.example.com'
    Username = $credential.UserName
    Password = $credential.Password
    CaCertificateFile = 'C:\Certs\trusted-plc.pem'
    NonInteractive = $true
}
.\CertWsInterface.ps1 @connection -Operation 60 -EthIfName IF2
```

`@connection` is PowerShell hashtable splatting; subsequent examples reuse this hashtable.
`Get-Credential` itself is interactive and should not be placed in an unattended job.

### Existing session instead of username/password

**UUID authentication is only available with the WsRbacAuthUpload implementation
(`RbacAuthUploadWebservice`) that internally instances CertWsLib and supplies its
authenticated session.** The stand-alone RunCertWs/CertWsLib endpoint does not accept a
UUID instead of credentials; use username/password there.

```powershell
.\CertWsInterface.ps1 -PlcAddress plc.example.com -ServiceName certadmin.cgi `
    -SessionUuid $uuid -Operation 50 -Index 0 -NonInteractive `
    -CaCertificateFile 'C:\Certs\trusted-plc.pem'
```

Obtain `$uuid` through the application's authentication flow first. With `-SessionUuid`,
the script adds an escaped `uuid` query parameter and does not send username/password.
It does not log in, renew, or refresh sessions. Use the service resource configured for
session authentication; `certadmin.cgi` is the sample resource.

### Direct access without username/password

Both `-Username` and `-Password` are optional and default to empty (the SecureString
password defaults to `$null`). With both empty and no `-SessionUuid`, requests are sent
directly to `-ServiceName` (default `certadmin.cgi`), without `user` or `password` form
fields, a UUID, or a separate RBAC webservice call:

```powershell
.\CertWsInterface.ps1 -PlcAddress plc.example.com -Operation 60 -EthIfName IF2 `
    -NonInteractive -CaCertificateFile 'C:\Certs\trusted-plc.pem'
```

In interactive mode, leave both optional login prompts empty. In noninteractive mode,
no login prompts are shown. If either credential is nonempty, both login fields are sent
and the PLC authenticates them; a missing counterpart remains empty. A supplied
`-SessionUuid` still takes precedence and suppresses login fields.

The PLC must have `disableRbacAuth = TRUE`; otherwise it rejects missing credentials.
**Mutual certificate-based TLS partner authentication on both sides is mandatory.**
Anyone holding accepted certificates and their private keys can administer the enabled
certificate operations. Use a dedicated TLS configuration and dedicated certificates
exclusively for certificate administration. The example assumes client-certificate
selection is already configured separately; `-CaCertificateFile` only configures server
trust, not client authentication. Do not use `-SkipCertificateCheck` in this mode.

## 3. Object names, file paths, and file endings

**If a name or file path has no extension, the script adds the default below.**
This applies equally to command-line arguments and prompted inputs, including detail
lookups, imports, exports, replacements, and deletions. An explicit extension is preserved
unchanged, including nonstandard extensions. Only the last path component is checked;
dots in directory names do not count as a file extension. No file-format conversion occurs.

| Operation / input | Default ending when omitted |
|---|---|
| Certificate `-Name`: 1, 2, 10-15, 23, 24, 50, 51 | `.cer` |
| CRL `-Name`: 30-32, 52 | `.crl` |
| CSR `-Name`: 40-43 | `.csr` |
| `-PrivateKeyName`, `-PrivateKeyFile` | `.key` |
| Certificate `-DataFile`: 10, 13, 23 | `.cer` |
| CRL `-DataFile`: 30 | `.crl` |
| `-OutFile`: 11/14, 21, 31, 41 | `.cer`, `.key`, `.crl`, `.csr`, respectively |
| `-CaCertificateFile` | `.pem` |
| `-OwnCertificate`, `-TrustedCertificates` entries: 82, 83 | `.cer` |
| `-Crls` entries: 82, 83 | `.crl` |

`-SslConfigName` is never extended; it names an SSL configuration, not a store object.

For example, `-Name Machine` means `Machine.cer` for certificate operations and
`Machine.csr` for CSR operations. `-PrivateKeyName Machine` means `Machine.key`.
`-DataFile 'C:\Incoming\machine'` reads `machine.cer` for a certificate import, not an
existing extensionless file or `machine.pem`. Specify `.pem` explicitly to read PEM files
with that ending. Defaults do not search for alternative extensions or matching files.
For existing PLC objects, supply their exact explicit extension if it differs from the
default. A numeric name such as `-Name 123` is still a name and becomes `123.cer` (or
`.csr`/`.crl`); it is not interpreted as an index. `-Index` is unchanged.

Defaults never modify PEM text, DNS names, IP addresses, URIs, Ethernet interface names,
service resources, or session tokens. Blank optional inputs retain their original meaning.

| Input | Meaning | Conventional endings and examples |
|---|---|---|
| `-Name` | Object name in the PLC certificate store, not a local path | Certificate: `Machine.cer`; CSR: `Machine.csr`; CRL: `RootCa.crl`. Use the exact stored name for lookup/export/delete. |
| `-PrivateKeyName` | Private-key object name in the PLC store, not a local path | `Machine.key` |
| `-DataFile` | Existing local certificate or CRL file to import | Certificate: `.pem`, `.cer`, `.crt`, `.der`; CRL: `.crl`, `.pem`, `.der`. Content must be an appropriate PEM or DER object. |
| `-PrivateKeyFile` | Existing local private-key file to import | `.key`, `.pem`, `.der`; appropriate PEM or DER private-key content |
| `-CaCertificateFile` | Existing local trusted certificate/bundle for verifying the HTTPS server | Usually `.pem`; content must be PEM certificates even if the filename ends in `.cer` or `.crt`. |
| `-OutFile` | Local destination for a decoded export | Certificate: `.cer` or `.pem`; key: `.key`; CRL: `.crl`; CSR: `.csr`. Choose an ending appropriate to the actual returned encoding. |

These are conventions, not a guarantee of accepted content. A `.cer` or `.crl` file can
contain PEM or DER; renaming it does not convert it. A `.pfx`/`.p12` PKCS#12 bundle is not
a substitute for the separate certificate and key inputs. `-Name Machine.cer` does not
cause the script to read a local file named `Machine.cer`.

Examples:

- Import local `C:\Incoming\machine-signed.pem` under PLC name `Machine.cer`:
  use `-Name Machine.cer -DataFile 'C:\Incoming\machine-signed.pem'`.
- Export PLC `Machine.cer` to a different local name:
  use `-Name Machine.cer -OutFile 'C:\Exports\machine-backup.cer'`.
- Entering `-OutFile backup` creates `backup.cer` for operations 11/14, `backup.key`
  for 21, `backup.crl` for 31, or `backup.csr` for 41.

Quote paths containing spaces. Import and CA paths are treated literally. Export paths
must be filesystem paths; their parent directory must already exist and be writable.
The script does not create directories. If the destination already exists, interactive
mode asks for confirmation; unattended use requires `-Force`.

Exports are Base64-decoded and saved byte-for-byte, not converted to PEM/DER based on the
filename. The script stages a complete `.part` file next to the destination before moving
it into place. Protect directories used for private-key exports, including temporary files.

## 4. Action reference

The inputs below are in addition to connection/authentication parameters.
For each import, choose a file **or** its text alternative, not both.
For each export, `-OutFile` is required.

| No. | Action | Required inputs | Result / important behavior | Warm restart after action |
|---:|---|---|---|---|
| 1 | Generate self-signed identity | `-Name`, `-PrivateKeyName`, `-CommonName` | Creates certificate and key on PLC; optional generation fields below. | If the new material is used by active TLS configuration |
| 2 | Replace self-signed identity | Same as 1; deletion consent | Deletes/replaces the identity; not an atomic rollback-safe change. | If the changed material is used by active TLS configuration |
| 10 | Import own certificate | `-Name`, `-DataFile` or `-DataText` | Imports a certificate belonging to this PLC. Does not import its key. | If the certificate is used by active TLS configuration |
| 11 | Export own certificate | `-Name`, `-OutFile` | Saves certificate bytes locally. | No |
| 12 | Delete own certificate | `-Name`; deletion consent | Deletes the certificate, not an identity pair. | If the deleted certificate is used by active TLS configuration |
| 13 | Import trusted certificate | `-Name`, `-DataFile` or `-DataText` | Adds a certificate to the trusted store. | If the certificate is used by active TLS configuration |
| 14 | Export trusted certificate | `-Name`, `-OutFile` | Saves trusted certificate bytes. | No |
| 15 | Delete trusted certificate | `-Name`; deletion consent | Removes the trusted certificate. | If the deleted certificate is used by active TLS configuration |
| 20 | Import private key | `-PrivateKeyName`, `-PrivateKeyFile` or `-PrivateKeyText` | Optional `-PrivateKeyPassword` for an encrypted key. | If the key is used by active TLS configuration |
| 21 | Export private key | `-PrivateKeyName`, `-OutFile`; key-export consent | Sensitive: writes private-key bytes locally. | No |
| 22 | Delete private key | `-PrivateKeyName`; deletion consent | Deletes only the key. | If the deleted key is used by active TLS configuration |
| 23 | Import identity | `-Name`, `-PrivateKeyName`, certificate file/text, key file/text | Imports a matching certificate/key pair; not transactional. The script does not send `-PrivateKeyPassword` for this action. | If the identity is used by active TLS configuration |
| 24 | Delete identity | `-Name`, `-PrivateKeyName`; deletion consent | Deletes certificate and key; not transactional. | If the deleted identity is used by active TLS configuration |
| 30 | Import revocation list | `-Name`, `-DataFile` or `-DataText` | Imports a CRL, not a certificate. | If the CRL is used by active TLS configuration |
| 31 | Export revocation list | `-Name`, `-OutFile` | Saves CRL bytes. | No |
| 32 | Delete revocation list | `-Name`; deletion consent | Deletes the CRL. | If the deleted CRL is used by active TLS configuration |
| 40 | Create CSR with new key | `-Name` (CSR name), `-PrivateKeyName`, `-CommonName` | Generates a new PLC key and CSR; optional subject/SAN fields and `-CsrKeySize`. Does not use an existing key or sign the CSR. | If the generated key is used by active TLS configuration |
| 41 | Export CSR | `-Name`, `-OutFile` | Saves CSR for submission to a CA. | No |
| 42 | Delete CSR | `-Name`; deletion consent | Deletes the CSR; key deletion is a separate action. | No |
| 43 | CSR details | `-Name` or `-Index` | Returns CSR metadata. | No |
| 50 | Own certificate details | `-Name` or `-Index` | Returns own-certificate metadata. | No |
| 51 | Trusted certificate details | `-Name` or `-Index` | Returns trusted-certificate metadata. | No |
| 52 | CRL details | `-Name` or `-Index` | Returns CRL metadata. | No |
| 60 | Read interface network information | `-EthIfName` | Returns interface hostname and IPv4 address; read-only. | No |
| 70 | Schedule PLC warm restart | `-ConfirmReboot` | Separately gated maintenance action; the server must also enable its Maintenance mask. | Scheduled by this action |
| 80 | List SSL configurations | – | Returns `sslConfigurations` (up to 32 names), `sslConfigurationCount`, `truncated`. | No |
| 81 | SSL configuration details | `-SslConfigName` or `-Index` | Returns own certificate, TLS version, trusted certificates, CRLs and ciphers. Key name/password are not returned. | No |
| 82 | Create SSL configuration | `-SslConfigName`, `-OwnCertificate`, `-PrivateKeyName` | Optional `-PrivateKeyPassword`, `-SslVersion`, `-TrustedCertificates`, `-Crls`. Referenced store objects must already exist. | Yes for web, FTP and OPC UA servers; clients use it on the next connection |
| 83 | Modify SSL configuration | `-SslConfigName`; replacement consent | Omitted inputs keep their current values; `-TrustedCertificates -` or `-Crls -` clears a list. Validated, then deleted and recreated; not atomic. | Yes for web, FTP and OPC UA servers; clients use it on the next connection |
| 84 | Delete SSL configuration | `-SslConfigName`; deletion consent | Removes the configuration; store objects stay. | Yes for web, FTP and OPC UA servers; clients use it on the next connection |

Operation 70 is never run automatically after certificate changes. The request requires an
explicit confirmation (`-ConfirmReboot` in PowerShell, or `confirmReboot=true` in the HTTP form)
and the PLC's `allowedOperations.Maintenance` mask must be enabled. The response is sent before
the warm restart begins, after a short delay; expect the connection to drop. Only schedule it
when the machine is in a safe maintenance state and all user-partition file-writing function
blocks have finished. The restart call cannot verify writes in other application tasks.

For operations marked "If ... used by active TLS configuration," a warm restart is
necessary only when the changed object is selected by a deployed SSL/TLS configuration.
Use operation 81 to see which objects a configuration references. The service response reports
`warmRestartRequired` for every operation that can change TLS material, and reports
`warmRestartScheduled` for operation 70. A failed or timed-out update may have partially
applied changes; check the result before deciding whether to restart. B&R states that
updated TLS material takes effect after a warm restart in its
[runtime TLS-update guidance](https://help.br-automation.com/#/en/6/access_and_security/ssl/ssl_library.html);
the [own-certificate documentation](https://help.br-automation.com/#/en/6/access_and_security/ssl/ssl_download.html)
also specifies a warm restart after TLS-material updates.

### Detail lookup

For 43, 50, 51, and 52, a nonempty `-Name` takes precedence over `-Index`, even
when the name consists only of digits. Indices are zero-based. In unattended mode,
omitting both selects index 0. Interactive mode asks for name or index if neither was
supplied. Use operation 80 to list SSL configurations; certificate objects have no list
operation, so request individual indices as needed. Operation 81 selects by `-SslConfigName`
or `-Index` the same way.

### SSL configurations

Operations 82 and 83 send `-OwnCertificate`, `-PrivateKeyName`, the optional
`-PrivateKeyPassword` of that key, `-SslVersion` (`1.2` or `1.3`), and the lists
`-TrustedCertificates` and `-Crls`. A list is a string array or a comma-separated string,
for example `-TrustedCertificates CaRoot,CaSub` or `-TrustedCertificates 'CaRoot, CaSub'`;
at most 16 names of 255 bytes each. Names without an extension get `.cer` or `.crl`.
CRLs require at least one trusted certificate when creating.

For 83, every omitted input keeps the current value. Interactive prompts accept Enter to
keep a value; `-` clears a list. Because ArSsl has no edit call, the PLC validates the
merged result with the temporary name `CertWsSslValidate`, then deletes and recreates the
configuration. Pass `-PrivateKeyPassword` again when the key is encrypted; it cannot be read
back. 83 and 84 require `-AllowDelete` (or `YES` interactively).

### Subject, SAN, and generation inputs

Operations 1, 2, and 40 accept `-CommonName`, `-CountryCode`, `-StateProvince`,
`-Locality`, `-Organization`, `-OrganizationUnit`, `-ContactEmail`, `-DnsName`, `-Ip`,
and `-Uri`. CommonName is required; country defaults to `AT`; the rest are optional.
CountryCode must contain two letters.

`-DnsName`, `-Ip`, and `-Uri` are certificate/CSR subject alternative names, not network
configuration commands. Choose values appropriate to the intended identity, for example
`plc.example.com`, `192.0.2.10`, and `urn:example:machine`.

- Operations 1/2: `-KeySize 1` = RSA1024 (legacy; avoid for new deployments),
  `2` = RSA2048 (default), `3` = RSA4096.
- Operations 1/2: `-ValidTimeSeconds` defaults to 31536000 (365 days); allowed range
  is 1 through 4294967295 seconds.
- Operation 40: `-CsrKeySize 1` = RSA2048 (default), `2` = RSA4096.
  `-KeySize` and `-ValidTimeSeconds` are not used for CSR creation.
- `-PrivateKeyPassword` is sent only for 1, 2, and 20, not 23 or 40.
  Do not assume it protects keys created/imported by those other actions.

### Network readout

Operation 60 requires an actual runtime Ethernet device name, for example `IF2` or
`SL1.IF2`, not an IP address or Windows adapter name. There is no default interface.
The result's `network.dnsName` is the configured interface hostname, not a DNS-server
address, reverse lookup, or guaranteed fully qualified DNS name. `network.ip` is the
interface IPv4 address; DHCP may report `0.0.0.0` before obtaining a lease. An invalid
interface or runtime read failure returns an error, not partial network data.

## 5. Complete command-line parameter reference

All parameters are named; use the action table to determine which ones apply.
Supplying an unrelated parameter generally does not make it effective for another
action. `-OutFile` is explicitly rejected on non-export actions.

### Connection, authentication, and execution

| Parameter | Type / default | Expected input and behavior |
|---|---|---|
| `-PlcAddress` | String; no default | DNS name, IPv4 address, or HTTPS base URL, optionally with port, e.g. `plc.example.com:8443`. HTTPS is prepended if absent. No credentials, resource path, query, or fragment allowed. |
| `-ServiceName` | String; `certadmin.cgi` | Relative service resource; no query string or `..`. Must match PLC configuration. |
| `-Username` | String; optional, `''` | Stand-alone PLC login name; optional prompt interactively. Not sent with `-SessionUuid`, or when both login values are empty. |
| `-Password` | SecureString; optional, `$null` (empty) | Stand-alone login password; use `$credential.Password` or `Read-Host -AsSecureString`. Optional prompt interactively. Omitted together with username when both are empty. |
| `-SessionUuid` | String | Existing session token; only for the WsRbacAuthUpload implementation internally instancing CertWsLib. Not supported by stand-alone RunCertWs. |
| `-Operation` | Integer; menu if omitted | One of the 30 operation numbers in section 4. Runs one action and exits. |
| `-CaCertificateFile` | String; default curl trust if omitted | Nonempty local PEM certificate/bundle path; `.pem` added if no extension. |
| `-SkipCertificateCheck` | Switch; off | Disables TLS certificate verification, with warning. Test systems only. Cannot be combined with `-CaCertificateFile`. |
| `-TimeoutSeconds` | Integer; 360 | curl overall request timeout, range 1 through 2147483647 seconds. Connection timeout is fixed at 10 seconds. Does not change the PLC timeout or cancel execution there. |
| `-NonInteractive` | Switch; off | Never prompts; requires `-Operation` and all required action values. Empty login values select direct access. |

### Object selection and generation

| Parameter | Type / default | Expected input and use |
|---|---|---|
| `-Name` | String | PLC certificate/CRL/CSR object name; defaults to `.cer`/`.crl`/`.csr` by operation, including detail lookup. |
| `-PrivateKeyName` | String | PLC key object name; defaults to `.key` if no extension. Also the SSL configuration key for 82/83. |
| `-PrivateKeyPassword` | SecureString; omitted | Optional generated/imported key password for 1/2/20, or the SSL configuration key password for 82/83. |
| `-CountryCode` | String; `AT` | Two-letter subject country, for 1/2/40. |
| `-StateProvince` | String; omitted | Subject state/province, for 1/2/40. |
| `-Locality` | String; omitted | Subject city/locality, for 1/2/40. |
| `-Organization` | String; omitted | Subject organization, for 1/2/40. |
| `-OrganizationUnit` | String; omitted | Subject organizational unit, for 1/2/40. |
| `-ContactEmail` | String; omitted | Subject email address, for 1/2/40. |
| `-CommonName` | String; required for 1/2/40 | Subject common name, e.g. `plc.example.com`. |
| `-DnsName` | String; omitted | DNS subject alternative name, for 1/2/40; not a network read selector. |
| `-Ip` | String; omitted | IP subject alternative name, for 1/2/40; does not set PLC IP. |
| `-EthIfName` | String; required for 60 | Runtime Ethernet interface name, maximum 80 UTF-8 bytes. |
| `-Uri` | String; omitted | URI subject alternative name, for 1/2/40. |
| `-Index` | UInt32; 0 | Detail index for 43/50/51/52/81, range 0 through 4294967295; name takes precedence. |
| `-SslConfigName` | String; required for 82-84 | SSL configuration name, at most 255 bytes; for 81 it takes precedence over `-Index`. |
| `-OwnCertificate` | String; required for 82 | Own certificate presented by the SSL configuration; `.cer` added if no extension. |
| `-SslVersion` | `1.2` or `1.3`; omitted | TLS version for 82/83. Omitted: TLS 1.2 on create, unchanged on modify. |
| `-TrustedCertificates` | String array; omitted | Trusted-certificate names for 82/83; at most 16. `-` clears on 83. |
| `-Crls` | String array; omitted | CRL names for 82/83; at most 16. `-` clears on 83. |
| `-ValidTimeSeconds` | Integer; 31536000 | Self-signed certificate lifetime for 1/2; positive UInt32 range. |
| `-KeySize` | Integer; 2 | 1=RSA1024, 2=RSA2048, 3=RSA4096; for 1/2. |
| `-CsrKeySize` | Integer; 1 | 1=RSA2048, 2=RSA4096; for 40. |

### Import, export, and consent

| Parameter | Type / default | Expected input and use |
|---|---|---|
| `-DataFile` | String | Local PEM/DER certificate or CRL path for 10/13/23/30; defaults to `.cer` or `.crl`. Mutually exclusive with `-DataText`. |
| `-PrivateKeyFile` | String | Local PEM/DER key path for 20/23; defaults to `.key`. Mutually exclusive with `-PrivateKeyText`. |
| `-DataText` | String | Raw PEM certificate/CRL text for 10/13/23/30, not a path or pre-encoded Base64 blob. |
| `-PrivateKeyText` | String | Raw PEM key text for 20/23, not a path or pre-encoded Base64 blob. |
| `-OutFile` | String | Required local export path for 11/14/21/31/41; no default basename; extension defaults by operation (section 3). |
| `-AllowDelete` | Switch; off | Preauthorizes replacement/deletion for 2/12/15/22/24/32/42 and SSL modify/delete 83/84. |
| `-AllowPrivateKeyExport` | Switch; off | Preauthorizes private-key export for 21. |
| `-ConfirmReboot` | Switch; off | Explicitly confirms operation 70. Does not override the PLC's disabled-by-default Maintenance mask. |
| `-Force` | Switch; off | Preauthorizes overwriting an existing local export file only. Does not grant PLC deletion or key-export consent. |

Without a relevant consent switch, interactive mode requires the exact uppercase answer
`YES`. For operation 70, `-ConfirmReboot` is required in noninteractive mode. Consent
switches do not bypass PLC roles or allowed-action masks. As an advanced PowerShell script,
the client also accepts standard common parameters such as `-ErrorAction`; it does not
implement `-WhatIf` or `-Confirm`/ShouldProcess. Use `Get-Help .\CertWsInterface.ps1` for the
script's built-in help.

### Input sizes

The client checks UTF-8 byte lengths, which can differ from character counts:

- Username/password: at most 128 bytes each.
- Name, PrivateKeyName, PrivateKeyPassword, CommonName, Organization,
  OrganizationUnit: at most 255 bytes each.
- StateProvince, Locality, ContactEmail, DnsName, Ip, Uri: at most 513 bytes each.
- EthIfName: at most 80 bytes.
- SslConfigName, OwnCertificate: at most 255 bytes each; TrustedCertificates and Crls:
  at most 16 entries of 255 bytes, at most 4200 bytes as a comma-separated list.
- Certificate/CRL file or UTF-8 text: 1 through 16384 bytes.
- Key file or UTF-8 text: 1 through 8192 bytes.
- Total URL-encoded request body: at most 40959 bytes. Two individually valid imports
  can still exceed this total after Base64 and URL encoding.

File inputs are read as bytes and Base64-encoded automatically. Text inputs are sent as
raw PEM form fields. Runtime parsing can impose additional content requirements.
Object-name limits include any automatically added extension. Export overwrite checks
apply to the final, extension-completed destination.

## 6. Usage examples

These examples reuse `@connection` from section 2. Files and output directories must
already be available as described in section 3.

### Generate, inspect, and export a self-signed identity

```powershell
.\CertWsInterface.ps1 @connection -Operation 1 -Name Machine.cer `
    -PrivateKeyName Machine.key -CommonName plc.example.com `
    -DnsName plc.example.com -Ip 192.0.2.10 -CountryCode AT `
    -Organization 'Example Company' -KeySize 2 -ValidTimeSeconds 31536000

.\CertWsInterface.ps1 @connection -Operation 50 -Name Machine.cer
.\CertWsInterface.ps1 @connection -Operation 11 -Name Machine.cer `
    -OutFile 'C:\Exports\Machine.cer'
```

To replace that identity, use operation 2 with the same generation arguments and
`-AllowDelete`. Back up required objects first; replacement is destructive.

### Import an identity or an encrypted key separately

```powershell
# Matching certificate and key; operation 23 does not send a key password.
.\CertWsInterface.ps1 @connection -Operation 23 -Name Machine.cer `
    -PrivateKeyName Machine.key -DataFile 'C:\Incoming\machine.pem' `
    -PrivateKeyFile 'C:\Incoming\machine.key'

# Separate key import supports a password, if required by the source key.
$keyPassword = Read-Host 'Key password' -AsSecureString
.\CertWsInterface.ps1 @connection -Operation 20 -PrivateKeyName OtherMachine.key `
    -PrivateKeyFile 'C:\Incoming\encrypted.key' -PrivateKeyPassword $keyPassword
```

### Install a trusted certificate or CRL; use PEM text instead of a file

```powershell
.\CertWsInterface.ps1 @connection -Operation 13 -Name RootCa.cer `
    -DataFile 'C:\Incoming\root-ca.pem'
.\CertWsInterface.ps1 @connection -Operation 30 -Name RootCa.crl `
    -DataFile 'C:\Incoming\root-ca.crl'

$pem = Get-Content -LiteralPath 'C:\Incoming\machine-signed.pem' -Raw
.\CertWsInterface.ps1 @connection -Operation 10 -Name Machine.cer -DataText $pem
```

`-PrivateKeyText` is the analogous text alternative for key imports.

### Generate a CSR, have it signed externally, and import the certificate

```powershell
.\CertWsInterface.ps1 @connection -Operation 40 -Name NewMachine.csr `
    -PrivateKeyName NewMachine.key -CommonName plc.example.com `
    -DnsName plc.example.com -CsrKeySize 1
.\CertWsInterface.ps1 @connection -Operation 41 -Name NewMachine.csr `
    -OutFile 'C:\Exports\NewMachine.csr'

# Submit the CSR to your CA outside this script, then import its signed certificate.
.\CertWsInterface.ps1 @connection -Operation 10 -Name NewMachine.cer `
    -DataFile 'C:\Incoming\NewMachine-signed.pem'
```

Keep the generated matching key on the PLC. Importing the signed certificate does not
generate or import a replacement key.

### Explicit consent, local overwrite, and details by index

```powershell
# Sensitive operation: restrict access to this directory and resulting file.
.\CertWsInterface.ps1 @connection -Operation 21 -PrivateKeyName Machine.key `
    -OutFile 'C:\Restricted\Machine.key' -AllowPrivateKeyExport

# Force permits local overwrite, not PLC deletion.
.\CertWsInterface.ps1 @connection -Operation 11 -Name Machine.cer `
    -OutFile 'C:\Exports\Machine.cer' -Force

.\CertWsInterface.ps1 @connection -Operation 51 -Index 0
.\CertWsInterface.ps1 @connection -Operation 24 -Name Machine.cer `
    -PrivateKeyName Machine.key -AllowDelete
```

### Schedule a PLC warm restart

```powershell
.\CertWsInterface.ps1 @connection -Operation 70 -ConfirmReboot -NonInteractive
```

The PLC must separately enable `allowedOperations.Maintenance` for operation 70. The
PowerShell switch is sent as `confirmReboot=true`; without it, interactive mode asks for
the exact answer `YES` and `-NonInteractive` refuses to send the request. The server
acknowledges first and then requests a warm restart. The connection will drop. This does
not happen automatically after any certificate operation. Before scheduling, ensure the
machine is in a safe maintenance state and all function blocks writing to the user
partition have completed; see the [B&R SYSreset documentation](https://help.br-automation.com/#/en/6/libraries/sys_lib/fbks/sysreset.html).

### Manage SSL configurations

```powershell
# List and inspect
(.\CertWsInterface.ps1 @connection -Operation 80 | ConvertFrom-Json).sslConfigurations
.\CertWsInterface.ps1 @connection -Operation 81 -SslConfigName WebServerSsl

# Create from objects already in the certificate store
.\CertWsInterface.ps1 @connection -Operation 82 -SslConfigName WebServerSsl `
    -OwnCertificate Machine -PrivateKeyName Machine -SslVersion 1.3 `
    -TrustedCertificates CaRoot,CaSub -Crls CaRoot -NonInteractive

# Change only the TLS version and clear the CRL list; then delete
.\CertWsInterface.ps1 @connection -Operation 83 -SslConfigName WebServerSsl `
    -SslVersion 1.2 -Crls - -AllowDelete -NonInteractive
.\CertWsInterface.ps1 @connection -Operation 84 -SslConfigName WebServerSsl -AllowDelete
```

Operations 82-84 report `warmRestartRequired: true`: the web, FTP, and OPC UA servers use the
changed configuration only after a warm restart (operation 70); SSL clients use it on their
next connection. Whether runtime-created configurations survive a restart or a new transfer
is not documented by B&R; verify on your target and keep the configuration in the project
when it must be permanent.

### Read and process network information

```powershell
$result = .\CertWsInterface.ps1 @connection -Operation 60 -EthIfName IF2 |
    ConvertFrom-Json
$result.network.dnsName
$result.network.ip
```

## 7. Output, errors, and security

Successful operations emit a JSON string on the success output stream, not an already
parsed PowerShell object. Use `ConvertFrom-Json` to process it. Depending on the action,
the response includes `certificate`, `crl`, `csr`, `network`, `sslConfigurations`,
`sslConfiguration`, or `sslConfigName`, as well as `status`,
`state`, `operation`, `warmRestartRequired`, `statusID`, `dataSize`, and `neededDataSize`.
When `warmRestartRequired` is true, `warmRestartNote` explains that the changed material
must be active in TLS configuration for the warm restart to be required. Operation 70
returns `warmRestartScheduled: true`.

Exports print a host message with the destination and byte count, save decoded bytes,
then emit JSON with the Base64 `data` property removed. `-OutFile` saves exported object
bytes, not a JSON report. Use PowerShell output redirection if you need to save JSON;
the script does not automatically create a test log or report.

Non-200 HTTP responses, curl failures, invalid JSON, and unsuccessful PLC status cause
errors. Single-operation startup/action errors exit with code 1. Menu action errors are
displayed and allow another selection.

Common cases:

| Error | Meaning / next step |
|---|---|
| Missing required parameter | Supply the input from the action table or allow prompting. |
| TLS/curl failure | Check address, connectivity, certificate trust, and hostname match. |
| HTTP 400 | Invalid or oversized input; inspect the returned reason. |
| HTTP 401 / 403 | Wrong/expired credentials or session, missing role, or disabled action. |
| HTTP 409 | Service instance is busy; establish the preceding operation's outcome. |
| HTTP 500 | Runtime certificate/network failure; inspect `statusID` and reason. |
| HTTP 503 | Temporary authentication-failure block or a PLC warm restart already pending. |
| HTTP 504 / client timeout | Outcome may be unknown: PLC execution is not cancelled. |

**There is no automatic retry.** After a timeout or transport failure, check the PLC's
state before retrying a create, import, replace, or delete action. Independent webservice
instances still share the PLC certificate store; coordinate conflicting changes.

Passwords are SecureString parameters, but must be converted to plaintext in memory to
send the HTTPS form. The script supplies the form through curl's standard input rather
than putting credentials/key material on curl's command line or in request temporary
files. This is not a guarantee against privileged inspection or memory exposure.
Do not place plaintext secrets or private-key text in command history, scripts, transcripts,
or source control. Treat session UUIDs as credentials.

`-CaCertificateFile` controls the client's HTTPS trust only; it does not import a trusted
certificate into the PLC. Conversely, operation 13 changes the PLC trusted store, not
the client's trust. Prefer verified HTTPS. `-SkipCertificateCheck` is only for a trusted
test environment and does not make an untrusted connection secure.
