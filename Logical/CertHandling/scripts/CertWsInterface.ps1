#Requires -Version 5.1
<#
.SYNOPSIS
Interactive or command-line client for certificate, network, and maintenance operations.
.DESCRIPTION
Without -Operation, displays a repeating menu. With -Operation, runs one action.
Missing required values are prompted unless -NonInteractive is set. Passwords
are SecureString parameters; use Read-Host -AsSecureString or Get-Credential.
Username and Password are optional and default to empty. When both are empty,
requests go directly to ServiceName without user/password fields or an RBAC login.
This requires disableRbacAuth on the PLC and certificate-based TLS partner
authentication on BOTH sides. Anyone holding accepted certificates and their
private keys can administer the enabled certificate operations: use a dedicated
TLS configuration and dedicated certificates exclusively for certificate administration.
This script does not configure mutual TLS or select a TLS client certificate.
Requires curl.exe. TLS verification is on unless -SkipCertificateCheck is set.
Use -CaCertificateFile to trust a PEM CA bundle or self-signed PLC certificate.
Extensionless names/paths default to .cer, .key, .crl, or .csr by operation;
HTTPS trust file paths default to .pem. Explicit extensions are preserved.
SessionUuid requires the WsRbacAuthUpload implementation that instances CertWsLib.
See CertWsInterface.UserGuide.md for parameters and examples.
.EXAMPLE
.\CertWsInterface.ps1 -PlcAddress plc.example.com
.EXAMPLE
.\CertWsInterface.ps1 -PlcAddress plc.example.com -Username maint -Operation 50 -Index 0
.EXAMPLE
.\CertWsInterface.ps1 -PlcAddress plc.example.com -Username maint -Operation 60 -EthIfName IF2
.EXAMPLE
.\CertWsInterface.ps1 -PlcAddress plc.example.com -Username maint -Operation 70 -ConfirmReboot
.EXAMPLE
.\CertWsInterface.ps1 -PlcAddress plc.example.com -Username maint -Operation 82 -SslConfigName WebSsl -OwnCertificate web -PrivateKeyName web -SslVersion 1.3
#>
[CmdletBinding()]
param(
    [string]$PlcAddress,
    [string]$ServiceName = 'certadmin.cgi',
    [string]$Username = '',
    [securestring]$Password = $null,
    [string]$SessionUuid,
    [ValidateSet(1,2,10,11,12,13,14,15,20,21,22,23,24,30,31,32,40,41,42,43,50,51,52,60,70,80,81,82,83,84)]
    [int]$Operation,
    [string]$Name,
    [string]$PrivateKeyName,
    [securestring]$PrivateKeyPassword,
    [string]$CountryCode = 'AT',
    [string]$StateProvince,
    [string]$Locality,
    [string]$Organization,
    [string]$OrganizationUnit,
    [string]$ContactEmail,
    [string]$CommonName,
    [string]$DnsName,
    [string]$Ip,
    [string]$EthIfName,
    [string]$Uri,
    [string]$SslConfigName,
    [string]$OwnCertificate,
    [ValidateSet('1.2','1.3')][string]$SslVersion,
    [string[]]$TrustedCertificates,
    [string[]]$Crls,
    [uint32]$Index = 0,
    [ValidateRange(1,4294967295)][long]$ValidTimeSeconds = 31536000,
    [ValidateSet(1,2,3)][int]$KeySize = 2,
    [ValidateSet(1,2)][int]$CsrKeySize = 1,
    [string]$DataFile,
    [string]$PrivateKeyFile,
    [string]$DataText,
    [string]$PrivateKeyText,
    [string]$OutFile,
    [switch]$AllowDelete,
    [switch]$AllowPrivateKeyExport,
    [switch]$ConfirmReboot,
    [switch]$Force,
    [string]$CaCertificateFile,
    [switch]$SkipCertificateCheck,
    [ValidateRange(1,2147483647)][int]$TimeoutSeconds = 360,
    [switch]$NonInteractive
)

$operationNames = [ordered]@{
    1 = 'Identity: generate self-signed'; 2 = 'Identity: replace self-signed'
    23 = 'Identity: import certificate and key'; 24 = 'Identity: delete certificate and key'
    10 = 'Own certificate: import'; 11 = 'Own certificate: export'; 12 = 'Own certificate: delete'
    13 = 'Trusted certificate: import'; 14 = 'Trusted certificate: export'; 15 = 'Trusted certificate: delete'
    20 = 'Private key: import'; 21 = 'Private key: export'; 22 = 'Private key: delete'
    30 = 'Revocation list: import'; 31 = 'Revocation list: export'; 32 = 'Revocation list: delete'
    40 = 'Signing request: create with new key'; 41 = 'Signing request: export'; 42 = 'Signing request: delete'
    43 = 'Signing request: details'; 50 = 'Own certificate: details'
    51 = 'Trusted certificate: details'; 52 = 'Revocation list: details'
    60 = 'Network: read interface DNS hostname and IPv4 address'
    70 = 'Maintenance: schedule PLC warm restart'
    80 = 'SSL configuration: list'; 81 = 'SSL configuration: details'
    82 = 'SSL configuration: create'; 83 = 'SSL configuration: modify'; 84 = 'SSL configuration: delete'
}
$initialValues = @{}
foreach ($key in $PSBoundParameters.Keys) { $initialValues[$key] = $PSBoundParameters[$key] }

function Read-CertValue {
    param([string]$Label, [object]$Value, [switch]$Optional, [switch]$Secret)
    if ($null -ne $Value -and "$Value" -ne '') { return $Value }
    if ($NonInteractive) {
        if ($Optional) { return }
        throw "Missing required parameter: $Label."
    }
    do {
        if ($Secret) { $answer = Read-Host "$Label (Enter for none if optional)" -AsSecureString }
        else { $answer = Read-Host $Label }
        if ($Optional -or ($Secret -and $answer.Length -gt 0) -or
            (-not $Secret -and -not [string]::IsNullOrWhiteSpace($answer))) { return $answer }
        Write-Host 'A value is required.'
    } while ($true)
}

function ConvertFrom-CertSecret {
    param([securestring]$Value)
    if ($null -eq $Value) { return '' }
    $pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Value)
    try { [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer) }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer) }
}

function Add-CertDefaultExtension {
    param([string]$Path, [string]$Extension)
    if ([IO.Path]::GetFileName($Path) -and -not [IO.Path]::HasExtension($Path)) {
        return [IO.Path]::ChangeExtension($Path, $Extension)
    }
    return $Path
}

function Get-CertCaFile {
    param([string]$Path)
    $Path = Read-CertValue 'CaCertificateFile (trusted PEM certificate/bundle path; Enter for system trust)' $Path -Optional
    if ([string]::IsNullOrWhiteSpace($Path)) { return }
    $Path = Add-CertDefaultExtension $Path '.pem'
    $item = Get-Item -LiteralPath $Path -ErrorAction Stop
    if ($item -isnot [IO.FileInfo] -or $item.Length -eq 0) {
        throw 'CaCertificateFile must be a nonempty file containing trusted PEM certificates.'
    }
    return $item.FullName
}

function Get-CertEndpoint {
    $address = Read-CertValue 'PlcAddress (IP, DNS name, or HTTPS base URL)' $PlcAddress
    if ($address -notmatch '^[a-zA-Z][a-zA-Z0-9+.-]*://') { $address = "https://$address" }
    $parsed = $null
    if (-not [System.Uri]::TryCreate($address, [UriKind]::Absolute, [ref]$parsed) -or
        $parsed.Scheme -ne 'https' -or -not $parsed.Host -or $parsed.UserInfo -or
        $parsed.Query -or $parsed.Fragment -or $parsed.AbsolutePath -ne '/') {
        throw 'PlcAddress must be an HTTPS host, optionally with a port, without credentials, path, query, or fragment.'
    }
    if ($ServiceName -notmatch '^[a-zA-Z0-9_./-]+$' -or $ServiceName.Contains('..')) {
        throw 'ServiceName must be a relative resource path without query parameters or parent traversal.'
    }
    $endpoint = $parsed.AbsoluteUri.TrimEnd('/') + '/' + $ServiceName.TrimStart('/')
    if ($SessionUuid) { $endpoint += '?uuid=' + [System.Uri]::EscapeDataString($SessionUuid) }
    return $endpoint
}

function Confirm-CertAction {
    param([string]$Message, [bool]$Granted, [string]$RequiredSwitch)
    if ($Granted) { return }
    if ($NonInteractive) { throw "$Message requires -$RequiredSwitch." }
    if ((Read-Host "$Message Type YES to continue") -cne 'YES') { throw 'Action cancelled; no request sent.' }
}

function Add-CertImport {
    param([hashtable]$Values, [hashtable]$Fields, [switch]$PrivateKey, [string]$Extension = '.cer')
    $fileKey = 'DataFile'; $textKey = 'DataText'; $field = 'data'; $limit = 16384
    if ($PrivateKey) {
        $fileKey = 'PrivateKeyFile'; $textKey = 'PrivateKeyText'; $field = 'privateKeyData'; $limit = 8192
        $Extension = '.key'
    }
    if ($Values[$fileKey] -and $Values[$textKey]) { throw "Use either -$fileKey or -$textKey, not both." }
    if ($Values[$textKey]) {
        $bytes = [Text.Encoding]::UTF8.GetBytes($Values[$textKey])
        $field = $textKey.Substring(0,1).ToLowerInvariant() + $textKey.Substring(1)
        $Fields[$field] = $Values[$textKey]
    } else {
        $path = Read-CertValue "$fileKey (PEM or DER input path; default extension $Extension)" $Values[$fileKey]
        $path = Add-CertDefaultExtension $path $Extension
        $item = Get-Item -LiteralPath $path -ErrorAction Stop
        if ($item.PSIsContainer -or $item.Length -eq 0 -or $item.Length -gt $limit) {
            throw "$fileKey must be a nonempty file of at most $limit bytes."
        }
        $bytes = [IO.File]::ReadAllBytes($item.FullName)
        $Fields[$field] = [Convert]::ToBase64String($bytes)
    }
    if ($bytes.Length -eq 0 -or $bytes.Length -gt $limit) {
        throw "$textKey must encode to 1 through $limit bytes."
    }
}

function ConvertTo-CertSslList {
    param([object]$Value, [string]$Label, [string]$Extension, [switch]$AllowClear)
    $entries = @(@($Value) | ForEach-Object { "$_" -split ',' } | ForEach-Object { $_.Trim() })
    if ($AllowClear -and $entries.Count -eq 1 -and $entries[0] -eq '-') { return '-' }
    if ($entries.Count -gt 16) { throw "$Label accepts at most 16 entries." }
    $names = foreach ($entry in $entries) {
        if ($entry -eq '' -or $entry -eq '-') { throw "$Label must not contain empty entries or '-' together with names." }
        $entry = Add-CertDefaultExtension $entry $Extension
        if ([Text.Encoding]::UTF8.GetByteCount($entry) -gt 255) { throw "$Label entry '$entry' exceeds 255 bytes." }
        $entry
    }
    return ($names -join ',')
}

function Invoke-CertForm {
    param([string]$Endpoint, [hashtable]$Fields)
    $pairs = foreach ($key in $Fields.Keys) {
        [System.Uri]::EscapeDataString($key) + '=' + [System.Uri]::EscapeDataString([string]$Fields[$key])
    }
    $body = $pairs -join '&'
    if ($body.Length -gt 40959) { throw 'Encoded form exceeds the PLC request buffer (40959 bytes).' }
    # Keep credentials and key material off curl's process command line and out of temporary files.
    $arguments = @('--disable', '--silent', '--show-error', '--proto', '=https',
        '--connect-timeout', '10', '--max-time', "$TimeoutSeconds",
        '--header', 'Content-Type: application/x-www-form-urlencoded',
        '--data', '@-', '--write-out', "`n%{http_code}", '--url', $Endpoint)
    if ($CaCertificateFile) { $arguments += @('--cacert', $CaCertificateFile) }
    if ($SkipCertificateCheck) { $arguments += '--insecure' }
    $output = @($body | & curl.exe @arguments)
    $exitCode = $LASTEXITCODE
    if ($exitCode -ne 0) {
        throw "HTTPS request failed (curl exit $exitCode). Check connectivity/TLS. No automatic retry: the PLC may have executed the operation."
    }
    $raw = $output -join "`n"
    $split = $raw.LastIndexOf("`n")
    if ($split -lt 0 -or $raw.Substring($split + 1) -notmatch '^\d{3}$') {
        throw 'Invalid HTTP response from curl.'
    }
    $http = [int]$raw.Substring($split + 1)
    $json = $raw.Substring(0, $split)
    if ($http -ne 200) { throw "HTTP ${http}: $json" }
    try { $response = $json | ConvertFrom-Json -ErrorAction Stop }
    catch { throw "PLC returned invalid JSON: $($_.Exception.Message)" }
    if ($response.status -ne 'ok') { throw "PLC operation failed: $json" }
    return $response
}

function Invoke-CertOperation {
    param([int]$Number, [string]$Endpoint, [hashtable]$Values)
    $fields = @{ operation = $Number }
    $details = $Number -in @(43,50,51,52)
    $export = $Number -in @(11,14,21,31,41)
    $extension = '.cer'
    if ($Number -in @(20,21,22)) { $extension = '.key' }
    elseif ($Number -in @(30,31,32,52)) { $extension = '.crl' }
    elseif ($Number -in @(40,41,42,43)) { $extension = '.csr' }
    if ($ConfirmReboot -and $Number -ne 70) { throw '-ConfirmReboot is only valid for operation 70.' }
    if (-not $export -and $Values.OutFile) { throw '-OutFile is only valid for export operations.' }
    if ($Number -eq 60) {
        $fields.ethIfName = Read-CertValue 'EthIfName (Ethernet interface, for example IF2)' $Values.EthIfName
        if ([string]::IsNullOrWhiteSpace($fields.ethIfName)) { throw 'EthIfName must not be blank.' }
    } elseif ($details) {
        if (-not $Values.ContainsKey('Name') -and -not $Values.ContainsKey('Index') -and -not $NonInteractive) {
            $Values.Name = Read-Host "Object name (default extension $extension; Enter to look up by zero-based index)"
            if (-not $Values.Name) { $Values.Index = Read-Host 'Index [0]' }
        }
        if ($Values.Name) { $fields.name = $Values.Name }
        elseif ($Values.Index) { $fields.index = [uint32]::Parse([string]$Values.Index) }
        else { $fields.index = 0 }
    } elseif ($Number -eq 81) {
        if (-not $Values.ContainsKey('SslConfigName') -and -not $Values.ContainsKey('Index') -and -not $NonInteractive) {
            $Values.SslConfigName = Read-Host 'SslConfigName (Enter to look up by zero-based index)'
            if (-not $Values.SslConfigName) { $Values.Index = Read-Host 'Index [0]' }
        }
        if ($Values.SslConfigName) { $fields.sslConfigName = $Values.SslConfigName }
        elseif ($Values.Index) { $fields.index = [uint32]::Parse([string]$Values.Index) }
        else { $fields.index = 0 }
    } elseif ($Number -in @(82,83,84)) {
        $fields.sslConfigName = Read-CertValue 'SslConfigName (PLC SSL configuration name)' $Values.SslConfigName
        if ([string]::IsNullOrWhiteSpace($fields.sslConfigName)) { throw 'SslConfigName must not be blank.' }
    } elseif ($Number -notin @(20,21,22,70,80)) {
        $fields.name = Read-CertValue "Name (PLC object name; default extension $extension)" $Values.Name
    }
    if ($fields.ContainsKey('name')) { $fields.name = Add-CertDefaultExtension $fields.name $extension }
    if ($Number -in @(82,83)) {
        $keep = $Number -eq 83
        $hint = ''
        if ($keep) { $hint = '; Enter keeps current' }
        $own = Read-CertValue "OwnCertificate (PLC certificate name; default extension .cer$hint)" $Values.OwnCertificate -Optional:$keep
        if ($own) { $fields.ownCertificate = Add-CertDefaultExtension $own '.cer' }
        $keyName = Read-CertValue "PrivateKeyName (PLC key name; default extension .key$hint)" $Values.PrivateKeyName -Optional:$keep
        if ($keyName) { $fields.privateKeyName = Add-CertDefaultExtension $keyName '.key' }
        $secret = Read-CertValue 'PrivateKeyPassword (optional)' $Values.PrivateKeyPassword -Optional -Secret
        if ($null -ne $secret -and $secret.Length -gt 0) { $fields.privateKeyPassword = ConvertFrom-CertSecret $secret }
        $version = $Values.SslVersion
        if (-not $Values.ContainsKey('SslVersion') -and -not $NonInteractive) {
            $version = Read-Host "SslVersion (1.2 or 1.3; Enter for $(if ($keep) { 'current' } else { 'default 1.2' }))"
        }
        if ($version) {
            if ("$version" -notin @('1.2','1.3')) { throw 'SslVersion must be 1.2 or 1.3.' }
            $fields.sslVersion = "$version"
        }
        $listHint = 'comma-separated, optional'
        if ($keep) { $listHint = 'comma-separated; Enter keeps current, - clears' }
        foreach ($list in @(@{ Key = 'TrustedCertificates'; Field = 'trustedCertificates'; Ext = '.cer' },
                            @{ Key = 'Crls'; Field = 'crls'; Ext = '.crl' })) {
            $value = $Values[$list.Key]
            if (-not $Values.ContainsKey($list.Key) -and -not $NonInteractive) { $value = Read-Host "$($list.Key) ($listHint)" }
            if ($null -ne $value -and "$value" -ne '') {
                $fields[$list.Field] = ConvertTo-CertSslList $value $list.Key $list.Ext -AllowClear:$keep
            }
        }
        if (-not $keep -and $fields.crls -and -not $fields.trustedCertificates) {
            throw 'Crls require at least one trusted certificate.'
        }
    }
    if ($Number -in @(1,2,20,21,22,23,24,40)) {
        $keyName = Read-CertValue 'PrivateKeyName (PLC key name; default extension .key)' $Values.PrivateKeyName
        $fields.privateKeyName = Add-CertDefaultExtension $keyName '.key'
    }
    if ($Number -in @(1,2,40)) {
        $fields.commonName = Read-CertValue 'CommonName' $Values.CommonName
        $defaults = @{ CountryCode = $CountryCode; KeySize = $KeySize; CsrKeySize = $CsrKeySize; ValidTimeSeconds = $ValidTimeSeconds }
        $subjectFields = @('CountryCode','StateProvince','Locality','Organization','OrganizationUnit',
            'ContactEmail','DnsName','Ip','Uri')
        if ($Number -eq 40) { $subjectFields += 'CsrKeySize' }
        else { $subjectFields += @('KeySize','ValidTimeSeconds') }
        foreach ($key in $subjectFields) {
            $value = $Values[$key]
            if (-not $Values.ContainsKey($key)) {
                $value = $defaults[$key]
                if (-not $NonInteractive) {
                    $hint = "$key (optional)"
                    if ($defaults.ContainsKey($key)) { $hint = "$key [$value]" }
                    if ($key -eq 'KeySize') { $hint += ' 1=RSA1024, 2=RSA2048, 3=RSA4096' }
                    if ($key -eq 'CsrKeySize') { $hint += ' 1=RSA2048, 2=RSA4096' }
                    $answer = Read-Host $hint
                    if ($answer -ne '') { $value = $answer }
                }
            }
            if ($null -ne $value -and "$value" -ne '') {
                if ($key -eq 'CountryCode' -and $value -notmatch '^[A-Za-z]{2}$') { throw 'CountryCode must contain two letters.' }
                if ($key -eq 'KeySize' -and "$value" -notin @('1','2','3')) { throw 'KeySize must be 1, 2, or 3.' }
                if ($key -eq 'CsrKeySize' -and "$value" -notin @('1','2')) { throw 'CsrKeySize must be 1 or 2.' }
                if ($key -eq 'ValidTimeSeconds' -and ([uint32]::Parse("$value") -eq 0)) { throw 'ValidTimeSeconds must be positive.' }
                $fieldName = $key.Substring(0,1).ToLowerInvariant() + $key.Substring(1)
                $fields[$fieldName] = $value
            }
        }
    }
    if ($Number -in @(1,2,20)) {
        $secret = Read-CertValue 'PrivateKeyPassword (optional)' $Values.PrivateKeyPassword -Optional -Secret
        if ($null -ne $secret) { $fields.privateKeyPassword = ConvertFrom-CertSecret $secret }
    }
    if ($Number -in @(10,13,23,30)) { Add-CertImport $Values $fields -Extension $extension }
    if ($Number -in @(20,23)) { Add-CertImport $Values $fields -PrivateKey }
    $destination = $null
    if ($export) {
        $path = Read-CertValue "OutFile (local export path; default extension $extension)" $Values.OutFile
        $path = Add-CertDefaultExtension $path $extension
        $destination = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($path)
        if (-not [IO.Directory]::Exists([IO.Path]::GetDirectoryName($destination))) { throw 'Export directory does not exist.' }
        if (Test-Path -LiteralPath $destination) {
            if ([IO.Directory]::Exists($destination)) { throw 'OutFile points to a directory.' }
            Confirm-CertAction "Overwrite '$destination'?" ([bool]$Force) 'Force'
        }
    }
    if ($Number -in @(2,12,15,22,24,32,42)) {
        Confirm-CertAction "Delete/replace PLC object '$($fields.name) $($fields.privateKeyName)'?" ([bool]$AllowDelete) 'AllowDelete'
        $fields.allowDelete = 'true'
    }
    if ($Number -in @(83,84)) {
        Confirm-CertAction "Delete/replace SSL configuration '$($fields.sslConfigName)'? TLS endpoints using it are affected." ([bool]$AllowDelete) 'AllowDelete'
        $fields.allowDelete = 'true'
    }
    if ($Number -eq 21) {
        Confirm-CertAction 'Export a PRIVATE KEY? Protect the resulting file.' ([bool]$AllowPrivateKeyExport) 'AllowPrivateKeyExport'
        $fields.allowPrivateKeyExport = 'true'
    }
    if ($Number -eq 70) {
        Confirm-CertAction 'Schedule a PLC warm restart? Ensure file writes are complete; the connection will drop.' ([bool]$ConfirmReboot) 'ConfirmReboot'
        $fields.confirmReboot = 'true'
    }
    $limits = @{ name=255; privateKeyName=255; privateKeyPassword=255; commonName=255
        organization=255; organizationUnit=255; countryCode=9; stateProvince=513
        locality=513; contactEmail=513; dnsName=513; ip=513; uri=513; ethIfName=80
        sslConfigName=255; ownCertificate=255; trustedCertificates=4200; crls=4200 }
    foreach ($key in $limits.Keys) {
        if ($fields.ContainsKey($key) -and [Text.Encoding]::UTF8.GetByteCount([string]$fields[$key]) -gt $limits[$key]) {
            throw "$key exceeds the PLC field limit ($($limits[$key]) bytes)."
        }
    }
    if (-not $SessionUuid -and (-not [string]::IsNullOrEmpty($script:Username) -or
        ($null -ne $script:Password -and $script:Password.Length -gt 0))) {
        $fields.user = [string]$script:Username
        $fields.password = ConvertFrom-CertSecret $script:Password
        if ([Text.Encoding]::UTF8.GetByteCount($fields.user) -gt 128 -or
            [Text.Encoding]::UTF8.GetByteCount($fields.password) -gt 128) { throw 'Username/password exceed the PLC limit (128 bytes).' }
    }
    try { $response = Invoke-CertForm $Endpoint $fields }
    finally { $fields.Clear() }
    if ($export) {
        if (-not $response.data) { throw 'PLC response contains no export data.' }
        $bytes = [Convert]::FromBase64String($response.data)
        if ($bytes.Length -ne $response.dataSize) { throw 'Export dataSize does not match the decoded data.' }
        # Stage a complete file before replacing an existing export.
        $partial = "$destination.$([Guid]::NewGuid().ToString('N')).part"
        try {
            [IO.File]::WriteAllBytes($partial, $bytes)
            Move-Item -LiteralPath $partial -Destination $destination -Force -ErrorAction Stop
        } finally {
            if (Test-Path -LiteralPath $partial) { Remove-Item -LiteralPath $partial -ErrorAction Stop }
        }
        Write-Host "Saved $($bytes.Length) bytes to $destination"
        $response.PSObject.Properties.Remove('data')
    }
    $response | ConvertTo-Json -Depth 8
}

function Start-CertDemo {
    if ($NonInteractive -and -not $Operation) { throw '-NonInteractive requires -Operation.' }
    if ($CaCertificateFile -and $SkipCertificateCheck) {
        throw '-CaCertificateFile cannot be combined with -SkipCertificateCheck.'
    }
    $null = Get-Command curl.exe -ErrorAction Stop
    $endpoint = Get-CertEndpoint
    if (-not $SkipCertificateCheck) { $CaCertificateFile = Get-CertCaFile $CaCertificateFile }
    if ($SkipCertificateCheck) { Write-Warning 'TLS certificate verification is disabled. Use only on trusted test systems.' }
    if (-not $SessionUuid) {
        $script:Username = Read-CertValue 'Username (optional; Enter for none)' $Username -Optional
        $script:Password = Read-CertValue 'Password (optional)' $Password -Optional -Secret
    }
    if ($Operation) {
        Invoke-CertOperation $Operation $endpoint $initialValues.Clone()
        return
    }
    do {
        Write-Host "`nCertWsLib certificate management - $($endpoint.Split('?')[0])"
        foreach ($entry in $operationNames.GetEnumerator()) { Write-Host ('{0,3}  {1}' -f $entry.Key, $entry.Value) }
        Write-Host '  Q  Quit'
        $choice = Read-Host 'Operation'
        if ($choice -eq 'Q') { return }
        $number = 0
        if (-not [int]::TryParse($choice, [ref]$number) -or -not $operationNames.Contains($number)) {
            Write-Host 'Choose an operation number from the menu.'
            continue
        }
        try { Invoke-CertOperation $number $endpoint $initialValues.Clone() }
        catch { Write-Host "ERROR: $($_.Exception.Message)" -ForegroundColor Red }
    } while ($true)
}

if ($MyInvocation.InvocationName -ne '.') {
    try { Start-CertDemo }
    catch { Write-Error $_; exit 1 }
}
