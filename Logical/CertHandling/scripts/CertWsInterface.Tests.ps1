#Requires -Version 5.1
# Run with: Invoke-Pester .\CertWsInterface.Tests.ps1
Describe 'CertWsLib PowerShell client' {
    BeforeEach {
        . "$PSScriptRoot\CertWsInterface.ps1" -PlcAddress plc.example.com -Username maint `
            -Password (ConvertTo-SecureString 'p&+= word' -AsPlainText -Force) -NonInteractive -Operation 50
        $script:Username = $Username
        $script:Password = $Password
        $script:captured = $null
        $script:requests = 0
        $script:exportBytes = [byte[]]@(0,10,13,128,255)
        $script:testPath = Join-Path ([IO.Path]::GetTempPath()) ("certdemo-test-" + [Guid]::NewGuid().ToString('N') + '.tmp')
        $script:testBase = Join-Path (Split-Path -Parent $script:testPath) ([IO.Path]::GetFileNameWithoutExtension($script:testPath))
        function Invoke-CertForm {
            param($Endpoint, $Fields)
            $script:captured = $Fields.Clone()
            $script:requests++
            [pscustomobject]@{
                status = 'ok'; operation = $Fields.operation; state = 4; statusID = 0
                data = [Convert]::ToBase64String($script:exportBytes)
                dataSize = $script:exportBytes.Length
            }
        }
    }
    AfterEach {
        if (Test-Path -LiteralPath $script:testPath) { Remove-Item -LiteralPath $script:testPath -ErrorAction Stop }
        foreach ($extension in @('.cer','.key','.crl','.csr','.pem')) {
            $path = $script:testBase + $extension
            if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -ErrorAction Stop }
        }
    }

    It 'uses certadmin.cgi as the default service resource' {
        (Get-CertEndpoint) | Should Be 'https://plc.example.com/certadmin.cgi'
    }

    It 'adds operation-specific object extensions and preserves explicitly supplied extensions' {
        $AllowDelete = $true
        $AllowPrivateKeyExport = $true
        foreach ($number in $operationNames.Keys) {
            if ($number -in @(60,70,80,81,82,83,84)) { continue }
            $extension = '.cer'
            if ($number -in @(30,31,32,52)) { $extension = '.crl' }
            elseif ($number -in @(40,41,42,43)) { $extension = '.csr' }
            foreach ($suffix in @('', '.custom')) {
                $values = @{
                    Name = "Machine$suffix"; PrivateKeyName = "Machine$suffix"; CommonName = 'plc.example.com'
                    DataText = 'certificate'; PrivateKeyText = 'key'
                }
                if ($number -in @(11,14,21,31,41)) { $values.OutFile = $script:testPath }
                $null = Invoke-CertOperation $number (Get-CertEndpoint) $values
                if ($number -notin @(20,21,22)) {
                    $expected = "Machine$extension"
                    if ($suffix) { $expected = "Machine$suffix" }
                    $script:captured.name | Should Be $expected
                }
                if ($number -in @(1,2,20,21,22,23,24,40)) {
                    $expected = 'Machine.key'
                    if ($suffix) { $expected = "Machine$suffix" }
                    $script:captured.privateKeyName | Should Be $expected
                }
                if (Test-Path -LiteralPath $script:testPath) { Remove-Item -LiteralPath $script:testPath }
            }
        }
        { Invoke-CertOperation 50 (Get-CertEndpoint) @{ Name=('a' * 252) } } | Should Throw '255'
    }

    It 'resolves extensionless certificate CRL key and trust input files' {
        foreach ($extension in @('.cer','.key','.crl','.pem')) {
            [IO.File]::WriteAllBytes(($script:testBase + $extension), $script:exportBytes)
        }
        foreach ($number in @(10,13,20,23,30)) {
            $null = Invoke-CertOperation $number (Get-CertEndpoint) @{
                Name='Machine'; PrivateKeyName='Machine'
                DataFile=$script:testBase; PrivateKeyFile=$script:testBase
            }
            $field = 'data'
            if ($number -eq 20) { $field = 'privateKeyData' }
            $script:captured[$field] | Should Be ([Convert]::ToBase64String($script:exportBytes))
            if ($number -eq 23) {
                $script:captured.privateKeyData | Should Be ([Convert]::ToBase64String($script:exportBytes))
            }
        }
        (Get-CertCaFile $script:testBase) | Should Be ($script:testBase + '.pem')
    }

    It 'adds export extensions before overwrite consent and preserves exported bytes' {
        $AllowPrivateKeyExport = $true
        foreach ($entry in @(@(11,'.cer'), @(14,'.cer'), @(21,'.key'), @(31,'.crl'), @(41,'.csr'))) {
            $destination = $script:testBase + $entry[1]
            [IO.File]::WriteAllText($destination, 'keep')
            $values = @{ Name='Machine'; PrivateKeyName='Machine'; OutFile=$script:testBase }
            $Force = $false
            { Invoke-CertOperation $entry[0] (Get-CertEndpoint) $values } | Should Throw 'Force'
            [IO.File]::ReadAllText($destination) | Should Be 'keep'
            $Force = $true
            $null = Invoke-CertOperation $entry[0] (Get-CertEndpoint) $values
            [Convert]::ToBase64String([IO.File]::ReadAllBytes($destination)) |
                Should Be ([Convert]::ToBase64String($script:exportBytes))
        }
    }

    It 'applies extensions to prompted names and paths without changing directory dots' {
        $NonInteractive = $false
        $script:answers = @('Machine', $script:testBase)
        $script:answerIndex = 0
        function Read-Host { return $script:answers[$script:answerIndex++] }
        $null = Invoke-CertOperation 11 (Get-CertEndpoint) @{}
        $script:captured.name | Should Be 'Machine.cer'
        (Test-Path -LiteralPath ($script:testBase + '.cer')) | Should Be $true
        (Add-CertDefaultExtension 'C:\directory.with.dots\Machine' '.cer') |
            Should Be 'C:\directory.with.dots\Machine.cer'
        (Add-CertDefaultExtension 'C:\directory.with.dots\' '.cer') |
            Should Be 'C:\directory.with.dots\'
    }

    It 'maps all 30 operations to their request fields and preserves exported bytes' {
        $AllowDelete = $true
        $AllowPrivateKeyExport = $true
        foreach ($number in $operationNames.Keys) {
            $ConfirmReboot = ($number -eq 70)
            $values = @{
                Name = 'Machine.cer'; PrivateKeyName = 'Machine.key'; CommonName = 'plc.example.com'
                DataText = 'certificate'; PrivateKeyText = 'key'; DnsName = 'plc.example.com'; EthIfName = 'IF2'
                SslConfigName = 'WebSsl'; OwnCertificate = 'Machine.cer'
            }
            if ($number -in @(11,14,21,31,41)) { $values.OutFile = $script:testPath }
            $null = Invoke-CertOperation $number (Get-CertEndpoint) $values
            $script:captured.operation | Should Be $number
            $script:captured.user | Should Be 'maint'
            $script:captured.password | Should Be 'p&+= word'
            if ($number -in @(2,12,15,22,24,32,42)) { $script:captured.allowDelete | Should Be 'true' }
            if ($number -eq 21) { $script:captured.allowPrivateKeyExport | Should Be 'true' }
            if ($number -in @(10,13,23,30)) { $script:captured.dataText | Should Be 'certificate' }
            if ($number -in @(20,23)) { $script:captured.privateKeyText | Should Be 'key' }
            if ($number -in @(1,2,40)) {
                $script:captured.commonName | Should Be 'plc.example.com'
                $script:captured.dnsName | Should Be 'plc.example.com'
                ($script:captured.Keys -ccontains 'dnsName') | Should Be $true
                ($script:captured.Keys -ccontains 'countryCode') | Should Be $true
                if ($number -eq 40) { ($script:captured.Keys -ccontains 'csrKeySize') | Should Be $true }
                else { ($script:captured.Keys -ccontains 'validTimeSeconds') | Should Be $true }
            }
            if ($number -in @(11,14,21,31,41)) {
                [Convert]::ToBase64String([IO.File]::ReadAllBytes($script:testPath)) |
                    Should Be ([Convert]::ToBase64String($script:exportBytes))
                Remove-Item -LiteralPath $script:testPath -ErrorAction Stop
            }
            if ($number -eq 70) {
                $script:captured.confirmReboot | Should Be 'true'
                $script:captured.ContainsKey('name') | Should Be $false
            }
            if ($number -ge 80) {
                $script:captured.ContainsKey('name') | Should Be $false
                ($script:captured.ContainsKey('allowDelete')) | Should Be ($number -in @(83,84))
            }
            if ($number -in @(82,83,84)) { $script:captured.sslConfigName | Should Be 'WebSsl' }
            if ($number -in @(82,83)) {
                $script:captured.ownCertificate | Should Be 'Machine.cer'
                $script:captured.privateKeyName | Should Be 'Machine.key'
            }
        }
        $script:requests | Should Be 30
    }

    It 'normalizes SSL configuration lists and enforces SSL consent and limits before sending' {
        $null = Invoke-CertOperation 82 (Get-CertEndpoint) @{
            SslConfigName='WebSsl'; OwnCertificate='Web'; PrivateKeyName='Web'; SslVersion='1.3'
            TrustedCertificates=@('CaRoot', 'CaSub.pem , Other'); Crls='CaRoot'
        }
        $script:captured.ownCertificate | Should Be 'Web.cer'
        $script:captured.privateKeyName | Should Be 'Web.key'
        $script:captured.sslVersion | Should Be '1.3'
        $script:captured.trustedCertificates | Should Be 'CaRoot.cer,CaSub.pem,Other.cer'
        $script:captured.crls | Should Be 'CaRoot.crl'
        { Invoke-CertOperation 82 (Get-CertEndpoint) @{ SslConfigName='WebSsl'; OwnCertificate='Web'; PrivateKeyName='Web'; Crls='-' } } |
            Should Throw 'empty entries'
        { Invoke-CertOperation 82 (Get-CertEndpoint) @{ SslConfigName='WebSsl'; OwnCertificate='Web'; PrivateKeyName='Web'; Crls='CaRoot' } } |
            Should Throw 'trusted certificate'
        { Invoke-CertOperation 82 (Get-CertEndpoint) @{ SslConfigName='WebSsl'; OwnCertificate='Web'; PrivateKeyName='Web'; TrustedCertificates=(1..17 | ForEach-Object { "C$_" }) } } |
            Should Throw '16'
        { Invoke-CertOperation 82 (Get-CertEndpoint) @{ SslConfigName='WebSsl'; OwnCertificate='Web'; PrivateKeyName='Web'; TrustedCertificates='A,,B' } } |
            Should Throw 'empty entries'
        { Invoke-CertOperation 82 (Get-CertEndpoint) @{ SslConfigName='WebSsl'; PrivateKeyName='Web' } } | Should Throw 'OwnCertificate'
        $script:requests | Should Be 1
        $AllowDelete = $false
        { Invoke-CertOperation 83 (Get-CertEndpoint) @{ SslConfigName='WebSsl' } } | Should Throw 'requires -AllowDelete'
        { Invoke-CertOperation 84 (Get-CertEndpoint) @{ SslConfigName='WebSsl' } } | Should Throw 'requires -AllowDelete'
        $script:requests | Should Be 1
        $AllowDelete = $true
        $null = Invoke-CertOperation 83 (Get-CertEndpoint) @{ SslConfigName='WebSsl'; Crls='-' }
        $script:captured.crls | Should Be '-'
        $script:captured.ContainsKey('ownCertificate') | Should Be $false
        $script:captured.ContainsKey('trustedCertificates') | Should Be $false
        $script:captured.allowDelete | Should Be 'true'
        $null = Invoke-CertOperation 81 (Get-CertEndpoint) @{ Index=2 }
        $script:captured.index | Should Be 2
        $script:captured.ContainsKey('sslConfigName') | Should Be $false
    }

    It 'requires explicit PLC warm-restart confirmation before sending a request' {
        $ConfirmReboot = $false
        { Invoke-CertOperation 70 (Get-CertEndpoint) @{} } | Should Throw 'requires -ConfirmReboot'
        $script:requests | Should Be 0
        $ConfirmReboot = $true
        $null = Invoke-CertOperation 70 (Get-CertEndpoint) @{}
        $script:captured.operation | Should Be 70
        $script:captured.confirmReboot | Should Be 'true'
        $script:requests | Should Be 1
    }

    It 'reads network information from the selected interface without certificate fields' {
        function Invoke-CertForm {
            param($Endpoint, $Fields)
            $script:captured = $Fields.Clone()
            [pscustomobject]@{
                status='ok'; operation=60; state=4; statusID=0
                network=[pscustomobject]@{ ethIfName=$Fields.ethIfName; dnsName='machine'; ip='192.0.2.10' }
            }
        }
        $result = Invoke-CertOperation 60 (Get-CertEndpoint) @{ EthIfName='SL1.IF2' } | ConvertFrom-Json
        $script:captured.ethIfName | Should Be 'SL1.IF2'
        $script:captured.ContainsKey('name') | Should Be $false
        $script:captured.ContainsKey('privateKeyName') | Should Be $false
        $result.network.ethIfName | Should Be 'SL1.IF2'
        $result.network.dnsName | Should Be 'machine'
        $result.network.ip | Should Be '192.0.2.10'
    }

    It 'requires a nonblank interface within the PLC field limit before sending a network request' {
        { Invoke-CertOperation 60 (Get-CertEndpoint) @{} } | Should Throw 'EthIfName'
        { Invoke-CertOperation 60 (Get-CertEndpoint) @{ EthIfName=' ' } } | Should Throw 'EthIfName'
        { Invoke-CertOperation 60 (Get-CertEndpoint) @{ EthIfName=('x' * 81) } } | Should Throw '80'
        $script:requests | Should Be 0
        $null = Invoke-CertOperation 60 (Get-CertEndpoint) @{ EthIfName=('x' * 80) }
        $script:captured.ethIfName.Length | Should Be 80
    }

    It 'prompts for the network interface in interactive mode' {
        $NonInteractive = $false
        function Read-Host { return 'IF3' }
        $null = Invoke-CertOperation 60 (Get-CertEndpoint) @{}
        $script:captured.ethIfName | Should Be 'IF3'
    }

    It 'uses the zero-based detail index when there is no name, including numeric names' {
        $null = Invoke-CertOperation 50 (Get-CertEndpoint) @{ Index = 7 }
        $script:captured.index | Should Be 7
        $null = Invoke-CertOperation 43 (Get-CertEndpoint) @{ Name = '123'; Index = 7 }
        $script:captured.name | Should Be '123.csr'
        $script:captured.ContainsKey('index') | Should Be $false
    }

    It 'requires explicit destructive and private-key export consent before making requests' {
        { Invoke-CertOperation 24 (Get-CertEndpoint) @{ Name='a.cer'; PrivateKeyName='a.key' } } | Should Throw 'AllowDelete'
        { Invoke-CertOperation 21 (Get-CertEndpoint) @{ PrivateKeyName='a.key'; OutFile=$script:testPath } } | Should Throw 'AllowPrivateKeyExport'
        $script:requests | Should Be 0
    }

    It 'rejects missing inputs without prompting in noninteractive mode' {
        { Invoke-CertOperation 10 (Get-CertEndpoint) @{} } | Should Throw 'Missing required parameter'
        $script:requests | Should Be 0
    }

    It 'encodes binary imports and checks exact buffer boundaries' {
        [IO.File]::WriteAllBytes($script:testPath, (New-Object byte[] 16384))
        $null = Invoke-CertOperation 10 (Get-CertEndpoint) @{ Name='a.cer'; DataFile=$script:testPath }
        [Convert]::FromBase64String($script:captured.data).Length | Should Be 16384
        [IO.File]::WriteAllBytes($script:testPath, (New-Object byte[] 16385))
        { Invoke-CertOperation 10 (Get-CertEndpoint) @{ Name='a.cer'; DataFile=$script:testPath } } | Should Throw '16384'
        [IO.File]::WriteAllBytes($script:testPath, (New-Object byte[] 8192))
        $null = Invoke-CertOperation 20 (Get-CertEndpoint) @{ PrivateKeyName='a.key'; PrivateKeyFile=$script:testPath }
        [Convert]::FromBase64String($script:captured.privateKeyData).Length | Should Be 8192
        [IO.File]::WriteAllBytes($script:testPath, (New-Object byte[] 8193))
        { Invoke-CertOperation 20 (Get-CertEndpoint) @{ PrivateKeyName='a.key'; PrivateKeyFile=$script:testPath } } | Should Throw '8192'
    }

    It 'rejects conflicting import sources and oversized PEM text' {
        { Invoke-CertOperation 10 (Get-CertEndpoint) @{ Name='a.cer'; DataFile='a.pem'; DataText='pem' } } | Should Throw 'not both'
        { Invoke-CertOperation 20 (Get-CertEndpoint) @{ PrivateKeyName='a.key'; PrivateKeyText=('x' * 8193) } } | Should Throw '8192'
        $script:requests | Should Be 0
    }

    It 'does not overwrite an existing export without consent' {
        [IO.File]::WriteAllText($script:testPath, 'keep')
        { Invoke-CertOperation 11 (Get-CertEndpoint) @{ Name='a.cer'; OutFile=$script:testPath } } | Should Throw 'Force'
        [IO.File]::ReadAllText($script:testPath) | Should Be 'keep'
        $script:requests | Should Be 0
        $Force = $true
        $null = Invoke-CertOperation 11 (Get-CertEndpoint) @{ Name='a.cer'; OutFile=$script:testPath }
        [IO.File]::ReadAllBytes($script:testPath).Length | Should Be 5
    }

    It 'sends directly to the configured endpoint without login fields when credentials are omitted' {
        . "$PSScriptRoot\CertWsInterface.ps1" -PlcAddress plc.example.com -NonInteractive -Operation 50
        Mock Invoke-CertForm {
            param($Endpoint, $Fields)
            $Endpoint | Should Be 'https://plc.example.com/certadmin.cgi'
            $script:captured = $Fields.Clone()
            $script:requests++
            [pscustomobject]@{ status='ok'; operation=$Fields.operation }
        }
        function Read-Host { throw 'Must not prompt in noninteractive mode' }
        $null = Start-CertDemo
        $script:requests | Should Be 1
        (Get-CertEndpoint) | Should Be 'https://plc.example.com/certadmin.cgi'
        $script:captured.operation | Should Be 50
        $script:captured.ContainsKey('user') | Should Be $false
        $script:captured.ContainsKey('password') | Should Be $false
    }

    It 'accepts empty optional credentials interactively and omits the login fields' {
        $Username = ''
        $Password = $null
        $NonInteractive = $false
        $script:loginPrompts = @()
        function Read-Host {
            param($Prompt, [switch]$AsSecureString)
            $script:loginPrompts += $Prompt
            if ($AsSecureString) { return (New-Object System.Security.SecureString) }
            return ''
        }
        $null = Start-CertDemo
        $script:requests | Should Be 1
        ($script:loginPrompts -join ';') | Should Match 'Username \(optional'
        ($script:loginPrompts -join ';') | Should Match 'Password \(optional'
        $script:captured.ContainsKey('user') | Should Be $false
        $script:captured.ContainsKey('password') | Should Be $false
    }

    It 'omits explicitly empty credentials but retains RBAC fields when either credential is supplied' {
        $script:Username = ''
        $script:Password = New-Object System.Security.SecureString
        $null = Invoke-CertOperation 50 (Get-CertEndpoint) @{}
        $script:captured.ContainsKey('user') | Should Be $false
        $script:captured.ContainsKey('password') | Should Be $false
        $script:Username = 'maint'
        $null = Invoke-CertOperation 50 (Get-CertEndpoint) @{}
        $script:captured.user | Should Be 'maint'
        $script:captured.ContainsKey('password') | Should Be $true
        $script:captured.password | Should Be ''
        $script:Username = $null
        $script:Password = ConvertTo-SecureString 'secret' -AsPlainText -Force
        $null = Invoke-CertOperation 50 (Get-CertEndpoint) @{}
        $script:captured.ContainsKey('user') | Should Be $true
        $script:captured.user | Should Be ''
        $script:captured.password | Should Be 'secret'
    }

    It 'uses an existing integrated session without sending credentials' {
        $SessionUuid = 'abc+123'
        $ServiceName = 'certadmin.cgi'
        (Get-CertEndpoint) | Should Be 'https://plc.example.com/certadmin.cgi?uuid=abc%2B123'
        $null = Invoke-CertOperation 50 (Get-CertEndpoint) @{}
        $script:captured.ContainsKey('user') | Should Be $false
        $script:captured.ContainsKey('password') | Should Be $false
    }

    It 'returns to the menu after invalid selections and supports detail lookup then quit' {
        $Operation = 0
        $NonInteractive = $false
        $script:answers = @('', 'invalid', '50', '', '0', 'Q')
        $script:answerIndex = 0
        function Read-Host { return $script:answers[$script:answerIndex++] }
        function Write-Host {}
        $null = Start-CertDemo
        $script:requests | Should Be 1
        $script:captured.operation | Should Be 50
        $script:captured.index | Should Be 0
        $script:answerIndex | Should Be 6
    }

    It 'prompts once for a trusted certificate file and resolves its literal path' {
        $NonInteractive = $false
        [IO.File]::WriteAllText($script:testPath, 'test certificate')
        $script:trustPrompts = 0
        function Read-Host { $script:trustPrompts++; return $script:testPath }
        (Get-CertCaFile) | Should Be ([IO.Path]::GetFullPath($script:testPath))
        $script:trustPrompts | Should Be 1
        (Get-CertCaFile $script:testPath) | Should Be ([IO.Path]::GetFullPath($script:testPath))
        $script:trustPrompts | Should Be 1
    }

    It 'uses default trust without prompting in noninteractive mode and rejects invalid trust files' {
        function Read-Host { throw 'Must not prompt' }
        (Get-CertCaFile) | Should BeNullOrEmpty
        { Get-CertCaFile $script:testPath } | Should Throw
        [IO.File]::WriteAllText($script:testPath, '')
        { Get-CertCaFile $script:testPath } | Should Throw 'nonempty file'
        { Get-CertCaFile ([IO.Path]::GetTempPath()) } | Should Throw 'nonempty file'
    }

    It 'passes the startup trust choice to operations without disabling verification' {
        [IO.File]::WriteAllText($script:testPath, 'test certificate')
        $CaCertificateFile = $script:testPath
        function Invoke-CertOperation {
            $script:startupTrust = $CaCertificateFile
            $SkipCertificateCheck | Should Be $false
        }
        Start-CertDemo
        $script:startupTrust | Should Be ([IO.Path]::GetFullPath($script:testPath))
        $SkipCertificateCheck = $true
        { Start-CertDemo } | Should Throw 'cannot be combined'
    }

    It 'preserves existing files when an export response is absent or inconsistent' {
        $Force = $true
        [IO.File]::WriteAllText($script:testPath, 'keep')
        function Invoke-CertForm { [pscustomobject]@{ status='ok'; data=''; dataSize=0 } }
        { Invoke-CertOperation 11 (Get-CertEndpoint) @{ Name='a.cer'; OutFile=$script:testPath } } |
            Should Throw 'no export data'
        function Invoke-CertForm { [pscustomobject]@{ status='ok'; data='YQ=='; dataSize=2 } }
        { Invoke-CertOperation 11 (Get-CertEndpoint) @{ Name='a.cer'; OutFile=$script:testPath } } |
            Should Throw 'dataSize'
        [IO.File]::ReadAllText($script:testPath) | Should Be 'keep'
    }

    It 'rejects insecure or ambiguous target URLs' {
        foreach ($address in @('http://plc.example.com', 'https://user:pass@plc.example.com', 'https://plc.example.com/path')) {
            $PlcAddress = $address
            { Get-CertEndpoint } | Should Throw 'PlcAddress must'
        }
    }
}

Describe 'CertWsLib form transport' {
    BeforeEach {
        . "$PSScriptRoot\CertWsInterface.ps1" -NonInteractive -Operation 50
        $script:curlInput = ''
        $script:curlArguments = @()
        $script:curlResponse = '{"status":"ok"}'
        $script:curlHttp = '200'
        $script:curlExit = 0
        function curl.exe {
            $script:curlInput = $input -join ''
            $script:curlArguments = $args
            $global:LASTEXITCODE = $script:curlExit
            $script:curlResponse
            $script:curlHttp
        }
    }

    It 'URL-encodes special characters and keeps secrets off the curl command line' {
        $null = Invoke-CertForm 'https://plc.example.com/certadmin.cgi' @{
            user='maint'; password='p&+= word'; data='a+/='
        }
        $script:curlInput | Should Match 'password=p%26%2B%3D%20word'
        $script:curlInput | Should Match 'data=a%2B%2F%3D'
        ($script:curlArguments -join ' ') | Should Not Match 'p&|password=|a\+/'
        ($script:curlArguments -contains '--data') | Should Be $true
        ($script:curlArguments -contains '--insecure') | Should Be $false
        $SkipCertificateCheck = $true
        $null = Invoke-CertForm 'https://plc.example.com/certadmin.cgi' @{ operation=50 }
        ($script:curlArguments -contains '--insecure') | Should Be $true
    }

    It 'surfaces HTTP, PLC, JSON, curl, and request-size failures' {
        $script:curlHttp = '403'
        $script:curlResponse = '{"status":"error","reason":"operation disabled"}'
        { Invoke-CertForm 'https://plc.example.com' @{} } | Should Throw 'HTTP 403'
        $script:curlHttp = '200'
        { Invoke-CertForm 'https://plc.example.com' @{} } | Should Throw 'PLC operation failed'
        $script:curlResponse = 'not-json'
        { Invoke-CertForm 'https://plc.example.com' @{} } | Should Throw 'invalid JSON'
        $script:curlExit = 60
        { Invoke-CertForm 'https://plc.example.com' @{} } | Should Throw 'curl exit 60'
        { Invoke-CertForm 'https://plc.example.com' @{ data=('x' * 40960) } } | Should Throw '40959'
    }

    It 'passes the trusted certificate path as one curl argument for every request' {
        $CaCertificateFile = 'C:\trusted certificates\PLC test.pem'
        foreach ($number in @(50,51)) {
            $null = Invoke-CertForm 'https://plc.example.com/certadmin.cgi' @{ operation=$number }
            $position = [Array]::IndexOf($script:curlArguments, '--cacert')
            ($position -ge 0) | Should Be $true
            $script:curlArguments[$position + 1] | Should Be $CaCertificateFile
            ($script:curlArguments -contains '--insecure') | Should Be $false
        }
    }
}
