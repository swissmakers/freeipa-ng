<#
.SYNOPSIS
    Installs the FreeIPA-ng Windows Agent and starts enrollment (design §13.16).

.DESCRIPTION
    1. Requires elevation, PowerShell 5.1 or later and TLS 1.2+.
    2. Fetches https://<Server>/ipa/config/ca.crt once WITHOUT certificate validation and accepts it only if a
       certificate in it matches -CaSha256 (SHA-256 of the DER encoding). Only that certificate is trusted.
    3. Downloads the MSI (-MsiUrl); hosts of the IPA domain are validated against the pinned CA only.
    4. Verifies the MSI SHA-256, its Authenticode signature (Valid) and the signer pin (-PublisherSha256).
    5. Writes the enrollment token to a temporary file readable by SYSTEM and Administrators only and passes it
       as ENROLL_TOKEN_FILE (the agent deletes the file after reading it).
    6. Runs msiexec /qn /norestart /l*v and returns its exit code.

    No secret is echoed, logged or written to a transcript. The OTP is passed as the hidden MSI property
    ENROLL_OTP (not written to the MSI log).

.EXAMPLE
    $t = Read-Host -AsSecureString 'Enrollment token'
    .\Install-FngAgent.ps1 -Server ipa1.corp.example -Token $t -CaSha256 9f86d0...  `
        -MsiUrl https://ipa1.corp.example/agent/fng-agent-1.0.0-x64.msi -MsiSha256 4b22... -PublisherSha256 7d1a...

.NOTES
    Requires FullLanguage mode (Add-Type is used for the TLS validation callbacks).
    PSScriptAnalyzer cleanliness is validated in the Windows lab (T-16).
#>
#Requires -Version 5.1
[CmdletBinding(SupportsShouldProcess = $true, DefaultParameterSetName = 'Token')]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[A-Za-z0-9.-]+$')]
    [string] $Server,

    [Parameter(Mandatory = $true, ParameterSetName = 'Token')]
    [System.Security.SecureString] $Token,

    [Parameter(Mandatory = $true, ParameterSetName = 'TokenFile')]
    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })]
    [string] $TokenFile,

    [Parameter(Mandatory = $true, ParameterSetName = 'Otp')]
    [System.Security.SecureString] $Otp,

    [Parameter(Mandatory = $true)]
    [string] $CaSha256,

    [string] $MsiPath,

    [ValidatePattern('^https://')]
    [string] $MsiUrl,

    [string] $MsiSha256,

    [ValidatePattern('^[A-Za-z0-9.-]+$')]
    [string] $Domain,

    [ValidateSet('defer', 'auto', 'now')]
    [string] $RebootPolicy = 'defer',

    [Parameter(Mandatory = $true)]
    [string[]] $PublisherSha256
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

function ConvertTo-NormalizedSha256 {
    param([Parameter(Mandatory = $true)][string] $Value)
    $v = $Value.Trim()
    if ($v.StartsWith('sha256:', [System.StringComparison]::OrdinalIgnoreCase)) { $v = $v.Substring(7) }
    $v = ($v -replace '[:\s]', '').ToLowerInvariant()
    if ($v -notmatch '^[0-9a-f]{64}$') { throw "Not a SHA-256 value: $Value" }
    return $v
}

function Get-Sha256Hex {
    param([Parameter(Mandatory = $true)][byte[]] $Bytes)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return (-join ($sha.ComputeHash($Bytes) | ForEach-Object { $_.ToString('x2') })) } finally { $sha.Dispose() }
}

function Test-Elevated {
    $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    return (New-Object System.Security.Principal.WindowsPrincipal($id)).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

function ConvertTo-MsiArgument {
    # msiexec property values with spaces or quotes must be quoted; quotes are doubled.
    param([Parameter(Mandatory = $true)][string] $Value)
    if ($Value -match '[\s"]') { return '"' + ($Value -replace '"', '""') + '"' }
    return $Value
}

if (-not (Test-Elevated)) { throw 'Run this script from an elevated PowerShell (Administrator).' }
if (($PSBoundParameters.ContainsKey('MsiPath')) -eq ($PSBoundParameters.ContainsKey('MsiUrl'))) { throw 'Give exactly one of -MsiPath or -MsiUrl.' }
if ($PSBoundParameters.ContainsKey('MsiUrl') -and -not $PSBoundParameters.ContainsKey('MsiSha256')) { throw '-MsiUrl requires -MsiSha256.' }

$pin = ConvertTo-NormalizedSha256 $CaSha256
$publisherPins = @($PublisherSha256 | ForEach-Object { ConvertTo-NormalizedSha256 $_ })

# TLS 1.2+ only (TLS 1.3 where the framework knows it).
$protocols = [System.Net.SecurityProtocolType]::Tls12
if ([Enum]::GetNames([System.Net.SecurityProtocolType]) -contains 'Tls13') { $protocols = $protocols -bor [System.Net.SecurityProtocolType]'Tls13' }
[System.Net.ServicePointManager]::SecurityProtocol = $protocols

# Compiled callbacks: script-block delegates may run on threads without a runspace.
if (-not ('FngBootstrapTls' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;

public static class FngBootstrapTls
{
    // The single unvalidated fetch of the trust bootstrap: the content is checked against the pin afterwards.
    public static bool AcceptAny(object sender, X509Certificate certificate, X509Chain chain, SslPolicyErrors errors)
    {
        return true;
    }

    public static RemoteCertificateValidationCallback Pinned(X509Certificate2 anchor)
    {
        return delegate (object sender, X509Certificate certificate, X509Chain chain, SslPolicyErrors errors)
        {
            if (certificate == null || (errors & SslPolicyErrors.RemoteCertificateNameMismatch) != 0
                || (errors & SslPolicyErrors.RemoteCertificateNotAvailable) != 0)
            {
                return false;
            }

            using (var leaf = new X509Certificate2(certificate))
            using (var c = new X509Chain())
            {
                c.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                c.ChainPolicy.VerificationFlags = X509VerificationFlags.AllowUnknownCertificateAuthority;
                c.ChainPolicy.ExtraStore.Add(anchor);
                if (!c.Build(leaf))
                {
                    foreach (var s in c.ChainStatus)
                    {
                        if (s.Status != X509ChainStatusFlags.UntrustedRoot && s.Status != X509ChainStatusFlags.NoError)
                        {
                            return false;
                        }
                    }
                }

                var root = c.ChainElements[c.ChainElements.Count - 1].Certificate;
                return root.RawData.Length == anchor.RawData.Length
                    && string.Equals(root.Thumbprint, anchor.Thumbprint, StringComparison.OrdinalIgnoreCase);
            }
        };
    }
}
'@
}

function Invoke-FngGet {
    param(
        [Parameter(Mandatory = $true)][string] $Uri,
        [System.Net.Security.RemoteCertificateValidationCallback] $Validation,
        [string] $OutFile
    )
    $req = [System.Net.HttpWebRequest]::Create($Uri)
    $req.Method = 'GET'
    $req.AllowAutoRedirect = $false
    $req.UseDefaultCredentials = $false
    $req.Timeout = 60000
    if ($null -ne $Validation) { $req.ServerCertificateValidationCallback = $Validation }
    $resp = $req.GetResponse()
    try {
        if ([int]$resp.StatusCode -ne 200) { throw "HTTP $([int]$resp.StatusCode) from $Uri" }
        $stream = $resp.GetResponseStream()
        if ($OutFile) {
            $fs = [System.IO.File]::Create($OutFile)
            try { $stream.CopyTo($fs) } finally { $fs.Dispose() }
            return $null
        }
        $ms = New-Object System.IO.MemoryStream
        try { $stream.CopyTo($ms); return ,$ms.ToArray() } finally { $ms.Dispose() }
    } finally { $resp.Dispose() }
}

# --- 2. Trust bootstrap ----------------------------------------------------------------------------------
$caBytes = Invoke-FngGet -Uri "https://$Server/ipa/config/ca.crt" -Validation ([System.Net.Security.RemoteCertificateValidationCallback] [FngBootstrapTls]::AcceptAny)
$pem = [System.Text.Encoding]::ASCII.GetString($caBytes)
$pinned = $null
foreach ($m in [regex]::Matches($pem, '-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s]+)-----END CERTIFICATE-----')) {
    $der = [Convert]::FromBase64String(($m.Groups[1].Value -replace '\s', ''))
    if ((Get-Sha256Hex $der) -eq $pin) { $pinned = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(, $der) }
}
if ($null -eq $pinned) { throw "The IPA CA of $Server does not match the CA_SHA256 pin." }
Write-Information "IPA CA pin verified for $Server" -InformationAction Continue

# --- 3./4. MSI download and verification -------------------------------------------------------------------
$work = Join-Path $env:ProgramData 'FreeIPA-ng\Bootstrap'
New-Item -ItemType Directory -Force -Path $work | Out-Null
$acl = New-Object System.Security.AccessControl.DirectorySecurity
$acl.SetAccessRuleProtection($true, $false)
foreach ($sid in 'S-1-5-18', 'S-1-5-32-544') {
    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
        (New-Object System.Security.Principal.SecurityIdentifier($sid)), 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
    $acl.AddAccessRule($rule)
}
Set-Acl -LiteralPath $work -AclObject $acl

if ($MsiUrl) {
    $msi = Join-Path $work ([System.IO.Path]::GetFileName(([Uri]$MsiUrl).AbsolutePath))
    $msiHost = ([Uri]$MsiUrl).Host
    $ipaDomain = if ($Domain) { $Domain } else { $Server.Substring($Server.IndexOf('.') + 1) }
    if ($msiHost -eq $Server -or $msiHost.EndsWith('.' + $ipaDomain, [System.StringComparison]::OrdinalIgnoreCase)) {
        Invoke-FngGet -Uri $MsiUrl -Validation ([FngBootstrapTls]::Pinned($pinned)) -OutFile $msi | Out-Null
    } else {
        # Not an IPA host: system trust (the agent's own updater adds the IPA CA; the bootstrap does not need to).
        Invoke-FngGet -Uri $MsiUrl -OutFile $msi | Out-Null
    }
} else {
    $msi = (Resolve-Path -LiteralPath $MsiPath).ProviderPath
}

if ($MsiSha256) {
    $actual = (Get-FileHash -LiteralPath $msi -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne (ConvertTo-NormalizedSha256 $MsiSha256)) { throw 'The MSI SHA-256 does not match -MsiSha256.' }
}

$sig = Get-AuthenticodeSignature -LiteralPath $msi
if ($sig.Status -ne 'Valid' -or $null -eq $sig.SignerCertificate) { throw "The MSI signature is not valid ($($sig.Status))." }
$signer = Get-Sha256Hex $sig.SignerCertificate.RawData
if ($publisherPins -notcontains $signer) { throw 'The MSI signer is not a pinned publisher (-PublisherSha256).' }
Write-Information 'MSI digest, signature and publisher pin verified' -InformationAction Continue

# --- 5. Enrollment credential --------------------------------------------------------------------------------
$properties = @(
    'ENROLL_URL=' + (ConvertTo-MsiArgument "https://$Server"),
    'CA_SHA256=' + $pin,
    'REBOOT_POLICY=' + $RebootPolicy,
    'PUBLISHER_SHA256=' + ($publisherPins -join ';')
)
if ($Domain) { $properties += 'DOMAIN=' + $Domain }

$tokenPath = $null
$otpPlain = $null
try {
    switch ($PSCmdlet.ParameterSetName) {
        'Token' {
            $tokenPath = Join-Path $work ('enroll-' + [guid]::NewGuid().ToString('N') + '.jws')
            $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Token)
            try { [System.IO.File]::WriteAllText($tokenPath, [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)) }
            finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
            $properties += 'ENROLL_TOKEN_FILE=' + (ConvertTo-MsiArgument $tokenPath)
        }
        'TokenFile' {
            $tokenPath = Join-Path $work ('enroll-' + [guid]::NewGuid().ToString('N') + '.jws')
            Copy-Item -LiteralPath $TokenFile -Destination $tokenPath
            $properties += 'ENROLL_TOKEN_FILE=' + (ConvertTo-MsiArgument $tokenPath)
        }
        'Otp' {
            $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Otp)
            try { $otpPlain = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) }
            finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
            $properties += 'ENROLL_OTP=' + (ConvertTo-MsiArgument $otpPlain)
        }
    }

    # --- 6. msiexec ------------------------------------------------------------------------------------------
    $log = Join-Path $work ('install-' + (Get-Date -Format 'yyyyMMddHHmmss') + '.log')
    $arguments = @('/i', (ConvertTo-MsiArgument $msi), '/qn', '/norestart', '/l*v', (ConvertTo-MsiArgument $log)) + $properties
    if (-not $PSCmdlet.ShouldProcess($msi, 'Install FreeIPA-ng Windows Agent')) { return }
    $process = Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\msiexec.exe') -ArgumentList $arguments -Wait -PassThru -WindowStyle Hidden
    Write-Information "msiexec exit code $($process.ExitCode); log: $log" -InformationAction Continue

    # --- 7. Exit code (0 success, 3010 success with reboot required) ------------------------------------------
    exit $process.ExitCode
} finally {
    $otpPlain = $null
    $arguments = $null
    $properties = $null
    # The agent deletes the token file after reading it; remove it here if msiexec failed before that.
    if ($tokenPath -and (Test-Path -LiteralPath $tokenPath)) {
        $installed = Get-Service -Name 'fng-agent' -ErrorAction SilentlyContinue
        if ($null -eq $installed) { Remove-Item -LiteralPath $tokenPath -Force }
    }
}
