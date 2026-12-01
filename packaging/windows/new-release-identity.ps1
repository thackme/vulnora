#Requires -Version 5.1
# Run locally on Windows only. Never commit or publish the generated PFX.
[CmdletBinding()]
param([string]$OutputDirectory = "$env:USERPROFILE\Vulnora-Release-Identity")
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security
New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null
$pfxPath = Join-Path $OutputDirectory 'vulnora-release-key.pfx'
$publicPath = Join-Path $OutputDirectory 'vulnora-release-public.cer'
if ((Test-Path $pfxPath) -or (Test-Path $publicPath)) {
 throw "Existing release key material at $OutputDirectory. Refusing to overwrite or rotate the signing identity."
}
$password = Read-Host -AsSecureString 'Choose a strong, unique PFX password (keep it offline)'
$cert = New-SelfSignedCertificate -Subject 'CN=Vulnora Release Metadata' -Type CodeSigningCert -KeyAlgorithm RSA -KeyLength 3072 -HashAlgorithm SHA256 -KeyExportPolicy Exportable -CertStoreLocation 'Cert:\CurrentUser\My' -NotAfter (Get-Date).AddYears(5)
Export-PfxCertificate -Cert $cert -FilePath $pfxPath -Password $password | Out-Null
Export-Certificate -Cert $cert -FilePath $publicPath | Out-Null
Write-Host 'Created a FREE release-metadata signing identity (not Windows Authenticode trust).'
Write-Host "Private PFX: $pfxPath"
Write-Host "Public certificate: $publicPath"
Write-Host "VULNORA_RELEASE_CERT_THUMBPRINT: $($cert.Thumbprint)"
Write-Host 'Set VULNORA_RELEASE_PFX_B64 and VULNORA_RELEASE_PFX_PASSWORD as restricted GitHub release environment secrets.'
Write-Host 'Keep an OFFLINE backup of the PFX and password. If lost, existing clients will not trust another signer.'
Write-Host 'Do not distribute the PFX or paste its Base64 content into issues, chats, or logs.'
