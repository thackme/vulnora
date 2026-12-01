#Requires -Version 5.1
# CI-safe, local cryptographic checks with a disposable signing certificate.
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security
$folder = Join-Path $env:TEMP ([guid]::NewGuid().ToString('N'))
$cert = $null
try {
 New-Item -ItemType Directory -Path $folder | Out-Null
 Copy-Item (Join-Path $PSScriptRoot 'update-msi.ps1') (Join-Path $folder 'update-msi.ps1')
 $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=Vulnora Test Release Signer' -KeyAlgorithm RSA -KeyLength 3072 -HashAlgorithm SHA256 -KeyExportPolicy Exportable -CertStoreLocation 'Cert:\CurrentUser\My'
 @{release_signer_thumbprint=$cert.Thumbprint;publisher_thumbprint=''} | ConvertTo-Json | Set-Content (Join-Path $folder 'update-trust.json') -Encoding UTF8
 $json = '{"repository":"thackme/vulnora","version":"1.0.1","filename":"Vulnora-Setup-1.0.1-x64.msi","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}'
 $bytes = [Text.Encoding]::UTF8.GetBytes($json)
 $metadata = Join-Path $folder 'vulnora-release.json'
 $signature = Join-Path $folder 'vulnora-release.p7s'
 [IO.File]::WriteAllBytes($metadata,$bytes)
 $cms = [System.Security.Cryptography.Pkcs.SignedCms]::new(
  [System.Security.Cryptography.Pkcs.ContentInfo]::new($bytes),$true)
 $signer = [System.Security.Cryptography.Pkcs.CmsSigner]::new($cert)
 $signer.DigestAlgorithm = [System.Security.Cryptography.Oid]::new('2.16.840.1.101.3.4.2.1')
 $cms.ComputeSignature($signer)
 [IO.File]::WriteAllBytes($signature,$cms.Encode())
 $script = Join-Path $folder 'update-msi.ps1'
 & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $script -Action VerifyMetadata -MetadataFile $metadata -SignatureFile $signature
 if ($LASTEXITCODE -ne 0) { throw 'Valid signed metadata was rejected' }
 # Expected subprocess failures write to stderr; prevent PowerShell 5.1
 # ErrorActionPreference=Stop from converting that output into a terminating error.
 $ErrorActionPreference = 'Continue'
 # Modifying one byte after signing MUST fail.
 [IO.File]::WriteAllBytes($metadata,[Text.Encoding]::UTF8.GetBytes($json.Replace('"version":"1.0.1"','"version":"1.0.2"')))
 & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $script -Action VerifyMetadata -MetadataFile $metadata -SignatureFile $signature 2>$null
 if ($LASTEXITCODE -eq 0) { throw 'Modified metadata was accepted' }
 [IO.File]::WriteAllBytes($metadata,$bytes)
 # A valid signature made by another certificate is NOT trusted.
 @{release_signer_thumbprint=('0'*40);publisher_thumbprint=''} | ConvertTo-Json | Set-Content (Join-Path $folder 'update-trust.json') -Encoding UTF8
 & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $script -Action VerifyMetadata -MetadataFile $metadata -SignatureFile $signature 2>$null
 if ($LASTEXITCODE -eq 0) { throw 'Signature signed by an unpinned key was accepted' }
 $ErrorActionPreference = 'Stop'
 Write-Host 'PASS: valid signed metadata accepted; tampering and untrusted signer rejected.'
 # Expected rejection test left LASTEXITCODE=1; reset before returning to CI.
 $global:LASTEXITCODE = 0
} finally {
 if ($cert) { Remove-Item -LiteralPath ("Cert:\CurrentUser\My\" + $cert.Thumbprint) -ErrorAction SilentlyContinue }
 Remove-Item $folder -Force -Recurse -ErrorAction SilentlyContinue
}
