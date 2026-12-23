<#
.SYNOPSIS
  Signs a release: writes update.json (what the exe is) and update.json.sig (its signature) next to the exe.
  Called by the release workflow.

.DESCRIPTION
  update.json      {"app","version","file","size","sha256"}: the only facts agentprobe believes about a release
                   (src/AgentProbe/Controller/UpdateVerifier.cs)
  update.json.sig  ECDSA P-256 / SHA-256 over the bytes of update.json (r and s, 64 bytes, as Base64)

  The private key (PKCS#8, Base64) is only taken from an environment variable: never from a file or the command line.
  The signature is then checked against the public keys that are built into the exe. If none of them matches, this
  fails: a release signed with an unknown key could not be installed by anybody.

.EXAMPLE
  .\signing\sign-update.ps1 -Exe publish\agentprobe.exe -Version 1.2.3
#>
#Requires -Version 5
param(
    [Parameter(Mandatory)][string]$Exe,
    [Parameter(Mandatory)][string]$Version,
    [string]$KeyVariable = 'UPDATE_SIGNING_KEY',
    [string]$KeysDir = (Join-Path $PSScriptRoot 'update-keys'),
    [string]$AppId = 'akon47.agentprobe'
)
$ErrorActionPreference = 'Stop'

$file = Get-Item $Exe
$number = $Version.TrimStart('v', 'V')
if ($number -notmatch '^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$') { throw "'$Version' is not a version like 1.2.3" }
$encoded = [Environment]::GetEnvironmentVariable($KeyVariable)
if ([string]::IsNullOrWhiteSpace($encoded)) { throw "There is no signing key (environment variable $KeyVariable). A release is never made without a signature: agentprobe would refuse it. See signing\new-update-key.ps1." }
$keys = @(Get-ChildItem $KeysDir -Filter *.pub -ErrorAction SilentlyContinue)
if (-not $keys) { throw "There is no public key to build into the exe: $KeysDir\*.pub. See signing\new-update-key.ps1." }

$sha = (Get-FileHash $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
if ($file.Name -notmatch '^[A-Za-z0-9._-]+$' -or $AppId -notmatch '^[A-Za-z0-9._-]+$') { throw 'The file name or the app id has a character that does not belong there.' }
$json = '{"app":"' + $AppId + '","version":"' + $number + '","file":"' + $file.Name + '","size":' + $file.Length + ',"sha256":"' + $sha + '"}'
$bytes = [Text.Encoding]::UTF8.GetBytes($json)

$private = [Convert]::FromBase64String($encoded.Trim([char[]]@([char]0xFEFF, ' ', "`r", "`n")))
$key = $null; $signer = $null
try {
    $key = [Security.Cryptography.CngKey]::Import($private, [Security.Cryptography.CngKeyBlobFormat]::Pkcs8PrivateBlob)
    $signer = New-Object Security.Cryptography.ECDsaCng $key
    $signer.HashAlgorithm = [Security.Cryptography.CngAlgorithm]::Sha256
    $signature = $signer.SignData($bytes)
}
finally {
    [Array]::Clear($private, 0, $private.Length)
    if ($signer) { $signer.Dispose() }
    if ($key) { $key.Dispose() }
}

# A public key file is the Base64 of a SubjectPublicKeyInfo: its last 64 bytes are X and Y.
function Test-Signature([byte[]]$data, [byte[]]$sig, [string]$publicKeyFile) {
    $text = (Get-Content $publicKeyFile | Where-Object { $_.Trim() -and $_.Trim()[0] -ne '#' -and $_.Trim()[0] -ne '-' }) -join ''
    $spki = [Convert]::FromBase64String($text)
    if ($spki.Length -ne 91) { throw "Not a P-256 public key: $publicKeyFile" }
    $blob = New-Object byte[] 72
    [BitConverter]::GetBytes([uint32]0x31534345).CopyTo($blob, 0)   # 'ECS1'
    [BitConverter]::GetBytes([uint32]32).CopyTo($blob, 4)
    [Array]::Copy($spki, 27, $blob, 8, 64)
    $public = [Security.Cryptography.CngKey]::Import($blob, [Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob)
    $verifier = New-Object Security.Cryptography.ECDsaCng $public
    $verifier.HashAlgorithm = [Security.Cryptography.CngAlgorithm]::Sha256
    try { return $verifier.VerifyData($data, $sig) } finally { $verifier.Dispose(); $public.Dispose() }
}
$matched = $keys | Where-Object { Test-Signature $bytes $signature $_.FullName } | Select-Object -First 1
if (-not $matched) { throw "The signature matches none of the public keys in the exe ($($keys.Name -join ', ')): nobody could install this release." }

[IO.File]::WriteAllBytes((Join-Path $file.DirectoryName 'update.json'), $bytes)
[IO.File]::WriteAllText((Join-Path $file.DirectoryName 'update.json.sig'), [Convert]::ToBase64String($signature), (New-Object Text.ASCIIEncoding))
"update.json      $json"
"update.json.sig  signed, checked with $($matched.Name)"
