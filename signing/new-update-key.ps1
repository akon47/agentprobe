<#
.SYNOPSIS
  Makes the key that releases are signed with (ECDSA P-256).

.DESCRIPTION
    public key   -> signing\update-keys\<name>.pub      commit it: it is built into the exe
    private key  -> GitHub Actions secret UPDATE_SIGNING_KEY      only the release workflow uses it

  The private key goes from this script's memory straight into the secret: not to the screen, a file or the command
  line. A secret cannot be read back. Losing it (deleting the secret) means that no update can be signed with this
  key any more, and exes that are out there trust no other. Hence the reserve key:

    -ReserveKeyFile <path>   makes a second key: its public key is built into the exe too, its private key goes into a
                             password-protected file at that path. Keep the file outside this repository.
    -PromoteReserve <path>   after the main key was lost: puts the reserve key into the secret. The next release is
                             signed with it, and every exe that has its public key accepts that. Makes no new key.

  To change the key: make one with another -Name, release a version that has the new public key signed with the OLD
  key first, and only then change the secret.
  Needs the gh command line, signed in to an account that may set this repository's secrets.

.EXAMPLE
  powershell -File signing\new-update-key.ps1 -ReserveKeyFile D:\safe\agentprobe-reserve.key
#>
#Requires -Version 5
param(
    [string]$Name = (Get-Date -Format 'yyyy'),
    [string]$ReserveKeyFile,
    [string]$PromoteReserve,
    [Security.SecureString]$ReservePassword,
    [string]$SecretName = 'UPDATE_SIGNING_KEY',
    [string]$Repository = 'akon47/agentprobe',
    [string]$KeysDir = (Join-Path $PSScriptRoot 'update-keys')
)
$ErrorActionPreference = 'Stop'

if (-not (Get-Command gh -ErrorAction SilentlyContinue)) { throw 'This needs the gh command line (https://cli.github.com).' }
# A path as it is meant: from the folder this shell is in. .NET would take it from the folder the shell was started in,
# which `cd` does not change.
function Get-FullPath([string]$path) { $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($path) }
$KeysDir = Get-FullPath $KeysDir
if ($ReserveKeyFile) { $ReserveKeyFile = Get-FullPath $ReserveKeyFile }
function Get-PlainText($s) { [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($s)) }

# Bytes straight into gh's standard input: a string sent through a PowerShell pipe can get a byte-order mark.
function Send-Secret([byte[]]$private) {
    $encoded = [Text.Encoding]::ASCII.GetBytes([Convert]::ToBase64String($private))
    try {
        $info = New-Object Diagnostics.ProcessStartInfo 'gh', "secret set $SecretName --repo $Repository"
        $info.UseShellExecute = $false; $info.CreateNoWindow = $true
        $info.RedirectStandardInput = $true; $info.RedirectStandardError = $true; $info.RedirectStandardOutput = $true
        $gh = [Diagnostics.Process]::Start($info)
        $gh.StandardInput.BaseStream.Write($encoded, 0, $encoded.Length); $gh.StandardInput.Close()
        $err = $gh.StandardError.ReadToEnd(); $gh.WaitForExit()
        if ($gh.ExitCode -ne 0) { throw "gh secret set $SecretName failed: $err" }
    }
    finally { [Array]::Clear($encoded, 0, $encoded.Length) }
}

# The reserve key's file: 'APRK1', salt (16), iv (16), mac (32), ciphertext. AES-256-CBC and HMAC-SHA256 with keys
# from the password (PBKDF2-SHA256, 600,000 rounds).
function Get-FileKeys([string]$password, [byte[]]$salt) {
    $derive = New-Object Security.Cryptography.Rfc2898DeriveBytes($password, $salt, 600000, [Security.Cryptography.HashAlgorithmName]::SHA256)
    return @{ Enc = $derive.GetBytes(32); Mac = $derive.GetBytes(32) }
}

if ($PromoteReserve) {
    $all = [IO.File]::ReadAllBytes((Resolve-Path $PromoteReserve).Path)
    if ($all.Length -lt 85 -or [Text.Encoding]::ASCII.GetString($all, 0, 5) -ne 'APRK1') { throw 'This is not a reserve key file.' }
    if (-not $ReservePassword) { $ReservePassword = Read-Host 'Password of the reserve key file' -AsSecureString }
    $salt = [byte[]]$all[5..20]; $iv = [byte[]]$all[21..36]; $mac = [byte[]]$all[37..68]; $cipher = [byte[]]$all[69..($all.Length - 1)]
    $fileKeys = Get-FileKeys (Get-PlainText $ReservePassword) $salt
    $expected = (New-Object Security.Cryptography.HMACSHA256 (, [byte[]]$fileKeys.Mac)).ComputeHash([byte[]]($salt + $iv + $cipher))
    if ([Convert]::ToBase64String($expected) -cne [Convert]::ToBase64String($mac)) { throw 'The password is wrong, or the file is damaged.' }
    $aes = [Security.Cryptography.Aes]::Create(); $aes.Key = $fileKeys.Enc; $aes.IV = $iv
    $private = $aes.CreateDecryptor().TransformFinalBlock($cipher, 0, $cipher.Length)
    try { Send-Secret $private } finally { [Array]::Clear($private, 0, $private.Length) }
    Write-Host "The reserve key is now the GitHub secret $SecretName of $Repository. Releases are signed with it from now on." -ForegroundColor Green
    return
}

if ($Name -notmatch '^[A-Za-z0-9_-]+$') { throw 'A name has letters, digits, - and _ only.' }
New-Item -ItemType Directory -Force $KeysDir | Out-Null
$publicFile = Join-Path $KeysDir "$Name.pub"
$reservePublic = Join-Path $KeysDir "$Name-reserve.pub"
foreach ($there in @($publicFile) + @(if ($ReserveKeyFile) { $reservePublic; $ReserveKeyFile })) { if (Test-Path -LiteralPath $there) { throw "Already there: $there. Existing keys are never overwritten; give another -Name." } }

# Asked before anything is made: stopping at the password later would leave half of it done.
if ($ReserveKeyFile) {
    if (-not (Test-Path -LiteralPath ([IO.Path]::GetDirectoryName($ReserveKeyFile)))) { throw "The folder for $ReserveKeyFile does not exist. Nothing was made." }
    if (-not $ReservePassword) {
        $ReservePassword = Read-Host 'Password for the reserve key file (8 characters or more)' -AsSecureString
        if ((Get-PlainText $ReservePassword) -cne (Get-PlainText (Read-Host 'Once more' -AsSecureString))) { throw 'The passwords differ. Nothing was made.' }
    }
    if ((Get-PlainText $ReservePassword).Length -lt 8) { throw 'The password has less than 8 characters. Nothing was made.' }
}

function New-KeyPair {
    $params = New-Object Security.Cryptography.CngKeyCreationParameters
    $params.ExportPolicy = [Security.Cryptography.CngExportPolicies]::AllowPlaintextExport
    # [NullString]::Value and not $null, which PowerShell turns into "": that key would stay in this PC's key store.
    $key = [Security.Cryptography.CngKey]::Create([Security.Cryptography.CngAlgorithm]::ECDsaP256, [NullString]::Value, $params)
    if (-not $key.IsEphemeral) { $key.Delete(); throw 'The key was about to stay in the key store of this PC. Stopped.' }
    try {
        $blob = $key.Export([Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob)   # 'ECS1', length, X, Y
        $spki = [byte[]](0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04) + $blob[8..71]
        return @{ Public = [byte[]]$spki; Private = $key.Export([Security.Cryptography.CngKeyBlobFormat]::Pkcs8PrivateBlob) }
    }
    finally { $key.Dispose() }
}
function Write-PublicKey([byte[]]$spki, [string]$path, [string]$note) {
    $print = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($spki)).Replace('-', '').Substring(0, 16).ToLowerInvariant()
    [IO.File]::WriteAllLines($path, @('# agentprobe release signing key (ECDSA P-256, SubjectPublicKeyInfo, Base64)', "# $note  created $(Get-Date -Format 'yyyy-MM-dd')  fingerprint $print", [Convert]::ToBase64String($spki)), (New-Object Text.UTF8Encoding $false))
    return $print
}

# The reserve key first: it only touches this PC. The secret is set last, when everything else is safely written.
if ($ReserveKeyFile) {
    $reserve = New-KeyPair
    try {
        $salt = New-Object byte[] 16; $iv = New-Object byte[] 16
        $rng = [Security.Cryptography.RandomNumberGenerator]::Create(); $rng.GetBytes($salt); $rng.GetBytes($iv)
        $fileKeys = Get-FileKeys (Get-PlainText $ReservePassword) $salt
        $aes = [Security.Cryptography.Aes]::Create(); $aes.Key = $fileKeys.Enc; $aes.IV = $iv
        $cipher = $aes.CreateEncryptor().TransformFinalBlock($reserve.Private, 0, $reserve.Private.Length)
        $mac = (New-Object Security.Cryptography.HMACSHA256 (, [byte[]]$fileKeys.Mac)).ComputeHash([byte[]]($salt + $iv + $cipher))
        [IO.File]::WriteAllBytes($ReserveKeyFile, [byte[]]([Text.Encoding]::ASCII.GetBytes('APRK1') + $salt + $iv + $mac + $cipher))
        $print = Write-PublicKey $reserve.Public $reservePublic 'reserve (private key: offline, password-protected file)'
        Write-Host "Reserve key: $reservePublic (fingerprint $print), private key in $ReserveKeyFile. Keep that file and its password in two places outside this repository." -ForegroundColor Yellow
    }
    finally { [Array]::Clear($reserve.Private, 0, $reserve.Private.Length) }
}
$main = New-KeyPair
try {
    $print = Write-PublicKey $main.Public $publicFile 'main (private key: GitHub Actions secret)'
    try { Send-Secret $main.Private } catch { Remove-Item $publicFile; throw }
    Write-Host "Main key: $publicFile (fingerprint $print), private key in the GitHub secret $SecretName of $Repository. It is not on this PC." -ForegroundColor Green
}
finally { [Array]::Clear($main.Private, 0, $main.Private.Length) }
Write-Host 'Next: commit the .pub files. Every exe built from then on accepts only releases signed with one of these keys.'
