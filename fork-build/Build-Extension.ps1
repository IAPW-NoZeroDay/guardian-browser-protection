<#
.SYNOPSIS
    Builds this fork of Check as a signed CRX3, plus the updates.xml that Edge and Chrome poll.

.DESCRIPTION
    1. Copies the same files upstream ships to the stores (Prepare-StorePackage.ps1): manifest.json, blocked.html,
       report-frame.html (the fork's banner report form),
       config, images, options, popup, rules, scripts and styles. Markdown and other dev files are left out.
    2. Stamps the version: 1.3.0 becomes 1.3.0.<Build> (version_name "1.3.0-fork.<Build>"), so every build is
       newer than the last and newer than the store's 1.3.0.
    3. Zips it and signs it with the fork signing key (crx3.mjs). The key fixes the extension ID.
    4. Writes updates.xml pointing at <UpdateBaseUrl>/browser-protection-<version>.crx.

    The signing key never goes in the repo. Default location: %USERPROFILE%\.browser-protection\signing.pem.
    It is stored encrypted (PKCS#8, PBKDF2-HMAC-SHA256 600,000 iterations, AES-256-CBC); an unencrypted or weakly
    encrypted key is refused. The passphrase is asked for at build time (or passed as a SecureString, for example
    from a secrets vault), handed to Node on standard input, and never written anywhere.
    Keep a copy of the encrypted key and, separately, its passphrase in the password vault: losing either means a
    new extension ID and redeploying to every PC. Procedures: fork-build/KEY-CEREMONY.md.

.EXAMPLE
    .\Build-Extension.ps1 -Build 1 -UpdateBaseUrl 'https://example.com/check'
.EXAMPLE
    .\Build-Extension.ps1 -NewKey      # first time only: creates the encrypted signing key, prints the extension ID
.EXAMPLE
    .\Build-Extension.ps1 -EncryptKey -PlainKeyPath "$env:USERPROFILE\.browser-protection\signing.pem" -KeyPath "$env:USERPROFILE\.browser-protection\signing.enc.pem"
    # one-time migration of an unencrypted key; prints the extension ID, which must not change
.EXAMPLE
    .\Build-Extension.ps1 -CheckKey    # asks for the passphrase, prints the key's extension ID, compares it with FORK.md
#>
#Requires -Version 7.0
[CmdletBinding(DefaultParameterSetName = 'Build')]
param(
    [Parameter(ParameterSetName = 'Build')]
    [ValidateRange(0, 65535)]   # each part of a Chrome version is 0-65535
    [int]$Build = 1,
    [Parameter(ParameterSetName = 'Build')]
    [string]$UpdateBaseUrl = 'https://REPLACE-ME/browser-protection',
    # Stable update feed written into the manifest, so the browser keeps updating from it (not the store).
    [Parameter(ParameterSetName = 'Build')]
    [string]$FeedUrl = 'https://github.com/IAPW-NoZeroDay/guardian-browser-protection/releases/latest/download/updates.xml',
    [string]$KeyPath = (Join-Path $env:USERPROFILE '.browser-protection\signing.pem'),
    [Parameter(ParameterSetName = 'Build')]
    [string]$OutDir = (Join-Path $PSScriptRoot 'out'),
    # The key's passphrase. Leave it out to be asked for it.
    [SecureString]$Passphrase,
    [Parameter(ParameterSetName = 'NewKey', Mandatory)]
    [switch]$NewKey,
    [Parameter(ParameterSetName = 'EncryptKey', Mandatory)]
    [switch]$EncryptKey,
    # The existing unencrypted key, for -EncryptKey. It is read, never changed or deleted.
    [Parameter(ParameterSetName = 'EncryptKey', Mandatory)]
    [string]$PlainKeyPath,
    [Parameter(ParameterSetName = 'CheckKey', Mandatory)]
    [switch]$CheckKey
)
$ErrorActionPreference = 'Stop'
$repo = Split-Path $PSScriptRoot
$crx3 = Join-Path $PSScriptRoot 'crx3.mjs'
if (-not (Get-Command node -ErrorAction SilentlyContinue)) { throw 'Node.js is required (node crx3.mjs).' }
$fullKey = [IO.Path]::GetFullPath($KeyPath)
if ($fullKey.StartsWith([IO.Path]::GetFullPath($repo).TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) {
    throw "The signing key must live outside the repository, not at $fullKey."
}

# A passphrase for a new or re-encrypted key: asked twice, and long enough for a vault-generated one.
function Read-NewPassphrase {
    $first = Read-Host -AsSecureString 'New signing key passphrase (20+ characters, generated in the password vault)'
    $second = Read-Host -AsSecureString 'Type it again'
    $a = [Net.NetworkCredential]::new('', $first).Password
    $b = [Net.NetworkCredential]::new('', $second).Password
    $same = $a -ceq $b
    $a = $null; $b = $null
    if (-not $same) { throw 'The passphrases differ.' }
    return $first
}

# Runs crx3.mjs and returns its output, the extension ID. The passphrase is written straight to Node's standard input:
# not through the PowerShell pipeline, and never on the command line, in the environment or on disk.
function Invoke-Crx3 {
    param([SecureString]$Secret, [string[]]$Arguments)
    $psi = [Diagnostics.ProcessStartInfo]::new((Get-Command node -CommandType Application | Select-Object -First 1).Source)
    foreach ($arg in @($crx3) + $Arguments) { $psi.ArgumentList.Add($arg) }
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.StandardInputEncoding = [Text.UTF8Encoding]::new($false)
    $proc = [Diagnostics.Process]::Start($psi)
    $plain = [Net.NetworkCredential]::new('', $Secret).Password
    try {
        $proc.StandardInput.Write($plain)
    } finally {
        $plain = $null
        $proc.StandardInput.Close()
    }
    $out = $proc.StandardOutput.ReadToEnd().Trim()
    $proc.WaitForExit()
    if ($proc.ExitCode) { throw "crx3.mjs $($Arguments[0]) failed (see the message above)." }
    return $out
}

function Protect-KeyFile([string]$Path) {
    # Only this user (and SYSTEM/Administrators) can read the key.
    & icacls.exe $Path /inheritance:r /grant:r "${env:USERNAME}:(R,W)" '*S-1-5-18:(F)' '*S-1-5-32-544:(F)' | Out-Null
}

if ($NewKey -or $EncryptKey) {
    $dir = Split-Path $KeyPath
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    if (Test-Path $KeyPath) { throw "$KeyPath already exists; it is never overwritten." }
    $secret = if ($Passphrase) { $Passphrase } else { Read-NewPassphrase }
    $id = if ($NewKey) { Invoke-Crx3 $secret @('keygen', $KeyPath) } else { Invoke-Crx3 $secret @('encrypt', $PlainKeyPath, $KeyPath) }
    Protect-KeyFile $KeyPath
    Write-Host "Encrypted signing key written: $KeyPath"
    Write-Host "Extension ID: $id"
    if ($EncryptKey) {
        Write-Host 'Check that this is the published extension ID (FORK.md) before you delete the unencrypted key.'
    }
    Write-Host 'Store the encrypted key and, separately, its passphrase in the password vault now.'
    return
}
if (-not (Test-Path $KeyPath)) { throw "Signing key not found at $KeyPath. Run with -NewKey once, or restore it from the vault." }
$secret = if ($Passphrase) { $Passphrase } else { Read-Host -AsSecureString 'Signing key passphrase' }
# Check the key (encrypted, strong enough, right passphrase) before staging anything.
$id = Invoke-Crx3 $secret @('id', $KeyPath)
if ($CheckKey) {
    $published = [regex]::Match((Get-Content (Join-Path $repo 'FORK.md') -Raw), 'Extension ID:\*\* `([a-p]{32})`').Groups[1].Value
    Write-Host "Extension ID: $id"
    if ($id -eq $published) { Write-Host 'This is the published extension ID (FORK.md).' }
    else { Write-Warning "FORK.md publishes $published. This key would give a different extension ID." }
    return
}

# --- 1. Stage ---------------------------------------------------------------------------------------
$stage = Join-Path $OutDir 'stage'
if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
New-Item -ItemType Directory -Path $stage -Force | Out-Null
foreach ($item in 'manifest.json', 'blocked.html', 'report-frame.html', 'config', 'images', 'options', 'popup', 'rules', 'scripts', 'styles') {
    Copy-Item (Join-Path $repo $item) (Join-Path $stage $item) -Recurse -Force
}
Get-ChildItem $stage -Recurse -File -Include '*.md', '*.log', '.DS_Store', 'Thumbs.db', '*.tmp' | Remove-Item -Force

# --- 2. Version ---------------------------------------------------------------------------------------
$manifestPath = Join-Path $stage 'manifest.json'
$manifest = Get-Content $manifestPath -Raw | ConvertFrom-Json
$base = ($manifest.version -split '\.')[0..2] -join '.'
$version = "$base.$Build"
$manifest.version = $version
$manifest | Add-Member -NotePropertyName version_name -NotePropertyValue "$base-fork.$Build" -Force
if ($FeedUrl) { $manifest | Add-Member -NotePropertyName update_url -NotePropertyValue $FeedUrl -Force }
$manifest | ConvertTo-Json -Depth 20 | Set-Content $manifestPath -Encoding utf8NoBOM

# --- 3. Zip and sign ------------------------------------------------------------------------------------
$zip = Join-Path $OutDir "browser-protection-$version.zip"
$crx = Join-Path $OutDir "browser-protection-$version.crx"
Remove-Item $zip, $crx -Force -ErrorAction SilentlyContinue
Add-Type -AssemblyName System.IO.Compression.FileSystem
[IO.Compression.ZipFile]::CreateFromDirectory($stage, $zip, [IO.Compression.CompressionLevel]::Optimal, $false)
$id = Invoke-Crx3 $secret @('pack', $zip, $KeyPath, $crx)

# --- 4. updates.xml ---------------------------------------------------------------------------------------
$codebase = [Security.SecurityElement]::Escape("$($UpdateBaseUrl.TrimEnd('/'))/browser-protection-$version.crx")
@"
<?xml version='1.0' encoding='UTF-8'?>
<gupdate xmlns='http://www.google.com/update2/response' protocol='2.0'>
  <app appid='$id'>
    <updatecheck codebase='$codebase' version='$version' />
  </app>
</gupdate>
"@ | Set-Content (Join-Path $OutDir 'updates.xml') -Encoding utf8NoBOM

[pscustomobject]@{
    ExtensionId = $id
    Version     = $version
    Crx         = $crx
    Sha256      = (Get-FileHash $crx -Algorithm SHA256).Hash
    UpdatesXml  = Join-Path $OutDir 'updates.xml'
    UpdateUrl   = "$($UpdateBaseUrl.TrimEnd('/'))/updates.xml"
}
