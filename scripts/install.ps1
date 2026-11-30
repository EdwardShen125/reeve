# reeve's installer for Windows (PowerShell 5.1 or newer; macOS and Linux: install.ps1's
# sibling install.sh).
#
#   $env:REEVE_VERSION = 'v0.9.0'   # optional: a version instead of the latest
#   powershell -NoProfile -ExecutionPolicy Bypass -Command "iex (iwr -UseBasicParsing https://github.com/EdwardShen125/reeve/releases/latest/download/install.ps1).Content"
#
#   # or the two-step form, which takes parameters:
#   iwr -UseBasicParsing https://github.com/EdwardShen125/reeve/releases/latest/download/install.ps1 -OutFile install.ps1
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1 -Version v0.9.0 -InstallDir "$env:LOCALAPPDATA\reeve\bin"
#
# It downloads the release manifest and its minisign signature, verifies them
# against the release key pinned below (with minisign.exe when it is on PATH,
# else with a warning), downloads this platform's archive, checks its sha256
# against the manifest, and installs the one binary the archive holds as
# InstallDir\reeve.exe (default %LOCALAPPDATA%\reeve\bin). Nothing is run from
# the network before it is checked. While the repository is private, GitHub
# answers 404 to an anonymous download: the files then come through gh
# (gh auth login).
param(
    [string]$Version = $env:REEVE_VERSION,
    [string]$InstallDir = $env:REEVE_INSTALL_DIR,
    [string]$ManifestURL = $env:REEVE_MANIFEST_URL,
    [string]$ReleaseKey = $env:REEVE_RELEASE_KEY,
    [switch]$Help
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$Repo = 'EdwardShen125/reeve'
$ReleaseBase = "https://github.com/$Repo/releases/download"
# The release key's line (the second line of the .pub file): the key every
# release's manifest is signed under and every binary pins. -ReleaseKey /
# REEVE_RELEASE_KEY replaces it for a key rotation, or for a test.
$PinnedKey = 'RWRGFipeO5jWuG3AsCaGSp1t21grrUJHKW+l1REz1lUcufcItYaI19ys'

function Fail([string]$Message) {
    [Console]::Error.WriteLine("install.ps1: $Message")
    exit 1
}

# Invoke-Native runs a native command with its output and stderr flowing
# through, and its exit code in $Script:NativeExit: under the Stop preference
# a line on a native command's stderr (gh auth status writes there) would
# otherwise end the script, and the exit code is the command's answer.
function Invoke-Native([string]$Exe, [string[]]$Arguments) {
    $Saved = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & $Exe @Arguments 2>&1
        $Script:NativeExit = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $Saved
    }
}

$Usage = @'
usage: install.ps1 [-Version VERSION] [-InstallDir DIR] [-Help]

Installs reeve from its GitHub release into DIR (default %LOCALAPPDATA%\reeve\bin):
the manifest and its minisign signature are verified against the release key
pinned in this script (with minisign.exe when it is on PATH; otherwise the
archive's sha256 is checked against the manifest, with a warning), and the
binary the archive holds is put in place.

  -Version VERSION   install VERSION (0.9.0 or v0.9.0); default: the latest
  -InstallDir DIR    the install directory (default: %LOCALAPPDATA%\reeve\bin)
  -Help              this text

Environment: REEVE_VERSION and REEVE_INSTALL_DIR stand for the two parameters;
REEVE_MANIFEST_URL is the manifest's url when it is not the GitHub release's
(a LAN mirror of a dist, for instance); REEVE_RELEASE_KEY replaces the
pinned key (a key rotation, or a test). While the repository is private the
release answers 404 to an anonymous download, and the files come through gh
instead: `gh auth login` first.
"@

if ($Help) {
    [Console]::Out.WriteLine($Usage)
    exit 0
}

# The version: the manifest's spelling has no v, the tag and the urls have one.
$Tag = ''
if ($Version) {
    $Version = $Version.TrimStart('v')
    if (-not $Version) { Fail '-Version needs a version' }
    $Tag = "v$Version"
}
if (-not $InstallDir) {
    if (-not $env:LOCALAPPDATA) { Fail 'LOCALAPPDATA is not set; pass -InstallDir' }
    $InstallDir = Join-Path $env:LOCALAPPDATA 'reeve\bin'
}
if (-not $ManifestURL) {
    if ($Tag) { $ManifestURL = "$ReleaseBase/$Tag/manifest.json" }
    else { $ManifestURL = "$ReleaseBase/latest/download/manifest.json" }
}
if (-not $ReleaseKey) { $ReleaseKey = $PinnedKey }

$Arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLowerInvariant()
switch ($Arch) {
    'x64' { $Arch = 'amd64' }
    'arm64' { $Arch = 'arm64' }
    default { Fail "unsupported architecture $Arch (amd64 and arm64 are built)" }
}
$OS = 'windows'

# Everything is downloaded into one directory that goes away with the script.
$Tmp = Join-Path ([IO.Path]::GetTempPath()) ("reeve-install." + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $Tmp | Out-Null

# Get-ReleaseFileWithGh NAME: the file of the release (the latest without a
# tag) through gh, the way into a private repository's release. The login is
# checked once a run.
$Script:GhChecked = $false
function Get-ReleaseFileWithGh([string]$Name) {
    if (-not $Script:GhChecked) {
        if (-not (Get-Command gh -ErrorAction SilentlyContinue)) {
            Fail 'HTTP 404: the repository is private until 1.0, so the release needs a GitHub login, and gh is not installed; run "gh auth login" after installing it (https://cli.github.com), or build from source: go install github.com/EdwardShen125/reeve/cmd/reeve@latest'
        }
        Invoke-Native gh @('auth', 'status') | Out-Null
        if ($Script:NativeExit -ne 0) {
            Fail 'HTTP 404: the repository is private until 1.0, and gh is not logged in; run "gh auth login" first'
        }
        $Script:GhChecked = $true
    }
    $GhArgs = @('release', 'download')
    if ($Tag) { $GhArgs += $Tag }
    $GhArgs += @('--pattern', $Name, '--dir', $Tmp, '--clobber', '--repo', $Repo)
    Invoke-Native gh $GhArgs
    if ($Script:NativeExit -ne 0) {
        $Which = if ($Tag) { "the $Tag release" } else { 'the latest release' }
        Fail "gh could not download $Name from $Which of $Repo (gh's message is above)"
    }
    if (-not (Test-Path -LiteralPath (Join-Path $Tmp $Name))) { Fail "gh did not download $Name from the $Repo release" }
}

# Get-ReleaseFile URL NAME: Invoke-WebRequest first; a 404 (the private
# repository) goes through gh release download. The file lands in $Tmp.
function Get-ReleaseFile([string]$Url, [string]$Name) {
    $Dest = Join-Path $Tmp $Name
    if (Test-Path -LiteralPath $Dest) { Remove-Item -LiteralPath $Dest -Force }
    try {
        Invoke-WebRequest -Uri $Url -OutFile $Dest -UseBasicParsing
        if (Test-Path -LiteralPath $Dest) { return }
    } catch {
        $Response = $_.Exception.Response
        if ($null -eq $Response -and $_.Exception.InnerException) { $Response = $_.Exception.InnerException.Response }
        if ($null -eq $Response -or [int]$Response.StatusCode -ne 404) {
            Fail "download failed: $Url ($($_.Exception.Message))"
        }
    }
    Get-ReleaseFileWithGh $Name
}

try {
    $Manifest = Join-Path $Tmp 'manifest.json'
    Get-ReleaseFile $ManifestURL 'manifest.json'
    Get-ReleaseFile "$ManifestURL.minisig" 'manifest.json.minisig'

    # The manifest: the version, and this platform's asset with the archive's sha256.
    try {
        $M = Get-Content -Raw -LiteralPath $Manifest | ConvertFrom-Json
    } catch {
        Fail "the manifest at $ManifestURL is not JSON: $($_.Exception.Message)"
    }
    if (-not $M.version) { Fail "the manifest at $ManifestURL names no version" }
    if ($Tag -and $M.version -ne $Version) { Fail "the manifest is $($M.version), you asked for $Version" }
    $Asset = @($M.assets | Where-Object { $_.os -eq $OS -and $_.arch -eq $Arch })
    if ($Asset.Count -ne 1) { Fail "the manifest lists no asset for $OS/$Arch" }
    if (-not $Asset[0].sha256) { Fail "the manifest's $OS/$Arch asset is incomplete" }
    $Name = [string]$Asset[0].name
    if ((Split-Path $Name -Leaf) -ne $Name) { Fail "the manifest's asset name $Name is not a file name" }

    # The signature: minisign when it is on PATH (a mismatch ends here), else
    # the archive's hash alone, and the warning says so.
    $Minisign = Get-Command minisign -ErrorAction SilentlyContinue
    if ($Minisign) {
        Invoke-Native $Minisign.Source @('-Vm', $Manifest, '-P', $ReleaseKey) | ForEach-Object { [Console]::Out.WriteLine($_) }
        if ($Script:NativeExit -ne 0) {
            Fail "the manifest's signature does not verify under the pinned release key (minisign's output is above); refusing to install"
        }
    } else {
        [Console]::Error.WriteLine('warning: manifest not signed-verified (minisign not found); archive hash checked')
    }

    $Archive = Join-Path $Tmp $Name
    Get-ReleaseFile ([string]$Asset[0].url) $Name
    $Got = (Get-FileHash -Algorithm SHA256 -LiteralPath $Archive).Hash.ToLowerInvariant()
    if ($Got -ne $Asset[0].sha256) {
        Fail "sha256 mismatch for ${Name}: the manifest says $($Asset[0].sha256), the download hashed to $Got"
    }

    $Extract = Join-Path $Tmp 'x'
    Expand-Archive -LiteralPath $Archive -DestinationPath $Extract -Force
    $Extracted = Join-Path $Extract 'reeve.exe'
    if (-not (Test-Path -LiteralPath $Extracted)) {
        Fail "$Name holds no reeve.exe (an archive holds the binary alone)"
    }

    # Into place under a temporary name, then moved over. A running reeve.exe
    # cannot be overwritten on Windows but can be renamed: it becomes
    # reeve.prev.exe, as the self-upgrade does.
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $Target = Join-Path $InstallDir 'reeve.exe'
    $Staging = Join-Path $InstallDir ('.reeve-installing.' + $PID)
    Copy-Item -LiteralPath $Extracted -Destination $Staging -Force
    try {
        Move-Item -LiteralPath $Staging -Destination $Target -Force
    } catch {
        $Previous = Join-Path $InstallDir 'reeve.prev.exe'
        try {
            Move-Item -LiteralPath $Target -Destination $Previous -Force
            Move-Item -LiteralPath $Staging -Destination $Target -Force
        } catch {
            Remove-Item -LiteralPath $Staging -Force -ErrorAction SilentlyContinue
            Fail "could not replace $Target (a running reeve keeps it): stop the daemon (`reeve service stop`, or Task Manager) and run this again"
        }
    }

    $VersionOutput = Invoke-Native $Target @('version') | ForEach-Object { "$_" }
    if ($Script:NativeExit -ne 0) {
        Fail "installed to $Target, but `"reeve version`" failed: $VersionOutput"
    }
    [Console]::Out.WriteLine("reeve $($M.version) installed: $Target")
    [Console]::Out.WriteLine("  reeve version: $($VersionOutput -join ' ')")
    [Console]::Out.WriteLine('')
    [Console]::Out.WriteLine('Next steps:')
    $OnPath = @($env:PATH -split ';' | Where-Object { $_ -and ($_.TrimEnd('\') -ieq $InstallDir.TrimEnd('\')) })
    if ($OnPath.Count -eq 0) {
        [Console]::Out.WriteLine('  [Environment]::SetEnvironmentVariable("Path", [Environment]::GetEnvironmentVariable("Path", "User") + ";' + $InstallDir + '", "User")')
    }
    [Console]::Out.WriteLine('  reeve doctor            # what is wrong here, each finding with its exact fix')
    [Console]::Out.WriteLine('  reeve service install   # the daemon as a user service')
    [Console]::Out.WriteLine('  reeve setup             # register reeve into the agent CLIs it finds')
} finally {
    Remove-Item -LiteralPath $Tmp -Recurse -Force -ErrorAction SilentlyContinue
}
