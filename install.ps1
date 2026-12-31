# Vard single-command installer (Windows PowerShell)
# Installs the `vard.exe` binary into %USERPROFILE%\.vard\bin\vard.exe,
# verifies its SHA-256 checksum, and adds the install directory to User PATH.
#
# Usage:
#   irm https://raw.githubusercontent.com/Sarthak702-droid/Vard/v0.1.0/install.ps1 | iex
#
# Environment variables:
#   $env:VARD_HOME             Base Vard directory (default: $env:USERPROFILE\.vard)
#   $env:VARD_VERSION          Release tag to install (default: latest)
#   $env:VARD_REPO             GitHub repo slug (default: Sarthak702-droid/Vard)
#   $env:VARD_NO_MODIFY_PATH   Set to "1" to skip updating User PATH
#   $env:VARD_BUILD_FROM_SOURCE Set to "1" to allow building from local source
#   $env:VARD_UNINSTALL        Set to "1" to remove vard.exe

[CmdletBinding()]
param(
    [string]$Version = $(if ($env:VARD_VERSION) { $env:VARD_VERSION } else { "latest" }),
    [string]$InstallDir = "",
    [switch]$NoModifyPath,
    [switch]$FromSource,
    [switch]$Uninstall
)

$ErrorActionPreference = "Stop"
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13
} catch {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
}

$MaxArchiveBytes = 104857600 # 100 MiB
$MaxSumsBytes = 1048576      # 1 MiB

$VardHome = if ($env:VARD_HOME) { $env:VARD_HOME } else { Join-Path $env:USERPROFILE ".vard" }
$BinDir = if ($InstallDir) { $InstallDir } else { Join-Path $VardHome "bin" }
$Repo = if ($env:VARD_REPO) { $env:VARD_REPO } else { "Sarthak702-droid/Vard" }
$SkipPath = $NoModifyPath.IsPresent -or ($env:VARD_NO_MODIFY_PATH -eq "1")
$BuildFromSource = $FromSource.IsPresent -or ($env:VARD_BUILD_FROM_SOURCE -eq "1")
$DoUninstall = $Uninstall.IsPresent -or ($env:VARD_UNINSTALL -eq "1")
$ExePath = Join-Path $BinDir "vard.exe"

if ($Repo -notmatch '^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$') {
    throw "Invalid repository slug '$Repo' (expected owner/repo)."
}

if (($Version -ne "latest") -and ($Version -notmatch '^v?[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$')) {
    throw "Invalid version '$Version' (expected 'latest' or semver like v0.1.0)."
}

if ($DoUninstall) {
    if (Test-Path $ExePath) {
        Remove-Item -Force $ExePath
        Write-Host "Removed $ExePath"
    } else {
        Write-Host "No vard.exe found at $ExePath"
    }
    if (Test-Path $VardHome) {
        Write-Host "Note: Vard home directory ($VardHome) was preserved. Remove it manually to delete caches."
    }
    exit 0
}

function Invoke-BoundedDownload {
    param(
        [Parameter(Mandatory = $true)][string]$Uri,
        [Parameter(Mandatory = $true)][string]$OutFile,
        [Parameter(Mandatory = $true)][int64]$MaxBytes
    )
    try {
        $Head = Invoke-WebRequest -Uri $Uri -Method Head -UseBasicParsing -MaximumRedirection 5
        $ContentLength = $Head.Headers["Content-Length"]
        if ($ContentLength) {
            $LenVal = 0L
            if ([int64]::TryParse([string]$ContentLength, [ref]$LenVal) -and ($LenVal -gt $MaxBytes)) {
                throw "Remote file size ($LenVal bytes) exceeds maximum allowed size ($MaxBytes bytes): $Uri"
            }
        }
    } catch {
        # Some servers reject HEAD; enforce post-download size check below.
        if ($_.Exception.Message -like "*exceeds maximum allowed size*") {
            throw
        }
    }

    Invoke-WebRequest -Uri $Uri -OutFile $OutFile -UseBasicParsing -MaximumRedirection 5
    $ActualBytes = (Get-Item -LiteralPath $OutFile).Length
    if ($ActualBytes -gt $MaxBytes) {
        Remove-Item -Force -LiteralPath $OutFile -ErrorAction SilentlyContinue
        throw "Downloaded file size ($ActualBytes bytes) exceeds maximum allowed size ($MaxBytes bytes): $Uri"
    }
}

function Test-LocalVardRepo {
    if (-not (Test-Path "Cargo.toml")) { return $false }
    $content = Get-Content "Cargo.toml" -Raw
    return ($content -match '(?m)^name\s*=\s*"vard"')
}

function Install-FromSource {
    if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
        throw "cargo not found. Install Rust via https://rustup.rs first."
    }
    Write-Host "Building Vard from local source with cargo..."
    & cargo build --release --locked --bin vard
    if ($LASTEXITCODE -ne 0) {
        throw "cargo build failed with exit code $LASTEXITCODE"
    }
    $BuiltExe = Join-Path (Get-Location) "target\release\vard.exe"
    if (-not (Test-Path $BuiltExe)) {
        throw "Expected binary not found at $BuiltExe"
    }
    Copy-Item -Force $BuiltExe $ExePath
}

function Get-VardTarget {
    $Arch = $env:PROCESSOR_ARCHITECTURE
    if ($env:PROCESSOR_ARCHITEW6432) {
        $Arch = $env:PROCESSOR_ARCHITEW6432
    }
    switch ($Arch.ToUpperInvariant()) {
        "AMD64" { return "x86_64-pc-windows-msvc" }
        "ARM64" {
            Write-Host "Note: Using x86_64-pc-windows-msvc build (runs via Windows ARM64 emulation)."
            return "x86_64-pc-windows-msvc"
        }
        default { throw "Unsupported Windows architecture: $Arch" }
    }
}

New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $VardHome "cache\store\v1") | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $VardHome "registries\index.vard.dev") | Out-Null

if ($BuildFromSource) {
    if (-not (Test-LocalVardRepo)) {
        throw "-FromSource must be run from the root of a Vard repository checkout."
    }
    Install-FromSource
} else {
    $Target = Get-VardTarget
    $ArchiveName = "vard-$Target.zip"
    if ($Version -eq "latest") {
        $BaseUrl = "https://github.com/$Repo/releases/latest/download"
    } else {
        $BaseUrl = "https://github.com/$Repo/releases/download/$Version"
    }

    $ArchiveUrl = "$BaseUrl/$ArchiveName"
    $SumsUrl = "$BaseUrl/SHA256SUMS"
    $TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("vard-install-" + [System.Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null

    try {
        $TmpZip = Join-Path $TmpDir $ArchiveName
        $TmpSums = Join-Path $TmpDir "SHA256SUMS"
        Write-Host "Installing Vard ($Version, $Target) to $ExePath..."

        try {
            Invoke-BoundedDownload -Uri $ArchiveUrl -OutFile $TmpZip -MaxBytes $MaxArchiveBytes
        } catch {
            throw @"
Could not download prebuilt release from $ArchiveUrl ($($_.Exception.Message)).
Refusing to silently build from a local checkout; pass -FromSource or set `$env:VARD_BUILD_FROM_SOURCE = "1" in a trusted checkout, or install with Cargo:
  cargo install --git https://github.com/$Repo.git --locked
"@
        }

        try {
            Invoke-BoundedDownload -Uri $SumsUrl -OutFile $TmpSums -MaxBytes $MaxSumsBytes
        } catch {
            throw "Downloaded archive but could not fetch SHA256SUMS from $SumsUrl (refusing unverified install)."
        }

        $ExpectedHash = $null
        foreach ($Line in (Get-Content $TmpSums)) {
            $Trimmed = $Line.Trim()
            if (-not $Trimmed) { continue }
            $Parts = $Trimmed -split '\s+', 2
            if ($Parts.Count -eq 2) {
                $FileName = $Parts[1].TrimStart('*')
                if ($FileName -eq $ArchiveName) {
                    $ExpectedHash = $Parts[0].ToLowerInvariant()
                    break
                }
            }
        }

        if (-not $ExpectedHash -or ($ExpectedHash -notmatch '^[0-9a-f]{64}$')) {
            throw "Missing or invalid SHA-256 entry for $ArchiveName in SHA256SUMS."
        }

        $ActualHash = (Get-FileHash -Path $TmpZip -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($ActualHash -ne $ExpectedHash) {
            throw "SHA-256 checksum mismatch for $ArchiveName! Expected $ExpectedHash, got $ActualHash."
        }
        Write-Host "Verified SHA-256 checksum."

        $ExtractDir = Join-Path $TmpDir "extract"
        Expand-Archive -Path $TmpZip -DestinationPath $ExtractDir -Force

        $FoundExe = Get-ChildItem -Path $ExtractDir -Filter "vard.exe" -Recurse -File -Attributes !ReparsePoint | Select-Object -First 1
        if (-not $FoundExe) {
            throw "Archive $ArchiveName did not contain a regular vard.exe binary."
        }

        Copy-Item -Force $FoundExe.FullName $ExePath
    } finally {
        if (Test-Path $TmpDir) {
            Remove-Item -Recurse -Force $TmpDir
        }
    }
}

if (-not $SkipPath) {
    $EnvKey = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey("Environment", $true)
    if ($EnvKey) {
        try {
            $RawUserPath = [string]$EnvKey.GetValue("Path", "", [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            $PathEntries = $RawUserPath -split ';' | Where-Object { $_ -ne "" }
            if ($PathEntries -notcontains $BinDir) {
                $NewUserPath = if ($RawUserPath.Trim()) { "$RawUserPath;$BinDir" } else { $BinDir }
                $EnvKey.SetValue("Path", $NewUserPath, [Microsoft.Win32.RegistryValueKind]::ExpandString)
                Write-Host "Added $BinDir to User PATH."
                try {
                    Add-Type -Namespace VardInstaller -Name NativeMethods -MemberDefinition @'
[DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Auto)]
public static extern IntPtr SendMessageTimeout(
    IntPtr hWnd, uint Msg, UIntPtr wParam, string lParam,
    uint fuFlags, uint uTimeout, out UIntPtr lpdwResult);
'@ -ErrorAction Stop
                    $BroadcastResult = [UIntPtr]::Zero
                    [void][VardInstaller.NativeMethods]::SendMessageTimeout(
                        [IntPtr]0xffff, 0x001A, [UIntPtr]::Zero, "Environment", 2, 5000, [ref]$BroadcastResult
                    )
                } catch {
                    # Non-fatal: new terminals will still pick up the updated User PATH.
                }
            }
        } finally {
            $EnvKey.Close()
        }
    }
    if (($env:Path -split ';') -notcontains $BinDir) {
        $env:Path = "$BinDir;$env:Path"
    }
}

Write-Host ""
Write-Host "Vard installed successfully to $ExePath"
& $ExePath --version
Write-Host "Get started: vard new hello"
