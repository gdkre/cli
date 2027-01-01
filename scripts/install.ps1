<#
.SYNOPSIS
    Install the standalone GDK CLI (`gdk`) on Windows (x64 / arm64).

.DESCRIPTION
    Downloads the verified release archive for the current Windows architecture,
    checks its SHA-256 digest, installs `gdk.exe` into `%LOCALAPPDATA%\negative\gdk\bin`
    (or `$env:GDK_INSTALL_DIR`), and adds it to the user PATH.

.EXAMPLE
    irm https://gdk.re/cli | iex

.EXAMPLE
    $env:GDK_CLI_VERSION = "0.1.0"
    irm https://gdk.re/cli | iex
#>
$ErrorActionPreference = "Stop"

try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch {
    # Ignore on runtimes where ServicePointManager is unsupported.
}

function Resolve-TargetId {
    # Check native OS architecture via Windows env vars first (PROCESSOR_ARCHITEW6432
    # handles 32-bit PowerShell under WOW64 on 64-bit Windows) to avoid PowerShell 5.1
    # [RuntimeInformation]::OSArchitecture type-resolution collisions returning $null.
    $rawArch = if ($env:PROCESSOR_ARCHITEW6432) {
        $env:PROCESSOR_ARCHITEW6432
    } elseif ($env:PROCESSOR_ARCHITECTURE) {
        $env:PROCESSOR_ARCHITECTURE
    } else {
        $null
    }

    if ($rawArch) {
        switch ($rawArch.Trim().ToUpperInvariant()) {
            "AMD64" { return "win-x64" }
            "X64"   { return "win-x64" }
            "ARM64" { return "win-arm64" }
        }
    }

    $osArch = $null
    try {
        $osArch = [System.Runtime.InteropServices.RuntimeInformation,mscorlib]::OSArchitecture
    } catch {
        try {
            $osArch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture
        } catch {
            $osArch = $null
        }
    }
    if ($null -ne $osArch) {
        switch ($osArch.ToString().ToLowerInvariant()) {
            "x64"   { return "win-x64" }
            "arm64" { return "win-arm64" }
            default { throw "Unsupported Windows architecture: $osArch (expected x64 or arm64)." }
        }
    }

    throw "Unable to determine Windows architecture (expected x64 or arm64)."
}

function Resolve-CliRelease([string]$TargetId, [string]$Version, [string]$Repo, [string]$BaseUrl, [string]$ManifestUrl) {
    $headers = @{ "User-Agent" = "gdk-cli-installer" }
    $ver = $Version.Trim().TrimStart("v")

    if (-not [string]::IsNullOrWhiteSpace($ManifestUrl)) {
        Write-Host "Fetching gdk-cli manifest from $ManifestUrl..." -ForegroundColor Cyan
        $manifest = Invoke-RestMethod -Uri $ManifestUrl -Headers $headers
        $art = $manifest.artifacts.$TargetId
        if (-not $art -and $manifest.releases -and $manifest.releases.Count -gt 0) {
            $art = $manifest.releases[0].artifacts.$TargetId
        }
        if (-not $art) {
            throw "Manifest at $ManifestUrl does not contain an artifact for $TargetId."
        }
        $resolvedVer = if ($manifest.version) { "$($manifest.version)".TrimStart("v") } elseif ($manifest.latest) { "$($manifest.latest)".TrimStart("v") } else { $ver }
        $resolvedCommit = if ($manifest.commit) { "$($manifest.commit)".Trim() } elseif ($manifest.releases -and $manifest.releases.Count -gt 0 -and $manifest.releases[0].commit) { "$($manifest.releases[0].commit)".Trim() } else { "" }
        return @{
            Version  = $resolvedVer
            Commit   = $resolvedCommit
            Url      = $art.url
            Filename = if ($art.filename) { $art.filename } else { "gdk-cli-$TargetId.zip" }
            Sha256   = if ($art.sha256) { $art.sha256 } else { "" }
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($BaseUrl)) {
        try {
            $apiUrl = "$($BaseUrl.TrimEnd('/'))/api/cli/download?version=$Version&target=$TargetId&format=json"
            $desc = Invoke-RestMethod -Uri $apiUrl -Headers $headers -ErrorAction Stop
            if ($desc -and $desc.url) {
                return @{
                    Version  = if ($desc.version) { "$($desc.version)".TrimStart("v") } else { $ver }
                    Commit   = if ($desc.commit) { "$($desc.commit)".Trim() } else { "" }
                    Url      = $desc.url
                    Filename = $desc.filename
                    Sha256   = if ($desc.sha256) { $desc.sha256 } else { "" }
                }
            }
        } catch {
            # Fall back to public GitHub Releases below.
        }
    }

    $ghManifestUrl = if ($ver -eq "latest" -or [string]::IsNullOrWhiteSpace($ver)) {
        "https://github.com/$Repo/releases/download/latest/manifest.json"
    } else {
        "https://github.com/$Repo/releases/download/v$ver/manifest.json"
    }

    Write-Host "Fetching gdk-cli release metadata ($TargetId, $Version)..." -ForegroundColor Cyan
    $manifest = Invoke-RestMethod -Uri $ghManifestUrl -Headers $headers
    $art = $manifest.artifacts.$TargetId
    if (-not $art -and $manifest.releases -and $manifest.releases.Count -gt 0) {
        $art = $manifest.releases[0].artifacts.$TargetId
    }
    if (-not $art) {
        throw "No gdk-cli release artifact found for $TargetId."
    }
    $resolvedVer = if ($manifest.version) { "$($manifest.version)".TrimStart("v") } elseif ($manifest.latest) { "$($manifest.latest)".TrimStart("v") } else { $ver }
    $resolvedCommit = if ($manifest.commit) { "$($manifest.commit)".Trim() } elseif ($manifest.releases -and $manifest.releases.Count -gt 0 -and $manifest.releases[0].commit) { "$($manifest.releases[0].commit)".Trim() } else { "" }
    return @{
        Version  = $resolvedVer
        Commit   = $resolvedCommit
        Url      = $art.url
        Filename = if ($art.filename) { $art.filename } else { "gdk-cli-$TargetId.zip" }
        Sha256   = if ($art.sha256) { $art.sha256 } else { "" }
    }
}

$TargetId    = Resolve-TargetId
$Version     = if ($env:GDK_CLI_VERSION) { $env:GDK_CLI_VERSION } else { "latest" }
$Repo        = if ($env:GDK_GITHUB_REPO) { $env:GDK_GITHUB_REPO } else { "gdkre/cli" }
$BaseUrl     = if ($env:GDK_BASE_URL) { $env:GDK_BASE_URL } else { "https://gdk.re" }
$ManifestUrl = if ($env:GDK_CLI_MANIFEST_URL) { $env:GDK_CLI_MANIFEST_URL } else { "" }
$InstallDir  = if ($env:GDK_INSTALL_DIR) { $env:GDK_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "negative\gdk\bin" }

$Release = Resolve-CliRelease -TargetId $TargetId -Version $Version -Repo $Repo -BaseUrl $BaseUrl -ManifestUrl $ManifestUrl

$ReleaseLabel = if ($Release.Commit) { $Release.Commit } else { "v$($Release.Version)" }

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("gdk-cli-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TmpDir -Force | Out-Null

try {
    $ArchivePath = Join-Path $TmpDir $Release.Filename
    Write-Host "Downloading gdk-cli ($ReleaseLabel, $TargetId)..." -ForegroundColor Cyan
    Invoke-WebRequest -Uri $Release.Url -OutFile $ArchivePath -UseBasicParsing

    if ([string]::IsNullOrWhiteSpace($Release.Sha256)) {
        if ($env:GDK_ALLOW_UNVERIFIED -ne "1") {
            throw "Release metadata for $($Release.Filename) is missing a SHA-256 checksum. Set `$env:GDK_ALLOW_UNVERIFIED = '1' to override."
        }
    } else {
        $Expected = $Release.Sha256.Trim().ToLowerInvariant()
        if ($Expected -notmatch '^[0-9a-f]{64}$') {
            throw "Invalid SHA-256 checksum format for $($Release.Filename): $Expected"
        }
        $Actual = (Get-FileHash -Path $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($Actual -ne $Expected) {
            throw "SHA-256 verification failed for $($Release.Filename) (expected $Expected, got $Actual)."
        }
    }

    $ExtractDir = Join-Path $TmpDir "extract"
    New-Item -ItemType Directory -Path $ExtractDir -Force | Out-Null
    Expand-Archive -Path $ArchivePath -DestinationPath $ExtractDir -Force

    $Binary = Get-ChildItem -Path $ExtractDir -Filter "gdk.exe" -Recurse | Select-Object -First 1
    if (-not $Binary) {
        throw "Downloaded archive $($Release.Filename) did not contain gdk.exe."
    }

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $DestExe = Join-Path $InstallDir "gdk.exe"
    $StagedExe = Join-Path $InstallDir (".gdk.exe.new-" + [System.Guid]::NewGuid().ToString("N"))
    Copy-Item -Path $Binary.FullName -Destination $StagedExe -Force

    if (Test-Path $DestExe) {
        $OldExe = "$DestExe.old"
        if (Test-Path $OldExe) { Remove-Item -Path $OldExe -Force -ErrorAction SilentlyContinue }
        Move-Item -Path $DestExe -Destination $OldExe -Force
        Move-Item -Path $StagedExe -Destination $DestExe -Force
        Remove-Item -Path $OldExe -Force -ErrorAction SilentlyContinue
    } else {
        Move-Item -Path $StagedExe -Destination $DestExe -Force
    }

    if ($env:GDK_NO_MODIFY_PATH -ne "1") {
        $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
        $Entries = if ($UserPath) { $UserPath -split ";" | Where-Object { $_ -ne "" } } else { @() }
        if ($Entries -notcontains $InstallDir) {
            $NewUserPath = (($Entries + $InstallDir) -join ";")
            [Environment]::SetEnvironmentVariable("Path", $NewUserPath, "User")
            Write-Host "Added $InstallDir to your user PATH." -ForegroundColor DarkCyan
        }
        if (($env:Path -split ";") -notcontains $InstallDir) {
            $env:Path = "$InstallDir;$env:Path"
        }
    }

    Write-Host "Installed gdk-cli ($ReleaseLabel) to $DestExe" -ForegroundColor Green
    Write-Host ""
    Write-Host "Next steps:" -ForegroundColor Cyan
    Write-Host "  gdk doctor --json"
    Write-Host "  gdk auth login"
    Write-Host "  gdk engine install latest"
} finally {
    Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
}
