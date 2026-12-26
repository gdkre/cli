<#
.SYNOPSIS
    Uninstall GDK (CLI, Desktop, and optionally GDK managed data) on Windows when `gdk` is missing or broken.

.DESCRIPTION
    Keeps user data (`config/`, `licenses/`, `plugins/`, `engines/`, `projects/`) by default.
    Pass `-Wipe` (or `$env:GDK_WIPE = "1"`) to wipe all GDK-managed directories while preserving `projects/`.
    Pass `-IncludeProjects` alongside `-Wipe` for a full factory wipe.

.EXAMPLE
    irm https://raw.githubusercontent.com/gdkre/cli/main/scripts/uninstall.ps1 | iex

.EXAMPLE
    .\uninstall.ps1 -Wipe
#>
[CmdletBinding()]
param(
    [switch]$Wipe,
    [switch]$IncludeProjects,
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"

if ($env:GDK_WIPE -eq "1") { $Wipe = $true }
if ($env:GDK_INCLUDE_PROJECTS -eq "1") { $IncludeProjects = $true }
if ($env:GDK_DRY_RUN -eq "1") { $DryRun = $true }
if ($IncludeProjects -and -not $Wipe) {
    throw "-IncludeProjects requires -Wipe."
}

$DataDir = if ($env:GDK_DATA_DIR) { $env:GDK_DATA_DIR } else { Join-Path $env:LOCALAPPDATA "negative\gdk" }
$InstallDir = if ($env:GDK_INSTALL_DIR) { $env:GDK_INSTALL_DIR } else { Join-Path $DataDir "bin" }

function Remove-UserPathEntry([string]$TargetDir, [bool]$IsDryRun) {
    $normTarget = $TargetDir.Trim().Trim('"').Replace('/', '\').TrimEnd('\').ToLowerInvariant()
    $regPath = "HKCU:\Environment"
    try {
        $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey("Environment", -not $IsDryRun)
        if (-not $key) { return }
        try {
            $kind = $key.GetValueKind("Path")
            $raw = $key.GetValue("Path", "", [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            if ([string]::IsNullOrEmpty($raw)) { return }
            $parts = $raw -split ";" | Where-Object { $_ -ne "" }
            $kept = @()
            $removed = @()
            foreach ($p in $parts) {
                $norm = $p.Trim().Trim('"').Replace('/', '\').TrimEnd('\').ToLowerInvariant()
                if ($norm -eq $normTarget -or $norm -eq "%localappdata%\negative\gdk\bin") {
                    $removed += $p
                } else {
                    $kept += $p
                }
            }
            if ($removed.Count -gt 0) {
                if ($IsDryRun) {
                    Write-Host "[dry-run] Would remove from user PATH: $($removed -join ', ')" -ForegroundColor Yellow
                } else {
                    $key.SetValue("Path", ($kept -join ";"), $kind)
                    Write-Host "Removed from user PATH: $($removed -join ', ')" -ForegroundColor DarkCyan
                }
            }
        } finally {
            $key.Close()
        }
    } catch {
        Write-Warning "Could not update HKCU\Environment\Path: $_"
    }
}

# 1. Uninstall Velopack desktop install if present.
$VpRoots = @()
if ($env:GDK_VELOPACK_DIR -and $env:GDK_VELOPACK_DIR -notin @("none", "off", "0")) {
    $VpRoots += $env:GDK_VELOPACK_DIR
} elseif (-not $env:GDK_DATA_DIR) {
    $VpRoots += (Join-Path $env:LOCALAPPDATA "GDK")
    $VpRoots += (Join-Path $env:LOCALAPPDATA "negative\GDK")
}

foreach ($vpRoot in $VpRoots) {
    $updater = Join-Path $vpRoot "Update.exe"
    if (Test-Path $updater) {
        if ($DryRun) {
            Write-Host "[dry-run] Would run $updater --uninstall --silent" -ForegroundColor Yellow
        } else {
            Write-Host "Running Velopack uninstaller $updater..." -ForegroundColor Cyan
            $prevWipe = $env:GDK_UNINSTALL_WIPE
            $env:GDK_UNINSTALL_WIPE = if ($Wipe) { "1" } else { "0" }
            try {
                $proc = Start-Process -FilePath $updater -ArgumentList "--uninstall", "--silent" -Wait -PassThru
                if ($proc.ExitCode -ne 0) {
                    Write-Warning "Velopack uninstaller exited with code $($proc.ExitCode)"
                }
            } finally {
                if ($null -eq $prevWipe) { Remove-Item Env:GDK_UNINSTALL_WIPE -ErrorAction SilentlyContinue }
                else { $env:GDK_UNINSTALL_WIPE = $prevWipe }
            }
        }
    }
}

# 2. Remove standalone CLI binary and swap leftovers.
foreach ($name in @("gdk.exe", "gdk.exe.old", "gdk.exe.uninstall")) {
    $p = Join-Path $InstallDir $name
    if (Test-Path $p) {
        if ($DryRun) {
            Write-Host "[dry-run] Would remove $p" -ForegroundColor Yellow
        } else {
            Remove-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue
            Write-Host "Removed $p" -ForegroundColor Green
        }
    }
}
if ((Test-Path $InstallDir) -and -not $DryRun) {
    $remaining = Get-ChildItem -LiteralPath $InstallDir -Force -ErrorAction SilentlyContinue
    if (-not $remaining) {
        Remove-Item -LiteralPath $InstallDir -Force -ErrorAction SilentlyContinue
    }
}

# 3. Clean user PATH unless using an isolated GDK_DATA_DIR.
if (-not $env:GDK_DATA_DIR) {
    Remove-UserPathEntry -TargetDir $InstallDir -IsDryRun $DryRun.IsPresent
}

# 4. Wipe managed data directories only when -Wipe is explicitly set.
if ($Wipe) {
    $ManagedDirs = @(
        "config", "licenses", "engines", "desktops", "cache", "logs",
        "symbols", "signatures", "plugins", "removed-plugins",
        "agents", "agent", "live_modules", "bin"
    )
    if ($IncludeProjects) { $ManagedDirs += "projects" }
    $ManagedFiles = @("backend.txt", "engine.txt", "pdb-symbol-servers.txt", ".uninstall-wipe", "install-state.json")

    foreach ($dir in $ManagedDirs) {
        $full = Join-Path $DataDir $dir
        if (Test-Path $full) {
            if ($DryRun) {
                Write-Host "[dry-run] Would remove directory $full" -ForegroundColor Yellow
            } else {
                Remove-Item -LiteralPath $full -Recurse -Force
                Write-Host "Removed $full" -ForegroundColor DarkYellow
            }
        }
    }
    foreach ($f in $ManagedFiles) {
        $full = Join-Path $DataDir $f
        if (Test-Path $full) {
            if ($DryRun) {
                Write-Host "[dry-run] Would remove file $full" -ForegroundColor Yellow
            } else {
                Remove-Item -LiteralPath $full -Force
            }
        }
    }
    if ((Test-Path $DataDir) -and -not $DryRun) {
        $left = Get-ChildItem -LiteralPath $DataDir -Force -ErrorAction SilentlyContinue
        if (-not $left) {
            Remove-Item -LiteralPath $DataDir -Force -ErrorAction SilentlyContinue
        }
    }
} else {
    Write-Host "Preserved GDK user data under $DataDir (pass -Wipe to remove managed data)." -ForegroundColor Cyan
}
