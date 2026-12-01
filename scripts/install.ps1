param(
    [switch]$SkipBuild
)

$ErrorActionPreference = "Stop"

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Split-Path -Parent $scriptDir

$zipCliExe = Join-Path $repoRoot "assemview.exe"
$zipGuiExe = Join-Path $repoRoot "assemview-gui.exe"
$cargoCliExe = Join-Path $repoRoot "target\release\assemview.exe"
$cargoGuiExe = Join-Path $repoRoot "target\release\assemview-gui.exe"

if (-not $SkipBuild) {
    Push-Location $repoRoot
    try {
        Write-Host "Building AssemView release binaries..."
        cargo build --release
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build --release failed with exit code $LASTEXITCODE"
        }
    } finally {
        Pop-Location
    }
}

$sourceCli = if (Test-Path $cargoCliExe) { $cargoCliExe } elseif (Test-Path $zipCliExe) { $zipCliExe } else {
    throw "Could not find assemview.exe at '$cargoCliExe' or '$zipCliExe'. Run without -SkipBuild."
}
$sourceGui = if (Test-Path $cargoGuiExe) { $cargoGuiExe } elseif (Test-Path $zipGuiExe) { $zipGuiExe } else {
    $sourceCli
}

$installDir = Join-Path $env:LOCALAPPDATA "Programs\AssemView"
$iconsDir = Join-Path $repoRoot "assets\icons"
New-Item -ItemType Directory -Force -Path $installDir | Out-Null

$installedCli = Join-Path $installDir "assemview.exe"
$installedGui = Join-Path $installDir "assemview-gui.exe"
$installedIcon = Join-Path $installDir "assemview.ico"
$installedTuiIcon = Join-Path $installDir "assemview-tui.ico"

Copy-Item -Force $sourceCli $installedCli
Copy-Item -Force $sourceGui $installedGui
if (Test-Path (Join-Path $iconsDir "assemview.ico")) {
    Copy-Item -Force (Join-Path $iconsDir "assemview.ico") $installedIcon
}
if (Test-Path (Join-Path $iconsDir "assemview-tui.ico")) {
    Copy-Item -Force (Join-Path $iconsDir "assemview-tui.ico") $installedTuiIcon
}

# Expose `assemview` and `assemview-gui` on PATH via ~/.cargo/bin if present, plus user PATH fallback
$cargoBin = Join-Path $env:USERPROFILE ".cargo\bin"
if (Test-Path $cargoBin) {
    Copy-Item -Force $sourceCli (Join-Path $cargoBin "assemview.exe")
    Copy-Item -Force $sourceGui (Join-Path $cargoBin "assemview-gui.exe")
    Write-Host "Installed CLI/GUI copies to $cargoBin"
} else {
    $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $parts = ($userPath -split ";") | Where-Object { $_ -ne "" }
    if ($parts -notcontains $installDir) {
        $newPath = (@($parts) + $installDir) -join ";"
        [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
        Write-Host "Added $installDir to user PATH (open a new shell to pick it up)"
    }
}

# Create Start Menu and Desktop shortcuts (GUI shortcuts target assemview-gui.exe with zero console window)
$wsh = New-Object -ComObject WScript.Shell
$startMenuDir = Join-Path ([Environment]::GetFolderPath("Programs")) "AssemView"
New-Item -ItemType Directory -Force -Path $startMenuDir | Out-Null

function New-Shortcut {
    param(
        [string]$LinkPath,
        [string]$TargetPath,
        [string]$Arguments,
        [string]$IconPath,
        [string]$Description
    )
    $sc = $wsh.CreateShortcut($LinkPath)
    $sc.TargetPath = $TargetPath
    $sc.Arguments = $Arguments
    $sc.WorkingDirectory = $installDir
    if (Test-Path $IconPath) {
        $sc.IconLocation = "$IconPath,0"
    } else {
        $sc.IconLocation = "$TargetPath,0"
    }
    $sc.Description = $Description
    $sc.Save()
}

New-Shortcut `
    -LinkPath (Join-Path $startMenuDir "AssemView.lnk") `
    -TargetPath $installedGui `
    -Arguments "" `
    -IconPath $installedIcon `
    -Description "AssemView - Live CPU Assembly Viewer"

New-Shortcut `
    -LinkPath (Join-Path $startMenuDir "AssemView (Terminal).lnk") `
    -TargetPath $installedCli `
    -Arguments "--tui" `
    -IconPath $installedTuiIcon `
    -Description "AssemView Terminal UI"

New-Shortcut `
    -LinkPath (Join-Path $startMenuDir "AssemView (Demo Single-Step).lnk") `
    -TargetPath $installedGui `
    -Arguments "--demo --step" `
    -IconPath $installedIcon `
    -Description "AssemView Single-Step Demo"

$desktopDir = [Environment]::GetFolderPath("Desktop")
if (Test-Path $desktopDir) {
    New-Shortcut `
        -LinkPath (Join-Path $desktopDir "AssemView.lnk") `
        -TargetPath $installedGui `
        -Arguments "" `
        -IconPath $installedIcon `
        -Description "AssemView - Live CPU Assembly Viewer"
}

Write-Host "Installed AssemView to $installDir"
Write-Host "Start Menu shortcuts created in $startMenuDir"
