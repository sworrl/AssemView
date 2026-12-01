param(
    [switch]$SkipBuild
)

$ErrorActionPreference = "Stop"

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Split-Path -Parent $scriptDir

# Find source binary (either adjacent to repo root in a release zip, or built in target\release)
$zipExe = Join-Path $repoRoot "assemview.exe"
$cargoExe = Join-Path $repoRoot "target\release\assemview.exe"

if (-not $SkipBuild) {
    Push-Location $repoRoot
    try {
        Write-Host "Building AssemView release binary..."
        cargo build --release
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build --release failed with exit code $LASTEXITCODE"
        }
    } finally {
        Pop-Location
    }
}

$sourceExe = if (Test-Path $cargoExe) { $cargoExe } elseif (Test-Path $zipExe) { $zipExe } else {
    throw "Could not find assemview.exe at '$cargoExe' or '$zipExe'. Run without -SkipBuild."
}

$installDir = Join-Path $env:LOCALAPPDATA "Programs\AssemView"
$iconsDir = Join-Path $repoRoot "assets\icons"
New-Item -ItemType Directory -Force -Path $installDir | Out-Null

$installedExe = Join-Path $installDir "assemview.exe"
$installedIcon = Join-Path $installDir "assemview.ico"
$installedTuiIcon = Join-Path $installDir "assemview-tui.ico"

Copy-Item -Force $sourceExe $installedExe
if (Test-Path (Join-Path $iconsDir "assemview.ico")) {
    Copy-Item -Force (Join-Path $iconsDir "assemview.ico") $installedIcon
}
if (Test-Path (Join-Path $iconsDir "assemview-tui.ico")) {
    Copy-Item -Force (Join-Path $iconsDir "assemview-tui.ico") $installedTuiIcon
}

# Expose `assemview` on PATH via ~/.cargo/bin if present, plus user PATH fallback
$cargoBin = Join-Path $env:USERPROFILE ".cargo\bin"
if (Test-Path $cargoBin) {
    Copy-Item -Force $sourceExe (Join-Path $cargoBin "assemview.exe")
    Write-Host "Installed CLI copy to $cargoBin\assemview.exe"
} else {
    $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $parts = ($userPath -split ";") | Where-Object { $_ -ne "" }
    if ($parts -notcontains $installDir) {
        $newPath = (@($parts) + $installDir) -join ";"
        [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
        Write-Host "Added $installDir to user PATH (open a new shell to pick it up)"
    }
}

# Create Start Menu and Desktop shortcuts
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
    -TargetPath $installedExe `
    -Arguments "" `
    -IconPath $installedIcon `
    -Description "AssemView - Live CPU Assembly Viewer"

New-Shortcut `
    -LinkPath (Join-Path $startMenuDir "AssemView (Terminal).lnk") `
    -TargetPath $installedExe `
    -Arguments "--tui" `
    -IconPath $installedTuiIcon `
    -Description "AssemView Terminal UI"

New-Shortcut `
    -LinkPath (Join-Path $startMenuDir "AssemView (Demo Single-Step).lnk") `
    -TargetPath $installedExe `
    -Arguments "--demo --step" `
    -IconPath $installedIcon `
    -Description "AssemView Single-Step Demo"

$desktopDir = [Environment]::GetFolderPath("Desktop")
if (Test-Path $desktopDir) {
    New-Shortcut `
        -LinkPath (Join-Path $desktopDir "AssemView.lnk") `
        -TargetPath $installedExe `
        -Arguments "" `
        -IconPath $installedIcon `
        -Description "AssemView - Live CPU Assembly Viewer"
}

Write-Host "Installed AssemView to $installDir"
Write-Host "Start Menu shortcuts created in $startMenuDir"
