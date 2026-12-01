$ErrorActionPreference = "Stop"

$installDir = Join-Path $env:LOCALAPPDATA "Programs\AssemView"
$cargoBinCli = Join-Path $env:USERPROFILE ".cargo\bin\assemview.exe"
$cargoBinGui = Join-Path $env:USERPROFILE ".cargo\bin\assemview-gui.exe"
$startMenuDir = Join-Path ([Environment]::GetFolderPath("Programs")) "AssemView"
$desktopLink = Join-Path ([Environment]::GetFolderPath("Desktop")) "AssemView.lnk"

if (Test-Path $installDir) {
    Remove-Item -Recurse -Force $installDir
    Write-Host "Removed $installDir"
}

if (Test-Path $cargoBinCli) {
    Remove-Item -Force $cargoBinCli
    Write-Host "Removed $cargoBinCli"
}

if (Test-Path $cargoBinGui) {
    Remove-Item -Force $cargoBinGui
    Write-Host "Removed $cargoBinGui"
}

if (Test-Path $startMenuDir) {
    Remove-Item -Recurse -Force $startMenuDir
    Write-Host "Removed $startMenuDir"
}

if (Test-Path $desktopLink) {
    Remove-Item -Force $desktopLink
    Write-Host "Removed $desktopLink"
}

Write-Host "AssemView uninstalled."
