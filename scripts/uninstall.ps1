$ErrorActionPreference = "Stop"

$installDir = Join-Path $env:LOCALAPPDATA "Programs\AssemView"
$cargoBinExe = Join-Path $env:USERPROFILE ".cargo\bin\assemview.exe"
$startMenuDir = Join-Path ([Environment]::GetFolderPath("Programs")) "AssemView"
$desktopLink = Join-Path ([Environment]::GetFolderPath("Desktop")) "AssemView.lnk"

if (Test-Path $installDir) {
    Remove-Item -Recurse -Force $installDir
    Write-Host "Removed $installDir"
}

if (Test-Path $cargoBinExe) {
    Remove-Item -Force $cargoBinExe
    Write-Host "Removed $cargoBinExe"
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
