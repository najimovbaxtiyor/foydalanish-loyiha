# INTEGRIX official Windows PyInstaller build.
# Run from the repository root in Windows PowerShell.
$ErrorActionPreference = "Stop"
Set-Location (Resolve-Path (Join-Path $PSScriptRoot ".."))
python -m PyInstaller --noconfirm --clean --windowed --onedir --name INTEGRIX --paths src --collect-submodules fim_app run.py
if ($LASTEXITCODE -ne 0) { throw "The onedir build failed." }
python -m PyInstaller --noconfirm --clean --windowed --onefile --name INTEGRIX-Portable --paths src --collect-submodules fim_app run.py
if ($LASTEXITCODE -ne 0) { throw "The portable onefile build failed." }
if (!(Test-Path "dist/INTEGRIX/INTEGRIX.exe")) { throw "Missing desktop EXE" }
if (!(Test-Path "dist/INTEGRIX-Portable.exe")) { throw "Missing portable EXE" }
Write-Host "INTEGRIX Windows executables created in dist/"
