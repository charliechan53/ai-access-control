$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

$Ver = python -c "import plistlib; print(plistlib.loads(open('macos/Info.plist', 'rb').read())['CFBundleShortVersionString'])"
$ExeBase = "AI-Access-Monitor-$Ver-win-x64"

python windows/make_ico.py macos/AppIcon.png windows/AppIcon.ico

python -m PyInstaller --noconfirm --clean --onefile --windowed `
  --name $ExeBase `
  --icon "windows/AppIcon.ico" `
  --paths "." `
  --hidden-import "cc_trust" `
  --collect-all "webview" `
  windows/launcher.py

$OutExe = Join-Path $Root "dist\$ExeBase.exe"
if (-not (Test-Path $OutExe)) {
  throw "Expected executable not found: $OutExe"
}

$Hash = (Get-FileHash -Algorithm SHA256 $OutExe).Hash.ToLowerInvariant()
"$Hash  $ExeBase.exe" | Set-Content -Path (Join-Path $Root "dist\SHA256SUMS-win.txt") -Encoding ascii
Get-Item $OutExe | Select-Object Name, Length
