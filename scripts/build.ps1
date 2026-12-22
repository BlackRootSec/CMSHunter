# Build CMSHunter binaries for Linux and Windows.
$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $PSScriptRoot
$dist = Join-Path $root "dist"
$bin = "cmshunter"

Write-Host "==> Cleaning dist/"
if (Test-Path $dist) { Remove-Item -Recurse -Force $dist }
New-Item -ItemType Directory -Path $dist | Out-Null

Write-Host "==> Building Linux AMD64 ($dist/$bin)"
GOOS=linux GOARCH=amd64 go build -o "$dist/$bin" ./cmd/cmshunter/

Write-Host "==> Building Windows AMD64 ($dist/$bin.exe)"
$env:CGO_ENABLED = "0"
GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o "$dist/$bin.exe" ./cmd/cmshunter/

Write-Host "==> Done. Binaries:"
Get-ChildItem $dist | Format-Table Name, Length -AutoSize
