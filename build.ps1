# Builds the installer, a single file that contains the service and the driver.
#   .\build.ps1                    build only (output: dist\sift-<version>-setup.exe)
#   .\build.ps1 -Release <folder>  build and copy to the folder
param([string]$Release)

$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

# Official release: https://github.com/basil00/WinDivert/releases/tag/v2.2.2
$driver = 'third_party\WinDivert-2.2.2-A\x64'
foreach ($name in 'WinDivert.dll', 'WinDivert64.sys') {
    if (-not (Test-Path "$driver\$name")) { throw "$driver\$name is missing; see README.md." }
}
$signature = Get-AuthenticodeSignature "$driver\WinDivert64.sys"
if ($signature.Status -ne 'Valid') { throw "WinDivert64.sys signature: $($signature.Status)" }

function Invoke-Cargo {
    cargo @args
    if ($LASTEXITCODE -ne 0) { throw "cargo $args failed" }
}

# Without the remaps the program would contain folder names of this computer.
$cargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { "$env:USERPROFILE\.cargo" }
$rustupHome = if ($env:RUSTUP_HOME) { $env:RUSTUP_HOME } else { "$env:USERPROFILE\.rustup" }
$env:CARGO_ENCODED_RUSTFLAGS = @(
    '-Ctarget-feature=+crt-static'
    "--remap-path-prefix=$cargoHome=cargo"
    "--remap-path-prefix=$rustupHome=rustup"
    "--remap-path-prefix=$PSScriptRoot=sift"
) -join [char]0x1f
Invoke-Cargo test --quiet
Invoke-Cargo build --release -p sift-service
New-Item -ItemType Directory -Force 'dist\payload' | Out-Null
Copy-Item 'target\release\sift-service.exe', "$driver\WinDivert.dll", "$driver\WinDivert64.sys", 'THIRD-PARTY-NOTICES.md' 'dist\payload' -Force
Copy-Item 'third_party\WinDivert-2.2.2-A\LICENSE' 'dist\payload\WinDivert-LICENSE.txt' -Force
Invoke-Cargo build --release -p sift

# 27.1.0 is called 27.1.
$version = ((Select-String '^version = "(.+)"' Cargo.toml).Matches[0].Groups[1].Value) -replace '\.0$', ''
$setup = "dist\sift-$version-setup.exe"
Copy-Item 'target\release\Sift.exe' $setup -Force
if ($Release) {
    New-Item -ItemType Directory -Force $Release | Out-Null
    Copy-Item $setup $Release -Force
}
Get-Item $setup | Select-Object Name, Length, LastWriteTime
