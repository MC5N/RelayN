param(
    [string]$VcRuntime,
    [string]$MakeNSIS = "${env:ProgramFiles(x86)}\NSIS\makensis.exe"
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Push-Location -LiteralPath $root
try {
    if (-not (Test-Path -LiteralPath $MakeNSIS)) {
        $MakeNSIS = (Get-Command makensis.exe -ErrorAction Stop).Source
    }
    if (-not $VcRuntime) {
        $VcRuntime = Get-ChildItem -Path "${env:ProgramFiles(x86)}\Microsoft Visual Studio\*\*\VC\Redist\MSVC\*\x64\Microsoft.VC*.CRT\vcruntime140.dll","$env:ProgramFiles\Microsoft Visual Studio\*\*\VC\Redist\MSVC\*\x64\Microsoft.VC*.CRT\vcruntime140.dll" -ErrorAction SilentlyContinue |
            Sort-Object { $_.VersionInfo.FileVersionRaw } -Descending | Select-Object -First 1 -ExpandProperty FullName
    }
    if (-not $VcRuntime -or (Get-AuthenticodeSignature -LiteralPath $VcRuntime).Status -ne 'Valid') {
        throw 'Supply the signed x64 Visual C++ vcruntime140.dll with -VcRuntime.'
    }
    $VcRuntime = (Resolve-Path -LiteralPath $VcRuntime).Path
    if ((Get-FileHash -LiteralPath 'target/release/wintun.dll').Hash -ne 'E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE') {
        throw 'Expected Wintun 0.14.1 amd64 at target/release/wintun.dll.'
    }
    $meta = cargo metadata --no-deps --locked --format-version 1 | ConvertFrom-Json
    $package = $meta.packages | Where-Object name -eq 'relay'
    $version = $package.version
    $developer = $package.authors[0]
    if (-not $developer) { throw 'Missing developer in Cargo.toml.' }
    if ($version -notmatch '^\d+\.\d+\.\d+$') { throw 'Expected a three-part Cargo version.' }
    cargo build --locked --release --bins
    if ($LASTEXITCODE) { throw 'Cargo build failed.' }
    foreach ($bin in @('target/release/relay.exe','target/release/relay-service.exe','target/release/relay-tunnel.exe',$VcRuntime)) {
        $reader = [IO.BinaryReader]::new([IO.File]::OpenRead((Resolve-Path -LiteralPath $bin).Path))
        try {
            $reader.BaseStream.Position = 0x3c
            $reader.BaseStream.Position = $reader.ReadInt32() + 4
            if ($reader.ReadUInt16() -ne 0x8664) { throw "Expected an x64 binary at $bin" }
        } finally { $reader.Dispose() }
    }
    New-Item -ItemType Directory -Force -Path dist | Out-Null
    & (Join-Path $PSScriptRoot 'build-guide.ps1')
    & $MakeNSIS /V3 /INPUTCHARSET UTF8 "/DVERSION=$version" "/DDEVELOPER=$developer" "/DVCRUNTIME=$VcRuntime" 'scripts\installer\RelayN.nsi'
    if ($LASTEXITCODE) { throw 'Installer compilation failed.' }
    $output = Join-Path $root "dist\RelayN-$version-Setup-x64.exe"
    $digest = (Get-FileHash -LiteralPath $output -Algorithm SHA256).Hash
    [IO.File]::WriteAllText("$output.sha256", "$digest  $([IO.Path]::GetFileName($output))" + [Environment]::NewLine, [Text.UTF8Encoding]::new($false))
    Get-Item -LiteralPath $output | Select-Object FullName, Length
} finally { Pop-Location }
