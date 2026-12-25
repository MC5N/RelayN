param([string]$VcRuntime, [string]$Name = 'RelayN')
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$dist = Join-Path $root 'dist'
if ($Name -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]*$' -or $Name -in @('.', '..')) {
    throw 'Name must be a simple directory and archive name.'
}
$stage = Join-Path $dist $Name
$archive = Join-Path $dist "$Name-windows-x64.zip"
$expectedStage = [IO.Path]::GetFullPath($stage)
$expectedArchive = [IO.Path]::GetFullPath($archive)
$expectedDistPrefix = [IO.Path]::GetFullPath($dist).TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
if (-not $expectedStage.StartsWith($expectedDistPrefix, [StringComparison]::OrdinalIgnoreCase) -or
    -not $expectedArchive.StartsWith($expectedDistPrefix, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Refusing to stage release outside the dist directory.'
}

# SHA-256 of the unmodified amd64 DLL in https://www.wintun.net/builds/wintun-0.14.1.zip.
$wintun = Join-Path $root 'target/release/wintun.dll'
$expectedWintunHash = 'E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE'
if (-not (Test-Path -LiteralPath $wintun -PathType Leaf) -or (Get-FileHash -LiteralPath $wintun -Algorithm SHA256).Hash -ne $expectedWintunHash) {
    throw 'Place the official Wintun 0.14.1 amd64 DLL at target/release/wintun.dll before packaging.'
}

if (-not $VcRuntime) {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio/Installer/vswhere.exe'
    $vs = & $vswhere -latest -products '*' -property installationPath
    $VcRuntime = Get-ChildItem -Path (Join-Path $vs 'VC/Redist/MSVC/*/x64/Microsoft.VC*.CRT/vcruntime140.dll') |
        Sort-Object { $_.VersionInfo.FileVersionRaw } -Descending | Select-Object -First 1 -ExpandProperty FullName
}
if (-not $VcRuntime -or (Get-AuthenticodeSignature -LiteralPath $VcRuntime).Status -ne 'Valid') {
    throw 'Supply the signed x64 vcruntime140.dll from the Visual C++ redistributable directory using -VcRuntime.'
}

& (Join-Path $PSScriptRoot 'build-guide.ps1')
$artifacts = @(
    @{ Source = (Join-Path $root 'target/release/docs/guide.html'); Destination = (Join-Path $stage 'docs/guide.html') },
    @{ Source = $VcRuntime; Destination = (Join-Path $stage 'vcruntime140.dll') },
    @{ Source = (Join-Path $root 'target/release/relay.exe'); Destination = (Join-Path $stage 'relay.exe') },
    @{ Source = (Join-Path $root 'target/release/relay-service.exe'); Destination = (Join-Path $stage 'relay-service.exe') },
    @{ Source = (Join-Path $root 'target/release/relay-tunnel.exe'); Destination = (Join-Path $stage 'relay-tunnel.exe') },
    @{ Source = $wintun; Destination = (Join-Path $stage 'wintun.dll') },
    @{ Source = (Join-Path $root 'README.md'); Destination = (Join-Path $stage 'README.md') },
    @{ Source = (Join-Path $root 'examples/profile.example.json'); Destination = (Join-Path $stage 'examples/profile.example.json') },
    @{ Source = (Join-Path $root 'licenses/tun2proxy-MIT.txt'); Destination = (Join-Path $stage 'licenses/tun2proxy-MIT.txt') },
    @{ Source = (Join-Path $root 'licenses/lucide-ISC.txt'); Destination = (Join-Path $stage 'licenses/lucide-ISC.txt') },
    @{ Source = (Join-Path $root 'licenses/Wintun-LICENSE.txt'); Destination = (Join-Path $stage 'licenses/Wintun-LICENSE.txt') },
    @{ Source = (Join-Path $root 'docs/TESTING-TRAFFIC.md'); Destination = (Join-Path $stage 'TESTING-TRAFFIC.md') }
)

foreach ($artifact in $artifacts) {
    if (-not (Test-Path -LiteralPath $artifact.Source -PathType Leaf)) {
        throw "Required release artifact is missing: $($artifact.Source). Run cargo build --release --bins first."
    }
}

New-Item -ItemType Directory -Force -Path $dist | Out-Null
if (Test-Path -LiteralPath $stage) {
    $existing = Get-Item -LiteralPath $stage
    if ([IO.Path]::GetFullPath($existing.FullName) -ne $expectedStage -or ($existing.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Refusing to clean unexpected staging directory: $($existing.FullName)"
    }
    Remove-Item -LiteralPath $existing.FullName -Recurse -Force
}
New-Item -ItemType Directory -Force -Path (Join-Path $stage 'examples') | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $stage 'docs') | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $stage 'licenses') | Out-Null
foreach ($artifact in $artifacts) {
    Copy-Item -LiteralPath $artifact.Source -Destination $artifact.Destination -Force
}

if (Test-Path -LiteralPath $archive) {
    $existingArchive = Get-Item -LiteralPath $archive
    if ([IO.Path]::GetFullPath($existingArchive.FullName) -ne $expectedArchive -or ($existingArchive.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Refusing to replace unexpected archive path: $($existingArchive.FullName)"
    }
    Remove-Item -LiteralPath $existingArchive.FullName -Force
}
Compress-Archive -LiteralPath $stage -DestinationPath $archive -CompressionLevel Optimal

Get-Item -LiteralPath $archive | Select-Object FullName, Length, LastWriteTime
Get-FileHash -LiteralPath $archive -Algorithm SHA256
