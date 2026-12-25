$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$docs = Join-Path $root 'docs'
$utf8 = [Text.UTF8Encoding]::new($false, $true)
$html = [IO.File]::ReadAllText((Join-Path $docs 'guide.html'), $utf8)
# Keep the shipped guide portable even when it is copied out of the installation.
$html = [regex]::Replace($html, 'src="(images/guide-[a-z0-9-]+\.png)"', {
    param($match)
    $bytes = [IO.File]::ReadAllBytes((Join-Path $docs $match.Groups[1].Value))
    'src="data:image/png;base64,' + [Convert]::ToBase64String($bytes) + '"'
})
if ($html -notmatch 'src="data:image/png;' -or $html -match 'src="(?!data:)') {
    throw 'The offline guide must include pictures and embed every image.'
}
$output = Join-Path $root 'target/release/docs'
[IO.Directory]::CreateDirectory($output) | Out-Null
[IO.File]::WriteAllText((Join-Path $output 'guide.html'), $html, $utf8)
