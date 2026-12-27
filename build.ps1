param(
    [string]$OutFile = '',
    [string]$EmbedMarker = '',
    [string]$EmbedKey = ''
)

$ErrorActionPreference = 'Stop'
$dir = Split-Path -Parent $MyInvocation.MyCommand.Path
$csc = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe'

if (-not (Test-Path $csc)) {
    throw "C# compiler not found at $csc (.NET Framework 4.x required)."
}

if ([string]::IsNullOrWhiteSpace($OutFile)) {
    $OutFile = Join-Path $dir 'WStopDecryptor.exe'
}

$argsList = @(
    '/nologo',
    '/target:winexe',
    '/optimize+',
    '/platform:anycpu',
    '/codepage:65001',
    '/utf8output',
    "/out:$OutFile",
    '/reference:System.Windows.Forms.dll',
    '/reference:System.Drawing.dll'
)

if (-not [string]::IsNullOrWhiteSpace($EmbedMarker) -and -not [string]::IsNullOrWhiteSpace($EmbedKey)) {
    if (-not (Test-Path $EmbedMarker)) { throw "EmbedMarker not found: $EmbedMarker" }
    if (-not (Test-Path $EmbedKey))    { throw "EmbedKey not found: $EmbedKey" }
    $argsList += "/resource:$EmbedMarker,marker_265.bin"
    $argsList += "/resource:$EmbedKey,keystream_default.bin"
    Write-Host "Embedding custom marker & keystream..."
}

$argsList += (Join-Path $dir 'WStopDecryptor.cs')

& $csc @argsList
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$fi = Get-Item $OutFile
Write-Host ("Built successfully: {0} ({1:N0} bytes)" -f $fi.FullName, $fi.Length)
