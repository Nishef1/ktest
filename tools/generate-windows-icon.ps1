param(
    [string]$IconPath = (Join-Path $PSScriptRoot '..\assets\ktest.ico'),
    [string]$ResourcePath = (Join-Path $PSScriptRoot '..\cmd\ktest\ktest-icon_windows_amd64.syso')
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing

function New-IconBitmap([int]$size) {
    $bitmap = [Drawing.Bitmap]::new($size, $size, [Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $graphics = [Drawing.Graphics]::FromImage($bitmap)
    try {
        $graphics.SmoothingMode = [Drawing.Drawing2D.SmoothingMode]::AntiAlias
        $graphics.CompositingQuality = [Drawing.Drawing2D.CompositingQuality]::HighQuality
        $graphics.InterpolationMode = [Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
        $graphics.PixelOffsetMode = [Drawing.Drawing2D.PixelOffsetMode]::HighQuality

        $margin = $size * 0.035
        $radius = $size * 0.22
        $tile = [Drawing.RectangleF]::new($margin, $margin, $size - 2 * $margin, $size - 2 * $margin)
        $tilePath = [Drawing.Drawing2D.GraphicsPath]::new()
        try {
            $d = $radius * 2
            $tilePath.AddArc($tile.Left, $tile.Top, $d, $d, 180, 90)
            $tilePath.AddArc($tile.Right - $d, $tile.Top, $d, $d, 270, 90)
            $tilePath.AddArc($tile.Right - $d, $tile.Bottom - $d, $d, $d, 0, 90)
            $tilePath.AddArc($tile.Left, $tile.Bottom - $d, $d, $d, 90, 90)
            $tilePath.CloseFigure()
            $background = [Drawing.Drawing2D.LinearGradientBrush]::new(
                [Drawing.PointF]::new(0, 0), [Drawing.PointF]::new($size, $size),
                [Drawing.Color]::FromArgb(255, 14, 34, 48),
                [Drawing.Color]::FromArgb(255, 5, 8, 12))
            try { $graphics.FillPath($background, $tilePath) } finally { $background.Dispose() }
        } finally { $tilePath.Dispose() }

        $unit = $size / 72.0
        $weight = $unit * $(if ($size -le 48) { 10.0 } else { 9.0 })
        $wallEnd = if ($size -le 48) { 5.0 } else { 7.0 }
        function ConvertTo-IconPoint([double]$x, [double]$y) {
            [Drawing.PointF]::new(($x - 18) * $unit, ($y - 18) * $unit)
        }
        $stem = [Drawing.Pen]::new([Drawing.Color]::FromArgb(255, 244, 250, 252), $weight)
        $accent = [Drawing.Drawing2D.LinearGradientBrush]::new(
            (ConvertTo-IconPoint 29 30), (ConvertTo-IconPoint 78 78),
            [Drawing.Color]::FromArgb(255, 94, 242, 196),
            [Drawing.Color]::FromArgb(255, 63, 194, 245))
        $arm = [Drawing.Pen]::new($accent, $weight)
        try {
            foreach ($pen in @($stem, $arm)) {
                $pen.StartCap = [Drawing.Drawing2D.LineCap]::Round
                $pen.EndCap = [Drawing.Drawing2D.LineCap]::Round
                $pen.LineJoin = [Drawing.Drawing2D.LineJoin]::Round
            }
            $graphics.DrawLine($stem, (ConvertTo-IconPoint 42 35), (ConvertTo-IconPoint 42 (35 + $wallEnd)))
            $graphics.DrawLine($stem, (ConvertTo-IconPoint 42 (73 - $wallEnd)), (ConvertTo-IconPoint 42 73))
            $graphics.DrawLine($arm, (ConvertTo-IconPoint 34 54), (ConvertTo-IconPoint 54 54))
            $graphics.DrawLines($arm, [Drawing.PointF[]]@(
                (ConvertTo-IconPoint 73 35), (ConvertTo-IconPoint 54 54), (ConvertTo-IconPoint 73 73)))
        } finally {
            $arm.Dispose()
            $accent.Dispose()
            $stem.Dispose()
        }
    } finally { $graphics.Dispose() }
    return $bitmap
}

function Get-PngBytes([Drawing.Bitmap]$bitmap) {
    $stream = [IO.MemoryStream]::new()
    try {
        $bitmap.Save($stream, [Drawing.Imaging.ImageFormat]::Png)
        return ,$stream.ToArray()
    } finally { $stream.Dispose() }
}

$sizes = @(256, 128, 64, 48, 32, 16)
$images = @()
foreach ($size in $sizes) {
    $bitmap = New-IconBitmap $size
    try { $images += [pscustomobject]@{ Size = $size; Bytes = (Get-PngBytes $bitmap) } }
    finally { $bitmap.Dispose() }
}

$iconStream = [IO.MemoryStream]::new()
$writer = [IO.BinaryWriter]::new($iconStream)
try {
    $writer.Write([UInt16]0)
    $writer.Write([UInt16]1)
    $writer.Write([UInt16]$images.Count)
    $offset = 6 + (16 * $images.Count)
    foreach ($image in $images) {
        $dimension = if ($image.Size -eq 256) { 0 } else { $image.Size }
        $writer.Write([Byte]$dimension)
        $writer.Write([Byte]$dimension)
        $writer.Write([Byte]0)
        $writer.Write([Byte]0)
        $writer.Write([UInt16]1)
        $writer.Write([UInt16]32)
        $writer.Write([UInt32]$image.Bytes.Length)
        $writer.Write([UInt32]$offset)
        $offset += $image.Bytes.Length
    }
    foreach ($image in $images) { $writer.Write($image.Bytes) }
    $writer.Flush()
    $iconDirectory = Split-Path -Parent $IconPath
    New-Item -ItemType Directory -Force -Path $iconDirectory | Out-Null
    [IO.File]::WriteAllBytes($IconPath, $iconStream.ToArray())
} finally {
    $writer.Dispose()
    $iconStream.Dispose()
}

$resourceDirectory = Split-Path -Parent $ResourcePath
New-Item -ItemType Directory -Force -Path $resourceDirectory | Out-Null
$rcPath = Join-Path $resourceDirectory 'ktest-icon.rc'
$iconForRc = (Resolve-Path $IconPath).Path -replace '\\', '/'
Set-Content -LiteralPath $rcPath -Value "1 ICON DISCARDABLE `"$iconForRc`"" -Encoding ascii
& windres --target=pe-x86-64 -i $rcPath -o $ResourcePath
if ($LASTEXITCODE -ne 0) { throw "windres failed with exit code $LASTEXITCODE" }
Remove-Item -LiteralPath $rcPath -Force

Write-Output "Generated $IconPath and $ResourcePath"
