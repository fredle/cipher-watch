# Draws this app's icon and writes, next to this script:
#   app.ico            the app icon: rounded tile, multi-size PNG-in-ICO
#   store-logo.png     the Store's 1:1 logo, 1080 px, full-bleed square
#   icon-preview.png   the tile at 256 px, to look at
#   icon-preview-32.png  the tile at 32 px, to check it still reads when small
#   icon-64.rgba       the window icon, read by src/app.rs at compile time
#
#   pwsh -NoProfile -File assets/make-icon.ps1
#
# The build stage owns the two colours and Draw-Mark below. Everything under
# "Factory plumbing" stays as it is.

Add-Type -AssemblyName System.Drawing

# The tile's gradient, top-left to bottom-right: the app's accent, lighter to
# deeper. Keep them close in hue; the mark on top is white.
$TileTop    = [System.Drawing.Color]::FromArgb(255, 86, 70, 188)
$TileBottom = [System.Drawing.Color]::FromArgb(255, 70, 56, 166)

function New-RoundRect([single]$x, [single]$y, [single]$w, [single]$h, [single]$r) {
    $p = [System.Drawing.Drawing2D.GraphicsPath]::new()
    $d = [math]::Min($r * 2, [math]::Min($w, $h))
    $p.AddArc($x, $y, $d, $d, 180, 90)
    $p.AddArc($x + $w - $d, $y, $d, $d, 270, 90)
    $p.AddArc($x + $w - $d, $y + $h - $d, $d, $d, 0, 90)
    $p.AddArc($x, $y + $h - $d, $d, $d, 90, 90)
    $p.CloseFigure()
    $p
}

# Draws the mark: one simple white shape that says what the app does, made of
# a few thick filled forms so it survives at 16 px. No letters, no initials,
# no thin lines, no more than three elements.
#   $g      the Graphics to draw on (anti-aliased)
#   $left, $top, $size   the square the mark must stay inside
# Replace the placeholder below (a plain ring) with the app's own mark.
function Draw-Mark($g, [single]$left, [single]$top, [single]$size) {
    # An eye (watching) whose iris is the app's three verdicts: quantum safe,
    # fine today, exposed. White eye, verdict colours, a deep-accent pupil.
    $C = [System.Drawing.Color]
    $white = [System.Drawing.SolidBrush]::new($C::White)
    $green = [System.Drawing.SolidBrush]::new($C::FromArgb(255, 62, 207, 142))
    $blue  = [System.Drawing.SolidBrush]::new($C::FromArgb(255, 86, 170, 230))
    $red   = [System.Drawing.SolidBrush]::new($C::FromArgb(255, 244, 92, 80))
    $deep  = [System.Drawing.SolidBrush]::new($C::FromArgb(255, 40, 30, 110))
    $cx = $left + $size / 2; $cy = $top + $size / 2
    $w = $size * 1.04; $l = $cx - $w / 2; $h = $size * 0.66
    $eye = [System.Drawing.Drawing2D.GraphicsPath]::new()
    $eye.AddBezier($l, $cy, $l + $w * 0.25, $cy - $h * 0.66, $l + $w * 0.75, $cy - $h * 0.66, $l + $w, $cy)
    $eye.AddBezier($l + $w, $cy, $l + $w * 0.75, $cy + $h * 0.66, $l + $w * 0.25, $cy + $h * 0.66, $l, $cy)
    $g.FillPath($white, $eye)
    $r = $size * 0.27; $x = $cx - $r; $y = $cy - $r; $d = 2 * $r
    $gap = 5
    $g.FillPie($green, $x, $y, $d, $d, -90 + $gap / 2, 160 - $gap)
    $g.FillPie($blue,  $x, $y, $d, $d, 70 + $gap / 2, 140 - $gap)
    $g.FillPie($red,   $x, $y, $d, $d, 210 + $gap / 2, 60 - $gap)
    $pr = $r * 0.52
    $g.FillEllipse($deep, $cx - $pr, $cy - $pr, 2 * $pr, 2 * $pr)
    foreach ($b in $white, $green, $blue, $red, $deep) { $b.Dispose() }
    $eye.Dispose()
}

# ------------------------------------------------------- Factory plumbing

function New-IconBitmap([int]$size, [bool]$rounded) {
    $bmp = [System.Drawing.Bitmap]::new($size, $size, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = 'AntiAlias'
    $g.PixelOffsetMode = 'HighQuality'
    $g.Clear([System.Drawing.Color]::Transparent)
    $s = [single]$size
    $brush = [System.Drawing.Drawing2D.LinearGradientBrush]::new(
        [System.Drawing.PointF]::new(0, 0), [System.Drawing.PointF]::new($s, $s), $TileTop, $TileBottom)
    if ($rounded) { $g.FillPath($brush, (New-RoundRect 0 0 $s $s ($s * 0.22))) }
    else { $g.FillRectangle($brush, 0, 0, $s, $s) }
    # The mark sits in the middle 60% of the tile, or 50% of the full-bleed
    # logo, which the Store crops and overlays more tightly.
    $span = if ($rounded) { 0.60 } else { 0.50 }
    $markSize = $s * $span
    $origin = ($s - $markSize) / 2
    Draw-Mark $g ([single]$origin) ([single]$origin) ([single]$markSize)
    $g.Dispose()
    $bmp
}

function Get-Scaled([int]$size) {
    # Draw large and scale down so small sizes stay smooth.
    $big = New-IconBitmap ([math]::Max($size * 4, 256)) $true
    $small = [System.Drawing.Bitmap]::new($size, $size, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($small)
    $g.InterpolationMode = 'HighQualityBicubic'
    $g.PixelOffsetMode = 'HighQuality'
    $g.DrawImage($big, 0, 0, $size, $size)
    $g.Dispose(); $big.Dispose()
    $small
}

function Get-PngBytes($bmp) {
    $ms = [IO.MemoryStream]::new()
    $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
    , $ms.ToArray()
}

$out = $PSScriptRoot
$png = [System.Drawing.Imaging.ImageFormat]::Png

$logo = New-IconBitmap 1080 $false
$logo.Save((Join-Path $out 'store-logo.png'), $png); $logo.Dispose()
foreach ($preview in @(@(256, 'icon-preview.png'), @(32, 'icon-preview-32.png'))) {
    $bmp = Get-Scaled $preview[0]
    $bmp.Save((Join-Path $out $preview[1]), $png); $bmp.Dispose()
}

# The window's own icon (title bar and taskbar), compiled into the exe as raw
# RGBA: 64 x 64, four bytes a pixel.
$win = Get-Scaled 64
$rgba = [byte[]]::new(64 * 64 * 4)
for ($y = 0; $y -lt 64; $y++) {
    for ($x = 0; $x -lt 64; $x++) {
        $c = $win.GetPixel($x, $y); $i = ($y * 64 + $x) * 4
        $rgba[$i] = $c.R; $rgba[$i + 1] = $c.G; $rgba[$i + 2] = $c.B; $rgba[$i + 3] = $c.A
    }
}
$win.Dispose()
[IO.File]::WriteAllBytes((Join-Path $out 'icon-64.rgba'), $rgba)

$sizes = 16, 20, 24, 32, 40, 48, 64, 128, 256
$images = foreach ($size in $sizes) {
    $bmp = Get-Scaled $size
    $bytes = Get-PngBytes $bmp
    $bmp.Dispose()
    , $bytes
}
$stream = [IO.MemoryStream]::new()
$w = [IO.BinaryWriter]::new($stream)
$w.Write([uint16]0); $w.Write([uint16]1); $w.Write([uint16]$sizes.Count)
$offset = 6 + 16 * $sizes.Count
for ($i = 0; $i -lt $sizes.Count; $i++) {
    $dim = if ($sizes[$i] -ge 256) { 0 } else { $sizes[$i] }
    $w.Write([byte]$dim); $w.Write([byte]$dim); $w.Write([byte]0); $w.Write([byte]0)
    $w.Write([uint16]1); $w.Write([uint16]32)
    $w.Write([uint32]$images[$i].Length); $w.Write([uint32]$offset)
    $offset += $images[$i].Length
}
foreach ($bytes in $images) { $w.Write($bytes) }
$w.Flush()
[IO.File]::WriteAllBytes((Join-Path $out 'app.ico'), $stream.ToArray())
Write-Host "Wrote app.ico, store-logo.png, icon-preview.png and icon-preview-32.png to $out"
