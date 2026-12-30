# Draws the app and tray icons from the creature in app\ui\scene.js.
# Output is committed; run only after a design change.
Add-Type -AssemblyName System.Drawing
$out = Join-Path $PSScriptRoot '..\app\icons'
$source = [IO.File]::ReadAllText((Join-Path $PSScriptRoot '..\app\ui\scene.js'))
$rows = [regex]::Match($source, '(?s)CREATURE = `\s*(.+?)`').Groups[1].Value -split '\r?\n'
$colors = New-Object 'System.Collections.Generic.Dictionary[char,System.Drawing.Color]'
foreach ($m in [regex]::Matches($source, "(?m)^\s+(\w): '(#\w{6})'")) {
    $colors[[char]$m.Groups[1].Value] = [System.Drawing.ColorTranslator]::FromHtml($m.Groups[2].Value)
}

function New-Art([bool]$awake) {
    $bmp = New-Object System.Drawing.Bitmap 16, 16
    for ($y = 0; $y -lt 16; $y++) {
        # Asleep: eyes closed, colours faded.
        $row = if ($awake) { $rows[$y] } else { $rows[$y].Replace('ek', 'bb') }
        for ($x = 0; $x -lt 16; $x++) {
            if (($x -in 0, 15) -and ($y -in 0, 15)) { continue }
            $c = $colors[$row[$x]]
            if (-not $awake) {
                $grey = 0.3 * $c.R + 0.59 * $c.G + 0.11 * $c.B
                $c = [System.Drawing.Color]::FromArgb([int](0.15 * $c.R + 0.75 * $grey), [int](0.15 * $c.G + 0.75 * $grey), [int](0.15 * $c.B + 0.75 * $grey))
            }
            $bmp.SetPixel($x, $y, $c)
        }
    }
    $bmp
}

function New-Icon([int]$size, [bool]$awake = $true) {
    $art = New-Art $awake
    # Whole multiples first, so that pixels stay square; then shrink if needed.
    $whole = [int][Math]::Ceiling($size / 16) * 16
    $large = New-Object System.Drawing.Bitmap $whole, $whole
    $g = [System.Drawing.Graphics]::FromImage($large)
    $g.InterpolationMode = 'NearestNeighbor'; $g.PixelOffsetMode = 'Half'
    $g.DrawImage($art, 0, 0, $whole, $whole); $g.Dispose()
    if ($whole -ne $size) {
        $small = New-Object System.Drawing.Bitmap $size, $size
        $g = [System.Drawing.Graphics]::FromImage($small)
        $g.InterpolationMode = 'HighQualityBilinear'; $g.PixelOffsetMode = 'Half'
        $g.DrawImage($large, 0, 0, $size, $size); $g.Dispose()
        $large = $small
    }
    $stream = New-Object System.IO.MemoryStream
    $large.Save($stream, [System.Drawing.Imaging.ImageFormat]::Png)
    , $stream.ToArray()
}

[IO.File]::WriteAllBytes("$out\tray-on.png", (New-Icon 32))
[IO.File]::WriteAllBytes("$out\tray-off.png", (New-Icon 32 $false))
[IO.File]::WriteAllBytes("$out\icon.png", (New-Icon 256))

$sizes = 16, 20, 24, 32, 40, 48, 64, 256
$images = foreach ($s in $sizes) { , (New-Icon $s) }
$ico = New-Object System.IO.MemoryStream
$w = New-Object System.IO.BinaryWriter $ico
$w.Write([uint16]0); $w.Write([uint16]1); $w.Write([uint16]$sizes.Count)
$offset = 6 + 16 * $sizes.Count
for ($i = 0; $i -lt $sizes.Count; $i++) {
    $side = [byte]($sizes[$i] % 256)
    $w.Write($side); $w.Write($side); $w.Write([uint16]0); $w.Write([uint16]1); $w.Write([uint16]32)
    $w.Write([uint32]$images[$i].Length); $w.Write([uint32]$offset)
    $offset += $images[$i].Length
}
foreach ($image in $images) { $w.Write([byte[]]$image) }
[IO.File]::WriteAllBytes("$out\icon.ico", $ico.ToArray())
