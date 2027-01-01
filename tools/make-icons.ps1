Add-Type -AssemblyName System.Drawing

$navy   = [System.Drawing.Color]::FromArgb(255, 26, 35, 126)
$red    = [System.Drawing.Color]::FromArgb(255, 229, 57, 53)
$white  = [System.Drawing.Color]::White
$bgCol  = [System.Drawing.Color]::FromArgb(255, 63, 81, 181)

function Make-Icon([int]$size, [bool]$transparent, [double]$scale) {
    $bmp = New-Object System.Drawing.Bitmap $size, $size
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.TextRenderingHint = [System.Drawing.Text.TextRenderingHint]::AntiAliasGridFit

    $k = $size * $scale / 108.0
    $cx = $size / 2.0
    $cy = $size / 2.0
    $ox = $cx - 54 * $k
    $oy = $cy - 51 * $k

    if (-not $transparent) {
        $bg = New-Object System.Drawing.SolidBrush $bgCol
        $g.FillRectangle($bg, 0, 0, $size, $size)
    }

    # Shield.
    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    $path.AddLine(($ox + 54 * $k), ($oy + 26 * $k), ($ox + 74 * $k), ($oy + 33.5 * $k))
    $path.AddLine(($ox + 74 * $k), ($oy + 33.5 * $k), ($ox + 74 * $k), ($oy + 49 * $k))
    $path.AddBezier(
        ($ox + 74 * $k), ($oy + 49 * $k),
        ($ox + 74 * $k), ($oy + 62.5 * $k),
        ($ox + 65.5 * $k), ($oy + 72.8 * $k),
        ($ox + 54 * $k), ($oy + 76 * $k)
    )
    $path.AddBezier(
        ($ox + 54 * $k), ($oy + 76 * $k),
        ($ox + 42.5 * $k), ($oy + 72.8 * $k),
        ($ox + 34 * $k), ($oy + 62.5 * $k),
        ($ox + 34 * $k), ($oy + 49 * $k)
    )
    $path.AddLine(($ox + 34 * $k), ($oy + 49 * $k), ($ox + 34 * $k), ($oy + 33.5 * $k))
    $path.CloseFigure()
    $shield = New-Object System.Drawing.SolidBrush $white
    $g.FillPath($shield, $path)

    # Text ADS: measure with a base font, then scale to fit the shield width.
    $targetWidth = 38.0 * $k   # текст почти во всю ширину щита (40 юнитов)
    $fmt = New-Object System.Drawing.StringFormat
    $fmt.Alignment = [System.Drawing.StringAlignment]::Center
    $fmt.LineAlignment = [System.Drawing.StringAlignment]::Center

    $baseFont = New-Object System.Drawing.Font 'Arial Black', 100, ([System.Drawing.FontStyle]::Bold), ([System.Drawing.GraphicsUnit]::Pixel)
    $measured = $g.MeasureString('ADS', $baseFont)
    $fontSize = [single](100 * $targetWidth / $measured.Width)
    $font = New-Object System.Drawing.Font 'Arial Black', $fontSize, ([System.Drawing.FontStyle]::Bold), ([System.Drawing.GraphicsUnit]::Pixel)

    $textBrush = New-Object System.Drawing.SolidBrush $navy
    # Буквы выше: растягиваем по вертикали вокруг оптического центра щита.
    $stretch = 1.35
    $ty = $oy + 47.0 * $k
    $m = New-Object System.Drawing.Drawing2D.Matrix
    $m.Translate(0.0, $ty)
    $m.Scale(1.0, [single]$stretch)
    $m.Translate(0.0, -$ty)
    $g.Transform = $m
    $rect = New-Object System.Drawing.RectangleF 0, ($ty - $fontSize / 2), $size, ($fontSize * 1.6)
    $g.DrawString('ADS', $font, $textBrush, $rect, $fmt)
    $g.ResetTransform()
    $font.Dispose()
    $baseFont.Dispose()

    # Strike-through across the letters.
    $pen = New-Object System.Drawing.Pen $red, ([single](4.5 * $k))
    $pen.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
    $pen.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
    $g.DrawLine($pen, ($ox + 37 * $k), ($oy + 58 * $k), ($ox + 71 * $k), ($oy + 42 * $k))

    $g.Dispose()
    return $bmp
}

$res = 'C:\Work\DnsShield\app\src\main\res'
New-Item -ItemType Directory -Force -Path "$res\drawable-nodpi" | Out-Null

# Adaptive foreground: transparent 432x432.
$fg = Make-Icon 432 $true 1.0
$fg.Save("$res\drawable-nodpi\ic_launcher_foreground.png", [System.Drawing.Imaging.ImageFormat]::Png)
$fg.Dispose()

# Legacy icons per density.
$sizes = @{ 'mdpi' = 48; 'hdpi' = 72; 'xhdpi' = 96; 'xxhdpi' = 144; 'xxxhdpi' = 192 }
foreach ($entry in $sizes.GetEnumerator()) {
    $dir = "$res\mipmap-$($entry.Key)"
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $bmp = Make-Icon $entry.Value $false 1.35
    $bmp.Save("$dir\ic_launcher.png", [System.Drawing.Imaging.ImageFormat]::Png)
    $bmp.Save("$dir\ic_launcher_round.png", [System.Drawing.Imaging.ImageFormat]::Png)
    $bmp.Dispose()
    Write-Host "$($entry.Key): $($entry.Value)px"
}

Write-Host 'done'