Add-Type -AssemblyName System.Drawing

$size = 1024
$bmp = New-Object System.Drawing.Bitmap($size, $size, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
$g.TextRenderingHint = [System.Drawing.Text.TextRenderingHint]::AntiAliasGridFit

# --- Щит ---
$w = $size
# Вершина щита и изгибы (координаты в долях от 1024)
$path = New-Object System.Drawing.Drawing2D.GraphicsPath
$path.AddBezier(512, 96, 640, 150, 760, 190, 880, 210)   # правый верх
$path.AddLine(880, 210, 880, 520)                          # правая сторона
$path.AddBezier(880, 520, 880, 720, 720, 850, 512, 940)  # правый низ к кончику
$path.AddBezier(512, 940, 304, 850, 144, 720, 144, 520)  # левый низ
$path.AddLine(144, 520, 144, 210)                          # левая сторона
$path.AddBezier(144, 210, 264, 190, 384, 150, 512, 96)   # левый верх
$path.CloseFigure()

$rect = New-Object System.Drawing.Rectangle(144, 96, 736, 844)
$brush = New-Object System.Drawing.Drawing2D.LinearGradientBrush(
    $rect,
    [System.Drawing.Color]::FromArgb(255, 26, 35, 126),   # индиго
    [System.Drawing.Color]::FromArgb(255, 0, 137, 123),   # бирюзовый
    [System.Drawing.Drawing2D.LinearGradientMode]::ForwardDiagonal)
$g.FillPath($brush, $path)

# Тонкая светлая обводка
$pen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(90, 255, 255, 255), 10)
$g.DrawPath($pen, $path)
$pen.Dispose()

# --- Рекламное облако (bubblespeech) ---
$bx = 300; $by = 380; $bw = 424; $bh = 260; $r = 56
$bubble = New-Object System.Drawing.Drawing2D.GraphicsPath
$bubble.AddArc($bx, $by, $r*2, $r*2, 180, 90)
$bubble.AddArc($bx+$bw-$r*2, $by, $r*2, $r*2, 270, 90)
$bubble.AddArc($bx+$bw-$r*2, $by+$bh-$r*2, $r*2, $r*2, 0, 90)
# хвостик снизу-слева
$tailX = $bx + 90
$bubble.AddLine($bx+$bw-$r, $by+$bh, $tailX+60, $by+$bh)
$bubble.AddLine($tailX+60, $by+$bh, $tailX+10, $by+$bh+84)
$bubble.AddLine($tailX+10, $by+$bh+84, $tailX, $by+$bh)
$bubble.AddArc($bx, $by+$bh-$r*2, $r*2, $r*2, 90, 90)
$bubble.CloseFigure()

$white = [System.Drawing.Brushes]::White
$g.FillPath($white, $bubble)

# --- Текст AD внутри облака ---
$font = New-Object System.Drawing.Font("Segoe UI Black", 150, [System.Drawing.FontStyle]::Bold, [System.Drawing.GraphicsUnit]::Pixel)
$fmt = New-Object System.Drawing.StringFormat
$fmt.Alignment = [System.Drawing.StringAlignment]::Center
$fmt.LineAlignment = [System.Drawing.StringAlignment]::Center
$adBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(255, 26, 35, 126))
$ty = [single]($by + 10)
$th = [single]($bh - 20)
$textRect = New-Object System.Drawing.RectangleF([single]$bx, $ty, [single]$bw, $th)
$g.DrawString("AD", $font, $adBrush, $textRect, $fmt)
$font.Dispose(); $fmt.Dispose(); $adBrush.Dispose()

# --- Красный перечёркивающий штрих ---
$slashPen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(255, 229, 57, 53), 44)
$slashPen.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
$slashPen.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
$g.DrawLine($slashPen, 260, 340, 780, 800)
$slashPen.Dispose()

# --- small "DNS" подпись под щитом ---
$font2 = New-Object System.Drawing.Font("Segoe UI Semibold", 92, [System.Drawing.FontStyle]::Bold, [System.Drawing.GraphicsUnit]::Pixel)
$fmt2 = New-Object System.Drawing.StringFormat
$fmt2.Alignment = [System.Drawing.StringAlignment]::Center
$g.DrawString("DNS", $font2, [System.Drawing.Brushes]::White, (New-Object System.Drawing.RectangleF(112, 940, 800, 120)), $fmt2)
$font2.Dispose(); $fmt2.Dispose()

$g.Dispose()
$out = "C:\Work\DnsShield\assets\logo.png"
New-Item -ItemType Directory -Force (Split-Path $out) | Out-Null
$bmp.Save($out, [System.Drawing.Imaging.ImageFormat]::Png)
$bmp.Dispose()
Write-Host "Saved $out"