# Сборка WhiteDawn Vault в один файл: ..\Release\WhiteDawn Vault.exe (чистая программа, без данных).
# Компилятор C# встроен в Windows (.NET Framework 4.8) — ставить ничего не нужно.
# Запуск: powershell -ExecutionPolicy Bypass -File build.ps1
$ErrorActionPreference = 'Stop'
$src = $PSScriptRoot
$release = Join-Path (Split-Path $src -Parent) 'Release'
New-Item -ItemType Directory -Force $release | Out-Null
$out = Join-Path $release 'WhiteDawn Vault.exe'
# Никогда не пишем поверх файла, внутри которого уже есть сейф: данные живут в самом .exe.
# Новая версия тогда кладётся рядом, а записи переносятся в неё через «Перенести из другого сейфа».
function Has-Vault($path) {
    if (-not (Test-Path -LiteralPath $path)) { return $false }
    $fs = [System.IO.File]::Open($path, 'Open', 'Read', 'ReadWrite')
    try {
        if ($fs.Length -lt 16) { return $false }
        $fs.Seek(-8, 'End') | Out-Null
        $tail = New-Object byte[] 8
        $fs.Read($tail, 0, 8) | Out-Null
        return [System.Text.Encoding]::ASCII.GetString($tail) -eq 'WDVAULT!'
    } finally { $fs.Dispose() }
}
if (Has-Vault $out) {
    $out = Join-Path $release 'WhiteDawn Vault-новая-версия.exe'
    Write-Host "В Release\WhiteDawn Vault.exe есть сейф — он не тронут. Новая версия: $out"
}
$ico = Join-Path $env:TEMP 'whitedawn-safe.ico'

# Иконка «замок»: тёмная плитка, белая дужка, оранжевый корпус, замочная скважина. ICO с PNG 256/64/48/32/16.
Add-Type -AssemblyName System.Drawing
function Rounded($x, $y, $w, $h, $r) {
    $p = New-Object System.Drawing.Drawing2D.GraphicsPath
    $d = $r * 2
    $p.AddArc($x, $y, $d, $d, 180, 90); $p.AddArc($x + $w - $d, $y, $d, $d, 270, 90)
    $p.AddArc($x + $w - $d, $y + $h - $d, $d, $d, 0, 90); $p.AddArc($x, $y + $h - $d, $d, $d, 90, 90)
    $p.CloseFigure(); return $p
}
function New-IconPng([int]$s) {
    $bmp = New-Object System.Drawing.Bitmap $s, $s
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = 'AntiAlias'
    $night = [System.Drawing.Color]::FromArgb(23, 26, 38)
    $g.FillPath((New-Object System.Drawing.SolidBrush $night), (Rounded 0 0 ($s - 1) ($s - 1) ($s * 0.22)))
    $pen = New-Object System.Drawing.Pen ([System.Drawing.Color]::FromArgb(235, 236, 242)), ([single]($s * 0.095))
    $pen.StartCap = 'Round'; $pen.EndCap = 'Round'
    $g.DrawArc($pen, [single]($s * 0.31), [single]($s * 0.14), [single]($s * 0.38), [single]($s * 0.42), 180, 180)
    $g.DrawLine($pen, [single]($s * 0.31), [single]($s * 0.35), [single]($s * 0.31), [single]($s * 0.47))
    $g.DrawLine($pen, [single]($s * 0.69), [single]($s * 0.35), [single]($s * 0.69), [single]($s * 0.47))
    $body = New-Object System.Drawing.RectangleF ([single]($s * 0.19)), ([single]($s * 0.44)), ([single]($s * 0.62)), ([single]($s * 0.44))
    $grad = New-Object System.Drawing.Drawing2D.LinearGradientBrush $body, ([System.Drawing.Color]::FromArgb(240, 146, 70)), ([System.Drawing.Color]::FromArgb(196, 98, 28)), 90
    $g.FillPath($grad, (Rounded $body.X $body.Y $body.Width $body.Height ($s * 0.08)))
    $hole = New-Object System.Drawing.SolidBrush $night
    $cx = $s * 0.5; $cy = $s * 0.61
    $g.FillEllipse($hole, [single]($cx - $s * 0.065), [single]($cy - $s * 0.065), [single]($s * 0.13), [single]($s * 0.13))
    $pts = @((New-Object System.Drawing.PointF ([single]($cx - $s * 0.035)), ([single]$cy)),
             (New-Object System.Drawing.PointF ([single]($cx + $s * 0.035)), ([single]$cy)),
             (New-Object System.Drawing.PointF ([single]($cx + $s * 0.05)), ([single]($cy + $s * 0.16))),
             (New-Object System.Drawing.PointF ([single]($cx - $s * 0.05)), ([single]($cy + $s * 0.16))))
    $g.FillPolygon($hole, [System.Drawing.PointF[]]$pts)
    $g.Dispose()
    $ms = New-Object System.IO.MemoryStream
    $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png); $bmp.Dispose()
    return ,$ms.ToArray()
}
$sizes = 256, 64, 48, 32, 16
$pngs = $sizes | ForEach-Object { ,(New-IconPng $_) }
$icoStream = New-Object System.IO.MemoryStream
$w = New-Object System.IO.BinaryWriter $icoStream
$w.Write([uint16]0); $w.Write([uint16]1); $w.Write([uint16]$sizes.Count)
$offset = 6 + 16 * $sizes.Count
for ($i = 0; $i -lt $sizes.Count; $i++) {
    $d = if ($sizes[$i] -ge 256) { 0 } else { $sizes[$i] }
    $w.Write([byte]$d); $w.Write([byte]$d); $w.Write([byte]0); $w.Write([byte]0)
    $w.Write([uint16]1); $w.Write([uint16]32); $w.Write([uint32]$pngs[$i].Length); $w.Write([uint32]$offset)
    $offset += $pngs[$i].Length
}
foreach ($p in $pngs) { $w.Write($p) }
$w.Flush()
[System.IO.File]::WriteAllBytes($ico, $icoStream.ToArray())

$fw = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319'
$csc = Join-Path $fw 'csc.exe'
$wpf = Join-Path $fw 'WPF'
$files = Get-ChildItem $src -Filter *.cs | ForEach-Object { $_.FullName }
# OCR Windows 10/11 (Ocr.cs): описания WinRT лежат в самой Windows, отдельный SDK не нужен
$wm = Join-Path $env:WINDIR 'System32\WinMetadata'
$winrt = @('Windows.Media.winmd', 'Windows.Foundation.winmd', 'Windows.Graphics.winmd', 'Windows.Storage.winmd', 'Windows.Globalization.winmd' |
           ForEach-Object { Join-Path $wm $_ }) + (Join-Path $fw 'System.Runtime.dll')
# интерфейс — WPF (встроен в Windows), стили лежат внутри .exe ресурсом
& $csc /nologo /target:winexe /platform:anycpu /optimize+ /codepage:65001 "/out:$out" "/win32icon:$ico" `
    "/win32manifest:$(Join-Path $src 'app.manifest')" "/resource:$(Join-Path $src 'Styles.xaml'),WhiteDawnSafe.Styles.xaml" "/resource:$(Join-Path $src 'lang\en.txt'),WhiteDawnSafe.en.txt" `
    "/r:$(Join-Path $wpf 'PresentationFramework.dll')" "/r:$(Join-Path $wpf 'PresentationCore.dll')" "/r:$(Join-Path $wpf 'WindowsBase.dll')" `
    "/r:$(Join-Path $fw 'System.Xaml.dll')" /r:System.Core.dll /r:Microsoft.CSharp.dll /r:System.Security.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll /r:System.IO.Compression.dll /r:System.IO.Compression.FileSystem.dll /r:Microsoft.VisualBasic.dll `
    @($winrt | ForEach-Object { "/r:$_" }) $files
if ($LASTEXITCODE -ne 0) { throw "Сборка не удалась" }
Remove-Item $ico -ErrorAction SilentlyContinue
Write-Host "Готово: $out ($([math]::Round((Get-Item $out).Length / 1KB)) КБ)"
