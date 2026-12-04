# WhiteDawn Сейф — обезличивание папки с текстовыми файлами перед тем, как показать её для доработки импорта.
# Работает только на этом компьютере, ничего не отправляет. Оригиналы не трогает.
# Создаёт рядом копию «<случайное имя> (обезличено)»: буквы и цифры заменены случайными,
# структура (строки, разделители, подписи вроде «логин:», известные сервисы вроде gmail.com) сохранена.
# Запуск: powershell -ExecutionPolicy Bypass -File obezlichit.ps1 ["D:\путь\к\папке"]
param([string]$Source = 'C:\Users\User\Desktop\Новая папка')

$ErrorActionPreference = 'Stop'
$Source = (Resolve-Path -LiteralPath $Source).Path.TrimEnd('\')
if (-not (Test-Path -LiteralPath $Source -PathType Container)) { throw "Это не папка: $Source" }

# Слова, которые оставляем как есть: по ним импорт понимает, что где. Сравнение без учёта регистра.
$keep = @{}
foreach ($w in ('логин login пароль парол password passwd pass pwd pw почта почты email mail емейл емэйл имейл ' +
    'пин pin пинкод код code кодовое слово 2fa 2фа fa фа totp otp секрет secret ключ key keys token токен tokens api ' +
    'телефон тел phone tel номер number num сайт site url host ссылка link user username usr юзер ник nick имя name ' +
    'аккаунт account acc акк recovery резерв резервная резервный backup восстановление вопрос ответ question answer ' +
    'карта card cvv cvc срок дата date заметка note notes примечание комментарий comment сервис service soft ' +
    'steam kaspi gmail google yandex яндекс ru com net org kz ua by proton protonmail outlook hotmail icloud tuta tutanota vk вк ' +
    'telegram телеграм discord github apple microsoft wildberries ozon epic instagram facebook twitter tiktok binance ' +
    'ghp gho github_pat sk pk xoxb xoxp seed фраза phrase wallet кошелёк кошелек mnemonic private public ' +
    'chrome firefox edge opera brave chromium browser browsers default profile application passwords cookies autofill history cards logs ' +
    'steamcommunity steampowered store live msn rambler bk inbox list ya protonmail pm me io de co uk info biz su рф ' +
    'epicgames roblox paypal amazon netflix spotify twitch youtube battle blizzard ea ubisoft riotgames accounts login signin auth ' +
    'http https www').Split(' ', [StringSplitOptions]::RemoveEmptyEntries)) { $keep[$w] = 1 }

# Какие файлы считаем текстом
$textExt = @('.txt', '.log', '.csv', '.tsv', '.json', '.ini', '.cfg', '.conf', '.md', '.xml', '.html', '.htm', '.env', '.dat', '')

$rnd = New-Object System.Random
$map = @{}   # одинаковое слово → одинаковая замена (чтобы дубликаты оставались дубликатами)
$latL = 'abcdefghijklmnopqrstuvwxyz'; $cyrL = 'абвгдежзийклмнопрстуфхцчшщыэюя'
$hexL = 'abcdef'; $b32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'; $b32d = '234567'

function Pick([string]$s) { return $s[$rnd.Next($s.Length)] }

function Scramble([string]$t) {
    if ($keep.ContainsKey($t.ToLowerInvariant())) { return $t }
    if ($map.ContainsKey($t)) { return $map[$t] }
    $hex = $t.Length -ge 8 -and $t -cmatch '^[0-9a-fA-F]+$' -and $t -match '[0-9]'
    $base32 = $t.Length -ge 16 -and $t -cmatch '^[A-Z2-7]+$'
    for ($try = 0; $try -lt 5; $try++) {
        $sb = New-Object System.Text.StringBuilder
        foreach ($c in $t.ToCharArray()) {
            $up = [char]::IsUpper($c)
            if ([char]::IsDigit($c)) { $n = if ($base32) { Pick $b32d } else { [string]$rnd.Next(10) } }
            elseif ($base32) { $n = Pick $b32 }
            elseif ($hex) { $n = Pick $hexL }
            elseif ($c -match '[а-яёА-ЯЁ]') { $n = Pick $cyrL }
            elseif ([char]::IsLetter($c)) { $n = Pick $latL }
            else { $n = $c }
            $n = [string]$n
            [void]$sb.Append($(if ($up) { $n.ToUpperInvariant() } else { $n }))
        }
        $r = $sb.ToString()
        if ($r -cne $t) { break }   # короткое слово могло случайно совпасть с собой
    }
    $map[$t] = $r; return $r
}

# Домены не защищаем целиком: в них бывают личные имена. Известные сервисы и зоны (gmail, ru, com…) сохраняет список $keep.
$protect = '(?!)'   # ничего не совпадает

function ScrambleText([string]$s) {
    $parts = [regex]::Split($s, $protect)
    $out = New-Object System.Text.StringBuilder
    for ($i = 0; $i -lt $parts.Length; $i++) {
        if ($i % 2 -eq 1) { [void]$out.Append($parts[$i]); continue }
        [void]$out.Append([regex]::Replace($parts[$i], '[\p{L}\p{N}]+', { param($m) Scramble $m.Value }))
    }
    return $out.ToString()
}

function ScrambleName([string]$name, [bool]$isFile) {
    if ($isFile) {
        $ext = [IO.Path]::GetExtension($name)
        return (ScrambleText ([IO.Path]::GetFileNameWithoutExtension($name))) + $ext
    }
    return ScrambleText $name
}

# Чтение с определением кодировки: UTF-16 (с меткой и без), UTF-8, иначе Windows-1251.
function ReadText([byte[]]$b, [ref]$enc) {
    if ($b.Length -ge 2 -and $b[0] -eq 0xFF -and $b[1] -eq 0xFE) { $enc.Value = New-Object System.Text.UnicodeEncoding($false, $true); return [Text.Encoding]::Unicode.GetString($b, 2, $b.Length - 2) }
    if ($b.Length -ge 2 -and $b[0] -eq 0xFE -and $b[1] -eq 0xFF) { $enc.Value = New-Object System.Text.UnicodeEncoding($true, $true); return [Text.Encoding]::BigEndianUnicode.GetString($b, 2, $b.Length - 2) }
    if ($b.Length -ge 3 -and $b[0] -eq 0xEF -and $b[1] -eq 0xBB -and $b[2] -eq 0xBF) { $enc.Value = New-Object System.Text.UTF8Encoding($true); return [Text.Encoding]::UTF8.GetString($b, 3, $b.Length - 3) }
    # UTF-16 без метки: много нулевых байт на нечётных местах
    $n = [Math]::Min($b.Length, 4000); $zOdd = 0; $zEven = 0
    for ($i = 0; $i -lt $n; $i++) { if ($b[$i] -eq 0) { if ($i % 2) { $zOdd++ } else { $zEven++ } } }
    if ($n -gt 10 -and $zOdd -gt $n / 4) { $enc.Value = New-Object System.Text.UnicodeEncoding($false, $false); return [Text.Encoding]::Unicode.GetString($b) }
    if ($n -gt 10 -and $zEven -gt $n / 4) { $enc.Value = New-Object System.Text.UnicodeEncoding($true, $false); return [Text.Encoding]::BigEndianUnicode.GetString($b) }
    try { $t = (New-Object System.Text.UTF8Encoding($false, $true)).GetString($b); $enc.Value = New-Object System.Text.UTF8Encoding($false); return $t }
    catch { $enc.Value = [Text.Encoding]::GetEncoding(1251); return $enc.Value.GetString($b) }
}

# Самопроверка: слова, оставшиеся как в оригинале (кроме списка подписей и доменов). Содержимое не печатаем.
function Leftovers([string]$orig, [string]$res) {
    $a = [regex]::Matches([regex]::Replace($orig, $protect, ' '), '[\p{L}\p{N}]{3,}') | % { $_.Value } | ? { -not $keep.ContainsKey($_.ToLowerInvariant()) }
    if (-not $a) { return 0 }
    $resWords = @{}
    foreach ($m in [regex]::Matches($res, '[\p{L}\p{N}]{3,}')) { $resWords[$m.Value] = 1 }
    return @($a | ? { $resWords.ContainsKey($_) }).Count
}

$done = 0; $skipped = New-Object System.Collections.Generic.List[string]; $report = New-Object System.Collections.Generic.List[string]

function Walk([string]$src, [string]$dst) {
    New-Item -ItemType Directory -Path $dst | Out-Null
    foreach ($d in Get-ChildItem -LiteralPath $src -Directory -Force) {
        Walk $d.FullName (Join-Path $dst (ScrambleName $d.Name $false))
    }
    foreach ($f in Get-ChildItem -LiteralPath $src -File -Force) {
        $rel = $f.FullName.Substring($Source.Length)
        if ($textExt -notcontains $f.Extension.ToLowerInvariant()) {
            $script:skipped.Add($f.Extension + "  " + [math]::Round($f.Length / 1KB, 1) + " КБ")
            continue
        }
        $newName = ScrambleName $f.Name $true
        $enc = $null
        $text = ReadText ([IO.File]::ReadAllBytes($f.FullName)) ([ref]$enc)
        $res = ScrambleText $text
        [IO.File]::WriteAllText((Join-Path $dst $newName), $res, $enc)
        $script:done++
        $left = Leftovers $text $res
        $script:report.Add(("{0,-14} {1,6} КБ  {2}" -f $enc.WebName, [math]::Round($f.Length / 1KB, 1), $(if ($left -gt 0) { "ОСТАЛОСЬ СЛОВ: $left" } else { "ok" })))
    }
}

# имя самой папки тоже обезличиваем — в нём бывает имя владельца логов
$Target = Join-Path (Split-Path -Parent $Source) ((ScrambleName (Split-Path -Leaf $Source) $false) + " (обезличено)")
if (Test-Path -LiteralPath $Target) { throw "Уже есть: $Target — уберите её в Корзину и запустите снова." }
Walk $Source $Target

Write-Host ""
Write-Host "Готово: $Target"
Write-Host "Обезличено файлов: $done"
Write-Host "Проверка по файлам (кодировка, размер, результат):"
$report | ForEach-Object { Write-Host "  $_" }
if ($skipped.Count -gt 0) {
    Write-Host "Не текст — НЕ скопированы (оригиналы на месте):"
    $skipped | Group-Object | ForEach-Object { Write-Host ("  {0} шт: {1}" -f $_.Count, $_.Name) }
}
Write-Host ""
Write-Host "Откройте копию и убедитесь, что реальных данных не осталось. Только потом присылайте путь."
