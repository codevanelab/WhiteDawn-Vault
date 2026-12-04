# WhiteDawn Vault — обновление программы без потери данных.
# Берёт новую программу (чистый .exe из Release) и дописывает к ней сейф из вашего .exe байт в байт.
# Перед заменой делает резервную копию и сверяет данные по SHA-256. Всё происходит на этом компьютере.
# Запуск:
#   powershell -ExecutionPolicy Bypass -File update-vault.ps1 -Vault "D:\путь\WhiteDawn Vault.exe" -NewProgram "D:\путь\Release\WhiteDawn Vault.exe"
param(
    [string]$Vault = 'D:\Proekts\WhiteDawn Vault\WhiteDawn Vault.exe',
    [string]$NewProgram = 'D:\Proekts\WhiteDawn Vault\Release\WhiteDawn Vault.exe',
    [string]$BackupDir = (Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'WhiteDawn Vault backups')
)
$ErrorActionPreference = 'Stop'

# Конец программы в файле: конец последней секции PE (+ подпись Windows, если есть) — так же считает сама программа
function Get-PeEnd([byte[]]$b) {
    if ($b.Length -lt 512 -or $b[0] -ne 0x4D -or $b[1] -ne 0x5A) { throw 'Это не .exe' }
    $pe = [BitConverter]::ToInt32($b, 0x3C)
    $sections = [BitConverter]::ToUInt16($b, $pe + 6); $optSize = [BitConverter]::ToUInt16($b, $pe + 20)
    $table = $pe + 24 + $optSize; [long]$end = 0
    for ($i = 0; $i -lt $sections; $i++) {
        $size = [BitConverter]::ToUInt32($b, $table + $i * 40 + 16); $ptr = [BitConverter]::ToUInt32($b, $table + $i * 40 + 20)
        if ($ptr + $size -gt $end) { $end = [long]$ptr + $size }
    }
    $opt = $pe + 24; $magic = [BitConverter]::ToUInt16($b, $opt)
    $dirs = $opt + $(if ($magic -eq 0x20b) { 112 } else { 96 })
    $certOff = [BitConverter]::ToUInt32($b, $dirs + 32); $certSize = [BitConverter]::ToUInt32($b, $dirs + 36)
    if ($certOff -gt 0 -and $certSize -gt 0 -and $certOff -ge $end -and $certOff + $certSize -le $b.Length) { $end = [long]$certOff + $certSize }
    return $end
}
function Get-Sha([byte[]]$b, [long]$from) {
    $sha = [Security.Cryptography.SHA256]::Create()
    return [BitConverter]::ToString($sha.ComputeHash($b, [int]$from, [int]($b.Length - $from))).Replace('-', '')
}

$Vault = (Resolve-Path -LiteralPath $Vault).Path
$NewProgram = (Resolve-Path -LiteralPath $NewProgram).Path
if ($Vault -eq $NewProgram) { throw 'Сейф и новая программа — один и тот же файл.' }

# 1) Сейф должен быть закрыт
$running = Get-Process -ErrorAction SilentlyContinue | Where-Object { try { $_.Path -eq $Vault } catch { $false } }
if ($running) { throw 'WhiteDawn Vault сейчас открыт. Закройте его (и окно входа) и запустите скрипт снова.' }

# 2) Старый файл: программа + сейф + хвост «длина сейфа (8 байт) + WDVAULT!»
$old = [IO.File]::ReadAllBytes($Vault)
$oldEnd = Get-PeEnd $old
if ($old.Length -lt $oldEnd + 16 -or [Text.Encoding]::ASCII.GetString($old, $old.Length - 8, 8) -ne 'WDVAULT!') { throw 'В этом файле нет сейфа — обновлять нечего.' }
$len = [BitConverter]::ToInt64($old, $old.Length - 16)
if ($oldEnd + $len + 16 -ne $old.Length) { throw 'Сейф в файле выглядит повреждённым — обновление отменено, файл не тронут.' }
$shaOld = Get-Sha $old $oldEnd

# 3) Новая программа должна быть чистой (без чужого сейфа)
$new = [IO.File]::ReadAllBytes($NewProgram)
if ((Get-PeEnd $new) -ne $new.Length) { throw 'В новой программе уже есть данные — нужен чистый .exe из папки Release.' }

# 4) Резервная копия старого файла
New-Item -ItemType Directory -Force $BackupDir | Out-Null
$backup = Join-Path $BackupDir ('WhiteDawn Vault (до обновления ' + (Get-Date -Format 'yyyy-MM-dd HH-mm') + ').exe')
Copy-Item -LiteralPath $Vault -Destination $backup
if ((Get-Item -LiteralPath $backup).Length -ne $old.Length) { throw 'Резервная копия записалась не полностью — обновление отменено.' }
Write-Host "Резервная копия: $backup"

# 5) Новый файл = новая программа + ваш сейф байт в байт; сначала рядом, потом замена
$tmp = $Vault + '.update'
$fs = [IO.File]::Create($tmp)
try { $fs.Write($new, 0, $new.Length); $fs.Write($old, [int]$oldEnd, [int]($old.Length - $oldEnd)); $fs.Flush($true) } finally { $fs.Close() }

$check = [IO.File]::ReadAllBytes($tmp)
$checkEnd = Get-PeEnd $check
if ($checkEnd -ne $new.Length -or (Get-Sha $check $checkEnd) -ne $shaOld) {
    Remove-Item -LiteralPath $tmp -Force
    throw 'Проверка не прошла — файл сейфа не тронут.'
}
Move-Item -LiteralPath $tmp -Destination $Vault -Force

Write-Host ''
Write-Host "Готово: $Vault"
Write-Host "Данные сейфа перенесены байт в байт (SHA-256 $($shaOld.Substring(0, 16))…)."
Write-Host 'При первом запуске программа скажет «Файл программы изменился» — нажмите «Да, я обновил» и введите свой пароль.'
