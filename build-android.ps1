# WhiteDawn Сейф — сборка приложения для Android.
# Инструменты: C:\android-build (JDK 17, Gradle 8.7, Android SDK 34). Ключ подписи: D:\key (пароль читает Gradle из файла). Инструменты ставит setup-android-tools.ps1.
# 1) исходники\android копируются в C:\android-build\WhiteDawnSafe (Gradle и Android-инструменты не любят кириллицу в пути);
# 2) Windows-версия делает тестовый сейф (--selftest) — на нём проверяется ядро Android-версии;
# 3) Windows-версия открывает файл, записанный телефонным кодом (--selftest с файлом);
# 4) APK, подписанный ключом WhiteDawn → ..\Release\WhiteDawnVault.apk
# Словарь английского языка (lang\en.txt) общий с Windows-версией — перед сборкой копируется в assets.
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$src = Join-Path $here 'android'
$work = 'C:\android-build\WhiteDawnSafe'
$jdk = (Get-ChildItem 'C:\android-build\jdk' -Directory -ErrorAction SilentlyContinue | Select-Object -First 1).FullName
if (-not $jdk -or -not (Test-Path 'C:\android-build\gradle-8.7\bin\gradle.bat')) {
    throw 'Нет инструментов сборки Android. Сначала запустите: powershell -ExecutionPolicy Bypass -File setup-android-tools.ps1'
}
$gradle = 'C:\android-build\gradle-8.7\bin\gradle.bat'
$keys = 'D:\key'   # ключ подписи — НЕ в репозитории
$keyFile = Join-Path $keys 'whitedawn-release.jks'
$passFile = Join-Path $keys 'whitedawn-release pass.txt'
if (-not (Test-Path $passFile)) { $passFile = Join-Path $keys 'whitedawn-release.pass' }
if (-not (Test-Path $keyFile)) { throw "Нет ключа подписи: $keyFile" }
$release = Join-Path (Split-Path $here -Parent) 'Release'
New-Item -ItemType Directory -Force $release | Out-Null
# программа для самопроверки — свежая сборка из Release (сначала запустите build.ps1)
$exe = Join-Path $release 'WhiteDawn Vault.exe'
if (Test-Path (Join-Path $release 'WhiteDawn Vault-новая-версия.exe')) { $exe = Join-Path $release 'WhiteDawn Vault-новая-версия.exe' }
if (-not (Test-Path $exe)) { $exe = Join-Path (Split-Path $here -Parent) 'WhiteDawnSafe.exe' }
# у владельца файл называется «WhiteDawn Vault.exe»; берётся только программа — данные ниже отрезаются
if (-not (Test-Path $exe)) { $exe = Join-Path (Split-Path $here -Parent) 'WhiteDawn Vault.exe' }

$assets = Join-Path $src 'app\src\main\assets\lang'
New-Item -ItemType Directory -Force $assets | Out-Null
Copy-Item (Join-Path $here 'lang\en.txt') (Join-Path $assets 'en.txt') -Force

robocopy $src $work /MIR /XD build .gradle .kotlin /XF WhiteDawnSafe.apk local.properties /NFL /NDL /NJH /NJS /NP | Out-Null
if ($LASTEXITCODE -ge 8) { throw "Не удалось скопировать исходники ($LASTEXITCODE)" }
Set-Content -Path (Join-Path $work 'local.properties') -Value 'sdk.dir=C\:\\android-build\\sdk' -Encoding ASCII

# тестовый сейф от Windows-версии: во временную папку копируется только программа (без ваших данных)
$fx = Join-Path $env:TEMP ('wd-android-fixture-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Force $fx | Out-Null
$bytes = [IO.File]::ReadAllBytes($exe)
if ([Text.Encoding]::ASCII.GetString($bytes, $bytes.Length - 8, 8) -eq 'WDVAULT!') {
    $len = [BitConverter]::ToInt64($bytes, $bytes.Length - 16)
    $bytes = $bytes[0..($bytes.Length - 17 - $len)]
}
$exe = Join-Path $fx 'clean.exe'
[IO.File]::WriteAllBytes($exe, [byte[]]$bytes)
$p = Start-Process $exe -ArgumentList "--selftest `"$fx`"" -PassThru
if (-not $p.WaitForExit(240000)) { Stop-Process -Id $p.Id -Force; throw 'Самопроверка Windows-версии зависла' }
if ($p.ExitCode -ne 0) { throw "Самопроверка Windows-версии не прошла — см. $fx\selftest.txt" }

$env:JAVA_HOME = $jdk
$env:ANDROID_HOME = 'C:\android-build\sdk'
Push-Location $work
try {
    & $gradle --no-daemon --console=plain -q `
        "-Pwd.fixture=$fx" "-Pwd.storeFile=$keyFile" "-Pwd.storePassFile=$passFile" `
        :app:testReleaseUnitTest :app:assembleRelease
    if ($LASTEXITCODE -ne 0) { throw "Gradle: ошибка сборки ($LASTEXITCODE)" }
} finally { Pop-Location }

# Windows-версия должна открыть файл, который записал телефонный код
$chk = Join-Path $fx 'check'
$p = Start-Process $exe -ArgumentList "--selftest `"$chk`" `"$fx\kotlin-out.exe`" `"new master password 42`"" -PassThru
if (-not $p.WaitForExit(240000)) { Stop-Process -Id $p.Id -Force; throw 'Проверка файла от телефона зависла' }
$line = Get-Content (Join-Path $chk 'selftest.txt') -Encoding UTF8 | Where-Object { $_ -like '*перенос из старого сейфа*' }
if ($p.ExitCode -ne 0 -or -not $line) { throw "Windows-версия не открыла файл, записанный телефоном — см. $chk\selftest.txt" }
Write-Host "Windows-версия открыла файл от телефона: $($line.Trim())"
$chk2 = Join-Path $fx 'check-wdsync'
$p = Start-Process $exe -ArgumentList "--selftest `"$chk2`" `"$fx\kotlin-out.wdsync`" `"new master password 42`"" -PassThru
if (-not $p.WaitForExit(240000)) { Stop-Process -Id $p.Id -Force; throw 'Проверка .wdsync от телефона зависла' }
$line = Get-Content (Join-Path $chk2 'selftest.txt') -Encoding UTF8 | Where-Object { $_ -like '*перенос из старого сейфа*' }
if ($p.ExitCode -ne 0 -or -not $line) { throw "Windows-версия не открыла .wdsync, записанный телефоном — см. $chk2\selftest.txt" }
Write-Host "Windows-версия открыла .wdsync от телефона: $($line.Trim())"

$apk = Join-Path $work 'app\build\outputs\apk\release\app-release.apk'
$out = Join-Path $release 'WhiteDawnVault.apk'
Copy-Item $apk $out -Force
$apksigner = Get-ChildItem 'C:\android-build\sdk\build-tools' -Recurse -Filter apksigner.bat | Select-Object -First 1
$cert = & $apksigner.FullName verify --print-certs $out 2>&1 | Select-String 'Signer #1 certificate DN|SHA-256 digest' | ForEach-Object { $_.Line.Trim() }
Remove-Item $fx -Recurse -Force -ErrorAction SilentlyContinue
Write-Host "Готово: $out ($([math]::Round((Get-Item $out).Length / 1MB, 1)) МБ)"
$cert | ForEach-Object { Write-Host "  $_" }
