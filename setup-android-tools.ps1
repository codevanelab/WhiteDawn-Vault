# WhiteDawn Vault — установка инструментов для сборки Android-версии в C:\android-build
# (JDK 17, Gradle 8.7, Android SDK 34). Нужен один раз; ~1 ГБ загрузок. Права администратора не нужны.
# Запуск: powershell -ExecutionPolicy Bypass -File setup-android-tools.ps1
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'   # без этого Invoke-WebRequest качает очень медленно
$root = 'C:\android-build'
$tmp  = Join-Path $root '_download'
New-Item -ItemType Directory -Force $root, $tmp | Out-Null

function Get-Zip($url, $name, $dest) {
    $zip = Join-Path $tmp $name
    if (-not (Test-Path $zip)) {
        Write-Host "Скачиваю $name ..."
        Invoke-WebRequest -Uri $url -OutFile $zip -UseBasicParsing
    }
    Write-Host "Распаковываю $name ..."
    Expand-Archive -Path $zip -DestinationPath $dest -Force
}

# 1) JDK 17 (Eclipse Temurin)
$jdkDir = Join-Path $root 'jdk'
if (-not (Get-ChildItem $jdkDir -Directory -ErrorAction SilentlyContinue)) {
    Get-Zip 'https://api.adoptium.net/v3/binary/latest/17/ga/windows/x64/jdk/hotspot/normal/eclipse' 'jdk17.zip' $jdkDir
}
$jdk = (Get-ChildItem $jdkDir -Directory | Select-Object -First 1).FullName
Write-Host "JDK: $jdk"

# 2) Gradle 8.7
if (-not (Test-Path (Join-Path $root 'gradle-8.7\bin\gradle.bat'))) {
    Get-Zip 'https://services.gradle.org/distributions/gradle-8.7-bin.zip' 'gradle-8.7.zip' $root
}

# 3) Android SDK: command-line tools → sdk\cmdline-tools\latest
$sdk = Join-Path $root 'sdk'
$latest = Join-Path $sdk 'cmdline-tools\latest'
if (-not (Test-Path (Join-Path $latest 'bin\sdkmanager.bat'))) {
    Get-Zip 'https://dl.google.com/android/repository/commandlinetools-win-11076708_latest.zip' 'cmdline-tools.zip' $tmp
    New-Item -ItemType Directory -Force (Join-Path $sdk 'cmdline-tools') | Out-Null
    if (Test-Path $latest) { Remove-Item $latest -Recurse -Force }
    Move-Item (Join-Path $tmp 'cmdline-tools') $latest
}

$env:JAVA_HOME = $jdk
$env:ANDROID_HOME = $sdk
$sdkmanager = Join-Path $latest 'bin\sdkmanager.bat'

Write-Host ""
Write-Host "Сейчас Android SDK покажет лицензии Google. Прочитайте и примите их сами: введите y и Enter на каждый вопрос."
& $sdkmanager --sdk_root=$sdk --licenses
Write-Host "Устанавливаю Android SDK 34 ..."
& $sdkmanager --sdk_root=$sdk "platform-tools" "platforms;android-34" "build-tools;34.0.0"

Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
Write-Host ""
Write-Host "Готово. Теперь можно собирать: powershell -ExecutionPolicy Bypass -File build-android.ps1"
