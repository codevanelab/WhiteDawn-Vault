# WhiteDawn Vault

**RU** · [EN](#english)

Менеджер паролей в одном файле для Windows 10/11 и приложение для Android.
Программа и зашифрованные данные живут внутри одного `.exe`: устанавливать ничего не нужно, файл можно носить на флешке.

![Главное окно](docs/screenshot.png)

## Возможности

- Почта, аккаунты, коды 2FA (TOTP), ключи и сертификаты, заметки, медиафайлы.
- AES-256, ключ из мастер-пароля через PBKDF2-SHA256, подлинность данных — HMAC-SHA256.
- ПИН и личная метка (защита от поддельной программы), ПИН под принуждением с подставным сейфом.
- Синхронизация ПК ↔ флешка ↔ телефон, журнал изменений, корзина.
- Импорт: файлы, папки, архивы, QR-коды, экспорт Aegis.
- Защита окон от скриншотов и записи экрана.
- Интерфейс на русском и английском (Настройки → «Язык / Language»).

📖 **[Подробное руководство пользователя](docs/GUIDE.md)** · [User guide (EN)](docs/GUIDE.en.md)

## Скачать и установить

Готовые файлы — на странице **Releases** (справа на странице репозитория). Программы чистые: в них нет ничьих данных.

### Windows 10/11 — `WhiteDawn Vault.exe`
1. Скачайте `WhiteDawn Vault.exe` и положите в обычную папку (не в Program Files) или на флешку.
2. Запустите. Windows может показать «Windows защитила ваш компьютер» — программа не подписана платным сертификатом: «Подробнее» → «Выполнить в любом случае».
3. Придумайте мастер-пароль (от 12 символов). **Его нельзя восстановить** — без него сейф не откроет никто, даже вы.
4. Ваши записи сохраняются внутри этого же `.exe`. Делайте резервную копию: кнопка «Резервная копия» внизу слева.
5. Язык: кнопка RU/EN в заголовке окна входа или «Настройки» → «Язык / Language».

### Android 8+ — `WhiteDawnVault.apk`
1. Скачайте `WhiteDawnVault.apk` на телефон и откройте его.
2. Разрешите установку из этого источника (Android спросит сам), нажмите «Установить».
3. Создайте сейф на телефоне или подключите флешку с сейфом с ПК (через OTG) — телефон найдёт его сам.
4. Синхронизация ПК ↔ флешка ↔ телефон: кнопка ⟳ «Синхронизировать всё».

### Проверка подлинности
Скачивайте программу только со страницы Releases этого репозитория. При входе программа показывает свой отпечаток — запишите его и сверяйте: если он изменился, а вы не обновляли программу, не вводите пароль.

## Сборка из исходников

Windows-версия (компилятор C# встроен в Windows, ставить ничего не нужно):

```powershell
powershell -ExecutionPolicy Bypass -File build.ps1
```

Результат: `..\Release\WhiteDawn Vault.exe` (папка рядом с исходниками).

Android-версия: один раз `setup-android-tools.ps1` (ставит JDK 17, Gradle 8.7, Android SDK 34 в `C:\android-build`), затем `build-android.ps1` (нужны JDK 17, Gradle 8.7, Android SDK 34 и свой ключ подписи).
Результат: `..\Release\WhiteDawnVault.apk`.

## Структура

```
*.cs, Styles.xaml   Windows-версия (C#, WPF), build.ps1 — сборка
android\            Android-приложение (Kotlin, Jetpack Compose), build-android.ps1 — сборка
lang\en.txt         словарь интерфейса RU → EN (общий для обеих версий)
tools\              вспомогательные скрипты
docs\               снимки окон (демо-данные)
```

---

<a name="english"></a>
## English

A single-file password manager for Windows 10/11 plus an Android app.
The program and the encrypted data live inside one `.exe`: no installation, carry it on a USB drive.

**Features:** emails, accounts, 2FA codes (TOTP), keys and certificates, notes, media files ·
AES-256 with a PBKDF2-SHA256 key from the master password, HMAC-SHA256 integrity ·
PIN and personal mark (anti-phishing), duress PIN with a decoy vault ·
PC ↔ USB drive ↔ phone sync, change log, recycle bin ·
import from files, folders, archives, QR codes, Aegis exports ·
screenshot / screen-recording protection ·
Russian and English interface (Settings → «Язык / Language»).

📖 **[User guide](docs/GUIDE.en.md)**

**Download:** ready-made files are on the **Releases** page; they contain no one's data.
Windows: put `WhiteDawn Vault.exe` in a regular folder or on a USB drive and run it (if SmartScreen warns: «More info» → «Run anyway»), choose a master password of 12+ characters — **it cannot be recovered**; your entries are stored inside the same `.exe`, so make backups.
Android 8+: open `WhiteDawnVault.apk` on the phone, allow installing from this source, install; sync with the PC through a USB drive (OTG).
Language: the RU/EN button on the sign-in window or Settings → «Язык / Language».

**Build (Windows):** `powershell -ExecutionPolicy Bypass -File build.ps1` → `Release\WhiteDawn Vault.exe`.
**Build (Android):** `build-android.ps1` (JDK 17, Gradle 8.7, Android SDK 34, your own signing key) → `..\Release\WhiteDawnVault.apk`.
