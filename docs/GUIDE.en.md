# WhiteDawn Vault — User Guide

[Русский](GUIDE.md) · **EN**

WhiteDawn Vault is a password manager that lives in a single file. The program and your encrypted entries are inside `WhiteDawn Vault.exe`: copy it to a USB drive or another computer and it opens with your data. An Android app syncs with the PC through a USB drive.

*Screenshots show the Russian interface; switch to English with the RU/EN button or in Settings.*

## 1. Installation
**Windows 10/11.** Download `WhiteDawn Vault.exe` from **Releases** and put it in a regular folder (Documents, Desktop) or on a USB drive — not in `Program Files`.
If Windows shows «Windows protected your PC» (the program has no paid code-signing certificate): «More info» → «Run anyway».
Check the file against the SHA-256 published in the release notes:
```powershell
Get-FileHash "WhiteDawn Vault.exe" -Algorithm SHA256
```

## 2. First launch
![First launch](first-run.png)

Choose «Create a new vault» (or «Import from another vault»), pick a **master password** of at least 12 characters (4–5 random words work well), repeat it and press «Create vault».

> ⚠ **The master password cannot be recovered.** Without it nobody can open the vault — not you, not the developer. Write it down and keep it separately.

## 3. Main window
![Main window](screenshot.png)

Left: sections (all entries, favorites, 2FA codes, accounts, email by service, keys and certificates, notes, media files, «Expiring soon», «Password check»). Center: list and search. Right: the selected entry — the eye icon reveals a hidden field, the copy icon copies it; the clipboard is cleared automatically after 20 seconds. Bottom left: screenshot protection, backup, sync, settings, lock (Ctrl+L).

## 4. Adding entries
«Add entry» → Email, Account, Key, Certificate, Note or Media files.
![Editor](editor.png)
A name is required. The generator creates strong passwords. **Validity** reminds you before a temporary password, subscription or certificate expires. **Additional fields** (PIN code, code word…) can be hidden. **Files** are stored encrypted inside the vault. Old passwords stay in the entry history; deleted entries stay in the **Recycle bin** for 30 days.

## 5. 2FA codes
![2FA codes](codes-2fa.png)
Enable 2FA on the website, then in the entry press «Load QR or file», use a screenshot of the QR code (Win+Shift+S), or paste the key shown under the QR code. Codes refresh every 30 seconds. Backup codes can be loaded from a file, an image or the clipboard. **From Aegis:** Settings → «Import 2FA codes from Aegis» → choose the `.json` export, then delete the unencrypted export file.

## 6. Import
![Import](import.png)
Load files (SSH/PGP keys, certificates, tokens, .env, QR codes, passwords from .txt, photos) — the type is detected automatically. Import a whole folder or a `.7z` / `.zip` archive, or press Ctrl+V to paste a screenshot, files or text. Review and edit everything before importing.

## 7. PIN and personal mark
![PIN](pin.png)
Settings → «Set up PIN and mark». The **PIN** (6+ digits) shows your **personal mark** — a name, phrase and pattern only you know. If you don't see your mark at launch, it is not your program: don't enter the password. The **secret word** is needed if you forget the PIN. A **duress PIN** opens an empty decoy vault and keeps your real data hidden. The entries themselves are always protected by the master password.

## 8. Backup and sync
**Backup** (bottom left) creates a complete `.exe` with the same master password — keep it separately. **Sync** (⟳) merges the vault on a USB drive, another PC and the phone both ways; the newer edit wins and old passwords stay in history. Wait for writing to finish and use «Safely remove» before unplugging the drive.

## 9. Settings and language
![Settings](settings.png)
Language (Russian / English; your entries are not translated), screenshot protection, auto-lock, clipboard clearing, change master password, integrity check, change log, recycle bin, sign-in log, clean copy of the program without data.

## 10. Android (8+)
Download `WhiteDawnVault.apk` from Releases on the phone, open it, allow installing from this source and press «Install». Create a vault or connect the USB drive with your vault via an OTG adapter — it is found automatically. Sync: Settings → «Sync with USB drive» → «Sync everything». Screen protection is always on.

## 11. Security
AES-256 encryption, key derived from the master password with PBKDF2-SHA256, HMAC-SHA256 integrity. Works **offline**, sends nothing anywhere. The **program fingerprint** is shown at sign-in — if it changed and you didn't update, don't enter the password. Make regular backups.

## 12. FAQ
**Forgot the master password?** It can't be recovered — open a backup if you remember its password.
**How to update without losing data?** Run the new version → «Import from another vault» → choose the old `.exe`. The password stays the same.
**Antivirus / SmartScreen warning?** The program has no paid signature; compare the SHA-256 with the Releases page.
