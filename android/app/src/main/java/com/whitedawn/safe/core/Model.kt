// WhiteDawn Vault (Android) — записи, типы и поля. Повторяет Core.cs Windows-версии.
package com.whitedawn.safe.core

import java.util.UUID

enum class EntryKind(val code: Int, val title: String) {
    Account(0, "Аккаунт"), Email(1, "Почта"), KeyCert(2, "Ключ / сертификат"), Note(3, "Заметка"), Media(4, "Медиафайлы");

    companion object { fun of(code: Int) = values().firstOrNull { it.code == code } ?: Account }
}

enum class FieldAction { None, Url, Totp, Generate, Choice, KeyFile }

class FieldDef(
    val key: String, val label: String, val secret: Boolean = false, val multiline: Boolean = false,
    val mono: Boolean = false, val action: FieldAction = FieldAction.None, val hint: String? = null, val choices: List<String>? = null,
)

class Attachment(var name: String, var data: ByteArray)

class CustomField(var name: String = "", var value: String = "", var secret: Boolean = false)

class Entry(
    var id: String = UUID.randomUUID().toString().replace("-", ""),
    var kindCode: Int = 0,
    var created: Long = Ticks.now(),
    var modified: Long = Ticks.now(),
    var favorite: Boolean = false,
    val f: LinkedHashMap<String, String> = LinkedHashMap(),
    var custom: MutableList<CustomField> = mutableListOf(),
    var files: MutableList<Attachment> = mutableListOf(),
    var history: MutableList<String> = mutableListOf(),
) {
    operator fun get(key: String): String = f[key] ?: ""
    operator fun set(key: String, value: String) { if (value.isEmpty()) f.remove(key) else f[key] = value }

    var title: String
        get() = this["title"]
        set(v) { this["title"] = v }

    var kind: EntryKind
        get() = EntryKind.of(kindCode)
        set(v) { kindCode = v.code }

    val temporary: Boolean get() = this["temporary"] == "1"
    val validTo: Long? get() = this["validTo"].toLongOrNull()
    val isExpired: Boolean get() = temporary && (validTo ?: Long.MAX_VALUE) <= Ticks.now()

    val subtitle: String
        get() {
            if (kind == EntryKind.Email) {
                val s = Mail.serviceOf(this)
                return if (s.isNotEmpty() && this["email"].isNotEmpty()) "$s · ${this["email"]}" else s.ifEmpty { this["email"] }
            }
            for (k in listOf("email", "login", "keytype", "url")) if (this[k].isNotEmpty()) return this[k]
            return kind.title
        }

    fun matches(q: String): Boolean {
        if (q.isEmpty()) return true
        for (k in listOf("title", "login", "email", "url", "keytype", "alias", "subject", "issuer", "phone"))
            if (this[k].contains(q, ignoreCase = true)) return true
        return custom.any { !it.secret && "${it.name} ${it.value}".contains(q, ignoreCase = true) }
    }

    fun clone(): Entry = Entry(
        id, kindCode, created, modified, favorite, LinkedHashMap(f),
        custom.map { CustomField(it.name, it.value, it.secret) }.toMutableList(),
        // байты вложений никогда не меняются на месте (правка заменяет весь файл) — их можно делить, не копируя:
        // иначе сейф с медиа на 150+ МБ при синхронизации удваивался бы в памяти телефона
        files.map { Attachment(it.name, it.data) }.toMutableList(),
        history.toMutableList(),
    )
}

enum class ChangeAction(val code: Int, val verb: String) {
    Added(1, "добавлено"), Changed(2, "изменено"), Deleted(3, "удалено"), Synced(4, "синхронизация");

    companion object { fun of(code: Int) = values().firstOrNull { it.code == code } ?: Changed }
}

class Change(var whenTicks: Long, val device: String, val actionCode: Int, val entryId: String, val title: String) {
    val action: ChangeAction get() = ChangeAction.of(actionCode)
    val key: String get() = "$whenTicks|$device|$actionCode|$entryId"
    fun copy() = Change(whenTicks, device, actionCode, entryId, title)
}

class VaultData {
    var entries: MutableList<Entry> = mutableListOf()
    var autoLockMinutes = 5
    var clipboardSeconds = 20
    val settings: LinkedHashMap<String, String> = LinkedHashMap()
    var journal: MutableList<Change> = mutableListOf()
    var deleted: LinkedHashMap<String, Long> = LinkedHashMap()
    /** Корзина: удалённые записи целиком, 30 дней (TrashBin). */
    var trash: MutableList<Trashed> = mutableListOf()
}

/** Удалённая запись в корзине: целиком, с временем удаления. */
class Trashed(val entry: Entry, var whenTicks: Long) {
    fun copy() = Trashed(entry.clone(), whenTicks)
}

object Kinds {
    val keyTypes = listOf(
        "TLS/SSL сертификат", "ЭЦП (электронная подпись)", "Android-ключ (.jks / keystore)", "SSH-ключ",
        "PGP/GPG-ключ", "API-ключ / токен", "Лицензионный ключ", "Другое",
    )

    /** Почтовые сервисы: название, ссылка, фирменный цвет. */
    val mailPresets = listOf(
        listOf("Gmail", "https://mail.google.com", "#EA4335"),
        listOf("Proton Mail", "https://mail.proton.me", "#6D4AFF"),
        listOf("Tuta Mail", "https://app.tuta.com", "#A01E2C"),
        listOf("Outlook", "https://outlook.live.com", "#0078D4"),
        listOf("Яндекс Почта", "https://mail.yandex.ru", "#FC3F1D"),
        listOf("Mail.ru", "https://e.mail.ru", "#005FF9"),
        listOf("iCloud Mail", "https://www.icloud.com/mail", "#3693F3"),
    )

    private const val TOTP_HINT = "Ключ из приложения-аутентификатора или ссылка otpauth://"

    private val account = listOf(
        FieldDef("url", "Сайт / ссылка", action = FieldAction.Url, hint = "https://…"),
        FieldDef("login", "Логин"),
        FieldDef("email", "E-mail"),
        FieldDef("password", "Пароль", secret = true, mono = true, action = FieldAction.Generate),
        FieldDef("phone", "Телефон"),
        FieldDef("totp", "2FA — секретный ключ", secret = true, mono = true, action = FieldAction.Totp, hint = TOTP_HINT),
        FieldDef("recovery", "Резервные коды 2FA", secret = true, multiline = true, mono = true),
        FieldDef("notes", "Заметки", multiline = true),
    )

    private val email = listOf(
        FieldDef("service", "Почтовый сервис", action = FieldAction.Choice),
        FieldDef("url", "Ссылка на почту", action = FieldAction.Url),
        FieldDef("email", "Адрес почты"),
        FieldDef("password", "Пароль", secret = true, mono = true, action = FieldAction.Generate),
        FieldDef("totp", "2FA — секретный ключ", secret = true, mono = true, action = FieldAction.Totp, hint = TOTP_HINT),
        FieldDef("recovery", "Резервные коды 2FA", secret = true, multiline = true, mono = true),
        FieldDef("phone", "Телефон для восстановления"),
        FieldDef("recoveryEmail", "Резервная почта"),
        FieldDef("notes", "Заметки", multiline = true),
    )

    private fun type() = FieldDef("keytype", "Тип", action = FieldAction.Choice, choices = keyTypes)
    private fun notes() = FieldDef("notes", "Заметки", multiline = true)
    private fun fp(label: String = "Отпечаток (SHA-256)") = FieldDef("fingerprint", label, mono = true)

    private val keyCert = listOf(
        type(),
        FieldDef("url", "Где используется / ссылка", action = FieldAction.Url),
        FieldDef("alias", "Имя ключа (alias)", mono = true),
        FieldDef("keypass", "Пароль ключа / хранилища", secret = true, mono = true, action = FieldAction.Generate),
        FieldDef("publickey", "Открытый ключ / сертификат", multiline = true, mono = true, action = FieldAction.KeyFile),
        FieldDef("privatekey", "Закрытый ключ", secret = true, multiline = true, mono = true, action = FieldAction.KeyFile),
        fp(), FieldDef("subject", "Владелец"), FieldDef("issuer", "Издатель"), notes(),
    )

    private val note = listOf(FieldDef("notes", "Текст заметки", secret = true, multiline = true))
    private val media = listOf(FieldDef("notes", "Описание", multiline = true))

    /** Свой набор полей для каждого типа ключа. */
    private val keyFields: Map<String, List<FieldDef>> = mapOf(
        keyTypes[0] to listOf(type(), FieldDef("url", "Домен / где используется", action = FieldAction.Url),
            FieldDef("publickey", "Сертификат (PEM)", multiline = true, mono = true, action = FieldAction.KeyFile),
            FieldDef("privatekey", "Закрытый ключ", secret = true, multiline = true, mono = true, action = FieldAction.KeyFile),
            FieldDef("keypass", "Пароль PFX / ключа", secret = true, mono = true, action = FieldAction.Generate),
            FieldDef("subject", "Владелец (CN)"), FieldDef("issuer", "Издатель"), fp(), notes()),
        keyTypes[1] to listOf(type(), FieldDef("subject", "Владелец (ФИО, ИИН / БИН)"), FieldDef("issuer", "Удостоверяющий центр"),
            FieldDef("keypass", "Пароль ЭЦП", secret = true, mono = true),
            FieldDef("url", "Где используется (eGov, банк, налоговая)", action = FieldAction.Url), fp(), notes()),
        keyTypes[2] to listOf(type(), FieldDef("alias", "Имя ключа (alias)", mono = true),
            FieldDef("keypass", "Пароль хранилища", secret = true, mono = true, action = FieldAction.Generate),
            FieldDef("keypass2", "Пароль ключа (если другой)", secret = true, mono = true),
            FieldDef("subject", "Владелец"), fp("Отпечаток сертификата (SHA-256)"), notes()),
        keyTypes[3] to listOf(type(), FieldDef("url", "Сервер (user@host)", mono = true),
            FieldDef("publickey", "Открытый ключ (ssh-…)", multiline = true, mono = true, action = FieldAction.KeyFile),
            FieldDef("privatekey", "Закрытый ключ", secret = true, multiline = true, mono = true, action = FieldAction.KeyFile),
            FieldDef("keypass", "Парольная фраза", secret = true, mono = true, action = FieldAction.Generate),
            FieldDef("alias", "Комментарий"), fp("Отпечаток"), notes()),
        keyTypes[4] to listOf(type(), FieldDef("email", "E-mail / UID"), FieldDef("keyid", "ID ключа", mono = true),
            FieldDef("publickey", "Открытый ключ", multiline = true, mono = true, action = FieldAction.KeyFile),
            FieldDef("privatekey", "Закрытый ключ", secret = true, multiline = true, mono = true, action = FieldAction.KeyFile),
            FieldDef("keypass", "Парольная фраза", secret = true, mono = true, action = FieldAction.Generate), fp("Отпечаток"), notes()),
        keyTypes[5] to listOf(type(), FieldDef("url", "Сервис / ссылка", action = FieldAction.Url),
            FieldDef("token", "Токен / ключ API", secret = true, mono = true),
            FieldDef("clientid", "ID / Client ID / логин", mono = true),
            FieldDef("secret2", "Secret (если есть)", secret = true, mono = true),
            FieldDef("scope", "Права / доступ"), notes()),
        keyTypes[6] to listOf(type(), FieldDef("product", "Программа / продукт"),
            FieldDef("license", "Лицензионный ключ", secret = true, mono = true),
            FieldDef("email", "Зарегистрирован на"), FieldDef("url", "Где купить / скачать", action = FieldAction.Url), notes()),
    )

    fun fields(k: EntryKind): List<FieldDef> = when (k) {
        EntryKind.Email -> email
        EntryKind.KeyCert -> keyCert
        EntryKind.Note -> note
        EntryKind.Media -> media
        else -> account
    }

    fun fields(e: Entry): List<FieldDef> =
        if (e.kind == EntryKind.KeyCert) keyFields[e["keytype"]] ?: keyCert else fields(e.kind)
}

/** Почтовые сервисы: готовые + свои (в настройках сейфа строками «название\tссылка»). */
object Mail {
    fun custom(d: VaultData): List<List<String>> =
        (d.settings["mailServices"] ?: "").split('\n').map { it.split('\t') }.filter { it.size >= 2 && it[0].isNotEmpty() }.map { listOf(it[0], it[1], "") }

    fun all(d: VaultData): List<List<String>> {
        val all = Kinds.mailPresets.toMutableList()
        for (c in custom(d)) if (all.none { it[0].equals(c[0], ignoreCase = true) }) all.add(c)
        return all
    }

    /** Домены почты → сервис (как на ПК): ящик с пустым полем «Сервис» всё равно попадает в свой сервис. */
    private val domains = listOf(
        listOf("Gmail", "gmail.com", "googlemail.com"),
        listOf("Proton Mail", "proton.me", "protonmail.com", "protonmail.ch", "pm.me"),
        listOf("Tuta Mail", "tuta.com", "tuta.io", "tutamail.com", "tutanota.com", "tutanota.de", "keemail.me"),
        listOf("Outlook", "outlook.com", "hotmail.com", "live.com", "msn.com"),
        listOf("Яндекс Почта", "yandex.ru", "ya.ru", "yandex.com", "yandex.kz", "yandex.by", "yandex.ua"),
        listOf("Mail.ru", "mail.ru", "inbox.ru", "list.ru", "bk.ru", "internet.ru"),
        listOf("iCloud Mail", "icloud.com", "me.com", "mac.com"),
    )

    fun serviceOf(e: Entry): String {
        if (e["service"].isNotEmpty()) return e["service"]
        for (p in Kinds.mailPresets)
            if (e["url"].isNotEmpty() && e["url"].trimEnd('/').equals(p[1], ignoreCase = true)) return p[0]
        val mail = e["email"].trim()
        val at = mail.lastIndexOf('@')
        if (at >= 0) {
            val domain = mail.substring(at + 1).lowercase()
            for (d in domains) if (d.drop(1).contains(domain)) return d[0]
        }
        return ""
    }

    fun colorOf(service: String): String? = Kinds.mailPresets.firstOrNull { it[0] == service }?.get(2)
}
