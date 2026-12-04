// Проверка ядра на компьютере: сейф, созданный Windows-версией (--selftest), читается и пишется побайтно так же.
// Папку с safe.exe передаёт build-android.ps1 (свойство wd.fixture). Пароль — тестового сейфа самопроверки.
package com.whitedawn.safe

import com.whitedawn.safe.core.*
import org.junit.Assert.*
import org.junit.Test
import java.io.File

class CoreTest {
    private val dir = File(System.getProperty("wd.fixture") ?: error("нет wd.fixture"))
    private val password = "new master password 42"
    private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }

    @Test fun pbkdf2MatchesRfcVectors() {
        assertEquals("120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b",
            hex(Crypto.pbkdf2("password".toByteArray(), "salt".toByteArray(), 1, 32)))
        assertEquals("ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43",
            hex(Crypto.pbkdf2("password".toByteArray(), "salt".toByteArray(), 2, 32)))
    }

    @Test fun totpMatchesRfc6238() {
        val p = Totp.parse("otpauth://totp/Test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8")!!
        assertEquals("94287082", Totp.code(p, 59))
        assertNull(Totp.parse("не-ключ!"))
    }

    /** Все эталоны RFC 6238, приложение B: SHA1, SHA256, SHA512, 8 цифр, шаг 30 с. */
    @Test fun totpAllRfc6238Vectors() {
        val keys = listOf("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA",
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA")
        val times = longArrayOf(59, 1111111109, 1111111111, 1234567890, 2000000000, 20000000000)
        val codes = listOf(
            listOf("94287082", "07081804", "14050471", "89005924", "69279037", "65353130"),
            listOf("46119246", "68084774", "67062674", "91819424", "90698825", "77737706"),
            listOf("90693936", "25091201", "99943326", "93441116", "38618901", "47863826"),
        )
        for (a in 0..2) {
            val p = Totp.parse("otpauth://totp/RFC?secret=${keys[a]}&algorithm=${Totp.ALGORITHMS[a]}&digits=8&period=30")!!
            for (t in times.indices) assertEquals("${Totp.ALGORITHMS[a]} T=${times[t]}", codes[a][t], Totp.code(p, times[t]))
        }
    }

    @Test fun totpParamsAndBuild() {
        val p = Totp.parse("JBSWY3DPEHPK3PXP")!!
        assertEquals("SHA1", p.algorithm); assertEquals(6, p.digits); assertEquals(30, p.period); assertEquals("JBSWY3DPEHPK3PXP", p.secret)
        assertNull(Totp.parse("otpauth://hotp/X?secret=JBSWY3DPEHPK3PXP&counter=1"))
        assertNull(Totp.parse("otpauth://totp/X?secret=JBSWY3DPEHPK3PXP&algorithm=MD5"))
        assertNull(Totp.parse("otpauth://totp/X?secret=JBSWY3DPEHPK3PXP&digits=4"))
        val built = Totp.build("jbsw y3dp ehpk 3pxp", "SHA256", 8, 60, "Binance:me@mail.com")!!
        // та же строка, что строит Windows-версия (Uri.EscapeDataString): поле одинаково на ПК и телефоне
        assertEquals("otpauth://totp/Binance:me%40mail.com?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256&digits=8&period=60", built)
        val b = Totp.parse(built)!!
        assertEquals("SHA256", b.algorithm); assertEquals(8, b.digits); assertEquals(60, b.period); assertEquals("Binance:me@mail.com", b.label)
        assertEquals("JBSWY3DPEHPK3PXP", Totp.build("JBSWY3DPEHPK3PXP", "SHA1", 6, 30, "x"))
        assertNull(Totp.build("не ключ", "SHA1", 6, 30, "x"))
        assertEquals("1234 5678", Totp.pretty("12345678"))
    }

    @Test fun readsWindowsVaultByteForByte() {
        val payload = ExeFile.split(File(dir, "safe.exe").readBytes()).payload!!
        val (plain, keys, _) = VaultCodec.decrypt(payload, password, null)
        val d = Serializer.read(plain)
        assertTrue("записи есть", d.entries.size >= 2)
        assertTrue("журнал есть", d.journal.isNotEmpty())
        assertTrue("метки удаления есть", d.deleted.isNotEmpty())
        assertArrayEquals("запись обратно — те же байты", plain, Serializer.write(d))
        keys.wipe()
    }

    @Test fun wrongPasswordRejected() {
        val payload = ExeFile.split(File(dir, "safe.exe").readBytes()).payload!!
        try { VaultCodec.decode(payload, "wrong password 123"); fail() } catch (e: WrongPassword) { }
    }

    @Test fun syncPhoneWithFlashBothWays() {
        val exe = File(dir, "safe.exe").readBytes()
        val phone = Session.open(Session.payloadOf(exe), password, "Телефон тест")
        // на телефоне: новая запись и правка
        val p1 = Entry(kindCode = EntryKind.Account.code).apply { title = "С телефона"; this["password"] = "phone-pass-1" }
        phone.data.entries.add(p1)
        val edited = phone.data.entries.first()
        edited.title = edited.title + " (тел)"
        val local = phone.commit()
        assertTrue(phone.data.journal.any { it.device == "Телефон тест" && it.action == ChangeAction.Added })

        // на флешке тем временем добавили запись на ПК
        val parts = ExeFile.split(exe)
        val pc = VaultCodec.decode(parts.payload!!, password)
        val f1 = Entry(kindCode = EntryKind.Note.code).apply { title = "С ПК" }
        pc.data.entries.add(f1)
        val flash = ExeFile.compose(parts.program, VaultCodec.encode(pc.data, pc.keys, pc.programHash))

        val r = phone.syncWith(flash, null, "флешка")
        assertEquals(1, r.report.addedHere)
        assertEquals(1, r.report.addedThere)
        assertEquals(1, r.report.changedThere)
        assertTrue(phone.data.entries.any { it.id == f1.id })

        val back = VaultCodec.decode(ExeFile.split(r.otherFile).payload!!, password)
        assertTrue(back.data.entries.any { it.id == p1.id && it["password"] == "phone-pass-1" })
        assertTrue(back.data.journal.any { it.device == "Телефон тест" })
        assertArrayEquals("программа на флешке не тронута", parts.program, ExeFile.split(r.otherFile).program)
        assertTrue(VaultCodec.decode(r.herePayload, password).data.entries.any { it.id == f1.id })
        assertTrue(local.isNotEmpty())

        // повторная синхронизация — менять нечего
        assertTrue(phone.syncWith(r.otherFile, null, "флешка").report.nothingToDo)

        // файл для проверки Windows-версией (build-android.ps1 открывает его через --selftest)
        File(dir, "kotlin-out.exe").writeBytes(r.otherFile)
    }

    @Test fun syncFileCreatedAndMerged() {
        val phone = Session.open(Session.payloadOf(File(dir, "safe.exe").readBytes()), password, "Телефон тест")
        val created = phone.syncWith(null, null, Session.SYNC_FILE)
        assertTrue("файл — только данные, без программы", VaultCodec.looksValid(created.otherFile))
        assertEquals(phone.data.entries.size, created.report.addedThere)

        // на ПК в файл добавили запись
        val pc = VaultCodec.decode(created.otherFile, password)
        val f1 = Entry(kindCode = EntryKind.Account.code).apply { title = "С ПК через wdsync" }
        pc.data.entries.add(f1)
        val r = phone.syncWith(VaultCodec.encode(pc.data, pc.keys, pc.programHash), null, Session.SYNC_FILE)
        assertEquals(1, r.report.addedHere)
        assertTrue(VaultCodec.looksValid(r.otherFile))
        File(dir, "kotlin-out.wdsync").writeBytes(r.otherFile)
    }

    @Test fun timeZonesDoNotBreakMerge() {
        val phone = Session.open(Session.payloadOf(File(dir, "safe.exe").readBytes()), password, "Телефон тест")
        val file = phone.syncWith(null, null, Session.SYNC_FILE).otherFile
        // «ПК» на 5 ч впереди правит запись через минуту после телефона — правка ПК новее и должна победить
        val pc = VaultCodec.decode(file, password)
        pc.data.settings["utcOffset"] = (Zone.nowMinutes + 300).toString()
        for (e in pc.data.entries) { e.created += 300 * Ticks.MINUTE; e.modified += 300 * Ticks.MINUTE }
        val target = phone.data.entries.first()
        phone.data.entries.first()["password"] = "phone-first"
        phone.commit()
        val pe = pc.data.entries.first { it.id == target.id }
        pe["password"] = "pc-later"
        pe.modified = Ticks.now() + 300 * Ticks.MINUTE + Ticks.MINUTE
        val pcTime = pe.modified
        val r = phone.syncWith(VaultCodec.encode(pc.data, pc.keys, pc.programHash), null, Session.SYNC_FILE)
        assertEquals("pc-later", phone.data.entries.first { it.id == target.id }["password"])
        val back = VaultCodec.decode(r.otherFile, password).data.entries.first { it.id == target.id }
        assertEquals("в файле ПК время осталось в его поясе", pcTime, back.modified)
        assertTrue(phone.syncWith(r.otherFile, null, Session.SYNC_FILE).report.nothingToDo)
    }

    @Test fun phoneOpensVaultWrittenInOtherZone() {
        val pc = VaultCodec.decode(Session.payloadOf(File(dir, "safe.exe").readBytes()), password)
        pc.data.settings["utcOffset"] = (Zone.nowMinutes + 300).toString()   // ПК на 5 ч впереди
        val created = pc.data.entries.first().created
        val file = VaultCodec.encode(pc.data, pc.keys, pc.programHash)
        val phone = Session.open(file, password, "Телефон тест")
        assertEquals("время переведено в пояс телефона", created - 300 * Ticks.MINUTE, phone.data.entries.first().created)
        val r = phone.syncWith(file, null, Session.SYNC_FILE)
        assertTrue("без правок синхронизировать нечего", r.report.nothingToDo)
        assertEquals("в файле ПК время осталось в его поясе", created, VaultCodec.decode(r.otherFile, password).data.entries.first().created)
    }

    @Test fun trashKeepsDeletedAndRestores() {
        val phone = Session.open(Session.payloadOf(File(dir, "safe.exe").readBytes()), password, "Телефон тест")
        val victim = phone.data.entries.first()
        phone.data.entries.remove(victim)
        val saved = phone.commit()
        assertTrue("удалённая — в корзине", phone.data.trash.any { it.entry.id == victim.id })
        assertTrue("корзина сохраняется", VaultCodec.decode(saved, password).data.trash.any { it.entry.id == victim.id })
        TrashBin.restore(phone.data, phone.data.trash.first { it.entry.id == victim.id })
        phone.commit()
        assertTrue(phone.data.entries.any { it.id == victim.id } && phone.data.trash.none { it.entry.id == victim.id } && victim.id !in phone.data.deleted)

        // удалили «на ПК» — после синхронизации запись в корзине телефона
        val file = phone.syncWith(null, null, Session.SYNC_FILE).otherFile
        val pc = VaultCodec.decode(file, password)
        pc.data.entries.removeAll { it.id == victim.id }; pc.data.deleted[victim.id] = Ticks.now()
        val r = phone.syncWith(VaultCodec.encode(pc.data, pc.keys, pc.programHash), null, Session.SYNC_FILE)
        assertEquals(1, r.report.deletedHere)
        assertTrue(phone.data.trash.any { it.entry.id == victim.id })
    }

    @Test fun clockSkewStopsSync() {
        val phone = Session.open(Session.payloadOf(File(dir, "safe.exe").readBytes()), password, "Телефон тест")
        val file = phone.syncWith(null, null, Session.SYNC_FILE).otherFile
        val pc = VaultCodec.decode(file, password)
        pc.data.entries.first()["password"] = "future-from-kotlin-test"; pc.data.entries.first().modified = Ticks.now() + 180 * Ticks.MINUTE
        val future = VaultCodec.encode(pc.data, pc.keys, pc.programHash)
        try { phone.syncWith(future, null, Session.SYNC_FILE); fail("должна быть ошибка часов") } catch (e: ClockSkew) { assertTrue(e.minutes >= 170) }
        assertEquals(1, phone.syncWith(future, null, Session.SYNC_FILE, allowClockSkew = true).report.changedHere)
    }

    @Test fun pinMarkLayerRoundTrips() {
        val exe = File(dir, "safe.exe").readBytes()
        val payload = Session.payloadOf(exe)
        val s = Session.openWith(payload, password, null, null, "Телефон тест")
        s.setPin("246813", "Белый рассвет над городом", 7, "Рассвет", "белый рассвет")
        val withMark = s.commit()
        assertTrue("блок метки дописан", MarkCodec.hasMark(withMark))
        assertTrue("данные по-прежнему читаются", VaultCodec.decode(withMark, password).data.entries.isNotEmpty())
        val m = MarkCodec.tryOpen(withMark, "246813")!!
        assertEquals("Рассвет", m.name); assertEquals(7, m.pattern); assertFalse(m.duress)
        assertNull("неверный ПИН не открывает", MarkCodec.tryOpen(withMark, "000000"))
        assertEquals("секретное слово возвращает ПИН", "246813", RecCodec.tryOpen(withMark, "белый рассвет"))
        assertNull("неверное слово не возвращает ПИН", RecCodec.tryOpen(withMark, "не то"))

        // счётчик входов
        val s2 = Session.openWith(withMark, password, MarkCodec.tryOpen(withMark, "246813"), "246813", "Телефон тест")
        s2.recordLogin(PinAttempt.OK)
        val saved = s2.commit()
        assertEquals(1, MarkCodec.tryOpen(saved, "246813")!!.loginCount)

        // подставной ПИН → подставной сейф, реальные данные не трогаются
        val s3 = Session.openWith(saved, password, MarkCodec.tryOpen(saved, "246813"), "246813", "Телефон тест")
        val fake = VaultData().apply { entries.add(Entry(kindCode = EntryKind.Account.code).apply { title = "Почта" }) }
        s3.setDuressPin("999000", fake)
        val saved2 = s3.commit()
        val dmk = MarkCodec.tryOpen(saved2, "999000")!!
        assertTrue("подставной блок открывается своим ПИНом", dmk.duress)
        assertNotNull("обычный ПИН по-прежнему работает", MarkCodec.tryOpen(saved2, "246813"))
        val dur = Session.openDuress(saved2, dmk, "999000", "Телефон тест")
        assertTrue(dur.isDuress); assertEquals(1, dur.data.entries.size); assertEquals("Почта", dur.data.entries[0].title)
        dur.data.entries.add(Entry(kindCode = EntryKind.Note.code).apply { title = "Заметка 2" })
        val saved3 = dur.commit()
        val real = Session.openWith(saved3, password, MarkCodec.tryOpen(saved3, "246813"), "246813", "Телефон тест")
        assertTrue("реальные данные не изменились", real.data.entries.none { it.title == "Заметка 2" })
        val dur2 = Session.openDuress(saved3, MarkCodec.tryOpen(saved3, "999000")!!, "999000", "Телефон тест")
        assertTrue("правка подставного сохранилась отдельно", dur2.data.entries.any { it.title == "Заметка 2" })

        // журнал подставного сейфа без «под принуждением»
        dur2.recordLogin(PinAttempt.DURESS)
        val saved4 = dur2.commit()
        assertTrue("журнал подставного выглядит обычным", MarkCodec.tryOpen(saved4, "999000")!!.attempts.none { it.kind == PinAttempt.DURESS })

        // синхронизация телефона прямо в .exe с ПИН-слоем ПК: слой ПК сохраняется
        val parts = ExeFile.split(File(dir, "safe.exe").readBytes())
        val flashExe = ExeFile.compose(parts.program, saved2)
        val phoneS = Session.open(Session.payloadOf(File(dir, "safe.exe").readBytes()), password, "Телефон тест")
        val back = ExeFile.split(phoneS.syncWith(flashExe, null, "флешка").otherFile).payload!!
        assertNotNull("ПИН ПК в .exe на флешке сохранён", MarkCodec.tryOpen(back, "246813"))
        assertEquals("восстановление ПК в .exe сохранено", "246813", RecCodec.tryOpen(back, "белый рассвет"))

        // подставной сейф не пишет на устройство и не выдаёт себя текстом ошибки
        try { dur2.syncWith(null, null, "флешка"); fail("должна быть ошибка") }
        catch (e: java.io.IOException) { assertFalse("без слова «подставной»", e.message!!.contains("подстав")) }

        // кто-то вырезал первый слой — после входа мастер-паролем это видно; без вырезания тревоги нет
        assertFalse("слой на месте — тревоги нет", real.pinLayerMissing)
        val cutSes = Session.open(Session.dataBlock(saved3), password, "Телефон тест")
        assertTrue("вырезанный ПИН-слой замечен", cutSes.pinLayerMissing)
        assertFalse("на другом устройстве ложной тревоги нет", Session.open(Session.dataBlock(saved3), password, "Другой телефон").pinLayerMissing)

        // новый ПИН не может совпасть с подставным; смена метки снимает подставной ПИН
        assertTrue("совпадение с подставным замечено", real.clashesWithDuress("999000") && !real.clashesWithDuress("135792"))
        assertFalse("метка та же — подставной остаётся", real.setPin("246813", real.mark!!.phrase, real.mark!!.pattern, real.mark!!.name, "белый рассвет"))
        assertTrue(real.hasDuressPin)
        assertTrue("метка изменилась — подставной снят", real.setPin("246813", "Другая фраза", real.mark!!.pattern, real.mark!!.name, "белый рассвет"))
        assertFalse(real.hasDuressPin)

        // убрать ПИН — блоков метки нет, данные целы, отметка снята
        real.removePin()
        val cleaned = real.commit()
        assertFalse("метки нет", MarkCodec.hasMark(cleaned))
        assertTrue("данные целы", VaultCodec.decode(cleaned, password).data.entries.isNotEmpty())
        assertFalse("после снятия ПИНа тревоги нет", Session.open(cleaned, password, "Телефон тест").pinLayerMissing)
    }

    @Test fun bigVaultStreamsThroughFiles() {
        // сейф с крупным вложением: пишется и читается потоком через файлы, формат — побайтно прежний
        val payload = Session.payloadOf(File(dir, "safe.exe").readBytes())
        val s = Session.open(payload, password, "Телефон тест")
        val big = ByteArray(40 shl 20).also { java.util.Random(7).nextBytes(it) }
        s.data.entries.add(Entry(kindCode = EntryKind.Media.code).apply { title = "Большое"; files.add(Attachment("video.mp4", big)) })
        s.setPin("246813", "фраза", 3, "Имя", "слово тест")
        val f = File.createTempFile("wd-big", ".wdv")
        try {
            f.outputStream().buffered().use { s.commitTo(it) }
            val p = Payload.locate(Source.of(f))!!
            assertFalse(p.isExe)
            // старый (по массиву) разбор читает потоковую запись — формат тот же
            val (plain, k2, _) = VaultCodec.decrypt(f.readBytes(), password, null)
            assertArrayEquals("сериализация побайтно как раньше", plain, Serializer.write(Serializer.read(plain)))
            k2.wipe()
            val m = MarkCodec.tryOpenIn(p.tail(), "246813")!!
            assertEquals("Имя", m.name)
            assertEquals("246813", RecCodec.tryOpenIn(p.tail(), "слово тест"))
            val back = Session.openFrom(p, password, m, "246813", "Телефон тест")
            val got = back.data.entries.first { it.title == "Большое" }.files[0].data
            assertArrayEquals("вложение 40 МБ цело", Crypto.sha256(big), Crypto.sha256(got))
            assertTrue("ПИН-слой прочитан из хвоста", back.hasSecret)

            // синхронизация в .exe потоком: программа и ПИН-слой того .exe сохраняются
            val parts = ExeFile.split(File(dir, "safe.exe").readBytes())
            val exe = File.createTempFile("wd-big", ".exe")
            try {
                exe.writeBytes(ExeFile.compose(parts.program, payload))
                val other = Payload.locate(Source.of(exe))!!
                assertTrue(other.isExe)
                val plan = back.syncFrom(other, null, "флешка")
                val here = File.createTempFile("wd-here", ".wdv")
                try {
                    here.outputStream().buffered().use { plan.writeHere(it) }
                    val newExe = java.io.ByteArrayOutputStream().also { plan.writeThere(it) }.toByteArray()
                    plan.close()
                    val sp = ExeFile.split(newExe)
                    assertArrayEquals("программа .exe не тронута", parts.program, sp.program)
                    val fromFlash = VaultCodec.decode(sp.payload!!, password)
                    assertTrue("большое вложение дошло до флешки", fromFlash.data.entries.any { e -> e.title == "Большое" && e.files[0].data.size == big.size })
                    assertNotNull("метка телефона осталась у телефона", MarkCodec.tryOpenIn(Payload.locate(Source.of(here))!!.tail(), "246813"))
                } finally { here.delete() }
            } finally { exe.delete() }
        } finally { f.delete() }
    }

    @Test fun mailServiceFromAddress() {
        fun svc(addr: String) = Mail.serviceOf(Entry(kindCode = EntryKind.Email.code).apply { this["email"] = addr })
        assertEquals("Gmail", svc("river.stone82@gmail.com"))
        assertEquals("Tuta Mail", svc("blue.kettle@tutamail.com"))
        assertEquals("Proton Mail", svc("Me@Proton.Me"))
        assertEquals("", svc("x@example.org"))
    }

    @Test fun totpKeyFromTextFile() {
        assertEquals("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP", Totp.findInText("Secret key: jbsw y3dp ehpk 3pxp jbsw y3dp ehpk 3pxp\r\nи ещё текст"))
        assertEquals("otpauth://totp/Site:me?secret=JBSWY3DPEHPK3PXP&issuer=Site",
                     Totp.findInText("{\"uri\":\"otpauth:\\/\\/totp\\/Site:me?secret=JBSWY3DPEHPK3PXP&issuer=Site\"}"))
        assertEquals("JBSWY3DPEHPK3PXP", Totp.findInText("ключ: JBSWY3DPEHPK3PXP"))
        assertNull(Totp.findInText("login: rover\npassword: Qwerty12345 hello world"))
        assertEquals("1234 5678\n2345 6789\n3456 7890\n4567 8901",
                     Totp.findBackupCodes("BACKUP VERIFICATION CODES\r\n1. 1234 5678\r\n2. 2345 6789\r\n3. 3456 7890\r\n4. 4567 8901\r\nrover@gmail.com\r\n"))
        assertNull(Totp.findBackupCodes("hello\nworld\npassword\n12\n"))
        assertEquals("4821 9930\n1175 6602\n3390 1847\n8456 2219\n7713 0485",
                     Totp.findBackupCodes("Резервные коды Google\n1. 4821 9930\nз. 3390 1847\n5. 7713 0485\nсохраните их\n2. 1175 6602\n4. 8456 2219\n"))
        assertEquals("4821 9930\n1175 6602\n3390 1847\n8456 2219",
                     Totp.findBackupCodes("1. 4821 9930   2. 1175 6602\n3. 3390 1847   4. 8456 2219\n"))
    }

    /** Телефон без ПИНа берёт ПИН-слой с .exe ПК при синхронизации; снятый на телефоне ПИН не возвращается. */
    @Test fun phoneAdoptsPinLayerFromPc() {
        val exe = File(dir, "safe.exe").readBytes()
        val parts = ExeFile.split(exe)
        val pc = Session.openWith(parts.payload!!, password, null, null, "ПК тест")
        pc.setPin("135790", "Метка ПК", 3, "ПК", "слово")
        val pcExe = ExeFile.compose(parts.program, pc.commit())

        val phone = Session.openWith(Session.dataBlock(parts.payload!!), password, null, null, "Телефон тест")
        val plan = phone.syncFrom(Payload.locate(Source.of(pcExe)), null, "WhiteDawnSafe.exe")
        val here = java.io.ByteArrayOutputStream().also { plan.writeHere(it) }.toByteArray()
        plan.close()
        assertTrue("телефон сообщает о переносе", phone.pinAdopted)
        val m = MarkCodec.tryOpen(here, "135790")
        assertNotNull("телефон спросит ПИН ПК", m)
        assertEquals("ПК", m!!.name)
        assertEquals("секретное слово тоже перенесено", "135790", RecCodec.tryOpen(here, "слово"))

        // то же через WhiteDawn.wdsync (данные + ПИН-слой ПК, без программы) — основной файл синхронизации
        val wdsync = pc.commit()
        val phoneW = Session.openWith(Session.dataBlock(parts.payload!!), password, null, null, "Телефон тест")
        val planW = phoneW.syncFrom(Payload.locate(Source.of(wdsync)), null, Session.SYNC_FILE)
        val hereW = java.io.ByteArrayOutputStream().also { planW.writeHere(it) }.toByteArray()
        val thereW = java.io.ByteArrayOutputStream().also { planW.writeThere(it) }.toByteArray()
        planW.close()
        assertTrue("из .wdsync ПИН тоже берётся", phoneW.pinAdopted)
        assertNotNull("телефон спросит ПИН ПК", MarkCodec.tryOpen(hereW, "135790"))
        assertNotNull("телефон не стёр ПИН-слой в .wdsync", MarkCodec.tryOpen(thereW, "135790"))
        assertTrue(VaultCodec.decode(thereW, password).data.entries.isNotEmpty())

        // вход с ПИНом, потом ПИН сняли на телефоне — следующая синхронизация его не возвращает
        val s2 = Session.openWith(here, password, m, "135790", "Телефон тест")
        s2.removePin()
        val plan2 = s2.syncFrom(Payload.locate(Source.of(pcExe)), null, "WhiteDawnSafe.exe")
        val here2 = java.io.ByteArrayOutputStream().also { plan2.writeHere(it) }.toByteArray()
        plan2.close()
        assertFalse(s2.pinAdopted)
        assertFalse("снятый ПИН не вернулся", MarkCodec.hasMark(here2))
    }

    /** Перенос 2FA из Aegis: эталон scrypt (RFC 7914), открытый и зашифрованный экспорт, раскладка по записям — как в Windows-версии. */
    @Test fun aegisExportImports() {
        fun hx(b: ByteArray) = b.joinToString("") { "%02x".format(it) }
        assertEquals("fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b3731622eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640",
                     hx(Scrypt.derive("password".toByteArray(), "NaCl".toByteArray(), 1024, 8, 16, 64)))

        val dbJson = "{\"version\":2,\"entries\":[" +
            "{\"type\":\"totp\",\"name\":\"orbit.fox@proton.me\",\"issuer\":\"nimbushost\",\"note\":\"\",\"info\":{\"secret\":\"JBSWY3DPEHPK3PXP\",\"algo\":\"SHA1\",\"digits\":6,\"period\":30}}," +
            "{\"type\":\"totp\",\"name\":\"me\",\"issuer\":\"GitHub\",\"note\":\"рабочий\",\"info\":{\"secret\":\"KRSXG5CTMVRXEZLU\",\"algo\":\"SHA256\",\"digits\":8,\"period\":30}}," +
            "{\"type\":\"steam\",\"name\":\"s\",\"issuer\":\"Steam\",\"info\":{\"secret\":\"KRSXG5CTMVRXEZLV\",\"algo\":\"SHA1\",\"digits\":5,\"period\":30}}]}"
        val d = VaultData()
        val host = Entry(kindCode = EntryKind.Account.code).apply { title = "Сервер nimbushost"; this["login"] = "orbit.fox@proton.me"; this["url"] = "https://nimbushost.com/" }
        d.entries.add(host)
        val plain = ("{\"version\":1,\"header\":{\"slots\":null,\"params\":null},\"db\":$dbJson}").toByteArray()
        assertTrue(Aegis.looks(plain)); assertFalse(Aegis.encrypted(plain))
        val items = Aegis.read(plain, null)
        val plan = Aegis.plan(d, items)
        assertEquals(3, items.size)
        assertTrue("кнопка у поля 2FA узнаёт свою запись", Aegis.matches(host, items[0]) && !Aegis.matches(host, items[1]))
        assertSame("nimbushost — в свою запись", host, plan[0].target); assertFalse(plan[0].isNew)
        assertTrue(plan[1].isNew); assertEquals("GitHub", plan[1].target!!.title); assertEquals(8, Totp.parse(plan[1].item.value)!!.digits)
        assertNotNull("Steam пропущен", plan[2].skip)
        assertEquals(2, Aegis.apply(d, plan))
        assertEquals("JBSWY3DPEHPK3PXP", host["totp"]); assertEquals(2, d.entries.size)
        assertTrue("повторно переносить нечего", Aegis.plan(d, items).all { it.skip != null })

        // зашифрованный экспорт
        val rnd = java.security.SecureRandom()
        val master = ByteArray(32).also { rnd.nextBytes(it) }; val salt = ByteArray(32).also { rnd.nextBytes(it) }
        val kn = ByteArray(12).also { rnd.nextBytes(it) }; val dn = ByteArray(12).also { rnd.nextBytes(it) }
        val slotKey = Scrypt.derive("пароль aegis".toByteArray(), salt, 1024, 8, 1, 32)
        val (kct, ktag) = Aegis.gcmSeal(slotKey, kn, master)
        val (dct, dtag) = Aegis.gcmSeal(master, dn, dbJson.toByteArray())
        val enc = ("{\"version\":1,\"header\":{\"slots\":[{\"type\":2,\"key\":\"00\",\"key_params\":{\"nonce\":\"00\",\"tag\":\"00\"}}," +
            "{\"type\":1,\"key\":\"${hx(kct)}\",\"key_params\":{\"nonce\":\"${hx(kn)}\",\"tag\":\"${hx(ktag)}\"},\"n\":1024,\"r\":8,\"p\":1,\"salt\":\"${hx(salt)}\"}]," +
            "\"params\":{\"nonce\":\"${hx(dn)}\",\"tag\":\"${hx(dtag)}\"}},\"db\":\"${java.util.Base64.getEncoder().encodeToString(dct)}\"}").toByteArray()
        assertTrue(Aegis.encrypted(enc))
        val wrong = try { Aegis.read(enc, "не тот"); null } catch (e: AegisException) { e.message }
        assertTrue(wrong!!.startsWith("Неверный"))
        val ei = Aegis.read(enc, "пароль aegis")
        assertEquals(3, ei.size); assertEquals("рабочий", ei[1].note); assertEquals("JBSWY3DPEHPK3PXP", ei[0].value)
    }

    @Test fun generatorAvoidsLookAlikes() {
        val g = Passwords.generate(24)
        assertEquals(24, g.length)
        assertTrue(g.none { it in "Il1O0" })
    }
}
