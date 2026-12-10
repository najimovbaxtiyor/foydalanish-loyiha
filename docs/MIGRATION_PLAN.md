# Integrex (FIM) — Eski `%LOCALAPPDATA%\FIM` ma'lumotlarini `%LOCALAPPDATA%\Integrex` ga xavfsiz migratsiya qilish rejasi

## Maqsad

Ilovaning ma'lumotlar katalogi `%LOCALAPPDATA%\FIM` dan `%LOCALAPPDATA%\Integrex` ga o‘tkazilganda mavjud etalonlar (`baseline`), hodisalar jurnali (`events`), DPAPI bilan himoyalangan HMAC kaliti (`security.key.dpapi`), jurnal himoya belgisi (`fim.db.event.guard`) va SHA-256 zaxira nusxalari (`backups/`) yo‘qolmasligi hamda kriptografik bog‘liqligi buzilmasligi kerak.

**Muhim tamoyil:** Eski `%LOCALAPPDATA%\FIM` jildi avtomatik tarzda ko‘chirilmaydi, o‘chirilmaydi va yangi bo‘sh baza bilan almashtirilmaydi. Migratsiya faqat foydalanuvchi tasdig‘i bilan, nusxa olish va yaxlitlikni tekshirish orqali bajarilishi lozim.

## Nima uchun oddiy fayl ko‘chirish yetarli emas?

1. **`fim.db.event.guard` manzilga bog‘langan**:
   `fim.db.event.guard` ichida `{"version": 1, "database": "<asl fim.db manzili>"}` HMAC bilan imzolangan. Agar `fim.db` va `.event.guard` shunchaki yangi jildga ko‘chirilsa, `Database._verify_event_guard()` manzil mos kelmagani sababli rad etadi.
2. **SQLite WAL tranzaksiyalari**:
   `fim.db-wal` va `fim.db-shm` fayllarida hali asosiy `fim.db` fayliga yozilmagan tranzaksiyalar bo‘lishi mumkin. Oddiy fayl nusxasi o‘rniga `sqlite3.Connection.backup()` usulidan foydalanish shart.
3. **DPAPI kaliti foydalanuvchiga bog‘langan**:
   `security.key.dpapi` ayni Windows foydalanuvchisi profilida ochiladi (`CryptUnprotectData`).
4. **Faol fon jarayoni va Task Scheduler**:
   Eski `FIM` fon jarayoni (`worker.pid`) yoki `FIM Fon Kuzatuvi` vazifasi ishlayotgan bo‘lsa, migratsiyadan oldin to‘xtatilishi kerak.

## Bosqichma-bosqich xavfsiz migratsiya tartibi

### 1-bosqich — Tayyorgarlik va to‘xtatish
1. Ochilgan FIM/Integrex grafik oynasi va fon kuzatuvini (`Fon kuzatuvini töxtatiş`) to‘liq to‘xtating.
2. Eski ma’lumotlar joylashgan `%LOCALAPPDATA%\FIM` jildining to‘liq ehtiyot nusxasini (read-only/arxiv sifatida) alohida joyga saqlab qo‘ying.
3. Migratsiya tugamaguncha `%LOCALAPPDATA%\FIM` jildini o‘chirmang.

### 2-bosqich — Eski ma’lumotlarni tekshirish va zaxira olish
1. Eski baza (`%LOCALAPPDATA%\FIM\fim.db`) va kalit (`%LOCALAPPDATA%\FIM\security.key.dpapi`) ustida etalon (`verify_baseline_integrity`) hamda jurnal (`verify_event_integrity`) yaxlitligini tekshiring.
2. `.fimbackup` himoyalangan zaxira arxivini yarating va `python run.py --zaxirani-tekşir <arxiv>` buyrug‘i bilan tasdiqlang.

### 3-bosqich — Yangi `%LOCALAPPDATA%\Integrex` jildiga xavfsiz o‘tkazish
1. Agar `%LOCALAPPDATA%\Integrex\fim.db` allaqachon mavjud bo‘lsa, ustidan avtomatik yozmang — foydalanuvchidan tasdiq so‘rang yoki jarayonni to‘xtating.
2. `%LOCALAPPDATA%\Integrex` katalogini yarating va Windows ACL (`icacls`) ni joriy foydalanuvchi hamda `SYSTEM` bilan cheklang.
3. `security.key.dpapi` ni yangi jildga nusxalang, ACL qo‘llang va DPAPI orqali ochilishini tekshiring.
4. `sqlite3` online `backup()` orqali `%LOCALAPPDATA%\FIM\fim.db` ni `%LOCALAPPDATA%\Integrex\fim.db` ga ko‘chiring (`PRAGMA integrity_check` bilan).
5. Yangi `Database` obyekti orqali:
   - `verify_baseline_integrity()` ni tekshiring (`baseline_hmac` eski kalit bilan mos bo‘lishi kerak);
   - yangi `fim.db` manzili uchun `fim.db.event.guard` ni ayni kalit bilan qayta imzolang (`_write_event_guard()`);
   - `verify_event_integrity()` muvaffaqiyatli o‘tishini tasdiqlang.
6. `%LOCALAPPDATA%\FIM\backups` ichidagi SHA-256 `.bin` fayllarini `%LOCALAPPDATA%\Integrex\backups` ga nusxalang va har bir faylning SHA-256 xeshini tekshiring.

### 4-bosqich — Avtomatik ishga tushirish va yakuniy tekshiruv
1. Agar Windows Task Scheduler'da eski vazifa (`FIM Fon Kuzatuvi`) bo‘lsa, ilova orqali qayta yarating (`schtasks.exe` endi yangi `run.py --fon-kuzatuvi` va `%LOCALAPPDATA%\Integrex` bilan ishlaydi).
2. Ilovani ishga tushirib `F8` (**Yaxlitlikni tekshirish**) orqali etalon va jurnal holati **Ishonchli** ekanini tasdiqlang.
3. Yangi muhit barqaror ishlashi tasdiqlangandan keyingina `%LOCALAPPDATA%\FIM` jildini foydalanuvchi qarori bilan arxivga olish yoki tozalash mumkin.

## Orqaga qaytarish (Rollback)
Agar migratsiya davomida biror xatolik yuz bersa:
- `%LOCALAPPDATA%\FIM` o‘zgarmagan holda qolgani uchun hech qanday ma’lumot yo‘qolmaydi.
- Chala yaratilgan `%LOCALAPPDATA%\Integrex` jildi tozalanib, eski holatdan foydalanishni davom ettirish mumkin.
