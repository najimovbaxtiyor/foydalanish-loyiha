# FIM — Fayl yaxlitligini nazorat qiliş tizimi (Integrex)

**Foydalaniş qöllanmasi:** [Dasturdan foydalaniş böyiça batafsil qöllanma](docs/FOYDALANISH_QOLLANMASI.md). Qöllanma dastur içida yuqori öng burçakdagi **?** tugmasi yoki **F1** orqali ham oçiladi.  
**Migratsiya rejasi:** [Eski `%LOCALAPPDATA%\FIM` ma'lumotlarini `%LOCALAPPDATA%\Integrex` ga xavfsiz o'tkazish rejasi](docs/MIGRATION_PLAN.md).

## Loyiha haqida

Integrex (FIM) — Windows 10/11 tizimida tanlangan jildlardagi fayllar yaxlitligini nazorat qiliş desktop dasturi. U fayllarning SHA-256 xeşlarini hisoblaydi, işonçli boşlanğiç holatni etalon sifatida saqlaydi va keyingi özgarişlarni aniqlaydi.

Dastur yangi fayl yaratilişi, fayl özgartirilişi, öçirilişi yoki joyi almaştirilişini nazorat jurnaliga qayd etadi. Jiddiy va yuqori xavfli hodisalarda foydalanuvçini ogohlantiradi. Etalon yaratilgan paytda saqlangan zaxira nusxasini foydalanuvçi roziligi bilan tiklaş imkoniyati mavjud.

## Asosiy imkoniyatlar

- Fayllarni SHA-256 yordamida xeşlaş; katta fayllarni xotiraga töliq yuklamasdan bölaklab tekşiriş.
- Jildlarni içki jildlari bilan birga tekşiriş; ramziy havola va maxsus yönaltirilgan manzillarni xavfsizlik sababli rad etiş.
- Etalon ma'lumotlarini HMAC-SHA256 bilan imzolaş va yaxlitligini tekşiriş.
- Windows DPAPI orqali maxfiy kalitni joriy foydalanuvçi profiliga boğlab himoyalaş.
- Fayl va jild yaratilişi, özgarişi, öçirilişi va köçirilişini haqiqiy vaqtda kuzatiş.
- Hodisalarni özaro imzolangan nazorat jurnalida saqlaş.
- JIDDIY, YUQORI, ÖRTA va PAST xavf darajalarini körsatiş.
- Bir xil xavfli hodisalar uçun takroriy ogohlantirişlarni çeklaş.
- Etalon yaratilganda fayllarning tekşirilgan zaxira nusxalarini tayyorlaş.
- SQLite ma'lumotlar bazasi, DPAPI kaliti va jurnal himoya belgisini HMAC imzoli alohida `.fimbackup` arxiviga saqlaş.
- F9 yoki `python run.py --zaxirani-tekşir` (`--zaxirani-tekshir`) buyruği bilan himoyalangan zaxira arxivini tekşiriş; tekşiruv arxivdagi DPAPI kalitidan foydalanadi.
- Fon va oyna kuzatuvi kutilmaganda töxtaşini aniqlaş, boşqaruv amallarini nazorat jurnaliga yoziş.
- Kuzatuvçi foydalanuvçi, kompyuter va jarayon raqamini qayd etiş; faylni özgartirgan taşqi dastur yoki şaxsni Windows auditisiz tasdiqlamaslik.
- Foydalanuvçi roziligi bilan faylni etalondagi holatiga qaytariş.
- Jadval hisobotini özbekça ustunlar bilan CSV şaklida saqlaş.
- Dastur oynasidan mustaqil fon kuzatuvi va Windows tizimiga kirişda avtomatik boşlaş (`schtasks.exe`).
- Fon jarayoni qaydlarini alohida faylda saqlaş.
- Himoyalangan Windows jildlari uçun ruxsatlarni tekşiriş.

## Dasturdan foydalaniş

1. Dastur oynasida kuzatiladigan jildni tanlang.
2. **Etalon yaratiş** tugmasini bosing. Fayllar tekşiriladi, etalon yoziladi va zaxira nusxalari tayyorlanadi.
3. **Kuzatuvni boşlaş** tugmasini bosing.
4. Hodisalarni jadvalda köring, izlang va xavf darajasi böyiça saralang.
5. Zarur bölsa, mos hodisani tanlab, **Tanlangan faylni tiklaş** tugmasidan foydalaning.
6. Oyna yopilgandan keyin ham kuzatuv davom etişi kerak bölsa, fon kuzatuvini yoqing.

Barça amallar, tugmalar, xavf darajalari va muammolar yeçimi batafsil qöllanmada tuşuntirilgan.

## Örnatiş va işga tuşiriş (Python 3.11+)

Talab qilinadigan Python versiyasi: **Python 3.11+**.

PowerShell oynasida loyiha papkasiga öting va quyidagi buyruqlarni bajaring:

    py -3.11 -m venv .venv
    .\.venv\Scripts\Activate.ps1
    pip install -r requirements.txt
    $env:PYTHONPATH = "src"
    python run.py

Sinovlarni qölda işga tuşiriş:

    python -m pytest -q

Agar PowerShell virtual muhit skriptlarini işga tuşirişni bloklasa, joriy oynada quyidagi buyruqdan foydalaniş mumkin:

    Set-ExecutionPolicy -Scope Process Bypass

## Saqlanadigan ma'lumotlar

Dastur bazasi, maxfiy kalitlar, fon jarayoni qaydlari va zaxira nusxalari Windows foydalanuvçi profilidagi quyidagi joyda saqlanadi:

**%LOCALAPPDATA%\\Integrex**

Zaxira nusxalari **%LOCALAPPDATA%\\Integrex\\backups** içida joylaşadi. Bir xil mazmundagi fayllar takroran saqlanmaydi. Hozirça eski zaxiralarni avtomatik tozalaş mavjud emas; diskdagi böş joyni nazorat qiling.

Agar avvalgi versiyadan `%LOCALAPPDATA%\FIM` katalogida ma’lumotlar qolgan bo‘lsa, ularni ko‘r-ko‘rona o‘chirmang — [xavfsiz migratsiya rejasi](docs/MIGRATION_PLAN.md) bo‘yicha bajaring.

## Xavfsizlik çegaralari

1. SHA-256 fayl özgarganini aniqlaydi, ammo özgarişni bloklamaydi.
2. Faylni tiklaş faqat avval zaxiralangan nusxa mavjud bölsa va foydalanuvçi aniq rozilik bersa bajariladi.
3. HMAC etalon va nazorat jurnali ma'lumotlarining özgartirilganini aniqlaşga yordam beradi. Biroq ma'lumotlar bazasi va uning mahalliy himoya belgisi birgalikda eski nusxaga almaştirilsa, mustaqil masofaviy tasdiq bölmagan holatda barça qaytariş hujumlarini aniqlaş kafolatlanmaydi.
4. DPAPI kalitni joriy Windows foydalanuvçisiga boğlaydi. Şu foydalanuvçi huquqiga ega zararli dasturdan mutlaq himoya kafolatlanmaydi.
5. Zaxira ombori şu kompyuter va foydalanuvçi profilida joylaşadi. U alohida diskdagi yoki masofaviy zaxira örnini bosmaydi.
6. Himoyalangan tizim jildlarini tekşiriş uçun administrator ruxsati talab qilinişi mumkin.
7. Fon kuzatuvi alohida jarayonda işlaydi. Windows tizimiga kirişda avtomatik boşlaş vazifasi Windows xizmati hisoblanmaydi.

## Loyiha tuzilişi

- **run.py** — grafik oyna, `--fon-kuzatuvi` va `--zaxirani-tekşir` kirish nuqtasi.
- **src/fim_app/main.py** — ilova ishga tushirish moduli.
- **src/fim_app/background.py** — fon kuzatuv jarayoni boshqaruvi.
- **src/fim_app/config** — sozlamalar (`settings.py`).
- **src/fim_app/core** — xeşlaş (`hash_engine.py`), tekşiriş (`scanner.py`), kuzatuv (`monitor.py`), xavf baholash (`risk.py`), ogohlantiriş (`alerts.py`), zaxiralaş va tiklaş (`backups.py`).
- **src/fim_app/storage** — SQLite ma'lumotlar bazasi (`database.py`).
- **src/fim_app/security** — etalon imzosi (`baseline.py`), Windows ruxsatlari (`windows.py`) va avtomatik boşlaş (`scheduler.py`).
- **src/fim_app/reports** — jadval hisobotlarini tayyorlaş (`exporter.py`).
- **src/fim_app/ui** — grafik boşqaruv oynasi va içki qöllanma (`app.py`).
- **src/fim_app/utils** — umumiy yordamchi modul.
- **tests** — avtomatlaştirilgan sinovlar.
- **docs** — arxitektura, sinov rejasi, migratsiya rejasi va foydalaniş qöllanmasi.
