# FIM — Fayl yaxlitligini nazorat qiliş tizimi

**Foydalaniş qöllanmasi:** [Dasturdan foydalaniş böyiça batafsil qöllanma](docs/FOYDALANIŞ_QOLLANMASI.md). Qöllanma dastur içida yuqori öng burçakdagi **?** tugmasi yoki **F1** orqali ham oçiladi.

## Loyiha haqida

FIM — Windows tizimida tanlangan jildlardagi fayllar yaxlitligini nazorat qiliş dasturi. U fayllarning SHA-256 xeşlarini hisoblaydi, işonçli boşlanğiç holatni etalon sifatida saqlaydi va keyingi özgarişlarni aniqlaydi.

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
- F9 yoki `python run.py --zaxirani-tekşir` buyruği bilan himoyalangan zaxira arxivini tekşiriş; tekşiruv arxivdagi DPAPI kalitidan foydalanadi.
- Fon va oyna kuzatuvi kutilmaganda töxtaşini aniqlaş, boşqaruv amallarini nazorat jurnaliga yoziş.
- Kuzatuvçi foydalanuvçi, kompyuter va jarayon raqamini qayd etiş; faylni özgartirgan taşqi dastur yoki şaxsni Windows auditisiz tasdiqlamaslik.
- Foydalanuvçi roziligi bilan faylni etalondagi holatiga qaytariş.
- Jadval hisobotini özbekça ustunlar bilan CSV şaklida saqlaş.
- Dastur oynasidan mustaqil fon kuzatuvi va Windows tizimiga kirişda avtomatik boşlaş.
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

## Örnatiş va işga tuşiriş

PowerŞell oynasida loyiha papkasiga öting va quyidagi buyruqlarni bajaring:

    py -3.13 -m venv .venv
    .\.venv\Scripts\Activate.ps1
    pip install -r requirements.txt
    $env:PYTHONPATH = "src"
    python run.py

Sinovlarni qölda işga tuşiriş:

    python -m pytest -q

Agar PowerŞell virtual muhit skriptlarini işga tuşirişni bloklasa, joriy oynada quyidagi buyruqdan foydalaniş mumkin:

    Set-ExecutionPolicy -Scope Process Bypass

## Saqlanadigan ma'lumotlar

Dastur bazasi, maxfiy kalitlar, fon jarayoni qaydlari va zaxira nusxalari Windows foydalanuvçi profilidagi quyidagi joyda saqlanadi:

**%LOCALAPPDATA%\\FIM**

Zaxira nusxalari **%LOCALAPPDATA%\\FIM\\backups** içida joylaşadi. Bir xil mazmundagi fayllar takroran saqlanmaydi. Hozirça eski zaxiralarni avtomatik tozalaş mavjud emas; diskdagi böş joyni nazorat qiling.

## Xavfsizlik çegaralari

1. SHA-256 fayl özgarganini aniqlaydi, ammo özgarişni bloklamaydi.
2. Faylni tiklaş faqat avval zaxiralangan nusxa mavjud bölsa va foydalanuvçi aniq rozilik bersa bajariladi.
3. HMAC etalon va nazorat jurnali ma'lumotlarining özgartirilganini aniqlaşga yordam beradi. Biroq ma'lumotlar bazasi va uning mahalliy himoya belgisi birgalikda eski nusxaga almaştirilsa, mustaqil masofaviy tasdiq bölmagan holatda barça qaytariş hujumlarini aniqlaş kafolatlanmaydi.
4. DPAPI kalitni joriy Windows foydalanuvçisiga boğlaydi. Şu foydalanuvçi huquqiga ega zararli dasturdan mutlaq himoya kafolatlanmaydi.
5. Zaxira ombori şu kompyuter va foydalanuvçi profilida joylaşadi. U alohida diskdagi yoki masofaviy zaxira örnini bosmaydi.
6. Himoyalangan tizim jildlarini tekşiriş uçun administrator ruxsati talab qilinişi mumkin.
7. Fon kuzatuvi alohida jarayonda işlaydi. Windows tizimiga kirişda avtomatik boşlaş vazifasi Windows xizmati hisoblanmaydi.

## Loyiha tuzilişi

- **src/fim_app/core** — xeşlaş, tekşiriş, kuzatuv, ogohlantiriş, zaxiralaş va tiklaş.
- **src/fim_app/storage** — SQLite ma'lumotlar bazasi.
- **src/fim_app/security** — etalon imzosi, Windows ruxsatlari va avtomatik boşlaş.
- **src/fim_app/reports** — jadval hisobotlarini tayyorlaş.
- **src/fim_app/ui** — grafik boşqaruv oynasi va içki qöllanma.
- **tests** — avtomatlaştirilgan sinovlar.
- **docs** — arxitektura, sinov rejasi va foydalaniş qöllanmasi.

## Joriy tekşiruv holati

Kod GitHub'ga joylangan. Oxirgi avtomatlaştirilgan sinov urinişlarida bajariladigan bosqiçlar işga tuşmagan; şu sababli sönggi özgarişlar uçun sinov natijasi hali tasdiqlanmagan. DPAPI, Windows ruxsatlari, fon jarayoni, avtomatik boşlaş va grafik oyna Windows 11 muhitida yakuniy tekşiruvdan ötkazilişi kerak. Dastur hali yakuniy EXE faylga yiğilmagan.
