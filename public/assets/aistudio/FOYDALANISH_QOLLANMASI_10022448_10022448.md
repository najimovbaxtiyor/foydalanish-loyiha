# FIM — FOYDALANIŞ QÖLLANMASI

**Dastur:** FIM — Fayl yaxlitligini nazorat qiliş tizimi  
**Muhit:** Windows 11  
**Vazifasi:** tanlangan jildlardagi fayllar özgarişini aniqlaş, qayd etiş, ogohlantiriş va zarur bölsa işonçli nusxasini tiklaş.

---

## 1. Dastur nima qiladi?

FIM tanlangan jildni kuzatadi. Fayl yaratilsa, özgartirilsa, öçirilsa yoki boşqa joyga köçirilsa, dastur hodisani aniqlab, nazorat jurnaliga yozadi.

Dastur SHA-256 xeşini hisoblaydi. Xeş — fayl mazmunining raqamli izi. Fayl mazmuni özgarsa, xeş ham özgaradi. Dastur dastlabki işonçli holatni **etalon** sifatida saqlaydi va keyingi holatlarni şu etalon bilan soliştiradi.

FIM özgarişni aniqlaydi, lekin zararli dasturni avtomatik töxtatmaydi yoki fayl özgarişining oldini olmaydi. Tiklaş faqat avval zaxiralangan faylga va foydalanuvçi roziligidan keyin bajariladi.

## 2. Birinçi marta işga tuşiriş

### 2.1. Jildni tanlaş

1. Yuqoridagi **«Jildni tanlaş»** tugmasini bosing.
2. Kuzatmoqçi bölgan jildni belgilang.
3. Tanlangan jild manzili yöl maydonida körinişini tekşiring.

Şaxsiy hujjatlar yoki loyiha fayllari uçun alohida jild tanlaş tavsiya etiladi. Butun diskni emas, aynan kerakli jildni tanlang. Ramziy havola, ulaniş jildi yoki maxsus yönaltirilgan manzillar xavfsizlik sababli rad etilişi mumkin.

### 2.2. Etalon yaratiş

1. **«Etalon yaratiş»** tugmasini bosing.
2. Dastur jilddagi fayllarni tekşiradi va har birining SHA-256 xeşini hisoblaydi.
3. Fayl mazmuni tiklaş uçun zaxira omboriga saqlanadi.
4. Etalon ma'lumotlari himoyalangan bazaga yoziladi.

Jarayon muvaffaqiyatli tugagaç, **«Etalon fayllar»** körsatkiçi fayllar sonini bildiradi.

**Muhim:** etalon — dastur işonçli deb qabul qiladigan boşlanğiç holat. Jildda noma'lum yoki şubhali özgarişlar bölsa, yangi etalon yaratişga şoşilmang. Yangi etalon avvalgi holatni yangisi bilan almaştiradi.

Tekşiruv xato bilan tugasa, dastur çala natijani etalon sifatida qabul qilmaydi va avvalgi etalonni saqlab qoladi. Tekşiruv davomida fayllarni tahrirlamaslik tavsiya etiladi.

### 2.3. Kuzatuvni boşlaş

1. Etalon yaratilgaç, **«Kuzatuvni boşlaş»** tugmasini bosing.
2. Pastdagi holat satrida kuzatuv faol ekanini tekşiring.
3. Dastur tanlangan jilddagi özgarişlarni haqiqiy vaqtda kuzatadi.

Bu tugma dastur oynasi oçiq turganida işlaydi. Oynani yopsangiz, şu oynaga boğlangan kuzatuv töxtaydi. Oyna yopilgandan keyin ham kuzatuv davom etişi kerak bölsa, fon kuzatuvidan foydalaning.

## 3. Boşqaruv oynasidagi körsatkiçlar

| Körsatkiç | Ma'nosi |
|---|---|
| Etalon fayllar | Etalon bazasida saqlangan fayllar soni |
| Jami hodisalar | Nazorat jurnalida qayd etilgan hodisalar soni |
| Baza yaxlitligi | Etalon ma'lumotlari imzo tekşiruvidan ötgan yoki ötmaganligi |
| Kuzatuv holati | Oyna içidagi kuzatuv faol yoki öçiqligi |

**Işonçli** — etalon imzosi tekşiruvdan ötgan.  
**XATO** — yaxlitlik tasdiqlanmadi. Bunday holatda şubhali ma'lumotga tayanmang va sababini aniqlang.

## 4. Tugmalar vazifasi

- **Jildni tanlaş** — kuzatiladigan jildni belgilaydi.
- **Etalon yaratiş** — jildning joriy holatini etalon sifatida saqlaydi va tiklaş uçun fayl nusxalarini tayyorlaydi.
- **Kuzatuvni boşlaş** — tanlangan jildni dastur oynasi orqali kuzatadi.
- **Kuzatuvni töxtatiş** — faqat oyna içidagi kuzatuvni töxtatadi; alohida fon jarayoniga ta'sir qilmaydi.
- **Fon kuzatuvini boşlaş** — dastur oynasidan mustaqil işlaydigan alohida jarayonni işga tuşiradi.
- **Fon kuzatuvini töxtatiş** — alohida jarayonga xavfsiz töxtaş buyruğini yuboradi.
- **Windows bilan avtomatik boşlaş** — foydalanuvçi Windows tizimiga kirganida fon kuzatuvini boşlaydigan vazifa yaratadi.
- **Avtomatik boşlaşni öçiriş** — avval yaratilgan vazifani öçiradi. Bu amal işlab turgan fon jarayonini öz-özidan töxtatmaydi.
- **Fon qaydlarini oçiş** — fon jarayonining texnik qaydlar faylini körsatadi.
- **Jadval hisobotini saqlaş** — nazorat jurnalidagi hodisalarni elektron jadval fayliga çiqaradi.
- **Tanlangan faylni tiklaş** — mos hodisa tanlangan va barça xavfsizlik tekşiruvlari muvaffaqiyatli bölganda faylni zaxiradan tiklaydi.

Avtomatik boşlaş Windows xizmati emas. U foydalanuvçi tizimga kirganida işga tuşadigan rejalaştirilgan vazifadir.

## 5. Xavfsizlik hodisalari jadvali

Jadvalda hodisa raqami, sana va vaqt, hodisa turi, xavf darajasi, fayl manzili va yangi SHA-256 xeşi körsatiladi. Qator ustiga ikki marta bosilsa, oldingi va yangi xeş, jurnal yaxlitligi hamda qöşimça izoh oçiladi.

### Xavf darajalari

| Daraja | Ma'nosi | Tavsiya |
|---|---|---|
| JIDDIY | Etalon, ma'lumotlar bazasi, xavfsizlik kaliti yoki nazorat jurnali yaxlitligiga tahdid | Amalni davom ettirmang; sababini tekşiring |
| YUQORI | Fayl özgartirilgan, öçirilgan yoki joyi almaştirilgan | Hodisani oçib, özgarişni tekşiring |
| ÖRTA | Qayta uriniş yoki vaqtinçalik xatolik | Izohni köring va holatni kuzating |
| PAST | Yangi fayl yoki muvaffaqiyatli tiklaş kabi odatiy hodisa | Odatda qöşimça amal talab qilinmaydi |
| ANIQLANMAGAN | Hodisa turi uçun xavf bahosi belgilanmagan | Batafsil ma'lumotni tekşiring |

JIDDIY va YUQORI hodisalarda ekranga alohida ogohlantiriş çiqadi. Bir xil hodisa qayta takrorlansa, ortiqça bildirişnomalarni kamaytiriş uçun aynan bir xil ogohlantiriş qisqa vaqt içida çeklanadi. Hodisaning özi nazorat jurnaliga yozilişda davom etadi.

### Izlaş va filtr

- **Hodisani izlaş** maydoniga fayl nomi, manzil, hodisa turi yoki xeşning bir qismini kiriting.
- Xavf darajasi röyxatidan kerakli darajani tanlang.
- **Qayta yuklaş** jadvalni yangilaydi.
- **Esc** izlaş va xavf filtrini tozalaydi.

### Jadval hisobotini saqlaş

Hisobot CSV jadval fayli sifatida saqlanadi. Uni Microsoft Excel yoki boşqa elektron jadval dasturida oçiş mumkin. Hisobot ustunlari özbek tilida beriladi.

## 6. Faylni zaxira nusxasidan tiklaş

Tiklaş faylning joriy mazmunini etalon yaratilgan vaqtda saqlangan nusxa bilan almaştiradi. Tasdiqlaşdan oldin manzilni diqqat bilan tekşiring.

### Tiklaş şartlari

- Fayl etalon yaratilgan paytda zaxiraga olingan bölişi kerak.
- Tanlangan jild etalon yaratilgan jild bilan mos bölişi kerak.
- Nazorat jurnali yaxlitligi tasdiqlanişi kerak.
- Zaxira nusxasining SHA-256 xeşi tekşiruvdan ötişi kerak.
- Tiklaş manzili kuzatilayotgan jild içida bölişi kerak.

### Tiklaş tartibi

1. Nazorat jadvalidan özgartirilgan, öçirilgan yoki joyi almaştirilgan fayl hodisasini tanlang.
2. **«Tanlangan faylni tiklaş»** tugmasini bosing.
3. Tasdiqlaş oynasidagi fayl manzilini tekşiring.
4. Joriy mazmunni almaştirişga rozilik bersangiz, tasdiqlang.
5. Dastur zaxira nusxasini qayta tekşiradi va faylni atomik usulda tiklaydi.
6. Tiklaş alohida hodisa sifatida nazorat jurnaliga yoziladi.

Tiklaş faylning hozirgi mazmunini almaştiradi. Hozirgi mazmun ham kerak bölsa, avval uni boşqa joyga nusxalang. Dastur faqat kuzatilayotgan jild içiga tiklaydi.

### Zaxira nusxalari qayerda?

Zaxiralar Windows foydalanuvçi profilidagi **%LOCALAPPDATA%\FIM\\backups** jildida saqlanadi. Bir xil mazmundagi fayllar bitta nusxadan foydalanadi. Hozirça eski nusxalarni avtomatik tozalaş yöq; diskdagi böş joyni nazorat qiling. Uşbu ombor şu kompyuter va foydalanuvçi profilida joylaşadi, alohida disk yoki masofaviy zaxira örnini bosmaydi.

### Ma'lumotlar bazasining himoyalangan nusxasi

Boşqaruv oynasidagi **«Himoyalangan baza nusxasini saqlaş»** tugmasi yoki **Ctrl + Shift + B** orqali alohida `.fimbackup` arxivini yaratişingiz mumkin. Arxiv tarkibiga quyidagilar kiradi:

- SQLite ma'lumotlar bazasining izçil nusxasi;
- Windows DPAPI bilan himoyalangan HMAC kaliti;
- nazorat jurnalining alohida himoya belgisi;
- har bir fayl xeşi va HMAC imzosi bilan tasdiqlangan arxiv tavsifi.

Dastur arxivni saqlaşdan oldin etalon, nazorat jurnali, SQLite nusxasi, har bir fayl xeşi va arxiv imzosini tekşiradi. Uni kompyuterdan alohida, işonçli taşqi diskda saqlaş tavsiya etiladi. **Eslatma:** HMAC imzosi arxivning özgarmaganini tekshiradi, ammo arxivdagi ma'lumotlar bazasini şifrlamaydi. Unda fayl manzillari, hodisalar va xeshlar bor; arxivni begona odamlar kira olmaydigan joyda saqlang. F9 tekşiruvi arxiv içidagi DPAPI kalit nusxasidan foydalanadi. Agar dastur joriy kalit fayli yöqolgani sababli oçilmasa, arxivni quyidagi PowerShell buyruği orqali tekşiring. Arxiv baribir ayni Windows foydalanuvçisi profilida DPAPI bilan oçiladi.

Dastur oynasi açılamasa ham, arxivni PowerShell orqali tekşirish mumkin. Loyiha jildida quyidagi buyruqni bajaring:

```powershell
python .\run.py --zaxirani-tekşir "D:\Zaxiralar\FIM-backup.fimbackup"
```

Tekşiruv muvaffaqiyatli tugasa, buyruq 0 chiqiş kodini qaytaradi. Xato topilsa, 2 chiqiş kodi va sababini körsatadi. Bu buyruq joriy ma'lumotlar bazasini ochmaydi; arxivdagi DPAPI kalitidan foydalanadi.

**Muhim:** DPAPI kaliti aynan şu Windows foydalanuvçisiga boğlangan. Arxivni boşqa Windows foydalanuvçisida yoki boşqa kompyuterda oçiş kafolatlanmaydi. Hozirça arxivni dastur içidan avtomatik tiklaş tugmasi yöq. Qölda tiklaş tartibi:

1. FIM dasturini va fon kuzatuvini töliq töxtating.
2. `%LOCALAPPDATA%\FIM` jildining joriy nusxasini boşqa joyga saqlang.
3. Arxivdagi `database/fim.db` faylini manifestdagi `original_database_path` manziliga köçiring.
4. `security/security.key.dpapi` faylini manifestdagi `original_key_path` manziliga köçiring.
5. `integrity/fim.db.event.guard` faylini ma'lumotlar bazasi manziliga `.event.guard` qöşilgan yo'lga köçiring (odatda `fim.db.event.guard`).
6. Dastur yopiq ekanini tekşiring. Eski `fim.db-wal` va `fim.db-shm` vaqtinçalik fayllari qolgan bölsa, joriy papka nusxasini saqlagandan keyingina ularni olib taşlang.
7. FIM dasturini qayta oçing va F8 orqali etalon hamda nazorat jurnali yaxlitligini tekşiring.

## 7. Fon kuzatuvi va avtomatik boşlaş

Fon kuzatuvi dastur oynasi yopilgandan keyin ham işlaşda davom etişi mumkin.

1. Kerakli jildni tanlang.
2. Şu jild uçun etalon yarating.
3. **«Fon kuzatuvini boşlaş»** tugmasini bosing.
4. Muvaffaqiyatli işga tuşgani haqidagi xabarni tekşiring.
5. Dastur oynasini yopişingiz mumkin.

Fon kuzatuvini töxtatiş uçun dasturni qayta oçing va **«Fon kuzatuvini töxtatiş»** tugmasini bosing.

Boşqaruv oynasining pastki qismida fon jarayonining holati muntazam tekşiriladi. Faol jarayon yaşil rangda va jarayon raqami bilan körsatiladi. Jarayon kutilmaganda töxtasa, dastur bu holatni nazorat jurnaliga yozadi va ogohlantiradi. Bu tekşiruv fon jarayonining soğligini kuzatadi, ammo zararli dastur uni töxtatişini mutlaq oldini olmaydi. Fon kuzatuvini boşlaş buyruğidan keyin 10 soniya içida faol holat tasdiqlanmasa, dastur işga tuşiriş muvaffaqiyatsiz bölişi mumkinligi haqida ogohlantiradi.

Windows bilan avtomatik boşlaş uçun jildni tanlang, etalon yaxlitligini tekşiring va **«Windows bilan avtomatik boşlaş»** tugmasini bosing. Bu vazifa foydalanuvçi Windows tizimiga kirganida işga tuşadi. Vazifani bekor qiliş uçun **«Avtomatik boşlaşni öçiriş»** tugmasidan foydalaning.

## 8. Tezkor tugmalar

| Tugma | Vazifasi |
|---|---|
| F1 | Foydalaniş qöllanmasini oçiş |
| F2 | Tanlangan jild uçun etalon yaratiş |
| F5 | Hodisalar jadvalini yangilaş |
| F6 | Oyna içidagi kuzatuvni boşlaş |
| Shift + F6 | Oyna içidagi kuzatuvni töxtatiş |
| F7 | Fon kuzatuvini boşlaş |
| Shift + F7 | Fon kuzatuvini töxtatiş |
| F8 | Etalon va nazorat jurnalining yaxlitligini tekşirish |
| F9 | Tanlangan himoyalangan zaxira arxivini tekşirish |
| Ctrl + F | Izlaş maydoniga ötiş |
| Ctrl + L | Izlaş maydoniga fokusni ötkaziş |
| Ctrl + A | Izlaş maydoni fokusda bölsa, barça matnni tanlaş |
| Ctrl + E | Jadval hisobotini saqlaş |
| Ctrl + R | Tanlangan hodisadagi faylni tiklaşni boşlaş |
| Ctrl + C | Hodisalar jadvali fokusda bölganda tanlangan fayl manzilidan nusxa oliş |
| Ctrl + Shift + C | Hodisalar jadvali fokusda bölganda SHA-256 xeşidan nusxa oliş |
| Ctrl + Shift + S | Tanlangan jild uçun yangi etalon yaratiş |
| Ctrl + Shift + B | Ma'lumotlar bazasi va DPAPI kalitining himoyalangan nusxasini saqlaş |
| Esc | Izlaş va xavf filtrini tozalaş |
| Qator ustiga ikki marta bosiş | Hodisa tafsilotlarini oçiş |
| Qator ustida siçqonçaning öng tugmasi | Manzil yoki xeş nusxalaş, tafsilotlarni oçiş yoki tiklaş amallarini körsatiş |

Boshqaruv oynasidagi **«Yaxlitlikni tekşirish»** tugmasi ham F8 bilan bir xil vazifani bajaradi. U etalon imzosini, nazorat jurnalining HMAC zanjirini va alohida himoya belgisini tekshiradi. F9 yoki **«Zaxira arxivini tekşirish»** tugmasi tashqi `.fimbackup` arxivining imzosi, xeshlari, DPAPI kaliti va içidagi ma'lumotlar bazasini tekshiradi. Bu amal arxivdan fayllarni tiklamaydi.

Yuqori öng burçakdagi doira içidagi **«?»** tugmasi ham qöllanmani oçadi.

## 9. Köp uçraydigan muammolar

### Jild topilmadi yoki kiriş xatosi yuz berdi

Jild mavjudligini, manzil töğriligini va foydalanuvçida kiriş ruxsati borligini tekşiring. Himoyalangan Windows jildi uçun administrator ruxsati kerak bölişi mumkin.

### Etalon yaratiş xato bilan tugadi

Xato xabarida körsatilgan fayl manzilini tekşiring. Fayl öqilmayotgan, band bölgan yoki tekşiruv vaqtida özgargan bölişi mumkin. Muammoni bartaraf etib, etalon yaratişni qayta bajaring. Çala natija avvalgi etalonni almaştirmaydi.

### Fon kuzatuvi işga tuşmayapti

Etalon mavjudligini, uning imzosi töğriligini va tanlangan jild etalon yaratilgan jild ekanini tekşiring. Boşqa fon jarayoni allaqaçon işlayotgan bölişi ham mumkin. Fon qaydlarini oçing.

### Faylni tiklab bölmayapti

Zaxira nusxasi mavjudligini tekşiring. Jildni töğri tanlang. Nazorat jurnali yaxlitligi tasdiqlanmasa, tiklaş xavfsizlik sababli bloklanadi.

### Jadvalda hodisa körinmayapti

Izlaş matnini öçiring, xavf darajasini **«Barça darajalar»**ga qaytaring va **«Qayta yuklaş»** tugmasini bosing.

### Jiddiy xavfsizlik ogohlantirişi çiqdi

Etalon yoki nazorat jurnali yaxlitligi buzilgan bölişi mumkin. Faylni tiklaşga yoki yangi etalon yaratişga şoşilmang. Ogohlantiriş tafsilotlari va fon qaydlarini saqlang, keyin sababini aniqlang.

## 10. Atamalar izohi

| Atama | Özbekça izoh |
|---|---|
| FIM | Fayl yaxlitligini nazorat qiliş |
| Etalon | Fayllarning işonçli boşlanğiç holati |
| Xeş | Fayl mazmunining raqamli izi |
| SHA-256 | Fayl xeşini hisoblaş usuli |
| HMAC-SHA256 | Maxfiy kalit bilan ma'lumot yaxlitligini tasdiqlaş usuli |
| DPAPI | Windows'da maxfiy kalitni foydalanuvçiga boğlab himoyalaş vositasi |
| Nazorat jurnali | Dastur aniqlagan hodisalar yozuvi |
| Zaxira nusxasi | Faylning avval saqlab qöyilgan mazmuni |
| Fon jarayoni | Dastur oynasidan mustaqil işlaydigan jarayon |
| CSV | Elektron jadval dasturlarida oçiladigan matnli jadval fayli |
| Administrator | Windows'da kengaytirilgan boşqaruv ruxsatiga ega foydalanuvçi |

## 11. Hodisa muallifini aniqlaş çegarasi

Nazorat jurnalida kuzatuvni bajargan Windows foydalanuvçisi, kompyuter nomi va jarayon raqami (PID) ham qayd etiladi. Bu ma'lumot hodisani qaysi dastur jarayoni kuzatganini körsatadi.

Dastur kuzatuvni qaysi Windows foydalanuvçisi nomidan bajarayotganini va hodisa qayd etilgan jarayon raqamini saqlaşi mumkin, ammo oddiy fayl tizimi hodisasi faylni aynan qaysi dastur yoki foydalanuvçi özgartirganini işonçli körsatmaydi. Buning uçun Windows xavfsizlik auditi, tegişli audit siyosati va jildga kiriş nazorat yozuvlarini alohida sozlaş talab qilinadi.

## 12. Xavfsizlik böyiça muhim eslatmalar

1. Etalonni faqat jildning işonçli holatida yarating.
2. Noma'lum özgarişdan keyin darhol yangi etalon yaratmang — bu özgarişni yangi boşlanğiç holat sifatida qabul qilişi mumkin.
3. Tiklaşdan oldin joriy fayl mazmuni kerak emasligiga işonç hosil qiling yoki uni alohida nusxalang.
4. Dastur özgarişlarni aniqlaydi, ammo ularni avtomatik bloklamaydi.
5. Zaxiralar şu kompyuterda saqlanadi. Disk işdan çiqişi yoki foydalanuvçi profiliga zarar yetişi holatida alohida taşqi nusxa kerak böladi.
6. Mahalliy administrator yoki joriy foydalanuvçi huquqiga ega zararli dasturdan mutlaq himoya kafolatlanmaydi.
7. Windows himoyalangan tizim jildlarini kuzatişda administrator ruxsati va alohida ehtiyotkorlik talab qilinadi.

---

**Yordam:** uşbu qöllanmani dastur içida yuqori öng burçakdagi **«?»** tugmasi yoki **F1** tugmasi orqali istalgan vaqtda oçişingiz mumkin.
