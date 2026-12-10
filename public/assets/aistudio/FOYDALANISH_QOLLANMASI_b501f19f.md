# FIM — FOYDALANIŞ QÖLLANMASI

**Dastur:** Integrex (FIM) — Fayl yaxlitligini nazorat qiliş tizimi  
**Muhit:** Windows 10 / 11  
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

Zaxiralar Windows foydalanuvçi profilidagi **%LOCALAPPDATA%\Integrex\\backups** jildida saqlanadi. Bir xil mazmundagi fayllar bitta nusxadan foydalanadi. Hozirça eski nusxalarni avtomatik tozalaş yöq; diskdagi böş joyni nazorat qiling. Uşbu ombor şu kompyuter va foydalanuvçi profilida joylaşadi, alohida disk yoki masofaviy zaxira örnini bosmaydi.

### Ma'lumotlar bazasining himoyalangan nusxasi

Boşqaruv oynasidagi **«Himoyalangan baza nusxasini saqlaş»** tugmasi yoki **Ctrl + Shift + B** orqali alohida `.fimbackup` arxivini yaratişingiz mumkin. Arxiv tarkibiga quyidagilar kiradi:

- SQLite ma'lumotlar bazasining izçil nusxasi;
- Windows DPAPI bilan himoyalangan HMAC kaliti;
- nazorat jurnalining alohida himoya belgisi;
- har bir fayl xeşi va HMAC imzosi bilan tasdiqlangan arxiv tavsifi.

Dastur arxivni saqlaşdan oldin etalon, nazorat jurnali, SQLite nusxasi, har bir fayl xeşi va arxiv imzosini tekşiradi. Uni kompyuterdan alohida, işonçli taşqi diskda saqlaş tavsiya etiladi.

Dastur oynasi açılamasa ham, arxivni PowerShell orqali tekşirish mumkin:

```powershell
python .\run.py --zaxirani-tekşir "D:\Zaxiralar\FIM-backup.fimbackup"
```

---

**Yordam:** uşbu qöllanmani dastur içida yuqori öng burçakdagi **«?»** tugmasi yoki **F1** tugmasi orqali istalgan vaqtda oçişingiz mumkin.
