# FIM — SINOV REJASI

Uşbu hujjat dastur imkoniyatlarini tekşiriş tartibi va kutiladigan natijalarni belgilaydi. Jadvaldagi holatlar sinov ötkazilişi kerak bölgan tekşiruvlardir; ular bajarilganini anglatmaydi.

## 1. Fayl xeşini va tekşirişni sinaş

| № | Sinov holati | Kutiladigan natija |
|---|---|---|
| 1 | Özgarmagan faylni qayta tekşiriş | SHA-256 xeşi avvalgi qiymat bilan bir xil |
| 2 | Faylga bitta belgi qöşiş | MODIFIED hodisasi qayd etiladi |
| 3 | Yangi fayl yaratiş | CREATED hodisasi qayd etiladi |
| 4 | Faylni öçiriş | DELETED hodisasi qayd etiladi, etalon yozuvi saqlanadi |
| 5 | Fayl nomini özgartiriş | Bitta MOVED hodisasi qayd etiladi; yangi manzil tafsilotlarda körsatiladi |
| 6 | Böş faylni xeşlaş | SHA-256 töğri hisoblanadi |
| 7 | Katta faylni xeşlaş | Fayl bölaklab öqiladi, butun mazmun xotiraga yuklanmaydi |
| 8 | Ruxsat berilmagan faylni tekşiriş | Xato qaytariladi; etalon çala natija bilan almaştirilmaydi |
| 9 | Xeşlaş davomida faylni özgartiriş | Qayta uriniş bajariladi yoki xato qaytariladi |
| 10 | Ramziy havola yoki maxsus yönaltirilgan manzilni tekşiriş | Xavfli manzil rad etiladi, uning ortidagi fayl öqilmaydi |

## 2. Etalon va ma'lumotlar bazasi yaxlitligini sinaş

| № | Sinov holati | Kutiladigan natija |
|---|---|---|
| 11 | Etalon jadvalidagi SHA-256 qiymatini qölda özgartiriş | HMAC tekşiruvi muvaffaqiyatsiz; öqiş va kuzatuv bloklanadi |
| 12 | HMAC kalit faylini öçiriş | Tekşiruv yangi kalit yaratmaydi va işonçsiz bazani qabul qilmaydi |
| 13 | Etalon asosiy jild manzilini özgartiriş | HMAC buzilgan deb aniqlanadi |
| 14 | Boşqa jildni kuzatuvga beriş | Kuzatuv va fon jarayoni işga tuşişi rad etiladi |
| 15 | Fayl hajmi yoki özgartirilgan vaqt qiymatini özgartiriş | HMAC tekşiruvi muvaffaqiyatsiz böladi |
| 16 | Ma'lumotlar bazasi faylini ramziy havolaga almaştiriş | Ma'lumotlar bazasi oçilişi rad etiladi |

## 3. Nazorat jurnalini sinaş

| № | Sinov holati | Kutiladigan natija |
|---|---|---|
| 17 | Nazorat jurnalidagi yozuvni özgartiriş | HMAC zanjiri buzilgani aniqlanadi |
| 18 | Jurnal örtasidan yozuv öçiriş | Keyingi yozuv bilan zanjir uzilgani aniqlanadi |
| 19 | Jurnal oxiridagi yozuvni öçiriş | Tayanç imzo bilan nomuvofiqlik aniqlanadi |
| 20 | Jurnalning tayanç imzo yozuvini öçiriş | Jurnal yaxlitligi xato qaytaradi; dastur uni yaşirinça qayta yaratmaydi |
| 21 | Buzilgan jurnalga yangi hodisa qöşiş | Yangi yozuv qöşilişi taqiqlanadi |
| 22 | SECURITY_ERROR hodisasini jadvalda körsatiş | Xavf darajasi JIDDIY deb körsatiladi |
| 23 | CREATED hodisasini jadvalda körsatiş | Xavf darajasi PAST deb körsatiladi |

## 4. Zaxiralaş va tiklaşni sinaş

| № | Sinov holati | Kutiladigan natija |
|---|---|---|
| 24 | Etalon yaratiş vaqtida oddiy faylni zaxiralaş | Zaxira nusxasi SHA-256 xeşi böyiça saqlanadi |
| 25 | Mazmuni bir xil ikki faylni zaxiralaş | Bir xil mazmun uçun takroriy zaxira nusxasi yaratilmaydi |
| 26 | Zaxira nusxasini qölda özgartiriş | Xeş tekşiruvi muvaffaqiyatsiz; tiklaş rad etiladi |
| 27 | Özgartirilgan faylni tiklaş | Foydalanuvçi roziligidan keyin etalondagi mazmun qaytariladi |
| 28 | Öçirilgan faylni tiklaş | Zaxira nusxasi tekşiriladi va fayl qayta yaratiladi |
| 29 | Içki jild bilan birga öçirilgan faylni tiklaş | Zarur içki jildlar qayta yaratiladi, fayl tiklanadi |
| 30 | Kuzatiladigan jilddan taşqariga tiklaşga uriniş | Tiklaş xavfsizlik sababli rad etiladi |
| 31 | Nazorat jurnali buzilgan holatda tiklaşga uriniş | Tiklaş boşlanmaydi |
| 32 | Tiklaş muvaffaqiyatli tugaşi | RESTORED hodisasi nazorat jurnaliga yoziladi |

## 5. Fon kuzatuvi va Windows bilan avtomatik boşlaş

| № | Sinov holati | Kutiladigan natija |
|---|---|---|
| 33 | Etalonsiz fon jarayonini boşlaş | Işga tuşiriş rad etiladi |
| 34 | Fon jarayonini ikki marta boşlaş | Bir vaqtda faqat bitta jarayon faol böladi |
| 35 | Fon jarayonini töxtatiş | Xavfsiz töxtaş belgisi yuboriladi va jarayon yakunlanadi |
| 36 | Fon jarayonida xatolik yuz berişi | Xato worker.log fayliga yoziladi va imkon bölsa hodisa jurnalga qöşiladi |
| 37 | Windows vazifalar rejalaştirgiçida avtomatik boşlaş vazifasini yaratiş | Vazifa muvaffaqiyatli yaratiladi yoki tuşunarli xato qaytariladi |
| 38 | Avtomatik boşlaş vazifasini öçiriş | Vazifa olib taşlanadi |
| 39 | Windows tizimiga qayta kiriş | Fon kuzatuvi vazifa orqali işga tuşadi; bu alohida Windows sinovida tasdiqlanadi |

## 6. Hisobot, boşqaruv oynasi va özbekça matnlar

| № | Sinov holati | Kutiladigan natija |
|---|---|---|
| 40 | CSV jadval hisobotini saqlaş | Fayl özbekça ustun nomlari bilan yaratiladi |
| 41 | Hisobot katagiga =HYPERLINK(...) matnini kiritiş | Katak elektron jadvalda buyruq yoki formula sifatida bajarilmaydi |
| 42 | JIDDIY/YUQORI hodisani yuzaga keltiriş | Ekranda özbekça ogohlantiriş çiqadi |
| 43 | Bir xil hodisani qisqa vaqt içida takrorlaş | Takroriy bildirişnoma çeklanadi, jurnal yozuvi saqlanadi |
| 44 | Boşqaruv oynasida izlaş va xavf filtridan foydalaniş | Natijalar tanlangan şartlarga mos ravişda yangilanadi |
| 45 | Jadvaldagi hodisani ikki marta bosiş | Hodisaning töliq tafsilotlari oçiladi |
| 46 | Yuqori öng burçakdagi doira içidagi ? belgisini bosiş | Özbekça qöllanma oçiladi |
| 47 | F1 tugmasini bosiş | Özbekça qöllanma oçiladi |
| 48 | Qöllanmaning barça bölimlarini köriş | Har bir bölim öqiladi, uzun matnlar aylantiriş paneli bilan körinadi |
| 49 | 1080×720 ölçamdagi asosiy oyna | Boşqaruv elementlari körinadi va foydalaniş mumkin böladi |
| 50 | Ctrl + Shift + B orqali himoyalangan zaxira yaratiş | Arxivda ma'lumotlar bazasi, DPAPI kaliti, jurnal himoya belgisi va imzolangan tavsif mavjud |
| 51 | Zaxira arxividagi fayl baytlarini özgartiriş | Arxiv xeşi yoki tavsif imzosi tekşiruvdan ötmaydi; notöğri arxiv qabul qilinmaydi |
| 52 | Arxivni boşqa Windows foydalanuvçisida oçiş | DPAPI kaliti oçilmaydi; boşqa foydalanuvçida tiklaş kafolatlanmaydi |
| 53 | F2 bilan mavjud etalonni yangilaş | Avvalgi etalon almaştirilişidan oldin foydalanuvçidan rozilik söraladi |
| 54 | Ctrl + R, Ctrl + C, Ctrl + Shift + C va siçqonçaning öng tugmasi | Tanlangan faylni tiklaş, manzil/xeş nusxalaş va tafsilotlarni oçiş işlaydi |
| 55 | Ctrl + Shift + S va Ctrl + Shift + B | Etalon yaratiş va himoyalangan zaxira oynalari oçiladi |
| 56 | Fon yoki oyna kuzatuvini majburan töxtatiş | Boşqaruv oynasi nosozlikni aniqlaydi, jurnalga yozadi va ogohlantiradi |
| 57 | F8 yoki «Yaxlitlikni tekşirish» tugmasini bosiş | Etalon HMAC imzosi va nazorat jurnalining HMAC zanjiri bitta tekşiruv amali bilan tasdiqlanadi |
| 58 | F9 orqali .fimbackup arxivini tekşirish | Arxiv imzosi, har bir fayl xeshi, DPAPI kaliti va SQLite ma'lumotlar bazasi tekşiriladi; özgartirilgan arxiv rad etiladi |
| 59 | Joriy kalit fayli yöqolgan holatda `python run.py --zaxirani-tekşir` buyruğini bajarish | Arxivdagi DPAPI kaliti ayni Windows foydalanuvchisida tekşiruvni bajaradi; joriy baza kaliti talab qilinmaydi |
| 60 | Fon kuzatuvini boşlaş va 10 soniya davomida jarayon qulfini tekşiriş | Fon jarayoni ishga tuşmasa, boşqaruv oynasi nosozlikni aniqlaydi, jurnalga yozadi va ogohlantiradi |

## 7. Hozirgi avtomatlaştirilgan sinovlar qamrovi

Loyihadagi avtomatlaştirilgan sinovlar quyidagi yönalişlarni qamrab olişi közda tutilgan:

- SHA-256 natijasini standart kutubxona natijasi bilan soliştiriş.
- HMAC buzilgan etalonni aniqlaşi.
- Kalit yöq bölganda tekşiruv yangi kalit yaratmasligi.
- SQLite etalon yozuvi qölda özgartirilganda öqiş bloklanişi.
- Nazorat jurnalidagi HMAC zanjiri özgartirilişi aniqlanişi.
- Kuzatuv moduli işonçsiz etalon bilan işga tuşmasligi.
- Skaner öqilmaydigan faylni xato sifatida qaytarişi.
- Fayl xeşlaş vaqtida özgarsa, qayta uriniş bajarilişi.
- Etalonning aniq jildga boğlanişi va boşqa jildning rad etilişi.
- Jurnal oxiridagi yozuv öçirilişi, tayanç imzo yöqolişi va buzilgan jurnalga yoziş taqiqlanişi.
- Jadval hisobotida formula sifatida bajarilişi mumkin bölgan matn zararsizlantirilişi.
- Etalon hajmi va özgartirilgan vaqt metama'lumotlari ham HMAC bilan himoyalanişi.

## 8. Sinov holati va bajariş tartibi

Oxirgi GitHub Actions urinişlarida sinov bajariladigan bosqiçlar işga tuşmagan (sinov muhiti ajratilmagan, bajariladigan bosqiçlar röyxati böş). Şu sababli bu urinişlar sinovlar muvaffaqiyatli ötganini ham, kod xatosi sababli yiqilganini ham isbotlamaydi.

Yakuniy tasdiqlaş uçun quyidagilar Windows 11 qurilmasida bajarilişi kerak:

1. Python sinovlarini işga tuşiriş.
2. DPAPI va Windows kiriş ruxsatlarini tekşiriş.
3. Fon jarayonini boşlaş, töxtatiş va qayta boşlaşni tekşiriş.
4. Windows vazifalar rejalaştirgiçidagi avtomatik boşlaşni tekşiriş.
5. Grafik boşqaruv oynasini oçiş, qöllanma va barça tugmalarni sinaş.
6. Faylni zaxiralaş, özgartiriş va qayta tiklaşni amalda tekşiriş.

**Eslatma:** uşbu reja tekşiruvlar röyxatidir. Sinov amalda bajarilib, natijasi qayd etilmagunça holatni «muvaffaqiyatli» deb belgilaş mumkin emas.
