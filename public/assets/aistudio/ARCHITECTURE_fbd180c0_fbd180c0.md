# FIM arxitekturasi

## Ma'lumotlar oqimi
1. Foydalanuvçi kuzatiladigan jildni tanlaydi.
2. Skaner jild va uning içki jildlarini tekşiradi, xatolarni alohida yiğadi.
3. Birorta fayl yoki jild öqilmasa, çala natija etalon örniga yozilmaydi.
4. Xeş hisoblaş moduli faylni oçilgan fayl tutqiçi orqali 1 MiB bölaklarda SHA-256 qiladi; xeşlaşdan oldingi/keyingi fayl tutqiçi va yöl identifikatorlari teng bölmasa natija rad etiladi.
5. Etalon yozilişidan oldin har bir faylning mazmuni SHA-256 böyiça tekşirilib, SHA-256 böyiça nomlangan zaxira omboriga atomik saqlanadi. Zaxiralaş xatosi bölsa etalon tranzaksiyasi boşlanmaydi.
6. Töliq natija SQLite etalon jadvaliga yoziladi; yöl, xeş, hajm, özgartirilgan vaqt va asosiy jild ma'lumoti HMAC bilan imzolanadi. Imzo şu tranzaksiyada security_metadata jadvaliga yangilanadi.
7. Watchdog kutubxonasi fayl tizimidagi hodisalarni qabul qiladi.
8. Har bir hodisa qayta tekşiriladi, etalon HMAC imzosi va asosiy jild mosligi tekşiriladi, söng xeş bilan soliştiriladi.
9. Yangi hodisa avvalgi HMAC bilan boğlanib imzolanadi; imzolangan jurnal boşining tayanç imzo qiymati yangilanadi. Jurnal buzilgan bölsa yangi hodisa yozilmaydi.
10. JIDDIY/YUQORI hodisalar deduplikatsiyalangan grafik ogohlantirişni çaqiradi; foydalanuvçi nazorat jadvalidan etalon zaxira nusxasini tasdiq bilan tiklaşi mumkin.
11. Fon kuzatuvi alohida jarayonda işlaydi; xatolar worker.log fayliga yoziladi.

## Xavfsizlik qatlamlari
- SHA-256 fayl tarkibidagi özgarişni aniqlaydi.
- Etalon HMAC-SHA256 etalon yozuvlarining yaxlitligini tekşiradi.
- HMAC kaliti Windows DPAPI (joriy foydalanuvçi) orqali himoyalanadi.
- Etalon imzosi va etalon yozuvlari bitta SQLite tranzaksiyasida yangilanadi.
- Etalon imzosi fayl hajmi, özgartirilgan vaqt va kuzatiladigan asosiy jild manzilini ham qamrab oladi.
- grafik boşqaruv oynasi va fon jarayoni faqat imzolangan etalonning asosiy jildi bilan mos jildni kuzata oladi.
- Kuzatuv moduli hodisa manzilini asosiy jild içida ekanini tekşiradi; faylning özi bilan birga barça ota jildlarda ramziy havola yoki maxsus yönaltirilgan manzil borligini ham tekşiradi. Bunday yölning mazmuni xeşlanmaydi. Xeşlaşdan oldin va keyin tekşiruv takrorlanadi; bu poyga oynasini qisqartiradi, ammo foydalanuvçi darajasidagi Python yöl API'lari bilan barça ota jildlarni atomik fayl tutqiçi zanjiri sifatida oçiş kafolatlanmaydi.
- Içki jild öçirilişi yoki köçirilişida etalon yöllari `resolve()` bilan ramziy havola böylab yeçilmaydi; taqqoslaş normallaştirilgan mutlaq yöllar bilan bajariladi.
- Ma'lumotlar bazasi qatlami etalon yozuvlarini ham asosiy jild içiga çeklaydi; asosiy jilddan taşqaridagi yöl, asosiy jildning özi yoki boşqa diskdagi yöl qabul qilinmaydi.
- Windows jarayonlararo qulf çaqiruvi ctypes prototiplari bilan aniq tiplangan; kuzatuv modulining umumiy qayta uriniş va xeş keşlari qulf bilan himoyalangan.
- Etalon imzosi tekşirilmasa, etalon öqiş va kuzatuv xavfsizlikni birinçi öringa qöygan holda bloklanadi.
- Yangi hodisalar oldingi HMAC qiymatiga boğlanib, zanjir şaklida imzolanadi.
- Jurnal boşining HMAC tayanç imzosi qiymati metama'lumotlarda saqlanadi; jurnal oxiridan yozuvlarni öçiriş yoki tayanç imzo yöqolişi tekşiruvni yiqitadi.
- Mavjud jurnal yaxlitligi tekşirilmasdan yangi hodisa qöşilmaydi.
- Jadval faylidagi formula sifatida bajarilişi mumkin bölgan matn oldiga apostrof qöyiladi.
- Windows kiriş ruxsatlari (ACL) FIM saqlaş jildi va ma'lumotlar bazasi fayliga qöllanadi.

## Hodisa turlari
- CREATED — yangi fayl yaratildi.
- MODIFIED — fayl tarkibi özgardi.
- DELETED — fayl öçirildi.
- MOVED — fayl nomi yoki joylaşuvi özgardi; manba va manzil bitta hodisada boğlanadi.
- ERROR — faylni öqiş yoki tekşirişda xatolik yuz berdi.
- SECURITY_ERROR — etalon HMAC buzilişi yoki ramziy havola yoki maxsus yönaltirilgan manzil orqali xavfli yöl aniqlanişi qayd etildi.
- RESTORED — foydalanuvçi tasdiği bilan tekşirilgan etalon zaxira nusxasi faylga tiklandi.

## Işonçlilik tamoyillari
- Fayllar xotiraga töliq yuklanmaydi; SHA-256 bölaklab hisoblanadi.
- Takroriy hodisalarni birlaştiriş navbati köpi bilan 256 ta timer bilan çeklanadi; ortiqça hodisalar yöqolib qolmasligi uçun navbat pasaygaç etalon bilan qayta soliştiriş işga tuşadi.
- Fayl barqarorlaşişini kutiş 30 soniyagaça davom etadi; barqarorlaşmasa çegaralangan kutiş oraliğini bosqiçma-bosqiç oşiriş bilan uç martagaça qayta uriniş amalga oşiriladi.
- Skanerlaş vaqtida özgargan fayl qayta xeşlanadi; Grafik boşqaruv oynasi etalon yoziş oldidan xeş va statni yana tekşiradi.
- Katalogga kiriş huquqi içki jildlar böyiça rekursiv tekşiriladi.
- Ruxsat bilan boğliq xatolar va fon jarayoni xatolari qayd etiladi.
- Qisman tekşiruv etalonni almaştira olmaydi.
- Fayl öçirilganda yoki köçirilganda eski etalon yozuvi saqlanadi.
- Dastur özgarişlarni aniqlaydi, ammo avtomatik bloklamaydi yoki tiklamaydi.

## Çeklovlar
- Eski versiyadagi hodisalar HMAC imzosiz bölişi mumkin; ular boşqaruv oynasida alohida belgilanadi.
- Jurnal boşining tayanç imzosi ma'lumotlar bazasi içida saqlanadi. Ma'lumotlar bazasi va tayanç imzo metama'lumotlari birgalikda eski nusxaga qaytarilsa, masofaviy mustaqil tayanç imzo bölmagani uçun eski nusxaga qaytariş töliq aniqlanişi kafolatlanmaydi.
- Windows vazifalar rejalaştirgiçidagi vazifa foydalanuvçi tizimga kirganda fon jarayonini işga tuşiradi; fon jarayoni Windows xizmati emas.


### Nazorat jurnalining taşqi himoya fayliga kiriş ruxsatlari
Nazorat jurnali uçun taşqi `.event.guard` fayli atomik almaştirişdan oldin vaqtinçalik faylga yoziladi va `fsync` qilinadi. Windows tizimida yakuniy himoya fayliga ham joriy foydalanuvçi va SYSTEM uçun çeklangan ACL qöllanadi. Bu himoya faylini oddiy foydalanuvçi kontekstidan özgartiriş xavfini kamaytiradi; administrator huquqiga ega hujumçi yoki Ma'lumotlar bazasi va himoya faylini birgalikda eski nusxaga qaytariş qilişga qarşi mustaqil taşqi çeckpoint örnini bosmaydi.


### Kuzatuv hodisalarini deduplikatsiya qiliş
Işga tuşişdagi qayta taqqoslaş va Watchdog bir xil öçiriş/köçiriş amalini qayta yuborsa, kuzatuv moduli normallaştirilgan manzil va hodisa tafsilotlari böyiça qisqa vaqt oynasida takroriy nazorat yozuvini bostiradi. Keş hajmi çegaralangan; bu turli vaqtda sodir bölgan haqiqiy özgarişlarni doimiy ravişda yaşirmaydi.

### Fon jarayonini boşlaş va töxtatişni muvofiqlaştiriş
Fon jarayonini işga tuşiruvçi qism boşlaş va töxtatiş buyruqlarini `worker.control.lock` fayli orqali jarayonlararo qulf bilan ketma-ket bajaradi. Windows'da `msvcrt` kutmasdan olinadigan qulf, boşqa platformalarda `flock` işlatiladi. Bu STOP_FILE ni işga tuşiriş jarayoni tasodifan öçirib yuborişi mumkin bölgan poyga holatini bartaraf etadi; fon jarayonining Windows nomlangan jarayonlararo qulf himoyasi qöşimça qatlam sifatida saqlanadi.


### Ramziy havola va Windows maxsus yönaltirilgan manzillarni filtrlaş
Rekursiv skaner standart rejimda ramziy havola fayl/jildlarni, Windows `FILE_ATTRIBUTE_REPARSE_POINT` belgisiga ega obyektlarni va mavjud bölsa ulaniş jildi aniqlaş API'si orqali ulaniş jildlarini kuzatuv daraxtidan çiqaradi. Bu taşqi jild daraxtiga kutilmagan ötişni kamaytiradi. Xeş hisoblaş moduli Windows'da faylning özini oçişdagi maxsus yönaltirilgan manzil poyga holatini alohida Win32 fayl tutqiçi bilan hali töliq yopmaydi; şu sababli bu filtrlaş töliq tekşiriş va foydalaniş orasidagi vaqt oraliği (TOCTOU) kafolati deb talqin qilinmasligi kerak.


### Köçirilgan fayl manzilini qayta tekşiriş
Köçiriş hodisasida yangi manzil fayli xeşlaşdan oldin va keyin yana ramziy havola yoki maxsus yönaltirilgan manzil böyiça tekşiriladi. Agar xeşlaş oraliğida oddiy fayl ramziy havola yoki ulaniş jildi bilan almaştirilsa, xeş natijasi qabul qilinmaydi va SECURITY_ERROR qayd etiladi. Bu tekşiruv poyga oynasini qisqartiradi, ammo Windows ota jildlar fayl tutqiçlari zanjirini atomik oçiş kafolatini bermaydi.


## Iş yukini çeklaş va Windows fayl tutqiçi himoyasi
Kuzatuv hodisalari takroriy hodisalarni birlaştiruvçi taymerlardan söng 4 işçi oqimdan iborat vazifalar hovuzi orqali xeşlanadi. Çeklovçi hisoblagiç faol va navbatdagi xeşlaş işlarini 256 taga çeklaydi. Çegara oşganda hodisalar taşlab ketilişi mumkinligi nazorat jurnaliga yoziladi va navbat pasaygaç etalon bilan töliq qayta taqqoslaş işga tuşadi. Töxtatiş signali barqarorlaşiş kutişlarini uzadi, navbatdagi vazifalar bekor qilinadi.

Windows'da xeş dvigateli CreateFileW bilan FILE_FLAG_OPEN_REPARSE_POINT işlatadi va oçilgan fayl tutqiçidagi FileAttributeTagInfo atributini tekşiradi. Bu yakuniy fayldagi ramziy havola yoki maxsus yönaltirilgan manzilni körsatilgan manzilga ötmasdan aniqlaydi. Yölning ota komponentlari ham xeşlaşdan oldin/keyin tekşiriladi; fayl aynanligi fayl tutqiçi va yöl metama'lumotlari orqali soliştiriladi. Bu foydalanuvçi darajasidagi tekşiruvlar poyga oynasini kamaytiradi, lekin barça ota jild fayl tutqiçlarini atomik zanjir qilib oçişning töliq kafolati emas.

Skaner ramziy havola/ulaniş jildi böylab yurişni ataylab qöllab-quvvatlamaydi. follow_symlinks=True çaqiruvi aniq xato bilan rad etiladi, çunki kuzatiladigan asosiy jild taşqarisiga çiqiş kuzatuv çegarasini buzişi mumkin.


## Saqlaş va boşqaruv fayllarining himoyasi
SQLite ulanişi yaratilişidan avval DB fayli va ota jildlari maxsus yönaltirilgan manzil böyiça tekşiriladi. Windows'da ma'lumotlar jildining ACL'i birinçi DB oçilişidan oldin joriy foydalanuvçi va SYSTEM bilan çeklanadi. Fon jarayonining raqam, töxtatiş belgisi, qayd va qulf fayllari manzillari ham maxsus yönaltirilgan manzildan himoyalanadi. CSV jadval hisobotini saqlaş töliq yozilib `fsync` qilingandan keyingina atomik almaştiriladi; Windows vazifalar rejalaştirgiçi çaqiruvlari vaqt çegarasi bilan çeklangan.


Taşqaridan kuzatiladigan asosiy jild içiga köçirilgan jild uçun jildning içki tuzilmasi xavfsiz tekşiriladi; xatolar bölsa töliq tekşiruv muvaffaqiyatli deb belgilanmaydi. Topilgan fayllar etalon bilan soliştiriş uçun kuzatuv navbatiga yuboriladi.


## Aqlli ogohlantirişlar

`core/alerts.py` hodisa turini mavjud xavf klassifikatori orqali baholaydi. Faqat JIDDIY va YUQORI darajadagi hodisalar grafik bildirişnomani keltirib çiqaradi; ÖRTA va PAST hodisalar nazorat jurnalida saqlanadi. Takroriy bildirişnomalar hodisa turi, normallaştirilgan fayl yöli va xeş raqamli belgisi böyiça 30 soniya davomida çeklanadi. Yangi xeş bilan qayd etilgan özgariş alohida signal bölib qoladi. Boşqaruv oynasidagi bildirişnoma boşqa oynalarni tösib qöymaydi va 8 soniyadan keyin avtomatik yopiladi; hodisaning özi HMAC bilan himoyalangan nazorat jurnalida saqlanişda davom etadi.

## Zaxira va tiklaş oqimi

`core/backups.py` fayllarni SHA-256 xeşi böyiça nomlangan zaxira nusxalari sifatida saqlaydi. Bir xil mazmunli fayllar bitta nusxadan foydalanadi. Zaxira nusxasi avval vaqtinçalik faylga yoziladi, `fsync`, xeş tekşiruvi va atomik nomini almaştiriş orqali bajariladi; Windows'da zaxira jildlariga ACL qöllanadi. Tiklaş vaqtida xeş etalon yozuvidan olinadi (hodisaning vaqtinçalik oldingi xeşidan emas), zaxira nusxasi qayta xeşlanadi va faqat kuzatiladigan asosiy jild içidagi manzilga atomik yoziladi. Öçirilgan içki jild bölsa, zarur ota jildlar qayta yaratiladi va maxsus yönaltirilgan manzil holati yana tekşiriladi. Har bir tiklaş alohida RESTORED nazorat hodisasi bilan qayd etiladi.

Hozirça eski zaxira nusxalarini avtomatik öçiriş mexanizmi mavjud emas. Zaxira ombori mahalliy foydalanuvçi profili içida joylaşadi va alohida taşqi yoki tarmoqdan uzilgan nusxa örnini bosmaydi.


## Yangi nazorat va audit imkoniyatlari

- Ogohlantirişlar faqat JIDDIY va YUQORI xavfli hodisalar uçun körsatiladi. Bir xil hodisalar vaqt oraliği bilan çeklanadi, turli xeşga ega yangi özgarişlar esa alohida ogohlantiriladi. Ogohlantirişlar keşi qat'iy hajm bilan çegaralangan.
- Har bir kuzatuv hodisasiga uni qayd etgan Windows foydalanuvçisi, kompyuter nomi va jarayon raqami qöşiladi. Bu kuzatuvçi jarayonining kimligini bildiradi; faylni özgartirgan taşqi dastur yoki şaxsni bevosita isbotlamaydi.
- Etalon yaratiş, oyna kuzatuvini boşlaş/töxtatiş, fon kuzatuvi va avtomatik boşlaşni sozlaş amallari ham nazorat jurnaliga yoziladi.
- Nazorat jurnali işonçsiz bölsa, yangi kuzatuv boşlanmaydi. Faol kuzatuv paytida jurnal yaxlitligi buzilsa, kuzatuv töxtatiladi va grafik ogohlantiriş çiqariladi.
- Boşqaruv oynasi fon jarayonining nomlangan qulfini muntazam tekşiradi; fon jarayoni kutilmaganda yöqolsa, holat jurnalga yoziladi va foydalanuvçi ogohlantiriladi.
- Hodisalar ustidagi siçqonçaning öng tugmasi manzil va xeşni nusxalaş, tafsilotlarni oçiş va tiklaş buyruqlarini beradi. F1, F2, F5, F6, F7 hamda Ctrl kombinatsiyalari qöllanmada körsatilgan.

- Himoyalangan zaxira yaratiş SQLite onlayn nusxalaş usulidan foydalanadi; WAL içidagi tasdiqlangan tranzaksiyalar ham olinadi. Arxivga ma'lumotlar bazasi, DPAPI bilan himoyalangan kalit, jurnal himoya belgisi va HMAC imzoli tavsif qöşiladi. Saqlaşdan oldin zaxira bazasi, fayl xeşlari va arxiv imzosi qayta tekşiriladi.

- Zaxira arxivini tekshirishda arxivdagi DPAPI kaliti vaqtinchalik xavfsiz jildga olinadi; HMAC tavsifi, har bir fayl xeshi, jurnal himoya belgisi va SQLite nusxasi shu kalit bilan tekshiriladi. `--zaxirani-tekşir` buyruği joriy ma'lumotlar bazasi yoki uning kalit faylini ochmasdan ham ishlaydi; DPAPI sababli ayni Windows foydalanuvchisi talab qilinadi.
