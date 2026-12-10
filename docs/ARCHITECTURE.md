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
- Windows kiriş ruxsatlari (ACL) Integrex saqlaş jildi va ma'lumotlar bazasi fayliga qöllanadi.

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
