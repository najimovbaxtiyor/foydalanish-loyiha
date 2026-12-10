# Windows EXE yaratish

INTEGRIX ning haqiqiy desktop ilovasi Python va Tkinter asosida ishlaydi. HTML/React prototipi Windows EXE bilan bog'lanmagan va monitoring amallarini bajarmaydi.

## GitHub Actions orqali

1. **Actions** bo'limiga o'ting.
2. **INTEGRIX Windows EXE** jarayonini oching.
3. **Run workflow** tugmasini bosing (yoki main / fix branch yangilanishidan keyin avtomatik buildni oching).
4. Yashil (success) yakunlangan running **Artifacts** bo'limidan quyidagilarni oling:
   - `INTEGRIX-Portable-Windows`: mustaqil `INTEGRIX-Portable.exe` (one-file).
   - `INTEGRIX-Windows-Bundle`: `INTEGRIX-Windows.zip`; ichidagi barcha fayllarni bir joyga chiqarib, `INTEGRIX.exe` ni oching.

**Muhim:** Agar jarayon qizil (failure) bo'lsa, EXE ni tayyor deb hisoblamang. Python testlaridan o'tishi Windows oynasidagi har bir amal va DPAPI xususiyatlari 100% ishlaydi degani emas.

## Lokal Windows kompyuterida

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]" "pyinstaller>=6,<7"
python -m pytest -q
.\scripts\build_windows.ps1
```

## Xavfsizlik va foydalanuvchi ma'lumotlari

Ma'lumotlar `%LOCALAPPDATA%\Integrex` joylashuvida saqlanadi. Build skripti ushbu katalogni o'chirmaydi. Baza va DPAPI maxfiy kalitini boshqa foydalanuvchiga bermang. Windows SmartScreen ogohlantirishi kod imzosiz ilovalarda paydo bo'lishi mumkin; dasturga ishlab chiqaruvchi kodi imzosi qo'yilmagan.

`INTEGRIX-Portable.exe` bilan ishlayotgan fon kuzatuvi va Task Scheduler bir xil EXE dan `--fon-kuzatuvi` parametri bilan ishga tushiriladi. Faylning manzilini keyin o'zgartirsangiz, rejalashtirilgan vazifani qayta sozlang. 
