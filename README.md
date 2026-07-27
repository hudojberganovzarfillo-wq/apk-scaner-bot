# APK Skaner Bot

Telegram orqali yuborilgan .apk fayllarni VirusTotal xizmati yordamida
zararli dastur (virus) bor-yo'qligiga tekshiradigan bot.

## O'rnatish (kompyuterda sinash uchun)

1. Python 3.10+ o'rnatilgan bo'lishi kerak.
2. Loyiha papkasida terminal oching va kutubxonalarni o'rnating:

```
pip install -r requirements.txt
```

3. Muhit o'zgaruvchilarini sozlang (ikki usul bor):

**A usul — to'g'ridan-to'g'ri kodga yozish (faqat sinash uchun):**
`bot.py` faylida quyidagi qatorlarni toping va o'z qiymatlaringiz bilan almashtiring:

```python
BOT_TOKEN = os.getenv("BOT_TOKEN", "BU_YERGA_TOKEN_QOYING")
VT_API_KEY = os.getenv("VT_API_KEY", "BU_YERGA_API_KEY_QOYING")
```

**B usul — environment variable orqali (xavfsizroq, ishlab chiqarish uchun tavsiya etiladi):**

Terminalda:
```
set BOT_TOKEN=sizning_tokeningiz
set VT_API_KEY=sizning_api_keyingiz
```
(Mac/Linux'da `set` o'rniga `export` yozing)

4. Botni ishga tushiring:

```
python bot.py
```

5. Telegram'da botingizni oching va `/start` bosing.

## Railway.app'ga joylashtirish (24/7 ishlashi uchun)

1. Bu papkani GitHub'ga yuklang (yangi repository yarating).
2. https://railway.app saytiga kiring, "New Project" → "Deploy from GitHub repo".
3. Repo'ni tanlang.
4. "Variables" bo'limiga o'ting va qo'shing:
   - `BOT_TOKEN` = sizning tokeningiz
   - `VT_API_KEY` = sizning API keyingiz
5. Railway avtomatik `requirements.txt`ni o'rnatadi va `bot.py`ni ishga tushiradi.
6. "Deployments" bo'limida "Active" statusini ko'rasiz — bot tayyor.

## Fayllar tuzilishi

- `bot.py` — botning asosiy kodi
- `requirements.txt` — kerakli Python kutubxonalari
- `scanner.db` — SQLite baza (avtomatik yaratiladi, foydalanuvchilar va skan tarixini saqlaydi)

## Xususiyatlar

- .apk fayllarni hash orqali tez tekshirish (agar bazada bo'lsa)
- Yangi fayllarni VirusTotal'ga yuklab, to'liq tahlil qilish
- Bepul foydalanuvchilar uchun kunlik limit (5 ta skan)
- Har bir foydalanuvchi uchun skan tarixi (`/history`)
- Premium foydalanuvchilar uchun cheksiz skan (bazada `is_premium=1` qilib faollashtiriladi)

## Cheklovlar (VirusTotal bepul tarif)

- Kuniga 500 so'rov
- Fayl hajmi: 32MB gacha
- Tahlil vaqti: ba'zan 1-2 daqiqa
