"""
APK Skaner Bot — Telegram orqali APK fayllarni VirusTotal yordamida tekshiradi.
Bepul: kuniga 5 ta skan. Pullik foydalanuvchilar cheklovsiz.
"""

import os
import time
import sqlite3
import logging
import hashlib
from datetime import date

import requests
from telegram import Update, InlineKeyboardButton, InlineKeyboardMarkup
from telegram.ext import (
    Application,
    CommandHandler,
    MessageHandler,
    CallbackQueryHandler,
    ContextTypes,
    filters,
)

# ----------------- SOZLAMALAR -----------------
BOT_TOKEN = os.getenv("BOT_TOKEN", "BU_YERGA_TOKEN_QOYING")
VT_API_KEY = os.getenv("VT_API_KEY", "BU_YERGA_API_KEY_QOYING")
FREE_DAILY_LIMIT = 5
MAX_FILE_SIZE_MB = 32
DB_PATH = "scanner.db"

VT_BASE_URL = "https://www.virustotal.com/api/v3"

logging.basicConfig(
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    level=logging.INFO,
)
logger = logging.getLogger(__name__)


# ----------------- MA'LUMOTLAR BAZASI -----------------
def init_db():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            user_id INTEGER PRIMARY KEY,
            username TEXT,
            scan_count INTEGER DEFAULT 0,
            last_scan_date TEXT,
            is_premium INTEGER DEFAULT 0
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            filename TEXT,
            verdict TEXT,
            malicious_count INTEGER,
            timestamp TEXT
        )
    """)
    conn.commit()
    conn.close()


def get_or_create_user(user_id: int, username: str):
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("SELECT user_id, scan_count, last_scan_date, is_premium FROM users WHERE user_id=?", (user_id,))
    row = cur.fetchone()
    if row is None:
        cur.execute(
            "INSERT INTO users (user_id, username, scan_count, last_scan_date, is_premium) VALUES (?, ?, 0, ?, 0)",
            (user_id, username, str(date.today())),
        )
        conn.commit()
        row = (user_id, 0, str(date.today()), 0)
    conn.close()
    return row


def can_scan(user_id: int) -> bool:
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("SELECT scan_count, last_scan_date, is_premium FROM users WHERE user_id=?", (user_id,))
    row = cur.fetchone()
    conn.close()
    if row is None:
        return True
    scan_count, last_date, is_premium = row
    if is_premium:
        return True
    if last_date != str(date.today()):
        return True  # yangi kun — hisob nolga tushadi
    return scan_count < FREE_DAILY_LIMIT


def increment_scan(user_id: int):
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("SELECT scan_count, last_scan_date FROM users WHERE user_id=?", (user_id,))
    row = cur.fetchone()
    today = str(date.today())
    if row is None:
        cur.execute(
            "INSERT INTO users (user_id, scan_count, last_scan_date) VALUES (?, 1, ?)",
            (user_id, today),
        )
    else:
        scan_count, last_date = row
        if last_date != today:
            cur.execute("UPDATE users SET scan_count=1, last_scan_date=? WHERE user_id=?", (today, user_id))
        else:
            cur.execute("UPDATE users SET scan_count=scan_count+1 WHERE user_id=?", (user_id,))
    conn.commit()
    conn.close()


def log_scan(user_id: int, filename: str, verdict: str, malicious_count: int):
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO scans (user_id, filename, verdict, malicious_count, timestamp) VALUES (?, ?, ?, ?, ?)",
        (user_id, filename, verdict, malicious_count, str(date.today())),
    )
    conn.commit()
    conn.close()


def get_history(user_id: int, limit: int = 5):
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute(
        "SELECT filename, verdict, malicious_count, timestamp FROM scans WHERE user_id=? ORDER BY id DESC LIMIT ?",
        (user_id, limit),
    )
    rows = cur.fetchall()
    conn.close()
    return rows


# ----------------- VIRUSTOTAL FUNKSIYALARI -----------------
def vt_headers():
    return {"x-apikey": VT_API_KEY}


def get_file_hash(file_path: str) -> str:
    sha256 = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            sha256.update(chunk)
    return sha256.hexdigest()


def check_hash_report(file_hash: str):
    """Avval hash orqali VT bazasida bor-yo'qligini tekshiradi (tezroq va limitni tejaydi)."""
    url = f"{VT_BASE_URL}/files/{file_hash}"
    resp = requests.get(url, headers=vt_headers())
    if resp.status_code == 200:
        return resp.json()
    return None


def upload_file_to_vt(file_path: str):
    url = f"{VT_BASE_URL}/files"
    with open(file_path, "rb") as f:
        files = {"file": f}
        resp = requests.post(url, headers=vt_headers(), files=files)
    if resp.status_code in (200, 201):
        return resp.json()["data"]["id"]  # analysis_id
    return None


def poll_analysis(analysis_id: str, max_wait=60, interval=5):
    url = f"{VT_BASE_URL}/analyses/{analysis_id}"
    waited = 0
    while waited < max_wait:
        resp = requests.get(url, headers=vt_headers())
        if resp.status_code == 200:
            data = resp.json()
            status = data["data"]["attributes"]["status"]
            if status == "completed":
                return data
        time.sleep(interval)
        waited += interval
    return None


def parse_verdict(stats: dict):
    malicious = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)
    total = malicious + suspicious
    if total == 0:
        return "✅ XAVFSIZ", 0
    elif total <= 2:
        return "⚠️ SHUBHALI", total
    else:
        return "🚫 XAVFLI", total


# ----------------- TELEGRAM HANDLERLAR -----------------
async def start(update: Update, context: ContextTypes.DEFAULT_TYPE):
    user = update.effective_user
    get_or_create_user(user.id, user.username or user.first_name)
    text = (
        f"Salom, {user.first_name}! 👋\n\n"
        "Men APK Skaner Bot — Telegram orqali kelgan APK fayllarni "
        "VirusTotal xizmati yordamida zararli dastur (virus) bor-yo'qligiga tekshiraman.\n\n"
        "📥 Menga APK faylni yuboring — men uni tekshirib, natijani qaytaraman.\n\n"
        f"Bepul foydalanuvchilar uchun: kuniga {FREE_DAILY_LIMIT} ta skan.\n\n"
        "Buyruqlar:\n"
        "/help — yordam\n"
        "/history — so'nggi skanlaringiz"
    )
    await update.message.reply_text(text)


async def help_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text(
        "📖 Qo'llanma:\n\n"
        "1. Menga .apk fayl yuboring (hujjat sifatida, rasm emas)\n"
        f"2. Fayl hajmi {MAX_FILE_SIZE_MB}MB dan oshmasligi kerak\n"
        "3. Men avval bazada borligini tekshiraman (tez), bo'lmasa yuklab tekshiraman (1-2 daqiqa)\n"
        "4. Natija: XAVFSIZ ✅ / SHUBHALI ⚠️ / XAVFLI 🚫\n\n"
        "/history — oxirgi 5 ta skaningizni ko'rish"
    )


async def history_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE):
    user_id = update.effective_user.id
    rows = get_history(user_id)
    if not rows:
        await update.message.reply_text("Sizda hali skan tarixi yo'q.")
        return
    lines = ["🕘 So'nggi skanlaringiz:\n"]
    for fname, verdict, mal_count, ts in rows:
        lines.append(f"• {fname} — {verdict} ({mal_count} ta aniqlash) — {ts}")
    await update.message.reply_text("\n".join(lines))


async def handle_document(update: Update, context: ContextTypes.DEFAULT_TYPE):
    user = update.effective_user
    doc = update.message.document

    if not doc.file_name.lower().endswith(".apk"):
        await update.message.reply_text("⚠️ Iltimos, faqat .apk fayl yuboring.")
        return

    if doc.file_size > MAX_FILE_SIZE_MB * 1024 * 1024:
        await update.message.reply_text(f"⚠️ Fayl hajmi {MAX_FILE_SIZE_MB}MB dan oshmasligi kerak.")
        return

    get_or_create_user(user.id, user.username or user.first_name)

    if not can_scan(user.id):
        await update.message.reply_text(
            f"❌ Bugungi bepul limit ({FREE_DAILY_LIMIT} ta) tugadi.\n"
            "Cheksiz skan uchun premium sotib oling: /help"
        )
        return

    status_msg = await update.message.reply_text("🔍 Fayl tekshirilmoqda, iltimos kuting...")

    file = await context.bot.get_file(doc.file_id)
    local_path = f"/tmp/{doc.file_unique_id}.apk"
    await file.download_to_drive(local_path)

    try:
        file_hash = get_file_hash(local_path)
        report = check_hash_report(file_hash)

        if report:
            stats = report["data"]["attributes"]["last_analysis_stats"]
        else:
            analysis_id = upload_file_to_vt(local_path)
            if not analysis_id:
                await status_msg.edit_text("❌ VirusTotal'ga yuklashda xatolik yuz berdi. Keyinroq urinib ko'ring.")
                return
            result = poll_analysis(analysis_id)
            if not result:
                await status_msg.edit_text("⏳ Tekshirish juda uzoq davom etyapti. Keyinroq /history orqali tekshiring.")
                return
            stats = result["data"]["attributes"]["stats"]

        verdict, mal_count = parse_verdict(stats)
        increment_scan(user.id)
        log_scan(user.id, doc.file_name, verdict, mal_count)

        text = (
            f"📄 Fayl: {doc.file_name}\n"
            f"🔎 Natija: {verdict}\n"
            f"🦠 Aniqlagan antivirus dasturlar soni: {mal_count}\n\n"
            f"🔗 To'liq hisobot: https://www.virustotal.com/gui/file/{file_hash}"
        )
        await status_msg.edit_text(text)

    except Exception as e:
        logger.error(f"Xatolik: {e}")
        await status_msg.edit_text("❌ Tekshirishda xatolik yuz berdi. Qaytadan urinib ko'ring.")
    finally:
        if os.path.exists(local_path):
            os.remove(local_path)


async def unknown(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text("APK faylni hujjat sifatida yuboring, yoki /help bosing.")


# ----------------- ISHGA TUSHIRISH -----------------
def main():
    init_db()
    app = Application.builder().token(BOT_TOKEN).build()

    app.add_handler(CommandHandler("start", start))
    app.add_handler(CommandHandler("help", help_cmd))
    app.add_handler(CommandHandler("history", history_cmd))
    app.add_handler(MessageHandler(filters.Document.ALL, handle_document))
    app.add_handler(MessageHandler(filters.ALL, unknown))

    logger.info("Bot ishga tushdi...")
    app.run_polling()


if __name__ == "__main__":
    main()
