import os
import logging
import base64
import zipfile
import unicodedata
import hashlib
from io import BytesIO

from telegram.ext import (
    ApplicationBuilder, CommandHandler, MessageHandler, ConversationHandler, filters, CallbackContext
)
from telegram import Update

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.asymmetric import rsa, padding

# Настройка логирования
logging.basicConfig(
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    level=logging.INFO
)
logger = logging.getLogger(__name__)

# Состояния для разговоров
ENCRYPT_WAIT_FILE, ENCRYPT_WAIT_PASSWORD = range(2)
DECRYPT_WAIT_FILE, DECRYPT_WAIT_PASSWORD = range(2, 4)

# Глобальная база зашифрованных файлов:
# Ключ – MD5-хеш контейнера, значение – словарь с полями "data" и "attempts"
encrypted_files_db = {}

def get_user_display_name(update: Update) -> str:
    # Возвращает имя пользователя: сначала имя и фамилию, затем username.
    user = update.message.from_user
    if user.first_name and user.last_name:
        return f"{user.first_name} {user.last_name}"
    elif user.first_name:
        return user.first_name
    elif user.username:
        return f"@{user.username}"
    return "Пользователь"

def is_valid_password(password: str) -> bool:
    # Пароль допустим, если не содержит символы категории 'So' (эмодзи и т.п.).
    for ch in password:
        if unicodedata.category(ch) == 'So':
            return False
    return True

def derive_key(password: str, salt: bytes) -> bytes:
    # Вывод ключа из пароля с использованием PBKDF2HMAC.
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100000,
    )
    return kdf.derive(password.encode())

def aes_encrypt(key: bytes, data: bytes) -> bytes:
    # Шифрование AES-CBC с PKCS#7-паддингом. Возвращает iv + ciphertext.
    iv = os.urandom(16)
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    encryptor = cipher.encryptor()
    pad_length = 16 - (len(data) % 16)
    data_padded = data + bytes([pad_length]) * pad_length
    ct = encryptor.update(data_padded) + encryptor.finalize()
    return iv + ct

def aes_decrypt(key: bytes, encrypted_data: bytes) -> bytes:
    # Расшифровка AES-CBC с PKCS#7-паддингом. Первые 16 байт – IV.
    iv = encrypted_data[:16]
    ct = encrypted_data[16:]
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    decryptor = cipher.decryptor()
    data_padded = decryptor.update(ct) + decryptor.finalize()
    pad_length = data_padded[-1]
    return data_padded[:-pad_length]

# --- Обработчики команд ---

async def start(update: Update, context: CallbackContext) -> None:
    user = get_user_display_name(update)
    await update.message.reply_text(
        "------------------------------------------------------\n"
        "TERMINAL OS v0.51\n"
        "------------------------------------------------------\n"
        "Добро пожаловать на терминал <b>TERMINAL_133 (ZONE_70)</b>\n\n"
        f"Вход выполнен под профилем: {user}. Ваш доступ - заключенный.\n\n"
        "Напечатайте команду <b>/encrypt</b>, чтобы начать процесс шифрования файла.\n"
        "Напечатайте команду <b>/decrypt</b>, чтобы начать процесс расшифровки файла.\n"
        "Напечатайте команду <b>/info</b>, чтобы узнать информацию об терминале.",
        parse_mode="HTML"
    )

async def info(update: Update, context: CallbackContext) -> None:
    await update.message.reply_text(
        "ReadLog V1.12\n\n"
        "Открытие файла журнала <b>ADMIN_INFO.LOG</b>\n\n"
        "Оригинальный текст: <b>Русский</b>\n\n"
        "------------------------------------------------------\n"
        "<b>ИНФОРМАЦИЯ О СИСТЕМЕ</b>\n"
        "------------------------------------------------------\n"
        "Создано при помощи наблюдений со стороны Смотрителя.\n"
        "Составление программы протокола по шифрованию файлов: Калищук Н.В (Артем Кудасаев) <b>[ADMIN ZONE_70]</b>"
        parse_mode="HTML"
    )

async def cancel(update: Update, context: CallbackContext) -> int:
    await update.message.reply_text(
        "<b>MSGCAT: :NEW_OBJ</b>\n\n"
        "Отменено <b>заключенным.</b>\n\n"
        "<b>MSGDEC_STATUS: :E_DONE</b>",
        parse_mode="HTML"
        )
    return ConversationHandler.END

# --- Этап шифрования ---

async def encrypt_command(update: Update, context: CallbackContext) -> int:
    await update.message.reply_text(
        r"\\Root\encrypt"
        "\n\nОтправьте <b>файл</b> для протокола шифрования.",
        parse_mode="HTML"
        )
    return ENCRYPT_WAIT_FILE

async def encrypt_file_received(update: Update, context: CallbackContext) -> int:
    document = update.message.document
    if not document:
        await update.message.reply_text("<b>MSGCAT: ://ERR</b>\n\nНеобходимо отправить <b>файл</b>.", parse_mode="HTML")
        return ENCRYPT_WAIT_FILE
    file = await document.get_file()
    file_content = await file.download_as_bytearray()
    context.user_data['file_content'] = bytes(file_content)
    context.user_data['file_name'] = document.file_name
    await update.message.reply_text(
        "<b>MSGCAT: :NEW_OBJ</b>\n\n"
        "Введите <b>пароль</b> для протокола защиты ключа архива (только текст, без эмодзи).",
        parse_mode="HTML"
        )
    return ENCRYPT_WAIT_PASSWORD

async def encrypt_password_received(update: Update, context: CallbackContext) -> int:
    password = update.message.text.strip()
    if not is_valid_password(password):
        await update.message.reply_text("<b>MSGCAT: ://ERR</b>\n\n<b>Пароль</b> содержит недопустимые символы (эмодзи). Введите текстовый <b>пароль.</b>", parse_mode="HTML")
        return ENCRYPT_WAIT_PASSWORD

    file_content = context.user_data.get('file_content')
    file_name = context.user_data.get('file_name')
    if not file_content or not file_name:
        await update.message.reply_text("<b>MSGCAT: ://ERR</b>\n\n<b>Файл</b> не найден.", parse_mode="HTML")
        return ConversationHandler.END

    # 1. Архивируем исходный файл (в памяти)
    zip_buffer = BytesIO()
    with zipfile.ZipFile(zip_buffer, 'w', zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(file_name, file_content)
    zip_data = zip_buffer.getvalue()

    # 2. Генерируем случайный ключ для шифрования архива
    archive_key = os.urandom(32)
    encrypted_archive = aes_encrypt(archive_key, zip_data)

    # 3. Защищаем archive_key с помощью пароля
    salt = os.urandom(16)
    derived_key = derive_key(password, salt)
    encrypted_key = aes_encrypt(derived_key, archive_key)
    # Сохраняем соль + зашифрованный ключ
    encrypted_key_combined = salt + encrypted_key

    # 4. Создаём контейнерный ZIP-архив с двумя файлами:
    #    - "encrypted_archive.bin": зашифрованный архив
    #    - "encrypted_key.bin": соль + зашифрованный ключ
    container_buffer = BytesIO()
    container_filename = f"encrypted_{file_name}.zip"
    with zipfile.ZipFile(container_buffer, 'w', zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("encrypted_archive.bin", encrypted_archive)
        zf.writestr("encrypted_key.bin", encrypted_key_combined)
    container_data = container_buffer.getvalue()

    # Вычисляем MD5-хеш контейнера как идентификатор
    file_hash = hashlib.md5(container_data).hexdigest()
    # Сохраняем в глобальной базе
    encrypted_files_db[file_hash] = {"data": container_data, "attempts": 0}

    # Сохраняем контейнер во временный файл и отправляем его
    with open(container_filename, 'wb') as f:
        f.write(container_data)
    with open(container_filename, 'rb') as f:
        await context.bot.send_document(
            chat_id=update.message.chat_id,
            document=BytesIO(f.read()),
            filename=container_filename
        )
    await update.message.reply_text(
        "Внимание: <b>Файл</b> зашифрован и отправлен на терминал <b>TERMINAL_://ERR.</b>\n"
        "<b>Сохраните пароль</b> — он понадобится для протокола расшифровки ключа.\n\n"
        "<b>MSGDEC_STATUS: :E_DONE</b>", 
        parse_mode="HTML"
        )
    return ConversationHandler.END

# --- Этап расшифровки ---

async def decrypt_command(update: Update, context: CallbackContext) -> int:
    await update.message.reply_text(
        r"\\Root\decrypt"
        "\n\nОтправьте зашифрованный <b>ZIP‑архив</b> для выполнения протокола дешифрования",
        parse_mode="HTML"
        )
    context.user_data["decrypt_attempts"] = 0
    return DECRYPT_WAIT_FILE

async def decrypt_file_received(update: Update, context: CallbackContext) -> int:
    document = update.message.document
    if not document:
        await update.message.reply_text("<b>MSGCAT: ://ERR</b>\n\nНеобходимо отправить <b>архив</b>.", parse_mode="HTML")
        return DECRYPT_WAIT_FILE
    file = await document.get_file()
    file_content = await file.download_as_bytearray()
    context.user_data['zip_file'] = bytes(file_content)
    # Вычисляем хеш полученного контейнера
    file_hash = hashlib.md5(context.user_data['zip_file']).hexdigest()
    context.user_data['file_hash'] = file_hash

    # Проверяем, есть ли этот файл в базе
    if file_hash not in encrypted_files_db:
        await update.message.reply_text("<b>MSGCAT: ://ERR</b>\n\nЭтот <b>файл</b> заблокирован или не найден в базе <b>TERMINAL_://ERR.</b>.\nРасшифровка невозможна.", parse_mode="HTML")
        return ConversationHandler.END

    await update.message.reply_text(
        "<b>MSGCAT: :NEW_OBJ</b>\n\n"
        "Введите <b>пароль</b> для протокола расшифровки ключа (только текст, без эмодзи).",
        parse_mode="HTML"
        )
    return DECRYPT_WAIT_PASSWORD

async def decrypt_password_received(update: Update, context: CallbackContext) -> int:
    password = update.message.text.strip()
    if not is_valid_password(password):
        await update.message.reply_text("<b>MSGCAT: ://ERR</b>\n\n<b>Пароль</b> содержит недопустимые символы (эмодзи). Введите текстовый <b>пароль.</b>", parse_mode="HTML")
        return DECRYPT_WAIT_PASSWORD

    attempts = context.user_data.get("decrypt_attempts", 0)
    file_hash = context.user_data.get('file_hash')
    if not file_hash or file_hash not in encrypted_files_db:
        await update.message.reply_text("<b>MSGCAT: ://ERR</b>\n\n<b>Файл</b> заблокирован или не найден.")
        return ConversationHandler.END

    try:
        zip_file = context.user_data['zip_file']
        container_buffer = BytesIO(zip_file)
        with zipfile.ZipFile(container_buffer, 'r') as zf:
            encrypted_archive = zf.read("encrypted_archive.bin")
            encrypted_key_file = zf.read("encrypted_key.bin")
    except Exception as e:
        await update.message.reply_text(f"<b>MSGCAT: ://ERR</b>\n\nОшибка при чтении <b>архива</b>: {str(e)}")
        return ConversationHandler.END

    salt = encrypted_key_file[:16]
    encrypted_key = encrypted_key_file[16:]
    derived_key = derive_key(password, salt)

    try:
        archive_key = aes_decrypt(derived_key, encrypted_key)
        zip_data = aes_decrypt(archive_key, encrypted_archive)
    except Exception as e:
        attempts += 1
        context.user_data["decrypt_attempts"] = attempts
        if attempts >= 3:
            # Удаляем файл из базы
            if file_hash in encrypted_files_db:
                del encrypted_files_db[file_hash]
            await update.message.reply_text(
                f"<b>MSGCAT: ://ERR_{0 + attempts}</b>\n\n"
                "Протокол защиты <b>активирован</b>, терминал <b>заблокировал</b> дешифровку и удалил <b>файл</b> из базы.\n"
                "Превышено максимальное число <b>попыток.</b>\n\n"
                "<b>MSGDEC_STATUS: :E_DONE</b>",
                parse_mode="HTML"
                )
            return ConversationHandler.END
        else:
            await update.message.reply_text(
                f"<b>MSGCAT: ://ERR_{0 + attempts}</b>\n\n"
                f"<b>Неверный пароль</b> для протокола расшифровки ключа или архива.\nОсталось попыток: <b>{3 - attempts}</b>",
                parse_mode="HTML"
                )
            return DECRYPT_WAIT_PASSWORD

    zip_buffer = BytesIO(zip_data)
    try:
        with zipfile.ZipFile(zip_buffer, 'r') as zf:
            names = zf.namelist()
            if not names:
                await update.message.reply_text("<b>MSGCAT: ://ERR</b>\n\n<b>Архив</b> пуст.", parse_mode="HTML")
                return ConversationHandler.END
            original_filename = names[0]
            file_data = zf.read(original_filename)
    except Exception as e:
        await update.message.reply_text(f"<b>MSGCAT: ://ERR</b>\n\nОшибка при извлечении <b>файла</b> из <b>архива</b>: {str(e)}", parse_mode="HTML")
        return ConversationHandler.END

    output_filename = f"decrypted_{original_filename}"
    with open(output_filename, 'wb') as f:
        f.write(file_data)
    with open(output_filename, 'rb') as f:
        await context.bot.send_document(
            chat_id=update.message.chat_id,
            document=BytesIO(f.read()),
            filename=output_filename
        )
    await update.message.reply_text(
        "Внимание: <b>Файл</b> успешно расшифрован.\n\n"
        "<b>MSGDEC_STATUS: :E_DONE</b>",
        parse_mode="HTML"
        )
    # Можно удалить запись из базы, если файл успешно расшифрован
    if file_hash in encrypted_files_db:
        del encrypted_files_db[file_hash]
    return ConversationHandler.END

# --- Основа ---

def main():
    token = os.environ.get("BOT_TOKEN")
    if not token:
        raise RuntimeError("Не задана переменная окружения BOT_TOKEN")
    app = ApplicationBuilder().token(token).build()

    app.add_handler(CommandHandler("start", start))
    app.add_handler(CommandHandler("info", info))

    conv_encrypt = ConversationHandler(
        entry_points=[CommandHandler("encrypt", encrypt_command)],
        states={
            ENCRYPT_WAIT_FILE: [MessageHandler(filters.Document.ALL, encrypt_file_received)],
            ENCRYPT_WAIT_PASSWORD: [MessageHandler(filters.TEXT & ~filters.COMMAND, encrypt_password_received)]
        },
        fallbacks=[CommandHandler("cancel", cancel)],
        allow_reentry=True
    )
    app.add_handler(conv_encrypt)

    conv_decrypt = ConversationHandler(
        entry_points=[CommandHandler("decrypt", decrypt_command)],
        states={
            DECRYPT_WAIT_FILE: [MessageHandler(filters.Document.ALL, decrypt_file_received)],
            DECRYPT_WAIT_PASSWORD: [MessageHandler(filters.TEXT & ~filters.COMMAND, decrypt_password_received)]
        },
        fallbacks=[CommandHandler("cancel", cancel)],
        allow_reentry=True
    )
    app.add_handler(conv_decrypt)

    app.run_polling()

if __name__ == '__main__':
    main()
