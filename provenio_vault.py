"""Provenio 3.7: шифрование базы паролем аккаунта, автобэкап и восстановление, обновление внутри программы.

Шифрование: AES-256-GCM из системной библиотеки Windows (CNG, bcrypt.dll). Ключ данных (DEK) случайный;
он хранится в vault.json зашифрованным ключом из пароля аккаунта (scrypt). Смена пароля перешифровывает
только DEK. Пока Provenio открыт, база расшифрована (SQLite иначе не умеет); при выходе она снова
шифруется в provenio.db.enc, а открытая копия удаляется. Снимки страниц лежат отдельно и не шифруются.
"""
import base64
import ctypes
import hashlib
import json
import os
import re
import secrets
import shutil
import sqlite3
import tempfile
import threading
import time
import zipfile

import provenio as P

MAGIC = b"PVV1"
_KEY = {"dek": None}
_LOCK = threading.RLock()


# ======================================================================= AES-256-GCM через Windows CNG
class _AuthInfo(ctypes.Structure):
    _fields_ = [("cbSize", ctypes.c_ulong), ("dwInfoVersion", ctypes.c_ulong),
                ("pbNonce", ctypes.c_void_p), ("cbNonce", ctypes.c_ulong),
                ("pbAuthData", ctypes.c_void_p), ("cbAuthData", ctypes.c_ulong),
                ("pbTag", ctypes.c_void_p), ("cbTag", ctypes.c_ulong),
                ("pbMacContext", ctypes.c_void_p), ("cbMacContext", ctypes.c_ulong),
                ("cbAAD", ctypes.c_ulong), ("cbData", ctypes.c_ulonglong), ("dwFlags", ctypes.c_ulong)]


def available():
    return os.name == "nt"


def _gcm(key, data, nonce, tag=None, encrypt=True, aad=MAGIC):
    if not available():
        raise RuntimeError("Шифрование базы доступно только в Windows")
    bc = ctypes.WinDLL("bcrypt")
    alg, hkey = ctypes.c_void_p(), ctypes.c_void_p()

    def ok(st, what):
        if st != 0:
            raise ValueError("Не удалось расшифровать: неверный пароль или файл повреждён" if what == "decrypt"
                             else f"Ошибка шифрования Windows ({what}: 0x{st & 0xffffffff:08x})")
    ok(bc.BCryptOpenAlgorithmProvider(ctypes.byref(alg), ctypes.c_wchar_p("AES"), None, 0), "open")
    try:
        mode = ctypes.create_unicode_buffer("ChainingModeGCM")
        ok(bc.BCryptSetProperty(alg, ctypes.c_wchar_p("ChainingMode"), mode, ctypes.sizeof(mode), 0), "mode")
        kb = ctypes.create_string_buffer(key, len(key))
        ok(bc.BCryptGenerateSymmetricKey(alg, ctypes.byref(hkey), None, 0, kb, len(key), 0), "key")
        try:
            nb = ctypes.create_string_buffer(nonce, 12)
            ad = ctypes.create_string_buffer(aad, len(aad)) if aad else None
            tb = ctypes.create_string_buffer(tag or b"\0" * 16, 16)
            info = _AuthInfo(cbSize=ctypes.sizeof(_AuthInfo), dwInfoVersion=1,
                             pbNonce=ctypes.cast(nb, ctypes.c_void_p), cbNonce=12,
                             pbAuthData=ctypes.cast(ad, ctypes.c_void_p) if ad else None, cbAuthData=len(aad or b""),
                             pbTag=ctypes.cast(tb, ctypes.c_void_p), cbTag=16)
            inp = ctypes.create_string_buffer(data, len(data)) if data else ctypes.create_string_buffer(1)
            out = ctypes.create_string_buffer(max(1, len(data)))
            n = ctypes.c_ulong()
            fn = bc.BCryptEncrypt if encrypt else bc.BCryptDecrypt
            ok(fn(hkey, inp, len(data), ctypes.byref(info), None, 0, out, len(data), ctypes.byref(n), 0),
               "encrypt" if encrypt else "decrypt")
            return out.raw[:n.value], tb.raw
        finally:
            bc.BCryptDestroyKey(hkey)
    finally:
        bc.BCryptCloseAlgorithmProvider(alg, 0)


def seal(key, data):
    nonce = secrets.token_bytes(12)
    ct, tag = _gcm(key, data, nonce)
    return MAGIC + nonce + tag + ct


def unseal(key, blob):
    if blob[:4] != MAGIC or len(blob) < 32:
        raise ValueError("Это не зашифрованный файл Provenio")
    pt, _ = _gcm(key, blob[32:], blob[4:16], tag=blob[16:32], encrypt=False)
    return pt


# ======================================================================= ключи
def _vault_path():
    return os.path.join(P.DATA_DIR, "vault.json")


def enc_path():
    return P.DB_PATH + ".enc"


def vault():
    try:
        with open(_vault_path(), encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def enabled():
    return bool(vault())


def unlocked():
    return _KEY["dek"] is not None


def _kek(password, v):
    return hashlib.scrypt(str(password).encode("utf-8"), salt=base64.b64decode(v["salt"]), n=v["n"], r=v["r"], p=v["p"],
                          maxmem=128 * 1024 * 1024, dklen=32)


def _save_vault(v):
    tmp = _vault_path() + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(v, f)
    os.replace(tmp, _vault_path())


def enable(password):
    if enabled():
        raise ValueError("Шифрование уже включено")
    if not available():
        raise RuntimeError("Шифрование базы доступно только в Windows")
    v = {"v": 1, "salt": base64.b64encode(secrets.token_bytes(16)).decode(), "n": 2 ** 15, "r": 8, "p": 1}
    dek = secrets.token_bytes(32)
    v["wrapped"] = base64.b64encode(seal(_kek(password, v), dek)).decode()
    unseal(_kek(password, v), base64.b64decode(v["wrapped"]))          # проверка до сохранения
    _save_vault(v)
    _KEY["dek"] = dek


def unlock(password):
    v = vault()
    if not v:
        return False
    _KEY["dek"] = unseal(_kek(password, v), base64.b64decode(v["wrapped"]))
    return True


def rewrap(old, new):
    """Смена пароля: перешифровать только ключ данных."""
    v = vault()
    if not v:
        return
    dek = unseal(_kek(old, v), base64.b64decode(v["wrapped"]))
    v["salt"] = base64.b64encode(secrets.token_bytes(16)).decode()
    v["wrapped"] = base64.b64encode(seal(_kek(new, v), dek)).decode()
    _save_vault(v)
    _KEY["dek"] = dek


def disable(password):
    """Выключить: расшифровать базу на месте и удалить ключ."""
    v = vault()
    if not v:
        return
    dek = unseal(_kek(password, v), base64.b64decode(v["wrapped"]))
    if os.path.exists(enc_path()) and not os.path.exists(P.DB_PATH):
        decrypt_db(dek)
    if os.path.exists(enc_path()):
        os.remove(enc_path())
    os.remove(_vault_path())
    _KEY["dek"] = None


def forget():
    _KEY["dek"] = None


def locked_at_start():
    """База есть только в зашифрованном виде — до входа открыть её нельзя."""
    return enabled() and not os.path.exists(P.DB_PATH) and os.path.exists(enc_path())


def decrypt_db(dek=None):
    dek = dek or _KEY["dek"]
    with open(enc_path(), "rb") as f:
        data = unseal(dek, f.read())
    tmp = P.DB_PATH + ".tmp"
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, P.DB_PATH)


def encrypt_db():
    """Зашифровать закрытую базу в provenio.db.enc и удалить открытую копию. Перед удалением — проверка."""
    if not (enabled() and unlocked() and os.path.exists(P.DB_PATH)):
        return False
    with open(P.DB_PATH, "rb") as f:
        data = f.read()
    blob = seal(_KEY["dek"], data)
    if hashlib.sha256(unseal(_KEY["dek"], blob)).digest() != hashlib.sha256(data).digest():
        raise RuntimeError("Проверка шифрования не прошла — база оставлена как есть")
    tmp = enc_path() + ".tmp"
    with open(tmp, "wb") as f:
        f.write(blob)
    os.replace(tmp, enc_path())
    for p in (P.DB_PATH, P.DB_PATH + "-wal", P.DB_PATH + "-shm", P.DB_PATH + "-journal"):
        try:
            os.remove(p)
        except OSError:
            pass
    return True


# ======================================================================= бэкапы
def backup_dir():
    d = (P.load_settings().get("backup_dir") or "").strip() or os.path.join(P.DATA_DIR, "backups")
    os.makedirs(os.path.join(d, "snapshots"), exist_ok=True)
    return d


def _state_path():
    return os.path.join(P.DATA_DIR, "backup_state.json")


def backup_state():
    try:
        with open(_state_path(), encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


NAME_RE = re.compile(r"^provenio-\d{8}-\d{6}(-[a-z]+)?\.(zip|pvbak)$")


def backup_now(store, tag=""):
    """Копия базы и настроек (ZIP; если включено шифрование — зашифрованная). Снимки страниц складываются
    рядом в общую папку snapshots: они неизменяемые и называются по хэшу, поэтому копируются один раз."""
    with _LOCK:
        d = backup_dir()
        fd, tmpdb = tempfile.mkstemp(suffix=".db", prefix="pvbak_")
        os.close(fd)
        try:
            con = sqlite3.connect(tmpdb)
            with store.lock:
                store.db.backup(con)
            con.close()
            buf = tempfile.SpooledTemporaryFile(max_size=64 * 1024 * 1024)
            with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
                z.write(tmpdb, "provenio.db")
                for name in ("settings.json", "collab.json", "labs.json", "account.json", "vault.json"):
                    p = os.path.join(P.DATA_DIR, name)
                    if os.path.exists(p):
                        z.write(p, name)
                z.writestr("backup.json", json.dumps({"app": P.APP_VERSION, "created": P.now_iso(),
                                                      "encrypted": enabled()}, ensure_ascii=False))
            buf.seek(0)
            data = buf.read()
            buf.close()
        finally:
            os.remove(tmpdb)
        copied = 0
        for name in os.listdir(store.snap_dir):
            dst = os.path.join(d, "snapshots", name)
            if not os.path.exists(dst):
                shutil.copy2(os.path.join(store.snap_dir, name), dst)
                copied += 1
        stamp = time.strftime("%Y%m%d-%H%M%S")
        enc = enabled() and unlocked()
        fname = f"provenio-{stamp}{'-' + tag if tag else ''}.{'pvbak' if enc else 'zip'}"
        with open(os.path.join(d, fname), "wb") as f:
            f.write(seal(_KEY["dek"], data) if enc else data)
        st = backup_state()
        st.update(last=time.time(), last_name=fname)
        with open(_state_path(), "w", encoding="utf-8") as f:
            json.dump(st, f)
        prune(int(P.load_settings().get("backup_keep") or 14))
        return {"name": fname, "size": len(data), "snapshots_copied": copied, "encrypted": enc}


def backups():
    d = backup_dir()
    out = []
    for n in sorted(os.listdir(d), reverse=True):
        if NAME_RE.match(n):
            p = os.path.join(d, n)
            out.append({"name": n, "size": os.path.getsize(p), "encrypted": n.endswith(".pvbak"),
                        "created": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(os.path.getmtime(p)))})
    return out


def prune(keep):
    keep = max(1, keep)
    regular = [b for b in backups() if not b["name"].split(".")[0].endswith("-restore")]
    for b in regular[keep:]:
        try:
            os.remove(os.path.join(backup_dir(), b["name"]))
        except OSError:
            pass


def due(hours=24):
    s = P.load_settings()
    if s.get("backup_auto") is False:
        return False
    if enabled() and not unlocked():
        return False
    return time.time() - float(backup_state().get("last") or 0) > hours * 3600


def read_backup(name):
    if not NAME_RE.match(name or ""):
        raise ValueError("Неизвестная копия")
    with open(os.path.join(backup_dir(), name), "rb") as f:
        data = f.read()
    if name.endswith(".pvbak"):
        if not unlocked():
            raise ValueError("Копия зашифрована — войдите в аккаунт")
        data = unseal(_KEY["dek"], data)
    return data


def restore_db_bytes(name):
    """База из копии (байты SQLite) и проверка, что это действительно база Provenio."""
    import io
    with zipfile.ZipFile(io.BytesIO(read_backup(name))) as z:
        db = z.read("provenio.db")
    if not db.startswith(b"SQLite format 3\0"):
        raise ValueError("В копии нет базы Provenio")
    return db


def restore_snapshots(snap_dir):
    src = os.path.join(backup_dir(), "snapshots")
    n = 0
    for name in os.listdir(src):
        dst = os.path.join(snap_dir, name)
        if not os.path.exists(dst):
            shutil.copy2(os.path.join(src, name), dst)
            n += 1
    return n


# ======================================================================= обновление внутри программы
def parse_sums(text):
    out = {}
    for line in text.splitlines():
        m = re.match(r"^([0-9a-fA-F]{64})\s+\*?(.+?)\s*$", line.strip())
        if m:
            out[m.group(2)] = m.group(1).lower()
    return out


def pick_asset(assets, portable):
    for a in assets:
        n = a.get("name", "")
        if n.endswith(".exe") and (("portable" in n.lower()) == bool(portable)):
            return a
    return None
