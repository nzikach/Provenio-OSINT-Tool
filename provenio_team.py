"""3.5: командная работа и наблюдение.

- подпись Ed25519 (RFC 8032, без внешних библиотек): ключ этой установки Provenio;
- подписанный пакет кейса (.provenio): экспорт, проверка подписи и хэшей, импорт новым кейсом или слиянием;
- «четыре глаза»: подтверждение или возражение второго аналитика к каждому выводу;
- наблюдения: любой инструмент перезапускается по расписанию, новые находки — в уведомления
  (след человека в сети, утечки, ключевые слова в Telegram-каналах);
- планы расследования: пошаговые чек-листы для типовых задач.
"""
import base64
import hashlib
import io
import json
import os
import re
import time
import uuid
import zipfile

import provenio as P
import provenio_tools as T

# ================================================================= Ed25519 (RFC 8032, раздел 6)
_p = 2 ** 255 - 19
_q = 2 ** 252 + 27742317777372353535851937790883648493


def _inv(x):
    return pow(x, _p - 2, _p)


_d = -121665 * _inv(121666) % _p
_I = pow(2, (_p - 1) // 4, _p)


def _sha512(s):
    return hashlib.sha512(s).digest()


def _hq(s):
    return int.from_bytes(_sha512(s), "little") % _q


def _add(P1, Q):
    A, B = (P1[1] - P1[0]) * (Q[1] - Q[0]) % _p, (P1[1] + P1[0]) * (Q[1] + Q[0]) % _p
    C, D = 2 * P1[3] * Q[3] * _d % _p, 2 * P1[2] * Q[2] % _p
    E, F, G, H = B - A, D - C, D + C, B + A
    return (E * F, G * H, F * G, E * H)


def _mul(s, P1):
    Q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            Q = _add(Q, P1)
        P1 = _add(P1, P1)
        s >>= 1
    return Q


def _eq(P1, Q):
    return (P1[0] * Q[2] - Q[0] * P1[2]) % _p == 0 and (P1[1] * Q[2] - Q[1] * P1[2]) % _p == 0


def _recover_x(y, sign):
    if y >= _p:
        return None
    x2 = (y * y - 1) * _inv(_d * y * y + 1)
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_p + 3) // 8, _p)
    if (x * x - x2) % _p != 0:
        x = x * _I % _p
    if (x * x - x2) % _p != 0:
        return None
    if (x & 1) != sign:
        x = _p - x
    return x


_gy = 4 * _inv(5) % _p
_gx = _recover_x(_gy, 0)
_G = (_gx, _gy, 1, _gx * _gy % _p)


def _compress(P1):
    zi = _inv(P1[2])
    x, y = P1[0] * zi % _p, P1[1] * zi % _p
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def _decompress(s):
    if len(s) != 32:
        return None
    y = int.from_bytes(s, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    return None if x is None else (x, y, 1, x * y % _p)


def _expand(secret):
    h = _sha512(secret)
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def ed_public(secret):
    return _compress(_mul(_expand(secret)[0], _G))


def ed_sign(secret, msg):
    a, prefix = _expand(secret)
    A = _compress(_mul(a, _G))
    r = _hq(prefix + msg)
    Rs = _compress(_mul(r, _G))
    s = (r + _hq(Rs + A + msg) * a) % _q
    return Rs + int.to_bytes(s, 32, "little")


def ed_verify(public, msg, sig):
    if len(sig) != 64:
        return False
    A, R = _decompress(public), _decompress(sig[:32])
    if not A or not R:
        return False
    s = int.from_bytes(sig[32:], "little")
    if s >= _q:
        return False
    return _eq(_mul(s, _G), _add(R, _mul(_hq(sig[:32] + public + msg), A)))


def fingerprint(public):
    h = hashlib.sha256(public).hexdigest()[:20].upper()
    return " ".join(h[i:i + 4] for i in range(0, 20, 4))


def signing_key():
    """Ключ подписи этой установки. Секрет зашифрован средствами Windows (DPAPI)."""
    path = os.path.join(P.DATA_DIR, "signing_key.json")
    try:
        with open(path, encoding="utf-8") as f:
            d = json.load(f)
        if d.get("secret_dpapi"):
            sec = P._dpapi(base64.b64decode(d["secret_dpapi"]), False)
        else:
            sec = bytes.fromhex(d["secret_plain"])
        if sec and len(sec) == 32:
            return sec, bytes.fromhex(d["public"])
    except (OSError, ValueError, KeyError):
        pass
    sec = os.urandom(32)
    pub = ed_public(sec)
    enc = P._dpapi(sec, True)
    d = {"public": pub.hex(), "created": P.now_iso()}
    if enc:
        d["secret_dpapi"] = base64.b64encode(enc).decode()
    else:
        d["secret_plain"] = sec.hex()
    os.makedirs(P.DATA_DIR, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(d, f, indent=1)
    return sec, pub


# ================================================================= подписанный пакет кейса
SRC_COLS = ("url", "final_url", "fetched", "status", "title", "sha256", "size", "snapshot", "reliability", "kind",
            "tool", "query", "ctype", "note", "ctx", "parent_id", "found_on")
KV_KEYS = ("berkeley", "media5w", "icd", "bias", "review")


def build_package(store, case, signer=""):
    cid = case["id"]
    srcs = store.sources(cid)
    atts = store.attachments(cid)
    data = {"format": "provenio-case/1", "app": f"{P.APP_NAME} {P.APP_VERSION}", "exported": P.now_iso(),
            "signer": str(signer)[:120], "case": {"name": case["name"], "created": case["created"]},
            "sources": [{k: s.get(k) for k in ("id",) + SRC_COLS} for s in srcs],
            "attachments": [{k: a.get(k) for k in ("source_id", "kind", "file", "sha256", "size", "created", "note")}
                            for lst in atts.values() for a in lst],
            "entities": [{"type": e["type"], "value": e["value"], "sources": [x["id"] for x in e["sources"]]}
                         for e in store.entities(cid)],
            "chain": store.chain(cid), "marks": store.marks(cid), "custody": store.custody(cid),
            "ai_log": store.ai_logs(cid), "kv": {k: store.kv_get(cid, k) for k in KV_KEYS if store.kv_get(cid, k)}}
    files = {"case.json": json.dumps(data, ensure_ascii=False, indent=1, default=str).encode("utf-8")}
    for name in {s["snapshot"] for s in srcs if s.get("snapshot")} | {a["file"] for lst in atts.values() for a in lst}:
        try:
            with open(os.path.join(store.snap_dir, os.path.basename(name)), "rb") as f:
                files["files/" + os.path.basename(name)] = f.read()
        except OSError:
            pass
    sec, pub = signing_key()
    manifest = json.dumps({"format": "provenio-case/1", "case": case["name"], "exported": data["exported"],
                           "signer": data["signer"], "public_key": pub.hex(),
                           "files": {n: hashlib.sha256(b).hexdigest() for n, b in sorted(files.items())}},
                          ensure_ascii=False, indent=1).encode("utf-8")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for n, b in files.items():
            z.writestr(n, b)
        z.writestr("manifest.json", manifest)
        z.writestr("signature.ed25519", ed_sign(sec, manifest).hex())
        z.writestr("ПРОЧТИ.txt", "Пакет кейса Provenio. Откройте его в Provenio: Экспорт → «Импорт пакета кейса».\n"
                                 "Подпись Ed25519 в signature.ed25519 заверяет manifest.json, а он — SHA-256 каждого файла.\n"
                                 f"Отпечаток ключа отправителя: {fingerprint(pub)}\n")
    store.audit("case_package_exported", f"{case['name']} отпечаток={fingerprint(pub)} файлов={len(files)}")
    return buf.getvalue()


def check_package(blob):
    """Проверка без импорта: подпись, хэши файлов, отпечаток ключа."""
    try:
        z = zipfile.ZipFile(io.BytesIO(blob))
    except zipfile.BadZipFile:
        raise ValueError("Это не пакет кейса Provenio")
    names = set(z.namelist())
    if not {"manifest.json", "signature.ed25519", "case.json"} <= names:
        raise ValueError("В пакете нет manifest.json, подписи или case.json")
    manifest = z.read("manifest.json")
    m = json.loads(manifest)
    pub = bytes.fromhex(m.get("public_key", ""))
    try:
        sig = bytes.fromhex(z.read("signature.ed25519").decode().strip())
    except ValueError:
        sig = b""
    sig_ok = ed_verify(pub, manifest, sig)
    bad = [n for n, h in m.get("files", {}).items() if n not in names or hashlib.sha256(z.read(n)).hexdigest() != h]
    extra = sorted(names - set(m.get("files", {})) - {"manifest.json", "signature.ed25519", "ПРОЧТИ.txt"})
    own = signing_key()[1]
    return {"Кейс": m.get("case"), "Экспортирован": m.get("exported"), "Отправитель": m.get("signer") or "не указан",
            "Отпечаток ключа": fingerprint(pub), "Это ваш ключ": pub == own,
            "Подпись": "верна" if sig_ok else "НЕВЕРНА — пакет изменён или подделан",
            "Файлов": len(m.get("files", {})), "Изменённые файлы": bad, "Лишние файлы": extra,
            "Можно доверять": sig_ok and not bad and not extra, "_z": z}


def import_package(store, blob, into_case=None):
    chk = check_package(blob)
    z = chk.pop("_z")
    if not chk["Можно доверять"]:
        raise ValueError(f"Пакет не прошёл проверку: подпись {chk['Подпись']}, изменённых файлов {len(chk['Изменённые файлы'])}")
    data = json.loads(z.read("case.json"))
    if into_case:
        cid = int(into_case)
        if not store.case(cid):
            raise ValueError("Кейс для слияния не найден")
    else:
        cid = store.add_case(f"{data['case']['name']} (импорт {chk['Отпечаток ключа'][:9]})")
    for n in z.namelist():
        if n.startswith("files/"):
            name = os.path.basename(n)
            if re.fullmatch(r"[0-9a-f]{16}\.[a-z0-9]{1,5}", name):
                path = os.path.join(store.snap_dir, name)
                if not os.path.exists(path):
                    with open(path, "wb") as f:
                        f.write(z.read(n))
    idmap, added, skipped = {}, 0, 0
    with store.lock:
        have = {(r["url"], r["sha256"]): r["id"] for r in store.db.execute(
            "SELECT id,url,sha256 FROM sources WHERE case_id=?", (cid,))}
        for s in data["sources"]:
            key = (s["url"], s["sha256"])
            if key in have:
                idmap[s["id"]] = have[key]
                skipped += 1
                continue
            vals = [s.get(k) for k in SRC_COLS]
            vals[SRC_COLS.index("parent_id")] = idmap.get(s.get("parent_id"))
            vals[SRC_COLS.index("found_on")] = idmap.get(s.get("found_on"))
            sid = store.db.execute(f"INSERT INTO sources(case_id,{','.join(SRC_COLS)}) VALUES(?{',?' * len(SRC_COLS)})",
                                   [cid] + vals).lastrowid
            idmap[s["id"]] = sid
            added += 1
        for e in data["entities"]:
            for old in e["sources"]:
                if old in idmap:
                    store._link_entities(cid, idmap[old], {(e["type"], e["value"])})
        for a in data["attachments"]:
            if a["source_id"] in idmap:
                dup = store.db.execute("SELECT 1 FROM attachments WHERE source_id=? AND sha256=?",
                                       (idmap[a["source_id"]], a["sha256"])).fetchone()
                if not dup:
                    store.db.execute("INSERT INTO attachments(source_id,kind,file,sha256,size,created,note) VALUES(?,?,?,?,?,?,?)",
                                     (idmap[a["source_id"]], a["kind"], a["file"], a["sha256"], a["size"], a["created"], a.get("note") or ""))
        store.db.commit()
    cmap = {}
    for st in sorted(data.get("chain", []), key=lambda x: x["id"]):
        ref = st.get("ref") or ""
        if st["kind"] in ("source", "tool") and str(ref).isdigit():
            ref = str(idmap.get(int(ref), ""))
        cmap[st["id"]] = store.chain_add(cid, st["kind"], st["title"], st.get("note") or "", cmap.get(st.get("parent_id")), ref)
    for m in data.get("marks", []):
        if m["kind"] == "source" and m["ref_id"] in idmap:
            store.mark(cid, "source", idmap[m["ref_id"]], m["status"], m.get("reason") or "")
    for c in data.get("custody", []):
        store.custody_add(cid, c["from_who"], c["to_who"], c["what"] + f" (из пакета, {c['ts']})", c["method"], c["digest"], c.get("note") or "")
    for k, v in (data.get("kv") or {}).items():
        if k in KV_KEYS and isinstance(v, dict):
            cur = store.kv_get(cid, k, {}) or {}
            if k in ("icd", "review"):
                v = {str(cmap.get(int(x), x)) if str(x).isdigit() else x: y for x, y in v.items()}
            elif k == "media5w":
                v = {str(idmap.get(int(x), x)) if str(x).isdigit() else x: y for x, y in v.items()}
            cur.update({x: y for x, y in v.items() if x not in cur})
            store.kv_set(cid, k, cur)
    store.audit("case_package_imported", f"case={cid} из «{chk['Кейс']}» отпечаток={chk['Отпечаток ключа']} "
                                         f"подпись={chk['Подпись']} источников +{added}, совпало {skipped}")
    return {**chk, "Кейс в Provenio": cid, "Добавлено источников": added, "Уже были": skipped, "Шагов цепочки": len(cmap)}


# ================================================================= «четыре глаза»
def review_set(store, case_id, step_id, status, by, comment=""):
    if status not in ("confirmed", "disputed", ""):
        raise ValueError("Статус: confirmed, disputed или пусто")
    by = " ".join(str(by or "").split())[:80]
    if status and not by:
        raise ValueError("Укажите, кто проверял")
    d = store.kv_get(case_id, "review", {}) or {}
    rec = d.setdefault(str(int(step_id)), {"history": []})
    rec.update(status=status, by=by, comment=str(comment)[:1000], ts=P.now_iso())
    rec["history"] = (rec.get("history") or [])[-20:] + [{"status": status, "by": by, "comment": str(comment)[:300], "ts": rec["ts"]}]
    store.kv_set(case_id, "review", d)
    store.audit("four_eyes", f"case={case_id} шаг={step_id} {status or 'снято'} — {by}: {comment[:80]}")
    return d


# ================================================================= наблюдения
WATCH_KINDS = {"username": "след ника в сети", "email": "аккаунты по email", "leaks": "утечки",
               "telegram_keywords": "ключевые слова в Telegram", "domain_history": "история домена"}


def _flat(x, out, depth=0):
    if depth > 6:
        return out
    if isinstance(x, dict):
        for k, v in x.items():
            if not str(k).startswith("_"):
                _flat(v, out, depth + 1)
    elif isinstance(x, list):
        for v in x[:500]:
            _flat(v, out, depth + 1)
    elif isinstance(x, str) and 3 <= len(x) <= 300 and not re.fullmatch(r"\d{4}-\d\d-\d\d[ T][\d:.]+.*", x):
        out.add(x)
    return out


def watches(store):
    return store.kv_get(0, "watches", []) or []


def watch_set(store, case_id, tool, q, interval_min):
    if tool not in T.TOOLS:
        raise ValueError("Нет такого инструмента")
    lst = [w for w in watches(store) if not (w["case"] == case_id and w["tool"] == tool and w["q"] == q)]
    if int(interval_min or 0) > 0:
        lst.append({"id": uuid.uuid4().hex[:10], "case": int(case_id), "tool": tool, "q": str(q)[:300],
                    "interval": max(60, int(interval_min)), "next": 0, "baseline": [], "last": "", "found": 0})
    store.kv_set(0, "watches", lst)
    store.audit("watch_set", f"case={case_id} {tool} «{q}» каждые {interval_min} мин")
    return lst


def watch_run(store, w):
    res = T.run_tool(w["tool"], {"q": w["q"]})
    items = sorted(_flat(res, set()))
    new = [i for i in items if i not in set(w.get("baseline") or [])] if w.get("baseline") else []
    w["baseline"] = items[:3000]
    w["last"] = P.now_iso()
    w["next"] = time.time() + w["interval"] * 60
    if new:
        w["found"] = w.get("found", 0) + len(new)
        store.notify(w["case"], f"Наблюдение «{WATCH_KINDS.get(w['tool'], w['tool'])}» ({w['q']}): новое — "
                     + "; ".join(new[:5]) + (f" и ещё {len(new) - 5}" if len(new) > 5 else ""))
        store.add_tool_result(w["case"], w["tool"], w["q"], res, title=f"Наблюдение: {w['tool']} {w['q']} (новых: {len(new)})")
    return new


def watches_due(store):
    lst = watches(store)
    ran = 0
    for w in lst:
        if w.get("next", 0) <= time.time():
            try:
                watch_run(store, w)
            except Exception as e:
                w["next"] = time.time() + w["interval"] * 60
                w["last"] = f"{P.now_iso()} ошибка: {type(e).__name__}"
            ran += 1
    if ran:
        cur = {x["id"]: x for x in watches(store)}
        store.kv_set(0, "watches", [w for w in lst if w["id"] in cur])
    return ran


def telegram_keywords(p):
    """Ключевые слова в публичных Telegram-каналах. Ввод: «канал1, канал2 | слово1, слово2».
    Удобно ставить на наблюдение: новые совпадения придут уведомлением."""
    import provenio_preserve as PR
    q = p.get("q", "")
    if "|" not in q:
        raise ValueError("Формат: «канал1, канал2 | слово1, слово2»")
    chans, words = [x.strip().lstrip("@") for x in q.split("|", 1)[0].split(",") if x.strip()], \
        [w.strip().lower() for w in q.split("|", 1)[1].split(",") if w.strip()]
    if not chans or not words:
        raise ValueError("Укажите хотя бы один канал и одно слово")
    hits, errors = [], {}
    for ch in chans[:15]:
        try:
            _, _, _, text = T._fetch_html(f"https://t.me/s/{ch}", max_bytes=3_000_000)
            for post in PR._tg_posts(text):
                low = post["text"].lower()
                found = [w for w in words if w in low]
                if found:
                    hits.append({"Канал": ch, "Пост": f"https://t.me/{post['id']}", "Когда": post["date"],
                                 "Слова": found, "Текст": post["text"][:400]})
        except Exception as e:
            errors[ch] = type(e).__name__
    hits.sort(key=lambda x: x["Когда"] or "", reverse=True)
    return {"Каналы": chans, "Слова": words, "Совпадений": len(hits), "Посты": hits, "Ошибки": errors or "нет",
            "Подсказка": "Смотрятся последние ~20 постов каждого канала. Поставьте на наблюдение — Provenio будет проверять сам."}


# ================================================================= планы расследования
TASKBOOKS = {
    "person": ("Человек по имени или нику", [
        ("Записать цель и что уже известно", "chain"), ("Варианты имени на всех алфавитах", "tool:translit_world"),
        ("Ник на сотнях сайтов", "tool:username"), ("Email и телефон: аккаунты и утечки", "tool:email"),
        ("Фото профиля: первое появление и совпадения", "tool:earliest"), ("Санкции и ЛПВ", "tool:sanctions"),
        ("Ритм активности аккаунтов", "tool:rhythm_compare"), ("Стиль текстов: один ли автор", "tool:stylometry"),
        ("Отбросить ложные совпадения с причиной", "tab:ents"), ("Вывод с вероятностью ICD 203", "tab:chain")]),
    "company": ("Компания и её владельцы", [
        ("Реестр компаний: директора и бенефициары", "tool:company_uk"), ("Реестры мира", "tool:opencorporates"),
        ("Офшорные утечки ICIJ", "tool:offshore_leaks"), ("Санкции", "tool:sanctions"),
        ("Сайт и домен: история и WHOIS", "tool:whois"), ("Признаки номинальных директоров и массового адреса", "tool:company_uk"),
        ("Схема владения в цепочке", "tab:chain"), ("Отчёт с Berkeley Protocol", "menu:berkeley")]),
    "photo": ("Проверка фото или видео", [
        ("Сохранить оригинал и скриншот страницы", "tab:src"), ("Общая проверка фото", "menu:photo"),
        ("Метаданные и признаки ИИ", "tool:ai_image"), ("Первое появление", "tool:earliest"),
        ("Место: горизонт, спутник, уличные фото", "tool:horizon"), ("Время: погода и солнце", "tool:photo_weather"),
        ("Карточка 5W в источнике", "tab:src"), ("Скрыть лица посторонних перед публикацией", "tab:src")]),
    "domain": ("Сайт и инфраструктура", [
        ("Архивировать страницы", "tab:src"), ("WHOIS и RDAP", "tool:whois"), ("История домена", "tool:domain_history"),
        ("Сертификаты и поддомены", "tool:subdomains"), ("Внешние архивы", "tool:ext_archives"),
        ("Противоречия в датах", "menu:contradictions"), ("Живы ли источники", "menu:alive")]),
    "crypto": ("Криптокошелёк", [
        ("Следы денег по адресу", "tool:crypto_trace"), ("Адреса того же владельца", "tool:crypto_trace"),
        ("Санкции (OFAC публикует адреса)", "tool:sanctions"), ("Упоминания адреса в сети", "tool:earliest"),
        ("Схема переводов в цепочке", "tab:chain")]),
}


def taskbook_state(store, case_id):
    st = store.kv_get(case_id, "taskbooks", {}) or {}
    return [{"id": k, "title": t, "steps": [{"text": s, "go": g, "done": bool((st.get(k) or {}).get(str(i)))}
                                            for i, (s, g) in enumerate(steps)]} for k, (t, steps) in TASKBOOKS.items()]


def taskbook_mark(store, case_id, book, idx, done):
    if book not in TASKBOOKS:
        raise ValueError("Нет такого плана")
    st = store.kv_get(case_id, "taskbooks", {}) or {}
    st.setdefault(book, {})[str(int(idx))] = bool(done)
    store.kv_set(case_id, "taskbooks", st)
    return taskbook_state(store, case_id)


TOOLS = {"telegram_keywords": telegram_keywords}
T.TOOLS.update(TOOLS)
