# -*- coding: utf-8 -*-
"""Provenio 3.9 (партия 8): Telegram, Discord, распространение и приём материалов.

Только публичные источники и официальные API со своими ключами: никаких юзер-ботов, вступления в закрытые чаты
и обращений к чужим системам с найденными токенами.

Telegram: разбор любых ссылок, карточка канала через ваш бот (Bot API), удалённые посты по пропускам номеров,
рекламная сеть по маркировке erid и ИНН рекламодателей, прежние названия по архиву, каталоги, карта репостов,
распространение фразы по каналам.
Discord: разбор инвайта (официальный API без входа), виджет сервера, разбор ссылок и CDN, профиль по ID через вашего
бота, каталоги серверов, офлайн-разбор вебхуков и токенов из образцов вредоносов.
Общее: где всплывал ID или ник; приём материалов от источника с квитанцией и журналом передачи.
"""
import base64
import collections
import datetime
import hashlib
import html as H
import json
import re
import time
import urllib.error
import urllib.parse

import provenio_tools as T

DISCORD_EPOCH = 1420070400000


def _q(p):
    q = str(p.get("q") or "").strip()
    if not q:
        raise ValueError("Пустой запрос")
    return q


def _iso_ms(ms):
    return datetime.datetime.fromtimestamp(ms / 1000, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def snowflake(sid):
    """ID Discord → время создания."""
    return _iso_ms((int(sid) >> 22) + DISCORD_EPOCH)


def _chan(s):
    n = re.sub(r"^(https?://)?(t\.me|telegram\.me|telegram\.dog)/(s/)?", "", s.strip().lstrip("@")).split("/")[0].split("?")[0]
    if not re.fullmatch(r"[A-Za-z0-9_]{4,64}", n):
        raise ValueError(f"Некорректное имя канала: {s}")
    return n


# ======================================================================= Telegram: страницы канала
def _tg_page(n, before=None, q=None):
    url = f"https://t.me/s/{n}" + ("?" + urllib.parse.urlencode({k: v for k, v in (("before", before), ("q", q)) if v}) if (before or q) else "")
    _, _, _, text = T._fetch_html(url, max_bytes=3_000_000)
    return text


def _posts(text):
    out = []
    for block in re.split(r'<div class="tgme_widget_message_wrap', text)[1:]:
        pid = re.search(r'data-post="([^"]+)"', block)
        if not pid:
            continue
        body = re.search(r'<div class="tgme_widget_message_text[^"]*"[^>]*>(.*?)</div>', block, re.S)
        raw = body.group(1) if body else ""
        txt = H.unescape(re.sub(r"<[^>]+>", " ", re.sub(r"<br\s*/?>", "\n", raw))).strip()
        when = re.search(r'<time[^>]+datetime="([^"]+)"', block)
        fwd = re.search(r'class="tgme_widget_message_forwarded_from_name"(?:[^>]*?href="https://t\.me/([A-Za-z0-9_]{4,64})[^"]*")?[^>]*>(.*?)</', block, re.S)
        links = re.findall(r'href="(https?://[^"]+)"', raw)
        tme = {m.lower() for m in re.findall(r"(?:https?://)?t\.me/(?:s/)?([A-Za-z0-9_]{4,64})", " ".join(links) + " " + txt)
               if m.lower() not in ("joinchat", "addlist", "share", "proxy", "c", "iv", "addstickers", "boost")}
        tme |= {m.lower() for m in re.findall(r"(?<![\w@])@([A-Za-z0-9_]{5,32})\b", txt)}
        out.append({"id": pid.group(1), "num": int(pid.group(1).rsplit("/", 1)[-1] or 0), "date": when.group(1)[:19] if when else "",
                    "text": txt[:3000], "fwd_user": (fwd.group(1) or "").lower() if fwd else "",
                    "fwd_name": H.unescape(re.sub(r"<[^>]+>", "", fwd.group(2))).strip() if fwd else "",
                    "links": links[:20], "mentions": sorted(tme)})
    return out


def channel_posts(n, pages=10, job=None, q=None):
    seen, before = {}, None
    for i in range(pages):
        if job:
            job.note(f"@{n}: страница {i + 1}")
        batch = [x for x in _posts(_tg_page(n, before, q)) if x["id"] not in seen]
        for x in batch:
            seen[x["id"]] = x
        if not batch:
            break
        low = min(x["num"] for x in batch)
        if low <= 1 or low == before:
            break
        before = low
        time.sleep(0.6)
    return sorted(seen.values(), key=lambda x: x["num"])


def _channel_meta(n):
    text = _tg_page(n)
    g = lambda rx: (H.unescape(m.group(1)).strip() if (m := re.search(rx, text, re.S)) else "")   # noqa: E731
    subs = g(r'<div class="tgme_header_counter">([^<]+)') or g(r'<span class="counter_value">([^<]+)</span>\s*<span class="counter_type">subscribers')
    return {"Название": g(r'<meta property="og:title" content="([^"]*)"'), "Описание": g(r'<meta property="og:description" content="([^"]*)"'),
            "Подписчики": subs, "Веб-превью": "есть" if "tgme_widget_message" in text else "нет (закрыт или пустой)"}


# ======================================================================= 66. разбор ссылок Telegram
def tg_link(p):
    q = _q(p)
    u = q if re.match(r"(?i)(https?|tg)://", q) else "https://" + q.lstrip("@") if "t.me" in q or "telegram" in q else q
    out = {"Ссылка": q}
    m = re.match(r"(?i)tg://(\w+)\?(.*)", u)
    if m:
        params = dict(urllib.parse.parse_qsl(m.group(2)))
        out.update({"Тип": f"системная ссылка tg://{m.group(1)}", "Параметры": params})
        if m.group(1) == "user" and params.get("id"):
            out["Что это"] = f"профиль пользователя с ID {params['id']} — откроется в приложении, если он вам виден"
        return out
    pu = urllib.parse.urlparse(u)
    path = [x for x in pu.path.split("/") if x]
    qs = dict(urllib.parse.parse_qsl(pu.query))
    if not path:
        raise ValueError("Это не ссылка Telegram")
    head = path[0]
    if head == "c" and len(path) >= 2 and path[1].isdigit():
        out.update({"Тип": "пост закрытого канала или группы", "ID чата": f"-100{path[1]}",
                    "Номер сообщения": path[2] if len(path) > 2 else "—",
                    "Что это": "Такие ссылки открываются только участникам. ID постоянный: по нему чат узнаётся даже после смены названия."})
    elif head.startswith("+") or head == "joinchat":
        code = head[1:] if head.startswith("+") else (path[1] if len(path) > 1 else "")
        out.update({"Тип": "пригласительная ссылка", "Код": code})
        try:
            _, _, _, text = T._fetch_html(f"https://t.me/+{code}")
            g = lambda rx: (H.unescape(m.group(1)).strip() if (m := re.search(rx, text, re.S)) else "")   # noqa: E731
            out["Превью (видно без вступления)"] = {"Название": g(r'<div class="tgme_page_title"[^>]*>\s*<span[^>]*>(.*?)</span>'),
                                                    "Описание": g(r'<div class="tgme_page_description[^"]*"[^>]*>(.*?)</div>'),
                                                    "Участники": g(r'<div class="tgme_page_extra">([^<]+)</div>')}
        except Exception as e:   # noqa: BLE001
            out["Превью"] = f"не открылось: {str(e)[:60]}"
        out["Важно"] = "Provenio не вступает в чаты: показано только то, что Telegram показывает любому по ссылке."
    elif head == "addstickers" and len(path) > 1:
        out.update({"Тип": "набор стикеров", "Имя набора": path[1],
                    "Что это": "Наборы, созданные ботом @Stickers, принадлежат автору; имя набора часто совпадает с ником автора."})
    elif head == "addemoji" and len(path) > 1:
        out.update({"Тип": "набор эмодзи", "Имя набора": path[1]})
    elif head == "proxy" or head == "socks":
        out.update({"Тип": "прокси Telegram", "Сервер": qs.get("server"), "Порт": qs.get("port"),
                    "Что это": "Адрес сервера прокси можно проверить как обычный IP или домен (WHOIS, хостинг)."})
    elif head == "addlist":
        out.update({"Тип": "папка с чатами", "Код": path[1] if len(path) > 1 else ""})
    elif head == "share":
        out.update({"Тип": "кнопка «поделиться»", "Чем делятся": qs.get("url") or qs.get("text")})
    elif head == "boost":
        out.update({"Тип": "ссылка на буст канала", "Канал": path[1] if len(path) > 1 else qs.get("c")})
    elif head == "iv":
        out.update({"Тип": "мгновенный просмотр (Instant View)", "Исходная страница": qs.get("url")})
    else:
        n = head
        out.update({"Тип": "публичный канал, группа, бот или пользователь", "Имя": "@" + n})
        if len(path) > 1 and path[1].isdigit():
            out["Номер сообщения"] = path[1]
            out["Комментарий"] = qs.get("comment") or qs.get("thread") or ""
        if n.lower().endswith("bot"):
            out["Похоже на бота"] = "имя оканчивается на «bot»"
        try:
            out["Публичная страница"] = _channel_meta(n)
        except Exception as e:   # noqa: BLE001
            out["Публичная страница"] = f"не открылась: {str(e)[:60]}"
        out["Дальше"] = {"Карточка с ID (через ваш бот)": "инструмент «Карточка чата (Bot API)»",
                         "Прежние названия": "инструмент «Прежние имена канала»"}
    for k in ("start", "startgroup", "startapp", "game"):
        if qs.get(k):
            out[f"Параметр {k}"] = qs[k] + " — метка источника перехода (реферальная или рекламная)"
    return out


# ======================================================================= 67. карточка через Bot API
def _bot(method, **params):
    k = T.key("tg_bot")
    if not k:
        raise ValueError("Нужен токен вашего бота (Настройки → ключи → Telegram: токен своего бота от @BotFather)")
    j = T._get_json(f"https://api.telegram.org/bot{k}/{method}?" + urllib.parse.urlencode(params), timeout=20)
    if not j.get("ok"):
        raise ValueError("Bot API: " + str(j.get("description"))[:200])
    return j["result"]


def tg_bot_card(p):
    q = _q(p)
    chat = q if re.fullmatch(r"-?\d{5,16}", q) else "@" + _chan(q)
    try:
        c = _bot("getChat", chat_id=chat)
    except urllib.error.HTTPError as e:
        raise ValueError(f"Bot API: чат не найден или недоступен боту ({e.code})") from e
    out = {"ID": c.get("id"), "Тип": {"channel": "канал", "supergroup": "супергруппа", "group": "группа", "private": "личный чат"}.get(c.get("type"), c.get("type")),
           "Название": c.get("title") or f"{c.get('first_name', '')} {c.get('last_name', '')}".strip(), "Имя": c.get("username"),
           "Другие имена": c.get("active_usernames"), "Описание": c.get("description") or c.get("bio"),
           "Связанный чат (обсуждение)": c.get("linked_chat_id"), "Есть защита от пересылки": c.get("has_protected_content"),
           "Медленный режим, с": c.get("slow_mode_delay"), "Пригласительная ссылка": c.get("invite_link")}
    try:
        out["Участников"] = _bot("getChatMemberCount", chat_id=chat)
    except Exception:   # noqa: BLE001
        pass
    out["Как читать"] = ("ID канала не меняется при смене имени и названия — сохраните его: по нему канал находится в каталогах "
                         "и архивах даже после переименования. Запрос сделан вашим ботом через официальный Bot API.")
    return {k: v for k, v in out.items() if v not in (None, "", [])}


# ======================================================================= 68. удалённые посты
def tg_deleted(p):
    q = _q(p).split()
    n = _chan(q[0])
    pages = max(1, min(int(q[1]) if len(q) > 1 and q[1].isdigit() else 20, 100))
    job = p.get("_job") or T.Job()
    posts = channel_posts(n, pages, job)
    if not posts:
        raise ValueError("У канала нет веб-превью или он пуст")
    nums = {x["num"] for x in posts}
    lo, hi = min(nums), max(nums)
    missing = [i for i in range(lo, hi + 1) if i not in nums]
    job.note("копии в архиве")
    archived = {}
    try:
        rows = T._get_json(f"http://web.archive.org/cdx/search/cdx?url=t.me/{n}/*&output=json&fl=original,timestamp&filter=statuscode:200&collapse=urlkey&limit=5000", timeout=60)
        for orig, ts in rows[1:]:
            m = re.search(r"t\.me/" + re.escape(n) + r"/(\d+)", orig, re.I)
            if m:
                archived.setdefault(int(m.group(1)), (ts, orig))
    except Exception as e:   # noqa: BLE001
        archived = {}
        job.note(f"архив: {str(e)[:40]}")
    try:
        chan_desc = (_channel_meta(n).get("Описание") or "").strip()
    except Exception:   # noqa: BLE001
        chan_desc = ""
    found = []
    for i in missing:
        if i in archived:
            ts, orig = archived[i]
            found.append({"Номер": i, "Копия": f"https://web.archive.org/web/{ts}/{orig}", "Дата копии": f"{ts[:4]}-{ts[4:6]}-{ts[6:8]}"})
    for f in found[:15]:
        try:
            _, _, _, b = T._get(f"https://web.archive.org/web/{f['Копия'].split('/web/')[1].split('/')[0]}id_/https://t.me/{n}/{f['Номер']}", timeout=25)
            page = b.decode("utf-8", "replace")
            m = re.search(r'<meta property="og:description" content="([^"]*)"', page)
            txt = H.unescape(m.group(1)).strip() if m else ""
            existed = "embed=1" in page or "tgme_page_widget" in page or "data-post=" in page
            same = chan_desc and (txt == chan_desc or chan_desc.startswith(txt[:40]))
            f["Текст из архива"] = txt[:600] if existed and txt and not same else \
                "в копии только карточка канала — пост был удалён уже к моменту архивации"
        except Exception:   # noqa: BLE001
            pass
    runs, start = [], None
    for i in missing + [None]:
        if start is None:
            start, prev = i, i
        elif i is not None and i == prev + 1:
            prev = i
        else:
            runs.append((start, prev))
            start, prev = i, i
    big = [f"{a}–{b} ({b - a + 1})" for a, b in runs if a is not None and b - a + 1 >= 3]
    return {"Канал": "@" + n, "Посты в просмотренном диапазоне": f"№{lo}–№{hi}", "Видно постов": len(nums),
            "Пропущено номеров": len(missing), "Крупные пропуски": big or "нет",
            "Пропуски с копиями в архиве": found or "копий удалённых постов в Internet Archive нет",
            "Как читать": ("Пропуск номера — удалённый пост, служебное сообщение (закреп, смена фото) или пост из альбома. "
                           "Несколько подряд — обычно альбом или массовая чистка; сверяйте даты соседних постов.")}


# ======================================================================= 69. рекламная сеть
ERID = re.compile(r"(?i)\berid[:=\s]*([A-Za-z0-9]{6,})")
INN = re.compile(r"(?i)ИНН[:\s]*(\d{10}|\d{12})")
AD_MARK = re.compile(r"(?i)#реклама|(?:^|\n)\s*реклама[.:]|на правах рекламы|партн[её]рский (?:материал|пост)|#партн[её]р|#ad\b|#sponsored|#промо")


def tg_ads(p):
    chans = [_chan(x) for x in re.split(r"[,\s]+", _q(p)) if x.strip()][:8]
    job = p.get("_job") or T.Job()
    per = {}
    advertisers, erids, promoted = collections.defaultdict(set), collections.defaultdict(set), collections.defaultdict(set)
    for n in chans:
        posts = channel_posts(n, 8, job)
        ads = [x for x in posts if ERID.search(x["text"] + " ".join(x["links"])) or AD_MARK.search(x["text"])]
        for x in ads:
            blob = x["text"] + " " + " ".join(urllib.parse.unquote(l) for l in x["links"])
            for e in ERID.findall(blob):
                erids[e].add(n)
            for i in INN.findall(blob):
                advertisers[i].add(n)
            for m in x["mentions"]:
                if m != n.lower():
                    promoted[m].add(n)
        per[n] = {"Постов просмотрено": len(posts), "Рекламных": len(ads),
                  "Доля рекламы, %": round(100 * len(ads) / max(1, len(posts))),
                  "Примеры": [{"Пост": f"https://t.me/{x['id']}", "Дата": x["date"][:10], "Текст": x["text"][:200]} for x in ads[-5:]]}
    shared = lambda d: [{"Что": k, "Каналы": sorted(v)} for k, v in d.items() if len(v) >= 2]   # noqa: E731
    return {"Каналы": per,
            "Рекламодатели по ИНН": [{"ИНН": k, "Где": sorted(v)} for k, v in advertisers.items()] or "ИНН в маркировке не найдено",
            "Рекламируемые каналы": sorted(((k, len(v)) for k, v in promoted.items()), key=lambda x: -x[1])[:30] or "нет",
            "Общие рекламодатели": shared(advertisers) or "нет", "Общие erid": shared(erids) or "нет",
            "Как читать": ("erid и ИНН рекламодателя обязательны в маркированной рекламе в РФ: по ИНН рекламодатель проверяется в «Реестрах СНГ». "
                           "Каналы, которые постоянно рекламируют друг друга, — вероятно, одна сеть.")}


# ======================================================================= 70. прежние имена канала
def tg_history(p):
    import provenio_persona as PS
    n = _chan(_q(p))
    job = p.get("_job") or T.Job()
    out = {"Канал": "@" + n}
    for url in (f"https://t.me/{n}", f"https://t.me/s/{n}"):
        r = PS.profile_rebuild({"q": url, "_job": job})
        if isinstance(r.get("Состояния"), list):
            out["Копий в архиве"] = r.get("Различных копий в архиве")
            out["Первая копия"] = r.get("Первая копия")
            out["Названия и описания"] = [{"Дата": s.get("Дата"), "Название": s.get("Имя"), "Описание": (s.get("Описание") or "")[:200],
                                          "Копия": s.get("Копия")} for s in r["Состояния"] if "Ошибка" not in s]
            out["Изменения"] = r.get("Изменения")
            break
    else:
        out["Итог"] = "копий страницы канала в Internet Archive нет"
    try:
        out["Сейчас"] = _channel_meta(n)
    except Exception:   # noqa: BLE001
        pass
    out["Как читать"] = ("Имя (@) можно освободить и занять заново — смена названия в архиве может означать нового владельца. "
                         "Надёжнее сверять по ID канала («Карточка чата (Bot API)»).")
    out["Каталоги с историей"] = tg_catalog_links(n)
    return out


# ======================================================================= 71. каталоги каналов
def tg_catalog_links(n):
    return {"TGStat": f"https://tgstat.ru/channel/@{n}", "Telemetr": f"https://telemetr.me/@{n}",
            "TGStat: упоминания": f"https://tgstat.ru/channel/@{n}/mentions", "Tlgrm": f"https://tlgrm.ru/channels/@{n}",
            "Combot (группы)": f"https://combot.org/telegram/top/chats?q={n}", "Lyzem (поиск)": f"https://lyzem.com/search?q={n}"}


def tg_catalogs(p):
    q = _q(p)
    try:
        n = _chan(q)
        return {"Канал": "@" + n, "Каталоги": tg_catalog_links(n),
                "Что смотреть": "Динамика подписчиков (накрутка — ступеньки), охват поста к подписчикам (норма 10–40%), "
                                "упоминания другими каналами, прежние названия.",
                "Почему ссылками": "Каталоги закрыты от роботов или требуют платный ключ — Provenio открывает нужную страницу."}
    except ValueError:
        enc = urllib.parse.quote(q)
        return {"Поиск": q, "Каталоги": {"TGStat": f"https://tgstat.ru/search?q={enc}", "Telemetr": f"https://telemetr.me/channels/?search={enc}",
                                         "Lyzem": f"https://lyzem.com/search?q={enc}", "Tlgrm": f"https://tlgrm.ru/channels?q={enc}"}}


# ======================================================================= 24. карта репостов
def tg_reposts(p):
    q = _q(p).split("|")
    chans = [_chan(x) for x in re.split(r"[,\s]+", q[0]) if x.strip()][:6]
    pages = max(1, min(int(q[1]) if len(q) > 1 and q[1].strip().isdigit() else 10, 50))
    job = p.get("_job") or T.Job()
    edges = collections.Counter()
    names = {}
    first = {}
    for n in chans:
        for x in channel_posts(n, pages, job):
            if x["fwd_user"] or x["fwd_name"]:
                src = x["fwd_user"] or ("«" + x["fwd_name"] + "»")
                edges[(src, n.lower(), "репост")] += 1
                names[src] = x["fwd_name"]
                first.setdefault((src, n.lower()), x["date"])
            for m in x["mentions"]:
                if m != n.lower():
                    edges[(n.lower(), m, "упоминание")] += 1
    top_src = collections.Counter()
    for (a, b, kind), c in edges.items():
        if kind == "репост":
            top_src[a] += c
    rows = [{"Откуда": a, "Куда": b, "Связь": k, "Раз": c, "Впервые": first.get((a, b), "")[:10]} for (a, b, k), c in edges.most_common(150)]
    return {"Каналы": ["@" + c for c in chans], "Связей": len(edges),
            "Главные источники репостов": [{"Канал": k, "Название": names.get(k, ""), "Репостов": v} for k, v in top_src.most_common(20)] or "репостов нет",
            "Связи": rows,
            "Как читать": ("Если несколько каналов репостят одни и те же источники в одни и те же минуты — это сеть с общим администратором. "
                           "Источник в «кавычках» — репост от пользователя или скрытого канала без ссылки.")}


# ======================================================================= 32. распространение нарратива
def narrative(p):
    q = _q(p)
    if "|" not in q:
        raise ValueError("Формат: фраза | канал1, канал2, канал3")
    phrase, rest = (x.strip() for x in q.split("|", 1))
    chans = [_chan(x) for x in re.split(r"[,\s]+", rest) if x.strip()][:15]
    job = p.get("_job") or T.Job()
    hits = []
    words = phrase.lower()
    for n in chans:
        try:
            for x in channel_posts(n, 2, job, q=phrase):
                if words in x["text"].lower() or all(w in x["text"].lower() for w in words.split()[:4]):
                    hits.append({"Канал": "@" + n, "Когда": x["date"].replace("T", " "), "Пост": f"https://t.me/{x['id']}",
                                 "Репост из": x["fwd_user"] or x["fwd_name"] or "—", "Текст": x["text"][:300]})
        except Exception as e:   # noqa: BLE001
            hits.append({"Канал": "@" + n, "Ошибка": str(e)[:80]})
    ok = sorted([h for h in hits if "Когда" in h], key=lambda h: h["Когда"])
    news = []
    try:
        import provenio_web2 as WB
        job.note("новости (GDELT)")
        news = WB._gdelt(phrase)[:15]
    except Exception:   # noqa: BLE001
        pass
    out = {"Фраза": phrase, "Каналов проверено": len(chans), "Найдено постов": len(ok), "Хронология": ok or "фраза в этих каналах не найдена"}
    if ok:
        out["Первым опубликовал"] = f"{ok[0]['Канал']} — {ok[0]['Когда']}"
        if len(ok) > 1:
            t0 = datetime.datetime.fromisoformat(ok[0]["Когда"][:19])
            fast = [h for h in ok[1:] if (datetime.datetime.fromisoformat(h["Когда"][:19]) - t0).total_seconds() < 1800 and h["Репост из"] == "—"]
            if len(fast) >= 2:
                out["Признак координации"] = f"{len(fast)} канала опубликовали тот же текст своими постами (не репостом) в течение 30 минут после первого"
    if news:
        out["В новостях (GDELT)"] = news
    out["Как читать"] = "Одинаковый текст без репоста за минуты в разных каналах — копирование по методичке; репосты показывают путь распространения."
    return out


# ======================================================================= Discord: инвайт, виджет, ссылки
def _dget(path, bot=False):
    h = {"User-Agent": "Provenio (desktop OSINT, https://github.com)"}
    if bot:
        k = T.key("discord_bot")
        if not k:
            raise ValueError("Нужен токен вашего бота Discord (Настройки → ключи). Создаётся на discord.com/developers → Bot")
        h["Authorization"] = "Bot " + k
    return T._get_json("https://discord.com/api/v10/" + path, headers=h, timeout=20)


def discord_invite(p):
    q = _q(p)
    code = re.sub(r"^(https?://)?(www\.)?(discord(app)?\.(gg|com)/(invite/)?)", "", q).strip("/").split("?")[0]
    if not re.fullmatch(r"[A-Za-z0-9-]{2,40}", code):
        raise ValueError("Нужен код или ссылка вида discord.gg/abc123")
    try:
        j = _dget(f"invites/{code}?with_counts=true&with_expiration=true")
    except Exception as e:   # noqa: BLE001
        raise ValueError(f"Инвайт недействителен или истёк ({str(e)[:50]})") from e
    g, ch, inv = j.get("guild") or {}, j.get("channel") or {}, j.get("inviter") or {}
    out = {"Код": code, "Сервер": g.get("name"), "ID сервера": g.get("id"), "Сервер создан": snowflake(g["id"]) if g.get("id") else "",
           "Описание": g.get("description"), "Особый адрес": g.get("vanity_url_code"), "Возможности": g.get("features"),
           "Участников (примерно)": j.get("approximate_member_count"), "В сети": j.get("approximate_presence_count"),
           "Уровень проверки": g.get("verification_level"), "NSFW-уровень": g.get("nsfw_level"),
           "Канал приглашения": f"#{ch.get('name')} ({ch.get('id')})" if ch else "", "Истекает": j.get("expires_at") or "никогда"}
    if inv:
        out["Пригласил"] = {"Имя": inv.get("global_name") or inv.get("username"), "Логин": inv.get("username"), "ID": inv.get("id"),
                            "Аккаунт создан": snowflake(inv["id"]) if inv.get("id") else "", "Бот": inv.get("bot", False)}
    if g.get("icon"):
        out["Иконка"] = f"https://cdn.discordapp.com/icons/{g['id']}/{g['icon']}.png?size=512"
    out["Важно"] = "Данные получены из официального API Discord без входа на сервер — то же видит любой, у кого есть ссылка."
    out["Дальше"] = "ID сервера → «Виджет сервера Discord»; ID пригласившего → «Профиль Discord по ID» и «Где всплывал ID»."
    return {k: v for k, v in out.items() if v not in (None, "", [])}


def discord_widget(p):
    gid = re.sub(r"\D", "", _q(p))
    if not 15 <= len(gid) <= 21:
        raise ValueError("Нужен ID сервера Discord (17–20 цифр)")
    try:
        j = T._get_json(f"https://discord.com/api/guilds/{gid}/widget.json", timeout=20)
    except Exception as e:   # noqa: BLE001
        msg = str(e)
        return {"ID сервера": gid, "Создан": snowflake(gid),
                "Итог": "виджет выключен владельцем — список участников недоступен" if "403" in msg or "50004" in msg else f"сервер не ответил ({msg[:60]})"}
    mem = j.get("members", [])
    games = collections.Counter((m.get("activity") or {}).get("name") for m in mem if m.get("activity"))
    return {"ID сервера": gid, "Создан": snowflake(gid), "Название": j.get("name"), "Постоянный инвайт": j.get("instant_invite"),
            "В сети сейчас": j.get("presence_count"),
            "Голосовые каналы": [c.get("name") for c in j.get("channels", [])],
            "Участники в сети (видимые в виджете)": [{"Имя": m.get("username"), "Статус": m.get("status"),
                                                       "Занят": (m.get("activity") or {}).get("name", ""),
                                                       "В голосовом": "да" if m.get("channel_id") else ""} for m in mem[:100]],
            "Популярные игры и активности": dict(games.most_common(10)),
            "Как читать": "Виджет показывает только тех, кто сейчас в сети, с изменёнными ID. Снимайте его в разное время, чтобы увидеть ритм сервера."}


DLINK = [("вложение", r"(?:cdn|media)\.discordapp\.(?:com|net)/attachments/(\d{15,21})/(\d{15,21})/([^?\s]+)"),
         ("аватар пользователя", r"cdn\.discordapp\.com/avatars/(\d{15,21})/([a-f0-9_]+)"),
         ("иконка сервера", r"cdn\.discordapp\.com/icons/(\d{15,21})/([a-f0-9_]+)"),
         ("баннер", r"cdn\.discordapp\.com/banners/(\d{15,21})/([a-f0-9_]+)"),
         ("эмодзи", r"cdn\.discordapp\.com/emojis/(\d{15,21})"),
         ("сообщение", r"discord(?:app)?\.com/channels/(\d{15,21}|@me)/(\d{15,21})(?:/(\d{15,21}))?"),
         ("инвайт", r"discord(?:app)?\.(?:gg|com/invite)/([A-Za-z0-9-]{2,40})")]


def discord_links(p):
    text = _q(p)
    rows = []
    for kind, rx in DLINK:
        for m in re.finditer(rx, text):
            g = m.groups()
            r = {"Что": kind, "Ссылка": m.group(0)}
            if kind == "вложение":
                r.update({"ID канала": g[0], "Канал создан": snowflake(g[0]), "ID сообщения/вложения": g[1],
                          "Загружено": snowflake(g[1]), "Файл": urllib.parse.unquote(g[2])})
                qs = dict(urllib.parse.parse_qsl(urllib.parse.urlparse("https://" + m.group(0) if "://" not in m.group(0) else m.group(0)).query))
                full = re.search(re.escape(m.group(0)) + r"\?([^\s\"'<>]+)", text)
                if full:
                    qs = dict(urllib.parse.parse_qsl(full.group(1)))
                if qs.get("ex"):
                    r["Ссылка действует до"] = _iso_ms(int(qs["ex"], 16) * 1000)
                if qs.get("is"):
                    r["Ссылка выдана"] = _iso_ms(int(qs["is"], 16) * 1000)
            elif kind in ("аватар пользователя", "баннер"):
                r.update({"ID": g[0], "Аккаунт создан": snowflake(g[0]), "Анимированный": g[1].startswith("a_")})
            elif kind == "иконка сервера":
                r.update({"ID сервера": g[0], "Сервер создан": snowflake(g[0])})
            elif kind == "эмодзи":
                r.update({"ID эмодзи": g[0], "Создан": snowflake(g[0])})
            elif kind == "сообщение":
                r.update({"Сервер": g[0] if g[0] != "@me" else "личные сообщения", "ID канала": g[1]})
                if g[2]:
                    r.update({"ID сообщения": g[2], "Отправлено": snowflake(g[2])})
            elif kind == "инвайт":
                r["Код"] = g[0]
            rows.append(r)
    for sid in sorted(set(re.findall(r"(?<!\d)(\d{17,20})(?!\d)", text)) - {x for r in rows for x in r.values() if isinstance(x, str)}):
        try:
            rows.append({"Что": "ID (snowflake)", "ID": sid, "Создан": snowflake(sid)})
        except (ValueError, OverflowError):
            pass
    return {"Найдено": len(rows), "Разбор": rows or "ссылок и ID Discord не найдено",
            "Как читать": "Время в ID Discord точное до миллисекунды: момент создания аккаунта, сервера, канала, сообщения или загрузки файла."}


def discord_user(p):
    uid = re.sub(r"\D", "", _q(p))
    if not 15 <= len(uid) <= 21:
        raise ValueError("Нужен ID пользователя Discord (17–20 цифр)")
    u = _dget(f"users/{uid}", bot=True)
    flags = u.get("public_flags") or 0
    badges = [n for b, n in ((1, "сотрудник Discord"), (2, "партнёр"), (4, "HypeSquad Events"), (8, "Bug Hunter 1"), (64, "HypeSquad Bravery"),
                             (128, "HypeSquad Brilliance"), (256, "HypeSquad Balance"), (512, "ранний сторонник"), (16384, "Bug Hunter 2"),
                             (131072, "ранний разработчик ботов"), (262144, "модератор-выпускник"), (4194304, "активный разработчик")) if flags & b]
    out = {"ID": uid, "Создан": snowflake(uid), "Логин": u.get("username"), "Отображаемое имя": u.get("global_name"),
           "Бот": u.get("bot", False), "Значки": badges or "нет",
           "Аватар": f"https://cdn.discordapp.com/avatars/{uid}/{u['avatar']}.{'gif' if str(u['avatar']).startswith('a_') else 'png'}?size=1024" if u.get("avatar") else "стандартный",
           "Баннер": f"https://cdn.discordapp.com/banners/{uid}/{u['banner']}.png?size=1024" if u.get("banner") else "",
           "Цвет профиля": u.get("accent_color"), "Тег клана": (u.get("clan") or u.get("primary_guild") or {}).get("tag")}
    out["Как читать"] = "Запрос сделан вашим ботом через официальный API: бот видит только публичную часть профиля."
    return {k: v for k, v in out.items() if v not in (None, "", [])}


def discord_catalogs(p):
    q = _q(p)
    enc = urllib.parse.quote(q)
    out = {"Запрос": q, "Каталоги серверов": {"Disboard": f"https://disboard.org/search?keyword={enc}", "Top.gg": f"https://top.gg/discord/servers?q={enc}",
                                              "Discadia": f"https://discadia.com/?q={enc}", "Discord.me": f"https://discord.me/servers/1?keyword={enc}",
                                              "DiscordServers": f"https://discordservers.com/search/{enc}"}}
    if re.fullmatch(r"\d{17,20}", q):
        out["ID"] = {"Создан": snowflake(q)}
        out["Каталоги серверов"]["Disboard по ID"] = f"https://disboard.org/server/{q}"
    out["Почему ссылками"] = "Каталоги закрыты от роботов; Provenio открывает готовый поиск."
    return out


# ======================================================================= 77. вебхуки и токены из вредоносов (офлайн)
WEBHOOK = re.compile(r"(?:https?://)?(?:ptb\.|canary\.)?discord(?:app)?\.com/api(?:/v\d+)?/webhooks/(\d{15,21})/([A-Za-z0-9_\-]{60,90})")
DTOKEN = re.compile(r"\b([A-Za-z0-9_\-]{23,28})\.([A-Za-z0-9_\-]{6,7})\.([A-Za-z0-9_\-]{27,40})\b")
TGTOKEN = re.compile(r"\b(\d{8,10}):(AA[A-Za-z0-9_\-]{33})\b")


def _b64(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def secrets_offline(p):
    q = _q(p)
    text = q
    if len(q) < 400 and re.match(r"^[A-Za-z]:[\\/]|^/", q):
        import os
        if os.path.isfile(q):
            with open(q, "rb") as f:
                raw = f.read(50_000_000)
            text = raw.decode("latin-1")
            text += "\n" + raw.decode("utf-16-le", "ignore")
    mask = lambda s: s[:6] + "…" + s[-4:]   # noqa: E731
    hooks = [{"ID вебхука": m.group(1), "Создан": snowflake(m.group(1)), "Токен": mask(m.group(2)),
              "Кому сообщить": "Discord Trust & Safety: https://dis.gd/report"} for m in WEBHOOK.finditer(text)]
    dtok = []
    for m in DTOKEN.finditer(text):
        try:
            uid = _b64(m.group(1)).decode()
            if not uid.isdigit():
                continue
            ts = int.from_bytes(_b64(m.group(2)), "big")
            created = _iso_ms((ts + (1293840000 if ts < 1293840000 else 0)) * 1000)
            dtok.append({"ID владельца токена": uid, "Аккаунт создан": snowflake(uid), "Токен выпущен (примерно)": created,
                         "Токен": mask(m.group(0))})
        except Exception:   # noqa: BLE001
            continue
    tg = [{"ID бота Telegram": m.group(1), "Токен": mask(m.group(0)), "Кому сообщить": "@BotSupport / abuse@telegram.org"} for m in TGTOKEN.finditer(text)]
    return {"Вебхуки Discord": hooks or "нет", "Токены Discord": dtok or "нет", "Токены ботов Telegram": tg or "нет",
            "Важно": ("Разбор сделан офлайн: Provenio не обращается к вебхукам и не входит по токенам — это был бы доступ к чужой системе. "
                      "ID и даты дают привязку к аккаунту и времени создания; сам токен передайте платформе для блокировки.")}


# ======================================================================= 78. где всплывал ID или ник
def id_traces(p, store=None):
    q = _q(p)
    out = {"Запрос": q}
    if re.fullmatch(r"\d{17,20}", q):
        out["Если это Discord ID"] = {"Создан": snowflake(q)}
    if re.fullmatch(r"\d{5,12}", q):
        try:
            import provenio_persona as PS
            out["Если это Telegram ID"] = PS.tg_id_age({"q": q})
        except Exception:   # noqa: BLE001
            pass
    if store is not None:
        try:
            hits = store.search(q)
            out["В ваших кейсах"] = hits[:40] if hits else "не встречался"
        except Exception as e:   # noqa: BLE001
            out["В ваших кейсах"] = f"поиск не удался: {str(e)[:60]}"
    if T.key("github"):
        try:
            j = T._get_json("https://api.github.com/search/code?per_page=15&q=" + urllib.parse.quote(f'"{q}"'),
                            headers={"Authorization": "Bearer " + T.key("github"), "Accept": "application/vnd.github+json"})
            out["GitHub (код, конфиги, списки)"] = [{"Репозиторий": i["repository"]["full_name"], "Файл": i["path"], "Ссылка": i["html_url"]}
                                                     for i in j.get("items", [])] or "нет"
        except Exception as e:   # noqa: BLE001
            out["GitHub"] = f"ошибка: {str(e)[:60]}"
    if T.key("intelx"):
        try:
            import provenio_dark as D
            out["Intelligence X"] = D.intelx({"q": q})["Результаты"]
        except Exception as e:   # noqa: BLE001
            out["Intelligence X"] = f"ошибка: {str(e)[:60]}"
    enc = urllib.parse.quote(f'"{q}"')
    out["Поиск"] = {"Google": f"https://www.google.com/search?q={enc}", "Bing": f"https://www.bing.com/search?q={enc}",
                    "Яндекс": f"https://yandex.ru/search/?text={enc}", "Archive.org (тексты)": f"https://archive.org/search?query={enc}&sin=TXT"}
    out["Как читать"] = "Числовой ID часто всплывает в списках банов, логах ботов, утёкших конфигурациях и на форумах — это надёжнее ника."
    return out


# ======================================================================= 20. приём материалов от источника
def intake(store, case_id, source_alias, analyst, method, files, note=""):
    """files: [(имя, bytes)]. Создаёт источник с вложениями, запись журнала передачи и квитанцию для источника."""
    import provenio as P
    import provenio_qr as QR
    alias = " ".join(str(source_alias or "").split())[:80]
    if not alias:
        raise ValueError("Укажите псевдоним источника (не настоящее имя)")
    if not files:
        raise ValueError("Добавьте хотя бы один файл")
    meta = []
    for name, data in files:
        meta.append({"Файл": name[:200], "Размер": len(data), "SHA-256": hashlib.sha256(data).hexdigest()})
    sid, _ = store.add_tool_result(case_id, "intake", alias, {"Источник (псевдоним)": alias, "Принял": analyst, "Способ": method,
                                                             "Файлы": meta, "Заметка": note[:500]}, title=f"Материалы от источника «{alias}»")
    for (name, data), m in zip(files, meta):
        ext = (name.rsplit(".", 1)[-1].lower() if "." in name else "bin")[:8]
        store.add_attachment(sid, "material", data, re.sub(r"[^a-z0-9]", "", ext) or "bin", note=name[:200])
    digest = hashlib.sha256("\n".join(m["SHA-256"] for m in meta).encode()).hexdigest()
    store.custody_add(case_id, f"источник «{alias}»", analyst, f"{len(files)} файл(ов) материалов, источник #{sid}", method, digest, note)
    rows = "".join(f"<tr><td>{H.escape(m['Файл'])}</td><td>{m['Размер']}</td><td><code>{m['SHA-256']}</code></td></tr>" for m in meta)
    qr = QR.qr_svg(f"PV-INTAKE|{case_id}|{sid}|{digest[:32]}", scale=3)
    receipt = (f"<!doctype html><meta charset=utf-8><title>Квитанция о приёме материалов</title><body style='font:14px Arial;max-width:820px;margin:30px auto'>"
               f"<h2>Квитанция о приёме материалов</h2><p>Принято от: <b>{H.escape(alias)}</b><br>Принял: {H.escape(analyst)}<br>Способ: {H.escape(method)}<br>"
               f"Когда: {H.escape(P.now_iso())}</p><table border=1 cellpadding=6 style='border-collapse:collapse;font-size:12px'>"
               f"<tr><th>Файл</th><th>Байт</th><th>SHA-256</th></tr>{rows}</table><p>Сводный отпечаток: <code>{digest}</code></p>{qr}"
               f"<p style='color:#555;font-size:12px'>Сохраните квитанцию: по отпечаткам можно доказать, что файлы не менялись после передачи. "
               f"Сравните SHA-256 своих копий с этой таблицей.</p></body>")
    store.add_attachment(sid, "receipt", receipt.encode(), "html", note=f"Квитанция для «{alias}»")
    return {"Источник в кейсе": sid, "Файлов": len(files), "Сводный отпечаток": digest, "Файлы": meta,
            "Журнал передачи": "запись добавлена", "Квитанция": "вложение «Квитанция» у источника — отдайте её источнику"}


TOOLS = {"tg_link": tg_link, "tg_bot_card": tg_bot_card, "tg_deleted": tg_deleted, "tg_ads": tg_ads, "tg_history": tg_history,
         "tg_catalogs": tg_catalogs, "tg_reposts": tg_reposts, "narrative": narrative, "discord_invite": discord_invite,
         "discord_widget": discord_widget, "discord_links": discord_links, "discord_user": discord_user,
         "discord_catalogs": discord_catalogs, "secrets_offline": secrets_offline, "id_traces": lambda p: id_traces(p, STORE() if callable(STORE) else STORE)}
STORE = None   # хранилище кейсов подключает интерфейс: «где всплывал» ищет и по вашим кейсам
T.TOOLS.update(TOOLS)
