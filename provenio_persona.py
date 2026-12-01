# -*- coding: utf-8 -*-
"""Provenio 3.9 (партия 4): человек за аккаунтами.

* Реконструкция удалённого профиля — копии страницы профиля в Internet Archive: имя, описание, аватар по годам.
* Хронология ника — когда ник впервые и в последний раз попадал в архив на разных площадках.
* Почерк — раскладка, пунктуация, словечки; сравнение двух текстов.
* Самоописание — что человек сам рассказал о себе: возраст, город, работа, учёба, языки.
* Существует ли ящик — один вопрос почтовому серверу (RCPT), письмо не отправляется.
* Шаблон почты компании — как устроены адреса на домене и какой адрес вероятен у человека.
* ВКонтакте — официальный API с вашим сервисным ключом.
* Возраст аккаунта Telegram по ID — грубая шкала с вашими калибровочными точками.
* Следы на картах — правки и заметки OpenStreetMap: где и когда человек активен.
* «Один человек?» — сравнение двух аккаунтов кейса по общим данным, почерку и времени активности.
"""
import collections
import datetime
import json
import math
import random
import re
import socket
import string
import time
import urllib.parse

import provenio_tools as T
import provenio_proof as PF

CDX = "http://web.archive.org/cdx/search/cdx"


def _q(p):
    q = str(p.get("q") or "").strip()
    if not q:
        raise ValueError("Пустой запрос")
    return q


def _wb_raw(ts, url):
    st, _, _, body = T._get(f"https://web.archive.org/web/{ts}id_/{url}", max_bytes=3_000_000, timeout=30)
    return PF.ungzip(body)


def _iso(ts):
    return f"{ts[:4]}-{ts[4:6]}-{ts[6:8]}"


# ======================================================================= 18. удалённый профиль
META = re.compile(r"""<meta\s+[^>]*?(?:property|name|itemprop)\s*=\s*["']([^"']+)["'][^>]*?content\s*=\s*["']([^"']*)["']""", re.I)
META2 = re.compile(r"""<meta\s+[^>]*?content\s*=\s*["']([^"']*)["'][^>]*?(?:property|name|itemprop)\s*=\s*["']([^"']+)["']""", re.I)


def profile_meta(html):
    import html as H
    d = {}
    for k, v in META.findall(html):
        d.setdefault(k.lower(), H.unescape(v).strip())
    for v, k in META2.findall(html):
        d.setdefault(k.lower(), H.unescape(v).strip())
    m = re.search(r"(?is)<title[^>]*>(.*?)</title>", html)
    title = H.unescape(re.sub(r"\s+", " ", m.group(1))).strip() if m else ""
    name = d.get("og:title") or d.get("twitter:title") or d.get("profile:username") or title
    bio = d.get("og:description") or d.get("description") or d.get("twitter:description") or ""
    img = d.get("og:image") or d.get("twitter:image") or d.get("twitter:image:src") or ""
    return {"Имя": name[:200], "Описание": bio[:600], "Аватар": img}


def profile_rebuild(p):
    url = _q(p)
    if not re.match(r"https?://", url):
        url = "https://" + url
    job = p.get("_job") or T.Job()
    bare = re.sub(r"^https?://(www\.)?", "", url).rstrip("/")
    rows = T._get_json(f"{CDX}?url={urllib.parse.quote(bare)}&output=json&fl=timestamp,original,statuscode,digest"
                       f"&filter=statuscode:200&collapse=digest&limit=300", timeout=40)
    caps = rows[1:] if rows and rows[0] and rows[0][0] == "timestamp" else rows
    if not caps:
        return {"Профиль": url, "Итог": "в Internet Archive нет копий этой страницы",
                "Совет": "попробуйте вариант адреса: x.com ↔ twitter.com, с «www» и без, мобильную версию m."}
    pick = caps if len(caps) <= 10 else [caps[round(i * (len(caps) - 1) / 9)] for i in range(10)]
    job.all = len(pick)
    states = []
    for ts, orig, _, _ in pick:
        job.note(f"копия {_iso(ts)}")
        try:
            m = profile_meta(_wb_raw(ts, orig).decode("utf-8", "replace"))
        except Exception as e:   # noqa: BLE001
            m = {"Ошибка": str(e)[:120]}
        m["Дата"] = _iso(ts)
        m["Копия"] = f"https://web.archive.org/web/{ts}/{orig}"
        if m.get("Аватар"):
            m["Аватар в архиве"] = f"https://web.archive.org/web/{ts}im_/{m['Аватар']}"
        states.append(m)
        job.done += 1
    changes, prev = [], None
    for s in states:
        if prev and "Ошибка" not in s and "Ошибка" not in prev:
            for k in ("Имя", "Описание", "Аватар"):
                if s.get(k) and prev.get(k) and s[k] != prev[k]:
                    changes.append({"Когда (между)": f"{prev['Дата']} — {s['Дата']}", "Что": k,
                                    "Было": prev[k][:200], "Стало": s[k][:200]})
        if "Ошибка" not in s:
            prev = s
    try:
        live = T._get(url, timeout=15)[0]
        now = f"открывается (HTTP {live})"
    except Exception as e:   # noqa: BLE001
        now = f"сейчас недоступен: {str(e)[:80]}"
    return {"Профиль": url, "Сейчас": now, "Различных копий в архиве": len(caps),
            "Первая копия": _iso(caps[0][0]), "Последняя копия": _iso(caps[-1][0]),
            "Изменения": changes or "имя, описание и аватар не менялись между копиями",
            "Состояния": states}


# ======================================================================= 43. хронология ника
PLATFORMS = [("GitHub", "github.com/{n}"), ("X / Twitter", "twitter.com/{n}"), ("X", "x.com/{n}"),
             ("Instagram", "instagram.com/{n}/"), ("Telegram", "t.me/{n}"), ("Reddit", "reddit.com/user/{n}"),
             ("YouTube", "youtube.com/@{n}"), ("TikTok", "tiktok.com/@{n}"), ("ВКонтакте", "vk.com/{n}"),
             ("Facebook", "facebook.com/{n}"), ("Medium", "medium.com/@{n}"), ("Twitch", "twitch.tv/{n}"),
             ("Pinterest", "pinterest.com/{n}/"), ("SoundCloud", "soundcloud.com/{n}"), ("Steam", "steamcommunity.com/id/{n}"),
             ("LinkedIn", "linkedin.com/in/{n}"), ("LiveJournal", "{n}.livejournal.com"), ("Habr", "habr.com/ru/users/{n}/")]


def _span(url):
    first = T._get_json(f"{CDX}?url={urllib.parse.quote(url)}&output=json&fl=timestamp,statuscode&limit=1", timeout=30)
    if len(first) < 2:
        return None
    last = T._get_json(f"{CDX}?url={urllib.parse.quote(url)}&output=json&fl=timestamp,statuscode&limit=-1", timeout=40)
    return first[1][0], (last[-1][0] if len(last) > 1 else first[1][0])


def nick_history(p):
    nick = _q(p).lstrip("@").strip("/")
    if not re.fullmatch(r"[\w.\-]{2,40}", nick):
        raise ValueError("Ник: латиница, цифры, точка, дефис, подчёркивание")
    job = p.get("_job") or T.Job()
    items = [(name, tpl.format(n=nick)) for name, tpl in PLATFORMS]
    res = T.pmap(lambda it: _span(it[1]), items, job=job, workers=6)
    rows, errs = [], []
    for (name, url), r, e in res:
        if e:
            errs.append(name)
        elif r:
            rows.append({"Площадка": name, "Впервые в архиве": _iso(r[0]), "Последний раз": _iso(r[1]),
                         "Копии": f"https://web.archive.org/web/*/{url}*"})
    rows.sort(key=lambda r: r["Впервые в архиве"])
    out = {"Ник": nick, "Найдено площадок": len(rows), "Хронология": rows or "ник не попадал в архив ни на одной из площадок"}
    if rows:
        out["Вывод"] = (f"Раньше всего ник замечен на {rows[0]['Площадка']} ({rows[0]['Впервые в архиве']}); "
                        f"последнее появление — {max(r['Последний раз'] for r in rows)}")
        out["Как читать"] = ("Архив фиксирует страницу, а не владельца: ник мог сменить хозяина. Сверьте имя и аватар "
                             "в первых копиях — «Реконструкция удалённого профиля».")
    if errs:
        out["Архив не ответил"] = errs
    return out


# ======================================================================= 44. почерк
EN = "qwertyuiop[]asdfghjkl;'zxcvbnm,."
RU = "йцукенгшщзхъфывапролджэячсмитьбю"
EN2RU = str.maketrans(EN, RU)
RU2EN = str.maketrans(RU, EN)
RU_COMMON = set("""привет как что это да нет спасибо пожалуйста сейчас когда где почему хорошо ладно тоже только если или есть был
была будет может можно нужно надо очень вообще просто тут там ещё уже меня тебя его она они мы вы ты всё все кто чем пока давай
думаю знаю понял блин короче вот так даже потом сегодня завтра вчера здесь чтобы который""".split())
EN_COMMON = set("""hello thanks please what this that when where why okay well just only have there here yes they them with
from your about would could should know think really good great right today tomorrow""".split())
SLANG = ["спс", "пж", "пжл", "имхо", "лол", "кек", "щас", "чё", "че", "мб", "крч", "норм", "ок", "окей", "оке", "плз", "хз",
         "вообщем", "чтоли", "типо", "зочем", "извени", "сдесь", "lol", "imho", "tbh", "idk", "btw", "lmao", "u", "ur", "pls", "thx"]


def _words(t):
    return re.findall(r"[A-Za-zА-Яа-яЁё';\[\],.]+", t)


def style(text):
    t = str(text or "")
    n = max(1, len(t))
    words = re.findall(r"[A-Za-zА-Яа-яЁё]+", t)
    nw = max(1, len(words))
    sents = [s for s in re.split(r"(?<=[.!?…])\s+|\n+", t) if s.strip()]
    slips = []
    for w in re.findall(r"[a-z;\[\]',.]{3,}", t.lower()):
        c = w.strip(",.").translate(EN2RU)
        if c in RU_COMMON:
            slips.append(f"{w} → {c}")
    for w in re.findall(r"[а-яё]{3,}", t.lower()):
        c = w.translate(RU2EN)
        if c in EN_COMMON:
            slips.append(f"{w} → {c}")
    low = t.lower()
    feats = {
        "пробел перед знаком": len(re.findall(r"\s[,.!?;:]", t)) / nw * 100,
        "двойные пробелы": t.count("  ") / nw * 100,
        "многоточие «...»": t.count("...") / nw * 100,
        "многоточие «…»": t.count("…") / nw * 100,
        "тире «—»": t.count("—") / nw * 100,
        "дефис вместо тире": len(re.findall(r"\s-\s", t)) / nw * 100,
        "кавычки «»": t.count("«") / nw * 100,
        'кавычки ""': t.count('"') / 2 / nw * 100,
        "скобки-смайлы": len(re.findall(r"\){2,}|\({2,}", t)) / nw * 100,
        "эмодзи": len(re.findall("[\U0001F300-\U0001FAFF☀-➿]", t)) / nw * 100,
        "«!!!» и «???»": len(re.findall(r"[!?]{2,}", t)) / nw * 100,
        "строчная в начале фразы": sum(1 for s in sents if s.strip()[:1].islower()) / max(1, len(sents)) * 100,
        "буква ё": low.count("ё") / n * 1000,
        "СЛОВА КАПСОМ": sum(1 for w in words if len(w) > 2 and w.isupper()) / nw * 100,
        "запятых на слово": t.count(",") / nw * 100,
        "средняя длина фразы": nw / max(1, len(sents)),
        "средняя длина слова": sum(map(len, words)) / nw,
        "сленг и сокращения": sum(1 for w in words if w.lower() in SLANG) / nw * 100,
        "«кто то» без дефиса": len(re.findall(r"\b(кто|что|где|как|когда|какой|какая|какие)\s(то|нибудь|либо)\b", low)) / nw * 100,
        "время через точку (14.00)": len(re.findall(r"\b\d{1,2}\.\d\d\b", t)) / nw * 100,
        "тысячи через пробел (1 000)": len(re.findall(r"\b\d{1,3} \d{3}\b", t)) / nw * 100,
    }
    habits = [k for k, v in feats.items() if k not in ("средняя длина фразы", "средняя длина слова", "запятых на слово") and v > 0]
    used = sorted({w.lower() for w in words if w.lower() in SLANG})
    return {"feats": feats, "slips": slips, "habits": habits, "slang": used, "words": nw}


def _trigrams(t):
    t = re.sub(r"\s+", " ", t.lower())
    return collections.Counter(t[i:i + 3] for i in range(len(t) - 2))


def _cos(a, b):
    keys = set(a) | set(b)
    num = sum(a.get(k, 0) * b.get(k, 0) for k in keys)
    da = math.sqrt(sum(v * v for v in a.values()))
    db = math.sqrt(sum(v * v for v in b.values()))
    return num / (da * db) if da and db else 0.0


def compare_texts(a, b):
    sa, sb = style(a), style(b)
    fa, fb = sa["feats"], sb["feats"]
    keys = [k for k in fa if fa[k] or fb[k]]
    diffs = [abs(fa[k] - fb[k]) / max(fa[k], fb[k]) for k in keys] if keys else [0]
    habit_sim = 1 - sum(diffs) / len(diffs)
    tri = _cos(_trigrams(a), _trigrams(b))
    score = round(100 * (0.6 * habit_sim + 0.4 * tri))
    both = sorted(set(sa["habits"]) & set(sb["habits"]))
    only = sorted(set(sa["habits"]) ^ set(sb["habits"]))
    return {"Сходство почерка, %": score, "Общие привычки": both or "нет", "Привычки только у одного": only or "нет",
            "Общий сленг": sorted(set(sa["slang"]) & set(sb["slang"])) or "нет",
            "Ошибки раскладки": {"A": sa["slips"][:10], "B": sb["slips"][:10]},
            "Слов": {"A": sa["words"], "B": sb["words"]},
            "Как читать": ("Почерк — слабое доказательство само по себе: на коротких текстах (меньше 300 слов) совпадения случайны. "
                           "Используйте вместе с общими контактами и временем активности.")}


def writing_style(p):
    q = _q(p)
    if "|||" in q:
        a, b = q.split("|||", 1)
        return compare_texts(a.strip(), b.strip())
    s = style(q)
    return {"Слов": s["words"], "Привычки": s["habits"] or "ничего характерного",
            "Ошибки раскладки": s["slips"] or "нет", "Сленг и сокращения": s["slang"] or "нет",
            "Показатели": {k: round(v, 2) for k, v in s["feats"].items()},
            "Совет": "Чтобы сравнить два текста, разделите их «|||»."}


# ======================================================================= 45. самоописание
PROF = ["разработчик", "программист", "developer", "engineer", "инженер", "дизайнер", "designer", "журналист", "journalist",
        "студент", "студентка", "student", "фотограф", "photographer", "врач", "doctor", "юрист", "lawyer", "адвокат",
        "учитель", "teacher", "маркетолог", "marketing", "аналитик", "analyst", "предприниматель", "entrepreneur",
        "founder", "основатель", "ceo", "cto", "блогер", "blogger", "художник", "artist", "музыкант", "musician",
        "переводчик", "translator", "бухгалтер", "accountant", "менеджер", "manager", "researcher", "исследователь",
        "военный", "полицейский", "медсестра", "nurse", "водитель", "driver", "повар", "chef", "тренер", "coach"]
UNI = ["МГУ", "СПбГУ", "МГТУ", "ВШЭ", "НИУ ВШЭ", "МФТИ", "МИФИ", "ИТМО", "РУДН", "МГИМО", "РЭУ", "КФУ", "УрФУ", "НГУ", "ТГУ",
       "КПИ", "КНУ", "БГУ", "КазНУ", "MIT", "Stanford", "Harvard", "Oxford", "Cambridge", "ETH"]
SELF = [
    ("Возраст", r"(?i)\b(?:мне|i'?m|i am)\s+(\d{2})\b(?!\s*(?:%|см|кг|km|км))"),
    ("Возраст", r"(?i)\b(\d{2})\s*(?:лет|года|год|y\.?o\.?\b|years old)"),
    ("Год рождения", r"(?i)\b(?:born in|родил[аc]?[ья]?\s+в|г\.?\s*р\.?\s*)\s*(19[4-9]\d|20[01]\d)"),
    ("Год рождения", r"(?i)\b(19[4-9]\d|20[01]\d)\s*(?:г\.?\s*р\.?|года рождения)"),
    ("Город", r"(?:[Жж]иву в|[Жж]иву во|[Нн]ахожусь в|[Гг]ород|[Bb]ased in|[Ll]ives? in|[Ll]ocated in|📍|🏠)\s*:?\s*([A-ZА-ЯЁ][\w\-]+(?:[ \-][A-ZА-ЯЁ][\w\-]+)?)"),
    ("Откуда", r"(?:\b[Ии]з|\b[Ff]rom)\s+([A-ZА-ЯЁ][а-яёa-z\-]{3,}(?:[ \-][A-ZА-ЯЁ][а-яёa-z\-]+)?)"),
    ("Работа", r"(?i)(?:работаю|работал[аи]?|сотрудник|engineer at|developer at|works? at|working at|ceo of|founder of|основатель|@ ?)\s+(?:в\s+)?([A-ZА-ЯЁ«\"][^\n,.;|]{1,40})"),
    ("Учёба", r"(?i)(?:учусь в|учился в|училась в|окончил[аи]?|выпускни(?:к|ца)|student at|studied at|alumn(?:us|a|i) of)\s+([^\n,.;|]{2,50})"),
    ("Языки", r"(?i)(?:говорю на|speak|speaks|languages?:)\s+([^\n.;|]{3,60})"),
    ("Семья", r"(?i)\b(женат|замужем|married|husband|wife|муж|жена|мама|папа|mom of|dad of|mother of|father of)\b[^\n.;|]{0,30}"),
    ("Местоимения", r"(?i)\b(he/him|she/her|they/them|он/его|она/её)\b"),
]


def self_facts(text):
    found = collections.defaultdict(list)
    for name, rx in SELF:
        for m in re.finditer(rx, text):
            val = m.group(1).strip(" «»\"'")
            ctx = text[max(0, m.start() - 30):m.end() + 30].replace("\n", " ")
            if val and all(val != x["Значение"] for x in found[name]):
                found[name].append({"Значение": val, "Фрагмент": "…" + ctx.strip() + "…"})
    low = text.lower()
    prof = sorted({w for w in PROF if re.search(r"(?<![\w])" + re.escape(w) + r"(?![\w])", low)})
    if prof:
        found["Профессия (по словам)"] = [{"Значение": ", ".join(prof)}]
    uni = sorted({u for u in UNI if re.search(r"(?<![\w])" + re.escape(u) + r"(?![\w])", text)})
    if uni:
        found["Вуз (по названию)"] = [{"Значение": ", ".join(uni)}]
    flags = re.findall("[\U0001F1E6-\U0001F1FF]{2}", text)
    if flags:
        found["Флаги"] = [{"Значение": " ".join(dict.fromkeys(flags))}]
    for k, rx in (("Почта", r"[\w.+-]+@[\w-]+\.[\w.-]+"), ("Телефон", r"\+?\d[\d\s()\-]{8,}\d"),
                  ("Ссылки", r"https?://[^\s\"'<>]+"), ("Ники", r"(?<![\w@])@[A-Za-z0-9_]{3,32}\b")):
        v = list(dict.fromkeys(re.findall(rx, text)))[:15]
        if v:
            found[k] = [{"Значение": ", ".join(v)}]
    return dict(found)


def self_description(p):
    q = _q(p)
    src = "текст"
    if re.match(r"https?://\S+$", q):
        _, _, final, body = T._get(q, max_bytes=3_000_000)
        html = PF.ungzip(body).decode("utf-8", "replace")
        meta = profile_meta(html)
        q = "\n".join(x for x in (meta["Имя"], meta["Описание"], PF.page_text(body)[:20000]) if x)
        src = final
    facts = self_facts(q)
    age = facts.get("Возраст") or []
    born = facts.get("Год рождения") or []
    out = {"Источник": src, "Найдено": facts or "человек ничего не сообщает о себе в этом тексте"}
    if age and born:
        try:
            est = int(born[0]["Значение"]) + int(age[0]["Значение"])
            out["Сверка"] = f"Год рождения + возраст ≈ {est}: так можно датировать сам текст"
        except ValueError:
            pass
    out["Как читать"] = "Это слова самого человека — заявление, а не факт. Каждое стоит подтвердить вторым источником."
    return out


# ======================================================================= 58. существует ли ящик
BIG = {"gmail.com": "Gmail", "googlemail.com": "Gmail", "outlook.com": "Outlook", "hotmail.com": "Outlook", "live.com": "Outlook",
       "yahoo.com": "Yahoo", "icloud.com": "iCloud", "me.com": "iCloud", "mail.ru": "Mail.ru", "yandex.ru": "Яндекс"}


def _smtp_talk(host, email, probe, timeout=12, port=25):
    log = []
    s = socket.create_connection((host, port), timeout=timeout)
    f = s.makefile("rb")

    def read():
        lines = []
        while True:
            ln = f.readline(2048).decode("latin-1", "replace").rstrip()
            if not ln:
                break
            lines.append(ln)
            if len(ln) < 4 or ln[3] != "-":
                break
        code = int(lines[-1][:3]) if lines and lines[-1][:3].isdigit() else 0
        log.append(" | ".join(lines)[:200])
        return code

    def cmd(c):
        log.append("> " + c)
        s.sendall((c + "\r\n").encode())
        return read()
    try:
        read()
        if cmd("EHLO provenio.local") >= 400:
            cmd("HELO provenio.local")
        cmd("MAIL FROM:<>")
        real = cmd(f"RCPT TO:<{email}>")
        fake = cmd(f"RCPT TO:<{probe}>")
        cmd("RSET")
        cmd("QUIT")
    finally:
        s.close()
    return real, fake, log


def smtp_check(p):
    email = _q(p).lower()
    if not re.fullmatch(r"[^@\s]+@[\w.-]+\.\w+", email):
        raise ValueError("Нужен адрес вида user@example.com")
    if (T.SETTINGS.get("proxy") or "").strip():
        raise ValueError("Включён прокси: проверка ящика идёт напрямую на порт 25 почтового сервера и показала бы ему ваш IP. "
                         "Отключите прокси для этой проверки осознанно или проверьте с другой машины.")
    import provenio_people as PE
    domain = email.split("@")[1]
    mx = PE._mx(domain)
    if not mx:
        return {"Адрес": email, "Итог": "домен не принимает почту (нет MX-записей) — ящика нет"}
    probe = "".join(random.choice(string.ascii_lowercase) for _ in range(14)) + "@" + domain
    tried, last_err = [], None
    for _, host in mx[:2]:
        try:
            real, fake, log = _smtp_talk(host, email, probe)
            break
        except OSError as e:
            tried.append(host)
            last_err = e
    else:
        return {"Адрес": email, "Почтовые серверы": [h for _, h in mx], "Итог": "не удалось подключиться к порту 25",
                "Почему": f"{last_err}. Домашние провайдеры часто закрывают исходящий порт 25 — это не ответ о ящике."}

    def word(c):
        return "принят" if 200 <= c < 300 else "отклонён" if 500 <= c < 600 else "временный отказ" if 400 <= c < 500 else f"код {c}"
    if 200 <= real < 300 and 200 <= fake < 300:
        verdict = "сервер принимает любые адреса (catch-all) — существование ящика так не проверить"
    elif 200 <= real < 300:
        verdict = "ящик существует: сервер принял адрес и отверг выдуманный"
    elif 500 <= real < 600:
        verdict = "ящика нет: сервер отверг адрес"
    else:
        verdict = "сервер не дал ответа (временный отказ, защита от спама или ограничение)"
    out = {"Адрес": email, "Почтовый сервер": host, "Ответ на адрес": f"{real} — {word(real)}",
           "Ответ на выдуманный адрес": f"{fake} — {word(fake)}", "Итог": verdict, "Разговор с сервером": log,
           "Что сделано": "Только вопрос RCPT без отправки письма; адресат ничего не получает."}
    if domain in BIG:
        out["Важно"] = f"{BIG[domain]} обычно не раскрывает существование ящиков этим способом — доверяйте только явному отказу."
    return out


# ======================================================================= 23. шаблон почты компании
GENERIC = {"info", "sales", "support", "help", "hr", "jobs", "careers", "office", "contact", "admin", "press", "media", "pr",
           "marketing", "hello", "team", "mail", "noreply", "no-reply", "webmaster", "postmaster", "abuse", "security", "privacy",
           "legal", "billing", "accounts", "finance", "service", "booking", "reception", "secretary", "ceo", "director"}


def _shape(local):
    m = re.fullmatch(r"([a-z]+)([._-])([a-z]+)", local)
    if m:
        a, sep, b = m.groups()
        if len(a) == 1:
            return f"и{sep}фамилия"
        if len(b) == 1:
            return f"имя{sep}ф"
        return f"имя{sep}фамилия"
    if re.fullmatch(r"[a-z]{2,20}", local):
        return "одно слово (имя, фамилия или ифамилия)"
    if re.fullmatch(r"[a-z]+\d+", local):
        return "слово с цифрами"
    return "другое"


def infer_pattern(addresses, domain):
    locs = [a.split("@")[0].lower() for a in addresses if a.lower().endswith("@" + domain)]
    pers = [x for x in dict.fromkeys(locs) if x not in GENERIC]
    c = collections.Counter(_shape(x) for x in pers)
    return pers, c


def apply_pattern(shape, first, last):
    import provenio_people as PE
    fs, ls = PE._name_latin_variants(first), (PE._name_latin_variants(last) if last else [""])
    out = []
    for f in fs:
        for l in ls:
            if not l:
                out.append(f)
                continue
            for sep in ".-_":
                if shape == f"имя{sep}фамилия":
                    out.append(f"{f}{sep}{l}")
                elif shape == f"и{sep}фамилия":
                    out.append(f"{f[0]}{sep}{l}")
                elif shape == f"имя{sep}ф":
                    out.append(f"{f}{sep}{l[0]}")
            if shape.startswith("одно слово"):
                out += [f"{f[0]}{l}", f, l]
    return list(dict.fromkeys(out))


def email_pattern(p):
    q = _q(p)
    parts = [x.strip() for x in q.split("|")]
    domain = re.sub(r"^www\.", "", T._host(parts[0]).lower()) if "." in parts[0] else None
    if not domain:
        raise ValueError("Формат: домен | Имя Фамилия | известные адреса (необязательно)")
    name = parts[1] if len(parts) > 1 else ""
    known = re.findall(r"[\w.+-]+@[\w.-]+", " ".join(parts[2:]))
    job = p.get("_job") or T.Job()
    found = set(known)
    for path in ("", "contact", "contacts", "about", "team", "kontakty", "o-kompanii", "impressum", "en/contact"):
        job.note(f"страница /{path}")
        try:
            _, _, _, body = T._get(f"https://{domain}/{path}", timeout=12, max_bytes=1_500_000)
            found |= set(re.findall(r"[\w.+-]+@" + re.escape(domain), PF.ungzip(body).decode("utf-8", "replace"), re.I))
        except Exception:   # noqa: BLE001
            pass
    try:
        job.note("ключи PGP")
        _, _, _, body = T._get(f"https://keyserver.ubuntu.com/pks/lookup?search={urllib.parse.quote(domain)}&op=index&options=mr",
                               timeout=20)
        found |= set(re.findall(r"[\w.+-]+@" + re.escape(domain), urllib.parse.unquote(body.decode("utf-8", "replace")), re.I))
    except Exception:   # noqa: BLE001
        pass
    pers, c = infer_pattern(found, domain)
    out = {"Домен": domain, "Найдено адресов": sorted(found, key=str.lower)[:60], "Личных адресов": len(pers),
           "Шаблоны": [{"Шаблон": k, "Адресов": v} for k, v in c.most_common()] or "личных адресов не найдено"}
    if name and c:
        nm = name.split()
        best = c.most_common(1)[0][0]
        out["Вероятный адрес"] = [f"{x}@{domain}" for x in apply_pattern(best, nm[0], nm[1] if len(nm) > 1 else "")][:8]
        out["Проверить"] = "Инструмент «Существует ли ящик» спросит почтовый сервер без отправки письма."
    elif name:
        out["Вероятный адрес"] = "сначала нужен хотя бы один личный адрес на домене — добавьте известные через «|»"
    return out


# ======================================================================= 62. ВКонтакте
VK_FIELDS = ("bdate,city,country,home_town,domain,site,status,last_seen,followers_count,counters,career,education,universities,"
             "schools,occupation,relation,personal,connections,contacts,about,activities,interests,photo_max_orig,verified,"
             "sex,maiden_name,nickname,screen_name,is_closed,timezone")


def _vk(method, **params):
    k = T.key("vk")
    if not k:
        raise ValueError("Нужен сервисный ключ VK (Настройки → ключи): создайте приложение на dev.vk.com, скопируйте «Сервисный ключ доступа»")
    params.update({"access_token": k, "v": "5.199", "lang": "ru"})
    j = T._get_json(f"https://api.vk.com/method/{method}?" + urllib.parse.urlencode(params), timeout=20)
    if "error" in j:
        raise ValueError("VK: " + str(j["error"].get("error_msg", j["error"]))[:200])
    return j["response"]


def _vk_created(uid):
    try:
        _, _, _, body = T._get(f"https://vk.com/foaf.php?id={int(uid)}", timeout=15)
        m = re.search(rb'<ya:created dc:date="([^"]+)"', body)
        return m.group(1).decode()[:19].replace("T", " ") if m else None
    except Exception:   # noqa: BLE001
        return None


def vk_profile(p):
    q = _q(p)
    sid = re.sub(r"^(https?://)?(m\.)?vk\.(com|ru)/", "", q).strip("/@ ")
    users = _vk("users.get", user_ids=sid, fields=VK_FIELDS)
    if not users:
        g = _vk("groups.getById", group_id=sid, fields="description,members_count,site,contacts,city,status,verified,activity")
        g = g.get("groups", g) if isinstance(g, dict) else g
        return {"Тип": "сообщество", "Данные": g[0] if g else "не найдено"}
    u = users[0]
    sex = {1: "женский", 2: "мужской"}.get(u.get("sex"), "")
    last = u.get("last_seen") or {}
    out = {"ID": u.get("id"), "Имя": f"{u.get('first_name', '')} {u.get('last_name', '')}".strip(),
           "Адрес страницы": f"https://vk.com/{u.get('domain') or 'id' + str(u.get('id'))}",
           "Закрытый профиль": bool(u.get("is_closed")), "Пол": sex, "Дата рождения": u.get("bdate", ""),
           "Город": (u.get("city") or {}).get("title", ""), "Страна": (u.get("country") or {}).get("title", ""),
           "Родной город": u.get("home_town", ""), "Девичья фамилия": u.get("maiden_name", ""), "Статус": u.get("status", ""),
           "Сайт": u.get("site", ""), "О себе": u.get("about", ""),
           "Был в сети": datetime.datetime.fromtimestamp(last["time"], datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC") if last.get("time") else "",
           "Подписчиков": u.get("followers_count", ""), "Счётчики": u.get("counters", {}),
           "Работа": [f"{c.get('company') or c.get('group_id', '')} {c.get('position', '')} {c.get('from', '')}–{c.get('until', '')}".strip() for c in u.get("career", [])],
           "Вузы": [f"{x.get('name', '')} {x.get('graduation') or ''}".strip() for x in u.get("universities", [])],
           "Школы": [f"{x.get('name', '')} {x.get('year_graduated') or ''}".strip() for x in u.get("schools", [])],
           "Занятость": (u.get("occupation") or {}).get("name", ""),
           "Связанные аккаунты": {k: u[k] for k in ("skype", "facebook", "twitter", "instagram", "livejournal") if u.get(k)},
           "Аватар": u.get("photo_max_orig", "")}
    created = _vk_created(u.get("id"))
    if created:
        out["Зарегистрирован"] = created
    return {k: v for k, v in out.items() if v not in ("", [], {}, None)}


# ======================================================================= 63. возраст аккаунта Telegram
# Грубая шкала: ID пользователей выдаются по возрастанию. Точки ориентировочные (±полгода), уточняйте своими.
TG_SCALE = [(0, "2013-08-14"), (100_000_000, "2015-01-01"), (200_000_000, "2016-03-01"), (300_000_000, "2016-12-01"),
            (500_000_000, "2017-11-01"), (1_000_000_000, "2019-10-01"), (2_000_000_000, "2021-06-01"),
            (5_000_000_000, "2022-02-01"), (6_000_000_000, "2023-03-01"), (7_000_000_000, "2024-03-01"),
            (8_000_000_000, "2025-03-01")]


def _d(s):
    return datetime.date.fromisoformat(s)


def tg_id_age(p):
    q = _q(p)
    parts = [x.strip() for x in q.split("|")]
    if not re.fullmatch(r"-?\d{3,16}", parts[0]):
        raise ValueError("Нужен числовой ID пользователя Telegram (его показывают боты вроде @userinfobot и экспорт чатов)")
    uid = int(parts[0])
    if uid < 0:
        return {"ID": uid, "Итог": "это ID группы или канала (отрицательный, -100…): у них свой счётчик, по шкале пользователей не оценивается"}
    scale = list(TG_SCALE)
    mine = []
    for cal in re.findall(r"(\d{3,16})\s*=\s*(\d{4}-\d\d-\d\d)", " ".join(parts[1:])):
        mine.append((int(cal[0]), cal[1]))
    if mine:
        scale = sorted(mine + [x for x in scale if all(abs(x[0] - m[0]) > 50_000_000 for m in mine)])
    lo = max((x for x in scale if x[0] <= uid), default=scale[0])
    hi = min((x for x in scale if x[0] > uid), default=None)
    if hi:
        frac = (uid - lo[0]) / (hi[0] - lo[0])
        est = _d(lo[1]) + (_d(hi[1]) - _d(lo[1])) * frac
        rng = f"между {lo[1][:7]} и {hi[1][:7]}"
    else:
        est, rng = _d(lo[1]), f"не раньше {lo[1][:7]}"
    return {"ID": uid, "Зарегистрирован примерно": est.strftime("%Y-%m"), "Диапазон": rng,
            "Точность": "по своим точкам" if mine else "грубая шкала: ±6–12 месяцев",
            "Как уточнить": "Добавьте известные пары «ID=дата» через «|», например: 123456789 | 987654321=2018-04-01. "
                            "Точку даёт любой аккаунт, дату регистрации которого вы знаете наверняка.",
            "Как читать": "Это дата появления ID, а не возраст человека; сам номер телефона мог быть перепривязан позже."}


# ======================================================================= 64. следы на картах (OpenStreetMap)
def map_traces(p):
    q = _q(p)
    if re.fullmatch(r"\d{18,22}", q):
        return {"Автор Google Карт": q, "Отзывы": f"https://www.google.com/maps/contrib/{q}/reviews",
                "Фото": f"https://www.google.com/maps/contrib/{q}/photos",
                "Пояснение": "Google не даёт открытого API отзывов: откройте страницы в браузере. ID автора виден в ссылке на его профиль из любого отзыва."}
    name = q.lstrip("@")
    job = p.get("_job") or T.Job()
    job.note("правки OpenStreetMap")
    cs = T._get_json("https://api.openstreetmap.org/api/0.6/changesets.json?display_name=" + urllib.parse.quote(name), timeout=25)
    sets = cs.get("changesets", [])
    job.note("заметки OpenStreetMap")
    try:
        notes = T._get_json("https://api.openstreetmap.org/api/0.6/notes/search.json?closed=-1&limit=100&display_name="
                            + urllib.parse.quote(name), timeout=25).get("features", [])
    except Exception:   # noqa: BLE001
        notes = []
    if not sets and not notes:
        return {"Ник OSM": name, "Итог": "правок и заметок не найдено (или такого участника нет)"}
    uid = sets[0].get("uid") if sets else None
    info = {}
    if uid:
        try:
            u = T._get_json(f"https://api.openstreetmap.org/api/0.6/user/{uid}.json", timeout=20).get("user", {})
            info = {"Участник с": u.get("account_created", "")[:10], "Правок всего": (u.get("changesets") or {}).get("count"),
                    "О себе": (u.get("description") or "")[:500]}
        except Exception:   # noqa: BLE001
            pass
    cells, hours, rows = collections.Counter(), collections.Counter(), []
    for c in sets:
        if all(k in c for k in ("min_lat", "max_lat", "min_lon", "max_lon")):
            lat, lon = (c["min_lat"] + c["max_lat"]) / 2, (c["min_lon"] + c["max_lon"]) / 2
            cells[(round(lat, 1), round(lon, 1))] += 1
        t = c.get("created_at", "")
        if len(t) >= 13:
            hours[int(t[11:13])] += 1
        rows.append({"Когда": t[:16].replace("T", " "), "Комментарий": (c.get("tags") or {}).get("comment", "")[:120],
                     "Правка": f"https://www.openstreetmap.org/changeset/{c.get('id')}"})
    for n in notes:
        lon, lat = n["geometry"]["coordinates"]
        cells[(round(lat, 1), round(lon, 1))] += 1
    top = [{"Место": f"{la}, {lo}", "Карта": f"https://www.openstreetmap.org/#map=12/{la}/{lo}", "Действий": k} for (la, lo), k in cells.most_common(5)]
    return {"Ник OSM": name, **info, "Последних правок": len(sets), "Заметок": len(notes),
            "Где чаще всего": top, "Часы активности (UTC)": {f"{h:02d}": hours[h] for h in sorted(hours)},
            "Последние правки": rows[:25],
            "Как читать": "Люди обычно правят карту там, где живут, работают или отдыхают. Точки — центры районов правок, а не адрес."}


# ======================================================================= 22. «один человек?»
def _src_text(store, s):
    data = store.snapshot_bytes(s)
    if not data:
        return ""
    if s.get("kind") == "tool":
        out = []

        def walk(v):
            if isinstance(v, dict):
                for x in v.values():
                    walk(x)
            elif isinstance(v, list):
                for x in v:
                    walk(x)
            elif isinstance(v, str) and len(v) >= 20 and " " in v and not re.match(r"https?://", v):
                out.append(v)
        try:
            walk(json.loads(data.decode("utf-8", "replace")).get("result"))
        except (ValueError, AttributeError):
            return ""
        return "\n".join(out)
    return PF.page_text(data)


def same_person(store, case_id, a, b):
    ents = store.entities(case_id)
    ea = next((e for e in ents if e["value"].lower() == a.lower()), None)
    eb = next((e for e in ents if e["value"].lower() == b.lower()), None)
    if not ea or not eb:
        raise ValueError("Выберите две сущности кейса")
    sa, sb = {s["id"] for s in ea["sources"]}, {s["id"] for s in eb["sources"]}
    pro, con, score = [], [], 0
    shared_src = sa & sb
    if shared_src:
        pro.append(f"упоминаются вместе в {len(shared_src)} источниках")
        score += min(15, 5 * len(shared_src))
    strong = ("email", "phone", "domain", "crypto", "hash")
    links = collections.defaultdict(set)
    for e in ents:
        if e["id"] in (ea["id"], eb["id"]):
            continue
        ids = {s["id"] for s in e["sources"]}
        if ids & sa and ids & sb and not shared_src >= (ids & (sa | sb)):
            links[e["type"]].add(e["value"])
    for t, vals in links.items():
        w = 15 if t in strong else 5
        pro.append(f"общие {t}: " + ", ".join(sorted(vals)[:5]))
        score += min(30, w * len(vals))
    srcs = {s["id"]: s for s in store.sources(case_id)}
    ta = " ".join(_src_text(store, srcs[i]) for i in sa - sb if i in srcs)[:60000]
    tb = " ".join(_src_text(store, srcs[i]) for i in sb - sa if i in srcs)[:60000]
    style_part = None
    if len(ta.split()) > 150 and len(tb.split()) > 150:
        style_part = compare_texts(ta, tb)
        sim = style_part["Сходство почерка, %"]
        (pro if sim >= 70 else con).append(f"почерк в текстах: сходство {sim}%")
        score += 10 if sim >= 70 else -5
    try:
        import provenio_minds as MN
        za = MN.timezone_profile(store, case_id, a)["Явные смещения времени"]
        zb = MN.timezone_profile(store, case_id, b)["Явные смещения времени"]
        if za and zb:
            if za[0]["Смещение"] == zb[0]["Смещение"]:
                pro.append(f"одинаковый часовой пояс {za[0]['Смещение']}")
                score += 10
            else:
                con.append(f"разные часовые пояса: {za[0]['Смещение']} и {zb[0]['Смещение']}")
                score -= 15
    except Exception:   # noqa: BLE001
        pass
    na, nb = a.split(":")[-1].lower(), b.split(":")[-1].lower()
    if na == nb or (len(na) > 4 and (na in nb or nb in na)):
        pro.append("похожие ники")
        score += 10
    score = max(0, min(100, score))
    return {"A": a, "B": b, "Оценка «один человек», %": score,
            "Вывод": "скорее один человек" if score >= 60 else "есть пересечения" if score >= 30 else "связь не доказана",
            "За": pro or "нет", "Против": con or "нет", "Почерк": style_part or "мало текста для сравнения (нужно больше 150 слов с каждой стороны)",
            "Как читать": "Общий почтовый адрес или телефон весит больше всего; совпадение ника и почерка само по себе слабое."}


def mail_pattern_case(store, case_id, domain, name=""):
    addrs = [e["value"] for e in store.entities(case_id) if e["type"] == "email"]
    pers, c = infer_pattern(addrs, domain.lower())
    out = {"Домен": domain, "Личные адреса в кейсе": pers, "Шаблоны": [{"Шаблон": k, "Адресов": v} for k, v in c.most_common()]}
    if name and c:
        nm = name.split()
        out["Вероятный адрес"] = [f"{x}@{domain}" for x in apply_pattern(c.most_common(1)[0][0], nm[0], nm[1] if len(nm) > 1 else "")][:8]
    return out


TOOLS = {"profile_rebuild": profile_rebuild, "nick_history": nick_history, "writing_style": writing_style,
         "self_description": self_description, "smtp_check": smtp_check, "email_pattern": email_pattern,
         "vk_profile": vk_profile, "tg_id_age": tg_id_age, "map_traces": map_traces}
T.TOOLS.update(TOOLS)
