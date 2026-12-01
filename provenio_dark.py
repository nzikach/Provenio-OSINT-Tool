# -*- coding: utf-8 -*-
"""Provenio 3.9 (партия 6): деньги и тёмные углы.

* USDT в TRON и TON — баланс, оборот, первые и последние переводы, главные контрагенты; для TON — имя кошелька,
  метки мошенничества и купленные на Fragment ники и анонимные номера Telegram. Ник Telegram → кошелёк владельца.
* Упоминания в пастах — Intelligence X (ваш ключ), GitHub (ваш токен) и готовые запросы к сайтам паст.
* Intelligence X — поиск по вашему ключу; из баз утечек показываются только сведения об источнике, без содержимого.
* Поиск .onion — проверка адреса через ваш Tor и индекс Ahmia; поиск по Ahmia открывается в браузере.
"""
import collections
import datetime
import json
import re
import time
import urllib.parse
import urllib.request

import provenio_tools as T

TRON_RX = re.compile(r"^T[1-9A-HJ-NP-Za-km-z]{33}$")
TON_RX = re.compile(r"^(?:[EU]Q[A-Za-z0-9_-]{46}|-?\d:[0-9a-fA-F]{64})$")
USDT_TRON = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"
USDT_TON = "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs"
TG_USERNAMES = "EQCA14o1-VWhS2efqoh_9M1b_A9DtKTuoqfmkn83AbJzwnPi"
TG_NUMBERS = "EQAOQdwdw8kGftJCSFgOErM1mBjYPe4DBPq8-AhF6vr9si5N"


def _q(p):
    q = str(p.get("q") or "").strip()
    if not q:
        raise ValueError("Пустой запрос")
    return q


def _ts(ms):
    return datetime.datetime.fromtimestamp(ms / 1000, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _flows(transfers, me):
    """transfers: (время_мс, от, кому, сумма). Итоги и главные контрагенты."""
    inc = sum(a for _, f, t, a in transfers if t == me)
    out = sum(a for _, f, t, a in transfers if f == me)
    peers = collections.defaultdict(lambda: {"Получено от": 0.0, "Отправлено": 0.0, "Переводов": 0})
    for _, f, t, a in transfers:
        other = f if t == me else t
        if other == me:
            continue
        d = peers[other]
        d["Переводов"] += 1
        if t == me:
            d["Получено от"] += a
        else:
            d["Отправлено"] += a
    top = sorted(peers.items(), key=lambda kv: -(kv[1]["Получено от"] + kv[1]["Отправлено"]))[:15]
    times = sorted(x[0] for x in transfers)
    return {"Получено": round(inc, 2), "Отправлено": round(out, 2),
            "Первый перевод": _ts(times[0]) if times else "—", "Последний перевод": _ts(times[-1]) if times else "—",
            "Главные контрагенты": [{"Адрес": k, **{kk: round(vv, 2) if isinstance(vv, float) else vv for kk, vv in v.items()}} for k, v in top]}


# ======================================================================= TRON
def _tron(a, job):
    acc = (T._get_json(f"https://api.trongrid.io/v1/accounts/{a}", timeout=25).get("data") or [{}])[0]
    out = {"Сеть": "TRON", "Адрес": a, "Обозреватель": f"https://tronscan.org/#/address/{a}"}
    if not acc:
        out["Итог"] = "адрес не активирован (на него ни разу не приходили средства)"
        return out
    usdt_bal = 0
    for t in acc.get("trc20", []):
        if USDT_TRON in t:
            usdt_bal = int(t[USDT_TRON]) / 1e6
    out.update({"Баланс TRX": acc.get("balance", 0) / 1e6, "Баланс USDT": usdt_bal,
                "Создан": _ts(acc["create_time"]) if acc.get("create_time") else "—",
                "Последняя операция": _ts(acc["latest_opration_time"]) if acc.get("latest_opration_time") else "—"})
    rows, url = [], f"https://api.trongrid.io/v1/accounts/{a}/transactions/trc20?limit=200&contract_address={USDT_TRON}"
    for page in range(5):
        job.note(f"переводы USDT, страница {page + 1}")
        j = T._get_json(url, timeout=30)
        for x in j.get("data", []):
            rows.append((x["block_timestamp"], x["from"], x["to"], int(x["value"]) / 10 ** int((x.get("token_info") or {}).get("decimals", 6))))
        nxt = (j.get("meta") or {}).get("links", {}).get("next")
        if not nxt:
            break
        url = nxt
        time.sleep(0.4)
    out["Переводов USDT учтено"] = len(rows) if len(rows) < 1000 else "1000 (последние)"
    f = _flows(rows, a)
    if len(rows) >= 1000:
        f["Первый из учтённых"] = f.pop("Первый перевод")
        f["Важно"] = "У адреса больше 1000 переводов USDT: итоги и контрагенты — только по последним 1000. Так выглядят биржи и обменники."
    out.update(f)
    return out


# ======================================================================= TON
def _tonapi(path):
    time.sleep(1.1)   # без ключа tonapi разрешает около одного запроса в секунду
    return T._get_json("https://tonapi.io/v2/" + path, timeout=25)


def _ton(a, job):
    acc = _tonapi(f"accounts/{urllib.parse.quote(a)}")
    raw = acc.get("address", a)
    out = {"Сеть": "TON", "Адрес": a, "Обозреватель": f"https://tonviewer.com/{a}",
           "Баланс TON": acc.get("balance", 0) / 1e9, "Статус": acc.get("status"),
           "Последняя активность": _ts(acc["last_activity"] * 1000) if acc.get("last_activity") else "—"}
    if acc.get("name"):
        out["Имя кошелька"] = acc["name"]
    if acc.get("is_scam"):
        out["Метка"] = "отмечен как мошеннический (tonapi)"
    if acc.get("interfaces"):
        out["Тип"] = ", ".join(acc["interfaces"])
    try:
        names = _tonapi(f"accounts/{urllib.parse.quote(a)}/dns/backresolve").get("domains", [])
        if names:
            out["Домены .ton"] = names
    except Exception:   # noqa: BLE001
        pass
    for label, col in (("Ники Telegram (Fragment)", TG_USERNAMES), ("Анонимные номера Telegram (+888)", TG_NUMBERS)):
        job.note(label)
        try:
            items = _tonapi(f"accounts/{urllib.parse.quote(a)}/nfts?collection={col}&limit=100").get("nft_items", [])
            vals = [((i.get("metadata") or {}).get("name") or i.get("dns") or i.get("address")) for i in items]
            if vals:
                out[label] = vals
        except Exception:   # noqa: BLE001
            pass
    job.note("переводы USDT")
    rows = []
    try:
        ev = _tonapi(f"accounts/{urllib.parse.quote(a)}/jettons/{USDT_TON}/history?limit=100").get("events", [])
        for e in ev:
            for act in e.get("actions", []):
                jt = act.get("JettonTransfer")
                if not jt:
                    continue
                s = (jt.get("sender") or {}).get("address", "")
                r = (jt.get("recipient") or {}).get("address", "")
                dec = int(((jt.get("jetton") or {}).get("decimals")) or 6)
                rows.append((e.get("timestamp", 0) * 1000, s, r, int(jt.get("amount", 0)) / 10 ** dec))
                for side in ("sender", "recipient"):
                    w = jt.get(side) or {}
                    if w.get("name") or w.get("is_scam"):
                        out.setdefault("Известные контрагенты", {})[w.get("address")] = (w.get("name") or "") + (" · мошенник" if w.get("is_scam") else "")
    except Exception as e:   # noqa: BLE001
        out["Переводы USDT"] = f"не получены: {str(e)[:60]}"
    out["Переводов USDT учтено"] = len(rows)
    out.update(_flows(rows, raw))
    return out


def _fragment_owner(name):
    nm = name.lstrip("@").lower()
    try:
        _, _, _, body = T._get(f"https://fragment.com/username/{urllib.parse.quote(nm)}", timeout=25)
    except Exception as e:   # noqa: BLE001
        raise ValueError(f"fragment.com не открывается отсюда ({str(e)[:50]}). Откройте https://fragment.com/username/{nm} "
                         "в браузере и вставьте адрес кошелька владельца сюда.") from e
    html = body.decode("utf-8", "replace")
    status = re.search(r'class="tm-section-header-status[^"]*"[^>]*>([^<]+)<', html)
    owner = re.search(r'tonviewer\.com/([A-Za-z0-9_\-:]{48,70})', html)
    return {"Ник": "@" + nm, "Статус на Fragment": status.group(1).strip() if status else "не продавался на Fragment",
            "Кошелёк владельца": owner.group(1) if owner else "не указан",
            "Страница": f"https://fragment.com/username/{nm}"}


def usdt_trace(p):
    q = _q(p).split()[0]
    job = p.get("_job") or T.Job()
    if q.startswith("@") or (re.fullmatch(r"[A-Za-z][\w]{3,31}", q) and not TRON_RX.match(q)):
        r = _fragment_owner(q)
        w = r["Кошелёк владельца"]
        if TON_RX.match(w):
            r["Кошелёк"] = _ton(w, job)
        r["Как читать"] = "Ник, купленный на Fragment, — NFT в сети TON: его владелец виден всем, и по кошельку можно идти дальше."
        return r
    if TRON_RX.match(q):
        r = _tron(q, job)
    elif TON_RX.match(q):
        r = _ton(q, job)
    else:
        raise ValueError("Нужен адрес TRON (T…), адрес TON (EQ…/UQ…/0:…) или ник Telegram (@name)")
    r["Как читать"] = ("Крупные контрагенты с тысячами переводов — обычно биржи и обменники: им можно направить запрос. "
                       "Bitcoin и Ethereum — инструмент «Следы денег».")
    return r


# ======================================================================= Intelligence X
LEAK_BUCKETS = ("leaks", "dumpster")


def _ix(path, body=None):
    k = T.key("intelx")
    if not k:
        raise ValueError("Нужен ключ Intelligence X (Настройки → ключи). Бесплатный ключ выдают на intelx.io после регистрации.")
    last = None
    for host in ("https://2.intelx.io", "https://free.intelx.io"):
        req = urllib.request.Request(host + path, data=json.dumps(body).encode() if body is not None else None,
                                     headers={"x-key": k, "User-Agent": "Provenio", "Content-Type": "application/json"},
                                     method="POST" if body is not None else "GET")
        try:
            with T._open(req, 30) as r:
                data = r.read(5_000_000)
                return json.loads(data.decode("utf-8", "replace")) if data.strip()[:1] in (b"{", b"[") else data.decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            last = e
            if e.code in (401, 403):
                continue
            raise
    raise ValueError(f"Intelligence X не принял ключ ({last})")


def intelx(p, buckets=None):
    term = _q(p)
    job = p.get("_job") or T.Job()
    body = {"term": term, "maxresults": 60, "media": 0, "sort": 2, "terminate": [], "timeout": 10}
    if buckets:
        body["buckets"] = buckets
    sid = _ix("/intelligent/search", body).get("id")
    if not sid:
        raise ValueError("Intelligence X не начал поиск")
    recs = []
    for _ in range(8):
        job.note("ждём результаты Intelligence X")
        time.sleep(1.5)
        r = _ix(f"/intelligent/search/result?id={sid}&limit=60")
        recs += r.get("records", []) or []
        if r.get("status") in (1, 2) or len(recs) >= 60:
            break
    rows, prev = [], 0
    for x in recs:
        b = x.get("bucket", "")
        row = {"Где": x.get("bucketh") or b, "Название": x.get("name", "")[:160], "Дата": (x.get("date") or "")[:10],
               "Размер": x.get("size")}
        if b.startswith(LEAK_BUCKETS):
            row["Содержимое"] = "не показывается: это база утечки"
        elif prev < 6:
            try:
                pv = _ix(f"/file/preview?sid={x.get('storageid')}&f=0&l=6&c=1&m={x.get('media')}&b={urllib.parse.quote(b)}&k=")
                row["Отрывок"] = str(pv)[:500]
                prev += 1
            except Exception:   # noqa: BLE001
                pass
        rows.append(row)
    by = collections.Counter(r["Где"] for r in rows)
    return {"Запрос": term, "Найдено": len(rows), "По разделам": dict(by.most_common()), "Результаты": rows or "ничего не найдено",
            "Важно": "Содержимое баз утечек Provenio не показывает и не скачивает — только факт и источник упоминания."}


def intelx_search(p):
    return intelx(p)


# ======================================================================= пасты
PASTE_SITES = ["pastebin.com", "rentry.co", "ghostbin.cloud", "justpaste.it", "paste.ee", "controlc.com", "pastelink.net",
               "telegra.ph", "hastebin.com", "ideone.com", "gist.github.com", "privatebin.net", "dpaste.org", "pastes.io"]


def paste_mentions(p):
    term = _q(p)
    job = p.get("_job") or T.Job()
    out = {"Запрос": term}
    if T.key("intelx"):
        try:
            out["Intelligence X: пасты"] = intelx({"q": term, "_job": job}, buckets=["pastes"])["Результаты"]
        except Exception as e:   # noqa: BLE001
            out["Intelligence X: пасты"] = f"ошибка: {str(e)[:80]}"
    else:
        out["Intelligence X"] = "добавьте ключ в настройках — это главный архив паст"
    if T.key("github"):
        job.note("GitHub")
        try:
            j = T._get_json("https://api.github.com/search/code?per_page=20&q=" + urllib.parse.quote(f'"{term}"'),
                            headers={"Authorization": "Bearer " + T.key("github"), "Accept": "application/vnd.github+json"})
            out["GitHub: код и конфиги"] = [{"Репозиторий": i["repository"]["full_name"], "Файл": i["path"], "Ссылка": i["html_url"]}
                                           for i in j.get("items", [])] or "нет"
        except Exception as e:   # noqa: BLE001
            out["GitHub: код и конфиги"] = f"ошибка: {str(e)[:80]}"
    sites = " OR ".join(f"site:{s}" for s in PASTE_SITES)
    enc = urllib.parse.quote(f'"{term}" ({sites})')
    out["Поиск по сайтам паст"] = {"Google": f"https://www.google.com/search?q={enc}", "Bing": f"https://www.bing.com/search?q={enc}",
                                   "Яндекс": f"https://yandex.ru/search/?text={urllib.parse.quote(chr(34) + term + chr(34) + ' ' + ' | '.join('site:' + s for s in PASTE_SITES))}",
                                   "DuckDuckGo": f"https://duckduckgo.com/?q={enc}"}
    out["Как читать"] = "Пасты живут недолго: найденное сразу архивируйте в кейс («Архивировать») — через день ссылки может не быть."
    return out


# ======================================================================= .onion
ONION_RX = re.compile(r"\b([a-z2-7]{56})\.onion\b", re.I)


def onion_search(p):
    q = _q(p)
    out = {"Запрос": q}
    m = ONION_RX.search(q)
    if m:
        host = m.group(1).lower() + ".onion"
        out["Адрес"] = host
        try:
            idx = T._get("https://ahmia.fi/onions/", max_bytes=20_000_000, timeout=40)[3].decode("utf-8", "replace")
            out["В индексе Ahmia"] = "да" if host in idx else "нет (не индексировался или исключён за запрещённое содержимое)"
        except Exception as e:   # noqa: BLE001
            out["В индексе Ahmia"] = f"не проверено: {str(e)[:60]}"
        import provenio_web2 as WB
        tor = WB._tor_proxy()
        if tor:
            try:
                st, final, body = WB._open("http://" + host + "/", T.BROWSER_UA, proxy=tor, timeout=60)
                html = body.decode("utf-8", "replace")
                t = re.search(r"(?is)<title[^>]*>(.*?)</title>", html)
                out["Через Tor"] = {"Ответ": st, "Заголовок": re.sub(r"\s+", " ", t.group(1)).strip()[:200] if t else "",
                                    "Ссылки на другие .onion": sorted({x.lower() + ".onion" for x in ONION_RX.findall(html)} - {host})[:30],
                                    "Почты": sorted(set(re.findall(r"[\w.+-]+@[\w-]+\.[\w.-]+", html)))[:20]}
            except Exception as e:   # noqa: BLE001
                out["Через Tor"] = f"сайт не открылся: {str(e)[:80]}"
        else:
            out["Через Tor"] = "Tor не найден: запустите Tor Browser (порт 9150) или службу Tor (9050), чтобы открыть адрес"
    enc = urllib.parse.quote(q)
    out["Поиск"] = {"Ahmia": f"https://ahmia.fi/search/?q={enc}", "Ahmia (через Tor)": f"http://juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion/search/?q={enc}"}
    out["Почему поиск ссылкой"] = "Ahmia защищает выдачу от автоматических запросов, Provenio эту защиту не обходит."
    out["Осторожно"] = "Открывайте .onion только через Tor и не скачивайте файлы: «Песочница для ссылок» покажет страницу изолированно."
    return out


TOOLS = {"usdt_trace": usdt_trace, "paste_mentions": paste_mentions, "intelx_search": intelx_search, "onion_search": onion_search}
T.TOOLS.update(TOOLS)
