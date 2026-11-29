# -*- coding: utf-8 -*-
"""Provenio 3.9 (партия 2): то, что сайт скрывает.

* Мультиракурс — одна страница глазами разных посетителей (напрямую, через Tor/прокси, как телефон, как поисковый робот).
* «Стёртое» — что убирали со страницы между версиями в Internet Archive и сейчас.
* Песочница для ссылок — открыть подозрительную ссылку в изолированном браузере и записать всё, что она делает.
* «Было ли это на сайте?» — сверить текст со скриншота с архивными копиями на нужную дату.
* Что страница знает, но не показывает — комментарии, скрытые поля, данные для скриптов, метатеги.
* Первоисточник среди копий — кто опубликовал текст первым.
"""
import base64
import difflib
import hashlib
import html
import http.client
import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import urllib.parse
import urllib.request

import provenio as P
import provenio_proof as PF
import provenio_tools as T

UA = {"Браузер (ПК)": T.BROWSER_UA,
      "Телефон": "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
      "Поисковый робот": "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"}


def _url(p):
    u = P.normalize_url(str(p.get("q", "")).split("|")[0].strip())
    if not urllib.parse.urlsplit(u).hostname:
        raise ValueError("Укажите адрес страницы")
    return u


def _open(url, ua, proxy=None, lang="ru,en;q=0.8", timeout=25):
    import ssl
    handlers = T.proxy_handlers(proxy if proxy is not None else "", ssl._create_unverified_context())
    op = urllib.request.build_opener(*(handlers or [urllib.request.HTTPSHandler(context=ssl._create_unverified_context())]))
    req = urllib.request.Request(url, headers={"User-Agent": ua, "Accept-Language": lang, "Accept": "text/html,*/*;q=0.8"})
    with op.open(req, timeout=timeout) as r:
        return r.status, r.geturl(), PF.ungzip(r.read(3_000_000))


def _tor_proxy():
    for port in (9150, 9050):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=1).close()
            return f"socks5h://127.0.0.1:{port}"
        except OSError:
            continue
    return None


# ======================================================================= мультиракурс
def multiview(p):
    url = _url(p)
    job = p.get("_job") or T.Job()
    views = [(name, ua, "", "ru,en;q=0.8") for name, ua in UA.items()]
    views.append(("Иностранный язык браузера", T.BROWSER_UA, "", "en-US,en;q=0.9"))
    tor = _tor_proxy()
    if tor:
        views.append(("Через Tor", T.BROWSER_UA, tor, "en-US,en;q=0.9"))
    st_proxy = (P.load_settings().get("proxy") or "").strip()
    if st_proxy and st_proxy != tor:
        views.append(("Через прокси из настроек", T.BROWSER_UA, st_proxy, "ru,en;q=0.8"))
    rows, texts = [], {}
    for i, (name, ua, proxy, lang) in enumerate(views):
        job.note(f"{name}…")
        try:
            code, final, body = _open(url, ua, proxy, lang)
            text = PF.page_text(body)
            title = (re.search(r"(?is)<title[^>]*>(.*?)</title>", body.decode("utf-8", "replace")) or [None, ""])[1]
            texts[name] = text
            rows.append({"Ракурс": name, "Ответ": code, "Итоговый адрес": final, "Заголовок": " ".join(html.unescape(title).split())[:120],
                         "Слов": len(text.split()), "SHA-256 текста": hashlib.sha256(text.encode()).hexdigest()[:16]})
        except Exception as ex:   # noqa: BLE001
            rows.append({"Ракурс": name, "Ответ": f"ошибка: {type(ex).__name__}", "Итоговый адрес": "", "Заголовок": "", "Слов": 0, "SHA-256 текста": ""})
    base = texts.get("Браузер (ПК)", "")
    diffs = []
    for r in rows:
        t = texts.get(r["Ракурс"])
        if t is None or not base or r["Ракурс"] == "Браузер (ПК)":
            continue
        sim = round(difflib.SequenceMatcher(None, base[:20000], t[:20000]).ratio() * 100)
        r["Сходство с ПК, %"] = sim
        if sim < 85:
            only = [s for s in re.split(r"(?<=[.!?])\s+", t) if s and s not in base][:5]
            diffs.append({"Ракурс": r["Ракурс"], "Сходство, %": sim, "Есть только здесь": only})
    finals = {r["Итоговый адрес"] for r in rows if r["Итоговый адрес"]}
    verdict = ("Сайт показывает разным посетителям разное — признак клоакинга, фишинга или гео-ограничений"
               if diffs or len(finals) > 1 else "Для всех ракурсов страница одинакова")
    return {"Адрес": url, "Вывод": verdict, "Ракурсы": rows, "Различия": diffs,
            "Разные итоговые адреса": sorted(finals) if len(finals) > 1 else [],
            "Tor": "использован" if tor else "не найден (запустите Tor Browser, чтобы добавить ракурс)"}


# ======================================================================= «стёртое»
def _sentences(text):
    return [s.strip() for s in re.split(r"(?<=[.!?…])\s+|\s{2,}|\n", text) if len(s.strip()) > 12]


def erased(p):
    url = _url(p)
    job = p.get("_job") or T.Job()
    job.note("Версии в Internet Archive…")
    rows = T._get_json(f"https://web.archive.org/cdx/search/cdx?url={urllib.parse.quote(url)}&output=json"
                       "&filter=statuscode:200&collapse=timestamp:6&fl=timestamp,digest&limit=600", timeout=30) or []
    caps = rows[1:]
    if len(caps) > 10:                         # равномерно по времени, не больше 10 версий
        step = (len(caps) - 1) / 9
        caps = [caps[round(i * step)] for i in range(10)]
    versions = []
    for ts, dg in caps:
        job.note(f"Копия {ts[:8]}…")
        try:
            _, _, _, b = T._get(f"https://web.archive.org/web/{ts}id_/{url}", max_bytes=3_000_000, timeout=30)
            versions.append((f"{ts[:4]}-{ts[4:6]}-{ts[6:8]}", PF.page_text(PF.ungzip(b)), f"https://web.archive.org/web/{ts}/{url}"))
        except Exception:   # noqa: BLE001
            continue
    try:
        _, _, _, b = T._get(url, max_bytes=3_000_000, timeout=25)
        versions.append(("сейчас", PF.page_text(b), url))
    except Exception:   # noqa: BLE001
        pass
    if len(versions) < 2:
        raise ValueError("Мало версий для сравнения: в архиве нет копий этой страницы")
    changes, contacts_gone = [], []
    rx = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+|\+?\d[\d\s()-]{8,}\d")
    for (d1, t1, u1), (d2, t2, u2) in zip(versions, versions[1:]):
        s2 = set(_sentences(t2))
        gone = [s for s in _sentences(t1) if s not in s2]
        added = [s for s in _sentences(t2) if s not in set(_sentences(t1))]
        lost = sorted(set(rx.findall(t1)) - set(rx.findall(t2)))
        if gone or added:
            changes.append({"Между": f"{d1} → {d2}", "Убрано": gone[:12], "Добавлено": added[:6], "Исчезли контакты": lost[:10],
                            "Было": u1, "Стало": u2})
        contacts_gone += [f"{x} (убран между {d1} и {d2})" for x in lost]
    return {"Адрес": url, "Версий сравнено": len(versions), "Период": f"{versions[0][0]} — {versions[-1][0]}",
            "Изменений": len(changes), "Исчезнувшие контакты": contacts_gone[:30], "Правки (старые сверху)": changes,
            "Подсказка": "Убранный телефон, имя или абзац — тоже улика: сохраните результат и откройте нужные копии."}


# ======================================================================= песочница для ссылок
TRACKERS = re.compile(r"google-analytics|googletagmanager|doubleclick|facebook\.net|connect\.facebook|mc\.yandex|top-fwz|"
                      r"vk\.com/rtrg|hotjar|clarity\.ms|tiktok\.com/i18n|snap\.licdn|bat\.bing", re.I)


def _pump(ws, sink, seconds):
    end = time.time() + seconds
    while time.time() < end:
        ws.s.settimeout(max(0.2, end - time.time()))
        try:
            m = ws.recv()
        except (socket.timeout, TimeoutError):
            break
        if "method" in m:
            sink.append(m)
            ws.events.append(m["method"])
    ws.s.settimeout(30)


def sandbox(p):
    """Открыть ссылку в изолированном браузере без окна: все запросы, редиректы, загрузки, трекеры, скриншот."""
    import provenio_plus as X
    import provenio_preserve as PR
    url = _url(p)
    exe = X.find_browser()
    if not exe:
        raise ValueError("Нужен Microsoft Edge или Google Chrome")
    job = p.get("_job") or T.Job()
    work = tempfile.mkdtemp(prefix="provenio_sbx_")
    prof = os.path.join(work, "profile")
    args = [exe, "--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check", "--disable-extensions",
            "--mute-audio", "--disable-sync", "--incognito", f"--user-data-dir={prof}", "--remote-debugging-port=0",
            "--remote-allow-origins=*", f"--user-agent={T.BROWSER_UA}", "--window-size=1280,900"]
    proxy = (P.load_settings().get("proxy") or "").strip()
    if proxy:
        args.append(f"--proxy-server={proxy}")
    proc = subprocess.Popen(args + ["about:blank"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            creationflags=0x08000000 if os.name == "nt" else 0)
    ws, ev = None, []
    try:
        pf, end = os.path.join(prof, "DevToolsActivePort"), time.time() + 20
        while time.time() < end and not (os.path.exists(pf) and os.path.getsize(pf) > 0):
            time.sleep(0.2)
        port = int(open(pf, encoding="utf-8").read().split()[0])
        page = None
        for _ in range(30):
            try:
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                c.request("GET", "/json/list")
                page = next((x for x in json.loads(c.getresponse().read()) if x.get("type") == "page"), None)
                if page:
                    break
            except OSError:
                pass
            time.sleep(0.3)
        ws = PR._WS(page["webSocketDebuggerUrl"])
        for m in ("Page.enable", "Network.enable", "Runtime.enable", "Log.enable"):
            ws.call(m)
        try:
            ws.call("Browser.setDownloadBehavior", behavior="deny", eventsEnabled=True)
        except RuntimeError:
            pass
        job.note("Открываю ссылку в песочнице…")
        ws.call("Page.navigate", url=url)
        _pump(ws, ev, 14)
        shot = ws.call("Page.captureScreenshot", format="png")
        final = ws.call("Runtime.evaluate", expression="location.href", returnByValue=True).get("result", {}).get("value", "")
        title = ws.call("Runtime.evaluate", expression="document.title", returnByValue=True).get("result", {}).get("value", "")
        forms = ws.call("Runtime.evaluate", returnByValue=True, expression=(
            "[...document.forms].map(f=>({action:f.action,method:f.method,password:!!f.querySelector('input[type=password]'),"
            "fields:[...f.elements].map(e=>e.name||e.type).filter(Boolean).slice(0,12)}))")).get("result", {}).get("value", [])
    finally:
        if ws:
            ws.close()
        try:
            proc.kill()
        except OSError:
            pass
        threading.Thread(target=lambda: (time.sleep(5), shutil.rmtree(work, ignore_errors=True)), daemon=True).start()
    reqs, resp, redirects, downloads, console = {}, {}, [], [], []
    for m in ev:
        pr = m.get("params", {})
        if m["method"] == "Network.requestWillBeSent":
            reqs[pr.get("requestId")] = {"url": pr.get("request", {}).get("url", ""), "type": pr.get("type", ""), "method": pr.get("request", {}).get("method")}
            if pr.get("redirectResponse"):
                redirects.append(f"{pr['redirectResponse'].get('status')} {pr['redirectResponse'].get('url', '')[:150]} → {pr.get('request', {}).get('url', '')[:150]}")
        elif m["method"] == "Network.responseReceived":
            r = pr.get("response", {})
            resp[pr.get("requestId")] = {"status": r.get("status"), "mime": r.get("mimeType"), "ip": r.get("remoteIPAddress", "")}
        elif m["method"] in ("Page.downloadWillBegin", "Browser.downloadWillBegin"):
            downloads.append({"Файл": pr.get("suggestedFilename"), "Адрес": pr.get("url", "")[:300]})
        elif m["method"] == "Runtime.consoleAPICalled" and pr.get("type") in ("error", "warning"):
            console.append(" ".join(str(a.get("value", a.get("description", ""))) for a in pr.get("args", []))[:200])
    hosts, rows = {}, []
    for rid, r in reqs.items():
        h = urllib.parse.urlsplit(r["url"]).hostname or ""
        hosts[h] = hosts.get(h, 0) + 1
        rs = resp.get(rid, {})
        rows.append({"Тип": r["type"], "Код": rs.get("status", ""), "IP": rs.get("ip", ""), "Адрес": r["url"][:220]})
    trackers = sorted({urllib.parse.urlsplit(r["url"]).hostname for r in reqs.values() if TRACKERS.search(r["url"])} - {None})
    risky = [f for f in forms if f.get("password")]
    return {"Адрес": url, "Итоговый адрес": final, "Заголовок": title, "Запросов": len(reqs), "Доменов": len(hosts),
            "Редиректы": redirects[:20], "Попытки скачать файлы (заблокированы)": downloads[:20],
            "Формы": forms[:10], "Формы с паролем": len(risky), "Трекеры": trackers,
            "Домены (сколько запросов)": dict(sorted(hosts.items(), key=lambda kv: -kv[1])[:40]),
            "Ошибки в консоли": console[:15], "Запросы": rows[:200],
            "Скриншот": "data:image/png;base64," + shot.get("data", ""),
            "Вывод": ("Есть форма с паролем на чужом домене — похоже на фишинг" if risky and urllib.parse.urlsplit(final).hostname != urllib.parse.urlsplit(url).hostname
                      else "Есть форма ввода пароля" if risky else "Форм с паролем нет")}


# ======================================================================= «было ли это на сайте?»
def was_on_site(p):
    """Формат: адрес | дата ГГГГ-ММ-ДД | текст со скриншота. Сверка с копиями Internet Archive вокруг даты и с сайтом сейчас."""
    parts = [x.strip() for x in str(p.get("q", "")).split("|")]
    if len(parts) < 3 or not parts[2]:
        raise ValueError("Формат: адрес | ГГГГ-ММ-ДД | текст со скриншота")
    url, day, claim = P.normalize_url(parts[0]), re.sub(r"\D", "", parts[1])[:8], " ".join(parts[2].split())
    if len(day) != 8:
        raise ValueError("Дата в формате ГГГГ-ММ-ДД")
    job = p.get("_job") or T.Job()
    rows = T._get_json(f"https://web.archive.org/cdx/search/cdx?url={urllib.parse.quote(url)}&output=json&filter=statuscode:200"
                       f"&from={int(day[:4]) - 1}{day[4:]}&to={int(day[:4]) + 1}{day[4:]}&fl=timestamp&collapse=digest", timeout=30) or []
    stamps = sorted((r[0] for r in rows[1:]), key=lambda ts: abs(int(ts[:8]) - int(day)))[:4]
    words = [w for w in re.findall(r"\w{4,}", claim.lower())]
    checks = []
    for ts in stamps:
        job.note(f"Копия {ts[:8]}…")
        try:
            _, _, _, b = T._get(f"https://web.archive.org/web/{ts}id_/{url}", max_bytes=3_000_000, timeout=30)
            text = PF.page_text(PF.ungzip(b)).lower()
        except Exception:   # noqa: BLE001
            continue
        exact = " ".join(claim.lower().split()) in " ".join(text.split())
        cover = round(100 * sum(1 for w in words if w in text) / max(1, len(words)))
        checks.append({"Копия": f"{ts[:4]}-{ts[4:6]}-{ts[6:8]} {ts[8:10]}:{ts[10:12]}", "Дней от даты": abs(int(ts[:8]) - int(day)),
                       "Фраза целиком": "есть" if exact else "нет", "Совпадение слов, %": cover,
                       "Открыть": f"https://web.archive.org/web/{ts}/{url}"})
    best = max(checks, key=lambda c: (c["Фраза целиком"] == "есть", c["Совпадение слов, %"]), default=None)
    if not checks:
        verdict = "Архивных копий вокруг этой даты нет — проверить нельзя, нужна другая опора"
    elif best["Фраза целиком"] == "есть":
        verdict = f"Подтверждается: текст есть в копии от {best['Копия']}"
    elif best["Совпадение слов, %"] >= 70:
        verdict = "Похоже, но не дословно: в копиях текст отличается — сравните детали"
    else:
        verdict = "Не подтверждается: в копиях вокруг даты такого текста нет"
    return {"Адрес": url, "Дата со скриншота": f"{day[:4]}-{day[4:6]}-{day[6:]}", "Текст": claim[:500], "Вывод": verdict, "Копии": checks,
            "Важно": "Отсутствие в архиве не доказывает подделку: архив мог не застать страницу. Совпадение в архиве — сильное подтверждение."}


# ======================================================================= что страница знает, но не показывает
SECRET_HINT = re.compile(r"(?i)(api[_-]?key|token|secret|passw|internal|staging|admin|debug)")


def hidden_data(p):
    url = _url(p)
    code, hd, final, body = T._get(url, max_bytes=4_000_000, timeout=25)
    s = PF.ungzip(body).decode("utf-8", "replace")
    comments = [" ".join(c.split())[:300] for c in re.findall(r"(?s)<!--(.*?)-->", s) if len(c.strip()) > 3][:40]
    hidden_inputs = [{"Имя": n, "Значение": v[:200]} for n, v in re.findall(
        r'(?i)<input[^>]*type=["\']?hidden["\']?[^>]*name=["\']([^"\']+)["\'][^>]*value=["\']([^"\']*)', s)][:40]
    hidden_blocks = [" ".join(PF.page_text(m.encode()).split())[:200] for m in re.findall(
        r'(?is)<(?:div|span|p|section)[^>]*(?:display\s*:\s*none|visibility\s*:\s*hidden|\shidden[\s>]|aria-hidden=["\']true)[^>]*>(.*?)</(?:div|span|p|section)>', s)]
    hidden_blocks = [h for h in hidden_blocks if len(h) > 8][:30]
    metas = {m[0]: m[1][:200] for m in re.findall(r'(?i)<meta[^>]+(?:name|property)=["\']([^"\']+)["\'][^>]+content=["\']([^"\']*)', s)}
    scripts_json = []
    for name, blob in re.findall(r'(?is)<script[^>]*(?:id=["\']([^"\']+)["\'])?[^>]*type=["\']application/(?:ld\+)?json["\'][^>]*>(.*?)</script>', s):
        scripts_json.append((name or "json", blob))
    for var, blob in re.findall(r'(?s)window\.(__[A-Z_]+__|__NUXT__|__APOLLO_STATE__)\s*=\s*(\{.*?\});?\s*</script>', s):
        scripts_json.append((var, blob))
    found = {"email": set(), "телефон": set(), "домен": set(), "ID и ключи": set()}
    for _, blob in scripts_json:
        found["email"] |= set(re.findall(r"[\w.+-]+@[\w-]+\.[a-z]{2,}", blob, re.I))
        found["телефон"] |= set(re.findall(r"\+\d[\d\s()-]{9,}\d", blob))
        found["домен"] |= {d for d in re.findall(r"https?://([\w.-]+\.[a-z]{2,})", blob, re.I)}
        found["ID и ключи"] |= {f"{k}={v[:60]}" for k, v in re.findall(r'"([A-Za-z_]*(?:[Ii]d|[Kk]ey|[Tt]oken))"\s*:\s*"([^"]{6,})"', blob) if SECRET_HINT.search(k) or k.lower().endswith("id")}
    alts = [a for a in re.findall(r'(?i)\salt=["\']([^"\']{4,})', s)][:30]
    data_attrs = sorted({f"{k}={v[:80]}" for k, v in re.findall(r'\s(data-[\w-]+)=["\']([^"\']{6,})', s) if SECRET_HINT.search(k + v)})[:30]
    flags = [c for c in comments if SECRET_HINT.search(c)]
    return {"Адрес": final, "Комментарии в коде": comments, "Подозрительные комментарии": flags[:15],
            "Скрытые поля форм": hidden_inputs, "Скрытые блоки текста": hidden_blocks,
            "Метатеги": metas, "Данные для скриптов": [f"{n} ({len(b)} симв.)" for n, b in scripts_json][:20],
            "Найдено в данных": {k: sorted(v)[:30] for k, v in found.items()},
            "Подписи картинок (alt)": alts, "Атрибуты data-* с интересными значениями": data_attrs,
            "Подсказка": "Здесь часто лежат почты, ID аккаунтов, внутренние домены и следы тестовых стендов. Сохраните результат как улику."}


# ======================================================================= первоисточник среди копий
def _gdelt(sentence):
    """Поиск фразы в мировых новостях GDELT (без ключа). Нет ответа — пустой список, сравнение идёт по данным адресам."""
    q = urllib.parse.quote(f'"{sentence[:120]}"')
    try:
        j = T._get_json(f"https://api.gdeltproject.org/api/v2/doc/doc?query={q}&mode=ArtList&format=json&maxrecords=15", timeout=12)
        return [a["url"] for a in (j or {}).get("articles", []) if a.get("url")]
    except Exception:   # noqa: BLE001 — лимит или сеть
        return []


def first_source(p):
    """Адрес статьи (и, если есть, адреса копий через «|»). Ищет копии в новостях GDELT, сравнивает тексты и ставит их по времени."""
    urls = [P.normalize_url(x.strip()) for x in re.split(r"[|\s]+", str(p.get("q", ""))) if x.strip().startswith(("http", "www."))]
    if not urls:
        raise ValueError("Укажите адрес статьи; копии можно добавить через «|»")
    job = p.get("_job") or T.Job()
    _, _, final, body = T._get(urls[0], max_bytes=3_000_000, timeout=25)
    text = PF.page_text(body)
    sents = sorted((s for s in _sentences(text) if 60 <= len(s) <= 220), key=len, reverse=True)[:3]
    cands = {final, *urls[1:]}
    for s in sents:
        job.note("Ищу копии фразы в новостях…")
        cands |= set(_gdelt(s))
    rows = []
    for u in list(cands)[:15]:
        try:
            _, _, f2, b2 = T._get(u, max_bytes=3_000_000, timeout=20)
        except Exception:   # noqa: BLE001
            continue
        t2 = PF.page_text(b2)
        sim = round(difflib.SequenceMatcher(None, text[:8000], t2[:8000]).ratio() * 100)
        dates = sorted(d for _, d in P.html_dates(b2.decode("utf-8", "replace")))
        first_wb = ""
        try:
            r = T._get_json(f"https://web.archive.org/cdx/search/cdx?url={urllib.parse.quote(f2)}&output=json&limit=1&fl=timestamp", timeout=15)
            first_wb = r[1][0][:8] if r and len(r) > 1 else ""
        except Exception:   # noqa: BLE001
            pass
        rows.append({"Адрес": f2, "Сходство, %": sim, "Дата на странице": dates[0] if dates else "",
                     "Первая копия в архиве": f"{first_wb[:4]}-{first_wb[4:6]}-{first_wb[6:]}" if first_wb else ""})
    rows = [r for r in rows if r["Сходство, %"] >= 30]
    def key(r):
        return min([x for x in (r["Дата на странице"][:10], r["Первая копия в архиве"]) if x] or ["9999"])
    rows.sort(key=key)
    return {"Исходная страница": final, "Найдено копий": len(rows), "Вероятный первоисточник": rows[0]["Адрес"] if rows else "",
            "Копии по времени": rows, "Искали по фразам": sents,
            "Подсказка": "Первоисточник — самая ранняя дата публикации или первая копия в архиве. Проверьте вручную: даты на сайтах подделывают."}


TOOLS = {"multiview": multiview, "erased": erased, "sandbox": sandbox, "was_on_site": was_on_site,
         "hidden_data": hidden_data, "first_source": first_source}
T.TOOLS.update(TOOLS)
