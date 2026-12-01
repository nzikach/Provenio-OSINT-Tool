# -*- coding: utf-8 -*-
"""Provenio 3.9 (партия 5): организации и их инфраструктура.

* Документы организации — PDF и офисные файлы домена из Internet Archive и их метаданные: авторы, программы, даты.
* Галерея поддоменов — живые поддомены с уменьшенными скриншотами.
* Сайты-братья — сравнение сайтов по шаблону вёрстки, хостингу, NS, контактам.
* Внутренние адреса в публичном коде — внутренние хосты, частные IP, облачные хранилища и ключи в скриптах сайта.
* Вакансии как разведка — стек, отделы, города из вакансий (hh.ru, Greenhouse, Lever).
* Реестры СНГ — ЕГРЮЛ (Россия), stat.gov.kz (Казахстан), ЕГР (Беларусь).
* Сеть однодневок — другие компании того же руководителя и признаки «массовости».
* Госзакупки — контракты поставщика или заказчика (ClearSpending) и ссылки на площадки.
* Суды и банкротства — открытые реестры (UK Gazette, CourtListener) и точные ссылки на суды СНГ.
* Товарные знаки — готовые запросы к реестрам ведомств.
* Обратный поиск владельца — домены по организации или почте в сертификатах (crt.sh).
* Публичные Google-документы — текст, метаданные и ссылки из открытого документа.
"""
import base64
import collections
import difflib
import hashlib
import json
import os
import re
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request

import provenio_tools as T
import provenio_proof as PF

CDX = "http://web.archive.org/cdx/search/cdx"


def _q(p):
    q = str(p.get("q") or "").strip()
    if not q:
        raise ValueError("Пустой запрос")
    return q


def _dom(q):
    return re.sub(r"^www\.", "", T._host(q).lower())


def _html(url, max_bytes=2_500_000, timeout=20):
    _, _, final, body = T._get(url, max_bytes=max_bytes, timeout=timeout)
    return final, PF.ungzip(body).decode("utf-8", "replace")


def _post(url, data, headers=None, timeout=25):
    h = {"User-Agent": T.UA, "Accept": "application/json, text/plain, */*", "Content-Type": "application/x-www-form-urlencoded"}
    h.update(headers or {})
    req = urllib.request.Request(url, data=urllib.parse.urlencode(data).encode(), headers=h, method="POST")
    with T._open(req, timeout) as r:
        return r.read(3_000_000)


# ======================================================================= 25. документы организации
DOC_RX = r".*\.(pdf|docx?|xlsx?|pptx?|odt|ods|odp|rtf)$"


def org_docs(p):
    import provenio_osint as OS
    q = _q(p)
    dom = _dom(q)
    path = re.sub(r"^(https?://)?(www\.)?[^/]+", "", q).strip("/")
    prefix = dom + ("/" + path if path else "")
    job = p.get("_job") or T.Job()
    job.note("размер индекса архива")
    base = (f"{CDX}?url={urllib.parse.quote(prefix)}/*&output=json&fl=timestamp,original,mimetype,length"
            f"&filter=statuscode:200&filter=original:{urllib.parse.quote(DOC_RX)}&collapse=urlkey")
    try:
        pages = int(T._get(f"{CDX}?url={urllib.parse.quote(prefix)}/*&showNumPages=true", timeout=40, retries=0)[3].strip() or 0)
    except Exception:   # noqa: BLE001
        pages = 0

    def page(n):
        r = T._get_json(f"{base}&page={n}", timeout=90)
        return [x for x in r if x and x[0] != "timestamp"]
    caps = []
    try:
        if 0 < pages <= 40:
            job.all = pages
            for _, r, _ in T.pmap(page, list(range(pages)), job=job, workers=4):
                caps += r or []
        else:
            job.note("поиск документов (большой сайт — до полутора минут)")
            caps = [x for x in T._get_json(f"{base}&limit=500", timeout=100) if x and x[0] != "timestamp"]
    except Exception as e:   # noqa: BLE001
        return {"Домен": dom, "Итог": f"архив не успел ответить ({str(e)[:60]})",
                "Что сделать": f"Сузьте поиск до папки сайта, например «{dom}/files» или «{dom}/upload» — у больших сайтов индекс огромный."}
    if not caps:
        return {"Домен": prefix, "Итог": "в Internet Archive нет документов по этому адресу"}
    caps.sort(key=lambda r: r[0], reverse=True)
    pick = caps[:15]
    job.all = len(pick)
    files, authors, soft, paths = [], collections.Counter(), collections.Counter(), set()

    def one(c):
        ts, orig = c[0], c[1]
        _, _, _, body = T._get(f"https://web.archive.org/web/{ts}id_/{orig}", max_bytes=15_000_000, timeout=60)
        body = PF.ungzip(body)
        if body[:5] == b"%PDF-":
            meta = OS._pdf(body)
        elif body[:2] == b"PK":
            meta = OS._office(body)
        else:
            meta = {}
        return ts, orig, meta, body
    for c, r, e in T.pmap(one, pick, job=job, workers=4):
        if e or not r:
            files.append({"Файл": c[1], "Ошибка": str(e)[:100]})
            continue
        ts, orig, meta, body = r
        who = [meta.get(k) for k in ("Author", "creator", "lastModifiedBy", "Creator") if meta.get(k)]
        prog = [meta.get(k) for k in ("Producer", "Application", "AppVersion", "generator") if meta.get(k)]
        for w in who:
            if not re.search(r"(?i)word|excel|acrobat|writer|pdf|microsoft|libre|ghostscript|tex|adobe|indesign|illustrator|photoshop|quark|distiller|printer|scan|canon|xerox|ricoh|hp ", w):
                authors[w] += 1
        for s in prog:
            soft[s] += 1
        for m in re.findall(rb"[A-Za-z]:\\\\?(?:Users|Documents and Settings)\\\\?([^\\\\/\x00-\x1f]{2,40})", body[:2_000_000]):
            paths.add(m.decode("latin-1", "replace"))
        files.append({"Файл": orig, "Дата копии": f"{ts[:4]}-{ts[4:6]}-{ts[6:8]}", "Авторы": ", ".join(who) or "—",
                      "Программа": ", ".join(prog) or "—", "Создан": meta.get("CreationDate") or meta.get("created") or "",
                      "Изменён": meta.get("ModDate") or meta.get("modified") or "", "Компания": meta.get("Company", ""),
                      "Копия": f"https://web.archive.org/web/{ts}/{orig}"})
    return {"Домен": dom, "Документов в архиве": len(caps), "Разобрано": len(pick),
            "Авторы (люди)": [{"Имя": k, "Документов": v} for k, v in authors.most_common(20)] or "не указаны",
            "Программы": [{"Программа": k, "Документов": v} for k, v in soft.most_common(15)] or "не указаны",
            "Учётные записи из путей": sorted(paths) or "нет",
            "Документы": files,
            "Как читать": "Имена авторов — это учётные записи сотрудников (часто формат логина). Старые версии программ — "
                          "признак устаревшего парка компьютеров. Полный список файлов — в копиях архива."}


# ======================================================================= 26. галерея поддоменов
def _shot(url, timeout=40):
    import provenio_plus as X
    exe = X.find_browser()
    if not exe:
        raise ValueError("Нужен Microsoft Edge или Google Chrome")
    work = tempfile.mkdtemp(prefix="provenio_shot_")
    out = os.path.join(work, "s.png")
    args = [exe, "--headless=new", "--disable-gpu", "--no-first-run", "--disable-extensions", "--mute-audio", "--incognito",
            f"--user-data-dir={os.path.join(work, 'p')}", "--hide-scrollbars", "--window-size=1200,750",
            "--force-device-scale-factor=0.4", "--virtual-time-budget=6000", f"--user-agent={T.BROWSER_UA}",
            f"--screenshot={out}"]
    proxy = (T.SETTINGS.get("proxy") or "").strip()
    if proxy:
        args.append(f"--proxy-server={proxy}")
    proc = subprocess.Popen(args + [url], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            creationflags=0x08000000 if os.name == "nt" else 0)
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
    try:
        with open(out, "rb") as f:
            return "data:image/png;base64," + base64.b64encode(f.read()).decode()
    except OSError:
        return None
    finally:
        import shutil
        shutil.rmtree(work, ignore_errors=True)


def subdomain_gallery(p):
    dom = _dom(_q(p))
    job = p.get("_job") or T.Job()
    job.note("поиск поддоменов")
    subs = T.TOOLS["subdomains_multi"]({"q": dom, "_job": T.Job()})
    names = []
    for k in ("Поддомены", "subdomains", "Список"):
        v = subs.get(k) if isinstance(subs, dict) else None
        if isinstance(v, list):
            v = [str(x) for x in v if str(x).split()[0].endswith(dom)]
            names = [x.split()[0] for x in v if "резолвится" in x] + [x.split()[0] for x in v if "резолвится" not in x]
            break
    names = [n for n in dict.fromkeys([dom] + names) if "*" not in n][:60]

    def probe(h):
        for scheme in ("https", "http"):
            try:
                st, hd, final, html = T._get(f"{scheme}://{h}/", max_bytes=300_000, timeout=10, retries=0)
                html = PF.ungzip(html).decode("utf-8", "replace")
                m = re.search(r"(?is)<title[^>]*>(.*?)</title>", html)
                return {"Хост": h, "Адрес": final, "Код": st, "Сервер": hd.get("Server", ""),
                        "Заголовок": re.sub(r"\s+", " ", m.group(1)).strip()[:120] if m else ""}
            except Exception:   # noqa: BLE001
                continue
        return None
    job.note(f"проверка {len(names)} хостов")
    live = [r for _, r, _ in T.pmap(probe, names, job=job, workers=10) if r]
    live.sort(key=lambda r: r["Хост"])
    shots = live[:24]
    job.all, job.done = len(shots), 0
    for r, img, _ in T.pmap(lambda r: _shot(r["Адрес"]), shots, job=job, workers=3):
        if img:
            r["Скриншот"] = img
    groups = collections.defaultdict(list)
    for r in live:
        groups[r["Заголовок"] or "(без заголовка)"].append(r["Хост"])
    return {"Домен": dom, "Поддоменов найдено": len(names), "Отвечают": len(live),
            "Одинаковые страницы": [{"Заголовок": k, "Хосты": v} for k, v in groups.items() if len(v) > 1] or "нет",
            "Галерея": live,
            "Как читать": "Смотрите на необычное: панели входа, тестовые стенды, старые версии сайта, страницы с чужим брендом."}


# ======================================================================= 27. сайты-братья
TAG = re.compile(r"<\s*([a-zA-Z][a-zA-Z0-9]*)[^>]*?(?:class\s*=\s*[\"']([^\"']*)[\"'])?[^>]*>")


def _fingerprint(html):
    seq = [t.lower() + ("." + c.split()[0] if c else "") for t, c in TAG.findall(html)[:3000]]
    return {" ".join(seq[i:i + 4]) for i in range(0, max(0, len(seq) - 3))}


def siblings(p):
    urls = [u.strip() for u in re.split(r"[,\s|]+", _q(p)) if u.strip()]
    urls = [u if re.match(r"https?://", u) else "https://" + u for u in urls][:6]
    if len(urls) < 2:
        raise ValueError("Нужно от 2 до 6 адресов через запятую")
    info = {}
    for u in urls:
        h = _dom(u)
        d = {"Хост": h}
        try:
            final, html = _html(u)
            d["fp"] = _fingerprint(html)
            m = re.search(r'(?i)<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', html)
            d["Движок"] = m.group(1) if m else ""
            d["Почты"] = set(re.findall(r"[\w.+-]+@[\w-]+\.[\w.-]+", html)) - {"example@example.com"}
            d["Телефоны"] = {re.sub(r"\D", "", x)[-10:] for x in re.findall(r"(?:\+7|8|\+380|\+375|\+1)[\s(-]*\d{3}[\s)-]*\d{3}[\s-]*\d{2}[\s-]*\d{2}", html)}
            d["Соцсети"] = set(re.findall(r"(?:t\.me|vk\.com|instagram\.com|facebook\.com|x\.com|twitter\.com)/[\w.]{3,40}", html))
        except Exception as e:   # noqa: BLE001
            d["Ошибка"] = str(e)[:100]
        d["IP"] = set(T._doh(h, "A"))
        base = ".".join(h.split(".")[-2:])
        d["NS"] = {x.rstrip(".").lower() for x in T._doh(base, "NS")}
        info[u] = d
    pairs = []
    for i, a in enumerate(urls):
        for b in urls[i + 1:]:
            A, B = info[a], info[b]
            common = []
            sim = 0
            if A.get("fp") and B.get("fp"):
                sim = round(100 * len(A["fp"] & B["fp"]) / max(1, len(A["fp"] | B["fp"])))
                if sim >= 40:
                    common.append(f"шаблон вёрстки совпадает на {sim}%")
            for k, label in (("IP", "общий IP"), ("NS", "общие NS"), ("Почты", "общие почты"), ("Телефоны", "общие телефоны"),
                             ("Соцсети", "общие соцсети")):
                x = (A.get(k) or set()) & (B.get(k) or set())
                if x:
                    common.append(f"{label}: " + ", ".join(sorted(x)[:5]))
            if A.get("Движок") and A.get("Движок") == B.get("Движок"):
                common.append(f"один движок: {A['Движок']}")
            pairs.append({"Пара": f"{A['Хост']} ↔ {B['Хост']}", "Сходство вёрстки, %": sim, "Общее": common or "нет"})
    pairs.sort(key=lambda r: -len(r["Общее"]) if isinstance(r["Общее"], list) else 0)
    return {"Сайтов": len(urls), "Пары": pairs,
            "Сайты": [{"Хост": d["Хост"], "IP": sorted(d["IP"]), "NS": sorted(d["NS"]), "Движок": d.get("Движок", ""),
                       "Ошибка": d.get("Ошибка", "")} for d in info.values()],
            "Как читать": "Общий IP у крупных хостингов и CDN бывает у тысяч сайтов — сильнее общие почты, телефоны и одинаковая "
                          "вёрстка. ID счётчиков сравнивает инструмент «Связанные сайты по ID счётчиков»."}


# ======================================================================= 28. внутренние адреса в публичном коде
LEAKS = [
    ("частный IP", r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?::\d{2,5})?\b"),
    ("localhost", r"\b(?:localhost|127\.0\.0\.1):\d{2,5}\b"),
    ("внутренний домен", r"(?<=[/\"'@])[\w-]+(?:\.[\w-]+)*\.(?:local|internal|corp|lan|intra|intranet|localdomain|home\.arpa)\b"),
    ("служебный хост", r"\b(?:[\w-]+\.)*(?:dev|stage|staging|test|uat|qa|preprod|sandbox|admin|jenkins|gitlab|jira|confluence|grafana|kibana|sentry|vault|k8s)(?:[-\d][\w-]*)?\.[\w-]+\.[a-z]{2,}\b"),
    ("облачное хранилище", r"\b[\w.-]+\.s3[.-][\w.-]*amazonaws\.com\b|\bs3\.amazonaws\.com/[\w.-]+|storage\.googleapis\.com/[\w.-]+|\b[\w-]+\.firebaseio\.com\b|\b[\w-]+\.blob\.core\.windows\.net\b|\b[\w-]+\.supabase\.co\b"),
    ("адрес API", r"https?://(?:api|gateway|backend|graphql)[\w.-]*\.[a-z]{2,}(?:/[\w./-]*)?"),
]
SECRETS = [("ключ AWS", r"AKIA[0-9A-Z]{16}"), ("ключ Google API", r"AIza[0-9A-Za-z_\-]{35}"), ("токен GitHub", r"gh[pousr]_[A-Za-z0-9]{36}"),
           ("токен Slack", r"xox[abprs]-[A-Za-z0-9-]{10,}"), ("ключ Stripe", r"[sr]k_live_[A-Za-z0-9]{20,}"),
           ("приватный ключ", r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")]
NOISE = {"schema.org", "w3.org", "example.com", "googleapis.com/css", "test.js"}


def internal_leaks(p):
    q = _q(p)
    url = q if re.match(r"https?://", q) else "https://" + q
    job = p.get("_job") or T.Job()
    final, html = _html(url)
    scripts = [urllib.parse.urljoin(final, s) for s in re.findall(r'(?i)<script[^>]+src=["\']([^"\']+)', html)]
    own = _dom(final).split(".")[-2]
    own_base = ".".join(_dom(final).split(".")[-2:])
    scripts = [s for s in dict.fromkeys(scripts) if own in _dom(s) or not re.search(r"(?i)google|yandex|facebook|cdn\.|jquery|cloudflare|gstatic", s)][:25]
    texts = [(final, html)]
    job.all = len(scripts)
    for s, r, e in T.pmap(lambda u: _html(u, max_bytes=4_000_000), scripts, job=job, workers=6):
        if r:
            texts.append((s, r[1]))
            m = re.search(r"//[#@]\s*sourceMappingURL=(\S+)", r[1][-500:])
            if m and not m.group(1).startswith("data:"):
                texts.append((s, f"(есть карта исходников: {urllib.parse.urljoin(s, m.group(1))})"))
    found, secrets = collections.defaultdict(dict), []
    for src, text in texts:
        for kind, rx in LEAKS:
            for m in re.finditer(rx, text, re.I):
                v = m.group(0).strip(".,;'\"")
                if any(n in v for n in NOISE) or v in found[kind]:
                    continue
                if kind in ("служебный хост", "адрес API") and own_base not in _dom(v if "//" in v else "http://" + v):
                    continue
                found[kind][v] = {"Значение": v, "Где": src, "Контекст": text[max(0, m.start() - 50):m.end() + 50].replace("\n", " ")}
        for kind, rx in SECRETS:
            for m in re.finditer(rx, text):
                v = m.group(0)
                secrets.append({"Что": kind, "Маска": v[:4] + "…" + v[-4:], "Где": src, "_v": v})
        if "карта исходников" in text:
            found["карта исходников"][text] = {"Значение": text, "Где": src}
    raw = {s["_v"] for s in secrets}
    for s in secrets:
        s.pop("_v")

    def mask(x):
        for v in raw:
            x = x.replace(v, v[:4] + "…" + v[-4:])
        return x
    for kind in found:
        for item in found[kind].values():
            for k in ("Значение", "Контекст"):
                if k in item:
                    item[k] = mask(item[k])
    out = {"Страница": final, "Проверено файлов": len(texts),
           "Находки": {k: list(v.values())[:40] for k, v in found.items() if v} or "ничего внутреннего не найдено"}
    if secrets:
        out["Похоже на ключи"] = secrets[:30]
        out["Важно"] = ("Ключи показаны маской. Provenio их не проверяет и не использует: проверка чужого ключа — это доступ к "
                        "чужой системе. Сообщите владельцу сайта.")
    out["Как читать"] = "Внутренние имена и стенды подсказывают устройство сети компании; карта исходников открывает исходный код фронтенда."
    return out


# ======================================================================= 46. вакансии как разведка
TECH = ["python", "java", "kotlin", "swift", "golang", "rust", "c++", "c#", ".net", "php", "ruby", "scala", "javascript",
        "typescript", "react", "vue", "angular", "node.js", "django", "spring", "laravel", "postgresql", "mysql", "oracle",
        "mongodb", "redis", "clickhouse", "kafka", "rabbitmq", "elasticsearch", "kubernetes", "docker", "terraform", "ansible",
        "aws", "azure", "gcp", "yandex cloud", "openstack", "vmware", "1с", "1c", "sap", "bitrix", "jira", "confluence", "gitlab",
        "github", "jenkins", "grafana", "prometheus", "zabbix", "active directory", "cisco", "fortinet", "checkpoint", "kaspersky",
        "splunk", "siem", "linux", "windows server", "astra linux", "red os", "airflow", "spark", "hadoop", "tableau", "power bi"]


def _techs(text):
    low = " " + re.sub(r"<[^>]+>", " ", text).lower() + " "
    return [t.strip() for t in TECH if re.search(r"(?<![\w])" + re.escape(t.strip()) + r"(?![\w])", low)]


def job_intel(p):
    q = _q(p)
    job = p.get("_job") or T.Job()
    vac, src = [], []
    m = re.match(r"(greenhouse|lever):([\w-]+)$", q, re.I)
    slugs = [(m.group(1).lower(), m.group(2))] if m else []
    if not m:
        base = _dom(q).split(".")[0] if "." in q and " " not in q else re.sub(r"[^a-z0-9]", "", q.lower())
        slugs = [("greenhouse", base), ("lever", base)]
        job.note("hh.ru")
        try:
            hh = {"HH-User-Agent": "Provenio/3.9 (osint research)"}
            emp = T._get_json("https://api.hh.ru/employers?per_page=5&text=" + urllib.parse.quote(q), headers=hh)
            items = emp.get("items") or []
            if items:
                e = items[0]
                src.append(f"hh.ru: {e.get('name')} ({e.get('open_vacancies')} открытых вакансий)")
                lst = T._get_json(f"https://api.hh.ru/vacancies?per_page=50&employer_id={e['id']}", headers=hh).get("items", [])
                for v in lst[:30]:
                    try:
                        full = T._get_json(f"https://api.hh.ru/vacancies/{v['id']}", headers=hh)
                    except Exception:   # noqa: BLE001
                        full = v
                    vac.append({"Вакансия": v.get("name"), "Город": (v.get("area") or {}).get("name"),
                                "Отдел": (v.get("department") or {}).get("name", ""), "Опубликована": (v.get("published_at") or "")[:10],
                                "Навыки": [s["name"] for s in full.get("key_skills", [])],
                                "Технологии": _techs((full.get("description") or "") + " " + " ".join(s["name"] for s in full.get("key_skills", []))),
                                "Ссылка": v.get("alternate_url")})
        except Exception as e:   # noqa: BLE001
            src.append(f"hh.ru не ответил: {str(e)[:80]}")
    for kind, slug in slugs:
        job.note(f"{kind}: {slug}")
        try:
            if kind == "greenhouse":
                import html as H
                body = T._get(f"https://boards-api.greenhouse.io/v1/boards/{slug}/jobs?content=true", max_bytes=40_000_000, timeout=40)[3]
                j = json.loads(body.decode("utf-8", "replace"))
                for v in j.get("jobs", [])[:150]:
                    vac.append({"Вакансия": v.get("title"), "Город": (v.get("location") or {}).get("name"),
                                "Отдел": ", ".join(d.get("name", "") for d in v.get("departments", [])),
                                "Опубликована": (v.get("updated_at") or "")[:10],
                                "Технологии": _techs(H.unescape(v.get("content") or "")), "Ссылка": v.get("absolute_url")})
                src.append(f"Greenhouse: {slug} ({len(j.get('jobs', []))})")
            else:
                j = T._get_json(f"https://api.lever.co/v0/postings/{slug}?mode=json")
                for v in j[:60]:
                    cat = v.get("categories") or {}
                    vac.append({"Вакансия": v.get("text"), "Город": cat.get("location"), "Отдел": cat.get("team") or cat.get("department"),
                                "Опубликована": time.strftime("%Y-%m-%d", time.gmtime((v.get("createdAt") or 0) / 1000)),
                                "Технологии": _techs((v.get("descriptionPlain") or "") + " ".join(x.get("content", "") for x in v.get("lists", []))),
                                "Ссылка": v.get("hostedUrl")})
                src.append(f"Lever: {slug} ({len(j)})")
        except Exception as e:   # noqa: BLE001
            if m:
                src.append(f"{kind}: {str(e)[:80]}")
    if not vac:
        return {"Запрос": q, "Источники": src or "ничего не найдено", "Итог": "вакансий не найдено",
                "Совет": "Укажите точное название работодателя на hh.ru или «greenhouse:слаг» / «lever:слаг» из адреса страницы вакансий."}
    tech = collections.Counter(t for v in vac for t in v.get("Технологии", []))
    city = collections.Counter(v.get("Город") or "—" for v in vac)
    dep = collections.Counter(v.get("Отдел") or "—" for v in vac)
    return {"Запрос": q, "Источники": src, "Вакансий": len(vac),
            "Стек (по упоминаниям)": [{"Технология": k, "Вакансий": n} for k, n in tech.most_common(30)],
            "Города": dict(city.most_common(15)), "Отделы": dict(dep.most_common(15)), "Вакансии": vac,
            "Как читать": "Стек в вакансиях — то, на чём компания работает сейчас; найм в новом городе или отделе — признак расширения."}


# ======================================================================= 51. реестры СНГ
def egrul(query, job=None):
    raw = _post("https://egrul.nalog.ru/", {"vyp3CaptchaToken": "", "page": "", "query": query, "region": "", "PreventChromeAutocomplete": ""})
    j = json.loads(raw.decode("utf-8", "replace"))
    if j.get("captchaRequired"):
        raise ValueError("ФНС просит пройти капчу: откройте egrul.nalog.ru в браузере. Provenio капчи не обходит.")
    t = j.get("t")
    if not t:
        raise ValueError("ФНС не вернула результат: " + str(j)[:150])
    for _ in range(8):
        r = T._get_json(f"https://egrul.nalog.ru/search-result/{t}?r={int(time.time() * 1000)}")
        if r.get("status") == "wait":
            time.sleep(1)
            continue
        return [{"Название": x.get("n") or x.get("c"), "Кратко": x.get("c", ""), "ИНН": x.get("i", ""), "ОГРН": x.get("o", ""),
                 "КПП": x.get("p", ""), "Регистрация": x.get("r", ""), "Прекращена": x.get("e", ""),
                 "Руководитель": x.get("g", ""), "Адрес": x.get("a", ""), "Вид": {"ul": "юрлицо", "fl": "ИП"}.get(x.get("k"), x.get("k", ""))}
                for x in r.get("rows", [])]
    raise ValueError("ФНС долго не отвечает — попробуйте позже")


def cis_registry(p):
    q = _q(p)
    m = re.match(r"(?i)(ru|kz|by)\s*:\s*(.+)$", q)
    country, val = (m.group(1).lower(), m.group(2).strip()) if m else (None, q)
    digits = re.sub(r"\D", "", val)
    if not country:
        country = "by" if len(digits) == 9 else "ru"
    if country == "kz":
        if len(digits) != 12:
            raise ValueError("БИН/ИИН Казахстана — 12 цифр")
        try:
            j = T._get_json(f"https://old.stat.gov.kz/api/juridical/counter/api/?bin={digits}&lang=ru", timeout=15)
        except Exception as e:   # noqa: BLE001
            return {"Страна": "Казахстан", "БИН": digits, "Итог": f"stat.gov.kz не отвечает на запросы отсюда ({str(e)[:50]})",
                    "Открыть": {"Поиск по БИН (stat.gov.kz)": "https://stat.gov.kz/ru/juridical/by/bin/",
                                "Портал eGov (сведения о юрлице)": "https://egov.kz/cms/ru/services/business_registration/pass_bz_reg_info"}}
        o = j.get("obj") or {}
        if not j.get("success") or not o:
            return {"БИН": digits, "Итог": "в регистре stat.gov.kz не найден"}
        return {"Страна": "Казахстан", "БИН": o.get("bin"), "Название": o.get("name"), "Регистрация": o.get("registerDate"),
                "Руководитель": o.get("fio"), "Вид деятельности": f"{o.get('okedCode', '')} {o.get('okedName', '')}".strip(),
                "Размер": o.get("krpName"), "Адрес": o.get("katoAddress"), "Источник": "stat.gov.kz"}
    if country == "by":
        if len(digits) != 9:
            raise ValueError("УНП Беларуси — 9 цифр")
        base = "https://egr.gov.by/api/v2/egr"
        out = {"Страна": "Беларусь", "УНП": digits, "Источник": "egr.gov.by"}
        for name, path in (("Основное", "getBaseInfoByRegNum"), ("Названия", "getJurNamesByRegNum"), ("Адрес", "getAddressByRegNum"),
                           ("Деятельность", "getVEDByRegNum")):
            try:
                st, _, _, body = T._get(f"{base}/{path}/{digits}", timeout=12, retries=0)
                out[name] = json.loads(body.decode("utf-8", "replace"))
            except Exception as e:   # noqa: BLE001
                out["Итог"] = f"ЕГР Беларуси не отвечает на запросы отсюда ({str(e)[:50]})"
                out["Открыть"] = {"ЕГР (egr.gov.by)": "https://egr.gov.by/egrn/index.jsp?content=Find"}
                break
        return out
    rows = egrul(val)
    return {"Страна": "Россия", "Запрос": val, "Найдено": len(rows), "Записи": rows or "ничего не найдено",
            "Источник": "egrul.nalog.ru (ФНС России)", "Выписка": "PDF-выписку с подписью ФНС скачайте на egrul.nalog.ru по ИНН"}


# ======================================================================= 47. сеть однодневок
def _director(g):
    g = re.sub(r"(?i)^.*?:\s*", "", g or "").strip()
    return g if len(g.split()) >= 2 else ""


def shell_network(p):
    q = _q(p)
    job = p.get("_job") or T.Job()
    job.note("компания в ЕГРЮЛ")
    base = egrul(q)
    if not base:
        return {"Запрос": q, "Итог": "в ЕГРЮЛ не найдено"}
    comp = base[0]
    boss = _director(comp["Руководитель"])
    out = {"Компания": comp}
    flags = []
    if not boss:
        return {**out, "Итог": "в выдаче нет руководителя — сравнить не с чем"}
    job.note(f"другие компании: {boss}")
    time.sleep(1.5)
    others = [r for r in egrul(boss) if r["ИНН"] != comp["ИНН"] and boss.lower() in (r["Руководитель"] or "").lower()]
    live = [r for r in others if not r["Прекращена"]]
    if len(others) >= 5:
        flags.append(f"руководитель числится в {len(others) + 1} компаниях — возможен «массовый» руководитель")
    if comp.get("Прекращена"):
        flags.append("компания прекращена")
    try:
        reg = time.strptime(comp["Регистрация"], "%d.%m.%Y")
        if time.time() - time.mktime(reg) < 365 * 86400:
            flags.append("зарегистрирована меньше года назад")
    except (ValueError, TypeError):
        pass
    addr = collections.Counter(re.sub(r"(?i)\b(офис|оф|кв|пом|помещ|ком)\.?\s*\S+", "", r["Адрес"] or "").strip() for r in [comp] + others)
    same_addr = [a for a, n in addr.items() if n >= 2 and a]
    if same_addr:
        flags.append("несколько компаний руководителя по одному адресу: " + "; ".join(same_addr[:3]))
    short = [r for r in others if r["Прекращена"] and r["Регистрация"]]
    if len(short) >= 3:
        flags.append(f"{len(short)} компаний руководителя уже закрыты")
    return {**out, "Руководитель": boss, "Его другие компании": others[:60] or "нет", "Действующих": len(live),
            "Признаки": flags or "признаков однодневки не найдено",
            "Важно": "ЕГРЮЛ ищет по ФИО: среди «других компаний» могут быть полные тёзки. Сверяйте ИНН руководителя в выписках."}


# ======================================================================= 52. госзакупки
def gov_tenders(p):
    q = _q(p)
    inn = re.sub(r"\D", "", q)
    if len(inn) not in (10, 12):
        raise ValueError("Нужен ИНН организации (10 цифр) или ИП (12 цифр)")
    out = {"ИНН": inn}
    for role, key in (("Как поставщик", "supplierinn"), ("Как заказчик", "customerinn")):
        try:
            j = T._get_json(f"https://openapi.clearspending.ru/restapi/v3/contracts/search/?{key}={inn}&perpage=50&sort=-signDate", timeout=40)
            data = (j.get("contracts") or {}).get("data", [])
            out[role] = {"Контрактов": (j.get("contracts") or {}).get("total", len(data)),
                         "Сумма (по последним)": round(sum(float(c.get("price") or 0) for c in data)),
                         "Последние": [{"Номер": c.get("regNum"), "Дата": (c.get("signDate") or "")[:10], "Цена": c.get("price"),
                                        "Заказчик": (c.get("customer") or {}).get("fullName"),
                                        "Поставщик": ", ".join(s.get("organizationName", "") for s in c.get("suppliers", [])),
                                        "Что": "; ".join(x.get("name", "") for x in c.get("products", []))[:200]} for c in data[:25]]}
        except Exception as e:   # noqa: BLE001
            out[role] = f"ClearSpending не ответил: {str(e)[:80]}"
    out["Проверить на площадках"] = {
        "ЕИС (zakupki.gov.ru)": f"https://zakupki.gov.ru/epz/contract/search/results.html?searchString={inn}",
        "Реестр недобросовестных поставщиков": f"https://zakupki.gov.ru/epz/dishonestsupplier/search/results.html?searchString={inn}",
        "Казахстан (goszakup.gov.kz)": "https://goszakup.gov.kz/ru/registry/rqc",
        "Украина (Prozorro)": f"https://prozorro.gov.ua/search/tender?text={inn}",
        "Беларусь (goszakupki.by)": "https://goszakupki.by/"}
    out["Как читать"] = "Связка «заказчик — поставщик» с повторяющимися победами и ценой у максимума — повод проверить аффилированность."
    return out


# ======================================================================= 53. суды и банкротства
def courts(p):
    q = _q(p)
    enc = urllib.parse.quote(q)
    out = {"Запрос": q}
    try:
        import provenio_corp as CO
        uk = CO.company_uk({"q": q}) if T.key("companies_house") else None
        if isinstance(uk, dict):
            out["Companies House (Великобритания)"] = {k: v for k, v in uk.items() if k in ("Найдено", "Компании", "Итог", "Ошибка")} or uk
    except Exception as e:   # noqa: BLE001
        out["Companies House (Великобритания)"] = f"недоступно: {str(e)[:60]}"
    out["Мир — открыть"] = {"CourtListener (суды США)": f"https://www.courtlistener.com/?q=%22{enc}%22",
                            "UK Gazette: банкротства и ликвидации": f"https://www.thegazette.co.uk/all-notices/notice?text={enc}",
                            "OpenSanctions (санкции и PEP)": f"https://www.opensanctions.org/search/?q={enc}",
                            "ICIJ Offshore Leaks": f"https://offshoreleaks.icij.org/search?q={enc}"}
    out["Россия и СНГ — открыть"] = {
        "Арбитражные суды (kad.arbitr.ru)": "https://kad.arbitr.ru/",
        "Суды общей юрисдикции (ГАС «Правосудие»)": f"https://bsr.sudrf.ru/bigs/portal.html#%7B%22query%22:%22{enc}%22%7D",
        "Банкротства (ЕФРСБ)": f"https://bankrot.fedresurs.ru/bankrupts?searchString={enc}",
        "Федресурс: сообщения": f"https://fedresurs.ru/search/entity?code={enc}",
        "Исполнительные производства (ФССП)": "https://fssp.gov.ru/iss/ip",
        "Казахстан: суды": "https://office.sud.kz/",
        "Беларусь: банкротства": "https://bankrot.gov.by/",
        "Украина: реестр судебных решений": "https://reyestr.court.gov.ua/"}
    out["Почему ссылками"] = "Эти системы защищены от автоматических запросов; Provenio их не обходит. Поиск откроется в вашем браузере."
    return out


# ======================================================================= 55. товарные знаки
def trademarks(p):
    q = _q(p)
    enc = urllib.parse.quote(q)
    return {"Запрос": q, "Реестры": {
        "WIPO Global Brand Database (весь мир)": f"https://branddb.wipo.int/en/quicksearch?by=brandName&v={enc}",
        "WIPO Madrid Monitor": "https://www3.wipo.int/madrid/monitor/en/",
        "EUIPO / TMview (ЕС и 70+ ведомств)": f"https://www.tmdn.org/tmview/#/tmview/results?page=1&pageSize=30&criteria=C&basicSearch={enc}",
        "USPTO (США)": f"https://tmsearch.uspto.gov/search/search-results?query={enc}",
        "Роспатент (Россия)": "https://www1.fips.ru/registers-web/",
        "Казахстан (НИИС)": "https://gosreestr.kazpatent.kz/",
        "Беларусь (НЦИС)": "https://search.ncip.by/database/",
        "Украина (УКРНОИВИ)": "https://sis.nipo.gov.ua/uk/search/"},
        "Что искать в карточке": "Правообладатель и его адрес, представитель (патентный поверенный), дата подачи — знак часто регистрируют "
                                 "до запуска бренда, а владелец знака бывает настоящим хозяином проекта.",
        "Почему ссылками": "У реестров нет открытого API без ключа и с защитой от роботов; Provenio открывает готовый запрос."}


# ======================================================================= 57. обратный поиск владельца
def reverse_owner(p):
    q = _q(p)
    job = p.get("_job") or T.Job()
    if "@" in q:
        url = f"https://crt.sh/?q={urllib.parse.quote(q)}&output=json"
        how = "почта в сертификатах"
    else:
        url = f"https://crt.sh/?O={urllib.parse.quote(q)}&output=json"
        how = "организация (поле O) в сертификатах"
    job.note("crt.sh")
    try:
        rows = T._get_json(url, timeout=60)
    except Exception as e:   # noqa: BLE001
        raise ValueError(f"crt.sh сейчас перегружен ({str(e)[:40]}) — повторите через пару минут") from e
    doms = collections.defaultdict(lambda: {"Сертификатов": 0, "Первый": "9999", "Последний": "", "Организации": set()})
    for r in rows:
        for n in ((r.get("name_value") or "") + "\n" + (r.get("common_name") or "")).split("\n"):
            n = n.strip().lower().lstrip("*.")
            if not re.fullmatch(r"(?:[a-z0-9-]+\.)+[a-z]{2,}", n):
                continue
            base = ".".join(n.split(".")[-2:])
            d = doms[base]
            d["Сертификатов"] += 1
            nb = (r.get("not_before") or "")[:10]
            d["Первый"] = min(d["Первый"], nb)
            d["Последний"] = max(d["Последний"], nb)
            if r.get("issuer_name"):
                d["Организации"].add(re.sub(r".*O=([^,]+).*", r"\1", r["issuer_name"]))
    out = [{"Домен": k, "Сертификатов": v["Сертификатов"], "Первый": v["Первый"], "Последний": v["Последний"],
            "Кто выдавал": ", ".join(sorted(v["Организации"]))[:120]} for k, v in doms.items()]
    out.sort(key=lambda r: -r["Сертификатов"])
    return {"Запрос": q, "Искали": how, "Доменов": len(out), "Домены": out[:200] or "ничего не найдено",
            "Как читать": ("Название организации попадает в сертификаты OV/EV — их выпускают после проверки документов, поэтому совпадение "
                           "сильное. Учтите однофамильцев-компании в других странах. Исторический WHOIS без платных сервисов недоступен.")}


# ======================================================================= 59. публичные Google-документы
def gdoc(p):
    import provenio_osint as OS
    q = _q(p)
    m = re.search(r"docs\.google\.com/(document|spreadsheets|presentation|forms)/d/(?:e/)?([\w-]{20,})", q) or \
        re.search(r"drive\.google\.com/(?:file/d/|open\?id=)([\w-]{20,})", q)
    if not m:
        dom = _dom(q) if "." in q else q
        return {"Запрос": q, "Поисковые запросы": [f'site:docs.google.com "{dom}"', f'site:docs.google.com/spreadsheets "{dom}"',
                                                   f'site:drive.google.com "{dom}"', f'site:docs.google.com/forms "{dom}"'],
                "Совет": "Вставьте сюда ссылку на найденный документ — Provenio вытащит текст, метаданные и ссылки."}
    kind, did = (m.group(1), m.group(2)) if m.lastindex == 2 else ("file", m.group(1))
    out = {"Документ": q, "Тип": kind, "ID": did}
    exp = {"document": [("txt", "text/plain"), ("docx", "")], "spreadsheets": [("csv", ""), ("xlsx", "")],
           "presentation": [("txt", ""), ("pptx", "")]}.get(kind, [])
    text = ""
    for fmt, _ in exp:
        path = "presentation" if kind == "presentation" else kind
        url = f"https://docs.google.com/{path}/d/{did}/export?format={fmt}" if kind != "presentation" else \
            f"https://docs.google.com/presentation/d/{did}/export/{fmt}"
        try:
            _, hd, final, body = T._get(url, max_bytes=15_000_000, timeout=40)
        except Exception as e:   # noqa: BLE001
            out["Доступ"] = f"закрыт или документ удалён ({str(e)[:60]})"
            break
        if "accounts.google.com" in final or body[:15].lower().startswith(b"<!doctype html"):
            out["Доступ"] = "только по входу в аккаунт — документ не публичный"
            break
        out["Доступ"] = "открыт всем, у кого есть ссылка"
        if fmt in ("txt", "csv"):
            text = body.decode("utf-8", "replace")
            out["Текст (начало)"] = text[:3000]
        else:
            try:
                out["Метаданные файла"] = OS._office(body)
            except Exception:   # noqa: BLE001
                pass
    if kind in ("forms", "file"):
        try:
            final, html = _html(q)
            meta = re.search(r"(?is)<title[^>]*>(.*?)</title>", html)
            out["Заголовок"] = meta.group(1).strip() if meta else ""
            text = PF.page_text(html.encode())
            out["Текст (начало)"] = text[:3000]
            out["Доступ"] = "страница открывается"
        except Exception as e:   # noqa: BLE001
            out["Доступ"] = f"не открывается ({str(e)[:60]})"
    if text:
        out["Почты"] = sorted(set(re.findall(r"[\w.+-]+@[\w-]+\.[\w.-]+", text)))[:50] or "нет"
        out["Ссылки"] = sorted(set(re.findall(r"https?://[^\s\"'<>)]+", text)))[:60] or "нет"
        out["Телефоны"] = sorted(set(re.findall(r"\+?\d[\d\s()\-]{9,}\d", text)))[:30] or "нет"
    out["Как читать"] = ("Автор, компания и даты из метаданных экспорта показывают, кто и когда создал файл. "
                         "Владелец по ссылке не раскрывается без входа — это ограничение Google.")
    return out


TOOLS = {"org_docs": org_docs, "subdomain_gallery": subdomain_gallery, "siblings": siblings, "internal_leaks": internal_leaks,
         "job_intel": job_intel, "cis_registry": cis_registry, "shell_network": shell_network, "gov_tenders": gov_tenders,
         "courts": courts, "trademarks": trademarks, "reverse_owner": reverse_owner, "gdoc": gdoc}
T.TOOLS.update(TOOLS)
