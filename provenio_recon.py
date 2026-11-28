# -*- coding: utf-8 -*-
"""
Provenio 3.2 — проверки защищённости сайтов и дополнительная разведка по открытым источникам.

Все проверки пассивные или выполняются одним обычным запросом, как это делает браузер: страница,
её скрипты, заголовки ответа, DNS, сертификат, открытые базы. Здесь нет сканирования портов,
перебора путей и паролей, эксплойтов и нагрузки на чужие серверы. Проверяйте свои системы
или системы, на проверку которых у вас есть разрешение.
"""
import datetime
import hashlib
import html
import ipaddress
import json
import math
import re
import secrets
import socket
import ssl
import string
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser

import provenio_tools as T

EVIL_ORIGIN = "https://provenio-cors-check.example"


# =============================================================== помощники
def _url(q):
    q = q.strip()
    if not q:
        raise ValueError("Введите адрес сайта, например example.com")
    return q if re.match(r"^https?://", q, re.I) else "https://" + q


def _host(q):
    return T._host(q)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def _req(url, method="GET", headers=None, max_bytes=1_500_000, follow=True, timeout=15, data=None):
    """Запрос с полными заголовками ответа (включая повторяющиеся Set-Cookie)."""
    h = {"User-Agent": T.BROWSER_UA if hasattr(T, "BROWSER_UA") else T.UA, "Accept": "*/*"}
    h.update(headers or {})
    req = urllib.request.Request(url, headers=h, method=method, data=data)
    handlers = [] if follow else [_NoRedirect()]
    proxy = (T.SETTINGS.get("proxy") or "").strip()
    if proxy:
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    for insecure in (False, True):
        hs = handlers + ([urllib.request.HTTPSHandler(context=ssl._create_unverified_context())] if insecure else [])
        try:
            with urllib.request.build_opener(*hs).open(req, timeout=timeout) as r:
                return r.status, r.headers, r.geturl(), r.read(max_bytes)
        except urllib.error.HTTPError as e:
            return e.code, e.headers, url, e.read(max_bytes) if e.fp else b""
        except (urllib.error.URLError, ssl.SSLError) as e:
            if not insecure and T._is_cert_error(e):
                continue
            raise
    raise RuntimeError("Сайт не ответил")


def _page(q):
    url = _url(q)
    st, hd, final, body = _req(url)
    return url, st, hd, final, body.decode("utf-8", "replace")


class _Tags(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tags = []

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, {k.lower(): (v or "") for k, v in attrs}))


def _tags(text):
    p = _Tags()
    try:
        p.feed(text)
    except Exception:
        pass
    return p.tags


def _base_domain(h):
    parts = h.split(".")
    if len(parts) >= 3 and len(parts[-2]) <= 3 and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _post_json(url, obj, timeout=20):
    st, _, _, body = _req(url, "POST", {"Content-Type": "application/json", "Accept": "application/json", "User-Agent": T.UA},
                          data=json.dumps(obj).encode(), timeout=timeout)
    if st >= 400:
        raise RuntimeError(f"сервис ответил {st}")
    return json.loads(body.decode("utf-8", "replace"))


def _json(url, headers=None, timeout=20):
    st, _, _, body = _req(url, headers=dict({"Accept": "application/json", "User-Agent": T.UA}, **(headers or {})), timeout=timeout)
    if st == 404:
        return None
    if st >= 400:
        raise RuntimeError(f"сервис ответил {st}")
    return json.loads(body.decode("utf-8", "replace"))


def _doh_json(name, rtype):
    return T._get_json(f"{T._DOH}?name={urllib.parse.quote(name)}&type={rtype}",
                       headers={"Accept": "application/dns-json"}, timeout=10)


# =============================================================== ЗАЩИЩЁННОСТЬ САЙТА
def cors_check(q):
    url = _url(q)
    rows, issues = [], []
    for origin in (EVIL_ORIGIN, "null", "https://" + _host(url) + ".provenio-check.example"):
        st, hd, _, _ = _req(url, headers={"Origin": origin}, max_bytes=2048)
        acao, acac = hd.get("Access-Control-Allow-Origin"), hd.get("Access-Control-Allow-Credentials")
        rows.append({"Origin запроса": origin, "Ответ": st, "Access-Control-Allow-Origin": acao or "нет",
                     "Allow-Credentials": acac or "нет"})
        if acao and acao == origin and origin != "null":
            issues.append(f"сайт отражает чужой Origin {origin}" + (" вместе с cookies — критично" if (acac or "").lower() == "true" else ""))
        if origin == "null" and acao == "null":
            issues.append("разрешён Origin: null (его отправляют песочницы и локальные файлы)")
    if any(r["Access-Control-Allow-Origin"] == "*" for r in rows):
        issues.append("Access-Control-Allow-Origin: * — данные открыты любому сайту (без cookies это допустимо для публичного API)")
    return {"Адрес": url, "Итог": issues or ["ошибок CORS не найдено"], "Проверки": rows}


def cookie_audit(q):
    url, st, hd, final, _ = _page(q)
    out, issues = [], []
    https = final.lower().startswith("https")
    for c in hd.get_all("Set-Cookie") or []:
        name = c.split("=", 1)[0].strip()
        low = c.lower()
        flags = {"Secure": "secure" in low, "HttpOnly": "httponly" in low,
                 "SameSite": (re.search(r"samesite=(\w+)", low) or [None, "не задан"])[1]}
        bad = []
        if https and not flags["Secure"]:
            bad.append("нет Secure")
        if not flags["HttpOnly"] and re.search(r"sess|auth|token|sid|jwt|login", name, re.I):
            bad.append("сессионная cookie без HttpOnly")
        if flags["SameSite"] == "none" and not flags["Secure"]:
            bad.append("SameSite=None без Secure")
        exp = re.search(r"expires=([^;]+)", c, re.I)
        out.append({"Cookie": name, "Secure": "да" if flags["Secure"] else "нет", "HttpOnly": "да" if flags["HttpOnly"] else "нет",
                    "SameSite": flags["SameSite"], "Срок": exp.group(1).strip() if exp else "сессия", "Замечания": bad or ["нет"]})
        issues += [f"{name}: {b}" for b in bad]
    return {"Адрес": final, "Cookies": out or ["сайт не ставит cookies на этой странице"], "Итог": issues or ["замечаний нет"]}


def csp_analyze(q):
    url, st, hd, final, text = _page(q)
    csp = hd.get("Content-Security-Policy")
    meta = next((a.get("content") for t, a in _tags(text) if t == "meta" and a.get("http-equiv", "").lower() == "content-security-policy"), None)
    pol = csp or meta
    if not pol:
        return {"Адрес": final, "CSP": "нет", "Итог": ["политики нет: любой внедрённый скрипт выполнится"],
                "Report-Only": hd.get("Content-Security-Policy-Report-Only") or "нет"}
    d = {}
    for part in pol.split(";"):
        bits = part.strip().split()
        if bits:
            d[bits[0].lower()] = bits[1:]
    issues = []
    src = d.get("script-src") or d.get("default-src") or []
    if "'unsafe-inline'" in src and not any(x.startswith(("'nonce-", "'sha")) for x in src):
        issues.append("script-src разрешает 'unsafe-inline' — защита от XSS почти не работает")
    if "'unsafe-eval'" in src:
        issues.append("script-src разрешает 'unsafe-eval'")
    if any(x in ("*", "http:", "https:", "data:") for x in src):
        issues.append(f"script-src слишком широкий: {' '.join(x for x in src if x in ('*', 'http:', 'https:', 'data:'))}")
    for host in src:
        if re.search(r"(googleapis|gstatic|cdnjs|jsdelivr|unpkg|google\.com|yandex)", host):
            issues.append(f"{host} в script-src: на таких доменах есть JSONP и библиотеки для обхода CSP")
    if "object-src" not in d and "'none'" not in (d.get("default-src") or []):
        issues.append("нет object-src 'none'")
    if "base-uri" not in d:
        issues.append("нет base-uri: можно подменить базовый адрес скриптов через <base>")
    if "frame-ancestors" not in d:
        issues.append("нет frame-ancestors: защиту от кликджекинга даёт только X-Frame-Options")
    return {"Адрес": final, "Источник": "заголовок" if csp else "meta-тег", "Директивы": {k: " ".join(v) or "(пусто)" for k, v in d.items()},
            "Итог": issues or ["серьёзных слабостей не видно"]}


def hsts_check(q):
    url, st, hd, final, _ = _page(q)
    h = hd.get("Strict-Transport-Security")
    host = _host(final)
    out = {"Адрес": final, "HSTS": h or "нет"}
    issues = []
    if h:
        age = re.search(r"max-age=(\d+)", h)
        age = int(age.group(1)) if age else 0
        out["Срок, дней"] = age // 86400
        if age < 15552000:
            issues.append("max-age меньше 180 дней")
        if "includesubdomains" not in h.lower():
            issues.append("нет includeSubDomains")
    else:
        issues.append("HSTS не задан: первое подключение по http можно перехватить")
    try:
        j = _json(f"https://hstspreload.org/api/v2/status?domain={_base_domain(host)}", timeout=12)
        out["В preload-списке браузеров"] = (j or {}).get("status", "неизвестно")
    except Exception:
        out["В preload-списке браузеров"] = "не удалось проверить"
    out["Итог"] = issues or ["настроено правильно"]
    return out


def tls_versions(q):
    host = _host(q)
    port = 443
    vers = [("TLS 1.0", ssl.TLSVersion.TLSv1), ("TLS 1.1", ssl.TLSVersion.TLSv1_1), ("TLS 1.2", ssl.TLSVersion.TLSv1_2),
            ("TLS 1.3", ssl.TLSVersion.TLSv1_3)]

    def one(v):
        name, ver = v
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        try:
            ctx.minimum_version = ctx.maximum_version = ver
            if ver < ssl.TLSVersion.TLSv1_2:
                ctx.set_ciphers("ALL:@SECLEVEL=0")
        except (ValueError, ssl.SSLError):
            return name, "не проверить: отключено в этой версии OpenSSL", None
        try:
            with socket.create_connection((host, port), timeout=8) as s, ctx.wrap_socket(s, server_hostname=host) as ss:
                return name, "поддерживается", ss.cipher()[0]
        except ssl.SSLError as e:
            msg = str(e).lower()
            if "no protocols available" in msg or "unsupported protocol" in msg and "alert" not in msg:
                return name, "не проверить: отключено в этой версии OpenSSL", None
            return name, "не поддерживается", None
        except OSError as e:
            return name, f"нет соединения: {str(e)[:60]}", None
    res = [r for _, r, _ in T.pmap(one, vers, workers=4) if r]
    res.sort(key=lambda r: r[0])
    rows = [{"Версия": n, "Результат": s, "Шифр": c or "—"} for n, s, c in res]
    old = [n for n, s, _ in res if n in ("TLS 1.0", "TLS 1.1") and s == "поддерживается"]
    return {"Хост": host, "Версии": rows,
            "Итог": [f"включены устаревшие {', '.join(old)} — их пора отключить"] if old else ["устаревшие версии выключены"]}


def cert_sans(q):
    host = _host(q)
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, 443), timeout=10) as s, ctx.wrap_socket(s, server_hostname=host) as ss:
            c = ss.getpeercert()
            proto, cipher = ss.version(), ss.cipher()[0]
    except ssl.SSLCertVerificationError as e:
        return {"Хост": host, "Сертификат": f"не прошёл проверку: {e.verify_message}", "Итог": ["браузеры покажут предупреждение"]}
    sans = [v for k, v in c.get("subjectAltName", []) if k == "DNS"]
    issuer = dict(x[0] for x in c.get("issuer", []))
    subj = dict(x[0] for x in c.get("subject", []))
    na = datetime.datetime.strptime(c["notAfter"], "%b %d %H:%M:%S %Y %Z")
    left = (na - datetime.datetime.utcnow()).days
    other = sorted({s.lstrip("*.") for s in sans if _base_domain(s.lstrip("*.")) != _base_domain(host)})
    return {"Хост": host, "Кому выдан": subj.get("commonName"), "Организация": subj.get("organizationName") or "не указана (DV)",
            "Кем выдан": issuer.get("organizationName") or issuer.get("commonName"), "Действует до": na.date().isoformat(),
            "Осталось дней": left, "TLS": f"{proto} · {cipher}", "Имена в сертификате": sans,
            "Другие домены владельца": other or ["нет"],
            "Итог": ["сертификат истекает меньше чем через 14 дней"] if left < 14 else ["в порядке"]}


def http_methods(q):
    url = _url(q)
    st, hd, _, _ = _req(url, "OPTIONS", max_bytes=2048)
    allow = hd.get("Allow") or hd.get("Access-Control-Allow-Methods")
    risky = [m for m in ("PUT", "DELETE", "TRACE", "CONNECT", "PATCH", "PROPFIND", "MKCOL") if allow and m in allow.upper()]
    return {"Адрес": url, "Ответ на OPTIONS": st, "Разрешённые методы": allow or "сервер не сообщил",
            "Итог": [f"объявлены методы {', '.join(risky)} — проверьте, что они закрыты авторизацией"] if risky else ["лишних методов не объявлено"]}


WAF = [("Cloudflare", r"cf-ray|__cf_bm|cloudflare"), ("Akamai", r"akamai|x-akamai|ak_bmsc|bm_sz"),
       ("Amazon CloudFront", r"x-amz-cf-id|cloudfront"), ("AWS WAF", r"aws-waf-token|awselb"), ("Fastly", r"x-fastly|fastly"),
       ("Imperva Incapsula", r"incap_ses|visid_incap|x-iinfo|incapsula"), ("Sucuri", r"x-sucuri|sucuri"),
       ("Azure Front Door", r"x-azure-ref|x-fd-healthprobe"), ("Google Cloud", r"x-goog-|gws|google frontend"),
       ("F5 BIG-IP", r"bigipserver|f5_cspm|ts[0-9a-f]{6,}="), ("Barracuda", r"barra_counter_session|barracuda"),
       ("DDoS-Guard", r"ddos-guard|__ddg"), ("StormWall", r"stormwall|swp_token"), ("Qrator", r"qrator"),
       ("Variti", r"variti"), ("Wallarm", r"wallarm|nemesida"), ("ModSecurity", r"mod_security|modsecurity"),
       ("Vercel", r"x-vercel-id"), ("Netlify", r"x-nf-request-id"), ("Яндекс Cloud CDN", r"yandex.*cdn|x-yandex-req-id"),
       ("Ngenix", r"ngenix"), ("CDNvideo", r"cdnvideo"), ("G-Core", r"gcore|x-id-fe")]


def waf_detect(q):
    url, st, hd, final, text = _page(q)
    blob = "\n".join(f"{k}: {v}" for k, v in hd.items()).lower()
    found = [n for n, pat in WAF if re.search(pat, blob)]
    return {"Адрес": final, "Защита и CDN": found or ["по заголовкам не видно"], "Server": hd.get("Server") or "не указан",
            "Как определено": "по заголовкам и cookies обычного ответа, без тестовых атак"}


def _scripts(text, base):
    out = []
    for t, a in _tags(text):
        if t == "script" and a.get("src"):
            out.append(urllib.parse.urljoin(base, a["src"]))
    return list(dict.fromkeys(out))


RE_EP = re.compile(r"""["'`]((?:https?:)?//[^"'`\s<>]{4,200}|/(?:api|v\d+|graphql|rest|admin|internal|auth|oauth|user|users|account|private|debug|upload|ajax|ws|socket)[^"'`\s<>]{0,150})["'`]""", re.I)


def js_endpoints(q, job=None):
    url, st, hd, final, text = _page(q)
    host = _host(final)
    scripts = [s for s in _scripts(text, final)][:25]
    found = {}
    job = job or T.Job()
    job.total(len(scripts) + 1)
    sources = [(final, text)]

    def get(u):
        _, _, _, b = _req(u, max_bytes=3_000_000)
        return b.decode("utf-8", "replace")
    for u, body, err in T.pmap(get, scripts, job, workers=8):
        if body:
            sources.append((u, body))
    for src, body in sources:
        for m in RE_EP.finditer(body):
            ep = m.group(1)
            if re.search(r"\.(png|jpe?g|gif|svg|woff2?|ttf|css|ico|webp)(\?|$)", ep, re.I) or "w3.org" in ep:
                continue
            found.setdefault(ep, src.rsplit("/", 1)[-1][:60] or src)
    own = sorted(e for e in found if e.startswith("/") and not e.startswith("//") or host in e)
    ext = sorted({_host(e if e.startswith("http") else "https:" + e) for e in found if e.startswith(("http", "//")) and host not in e})
    return {"Адрес": final, "Проверено скриптов": len(sources) - 1, "Пути и API сайта": own[:150] or ["не найдено"],
            "Внешние сервисы в коде": ext[:80] or ["нет"],
            "Пояснение": "Пути из JavaScript показывают API и разделы, которых нет в меню сайта"}


def sourcemaps(q, job=None):
    url, st, hd, final, text = _page(q)
    scripts = _scripts(text, final)[:25]
    rows = []

    def one(u):
        st, hd, _, b = _req(u, max_bytes=3_000_000)
        tail = b[-600:].decode("utf-8", "replace")
        m = re.search(r"sourceMappingURL=([^\s*]+)", tail) or (re.search(r"([^\s]+\.map)", hd.get("SourceMap") or hd.get("X-SourceMap") or ""))
        if not m:
            return None
        mu = urllib.parse.urljoin(u, m.group(1))
        if mu.startswith("data:"):
            return {"Скрипт": u, "Карта": "встроена в файл (data:)", "Исходники": []}
        st2, _, _, mb = _req(mu, max_bytes=8_000_000)
        if st2 != 200:
            return {"Скрипт": u, "Карта": f"{mu} (ответ {st2})", "Исходники": []}
        try:
            srcs = json.loads(mb.decode("utf-8", "replace")).get("sources", [])
        except Exception:
            srcs = []
        return {"Скрипт": u, "Карта": mu, "Исходников": len(srcs), "Исходники": srcs[:25]}
    for u, r, err in T.pmap(one, scripts, job, workers=6):
        if r:
            rows.append(r)
    open_ = [r for r in rows if r.get("Исходников")]
    return {"Адрес": final, "Проверено скриптов": len(scripts), "Карты исходников": rows or ["не найдены"],
            "Итог": [f"доступны исходники {len(open_)} скриптов: в них видны структура проекта, комментарии, иногда ключи"] if open_ else ["исходный код не раскрыт"]}


def mixed_content(q):
    url, st, hd, final, text = _page(q)
    if not final.lower().startswith("https"):
        return {"Адрес": final, "Итог": ["страница открыта по http: весь контент передаётся без шифрования"]}
    rows = []
    for t, a in _tags(text):
        for attr in ("src", "href", "action", "data"):
            v = a.get(attr, "")
            if v.lower().startswith("http://") and not (t == "a" and attr == "href"):
                rows.append({"Тег": t, "Адрес": v, "Опасность": "высокая" if t in ("script", "iframe", "form", "link") else "низкая"})
    return {"Адрес": final, "Ресурсы по http": rows[:80] or ["нет"],
            "Итог": ["скрипты или формы по http: их можно подменить в сети"] if any(r["Опасность"] == "высокая" for r in rows) else
            ["смешанного контента нет"] if not rows else ["есть картинки или медиа по http"]}


def sri_check(q):
    url, st, hd, final, text = _page(q)
    host = _base_domain(_host(final))
    rows = []
    for t, a in _tags(text):
        u = a.get("src") if t == "script" else a.get("href") if t == "link" and "stylesheet" in a.get("rel", "") else None
        if not u:
            continue
        full = urllib.parse.urljoin(final, u)
        h = _host(full)
        if _base_domain(h) == host:
            continue
        rows.append({"Ресурс": full, "Integrity": "есть" if a.get("integrity") else "нет"})
    bad = [r for r in rows if r["Integrity"] == "нет"]
    return {"Адрес": final, "Внешние скрипты и стили": rows or ["нет"],
            "Итог": [f"{len(bad)} внешних файлов без integrity: взлом CDN = выполнение кода на сайте"] if bad else ["все внешние файлы защищены или их нет"]}


TRACKERS = [("Google Analytics / Tag Manager", r"google-analytics|googletagmanager|gtag"), ("Яндекс Метрика", r"mc\.yandex|metrika"),
            ("Meta Pixel", r"connect\.facebook|fbevents"), ("VK пиксель", r"vk\.com/rtrg|top-fwz1\.mail\.ru|vk\.com/js/api"),
            ("Top.Mail.Ru", r"top-fwz1\.mail\.ru|top\.mail\.ru"), ("Hotjar", r"hotjar"), ("Microsoft Clarity", r"clarity\.ms"),
            ("TikTok Pixel", r"analytics\.tiktok"), ("LinkedIn Insight", r"snap\.licdn"), ("Twitter Pixel", r"static\.ads-twitter"),
            ("Яндекс Директ / РСЯ", r"an\.yandex|yandex\.ru/ads"), ("Google Ads", r"googleadservices|doubleclick|googlesyndication"),
            ("Criteo", r"criteo"), ("Mixpanel", r"mixpanel"), ("Segment", r"segment\.(com|io)"), ("Amplitude", r"amplitude"),
            ("Intercom", r"intercom"), ("JivoSite", r"jivosite|jivo"), ("Carrot quest", r"carrotquest"), ("Roistat", r"roistat"),
            ("Calltouch", r"calltouch"), ("Comagic / UIS", r"comagic|uiscom"), ("Bitrix24 виджет", r"bitrix24|b24")]


def third_party(q):
    url, st, hd, final, text = _page(q)
    base = _base_domain(_host(final))
    doms = {}
    for t, a in _tags(text):
        for attr in ("src", "href", "data-src", "action"):
            v = a.get(attr, "")
            if v.startswith(("http", "//")):
                h = _host(v if v.startswith("http") else "https:" + v)
                if h and _base_domain(h) != base and not (t == "a" and attr == "href"):
                    doms.setdefault(h, set()).add(t)
    inline = " ".join(m for m in re.findall(r"<script[^>]*>([\s\S]{0,4000}?)</script>", text, re.I))
    trackers = sorted({n for n, pat in TRACKERS if re.search(pat, text, re.I) or re.search(pat, inline, re.I)})
    ids = sorted(set(re.findall(r"\b(UA-\d{4,10}-\d{1,4}|G-[A-Z0-9]{8,12}|GTM-[A-Z0-9]{5,9})\b", text)))
    ym = sorted(set(re.findall(r"ym\((\d{5,10})", text)))
    return {"Адрес": final, "Трекеры и аналитика": trackers or ["не найдены"], "ID Google": ids or ["нет"], "ID Метрики": ym or ["нет"],
            "Сторонние домены": [f"{h}  ({', '.join(sorted(t))})" for h, t in sorted(doms.items())][:100] or ["нет"],
            "Пояснение": "ID счётчиков связывают сайты одного владельца: проверьте их инструментом «Связанные сайты по ID счётчиков»"}


def forms_audit(q):
    url, st, hd, final, text = _page(q)
    forms, cur = [], None
    for t, a in _tags(text):
        if t == "form":
            cur = {"Действие": urllib.parse.urljoin(final, a.get("action") or final), "Метод": (a.get("method") or "get").upper(),
                   "Поля": [], "Пароль": False, "CSRF-токен": False}
            forms.append(cur)
        elif t in ("input", "textarea", "select") and cur is not None:
            n = a.get("name") or a.get("id") or ""
            cur["Поля"].append(f"{n} ({a.get('type', t)})")
            if a.get("type", "").lower() == "password":
                cur["Пароль"] = True
            if re.search(r"csrf|xsrf|token|authenticity|__requestverification|nonce", n, re.I) and a.get("type", "").lower() == "hidden":
                cur["CSRF-токен"] = True
    issues = []
    for f in forms:
        if f["Пароль"] and not f["Действие"].lower().startswith("https"):
            issues.append(f"пароль отправляется без шифрования: {f['Действие']}")
        if f["Пароль"] and f["Метод"] == "GET":
            issues.append("пароль уходит методом GET — попадёт в журналы и историю")
        if f["Метод"] == "POST" and not f["CSRF-токен"]:
            issues.append(f"POST-форма без видимого CSRF-токена: {f['Действие']}")
        if _base_domain(_host(f["Действие"])) != _base_domain(_host(final)):
            issues.append(f"форма отправляет данные на другой домен: {_host(f['Действие'])}")
        f["Пароль"] = "да" if f["Пароль"] else "нет"
        f["CSRF-токен"] = "есть" if f["CSRF-токен"] else "нет"
    return {"Адрес": final, "Форм": len(forms), "Формы": forms or ["форм нет"], "Итог": issues or ["замечаний нет"]}


INTERESTING = {"redirect", "redirect_uri", "redirect_url", "return", "returnurl", "return_to", "next", "url", "goto", "target",
               "dest", "destination", "continue", "callback", "file", "path", "page", "template", "include", "dir", "folder",
               "cmd", "exec", "command", "query", "q", "search", "id", "user", "uid", "debug", "test", "admin", "token",
               "key", "api_key", "apikey", "password", "pass", "email", "lang", "view", "load", "doc", "document"}


def wayback_params(q):
    host = _host(q)
    try:
        _, _, _, data = T._get(f"https://web.archive.org/cdx/search/cdx?url={urllib.parse.quote(host)}/*&output=json&fl=original"
                               "&collapse=urlkey&limit=8000&filter=original:.*%3F.*", timeout=40, max_bytes=20_000_000, retries=0)
        rows = json.loads(data.decode("utf-8", "replace") or "[]")[1:]
    except Exception as e:
        raise RuntimeError(f"веб-архив не ответил: {str(e)[:80]}")
    params, examples = {}, {}
    for (u,) in rows:
        for k, v in urllib.parse.parse_qsl(urllib.parse.urlparse(u).query, keep_blank_values=True):
            k = k.lower()[:40]
            params[k] = params.get(k, 0) + 1
            examples.setdefault(k, u[:200])
    hot = sorted((k for k in params if k in INTERESTING), key=lambda k: -params[k])
    return {"Домен": host, "Адресов с параметрами": len(rows), "Уникальных параметров": len(params),
            "Интересные параметры": [{"Параметр": k, "Встречается": params[k], "Пример": examples[k]} for k in hot[:40]] or ["нет"],
            "Все параметры": [f"{k} ({n})" for k, n in sorted(params.items(), key=lambda x: -x[1])[:200]],
            "Пояснение": "Параметры вроде redirect, url, file, cmd — первые кандидаты на ручную проверку (открытые редиректы, LFI, SSRF)"}


PROD = [(r"nginx/([\d.]+)", "nginx"), (r"apache/([\d.]+)", "apache http server"), (r"microsoft-iis/([\d.]+)", "microsoft iis"),
        (r"openresty/([\d.]+)", "openresty"), (r"litespeed/([\d.]+)", "litespeed"), (r"php/([\d.]+)", "php"),
        (r"openssl/([\d.]+\w?)", "openssl"), (r"tomcat/([\d.]+)", "apache tomcat"), (r"jetty\(([\d.]+)", "jetty"),
        (r"express", None), (r"wordpress ([\d.]+)", "wordpress"), (r"drupal ([\d.]+)", "drupal"), (r"joomla!? ([\d.]+)", "joomla"),
        (r"1c-bitrix|bitrix", None), (r"asp\.net ([\d.]+)", "asp.net")]


def tech_cve(q):
    url, st, hd, final, text = _page(q)
    blob = " ".join(filter(None, [hd.get("Server"), hd.get("X-Powered-By"), hd.get("X-AspNet-Version") and "asp.net " + hd.get("X-AspNet-Version")]))
    gen = next((a.get("content") for t, a in _tags(text) if t == "meta" and a.get("name", "").lower() == "generator"), "")
    blob = (blob + " " + (gen or "")).lower()
    found = []
    for pat, prod in PROD:
        m = re.search(pat, blob)
        if m and prod and m.groups():
            found.append((prod, m.group(1)))
    found = list(dict.fromkeys(found))[:4]
    rows = []
    for prod, ver in found:
        try:
            j = T._get_json("https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=40&keywordSearch="
                            + urllib.parse.quote(f"{prod} {ver}"), timeout=30)
            vul = []
            for v in j.get("vulnerabilities", []):
                c = v["cve"]
                m = c.get("metrics", {})
                sc = next((x["cvssData"]["baseScore"] for k in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2") for x in m.get(k, [])), None)
                vul.append((sc or 0, c["id"]))
            vul.sort(reverse=True)
            rows.append({"Продукт": prod, "Версия": ver, "CVE с этой версией в описании": j.get("totalResults", 0),
                         "Самые опасные": [f"{i} (CVSS {s})" for s, i in vul[:6]] or ["нет"]})
        except Exception as e:
            rows.append({"Продукт": prod, "Версия": ver, "Ошибка NVD": str(e)[:80]})
    return {"Адрес": final, "Раскрытые версии": [f"{p} {v}" for p, v in found] or ["сервер не раскрывает версии — это хорошо"],
            "Server": hd.get("Server") or "—", "X-Powered-By": hd.get("X-Powered-By") or "—", "Generator": gen or "—",
            "Уязвимости": rows or ["нечего проверять"],
            "Важно": "Поиск по описанию CVE даёт кандидатов: точное совпадение версии проверьте в карточке CVE"}


ECOS = {"npm": "npm", "pypi": "PyPI", "pip": "PyPI", "python": "PyPI", "maven": "Maven", "go": "Go", "nuget": "NuGet",
        "rubygems": "RubyGems", "gem": "RubyGems", "packagist": "Packagist", "composer": "Packagist", "crates": "crates.io",
        "cargo": "crates.io", "hex": "Hex", "pub": "Pub"}


def osv_check(q):
    p = q.split()
    if len(p) < 2 or p[0].lower() not in ECOS:
        raise ValueError("Формат: «экосистема пакет версия», например «npm lodash 4.17.15» или «pypi django 3.2.0»")
    eco, name, ver = ECOS[p[0].lower()], p[1], (p[2] if len(p) > 2 else None)
    body = {"package": {"name": name, "ecosystem": eco}}
    if ver:
        body["version"] = ver
    j = _post_json("https://api.osv.dev/v1/query", body)
    rows = []
    for v in j.get("vulns", [])[:60]:
        sev = (v.get("database_specific") or {}).get("severity") or "—"
        fixed = sorted({e.get("fixed") for a in v.get("affected", []) for r in a.get("ranges", []) for e in r.get("events", []) if e.get("fixed")})
        rows.append({"ID": v.get("id"), "Также": ", ".join(v.get("aliases", [])[:3]) or "—", "Опасность": sev,
                     "Суть": (v.get("summary") or v.get("details", ""))[:160], "Исправлено в": ", ".join(fixed[:4]) or "—"})
    return {"Пакет": f"{eco} {name} {ver or '(все версии)'}", "Уязвимостей": len(j.get("vulns", [])), "Список": rows or ["известных уязвимостей нет"],
            "Источник": "OSV.dev — база уязвимостей открытого ПО (Google)"}


def cve_poc(q):
    m = re.search(r"CVE-(\d{4})-(\d{4,7})", q.upper())
    if not m:
        raise ValueError("Введите номер CVE, например CVE-2021-44228")
    cve = m.group(0)
    st, _, _, b = _req(f"https://raw.githubusercontent.com/trickest/cve/main/{m.group(1)}/{cve}.md", max_bytes=2_000_000)
    if st == 404:
        return {"CVE": cve, "Публичные PoC": ["в базе trickest/cve нет записей"]}
    text = b.decode("utf-8", "replace")
    desc = re.search(r"### Description\s+([\s\S]+?)\n###", text)
    links = list(dict.fromkeys(re.findall(r"https?://github\.com/[\w.\-]+/[\w.\-]+", text)))
    refs = list(dict.fromkeys(u for u in re.findall(r"https?://[^\s)>\]]+", text) if "github.com" not in u))
    return {"CVE": cve, "Описание": desc.group(1).strip()[:600] if desc else "—", "Репозиториев с PoC": len(links),
            "PoC на GitHub": links[:40] or ["нет"], "Другие ссылки": refs[:20] or ["нет"],
            "Важно": "Код PoC из интернета запускайте только в изолированной среде: среди них бывают вредоносные"}


def spf_tree(q):
    dom = _host(q)
    lookups = [0]
    tree, issues = [], []

    def walk(d, depth):
        rec = next((t for t in [x.replace('" "', "").strip('"') for x in T._doh(d, "TXT")] if t.lower().startswith("v=spf1")), None)
        tree.append(("  " * depth) + f"{d}: {rec or 'нет SPF'}")
        if not rec or depth > 6:
            return
        for term in rec.split()[1:]:
            t = term.lower().lstrip("+-~?")
            if t.startswith(("include:", "redirect=")):
                lookups[0] += 1
                walk(term.split(":", 1)[1] if ":" in term else term.split("=", 1)[1], depth + 1)
            elif t.startswith(("a", "mx", "ptr", "exists:")) and not t.startswith("all"):
                lookups[0] += 1
            if t == "ptr":
                issues.append(f"{d}: механизм ptr устарел и медленный")
        allm = re.search(r"([+\-~?]?)all\b", rec)
        if depth == 0:
            q_ = allm.group(1) if allm else None
            if not allm:
                issues.append("нет «all» в конце: политика не определена")
            elif q_ in ("", "+"):
                issues.append("+all: письма от имени домена может отправить кто угодно")
            elif q_ == "?":
                issues.append("?all: нейтральная политика ничего не защищает")
    walk(dom, 0)
    if lookups[0] > 10:
        issues.append(f"{lookups[0]} DNS-запросов при проверке — больше лимита 10, получатели посчитают SPF ошибкой")
    return {"Домен": dom, "DNS-запросов при проверке": lookups[0], "Дерево SPF": tree, "Итог": issues or ["SPF настроен корректно"]}


def dnssec_check(q):
    dom = _host(q)
    a = _doh_json(dom, "A")
    ds = _doh_json(dom, "DS")
    key = _doh_json(dom, "DNSKEY")
    has_ds = any(x.get("type") == 43 for x in ds.get("Answer", []))
    has_key = any(x.get("type") == 48 for x in key.get("Answer", []))
    ad = bool(a.get("AD"))
    verdict = "подписан и проверен" if ad else "ключи есть, но цепочка не проверяется" if has_key else "не подписан"
    return {"Домен": dom, "DNSSEC": verdict, "DS у родительской зоны": "есть" if has_ds else "нет",
            "DNSKEY": "есть" if has_key else "нет", "Проверка резолвером (AD)": "да" if ad else "нет",
            "Пояснение": "Без DNSSEC ответы DNS можно подделать на пути к пользователю"}


TAKEOVER = [("GitHub Pages", r"github\.io", r"There isn't a GitHub Pages site here"),
            ("Heroku", r"herokuapp\.com|herokudns\.com", r"No such app|herokucdn\.com/error-pages/no-such-app"),
            ("Amazon S3", r"s3[.\-][\w.\-]*amazonaws\.com", r"NoSuchBucket|The specified bucket does not exist"),
            ("Azure", r"azurewebsites\.net|cloudapp\.net|trafficmanager\.net|blob\.core\.windows\.net|azureedge\.net", r"404 Web Site not found|The resource you are looking for has been removed"),
            ("Shopify", r"myshopify\.com", r"Sorry, this shop is currently unavailable"),
            ("Fastly", r"fastly\.net", r"Fastly error: unknown domain"), ("Pantheon", r"pantheonsite\.io", r"404 error unknown site"),
            ("Tumblr", r"domains\.tumblr\.com", r"There's nothing here|Whatever you were looking for doesn't currently exist"),
            ("Surge", r"surge\.sh", r"project not found"), ("Bitbucket", r"bitbucket\.io", r"Repository not found"),
            ("Netlify", r"netlify\.(app|com)", r"Not Found - Request ID"), ("Zendesk", r"zendesk\.com", r"Help Center Closed"),
            ("Ghost", r"ghost\.io", r"Domain error|The thing you were looking for is no longer here"),
            ("ReadMe", r"readme\.io", r"Project doesnt exist"), ("Webflow", r"proxy\.webflow\.com|proxy-ssl\.webflow\.com", r"The page you are looking for doesn't exist or has been moved"),
            ("Strikingly", r"strikinglydns\.com", r"page not found"), ("Unbounce", r"unbouncepages\.com", r"The requested URL was not found on this server"),
            ("Help Scout", r"helpscoutdocs\.com", r"No settings were found for this company"), ("Cargo", r"cargocollective\.com", r"404 Not Found"),
            ("Vercel", r"vercel\.app|now\.sh", r"DEPLOYMENT_NOT_FOUND|The deployment could not be found")]


def takeover(q, job=None):
    dom = _host(q)
    try:
        j = T._get_json(f"https://crt.sh/?q=%25.{urllib.parse.quote(dom)}&output=json", timeout=40)
        subs = sorted({n.strip().lower().lstrip("*.") for r in j for n in r.get("name_value", "").split("\n")
                       if n.strip().endswith(dom)})
    except Exception as e:
        raise RuntimeError(f"crt.sh не ответил, повторите позже ({str(e)[:60]})")
    subs = subs[:120]
    job = job or T.Job()
    job.total(len(subs))

    def one(s):
        cn = [x.rstrip(".") for x in T._doh(s, "CNAME")]
        if not cn:
            return None
        target = cn[-1]
        svc = next(((n, fp) for n, pat, fp in TAKEOVER if re.search(pat, target)), None)
        if not svc:
            return {"Поддомен": s, "CNAME": target, "Сервис": "—", "Статус": "обычный CNAME"}
        a = T._doh(target, "A") + T._doh(target, "AAAA")
        if not a:
            return {"Поддомен": s, "CNAME": target, "Сервис": svc[0], "Статус": "ВНИМАНИЕ: цель CNAME не существует (NXDOMAIN) — возможен захват"}
        try:
            _, _, _, b = _req("https://" + s, max_bytes=60000, timeout=10)
            body = b.decode("utf-8", "replace")
        except Exception:
            body = ""
        hit = re.search(svc[1], body, re.I)
        return {"Поддомен": s, "CNAME": target, "Сервис": svc[0],
                "Статус": "ВНИМАНИЕ: страница сервиса «ресурс не найден» — проверьте, можно ли его занять" if hit else "ресурс существует"}
    rows = [r for _, r, _ in T.pmap(one, subs, job, workers=12) if r]
    risky = [r for r in rows if r["Статус"].startswith("ВНИМАНИЕ")]
    return {"Домен": dom, "Поддоменов из CT-логов": len(subs), "С CNAME": len(rows), "Кандидаты на захват": risky or ["не найдены"],
            "Все CNAME": rows[:120] or ["нет"],
            "Пояснение": "Захват поддомена: поддомен указывает на удалённый ресурс облака, и злоумышленник может создать его заново"}


def subdomains_multi(q, job=None):
    dom = _host(q)
    found, src = {}, {}

    def add(name, h):
        h = h.strip().lower().lstrip("*.").rstrip(".")
        if h.endswith("." + dom) or h == dom:
            found.setdefault(h, set()).add(name)

    def crt():
        for r in T._get_json(f"https://crt.sh/?q=%25.{urllib.parse.quote(dom)}&output=json", timeout=40):
            for n in r.get("name_value", "").split("\n"):
                add("crt.sh", n)

    def ht():
        _, _, _, b = T._get(f"https://api.hackertarget.com/hostsearch/?q={dom}", timeout=20)
        t = b.decode("utf-8", "replace")
        if "API count exceeded" in t or "error" in t.lower()[:40]:
            raise RuntimeError("дневной лимит")
        for line in t.splitlines():
            add("HackerTarget", line.split(",")[0])

    def anubis():
        j = _json(f"https://jldc.me/anubis/subdomains/{dom}", timeout=20) or []
        for h in j:
            add("Anubis", h)

    def otx():
        h = {"X-OTX-API-KEY": T.key("otx")} if T.key("otx") else {}
        j = _json(f"https://otx.alienvault.com/api/v1/indicators/domain/{dom}/passive_dns", headers=h, timeout=25) or {}
        for r in j.get("passive_dns", []):
            add("AlienVault OTX", r.get("hostname", ""))
    for name, fn in (("crt.sh", crt), ("HackerTarget", ht), ("Anubis", anubis), ("AlienVault OTX", otx)):
        try:
            fn()
            src[name] = "ok"
        except Exception as e:
            src[name] = f"ошибка: {str(e)[:60]}"
    names = sorted(found)
    alive = {n for n, r, _ in T.pmap(lambda n: T._doh(n, "A"), names[:150], job, workers=16) if r}
    return {"Домен": dom, "Источники": src, "Найдено поддоменов": len(names),
            "Поддомены": [f"{n}  · {', '.join(sorted(found[n]))}{'  · резолвится' if n in alive else ''}" for n in names[:400]] or ["не найдены"],
            "Резолвится сейчас (из первых 150)": len(alive)}


def passive_dns(q):
    t = q.strip()
    kind = "IPv4" if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", t) else "domain"
    h = {"X-OTX-API-KEY": T.key("otx")} if T.key("otx") else {}
    path = "IPv4" if kind == "IPv4" else "domain"
    try:
        j = _json(f"https://otx.alienvault.com/api/v1/indicators/{path}/{urllib.parse.quote(_host(t) if kind == 'domain' else t)}/passive_dns", headers=h, timeout=30) or {}
    except RuntimeError as e:
        if "429" in str(e):
            return {"Запрос": t, "История DNS": "AlienVault OTX ограничил запросы без ключа",
                    "Что сделать": "Добавьте бесплатный ключ AlienVault OTX в настройках или повторите через несколько минут"}
        raise
    rows = [{"Адрес": r.get("address"), "Имя": r.get("hostname"), "Тип": r.get("record_type"), "Впервые": (r.get("first") or "")[:10],
             "Последний раз": (r.get("last") or "")[:10]} for r in j.get("passive_dns", [])[:200]]
    return {"Запрос": t, "Записей": len(rows), "История DNS": rows or ["истории нет"],
            "Источник": "AlienVault OTX (без ключа действует строгий лимит запросов — ключ задаётся в настройках)"}


def ptr_sweep(q, job=None):
    net = ipaddress.ip_network(q.strip() if "/" in q else q.strip() + "/32", strict=False)
    if net.version != 4 or net.num_addresses > 256:
        raise ValueError("Укажите IPv4-подсеть не больше /24, например 93.184.216.0/24")
    ips = [str(i) for i in (net.hosts() if net.num_addresses > 2 else net)]

    def one(ip):
        name = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
        j = _doh_json(name, "PTR")
        return [a.get("data", "").rstrip(".") for a in j.get("Answer", []) if a.get("type") == 12]
    rows = [{"IP": ip, "Имя": ", ".join(r)} for ip, r, _ in T.pmap(one, ips, job, workers=24) if r]
    rows.sort(key=lambda r: tuple(int(x) for x in r["IP"].split(".")))
    return {"Подсеть": str(net), "Адресов": len(ips), "С PTR-записью": len(rows), "Имена": rows or ["PTR-записей нет"],
            "Пояснение": "Обратные DNS-записи показывают, какие серверы и клиенты живут в подсети. Запросы идут в DNS, а не на сами адреса"}


def greynoise(q):
    ip = q.strip()
    ipaddress.ip_address(ip)
    st, _, _, b = _req(f"https://api.greynoise.io/v3/community/{ip}", headers={"Accept": "application/json"}, timeout=15)
    j = json.loads(b.decode("utf-8", "replace") or "{}")
    if st == 404:
        return {"IP": ip, "Итог": "не замечен в массовом сканировании интернета", "Сообщение": j.get("message")}
    if st >= 400:
        raise RuntimeError(j.get("message") or f"сервис ответил {st}")
    return {"IP": ip, "Шум (сканирует интернет)": "да" if j.get("noise") else "нет",
            "Известный сервис (RIOT)": "да" if j.get("riot") else "нет", "Классификация": j.get("classification") or "—",
            "Имя": j.get("name") or "—", "Последний раз": j.get("last_seen") or "—", "Ссылка": j.get("link")}


def hashlookup(q):
    h = q.strip().lower()
    kind = {32: "md5", 40: "sha1", 64: "sha256"}.get(len(h))
    if not kind or not re.fullmatch(r"[0-9a-f]+", h):
        raise ValueError("Введите MD5, SHA-1 или SHA-256 файла")
    j = _json(f"https://hashlookup.circl.lu/lookup/{kind}/{h}", timeout=40)
    if not j:
        return {"Хэш": h, "Итог": "файл не найден в базе известных файлов — это не значит, что он вредоносный"}
    return {"Хэш": h, "Итог": "известный файл (из дистрибутивов и наборов ПО)", "Имя файла": j.get("FileName"),
            "Размер": j.get("FileSize"), "Продукт": (j.get("ProductCode") or {}).get("ProductName") if isinstance(j.get("ProductCode"), dict) else j.get("ProductCode"),
            "Источник": j.get("source") or "CIRCL hashlookup / NSRL", "Доверие": j.get("hashlookup:trust")}


def cert_org(q):
    org = q.strip()
    if len(org) < 3:
        raise ValueError("Введите точное название организации, как в сертификатах: «Kaspersky Lab», «GitHub, Inc.»")
    j = None
    for attempt in range(2):
        try:
            _, _, _, raw = T._get(f"https://crt.sh/?O={urllib.parse.quote(org)}&output=json", timeout=60,
                                  max_bytes=40_000_000, retries=0)
            j = json.loads(raw.decode("utf-8", "replace") or "[]")
            break
        except Exception as e:
            if attempt:
                raise RuntimeError(f"crt.sh не ответил, повторите позже ({str(e)[:60]})")
            import time as _t
            _t.sleep(3)
    names = {}
    for r in j:
        for n in (r.get("name_value") or "").split("\n"):
            n = n.strip().lower().lstrip("*.")
            if "." in n and " " not in n:
                names.setdefault(_base_domain(n), set()).add(n)
    orgs = sorted({r.get("issuer_name", "")[:80] for r in j})[:10]
    return {"Организация": org, "Сертификатов": len(j), "Доменов": len(names),
            "Домены и хосты": [f"{d}: {', '.join(sorted(h)[:8])}{' …' if len(h) > 8 else ''}" for d, h in sorted(names.items())][:200] or ["не найдено"],
            "Удостоверяющие центры": orgs,
            "Пояснение": "Нужно точное название из поля O= сертификата (откройте сертификат сайта компании). Поле есть только в OV/EV-сертификатах: так находятся домены компании на других зонах"}


# =============================================================== УТИЛИТЫ
def ua_parse(q):
    ua = q.strip()
    if not ua:
        raise ValueError("Вставьте строку User-Agent")
    def first(pats):
        for name, pat in pats:
            m = re.search(pat, ua)
            if m:
                return f"{name} {m.group(1)}" if m.groups() else name
        return "не определено"
    browser = first([("Edge", r"Edg(?:e|A|iOS)?/([\d.]+)"), ("Opera", r"OPR/([\d.]+)"), ("Яндекс.Браузер", r"YaBrowser/([\d.]+)"),
                     ("Samsung Internet", r"SamsungBrowser/([\d.]+)"), ("Firefox", r"(?:Firefox|FxiOS)/([\d.]+)"),
                     ("Chrome", r"(?:Chrome|CriOS)/([\d.]+)"), ("Safari", r"Version/([\d.]+).*Safari"), ("curl", r"curl/([\d.]+)"),
                     ("python-requests", r"python-requests/([\d.]+)"), ("Telegram", r"TelegramBot|Telegram"),
                     ("Googlebot", r"Googlebot/([\d.]+)"), ("YandexBot", r"YandexBot/([\d.]+)")])
    os_ = first([("Windows 10/11", r"Windows NT 10\.0()"), ("Windows 8.1", r"Windows NT 6\.3()"), ("Windows 7", r"Windows NT 6\.1()"),
                 ("Android", r"Android ([\d.]+)"), ("iOS", r"(?:iPhone|CPU) OS ([\d_]+)"), ("iPadOS", r"iPad.*OS ([\d_]+)"),
                 ("macOS", r"Mac OS X ([\d_]+)"), ("Linux", r"Linux()"), ("ChromeOS", r"CrOS()")]).replace("_", ".").rstrip()
    device = first([("Android-устройство", r"Android [\d.]+; ([^;)]+?)(?: Build|\))"), ("iPhone", r"(iPhone)"), ("iPad", r"(iPad)")])
    bot = bool(re.search(r"bot|crawl|spider|curl|wget|python|scrapy|headless", ua, re.I))
    return {"User-Agent": ua, "Браузер": browser, "Система": os_, "Устройство": device if device != "не определено" else "компьютер",
            "Бот или скрипт": "да" if bot else "нет", "Headless": "да" if "Headless" in ua else "нет"}


def url_parse(q):
    u = q.strip()
    if "://" not in u:
        u = "http://" + u
    p = urllib.parse.urlparse(u)
    host = p.hostname or ""
    warn = []
    if p.username:
        warn.append(f"в адресе есть «{p.username}@» перед доменом: браузер откроет {host}, а не то, что написано в начале")
    try:
        ipaddress.ip_address(host)
        warn.append("вместо домена IP-адрес")
    except ValueError:
        pass
    try:
        uni = host.encode().decode("idna") if "xn--" in host else host
    except Exception:
        uni = host
    if uni != host:
        warn.append(f"интернационализированный домен: {uni} — проверьте на подмену букв")
    if re.search(r"\.(zip|mov|top|xyz|click|link|cyou|rest|country|gq|tk|ml|cf|ga)$", host):
        warn.append("доменная зона часто используется в фишинге")
    if host.count(".") >= 4:
        warn.append("много уровней поддоменов — так маскируют настоящий домен")
    if re.search(r"(\.\./|%2e%2e|%00|<script|javascript:)", u, re.I):
        warn.append("в адресе признаки атаки: обход каталогов, нулевой байт или скрипт")
    params = urllib.parse.parse_qsl(p.query, keep_blank_values=True)
    return {"Адрес": u, "Схема": p.scheme, "Хост": host, "Хост (Unicode)": uni, "Порт": p.port or "по умолчанию", "Путь": urllib.parse.unquote(p.path) or "/",
            "Параметры": [f"{k} = {urllib.parse.unquote(v)}" for k, v in params] or ["нет"], "Фрагмент": p.fragment or "—",
            "Предупреждения": warn or ["ничего подозрительного"]}


def password_gen(q):
    m = re.search(r"\d+", q or "")
    n = max(8, min(128, int(m.group(0)) if m else 20))
    alphabet = string.ascii_letters + string.digits + "!#$%&*+-=?@^_"
    pw = []
    for _ in range(5):
        while True:
            s = "".join(secrets.choice(alphabet) for _ in range(n))
            if (any(c.islower() for c in s) and any(c.isupper() for c in s) and any(c.isdigit() for c in s)
                    and any(c in "!#$%&*+-=?@^_" for c in s)):
                break
        pw.append(s)
    syl = ["ba", "ve", "ko", "ri", "mu", "ta", "ne", "lo", "si", "da", "ru", "ze", "pi", "go", "fa", "ny", "chi", "sha", "tro", "ple"]
    phrases = ["-".join("".join(secrets.choice(syl) for _ in range(3)) for _ in range(5)) for _ in range(3)]
    return {"Длина": n, "Пароли": pw, "Энтропия, бит": round(n * math.log2(len(alphabet))),
            "Фразы-пароли (легче запомнить)": phrases, "Где создано": "на вашем компьютере, генератором secrets; никуда не отправляется"}


def http_raw(q):
    url = _url(q)
    st, hd, final, body = _req(url, follow=False, max_bytes=4096)
    return {"Запрос": f"GET {url}", "Ответ": st, "Перенаправление": hd.get("Location") or "нет",
            "Заголовки": [f"{k}: {v}" for k, v in hd.items()], "Начало тела": body[:600].decode("utf-8", "replace") or "(пусто)"}


def clickjack(q):
    url, st, hd, final, _ = _page(q)
    xfo = hd.get("X-Frame-Options")
    csp = hd.get("Content-Security-Policy") or ""
    fa = re.search(r"frame-ancestors([^;]*)", csp, re.I)
    protected = bool(xfo and xfo.upper() in ("DENY", "SAMEORIGIN")) or bool(fa and "*" not in fa.group(1))
    poc = (f'<!doctype html><title>Проверка кликджекинга</title>\n<p>Если сайт ниже виден — его можно встроить в чужую страницу.</p>\n'
           f'<iframe src="{html.escape(final)}" width="1000" height="700" style="opacity:.5"></iframe>')
    return {"Адрес": final, "X-Frame-Options": xfo or "нет", "frame-ancestors": fa.group(1).strip() if fa else "нет",
            "Итог": "защищён от встраивания" if protected else "сайт можно встроить в iframe на чужой странице",
            "Проверочная страница": poc if not protected else "не нужна",
            "Как проверить": "Сохраните текст проверочной страницы в файл .html и откройте в браузере"}


# =============================================================== OSINT: аккаунты и организации
def _nick(q):
    n = q.strip().lstrip("@").split("/")[-1]
    if not re.fullmatch(r"[\w.\-]{1,64}", n):
        raise ValueError("Введите ник латиницей")
    return n


def hn_user(q):
    n = _nick(q)
    j = _json(f"https://hacker-news.firebaseio.com/v0/user/{n}.json", timeout=25)
    if not j:
        return {"Ник": n, "Hacker News": "аккаунта нет"}
    about = re.sub(r"<[^>]+>", " ", html.unescape(j.get("about") or "")).strip()
    return {"Ник": n, "Профиль": f"https://news.ycombinator.com/user?id={n}",
            "Создан": datetime.datetime.utcfromtimestamp(j.get("created", 0)).date().isoformat(), "Карма": j.get("karma"),
            "Публикаций и комментариев": len(j.get("submitted", [])), "О себе": about[:800] or "—"}


def keybase_user(q):
    n = _nick(q)
    j = _json(f"https://keybase.io/_/api/1.0/user/lookup.json?usernames={n}&fields=basics,profile,proofs_summary,pictures", timeout=30) or {}
    them = (j.get("them") or [None])[0]
    if not them:
        return {"Ник": n, "Keybase": "аккаунта нет"}
    prof = them.get("profile") or {}
    proofs = [f"{p.get('proof_type')}: {p.get('nametag')} — {p.get('service_url')}" for p in (them.get("proofs_summary") or {}).get("all", [])]
    return {"Ник": n, "Профиль": f"https://keybase.io/{n}", "Имя": prof.get("full_name") or "—", "О себе": prof.get("bio") or "—",
            "Место": prof.get("location") or "—", "Подтверждённые аккаунты": proofs or ["нет"],
            "Пояснение": "Подтверждения Keybase криптографически связывают аккаунты одного человека"}


def bluesky_user(q):
    n = q.strip().lstrip("@")
    if "." not in n and not n.startswith("did:"):
        n += ".bsky.social"
    j = _json(f"https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor={urllib.parse.quote(n)}", timeout=20)
    if not j:
        return {"Аккаунт": n, "Bluesky": "не найден"}
    return {"Аккаунт": j.get("handle"), "Профиль": f"https://bsky.app/profile/{j.get('handle')}", "DID": j.get("did"),
            "Имя": j.get("displayName") or "—", "О себе": j.get("description") or "—", "Создан": (j.get("createdAt") or "")[:10],
            "Подписчиков": j.get("followersCount"), "Подписок": j.get("followsCount"), "Постов": j.get("postsCount")}


def gitlab_user(q):
    n = _nick(q)
    users = _json(f"https://gitlab.com/api/v4/users?username={n}", timeout=20) or []
    if not users:
        return {"Ник": n, "GitLab": "аккаунта нет"}
    u = users[0]
    projects = _json(f"https://gitlab.com/api/v4/users/{u['id']}/projects?per_page=30&order_by=last_activity_at", timeout=20) or []
    return {"Ник": n, "Профиль": u.get("web_url"), "Имя": u.get("name"), "Состояние": u.get("state"),
            "Проекты": [f"{p.get('path_with_namespace')} · {(p.get('last_activity_at') or '')[:10]}" for p in projects] or ["публичных нет"]}


def dockerhub_user(q):
    n = _nick(q).lower()
    u = _json(f"https://hub.docker.com/v2/users/{n}/", timeout=20)
    if not u:
        return {"Ник": n, "Docker Hub": "аккаунта нет"}
    r = _json(f"https://hub.docker.com/v2/repositories/{n}/?page_size=50", timeout=20) or {}
    return {"Ник": n, "Профиль": f"https://hub.docker.com/u/{n}", "Имя": u.get("full_name") or "—", "Компания": u.get("company") or "—",
            "Место": u.get("location") or "—", "Сайт": u.get("profile_url") or "—", "Создан": (u.get("date_joined") or "")[:10],
            "Образы": [f"{x.get('name')} · загрузок {x.get('pull_count')} · {(x.get('last_updated') or '')[:10]}" for x in r.get("results", [])] or ["нет"],
            "Пояснение": "В публичных образах бывают забытые ключи и конфиги: проверяйте слои, если это ваш аккаунт"}


def npm_user(q):
    n = _nick(q)
    j = _json(f"https://registry.npmjs.org/-/v1/search?text=maintainer:{n}&size=100", timeout=20) or {}
    pk = j.get("objects", [])
    emails = sorted({m.get("email") for o in pk for m in o["package"].get("maintainers", []) if m.get("username") == n and m.get("email")})
    return {"Ник": n, "Профиль": f"https://www.npmjs.com/~{n}", "Пакетов": j.get("total", 0), "Email в метаданных": emails or ["не указан"],
            "Пакеты": [f"{o['package']['name']} {o['package'].get('version', '')} · {o['package'].get('date', '')[:10]}" for o in pk[:60]] or ["нет"]}


def codeberg_user(q):
    n = _nick(q)
    u = _json(f"https://codeberg.org/api/v1/users/{n}", timeout=20)
    if not u:
        return {"Ник": n, "Codeberg": "аккаунта нет"}
    repos = _json(f"https://codeberg.org/api/v1/users/{n}/repos?limit=50", timeout=20) or []
    return {"Ник": n, "Профиль": f"https://codeberg.org/{n}", "Имя": u.get("full_name") or "—", "Email": u.get("email") or "скрыт",
            "Место": u.get("location") or "—", "Сайт": u.get("website") or "—", "Создан": (u.get("created") or "")[:10],
            "Репозитории": [f"{r.get('full_name')} · {(r.get('updated_at') or '')[:10]}" for r in repos] or ["нет"]}


def chess_user(q):
    n = _nick(q)
    out = {"Ник": n}
    c = _json(f"https://api.chess.com/pub/player/{n.lower()}", timeout=20)
    if c:
        out["Chess.com"] = {"Профиль": c.get("url"), "Имя": c.get("name") or "—", "Страна": (c.get("country") or "").rsplit("/", 1)[-1],
                            "Создан": datetime.datetime.utcfromtimestamp(c.get("joined", 0)).date().isoformat(),
                            "Был в сети": datetime.datetime.utcfromtimestamp(c.get("last_online", 0)).date().isoformat(), "Титул": c.get("title") or "—"}
    else:
        out["Chess.com"] = "аккаунта нет"
    li = _json(f"https://lichess.org/api/user/{n}", timeout=20)
    if li:
        prof = li.get("profile") or {}
        out["Lichess"] = {"Профиль": li.get("url") or f"https://lichess.org/@/{li.get('username', n)}", "Имя": " ".join(filter(None, [prof.get("firstName"), prof.get("lastName")])) or prof.get("realName") or "—",
                          "Страна": prof.get("flag") or prof.get("country") or "—", "О себе": prof.get("bio") or "—",
                          "Ссылки": prof.get("links") or "—", "Создан": datetime.datetime.utcfromtimestamp(li.get("createdAt", 0) / 1000).date().isoformat(),
                          "Партий": (li.get("count") or {}).get("all")}
    else:
        out["Lichess"] = "аккаунта нет"
    return out


def gravatar_user(q):
    n = _nick(q)
    j = _json(f"https://en.gravatar.com/{n}.json", timeout=20)
    if not j:
        return {"Ник": n, "Gravatar": "профиля нет"}
    e = (j.get("entry") or [{}])[0]
    return {"Ник": n, "Профиль": e.get("profileUrl"), "Имя": e.get("displayName") or "—", "О себе": e.get("aboutMe") or "—",
            "Место": e.get("currentLocation") or "—", "Хэш email": e.get("hash"),
            "Привязанные аккаунты": [f"{a.get('shortname') or a.get('domain')}: {a.get('url')}" for a in e.get("accounts", [])] or ["нет"],
            "Ссылки": [u.get("value") for u in e.get("urls", []) if u.get("value")] or ["нет"]}


def crypto_alt(q):
    a = q.strip()
    coin = "ltc" if re.match(r"^(L|M|ltc1)", a) else "doge" if re.match(r"^D[1-9A-HJ-NP-Za-km-z]{25,40}$", a) else "dash" if a.startswith("X") else None
    if not coin:
        raise ValueError("Поддерживаются адреса Litecoin (L, M, ltc1), Dogecoin (D) и Dash (X). Bitcoin и Ethereum — в инструменте «Криптоадрес»")
    j = _json(f"https://api.blockcypher.com/v1/{coin}/main/addrs/{a}?limit=20", timeout=25)
    if not j:
        return {"Адрес": a, "Итог": "адрес не найден в сети"}
    div = 1e8
    return {"Адрес": a, "Сеть": {"ltc": "Litecoin", "doge": "Dogecoin", "dash": "Dash"}[coin], "Баланс": j.get("final_balance", 0) / div,
            "Получено всего": j.get("total_received", 0) / div, "Отправлено всего": j.get("total_sent", 0) / div,
            "Транзакций": j.get("final_n_tx"), "Последние транзакции": [f"{t.get('tx_hash')} · {(t.get('confirmed') or '')[:10]}" for t in j.get("txrefs", [])[:15]] or ["нет"],
            "Обозреватель": f"https://live.blockcypher.com/{coin}/address/{a}/"}


WD_PROPS = {"P31": "Что это", "P569": "Дата рождения", "P570": "Дата смерти", "P27": "Гражданство", "P106": "Род занятий",
            "P108": "Работодатель", "P39": "Должность", "P571": "Основана", "P159": "Штаб-квартира", "P17": "Страна",
            "P112": "Основатель", "P169": "Руководитель", "P452": "Отрасль", "P856": "Сайт", "P2002": "Twitter / X",
            "P2003": "Instagram", "P2013": "Facebook", "P3185": "ВКонтакте", "P2037": "GitHub", "P4033": "Mastodon",
            "P2397": "YouTube", "P3789": "Telegram", "P1448": "Официальное название", "P749": "Материнская компания"}


def wikidata(q):
    s = q.strip()
    if len(s) < 2:
        raise ValueError("Введите имя человека или название организации")
    j = _json("https://www.wikidata.org/w/api.php?action=wbsearchentities&format=json&limit=7&language=ru&uselang=ru&search=" + urllib.parse.quote(s), timeout=20)
    hits = (j or {}).get("search", [])
    if not hits:
        return {"Запрос": s, "Wikidata": "ничего не найдено"}
    top = hits[0]["id"]
    e = _json(f"https://www.wikidata.org/wiki/Special:EntityData/{top}.json", timeout=25)["entities"][top]
    claims = e.get("claims", {})
    facts, ids = {}, set()
    for p, label in WD_PROPS.items():
        vals = []
        for c in claims.get(p, [])[:6]:
            dv = (c.get("mainsnak", {}).get("datavalue") or {}).get("value")
            if isinstance(dv, dict) and "id" in dv:
                vals.append(dv["id"])
                ids.add(dv["id"])
            elif isinstance(dv, dict) and "time" in dv:
                vals.append(dv["time"].lstrip("+")[:10])
            elif isinstance(dv, dict) and "text" in dv:
                vals.append(dv["text"])
            elif isinstance(dv, str):
                vals.append(dv)
        if vals:
            facts[label] = vals
    if ids:
        lab = _json("https://www.wikidata.org/w/api.php?action=wbgetentities&format=json&props=labels&languages=ru|en&ids="
                    + "|".join(list(ids)[:50]), timeout=20) or {}
        names = {k: (v.get("labels", {}).get("ru") or v.get("labels", {}).get("en") or {}).get("value", k) for k, v in lab.get("entities", {}).items()}
        facts = {k: [names.get(x, x) for x in v] for k, v in facts.items()}
    sl = e.get("sitelinks", {})
    return {"Запрос": s, "Найдено": [f"{h.get('label')} — {h.get('description', '')} ({h['id']})" for h in hits],
            "Выбрано": f"{(e.get('labels', {}).get('ru') or e.get('labels', {}).get('en') or {}).get('value')} ({top})",
            "Описание": (e.get("descriptions", {}).get("ru") or e.get("descriptions", {}).get("en") or {}).get("value", "—"),
            "Другие имена": [a["value"] for a in (e.get("aliases", {}).get("ru", []) + e.get("aliases", {}).get("en", []))][:15] or ["нет"],
            "Факты": {k: ", ".join(v) for k, v in facts.items()} or {"—": "нет"},
            "Википедия": (sl.get("ruwiki") or sl.get("enwiki") or {}).get("url") or (f"https://ru.wikipedia.org/wiki/{urllib.parse.quote((sl.get('ruwiki') or sl.get('enwiki') or {}).get('title', ''))}" if (sl.get("ruwiki") or sl.get("enwiki")) else "—"),
            "Карточка": f"https://www.wikidata.org/wiki/{top}"}


def lei_search(q):
    s = q.strip()
    if len(s) < 3:
        raise ValueError("Введите название компании или LEI-код")
    if re.fullmatch(r"[A-Z0-9]{20}", s.upper()):
        url = f"https://api.gleif.org/api/v1/lei-records/{s.upper()}"
        j = _json(url, headers={"Accept": "application/vnd.api+json"}, timeout=20)
        recs = [j["data"]] if j else []
    else:
        j = _json("https://api.gleif.org/api/v1/lei-records?page[size]=8&filter[fulltext]=" + urllib.parse.quote(s),
                  headers={"Accept": "application/vnd.api+json"}, timeout=25) or {}
        recs = j.get("data", [])
    rows = []
    for r in recs:
        a = r.get("attributes", {})
        e, reg = a.get("entity", {}), a.get("registration", {})
        la, hq = e.get("legalAddress", {}), e.get("headquartersAddress", {})
        rows.append({"Название": (e.get("legalName") or {}).get("name"), "LEI": a.get("lei"), "Страна": la.get("country"),
                     "Юр. адрес": ", ".join(filter(None, [*(la.get("addressLines") or []), la.get("city"), la.get("postalCode")])),
                     "Штаб-квартира": ", ".join(filter(None, [*(hq.get("addressLines") or []), hq.get("city")])),
                     "Статус": e.get("status"), "Регистрационный номер": e.get("registeredAs") or "—",
                     "LEI выдан": (reg.get("initialRegistrationDate") or "")[:10], "Статус LEI": reg.get("status")})
    return {"Запрос": s, "Найдено": len(rows), "Компании": rows or ["не найдено"],
            "Пояснение": "LEI — международный код юрлица (GLEIF). Его получают банки, фонды и компании, работающие с ценными бумагами"}


def _meta(text, prop):
    m = re.search(r'<meta[^>]+(?:property|name)=["\']' + re.escape(prop) + r'["\'][^>]+content=["\']([^"\']*)', text, re.I) or \
        re.search(r'<meta[^>]+content=["\']([^"\']*)["\'][^>]+(?:property|name)=["\']' + re.escape(prop) + r'["\']', text, re.I)
    return html.unescape(m.group(1)).strip() if m else None


def steam_user(q):
    s = q.strip().rstrip("/")
    m = re.search(r"steamcommunity\.com/(id|profiles)/([^/?#]+)", s)
    kind, ident = (m.group(1), m.group(2)) if m else (("profiles", s) if re.fullmatch(r"7656\d{13}", s) else ("id", _nick(s)))
    st, _, _, b = _req(f"https://steamcommunity.com/{kind}/{urllib.parse.quote(ident)}/?xml=1", headers={"User-Agent": T.UA}, timeout=20)
    x = b.decode("utf-8", "replace")
    if "<error>" in x or st >= 400:
        return {"Запрос": s, "Steam": "профиль не найден"}

    def tag(t):
        m = re.search(rf"<{t}>(?:<!\[CDATA\[)?([\s\S]*?)(?:\]\]>)?</{t}>", x)
        return html.unescape(m.group(1)).strip() if m else None
    sid = tag("steamID64")
    return {"Запрос": s, "Ник": tag("steamID"), "SteamID64": sid, "Профиль": f"https://steamcommunity.com/profiles/{sid}",
            "Свой адрес": f"https://steamcommunity.com/id/{tag('customURL')}" if tag("customURL") else "не задан",
            "Имя": tag("realname") or "не указано", "Место": tag("location") or "не указано", "В Steam с": tag("memberSince") or "скрыто",
            "Статус": tag("stateMessage") or tag("onlineState"), "Приватность": tag("privacyState"),
            "VAC-бан": "да" if tag("vacBanned") == "1" else "нет", "О себе": re.sub(r"<[^>]+>", " ", tag("summary") or "")[:500] or "—",
            "Аватар": tag("avatarFull"), "Пояснение": "SteamID64 не меняется при смене ника: по нему ищут старые ники на steamid.io и в архивах"}


def telegram_profile(q):
    n = q.strip().replace("https://", "").replace("t.me/", "").lstrip("@").split("/")[0]
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{3,31}", n):
        raise ValueError("Введите ник Telegram: @username")
    st, _, _, b = _req(f"https://t.me/{n}", headers={"User-Agent": T.UA}, timeout=15)
    t = b.decode("utf-8", "replace")
    title = _meta(t, "og:title") or ""
    desc = _meta(t, "og:description") or ""
    extra = re.search(r'class="tgme_page_extra">([^<]+)', t)
    extra = html.unescape(extra.group(1)).strip() if extra else ""
    if not title or title.startswith("Telegram: Contact") and "tgme_page_title" not in t:
        return {"Ник": "@" + n, "Telegram": "аккаунта нет или ник свободен"}
    kind = "канал" if "subscriber" in extra else "группа" if "member" in extra else "бот" if n.lower().endswith("bot") else "пользователь"
    return {"Ник": "@" + n, "Тип": kind, "Имя": title, "Описание": desc if desc and "You can contact" not in desc else "—",
            "Подписчики или участники": extra if kind in ("канал", "группа") else "—",
            "Фото профиля": "есть" if "tgme_page_photo_image" in t else "нет или скрыто", "Ссылка": f"https://t.me/{n}",
            "Пояснение": "Telegram показывает имя, описание и фото только если владелец их не скрыл. Номер телефона по нику не узнать"}


def youtube_channel(q):
    s = q.strip()
    if re.fullmatch(r"UC[\w-]{22}", s):
        url = f"https://www.youtube.com/channel/{s}"
    elif "youtube.com" in s:
        url = _url(s)
    else:
        url = f"https://www.youtube.com/@{s.lstrip('@')}"
    st, _, final, b = _req(url, headers={"User-Agent": T.BROWSER_UA, "Accept-Language": "ru,en;q=0.8"}, timeout=20, max_bytes=4_000_000)
    t = b.decode("utf-8", "replace")
    if st == 404:
        return {"Запрос": s, "YouTube": "канал не найден"}
    cid = (re.search(r'"externalId":"(UC[\w-]{22})"', t) or re.search(r'channel_id=(UC[\w-]{22})', t) or [None, None])[1]
    subs = re.search(r'"subscriberCountText":\{[^}]*?"simpleText":"([^"]+)"', t) or re.search(r'"content":"([\d\s.,KMBкмлнтыс]+ (?:подписч|subscriber)[^"]*)"', t)
    out = {"Запрос": s, "Канал": _meta(t, "og:title"), "Описание": (_meta(t, "og:description") or "—")[:600], "ID канала": cid or "—",
           "Подписчики": subs.group(1) if subs else "скрыто", "Ссылка": final}
    if cid:
        try:
            _, _, _, r = _req(f"https://www.youtube.com/feeds/videos.xml?channel_id={cid}", headers={"User-Agent": T.UA}, timeout=15)
            x = r.decode("utf-8", "replace")
            vids = re.findall(r"<entry>[\s\S]*?<title>([^<]*)</title>[\s\S]*?<published>([^<]{10})", x)
            out["Последние видео"] = [f"{d} · {html.unescape(ti)}" for ti, d in vids[:10]] or ["нет"]
        except Exception:
            pass
    return out


def minecraft_user(q):
    n = _nick(q)
    j = _json(f"https://api.mojang.com/users/profiles/minecraft/{n}", timeout=15)
    if not j:
        return {"Ник": n, "Minecraft": "аккаунта Java Edition с таким ником нет"}
    u = j.get("id", "")
    uuid = f"{u[:8]}-{u[8:12]}-{u[12:16]}-{u[16:20]}-{u[20:]}" if len(u) == 32 else u
    return {"Ник": j.get("name"), "UUID": uuid, "Скин": f"https://mc-heads.net/body/{u}", "NameMC": f"https://namemc.com/profile/{uuid}",
            "Пояснение": "UUID не меняется при смене ника: по нему на NameMC видны прежние ники и скины"}


def roblox_user(q):
    n = _nick(q)
    j = _post_json("https://users.roblox.com/v1/usernames/users", {"usernames": [n], "excludeBannedUsers": False})
    d = (j.get("data") or [None])[0]
    if not d:
        return {"Ник": n, "Roblox": "аккаунта нет"}
    u = _json(f"https://users.roblox.com/v1/users/{d['id']}", timeout=15) or {}
    return {"Ник": u.get("name") or n, "Отображаемое имя": u.get("displayName"), "ID": d["id"],
            "Создан": (u.get("created") or "")[:10], "Заблокирован": "да" if u.get("isBanned") else "нет",
            "О себе": u.get("description") or "—", "Профиль": f"https://www.roblox.com/users/{d['id']}/profile"}


def tiktok_user(q):
    n = q.strip().lstrip("@").split("/")[-1].lstrip("@")
    if not re.fullmatch(r"[\w.]{2,24}", n):
        raise ValueError("Введите ник TikTok")
    st, _, _, b = _req(f"https://www.tiktok.com/@{n}", headers={"User-Agent": T.BROWSER_UA, "Accept-Language": "ru,en;q=0.8"},
                       timeout=20, max_bytes=3_000_000)
    t = b.decode("utf-8", "replace")
    m = re.search(r'<script id="__UNIVERSAL_DATA_FOR_REHYDRATION__"[^>]*>([\s\S]*?)</script>', t)
    try:
        info = json.loads(m.group(1))["__DEFAULT_SCOPE__"]["webapp.user-detail"]["userInfo"] if m else None
    except (KeyError, ValueError):
        info = None
    if not info:
        return {"Ник": n, "TikTok": "страница не отдала данные (TikTok часто закрывает их от программ)", "Ссылка": f"https://www.tiktok.com/@{n}"}
    u, s = info.get("user", {}), info.get("stats", {})
    created = datetime.datetime.utcfromtimestamp(u["createTime"]).date().isoformat() if u.get("createTime") else "—"
    return {"Ник": "@" + (u.get("uniqueId") or n), "Имя": u.get("nickname"), "О себе": u.get("signature") or "—", "ID": u.get("id"),
            "Создан": created, "Регион": u.get("region") or "—", "Подтверждён": "да" if u.get("verified") else "нет",
            "Закрытый": "да" if u.get("privateAccount") else "нет", "Подписчики": s.get("followerCount"),
            "Подписки": s.get("followingCount"), "Лайки": s.get("heartCount"), "Видео": s.get("videoCount"),
            "Ссылка": f"https://www.tiktok.com/@{n}"}


SNOWFLAKE = {"Discord": 1420070400000, "X / Twitter": 1288834974657}


def snowflake(q):
    d = re.sub(r"\D", "", q)
    if not 15 <= len(d) <= 20:
        raise ValueError("Введите числовой ID аккаунта, сообщения или сервера Discord либо твита и аккаунта X")
    v = int(d)
    out = {"ID": d}
    for name, epoch in SNOWFLAKE.items():
        ms = (v >> 22) + epoch
        try:
            dt = datetime.datetime.utcfromtimestamp(ms / 1000)
        except (OverflowError, OSError, ValueError):
            continue
        if datetime.datetime(2006, 1, 1) <= dt <= datetime.datetime.utcnow() + datetime.timedelta(days=1):
            out[f"Если это {name}"] = dt.strftime("%Y-%m-%d %H:%M:%S UTC")
    out["Пояснение"] = ("В ID Discord и X зашита дата создания: так видно, когда создан аккаунт, сервер или отправлено сообщение. "
                        "Старые ID аккаунтов X (до 2010) дат не содержат")
    return out


WMO = {0: "ясно", 1: "преимущественно ясно", 2: "переменная облачность", 3: "пасмурно", 45: "туман", 48: "туман с изморосью",
       51: "слабая морось", 53: "морось", 55: "сильная морось", 56: "ледяная морось", 57: "ледяная морось", 61: "слабый дождь",
       63: "дождь", 65: "сильный дождь", 66: "ледяной дождь", 67: "ледяной дождь", 71: "слабый снег", 73: "снег",
       75: "сильный снег", 77: "снежная крупа", 80: "ливень", 81: "ливень", 82: "сильный ливень", 85: "снегопад",
       86: "сильный снегопад", 95: "гроза", 96: "гроза с градом", 99: "гроза с градом"}


def _sun_elevation(lat, lon, when_utc):
    """Высота солнца над горизонтом в градусах (приближение NOAA, точность ~0.5°)."""
    doy = when_utc.timetuple().tm_yday
    hour = when_utc.hour + when_utc.minute / 60
    g = 2 * math.pi / 365 * (doy - 1 + (hour - 12) / 24)
    eqt = 229.18 * (0.000075 + 0.001868 * math.cos(g) - 0.032077 * math.sin(g) - 0.014615 * math.cos(2 * g) - 0.040849 * math.sin(2 * g))
    decl = (0.006918 - 0.399912 * math.cos(g) + 0.070257 * math.sin(g) - 0.006758 * math.cos(2 * g) + 0.000907 * math.sin(2 * g)
            - 0.002697 * math.cos(3 * g) + 0.00148 * math.sin(3 * g))
    tst = hour * 60 + eqt + 4 * lon
    ha = math.radians(tst / 4 - 180)
    la = math.radians(lat)
    cz = math.sin(la) * math.sin(decl) + math.cos(la) * math.cos(decl) * math.cos(ha)
    return round(90 - math.degrees(math.acos(max(-1, min(1, cz)))), 1)


def photo_weather(p):
    """Погода и солнце в месте и времени съёмки: сверка того, что видно на фото, с историческими данными."""
    lat = lon = when = None
    src = "введено вручную"
    if p.get("file"):
        import provenio_osint as O
        meta = O.file_meta(p)
        g = meta.get("gps") or {}
        lat, lon = g.get("lat"), g.get("lon")
        dto = (meta.get("metadata") or {}).get("DateTimeOriginal") or (meta.get("metadata") or {}).get("DateTime")
        if dto:
            when = datetime.datetime.strptime(str(dto)[:16].replace(":", "-", 2), "%Y-%m-%d %H:%M")
        src = "EXIF фото"
        if lat is None or when is None:
            raise ValueError("В файле нет GPS-координат или даты съёмки. Введите вручную: «широта, долгота ГГГГ-ММ-ДД ЧЧ:ММ»")
    else:
        m = re.search(r"(-?\d{1,2}(?:\.\d+)?)\s*[,; ]\s*(-?\d{1,3}(?:\.\d+)?)\s+(\d{4}-\d{2}-\d{2})(?:[ T](\d{1,2}:\d{2}))?", p.get("q", ""))
        if not m:
            raise ValueError("Формат: «широта, долгота ГГГГ-ММ-ДД ЧЧ:ММ», например «51.13, 71.43 2025-07-15 14:30». Или выберите фото")
        lat, lon = float(m.group(1)), float(m.group(2))
        when = datetime.datetime.strptime(f"{m.group(3)} {m.group(4) or '12:00'}", "%Y-%m-%d %H:%M")
    day = when.date().isoformat()
    recent = (datetime.date.today() - when.date()).days < 60
    base = "https://api.open-meteo.com/v1/forecast" if recent else "https://archive-api.open-meteo.com/v1/archive"
    j = _json(f"{base}?latitude={lat}&longitude={lon}&start_date={day}&end_date={day}&timezone=auto"
              "&hourly=cloud_cover,precipitation,rain,snowfall,weather_code,temperature_2m,is_day,wind_speed_10m"
              "&daily=sunrise,sunset", timeout=25)
    if not j or "hourly" not in j:
        raise RuntimeError("Open-Meteo не вернул данные для этой даты и места")
    h = j["hourly"]
    key = when.strftime("%Y-%m-%dT%H:00")
    i = h["time"].index(key) if key in h["time"] else min(range(len(h["time"])), key=lambda k: abs(int(h["time"][k][11:13]) - when.hour))
    v = {k: (h[k][i] if h.get(k) else None) for k in ("cloud_cover", "precipitation", "rain", "snowfall", "weather_code", "temperature_2m", "is_day", "wind_speed_10m")}
    off = j.get("utc_offset_seconds", 0)
    elev = _sun_elevation(lat, lon, when - datetime.timedelta(seconds=off))
    rise, sset = (j.get("daily", {}).get("sunrise") or [""])[0], (j.get("daily", {}).get("sunset") or [""])[0]
    hints = []
    if elev < -6:
        hints.append("Ночь: солнце глубоко под горизонтом. Дневное фото с естественным светом в это время невозможно")
    elif elev < 0:
        hints.append("Сумерки: солнце уже или ещё за горизонтом, свет рассеянный, теней почти нет")
    elif elev < 12:
        hints.append(f"Солнце низко ({elev}°): тени длиннее предметов в {round(1 / math.tan(math.radians(max(elev, 1))), 1)} раза, тёплый свет")
    else:
        hints.append(f"Солнце на высоте {elev}°: тень от предмета примерно в {round(1 / math.tan(math.radians(elev)), 2)} его высоты")
    cc = v["cloud_cover"]
    if cc is not None and elev > 0:
        if cc >= 85:
            hints.append(f"Облачность {cc}%: резких теней и синего неба на фото быть не должно")
        elif cc <= 20:
            hints.append(f"Облачность {cc}%: небо ясное, тени должны быть чёткими")
    if (v["snowfall"] or 0) > 0:
        hints.append(f"Шёл снег ({v['snowfall']} см за час)")
    elif (v["precipitation"] or 0) >= 0.2:
        hints.append(f"Шли осадки ({v['precipitation']} мм за час): мокрые поверхности, зонты, капли на объективе")
    t = v["temperature_2m"]
    if t is not None:
        hints.append(f"Температура {t} °C: " + ("зимняя одежда, возможен пар изо рта" if t < 0 else "лёгкая одежда" if t > 24 else "демисезонная одежда"))
    return {"Источник данных о месте и времени": src, "Координаты": f"{lat}, {lon}", "Местное время": when.strftime("%Y-%m-%d %H:%M"),
            "Часовой пояс": j.get("timezone"), "Погода": WMO.get(v["weather_code"], v["weather_code"]), "Облачность, %": cc,
            "Осадки, мм/ч": v["precipitation"], "Снег, см/ч": v["snowfall"], "Температура, °C": t, "Ветер, км/ч": v["wind_speed_10m"],
            "Высота солнца, °": elev, "Восход": rise.replace("T", " "), "Закат": sset.replace("T", " "),
            "Что должно быть видно на фото": hints,
            "Карта": f"https://www.openstreetmap.org/?mlat={lat}&mlon={lon}#map=15/{lat}/{lon}",
            "Источник погоды": "Open-Meteo (исторические данные ERA5 и метеостанции)"}


# =============================================================== регистрация
RECON_TOOLS = {
    "photo_weather": photo_weather,
    "steam": lambda p: steam_user(p["q"]), "telegram_profile": lambda p: telegram_profile(p["q"]),
    "youtube": lambda p: youtube_channel(p["q"]), "minecraft": lambda p: minecraft_user(p["q"]),
    "roblox": lambda p: roblox_user(p["q"]), "tiktok": lambda p: tiktok_user(p["q"]), "snowflake": lambda p: snowflake(p["q"]),
    "cors": lambda p: cors_check(p["q"]), "cookies": lambda p: cookie_audit(p["q"]), "csp": lambda p: csp_analyze(p["q"]),
    "hsts": lambda p: hsts_check(p["q"]), "tls_versions": lambda p: tls_versions(p["q"]), "cert_sans": lambda p: cert_sans(p["q"]),
    "http_methods": lambda p: http_methods(p["q"]), "waf": lambda p: waf_detect(p["q"]),
    "js_endpoints": lambda p: js_endpoints(p["q"], job=p.get("_job")), "sourcemaps": lambda p: sourcemaps(p["q"], job=p.get("_job")),
    "mixed_content": lambda p: mixed_content(p["q"]), "sri": lambda p: sri_check(p["q"]), "third_party": lambda p: third_party(p["q"]),
    "forms": lambda p: forms_audit(p["q"]), "wayback_params": lambda p: wayback_params(p["q"]), "tech_cve": lambda p: tech_cve(p["q"]),
    "osv": lambda p: osv_check(p["q"]), "cve_poc": lambda p: cve_poc(p["q"]), "spf_tree": lambda p: spf_tree(p["q"]),
    "dnssec": lambda p: dnssec_check(p["q"]), "takeover": lambda p: takeover(p["q"], job=p.get("_job")),
    "subdomains_multi": lambda p: subdomains_multi(p["q"], job=p.get("_job")), "passive_dns": lambda p: passive_dns(p["q"]),
    "ptr_sweep": lambda p: ptr_sweep(p["q"], job=p.get("_job")), "greynoise": lambda p: greynoise(p["q"]),
    "hashlookup": lambda p: hashlookup(p["q"]), "cert_org": lambda p: cert_org(p["q"]),
    "ua_parse": lambda p: ua_parse(p["q"]), "url_parse": lambda p: url_parse(p["q"]), "password_gen": lambda p: password_gen(p["q"]),
    "http_raw": lambda p: http_raw(p["q"]), "clickjack": lambda p: clickjack(p["q"]),
    "hn_user": lambda p: hn_user(p["q"]), "keybase": lambda p: keybase_user(p["q"]), "bluesky": lambda p: bluesky_user(p["q"]),
    "gitlab_user": lambda p: gitlab_user(p["q"]), "dockerhub": lambda p: dockerhub_user(p["q"]), "npm_user": lambda p: npm_user(p["q"]),
    "codeberg": lambda p: codeberg_user(p["q"]), "chess": lambda p: chess_user(p["q"]), "gravatar_user": lambda p: gravatar_user(p["q"]),
    "crypto_alt": lambda p: crypto_alt(p["q"]), "wikidata": lambda p: wikidata(p["q"]), "lei": lambda p: lei_search(p["q"]),
}
T.TOOLS.update(RECON_TOOLS)
