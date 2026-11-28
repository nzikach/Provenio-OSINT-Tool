# -*- coding: utf-8 -*-
"""
Provenio 3.0 — OSINT по людям: подробный разбор email, телефона и имени.

Только публичные данные и пассивные проверки. Здесь нет перебора паролей, проверок через формы
входа и восстановления пароля, SMTP-зондирования почтовых ящиков и рассылок: Provenio никому не
пишет и не звонит. Ссылки на мессенджеры и поисковики только открываются по клику пользователя.
"""
import base64
import csv
import datetime
import hashlib
import io
import re
import socket
import threading
import urllib.error
import urllib.parse

import provenio_tools as T

# =============================================================== общие данные и помощники
RE_MAIL = re.compile(r"^([a-z0-9._%+\-]+)@((?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})$")

FREE = {
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com", "icloud.com", "me.com",
    "mac.com", "aol.com", "yahoo.com", "ymail.com", "proton.me", "protonmail.com", "pm.me", "tutanota.com",
    "tuta.io", "tutamail.com", "tuta.com", "gmx.com", "gmx.net", "gmx.de", "web.de", "mail.com", "zoho.com",
    "zohomail.com", "yandex.ru", "yandex.com", "yandex.by", "yandex.kz", "yandex.ua", "ya.ru", "narod.ru",
    "mail.ru", "inbox.ru", "list.ru", "bk.ru", "internet.ru", "rambler.ru", "lenta.ru", "ro.ru", "autorambler.ru",
    "myrambler.ru", "qq.com", "163.com", "126.com", "naver.com", "ukr.net", "i.ua", "meta.ua", "tut.by",
    "inbox.lv", "fastmail.com", "hey.com", "posteo.de", "mailbox.org", "disroot.org", "riseup.net", "onet.pl",
    "wp.pl", "interia.pl", "seznam.cz", "libero.it", "orange.fr", "laposte.net", "free.fr", "sfr.fr",
    "t-online.de", "btinternet.com", "comcast.net", "verizon.net", "att.net", "sbcglobal.net", "yahoo.co.uk",
    "hotmail.co.uk", "yahoo.fr", "hotmail.fr", "live.ru", "bk.kz", "mail.kz",
}
DISPOSABLE = {
    "mailinator.com", "mailinator.net", "mailinator2.com", "10minutemail.com", "10minutemail.net",
    "10minutemail.co.uk", "guerrillamail.com", "guerrillamail.net", "guerrillamail.org", "guerrillamail.biz",
    "guerrillamail.de", "guerrillamailblock.com", "sharklasers.com", "grr.la", "pokemail.net", "spam4.me",
    "temp-mail.org", "temp-mail.io", "tempmail.net", "tempmailo.com", "tempmail.dev", "tempail.com", "yopmail.com",
    "yopmail.fr", "yopmail.net", "cool.fr.nf", "jetable.org", "trashmail.com", "trash-mail.com", "getnada.com",
    "dispostable.com", "maildrop.cc", "mailnesia.com", "mintemail.com", "mohmal.com", "emailondeck.com",
    "throwawaymail.com", "fakeinbox.com", "mailcatch.com", "spamgourmet.com", "tempr.email", "discard.email",
    "mytemp.email", "emailfake.com", "crazymailing.com", "1secmail.com", "1secmail.org", "1secmail.net",
    "mailpoof.com", "inboxkitten.com", "harakirimail.com", "minuteinbox.com", "10mail.org", "20minutemail.it",
    "anonbox.net", "armyspy.com", "cuvox.de", "dayrep.com", "einrot.com", "fleckens.hu", "gustr.com",
    "jourrapide.com", "rhyta.com", "superrito.com", "teleworm.us", "mailforspam.com", "spambog.com",
    "wegwerfmail.de", "wegwerfmail.net", "byom.de", "tempinbox.com", "mailnull.com", "mailexpire.com",
    "incognitomail.org", "getairmail.com", "dropmail.me", "tempmailaddress.com", "notmailinator.com",
    "sogetthis.com", "spamherelots.com", "thisisnotmyrealemail.com", "binkmail.com", "bobmail.info",
    "devnullmail.com", "letthemeatspam.com", "safetymail.info", "sendspamhere.com", "suremail.info",
    "tradermail.info", "veryrealemail.com", "zippymail.info", "emltmp.com", "emlpro.com", "emlhub.com",
    "tmpmail.org", "tmpmail.net", "tmails.net", "tempemail.co", "mail.tm", "mailto.plus", "fexpost.com",
    "fexbox.org", "rover.info", "mailbox.in.ua", "mail-temp.com", "tempmail.plus", "linshiyouxiang.net",
    "burnermail.io", "spamdecoy.net", "mvrht.com", "nwytg.net", "33mail.com",
}
ALIAS = {
    "simplelogin.com": "SimpleLogin", "aleeas.com": "SimpleLogin", "slmail.me": "SimpleLogin",
    "simplelogin.fr": "SimpleLogin", "anonaddy.me": "addy.io", "anonaddy.com": "addy.io", "addy.io": "addy.io",
    "duck.com": "DuckDuckGo Email Protection", "mozmail.com": "Firefox Relay",
    "privaterelay.appleid.com": "Скрыть e-mail (Apple)", "passmail.net": "Proton Pass", "passmail.com": "Proton Pass",
    "passinbox.com": "Proton Pass", "relay.firefox.com": "Firefox Relay",
}
ROLE = {
    "admin", "administrator", "info", "support", "help", "contact", "contacts", "sales", "office", "hr", "jobs",
    "career", "careers", "billing", "accounts", "accounting", "noreply", "no-reply", "donotreply", "postmaster",
    "abuse", "webmaster", "security", "privacy", "press", "media", "pr", "marketing", "team", "hello", "mail",
    "service", "feedback", "legal", "dev", "root", "hostmaster", "newsletter", "news", "notifications", "reception",
    "booking", "orders", "order", "shop", "store", "partners", "partner", "ads", "director", "secretary", "buh",
    "zakaz", "kadry", "otdel", "priem", "client", "clients", "manager", "managers", "tender", "invest", "ir",
}
DOMAIN_GROUPS = [  # домены одного ящика
    {"gmail.com", "googlemail.com"},
    {"yandex.ru", "ya.ru", "yandex.com", "yandex.by", "yandex.kz", "yandex.ua", "narod.ru"},
    {"proton.me", "protonmail.com", "pm.me", "protonmail.ch"},
    {"icloud.com", "me.com", "mac.com"},
]
MX_PROVIDERS = [
    (r"google\.com|googlemail\.com", "Google (Gmail / Workspace)"),
    (r"protection\.outlook\.com|outlook\.com|hotmail\.com", "Microsoft (Outlook / 365)"),
    (r"yandex\.(net|ru)", "Яндекс 360"), (r"mail\.ru", "VK WorkSpace / Mail.ru"), (r"zoho", "Zoho Mail"),
    (r"protonmail\.ch|proton\.me", "Proton Mail"), (r"icloud\.com|me\.com", "iCloud"),
    (r"messagingengine\.com", "Fastmail"), (r"mimecast", "Mimecast (фильтр почты)"),
    (r"pphosted\.com|ppe-hosted\.com", "Proofpoint (фильтр почты)"), (r"barracudanetworks", "Barracuda (фильтр почты)"),
    (r"secureserver\.net", "GoDaddy"), (r"emailsrvr\.com", "Rackspace"), (r"ovh\.net", "OVH"),
    (r"ionos|kundenserver|1and1", "IONOS"), (r"beget", "Beget"), (r"timeweb", "Timeweb"), (r"\breg\.ru", "REG.RU"),
    (r"privateemail\.com|registrar-servers\.com", "Namecheap"), (r"hostinger", "Hostinger"), (r"tutanota", "Tuta"),
    (r"mailgun", "Mailgun"), (r"amazonaws\.com|amazonses", "Amazon (SES / WorkMail)"), (r"gmx|web\.de", "GMX / WEB.DE"),
    (r"rambler", "Рамблер"), (r"qq\.com", "Tencent QQ"), (r"163\.com|126\.com|netease", "NetEase"), (r"naver", "Naver"),
    (r"ukr\.net", "UKR.NET"), (r"hostland", "Hostland"), (r"sprinthost", "SprintHost"), (r"nic\.ru", "RU-CENTER"),
    (r"mailchannels", "MailChannels"), (r"mx\.cloudflare\.net", "Cloudflare Email Routing (пересылка)"),
    (r"improvmx", "ImprovMX (пересылка)"), (r"forwardemail", "Forward Email (пересылка)"),
    (r"simplelogin", "SimpleLogin (алиасы)"), (r"anonaddy|addy\.io", "addy.io (алиасы)"),
    (r"ps\.kz|hoster\.kz", "PS.KZ / Hoster.kz"),
]
SPF_SERVICES = [
    ("_spf.google.com", "Google"), ("spf.protection.outlook.com", "Microsoft 365"), ("_spf.yandex.net", "Яндекс"),
    ("_spf.mail.ru", "Mail.ru"), ("sendgrid.net", "SendGrid"), ("mailgun.org", "Mailgun"), ("amazonses.com", "Amazon SES"),
    ("servers.mcsv.net", "Mailchimp"), ("mandrillapp.com", "Mandrill"), ("zendesk.com", "Zendesk"), ("hubspot", "HubSpot"),
    ("exacttarget", "Salesforce Marketing Cloud"), ("_spf.salesforce.com", "Salesforce"), ("unisender", "UniSender"),
    ("sendpulse", "SendPulse"), ("mindbox", "Mindbox"), ("zoho", "Zoho"), ("mailjet", "Mailjet"),
    ("sparkpostmail", "SparkPost"), ("postmarkapp", "Postmark"), ("freshdesk", "Freshdesk"), ("atlassian", "Atlassian"),
    ("intercom", "Intercom"), ("bitrix24", "Битрикс24"), ("dashamail", "DashaMail"), ("esputnik", "eSputnik"),
    ("mailchannels", "MailChannels"), ("smtp.bz", "SMTP.bz"), ("notisend", "Notisend"), ("protonmail.ch", "Proton"),
    ("messagingengine.com", "Fastmail"), ("secureserver.net", "GoDaddy"), ("spf.mandrillapp", "Mandrill"),
]


def _email(q):
    e = q.strip().lower().strip("<>").replace("mailto:", "")
    m = RE_MAIL.match(e)
    if not m:
        raise ValueError("Это не похоже на email. Пример: ivan.petrov@example.com")
    return e, m.group(1), m.group(2)


def _domain_of(q):
    q = q.strip().lower()
    return q.split("@")[-1].strip(".") if "@" in q else T._host(q)


def _mx(domain):
    out = []
    for r in T._doh(domain, "MX"):
        parts = r.split()
        if len(parts) == 2 and parts[0].isdigit():
            out.append((int(parts[0]), parts[1].rstrip(".").lower()))
    return sorted(out)


def _txt(name):
    return [t.replace('" "', "").strip('"') for t in T._doh(name, "TXT")]


def _provider(mx_hosts):
    for host in mx_hosts:
        for pat, name in MX_PROVIDERS:
            if re.search(pat, host):
                return name
    return "собственный сервер или неизвестный хостинг" if mx_hosts else None


def _domain_class(domain):
    if domain in ALIAS:
        return "алиас-сервис", ALIAS[domain]
    if domain in DISPOSABLE or any(domain.endswith("." + d) for d in DISPOSABLE):
        return "одноразовая почта", None
    if domain in FREE or re.match(r"^(yahoo|hotmail|outlook|live|gmx)\.", domain):
        return "бесплатный почтовый сервис", None
    return "корпоративный или личный домен", None


def _spf(domain):
    rec = next((t for t in _txt(domain) if t.lower().startswith("v=spf1")), None)
    services = sorted({name for key, name in SPF_SERVICES if rec and key in rec.lower()})
    return rec, services


def _dmarc(domain):
    rec = next((t for t in _txt("_dmarc." + domain) if t.lower().startswith("v=dmarc1")), None)
    pol = re.search(r"\bp=(\w+)", rec or "", re.I)
    return rec, (pol.group(1).lower() if pol else None)


def _http_status(url, timeout=10):
    try:
        status, _, final, _ = T._get(url, timeout=timeout, max_bytes=2048, retries=0)
        return status, final
    except urllib.error.HTTPError as e:
        return e.code, url
    except Exception:
        return None, url


def _normalize(local, domain):
    """Канонический адрес: правила конкретных провайдеров, остальное — как есть."""
    rules = []
    base = local.split("+", 1)[0] if "+" in local else local
    if "+" in local:
        rules.append(f"метка «+{local.split('+', 1)[1]}» отброшена: письма с ней приходят в тот же ящик")
    canon_domain = domain
    for g in DOMAIN_GROUPS:
        if domain in g:
            canon_domain = sorted(g, key=lambda d: (len(d), d))[0] if "gmail.com" not in g else "gmail.com"
            if canon_domain != domain:
                rules.append(f"{domain} и {canon_domain} — один и тот же ящик")
    if canon_domain == "gmail.com" and "." in base:
        base = base.replace(".", "")
        rules.append("точки в Gmail не учитываются")
    if canon_domain in ("yandex.ru", "ya.ru") and "-" in base:
        base = base.replace("-", ".")
        rules.append("в Яндексе дефис и точка в логине равнозначны")
    return f"{base}@{canon_domain}", rules


def _local_hints(local):
    base = local.split("+", 1)[0]
    hints = []
    if base in ROLE or base.split(".")[0] in ROLE:
        hints.append("ролевой адрес (отдел или должность, а не человек)")
    toks = [t for t in re.split(r"[._\-\d]+", base) if t]
    alpha = [t for t in toks if t.isalpha()]
    if len(alpha) >= 2 and all(len(t) >= 2 for t in alpha[:2]):
        hints.append(f"похоже на имя и фамилию: {' '.join(t.capitalize() for t in alpha[:2])}")
    elif len(alpha) == 2 and len(alpha[0]) == 1:
        hints.append(f"похоже на инициал и фамилию: {alpha[0].upper()}. {alpha[1].capitalize()}")
    for m in re.finditer(r"(?<!\d)(19[4-9]\d|20[0-2]\d)(?!\d)", base):
        hints.append(f"возможно, год рождения или регистрации: {m.group(1)}")
    m = re.search(r"(?<!\d)(\d{2})$", base)
    if m and not re.search(r"\d{3,}$", base):
        hints.append(f"две цифры в конце ({m.group(1)}) часто означают год или день рождения")
    if "+" in local:
        hints.append(f"метка «+{local.split('+', 1)[1]}» показывает, где адрес оставляли (сервис или рассылка)")
    return hints


def _gravatar_exists(email):
    st, _ = _http_status(f"https://www.gravatar.com/avatar/{hashlib.md5(email.encode()).hexdigest()}?d=404&s=80")
    return st == 200


def _engines(q):
    e = urllib.parse.quote(q)
    return {"Google": f"https://www.google.com/search?q={e}", "Яндекс": f"https://yandex.ru/search/?text={e}",
            "Bing": f"https://www.bing.com/search?q={e}", "DuckDuckGo": f"https://duckduckgo.com/?q={e}"}


# =============================================================== EMAIL
def email_profile(q):
    """Полный профиль адреса одним запуском."""
    email, local, domain = _email(q)
    canon, rules = _normalize(local, domain)
    cls, alias = _domain_class(domain)
    mx = _mx(domain)
    hosts = [h for _, h in mx]
    spf, senders = _spf(domain)
    _, dmarc = _dmarc(domain)
    grav = _gravatar_exists(email)
    reg = None
    if cls.startswith("корпоратив"):
        try:
            reg = (T.rdap(domain).get("events") or {}).get("registration")
        except Exception:
            reg = None
    concl = []
    if not mx:
        concl.append("У домена нет MX-записей: письма на этот адрес не доставляются")
    if cls == "одноразовая почта":
        concl.append("Одноразовый адрес: обычно его создают на несколько минут, владельца по нему не найти")
    if alias:
        concl.append(f"Адрес-прокладка {alias}: настоящий ящик скрыт")
    if reg and reg[:4].isdigit() and datetime.date.today().year - int(reg[:4]) < 1:
        concl.append(f"Домен моложе года (зарегистрирован {reg[:10]})")
    if grav:
        concl.append("Есть аватар Gravatar: запустите «Gravatar по email», там бывают имя и ссылки на профили")
    return {
        "Адрес": email, "Канонический адрес": canon, "Правила нормализации": rules or ["нет особых правил"],
        "Домен": domain, "Класс домена": cls + (f" ({alias})" if alias else ""),
        "Почтовый провайдер": _provider(hosts) or "нет MX — почта не принимается",
        "MX": [f"{p} {h}" for p, h in mx], "Сервисы рассылки (по SPF)": senders or ["не видно"],
        "SPF": "есть" if spf else "нет", "DMARC": dmarc or "нет",
        "Gravatar": "есть" if grav else "нет", "Домен зарегистрирован": reg[:10] if reg else "—",
        "Подсказки из имени ящика": _local_hints(local) or ["ничего примечательного"],
        "Выводы": concl or ["Адрес технически рабочий, явных признаков подделки нет"],
    }


def email_normalize(q):
    email, local, domain = _email(q)
    canon, rules = _normalize(local, domain)
    same = sorted(next((g for g in DOMAIN_GROUPS if domain in g), {domain}))
    base = canon.split("@")[0]
    variants = [f"{base}@{d}" for d in same]
    if canon.endswith("@gmail.com") and 2 < len(base) <= 12:
        variants += [f"{base[:i]}.{base[i:]}@gmail.com" for i in range(1, min(len(base), 6))]
    return {"Адрес": email, "Канонический адрес": canon, "Правила": rules or ["адрес уже в каноническом виде"],
            "Тот же ящик (варианты записи)": sorted(set(variants)) or [canon],
            "Зачем": "Ищите в утечках и на сайтах канонический адрес и его варианты: человек мог оставлять разные записи одного ящика"}


def email_provider(q):
    domain = _domain_of(q)
    mx = _mx(domain)
    spf, senders = _spf(domain)
    rows = []
    for p, h in mx:
        rows.append({"Приоритет": p, "Сервер": h, "Провайдер": _provider([h]) or "неизвестно"})
    gateways = [r["Провайдер"] for r in rows if "фильтр" in r["Провайдер"]]
    return {"Домен": domain, "Принимает почту": _provider([h for _, h in mx]) or "почта не принимается (нет MX)",
            "MX-серверы": rows, "Фильтр почты перед ящиком": gateways or ["не обнаружен"],
            "Через какие сервисы шлёт письма (SPF)": senders or ["не видно"], "SPF": spf or "нет"}


def email_disposable(q):
    domain = _domain_of(q)
    cls, alias = _domain_class(domain)
    reasons = []
    if cls == "одноразовая почта":
        reasons.append("домен в списке сервисов одноразовой почты")
    mx = [h for _, h in _mx(domain)]
    if any(re.search(r"mailinator|guerrilla|yopmail|temp-?mail|10minute|dropmail|1secmail|mail\.tm", h) for h in mx):
        reasons.append("MX указывает на инфраструктуру одноразовой почты")
    reg = None
    if cls.startswith("корпоратив"):
        try:
            reg = (T.rdap(domain).get("events") or {}).get("registration")
        except Exception:
            pass
        if reg:
            age = (datetime.date.today() - datetime.date.fromisoformat(reg[:10])).days
            if age < 60:
                reasons.append(f"домен зарегистрирован {age} дн. назад — так часто выглядят разовые адреса")
    verdict = ("одноразовый" if reasons else "алиас (адрес-прокладка)" if alias else "обычный")
    return {"Домен": domain, "Вердикт": verdict, "Класс домена": cls + (f" ({alias})" if alias else ""),
            "Причины": reasons or ["признаков одноразовой почты нет"], "MX": mx or ["нет"],
            "Домен зарегистрирован": reg[:10] if reg else "—"}


def email_local(q):
    email, local, domain = _email(q)
    base = local.split("+", 1)[0]
    role = base in ROLE or base.split(".")[0] in ROLE
    toks = [t for t in re.split(r"[._\-]+", base) if t]
    return {"Адрес": email, "Тип": "ролевой (отдел, должность)" if role else "личный",
            "Части имени ящика": toks, "Цифры": re.findall(r"\d+", base) or ["нет"],
            "Подсказки": _local_hints(local) or ["ничего примечательного"],
            "Возможные ники для поиска": _nick_candidates(local)[:8]}


def _nick_candidates(local):
    base = local.split("+", 1)[0].lower()
    out = [base, re.sub(r"[._\-]", "", base), base.replace(".", "_"), re.sub(r"\d+$", "", base)]
    toks = [t for t in re.split(r"[._\-\d]+", base) if t]
    if len(toks) >= 2:
        out += [toks[0] + toks[1], toks[1] + toks[0], toks[0][0] + toks[1], toks[0] + "_" + toks[1]]
    seen, res = set(), []
    for n in out:
        n = n.strip("._-")
        if len(n) >= 3 and n not in seen:
            seen.add(n)
            res.append(n)
    return res


def email_gravatar(q):
    email, _, _ = _email(q)
    md5 = hashlib.md5(email.encode()).hexdigest()
    sha = hashlib.sha256(email.encode()).hexdigest()
    exists = _gravatar_exists(email)
    out = {"Адрес": email, "MD5": md5, "SHA-256": sha, "Аватар": "есть" if exists else "нет",
           "Картинка": f"https://www.gravatar.com/avatar/{md5}?s=400"}
    if not exists:
        out["Итог"] = "Аватара Gravatar для этого адреса нет"
        return out
    try:
        j = T._get_json(f"https://en.gravatar.com/{md5}.json", timeout=12)
        e = (j.get("entry") or [{}])[0]
        out["Профиль"] = e.get("profileUrl")
        out["Имя"] = e.get("displayName") or (e.get("name") or {}).get("formatted")
        out["Ник"] = e.get("preferredUsername")
        out["О себе"] = e.get("aboutMe")
        out["Место"] = e.get("currentLocation")
        out["Привязанные аккаунты"] = [f"{a.get('shortname') or a.get('domain')}: {a.get('url')}" for a in e.get("accounts", [])] or ["нет"]
        out["Ссылки"] = [u.get("value") for u in e.get("urls", []) if u.get("value")] or ["нет"]
    except Exception:
        out["Профиль"] = "публичного профиля нет (только аватар)"
    return out


def email_libravatar(q):
    email, _, _ = _email(q)
    md5 = hashlib.md5(email.encode()).hexdigest()
    st, final = _http_status(f"https://seccdn.libravatar.org/avatar/{md5}?d=404&s=80")
    found = st == 200 and "gravatar" not in final
    via_grav = st == 200 and "gravatar" in final
    return {"Адрес": email, "Libravatar": "есть свой аватар" if found else "через Gravatar" if via_grav else "нет",
            "Картинка": f"https://seccdn.libravatar.org/avatar/{md5}?s=400",
            "Пояснение": "Libravatar — открытая замена Gravatar, ей пользуются разработчики свободного ПО (Fedora, Debian, Mozilla)"}


def _pgp_uids(armored):
    """User ID из ASCII-armored ключа OpenPGP (разбор пакетов без сторонних библиотек)."""
    body = "\n".join(l for l in armored.splitlines() if l and not l.startswith(("-----", "=")) and ":" not in l)
    try:
        data = base64.b64decode(body)
    except Exception:
        return []
    uids, i = [], 0
    while i < len(data):
        b = data[i]
        if not b & 0x80:
            break
        if b & 0x40:                                    # новый формат
            tag, i = b & 0x3F, i + 1
            l1 = data[i]
            if l1 < 192:
                ln, i = l1, i + 1
            elif l1 < 224:
                ln, i = ((l1 - 192) << 8) + data[i + 1] + 192, i + 2
            else:
                ln, i = int.from_bytes(data[i + 1:i + 5], "big"), i + 5
        else:                                           # старый формат
            tag, lt, i = (b >> 2) & 0x0F, b & 3, i + 1
            n = {0: 1, 1: 2, 2: 4}.get(lt, 0)
            ln, i = int.from_bytes(data[i:i + n], "big"), i + n
        if tag == 13:
            uids.append(data[i:i + ln].decode("utf-8", "replace"))
        i += ln
    return uids


def email_pgp(q):
    email, _, _ = _email(q)
    keys = []
    try:
        _, _, _, data = T._get("https://keyserver.ubuntu.com/pks/lookup?op=index&options=mr&search="
                               + urllib.parse.quote(email), timeout=15, retries=0)
        cur = None
        for line in data.decode("utf-8", "replace").splitlines():
            f = line.split(":")
            if f[0] == "pub" and len(f) > 4:
                created = datetime.datetime.fromtimestamp(int(f[4]), datetime.timezone.utc).date().isoformat() if f[4].isdigit() else ""
                cur = {"Сервер": "keyserver.ubuntu.com", "Ключ": f[1][-16:].upper(), "Создан": created,
                       "Длина": f[3], "User ID": []}
                keys.append(cur)
            elif f[0] == "uid" and cur is not None:
                cur["User ID"].append(urllib.parse.unquote(f[1]))
    except urllib.error.HTTPError:
        pass
    except Exception as e:
        keys.append({"Сервер": "keyserver.ubuntu.com", "Ошибка": str(e)[:120]})
    try:
        _, _, _, data = T._get("https://keys.openpgp.org/vks/v1/by-email/" + urllib.parse.quote(email), timeout=15, retries=0)
        uids = _pgp_uids(data.decode("utf-8", "replace"))
        keys.append({"Сервер": "keys.openpgp.org (адрес подтверждён владельцем)", "User ID": uids or ["есть ключ"]})
    except urllib.error.HTTPError:
        pass
    except Exception:
        pass
    others = sorted({m.lower() for k in keys for u in k.get("User ID", []) for m in re.findall(r"[\w.+\-]+@[\w.\-]+", u)} - {email})
    return {"Адрес": email, "Найдено ключей": len([k for k in keys if "Ошибка" not in k]), "Ключи": keys or ["ключей нет"],
            "Другие адреса в тех же ключах": others or ["нет"],
            "Пояснение": "В PGP-ключе обычно указано настоящее имя и другие адреса владельца"}


def email_github(q):
    email, _, _ = _email(q)
    h = {"Accept": "application/vnd.github+json"}
    if T.key("github"):
        h["Authorization"] = "Bearer " + T.key("github")
    users, commits, names, err = [], [], set(), None
    try:
        j = T._get_json("https://api.github.com/search/users?q=" + urllib.parse.quote(f"{email} in:email"), headers=h, timeout=15)
        users = [{"Логин": u.get("login"), "Профиль": u.get("html_url")} for u in j.get("items", [])[:5]]
    except Exception as e:
        err = str(e)[:120]
    try:
        j = T._get_json("https://api.github.com/search/commits?per_page=30&q=" + urllib.parse.quote(f"author-email:{email}"),
                        headers=h, timeout=15)
        for it in j.get("items", []):
            c = it.get("commit", {}).get("author", {})
            names.add(c.get("name"))
            commits.append({"Репозиторий": (it.get("repository") or {}).get("full_name"), "Автор": c.get("name"),
                            "Дата": (c.get("date") or "")[:10],
                            "Аккаунт": (it.get("author") or {}).get("login") or "не привязан", "Коммит": it.get("html_url")})
        total = j.get("total_count", 0)
    except Exception as e:
        total, err = 0, (err or "") + " " + str(e)[:120]
    logins = sorted({c["Аккаунт"] for c in commits if c["Аккаунт"] != "не привязан"} | {u["Логин"] for u in users})
    out = {"Адрес": email, "Аккаунты GitHub": logins or ["не найдены"], "Имена в коммитах": sorted(n for n in names if n) or ["нет"],
           "Коммитов в поиске GitHub (с форками и зеркалами)": total, "Последние коммиты": commits[:12] or ["нет"]}
    if err and not commits and not users:
        out["Ошибка"] = err.strip() + (" (добавьте GitHub token в настройках: лимит без ключа — 10 поисков в минуту)" if "403" in err else "")
    return out


def email_fediverse(q):
    email, local, domain = _email(q)
    url = f"https://{domain}/.well-known/webfinger?resource=" + urllib.parse.quote(f"acct:{local}@{domain}")
    try:
        j = T._get_json(url, timeout=12)
    except urllib.error.HTTPError as e:
        return {"Адрес": email, "Fediverse": "аккаунт не найден" if e.code == 404 else f"сервер ответил {e.code}",
                "Пояснение": "Если домен — сервер Mastodon, Misskey или Pleroma, адрес вида ник@сервер — это аккаунт в Fediverse"}
    except Exception:
        return {"Адрес": email, "Fediverse": "домен не отвечает на WebFinger — это не сервер Fediverse"}
    links = {l.get("rel", "").split("/")[-1] or l.get("type", ""): l.get("href") for l in j.get("links", []) if l.get("href")}
    return {"Адрес": email, "Fediverse": "аккаунт есть", "Субъект": j.get("subject"),
            "Профиль": links.get("profile-page") or next((v for v in links.values() if v.startswith("http")), None),
            "Ссылки": [f"{k}: {v}" for k, v in links.items()], "Другие имена": j.get("aliases", [])}


def email_domain(q):
    domain = _domain_of(q)
    out = {"Домен": domain, "Класс": _domain_class(domain)[0]}
    try:
        r = T.rdap(domain)
        ev = r.get("events") or {}
        out.update({"Зарегистрирован": (ev.get("registration") or "—")[:10], "Истекает": (ev.get("expiration") or "—")[:10],
                    "Изменён": (ev.get("last changed") or "—")[:10], "Статус": r.get("status") or [],
                    "Участники": r.get("entities") or []})
        reg = ev.get("registration")
        if reg:
            out["Возраст, дней"] = (datetime.date.today() - datetime.date.fromisoformat(reg[:10])).days
    except Exception as e:
        out["RDAP"] = f"нет данных ({str(e)[:80]})"
    a = T._doh(domain, "A")
    out["Сайт"] = f"https://{domain}" if a else "у домена нет сайта (нет A-записи)"
    out["IP сайта"] = a or ["нет"]
    out["Почтовый провайдер"] = _provider([h for _, h in _mx(domain)]) or "почта не принимается"
    return out


def email_dnsbl(q):
    domain = _domain_of(q)
    lists = [("Spamhaus DBL", "dbl.spamhaus.org"), ("SURBL", "multi.surbl.org"), ("URIBL", "multi.uribl.com")]
    rows = []
    for name, zone in lists:
        try:
            ip = socket.gethostbyname(f"{domain}.{zone}")
            if ip.startswith("127.255.255.") or ip == "127.0.0.1":
                verdict = "сервис отклонил запрос (часто так бывает с публичными DNS)"
            else:
                verdict = f"в списке ({ip})"
        except socket.gaierror:
            verdict = "нет в списке"
        except Exception as e:
            verdict = f"ошибка: {str(e)[:60]}"
        rows.append({"Список": name, "Результат": verdict})
    bad = [r["Список"] for r in rows if r["Результат"].startswith("в списке")]
    return {"Домен": domain, "Итог": f"домен в чёрных списках: {', '.join(bad)}" if bad else "в чёрных списках не найден",
            "Проверки": rows}


def email_infra(q):
    domain = _domain_of(q)
    bimi = next((t for t in _txt("default._bimi." + domain) if "v=bimi1" in t.lower()), None)
    logo = re.search(r"l=([^;\s]+)", bimi or "")
    sts = next((t for t in _txt("_mta-sts." + domain) if "v=stsv1" in t.lower()), None)
    policy = None
    if sts:
        try:
            _, _, _, data = T._get(f"https://mta-sts.{domain}/.well-known/mta-sts.txt", timeout=10, max_bytes=4000, retries=0)
            policy = data.decode("utf-8", "replace").strip().replace("\r", "").split("\n")
        except Exception:
            policy = ["политика объявлена, но файл недоступен"]
    tlsrpt = next((t for t in _txt("_smtp._tls." + domain) if "v=tlsrptv1" in t.lower()), None)
    sels = ["google", "selector1", "selector2", "default", "mail", "dkim", "k1", "s1", "s2", "yandex", "mailru",
            "smtp", "mx", "zoho", "protonmail", "fm1", "sendgrid", "mandrill", "mailjet", "everlytickey1"]
    found = [s for s, r, e in T.pmap(lambda s: _txt(f"{s}._domainkey.{domain}"), sels, workers=10)
             if r and any("p=" in t for t in r)]
    return {"Домен": domain, "BIMI (логотип в почте)": bimi or "нет", "Логотип": logo.group(1) if logo else "—",
            "MTA-STS": sts or "нет", "Политика MTA-STS": policy or ["—"], "TLS-RPT": tlsrpt or "нет",
            "Найденные DKIM-селекторы": sorted(found) or ["стандартные не найдены"],
            "Пояснение": "Селекторы DKIM подсказывают, какие сервисы отправляют письма от имени домена"}


def email_hashes(q):
    email, local, domain = _email(q)
    canon, _ = _normalize(local, domain)
    out = {}
    for label, v in (("Адрес", email), ("Канонический адрес", canon)):
        out[label] = {"значение": v, "MD5": hashlib.md5(v.encode()).hexdigest(), "SHA-1": hashlib.sha1(v.encode()).hexdigest(),
                      "SHA-256": hashlib.sha256(v.encode()).hexdigest()}
    out["Где пригодится"] = ["MD5 и SHA-256 — ключи Gravatar и Libravatar", "хэши email встречаются в утечках и рекламных выгрузках"]
    return out


_RU = {"а": "a", "б": "b", "в": "v", "г": "g", "д": "d", "е": "e", "ё": "e", "ж": "zh", "з": "z", "и": "i", "й": "y",
       "к": "k", "л": "l", "м": "m", "н": "n", "о": "o", "п": "p", "р": "r", "с": "s", "т": "t", "у": "u", "ф": "f",
       "х": "kh", "ц": "ts", "ч": "ch", "ш": "sh", "щ": "shch", "ъ": "", "ы": "y", "ь": "", "э": "e", "ю": "yu", "я": "ya",
       "ә": "a", "ғ": "g", "қ": "k", "ң": "n", "ө": "o", "ұ": "u", "ү": "u", "һ": "h", "і": "i"}
_RU_ALT = {"х": ["h", "kh", "x"], "й": ["y", "i", "j"], "ж": ["zh", "j"], "ц": ["ts", "c", "tz"], "ю": ["yu", "iu", "ju"],
           "я": ["ya", "ia", "ja"], "щ": ["shch", "sch"], "ё": ["e", "yo"], "е": ["e", "ye"], "ч": ["ch"], "ш": ["sh"],
           "кс": ["ks", "x"]}


def _lat(word, variant=0):
    w = word.lower()
    if not re.search("[а-яёәғқңөұүһі]", w):
        return w
    out, i = "", 0
    while i < len(w):
        if w[i:i + 2] == "кс" and variant:
            out += "x"
            i += 2
            continue
        ch = w[i]
        alts = _RU_ALT.get(ch)
        out += alts[min(variant, len(alts) - 1)] if alts else _RU.get(ch, ch)
        i += 1
    return re.sub(r"[^a-z0-9]", "", out)


def _name_latin_variants(word):
    return sorted({_lat(word, v) for v in range(3)} - {""})


def email_permute(q):
    parts = q.replace(",", " ").split()
    domain = next((p.lower().lstrip("@") for p in parts if "." in p), None)
    names = [p for p in parts if "." not in p]
    if not domain or len(names) < 1:
        raise ValueError("Введите имя, фамилию и домен: «Иван Петров example.com»")
    first = _name_latin_variants(names[0])
    last = _name_latin_variants(names[1]) if len(names) > 1 else [""]
    cands = []
    for f in first:
        for l in last:
            pats = [f] if not l else [f"{f}.{l}", f"{f}{l}", f"{f[0]}{l}", f"{f[0]}.{l}", f"{f}_{l}", f"{f}-{l}", f"{l}.{f}",
                                       f"{l}{f}", f"{l}", f"{f}", f"{l}{f[0]}", f"{l}.{f[0]}", f"{f}{l[0]}", f"{f}.{l[0]}"]
            cands += [f"{p}@{domain}" for p in pats]
    cands = list(dict.fromkeys(cands))[:60]
    mx = _mx(domain)
    grav = {c for c, r, e in T.pmap(_gravatar_exists, cands, workers=12) if r}
    return {"Домен": domain, "Почта на домене": _provider([h for _, h in mx]) or "почта не принимается (нет MX)",
            "Варианты": [f"{c}  · есть Gravatar" if c in grav else c for c in cands],
            "С аватаром Gravatar": sorted(grav) or ["ни у одного варианта"],
            "Пояснение": "Существование ящика Provenio не проверяет: это делается только через почтовый сервер, а такие проверки здесь не выполняются. Вариант с Gravatar точно кем-то использовался"}


def email_dorks(q):
    email, local, domain = _email(q)
    qs = [f'"{email}"', f'"{email}" -site:{domain}', f'"{email}" site:pastebin.com OR site:ghostbin.com OR site:rentry.co',
          f'"{email}" site:github.com OR site:gitlab.com', f'"{email}" filetype:pdf OR filetype:doc OR filetype:xls',
          f'"{email}" site:vk.com OR site:ok.ru OR site:facebook.com', f'"{email}" site:linkedin.com',
          f'"{local}" "{domain}"', f'"{local.split("+")[0]}"']
    return {"Адрес": email, "Запросы": [{"Запрос": x, **_engines(x)} for x in qs]}


POPULAR = ["GitHub", "GitLab", "Instagram", "Twitter", "Reddit", "Telegram", "VK", "TikTok", "YouTube", "Twitch",
           "Pinterest", "Medium", "Habr", "Steam", "SoundCloud", "Spotify", "Behance", "Dribbble", "DeviantART",
           "Flickr", "Vimeo", "Patreon", "Keybase", "Docker Hub", "npm", "PyPI", "Codeforces", "LeetCode", "HackerOne",
           "Bitbucket", "Kaggle", "Duolingo", "Chess", "Lichess", "Linktree", "Gravatar", "Pikabu", "Livejournal",
           "Trello", "Wattpad", "Replit", "Codepen", "Tumblr", "Mastodon", "Bluesky", "Threads", "Snapchat", "OK"]


def _popular_sites():
    db = T.load_sites()
    low = {k.lower(): k for k in db}
    return [low[n.lower()] for n in POPULAR if n.lower() in low]


def email_to_username(q, job=None):
    email, local, _ = _email(q)
    cands = _nick_candidates(local)
    nick = cands[0]
    sites = _popular_sites()
    r = T.username_search(nick, sites=sites, job=job)
    return {"Адрес": email, "Проверенный ник": nick, "Другие варианты ника": cands[1:] or ["нет"],
            "Проверено сайтов": r.get("checked"), "Найдено": r.get("found") or ["не найдено"],
            "Недостоверные": r.get("unreliable") or ["нет"],
            "Пояснение": "Совпадение ника не доказывает, что это тот же человек: откройте профили и сравните"}


# =============================================================== ТЕЛЕФОН
CC = dict(T._PHONE_CC)
CC.update({"36": "Венгрия", "350": "Гибралтар", "354": "Исландия", "355": "Албания", "356": "Мальта", "357": "Кипр",
           "377": "Монако", "382": "Черногория", "383": "Косово", "385": "Хорватия", "387": "Босния и Герцеговина",
           "389": "Северная Македония", "966": "Саудовская Аравия", "965": "Кувейт", "974": "Катар", "973": "Бахрейн",
           "968": "Оман", "962": "Иордания", "961": "Ливан", "963": "Сирия", "964": "Ирак", "967": "Йемен",
           "970": "Палестина", "976": "Монголия", "977": "Непал", "880": "Бангладеш", "855": "Камбоджа", "856": "Лаос",
           "853": "Макао", "234": "Нигерия", "254": "Кения", "251": "Эфиопия", "255": "Танзания", "256": "Уганда",
           "233": "Гана", "216": "Тунис", "218": "Ливия", "221": "Сенегал", "225": "Кот-д'Ивуар", "237": "Камерун",
           "243": "ДР Конго", "244": "Ангола", "260": "Замбия", "263": "Зимбабве", "591": "Боливия", "593": "Эквадор",
           "595": "Парагвай", "598": "Уругвай", "506": "Коста-Рика", "507": "Панама", "502": "Гватемала",
           "503": "Сальвадор", "504": "Гондурас", "505": "Никарагуа", "509": "Гаити", "992": "Таджикистан",
           "993": "Туркменистан"})
NAT_LEN = {"7": (10,), "380": (9,), "375": (9,), "998": (9,), "996": (9,), "992": (9,), "993": (8,), "994": (9,),
           "374": (8,), "995": (9,), "373": (8,), "1": (10,), "44": (9, 10), "49": tuple(range(6, 14)), "33": (9,),
           "39": tuple(range(6, 12)), "34": (9,), "90": (10,), "48": (9,), "86": (11,), "91": (10,), "971": (8, 9),
           "972": (8, 9), "370": (8,), "371": (8,), "372": (7, 8), "358": tuple(range(5, 11))}
EU_DST = {"44", "49", "33", "34", "39", "31", "32", "48", "420", "421", "46", "47", "45", "358", "30", "351", "353", "43",
          "41", "40", "359", "36", "370", "371", "372", "380", "373", "385", "386", "381", "352", "356", "357"}
TZ = {"7": None, "380": 2, "375": 3, "998": 5, "996": 6, "992": 5, "993": 5, "994": 4, "374": 4, "995": 4, "373": 2,
      "44": 0, "49": 1, "33": 1, "34": 1, "39": 1, "31": 1, "32": 1, "48": 1, "420": 1, "421": 1, "46": 1, "47": 1, "45": 1,
      "358": 2, "30": 2, "351": 0, "353": 0, "43": 1, "41": 1, "40": 2, "359": 2, "36": 1, "370": 2, "371": 2, "372": 2,
      "90": 3, "972": 2, "971": 4, "966": 3, "974": 3, "965": 3, "86": 8, "81": 9, "82": 9, "91": 5.5, "92": 5, "84": 7,
      "66": 7, "65": 8, "60": 8, "62": 7, "63": 8, "852": 8, "886": 8, "20": 2, "27": 2, "234": 1, "254": 3, "98": 3.5,
      "93": 4.5, "976": 8, "977": 5.75, "880": 6, "385": 1, "386": 1, "381": 1, "352": 1, "356": 1, "357": 2}
RU_TZ = [(2, "калининград"), (4, "самар|удмурт|ульянов|саратов|астрахан"),
         (5, "башкор|челяб|курган|свердлов|екатеринб|тюмен|ханты|ямал|оренбург|перм"), (6, "омск"),
         (7, "алтай|новосиб|томск|кемеров|кузбасс|красноярск|хакас|тыва|тува"), (8, "иркут|бурят"),
         (9, "забайкал|чита|якут|саха|амур"), (10, "примор|владивосток|хабаров|еврейск"), (11, "магадан|сахалин"),
         (12, "камчат|чукот")]
OPERATORS = {   # исходное выделение префиксов; после переноса номера оператор может быть другим
    "7": {"700": "Altel (Tele2)", "708": "Altel (Tele2)", "701": "Kcell / Activ", "702": "Kcell / Activ",
          "775": "Kcell / Activ", "778": "Kcell / Activ", "705": "Beeline KZ", "771": "Beeline KZ", "776": "Beeline KZ",
          "777": "Beeline KZ", "707": "Tele2 KZ", "747": "Tele2 KZ"},
    "998": {"90": "Beeline UZ", "91": "Beeline UZ", "93": "Ucell", "94": "Ucell", "88": "Mobiuz", "97": "Mobiuz",
            "95": "Uzmobile", "99": "Uzmobile", "77": "Uzmobile", "33": "Humans", "98": "Perfectum"},
    "996": {"55": "MegaCom", "75": "MegaCom", "99": "MegaCom", "77": "Beeline KG", "22": "Beeline KG", "70": "O!", "50": "O!"},
    "375": {"25": "life:)", "33": "МТС", "44": "A1", "291": "A1", "293": "A1", "296": "A1", "299": "A1",
            "292": "МТС", "295": "МТС", "297": "МТС", "298": "МТС"},
    "380": {"50": "Vodafone", "66": "Vodafone", "95": "Vodafone", "99": "Vodafone", "67": "Kyivstar", "68": "Kyivstar",
            "96": "Kyivstar", "97": "Kyivstar", "98": "Kyivstar", "63": "lifecell", "73": "lifecell", "93": "lifecell"},
    "994": {"50": "Azercell", "51": "Azercell", "55": "Bakcell", "99": "Bakcell", "70": "Nar", "77": "Nar"},
}
RU_DEF = {**{str(c): "Билайн" for c in (903, 905, 906, 909, 960, 961, 962, 963, 964, 965, 966, 967, 968)},
          **{str(c): "МТС" for c in list(range(910, 920)) + list(range(980, 990)) + [978]},
          **{str(c): "МегаФон" for c in range(920, 940)},
          **{str(c): "Tele2 (t2)" for c in (900, 901, 902, 904, 908, 950, 951, 952, 953, 958, 977)}, "999": "Yota"}


def _parse_phone(q):
    raw = q.strip()
    intl = raw.startswith("+") or raw.startswith("00")
    d = re.sub(r"\D", "", raw)
    if raw.startswith("00"):
        d = d[2:]
    assumed = None
    if not intl:
        if len(d) == 11 and d[0] == "8":
            d, assumed = "7" + d[1:], "11 цифр с 8 в начале — считаю номером России или Казахстана (+7)"
        elif len(d) == 10 and d[0] == "9":
            d, assumed = "7" + d, "10 цифр с 9 — считаю мобильным номером России (+7)"
        elif len(d) == 10 and d[0] == "7" and d[1] in "0478":
            d, assumed = "7" + d, "10 цифр с 70x/747/77x — считаю мобильным номером Казахстана (+7)"
    if not 7 <= len(d) <= 15:
        raise ValueError("Номер должен содержать от 7 до 15 цифр. Пример: +7 999 123-45-67")
    cc = next((d[:n] for n in (3, 2, 1) if d[:n] in CC), None)
    nat = d[len(cc):] if cc else d
    country = CC.get(cc) if cc else None
    if cc == "7":
        country = "Казахстан" if nat[:1] in "67" else "Россия" if nat[:1] in "3489" else "Россия или Казахстан"
    lens = NAT_LEN.get(cc)
    valid = (len(nat) in lens) if lens else 6 <= len(nat) <= 13
    return {"digits": d, "cc": cc, "nat": nat, "country": country, "e164": "+" + d, "assumed": assumed,
            "valid": valid, "expected": lens}


def _ptype(p):
    cc, n = p["cc"], p["nat"]
    if cc == "7" and p["country"] == "Россия":
        if n.startswith("800"):
            return "бесплатный (8-800)"
        if n.startswith("809"):
            return "платный (8-809, звонок может стоить дорого)"
        return "мобильный" if n[:1] == "9" else "стационарный (код города)"
    if cc == "7" and p["country"] == "Казахстан":
        if n.startswith("800"):
            return "бесплатный (8-800)"
        return "мобильный" if n[:2] in ("70", "77") or n.startswith("747") else "стационарный"
    if cc == "1":
        if n[:3] in ("800", "833", "844", "855", "866", "877", "888"):
            return "бесплатный (toll-free)"
        return "платный (900)" if n.startswith("900") else "мобильный или стационарный (в США по номеру не различить)"
    if cc == "44":
        if n.startswith("7") and not n.startswith(("70", "76")):
            return "мобильный"
        if n.startswith(("800", "808")):
            return "бесплатный"
        return "платный" if n.startswith("9") else "стационарный" if n[:1] in "12" else "негеографический"
    if cc == "49":
        return "мобильный" if n[:2] in ("15", "16", "17") else "бесплатный" if n.startswith("800") else \
            "платный" if n.startswith("900") else "стационарный"
    if cc == "380":
        return "мобильный" if n[:2] in ("39", "50", "63", "66", "67", "68", "73", "89", "91", "92", "93", "94", "95", "96",
                                         "97", "98", "99") else "стационарный"
    if cc == "375":
        return "мобильный" if n[:2] in ("25", "29", "33", "44") else "бесплатный" if n.startswith("800") else \
            "платный" if n.startswith("902") else "стационарный"
    if cc == "998":
        return "мобильный" if n[:2] in ("90", "91", "93", "94", "95", "97", "98", "99", "33", "88", "77", "50", "20") else "стационарный"
    if cc in OPERATORS:
        return "мобильный" if _operator(p) else "стационарный или неизвестный"
    return "неизвестно (для этой страны нет таблицы префиксов)"


def _operator(p):
    if p["cc"] == "7" and p["country"] == "Россия":
        return RU_DEF.get(p["nat"][:3])
    tbl = OPERATORS.get(p["cc"]) or {}
    for n in (3, 2):
        if p["nat"][:n] in tbl:
            return tbl[p["nat"][:n]]
    return None


def _dst(cc, now):
    """Летнее время: ЕС (последнее вс марта — последнее вс октября) и США/Канада (2-е вс марта — 1-е вс ноября)."""
    y = now.year

    def last_sun(m):
        d = datetime.datetime(y, m + 1, 1) - datetime.timedelta(days=1) if m < 12 else datetime.datetime(y, 12, 31)
        return d - datetime.timedelta(days=(d.weekday() + 1) % 7)

    def nth_sun(m, k):
        d = datetime.datetime(y, m, 1)
        d += datetime.timedelta(days=(6 - d.weekday()) % 7)
        return d + datetime.timedelta(weeks=k - 1)
    if cc in EU_DST:
        return last_sun(3).replace(hour=1) <= now < last_sun(10).replace(hour=1)
    if cc == "1":
        return nth_sun(3, 2).replace(hour=7) <= now < nth_sun(11, 1).replace(hour=6)
    return False


def _fmt_off(o):
    s = "+" if o >= 0 else "−"
    h, m = int(abs(o)), int(round((abs(o) % 1) * 60))
    return f"UTC{s}{h}" + (f":{m:02d}" if m else "")


def _local_time(p, region=None, us_offsets=None):
    now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    cc = p["cc"]
    offs = []
    if cc == "7" and p["country"] == "Казахстан":
        offs = [5]
    elif cc == "7":
        if region:
            r = region.lower()
            offs = [next((o for o, pat in RU_TZ if re.search(pat, r)), 3)]
        else:
            return {"Местное время": "в России 11 часовых поясов: регион мобильного номера неизвестен",
                    "Москва": (now + datetime.timedelta(hours=3)).strftime("%H:%M")}
    elif cc == "1" and us_offsets:
        offs = us_offsets
    elif cc in TZ and TZ[cc] is not None:
        offs = [TZ[cc]]
    if not offs:
        return {"Местное время": "часовой пояс страны неизвестен"}
    dst = _dst(cc, now)
    res = []
    for o in offs:
        o2 = o + (1 if dst else 0)
        t = now + datetime.timedelta(hours=o2)
        res.append(f"{t.strftime('%H:%M')} ({_fmt_off(o2)}{', летнее время' if dst else ''})")
    t0 = now + datetime.timedelta(hours=offs[0] + (1 if dst else 0))
    night = t0.hour < 8 or t0.hour >= 22
    return {"Местное время": res if len(res) > 1 else res[0],
            "Сейчас у абонента": "ночь — звонить не стоит" if night else "день"}


_REG_CACHE = {"rows": None, "tried": 0}
_REG_LOCK = threading.Lock()


def _ru_registry(nat):
    """Реестр российской нумерации Минцифры (открытые данные). Доступен не из всех стран."""
    import time as _t
    with _REG_LOCK:
        if _REG_CACHE["rows"] is None and _t.time() - _REG_CACHE["tried"] > 600:
            _REG_CACHE["tried"] = _t.time()
            rows = []
            for f in ("DEF-9xx", "ABC-3xx", "ABC-4xx", "ABC-8xx"):
                try:
                    _, _, _, data = T._get(f"https://opendata.digital.gov.ru/downloads/{f}.csv", timeout=6,
                                           max_bytes=40_000_000, retries=0)
                    rows += parse_ru_registry(data.decode("utf-8-sig", "replace"))
                except Exception:
                    if not rows:            # реестр недоступен из этой сети — не ждём остальные файлы
                        break
            _REG_CACHE["rows"] = rows or None
        rows = _REG_CACHE["rows"]
    if not rows:
        return None
    code, num = int(nat[:3]), int(nat[3:])
    for c, a, b, op, reg in rows:
        if c == code and a <= num <= b:
            return {"Оператор": op, "Регион": reg}
    return {}


def parse_ru_registry(text):
    rows = []
    for r in csv.reader(io.StringIO(text), delimiter=";"):
        if len(r) >= 6 and r[0].strip().isdigit():
            try:
                rows.append((int(r[0]), int(r[1]), int(r[2]), r[4].strip(), r[5].strip()))
            except ValueError:
                pass
    return rows


_NANP = {"rows": None}


def _nanp(area):
    if _NANP["rows"] is None:
        try:
            _, _, _, data = T._get("https://raw.githubusercontent.com/ravisorg/Area-Code-Geolocation-Database/master/"
                                   "us-area-code-cities.csv", timeout=15, max_bytes=3_000_000, retries=0)
            _NANP["rows"] = list(csv.reader(io.StringIO(data.decode("utf-8", "replace"))))
        except Exception:
            _NANP["rows"] = []
    rows = [r for r in _NANP["rows"] if r and r[0] == area]
    return rows


US_TZ = {"ET": -5, "CT": -6, "MT": -7, "PT": -8, "AK": -9, "HI": -10}
STATE_TZ = {**{s: "ET" for s in ("CT", "DE", "DC", "FL", "GA", "IN", "KY", "ME", "MD", "MA", "MI", "NH", "NJ", "NY", "NC",
                                 "OH", "PA", "RI", "SC", "VT", "VA", "WV", "Ontario", "Quebec", "New Brunswick")},
            **{s: "CT" for s in ("AL", "AR", "IL", "IA", "KS", "LA", "MN", "MS", "MO", "NE", "ND", "OK", "SD", "TN", "TX",
                                 "WI", "Manitoba", "Saskatchewan")},
            **{s: "MT" for s in ("AZ", "CO", "ID", "MT", "NM", "UT", "WY", "Alberta")},
            **{s: "PT" for s in ("CA", "NV", "OR", "WA", "British Columbia")}, "AK": "AK", "HI": "HI"}


def _phone_input(q):
    p = _parse_phone(q)
    out = {"Номер": p["e164"], "Страна": p["country"] or "не определена"}
    if p["assumed"]:
        out["Предположение"] = p["assumed"]
    return p, out


def phone_profile(q):
    p, out = _phone_input(q)
    reg = None
    if p["cc"] == "7" and p["country"] == "Россия":
        reg = _ru_registry(p["nat"])
    op = (reg or {}).get("Оператор") or _operator(p)
    out.update({"Код страны": "+" + p["cc"] if p["cc"] else "—", "Национальный номер": p["nat"],
                "Длина": "правильная" if p["valid"] else f"нетипичная для страны (ожидается {', '.join(map(str, p['expected'] or []))} цифр)",
                "Тип": _ptype(p), "Оператор": op or "не определён",
                "Источник оператора": "реестр Минцифры" if reg and reg.get("Оператор") else
                "исходное выделение префикса (номер мог быть перенесён к другому оператору)" if op else "—"})
    if reg and reg.get("Регион"):
        out["Регион"] = reg["Регион"]
    out.update(_local_time(p, region=(reg or {}).get("Регион")))
    out["Форматы для поиска"] = _formats(p)[:6]
    return out


def _formats(p):
    d, cc, n = p["digits"], p["cc"] or "", p["nat"]
    f = [p["e164"], d, "00" + d]
    if len(n) == 10:
        a, b, c, e = n[:3], n[3:6], n[6:8], n[8:]
        f += [f"+{cc} {a} {b}-{c}-{e}", f"+{cc} ({a}) {b}-{c}-{e}", f"+{cc}{a}{b}{c}{e}", f"{a} {b} {c} {e}", f"{a}{b}{c}{e}",
              f"({a}) {b}-{c}{e}", f"{a}-{b}-{c}{e}"]
        if cc == "7":
            f += [f"8{n}", f"8 ({a}) {b}-{c}-{e}", f"8-{a}-{b}-{c}-{e}", f"8 {a} {b} {c} {e}"]
        if cc == "1":
            f += [f"1-{a}-{b}-{c}{e}", f"({a}) {b}-{c}{e}"]
    elif len(n) == 9:
        a, b, c, e = n[:2], n[2:5], n[5:7], n[7:]
        f += [f"+{cc} {a} {b}-{c}-{e}", f"+{cc} ({a}) {b}-{c}-{e}", f"{a} {b} {c} {e}", n, f"0{n}", f"8{n}" if cc in ("375", "998") else f"0{a} {b} {c} {e}"]
    else:
        f += [f"+{cc} {n}", n, "0" + n]
    return list(dict.fromkeys(x for x in f if x))


def phone_formats(q):
    p, out = _phone_input(q)
    out["Варианты записи"] = _formats(p)
    out["Зачем"] = "На сайтах и в документах номер пишут по-разному: ищите каждый вариант в кавычках"
    return out


def phone_ru(q):
    p, out = _phone_input(q)
    if p["cc"] != "7" or p["country"] == "Казахстан":
        raise ValueError("Это не российский номер. Для Казахстана и других стран СНГ — «Оператор по номеру: СНГ»")
    reg = _ru_registry(p["nat"])
    if reg:
        out.update({"Оператор": reg.get("Оператор") or "диапазон не найден в реестре", "Регион": reg.get("Регион") or "—",
                    "Источник": "реестр российской нумерации Минцифры (открытые данные)"})
    else:
        out.update({"Оператор": RU_DEF.get(p["nat"][:3]) or "не определён", "Регион": "неизвестен",
                    "Источник": "реестр Минцифры недоступен из вашей сети (сервис отвечает не всем странам); показан основной оператор кода DEF"})
    out["Тип"] = _ptype(p)
    out["Важно"] = "С 2013 года номер можно перенести к другому оператору с сохранением номера: реестр показывает, кому выделен диапазон"
    out.update(_local_time(p, region=(reg or {}).get("Регион")))
    return out


def phone_cis(q):
    p, out = _phone_input(q)
    tbl = OPERATORS.get(p["cc"])
    if not tbl or (p["cc"] == "7" and p["country"] != "Казахстан"):
        raise ValueError("Таблица есть для Казахстана, Узбекистана, Кыргызстана, Беларуси, Украины и Азербайджана")
    out.update({"Оператор": _operator(p) or "префикс не найден", "Тип": _ptype(p),
                "Источник": "исходное выделение префиксов операторам",
                "Важно": "Номер мог быть перенесён к другому оператору с сохранением номера"})
    out.update(_local_time(p))
    return out


def phone_nanp(q):
    p, out = _phone_input(q)
    if p["cc"] != "1":
        raise ValueError("Это не номер США или Канады (+1)")
    area = p["nat"][:3]
    rows = _nanp(area)
    states = sorted({r[2] for r in rows if len(r) > 2})
    cities = sorted({r[1] for r in rows if len(r) > 1})[:30]
    offs = sorted({US_TZ[STATE_TZ[s]] for s in states if s in STATE_TZ}, reverse=True)
    out.update({"Код региона": area, "Штат или провинция": states or ["код не найден"], "Города кода": cities or ["—"],
                "Тип": _ptype(p), "Источник": "Area Code Geolocation Database (ravisorg, GitHub)"})
    out.update(_local_time(p, us_offsets=offs or None))
    return out


def phone_type(q):
    p, out = _phone_input(q)
    t = _ptype(p)
    out.update({"Тип": t, "Опасность": "платный номер: перезвон может стоить дорого" if "платн" in t else "нет",
                "Пояснение": "Мошенники просят перезвонить на платные номера (8-809, 900 и подобные) или представляются банком с бесплатного 8-800"})
    return out


def phone_time(q):
    p, out = _phone_input(q)
    reg = _ru_registry(p["nat"]) if p["cc"] == "7" and p["country"] == "Россия" else None
    offs = None
    if p["cc"] == "1":
        states = {r[2] for r in _nanp(p["nat"][:3]) if len(r) > 2}
        offs = sorted({US_TZ[STATE_TZ[s]] for s in states if s in STATE_TZ}, reverse=True) or None
    out.update(_local_time(p, region=(reg or {}).get("Регион"), us_offsets=offs))
    return out


def phone_messengers(q):
    p, out = _phone_input(q)
    d = p["digits"]
    out["Открыть чат"] = {"WhatsApp": f"https://wa.me/{d}", "Telegram": f"https://t.me/+{d}",
                          "Viber": f"viber://chat?number=%2B{d}", "Signal": f"https://signal.me/#p/+{d}"}
    out["Важно"] = ("Provenio сам ничего не проверяет и никому не пишет. Ссылка открывает чат в приложении: "
                    "по нему видно, есть ли аккаунт, имя и фото — если владелец их не скрыл")
    return out


def phone_dorks(q):
    p, out = _phone_input(q)
    fm = _formats(p)
    picks = [fm[0], fm[1]] + [x for x in fm if " " in x or "-" in x][:3]
    sites = "site:vk.com OR site:ok.ru OR site:facebook.com OR site:instagram.com"
    ads = "site:avito.ru OR site:olx.kz OR site:krisha.kz OR site:kolesa.kz OR site:youla.ru OR site:drom.ru"
    qs = [" OR ".join(f'"{x}"' for x in picks[:3]), f'"{picks[0]}" {sites}', f'"{fm[1]}" {ads}',
          f'"{picks[0]}" filetype:pdf OR filetype:xls OR filetype:doc', f'"{fm[1]}" site:2gis.ru OR site:2gis.kz OR site:yell.ru']
    out["Запросы"] = [{"Запрос": x, **_engines(x)} for x in qs]
    return out


def phone_spam(q):
    p, out = _phone_input(q)
    d = p["digits"]
    sites = ["zvonili.com", "ktozvonil.net", "neberitrubku.ru", "tellows.com", "800notes.com", "shouldianswer.com"]
    out["Базы «кто звонил»"] = [{"Сайт": s, **_engines(f'"{d}" site:{s}')} for s in sites]
    out["Пояснение"] = "Отзывы о звонках оставляют люди: так находятся колл-центры, коллекторы и мошенники"
    return out


RE_ANY_PHONE = re.compile(r"(?<![\w+])(?:\+|00)?\d[\d\s().\-]{6,18}\d(?!\w)")


def phone_extract(q):
    seen, rows = set(), []
    for m in RE_ANY_PHONE.finditer(q):
        s = m.group(0)
        if len(re.sub(r"\D", "", s)) < 9 or re.fullmatch(r"\d{4}-\d{2}-\d{2}", s.strip()):
            continue
        try:
            p = _parse_phone(s)
        except ValueError:
            continue
        if p["e164"] in seen:
            continue
        seen.add(p["e164"])
        rows.append({"Как записан": s.strip(), "Номер": p["e164"], "Страна": p["country"] or "—", "Тип": _ptype(p),
                     "Оператор": _operator(p) or "—"})
    return {"Найдено номеров": len(rows), "Номера": rows or ["номера не найдены"]}


def phone_bulk(q):
    lines = [l.strip() for l in re.split(r"[\n,;]+", q) if l.strip()]
    if not lines:
        raise ValueError("Вставьте номера: по одному в строке")
    ok, bad, dup, seen, by = [], [], 0, set(), {}
    for l in lines[:2000]:
        try:
            p = _parse_phone(l)
        except ValueError:
            bad.append(l)
            continue
        if p["e164"] in seen:
            dup += 1
            continue
        seen.add(p["e164"])
        ok.append(p["e164"])
        by[p["country"] or "не определена"] = by.get(p["country"] or "не определена", 0) + 1
    return {"Всего строк": len(lines), "Уникальных номеров": len(ok), "Дубликатов": dup, "Не распознано": bad or ["нет"],
            "По странам": [f"{k}: {v}" for k, v in sorted(by.items(), key=lambda x: -x[1])],
            "Номера в формате E.164": ok}


def _luhn_ok(s):
    tot = 0
    for i, ch in enumerate(reversed(s)):
        n = int(ch)
        if i % 2:
            n = n * 2 - 9 if n > 4 else n * 2
        tot += n
    return tot % 10 == 0


def imei_check(q):
    d = re.sub(r"\D", "", q)
    if len(d) not in (14, 15, 16):
        raise ValueError("IMEI — 15 цифр (или 14 без контрольной, или 16 для IMEISV). Его показывает набор *#06#")
    out = {"Введено": d, "TAC (модель устройства)": d[:8], "Серийный номер": d[8:14]}
    if len(d) == 16:
        out.update({"Формат": "IMEISV (с версией ПО)", "Версия ПО": d[14:]})
        return out
    body = d[:14]
    check = next(c for c in range(10) if _luhn_ok(body + str(c)))
    out["Контрольная цифра"] = str(check)
    if len(d) == 15:
        out["Проверка"] = "верная" if d[14] == str(check) else f"неверная: должна быть {check} — IMEI записан с ошибкой или подделан"
    out["Где узнать модель по TAC"] = _engines(f'"{d[:8]}" TAC')["Google"]
    return out


# =============================================================== ЛЮДИ: ФИО и документы
GOST = dict(_RU, **{"х": "x", "ц": "cz", "щ": "shh", "ъ": "``", "ы": "y`", "э": "e`", "ю": "yu", "я": "ya", "й": "j", "ё": "yo"})
ICAO = dict(_RU, **{"х": "kh", "ц": "ts", "щ": "shch", "ъ": "ie", "ы": "y", "э": "e", "ю": "iu", "я": "ia", "й": "i",
                    "ё": "e", "ж": "zh"})
BGN = dict(_RU, **{"х": "kh", "ц": "ts", "щ": "shch", "ъ": "\"", "ь": "'", "ы": "y", "э": "e", "ю": "yu", "я": "ya",
                   "й": "y", "ё": "ë"})
LAT2CYR = [("shch", "щ"), ("sch", "щ"), ("zh", "ж"), ("kh", "х"), ("ts", "ц"), ("ch", "ч"), ("sh", "ш"), ("yu", "ю"),
           ("ya", "я"), ("yo", "ё"), ("ye", "е"), ("iu", "ю"), ("ia", "я"), ("a", "а"), ("b", "б"), ("v", "в"), ("g", "г"),
           ("d", "д"), ("e", "е"), ("z", "з"), ("i", "и"), ("y", "й"), ("k", "к"), ("l", "л"), ("m", "м"), ("n", "н"),
           ("o", "о"), ("p", "п"), ("r", "р"), ("s", "с"), ("t", "т"), ("u", "у"), ("f", "ф"), ("h", "х"), ("c", "к"),
           ("w", "в"), ("x", "кс"), ("j", "дж"), ("q", "к")]


def _tr(text, table):
    out = []
    for ch in text:
        lo = ch.lower()
        t = table.get(lo, ch)
        out.append(t.capitalize() if ch.isupper() and t else t)
    return "".join(out)


def _to_cyr(text):
    res, i, low = "", 0, text.lower()
    while i < len(low):
        for a, b in LAT2CYR:
            if low.startswith(a, i):
                res += b.capitalize() if text[i].isupper() else b
                i += len(a)
                break
        else:
            res += text[i]
            i += 1
    return res


def name_translit(q):
    s = " ".join(q.split())
    if not s:
        raise ValueError("Введите имя и фамилию")
    if re.search("[А-Яа-яЁё]", s):
        return {"Исходное": s, "Загранпаспорт РФ (ICAO, с 2014)": _tr(s, ICAO), "ГОСТ 7.79-2000 (система Б)": _tr(s, GOST),
                "BGN/PCGN (англоязычные карты и базы)": _tr(s, BGN), "Простая латиница": " ".join(_lat(w).capitalize() for w in s.split()),
                "Варианты для поиска": sorted({" ".join(_name_latin_variants(w)[k % len(_name_latin_variants(w))].capitalize()
                                                       for w in s.split()) for k in range(3)})}
    return {"Исходное": s, "Кириллица (предположение)": _to_cyr(s),
            "Пояснение": "Обратная транслитерация неоднозначна: проверьте вариант на слух"}


DIMINUTIVE = {
    "александр": ["Саша", "Шура", "Санёк", "Alex", "Sasha"], "александра": ["Саша", "Шура", "Alexandra", "Sasha"],
    "алексей": ["Лёша", "Алёша", "Alex", "Lesha"], "дмитрий": ["Дима", "Митя", "Dima", "Dmitry"],
    "сергей": ["Серёжа", "Серый", "Serge", "Sergey"], "андрей": ["Андрюша", "Andrew", "Andrey"],
    "иван": ["Ваня", "Vanya", "Ivan", "John"], "михаил": ["Миша", "Misha", "Michael", "Mikhail"],
    "николай": ["Коля", "Kolya", "Nick", "Nikolay"], "владимир": ["Вова", "Володя", "Vova", "Vladimir"],
    "евгений": ["Женя", "Zhenya", "Eugene", "Evgeny"], "евгения": ["Женя", "Zhenya", "Eugenia"],
    "павел": ["Паша", "Pasha", "Paul", "Pavel"], "анна": ["Аня", "Anya", "Ann", "Anna"],
    "мария": ["Маша", "Masha", "Maria", "Mary"], "елена": ["Лена", "Lena", "Helen", "Elena"],
    "екатерина": ["Катя", "Katya", "Kate", "Ekaterina"], "ольга": ["Оля", "Olya", "Olga"],
    "татьяна": ["Таня", "Tanya", "Tatiana"], "наталья": ["Наташа", "Natasha", "Natalia", "Natalya"],
    "юлия": ["Юля", "Julia", "Yulia"], "анастасия": ["Настя", "Nastya", "Anastasia"],
    "ксения": ["Ксюша", "Ksusha", "Ksenia"], "дарья": ["Даша", "Dasha", "Daria"], "виктория": ["Вика", "Vika", "Victoria"],
    "светлана": ["Света", "Sveta", "Svetlana"], "ирина": ["Ира", "Ira", "Irina"], "максим": ["Макс", "Max", "Maxim"],
    "артём": ["Тёма", "Artem", "Artyom"], "артем": ["Тёма", "Artem", "Artyom"], "роман": ["Рома", "Roma", "Roman"],
    "антон": ["Антоша", "Тоша", "Anton"], "юрий": ["Юра", "Yura", "Yuri", "George"],
    "константин": ["Костя", "Kostya", "Konstantin"], "виктор": ["Витя", "Vitya", "Victor"],
    "григорий": ["Гриша", "Grisha", "Gregory"], "пётр": ["Петя", "Petya", "Peter"], "петр": ["Петя", "Petya", "Peter"],
    "василий": ["Вася", "Vasya", "Vasily"], "фёдор": ["Федя", "Fedya", "Fyodor"], "федор": ["Федя", "Fedya", "Fyodor"],
    "кирилл": ["Кира", "Kirill", "Cyril"], "никита": ["Ника", "Nikita"], "денис": ["Дэн", "Den", "Denis"],
    "игорь": ["Гоша", "Igor"], "олег": ["Олежка", "Oleg"], "илья": ["Илюша", "Ilya", "Elijah"],
    "людмила": ["Люда", "Мила", "Lyuda", "Ludmila"], "галина": ["Галя", "Galya", "Galina"],
    "валентина": ["Валя", "Valya", "Valentina"], "полина": ["Поля", "Polya", "Polina"], "софия": ["Соня", "Sonya", "Sofia"],
    "софья": ["Соня", "Sonya", "Sofya"], "елизавета": ["Лиза", "Liza", "Elizabeth"], "алина": ["Аля", "Alina"],
    "владислав": ["Влад", "Vlad", "Vladislav"], "вячеслав": ["Слава", "Slava", "Vyacheslav"],
    "станислав": ["Стас", "Stas", "Stanislav"], "ярослав": ["Слава", "Yaroslav"], "тимур": ["Тима", "Timur"],
    "руслан": ["Руся", "Ruslan"], "нурлан": ["Nurlan"], "ерлан": ["Erlan", "Yerlan"], "айгерим": ["Aigerim", "Aygerim"],
}


def _fem(last):
    lo = last.lower()
    for a, b in (("ский", "ская"), ("цкий", "цкая"), ("ов", "ова"), ("ев", "ева"), ("ёв", "ёва"), ("ин", "ина"), ("ын", "ына")):
        if lo.endswith(a):
            return last[: -len(a)] + b
        if lo.endswith(b):
            return last[: -len(b)] + a
    return None


def name_variants(q):
    w = q.split()
    if not w:
        raise ValueError("Введите имя, можно с фамилией: «Александр Петров»")
    first, last = w[0], (w[1] if len(w) > 1 else "")
    dim = DIMINUTIVE.get(first.lower(), [])
    other = _fem(last) if last else None
    forms = [f"{first} {last}".strip(), f"{last} {first}".strip()]
    if last:
        forms += [f"{first[0]}. {last}", f"{last} {first[0]}."]
    forms += [f"{d} {last}".strip() for d in dim]
    lat = [" ".join(_lat(x).capitalize() for x in f.split()) for f in forms if re.search("[а-яё]", f, re.I)]
    qs = [f'"{f}"' for f in forms[:4]]
    return {"Имя": first, "Фамилия": last or "—", "Уменьшительные и международные": dim or ["в словаре нет"],
            "Фамилия в другом роде": other or "—", "Варианты написания": list(dict.fromkeys(forms)),
            "Латиница": list(dict.fromkeys(lat)) or ["—"],
            "Запросы": [{"Запрос": x, **_engines(x)} for x in qs]}


def username_gen(q, job=None):
    w = [x for x in re.split(r"[\s,]+", q.strip()) if x]
    if not w:
        raise ValueError("Введите имя и фамилию, можно год: «Иван Петров 1990»")
    year = next((x for x in w if re.fullmatch(r"(19|20)\d\d", x)), None)
    names = [_lat(x) for x in w if not x.isdigit()]
    f, l = names[0], (names[1] if len(names) > 1 else "")
    c = [f + l, f"{f}.{l}", f"{f}_{l}", f[0] + l, l + f, f"{l}_{f}", f"{l}.{f}", l + f[0], f + l[:1]] if l else [f]
    if year:
        c += [f + l + year[2:], f + year[2:], f"{f}_{l}{year[2:]}", f + l + year, l + year[2:]]
    c = [x.strip("._") for x in dict.fromkeys(c) if len(x.strip("._")) >= 3]
    sites = _popular_sites()
    r = T.username_search(c[0], sites=sites, job=job)
    return {"Варианты ников": c, "Проверен": c[0], "Найдено": r.get("found") or ["не найдено"],
            "Пояснение": "Остальные варианты проверьте инструментом «Поиск по нику»: каждый вариант — отдельный запуск"}


def inn_check(q):
    d = re.sub(r"\D", "", q)
    if len(d) not in (10, 12):
        raise ValueError("ИНН РФ — 10 или 12 цифр, ИИН/БИН Казахстана — 12 цифр")
    out = {"Номер": d}
    w10 = [2, 4, 10, 3, 5, 9, 4, 6, 8]
    w11 = [7, 2, 4, 10, 3, 5, 9, 4, 6, 8]
    w12 = [3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8]
    ctl = lambda ws, s: str(sum(w * int(x) for w, x in zip(ws, s)) % 11 % 10)
    if len(d) == 10:
        ok = ctl(w10, d) == d[9]
        out.update({"Документ": "ИНН организации (РФ)", "Контрольная сумма": "верна" if ok else "неверна — номер с ошибкой",
                    "Код налоговой": d[:4], "Код региона": d[:2]})
    else:
        ru_ok = ctl(w11, d) == d[10] and ctl(w12, d) == d[11]
        kz = _kz_iin(d)
        if ru_ok:
            out.update({"Документ": "ИНН физлица или ИП (РФ)", "Контрольная сумма": "верна", "Код налоговой": d[:4],
                        "Код региона": d[:2]})
        if kz:
            out.update(kz)
        if not ru_ok and not kz:
            out["Контрольная сумма"] = "неверна и для ИНН РФ, и для ИИН/БИН Казахстана"
    out["Где проверить"] = {"ЕГРЮЛ/ЕГРИП (ФНС России)": "https://egrul.nalog.ru/",
                            "Прозрачный бизнес (ФНС)": "https://pb.nalog.ru/",
                            "Поиск по БИН (Казахстан, stat.gov.kz)": "https://stat.gov.kz/ru/juridical/by/bin/"}
    return out


def _kz_iin(d):
    w1, w2 = list(range(1, 12)), [3, 4, 5, 6, 7, 8, 9, 10, 11, 1, 2]
    s = sum(a * int(x) for a, x in zip(w1, d[:11])) % 11
    if s == 10:
        s = sum(a * int(x) for a, x in zip(w2, d[:11])) % 11
    if s == 10 or str(s) != d[11]:
        return None
    if d[4] in "456":                                   # БИН: 5-я цифра — тип организации
        return {"Документ (Казахстан)": "БИН организации", "Контрольная сумма БИН": "верна",
                "Регистрация": f"20{d[:2]}-{d[2:4]} (год и месяц)"}
    c = d[6]
    century = {"1": 1800, "2": 1800, "3": 1900, "4": 1900, "5": 2000, "6": 2000}.get(c)
    if not century:
        return None
    try:
        born = datetime.date(century + int(d[:2]), int(d[2:4]), int(d[4:6])).isoformat()
    except ValueError:
        return None
    return {"Документ (Казахстан)": "ИИН физлица", "Контрольная сумма ИИН": "верна", "Дата рождения из ИИН": born,
            "Пол из ИИН": "мужской" if c in "135" else "женский"}


# =============================================================== регистрация
PEOPLE_TOOLS = {
    "email_profile": lambda p: email_profile(p["q"]), "email_normalize": lambda p: email_normalize(p["q"]),
    "email_provider": lambda p: email_provider(p["q"]), "email_disposable": lambda p: email_disposable(p["q"]),
    "email_local": lambda p: email_local(p["q"]), "email_gravatar": lambda p: email_gravatar(p["q"]),
    "email_libravatar": lambda p: email_libravatar(p["q"]), "email_pgp": lambda p: email_pgp(p["q"]),
    "email_github": lambda p: email_github(p["q"]), "email_fediverse": lambda p: email_fediverse(p["q"]),
    "email_domain": lambda p: email_domain(p["q"]), "email_dnsbl": lambda p: email_dnsbl(p["q"]),
    "email_infra": lambda p: email_infra(p["q"]), "email_hashes": lambda p: email_hashes(p["q"]),
    "email_permute": lambda p: email_permute(p["q"]), "email_dorks": lambda p: email_dorks(p["q"]),
    "email_to_username": lambda p: email_to_username(p["q"], job=p.get("_job")),
    "phone_profile": lambda p: phone_profile(p["q"]), "phone_formats": lambda p: phone_formats(p["q"]),
    "phone_ru": lambda p: phone_ru(p["q"]), "phone_cis": lambda p: phone_cis(p["q"]),
    "phone_nanp": lambda p: phone_nanp(p["q"]), "phone_type": lambda p: phone_type(p["q"]),
    "phone_time": lambda p: phone_time(p["q"]), "phone_messengers": lambda p: phone_messengers(p["q"]),
    "phone_dorks": lambda p: phone_dorks(p["q"]), "phone_spam": lambda p: phone_spam(p["q"]),
    "phone_extract": lambda p: phone_extract(p["q"]), "phone_bulk": lambda p: phone_bulk(p["q"]),
    "imei": lambda p: imei_check(p["q"]),
    "name_translit": lambda p: name_translit(p["q"]), "name_variants": lambda p: name_variants(p["q"]),
    "username_gen": lambda p: username_gen(p["q"], job=p.get("_job")), "inn": lambda p: inn_check(p["q"]),
}
T.TOOLS.update(PEOPLE_TOOLS)
