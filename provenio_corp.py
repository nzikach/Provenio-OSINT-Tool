"""3.5: компании, деньги и места.

- санкционные списки: OFAC SDN (США) и Совбез ООН — скачиваются и ищутся локально, без ключа;
  OpenSanctions (300+ списков и ЛПВ) — с ключом;
- ICIJ Offshore Leaks (Панамское досье, Paradise Papers, Pandora Papers);
- реестр компаний Великобритании (Companies House, ключ): руководители, бенефициары, признаки номинальных
  директоров и «массовых» адресов, граф владения; OpenCorporates (ключ);
- Bitcoin и Ethereum: баланс, контрагенты, кластер адресов одного владельца по общим входам;
- веб-камеры рядом с точкой (Windy, ключ), уличные фото (Mapillary, токен), история объекта в OpenStreetMap.
"""
import base64
import csv
import difflib
import io
import json
import os
import re
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from collections import defaultdict

import provenio as P
import provenio_tools as T

# ================================================================= санкции
LISTS_DIR = os.path.join(P.DATA_DIR, "lists")
OFAC_URL = "https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/SDN.CSV"
OFAC_ALT = "https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/ALT.CSV"
UN_URL = "https://scsanctions.un.org/resources/xml/en/consolidated.xml"
_CYR = dict(zip("абвгдеёжзийклмнопрстуфхцчшщъыьэюя",
                ["a", "b", "v", "g", "d", "e", "e", "zh", "z", "i", "i", "k", "l", "m", "n", "o", "p", "r", "s", "t", "u",
                 "f", "kh", "ts", "ch", "sh", "shch", "", "y", "", "e", "iu", "ia"]))
_CACHE = {}


def _norm(s):
    s = "".join(_CYR.get(c, c) for c in str(s).lower())
    s = "".join(c for c in unicodedata.normalize("NFKD", s) if not unicodedata.combining(c))
    return " ".join(re.findall(r"[a-z0-9]+", s))


def _cached(url, name, max_age=86400, limit=40_000_000):
    os.makedirs(LISTS_DIR, exist_ok=True)
    path = os.path.join(LISTS_DIR, name)
    fresh = os.path.exists(path) and time.time() - os.path.getmtime(path) < max_age
    if not fresh:
        try:
            _, _, _, data = T._get(url, timeout=120, max_bytes=limit, headers={"User-Agent": T.BROWSER_UA})
            with open(path + ".tmp", "wb") as f:
                f.write(data)
            os.replace(path + ".tmp", path)
        except Exception:
            if not os.path.exists(path):
                raise
    with open(path, "rb") as f:
        return f.read(), time.strftime("%Y-%m-%d %H:%M", time.localtime(os.path.getmtime(path)))


def _ofac():
    if "ofac" in _CACHE:
        return _CACHE["ofac"]
    raw, when = _cached(OFAC_URL, "ofac_sdn.csv")
    alt = {}
    try:
        araw, _ = _cached(OFAC_ALT, "ofac_alt.csv")
        for r in csv.reader(io.StringIO(araw.decode("latin-1"))):
            if len(r) > 3:
                alt.setdefault(r[0], []).append(r[3].strip('"'))
    except Exception:
        pass
    rows = []
    for r in csv.reader(io.StringIO(raw.decode("latin-1"))):
        if len(r) < 4 or not r[0].strip().isdigit():
            continue
        names = [r[1]] + alt.get(r[0], [])
        rows.append({"Список": "OFAC SDN (США)", "Имя": r[1], "Тип": r[2].strip() if r[2].strip() != "-0-" else "организация",
                     "Программа": r[3], "Примечания": (r[11] if len(r) > 11 and r[11] != "-0-" else "")[:400],
                     "Другие написания": alt.get(r[0], [])[:8], "_n": [_norm(n) for n in names]})
    _CACHE["ofac"] = (rows, when)
    return _CACHE["ofac"]


def _un():
    if "un" in _CACHE:
        return _CACHE["un"]
    raw, when = _cached(UN_URL, "un_consolidated.xml")
    root = ET.fromstring(raw)
    rows = []
    for tag, kind in (("INDIVIDUAL", "человек"), ("ENTITY", "организация")):
        for el in root.iter(tag):
            g = lambda k: (el.findtext(k) or "").strip()   # noqa: E731
            name = " ".join(x for x in (g("FIRST_NAME"), g("SECOND_NAME"), g("THIRD_NAME"), g("FOURTH_NAME")) if x)
            als = [(a.findtext("ALIAS_NAME") or "").strip() for a in el.iter(tag + "_ALIAS")]
            als = [a for a in als if a]
            nat = [(v.text or "").strip() for v in el.iter("VALUE") if v.text]
            rows.append({"Список": "Совбез ООН", "Имя": name, "Тип": kind, "Программа": g("UN_LIST_TYPE"),
                         "Номер": g("REFERENCE_NUMBER"), "Внесён": g("LISTED_ON"), "Гражданство": ", ".join(nat[:3]),
                         "Примечания": g("COMMENTS1")[:400], "Другие написания": als[:8],
                         "_n": [_norm(n) for n in [name] + als]})
    _CACHE["un"] = (rows, when)
    return _CACHE["un"]


def _score(q, names):
    qt = set(q.split())
    best = 0
    for n in names:
        nt = set(n.split())
        if qt and qt <= nt:
            return 100
        r = difflib.SequenceMatcher(None, " ".join(sorted(qt)), " ".join(sorted(nt))).ratio()
        best = max(best, round(100 * r))
    return best


def sanctions(p):
    """Есть ли человек или компания в санкционных списках. OFAC и ООН ищутся локально (списки обновляются раз в сутки),
    OpenSanctions — если задан ключ (там же ЛПВ — политически значимые лица)."""
    q = " ".join(p.get("q", "").split())
    if len(q) < 3:
        raise ValueError("Введите имя или название (от 3 символов)")
    job = p.get("_job") or T.Job()
    nq = _norm(q)
    hits, src = [], {}
    for name, loader in (("OFAC SDN", _ofac), ("Совбез ООН", _un)):
        job.note(f"Список {name}…")
        try:
            rows, when = loader()
            src[name] = f"{len(rows)} записей, обновлён {when}"
            for r in rows:
                sc = _score(nq, r["_n"])
                if sc >= 90:
                    hits.append({**{k: v for k, v in r.items() if k != "_n"}, "Совпадение, %": sc})
        except Exception as e:
            src[name] = f"не загружен ({type(e).__name__})"
    key = T.key("opensanctions")
    if key:
        job.note("OpenSanctions…")
        try:
            j = T._get_json(f"https://api.opensanctions.org/search/default?q={urllib.parse.quote(q)}&limit=20",
                            headers={"Authorization": f"ApiKey {key}"}, timeout=40)
            for r in j.get("results", []):
                pr = r.get("properties", {})
                hits.append({"Список": "OpenSanctions: " + ", ".join(r.get("datasets", [])[:4]), "Имя": r.get("caption"),
                             "Тип": r.get("schema"), "Программа": ", ".join(pr.get("topics", [])[:5]),
                             "Гражданство": ", ".join(pr.get("nationality", [])[:3]),
                             "Ссылка": f"https://www.opensanctions.org/entities/{r.get('id')}/",
                             "Совпадение, %": round(100 * (r.get("score") or 0)) or 90})
            src["OpenSanctions"] = f"найдено {j.get('total', {}).get('value', len(j.get('results', [])))}"
        except Exception as e:
            src["OpenSanctions"] = f"ошибка ({type(e).__name__})"
    else:
        src["OpenSanctions"] = "нужен ключ (бесплатно для журналистов и НКО) — opensanctions.org/api"
    hits.sort(key=lambda x: -x["Совпадение, %"])
    return {"Запрос": q, "Найдено": len(hits), "Совпадения": hits[:40], "Списки": src,
            "Подсказка": "Совпадение имени — не доказательство: сверьте дату рождения, гражданство и документы. "
                         "Русские имена ищутся и в латинском написании."}


# ================================================================= ICIJ Offshore Leaks
def offshore_leaks(p):
    """Поиск по базе ICIJ Offshore Leaks: Панамское досье, Paradise Papers, Pandora Papers, Bahamas Leaks."""
    q = " ".join(p.get("q", "").split())
    if len(q) < 3:
        raise ValueError("Введите имя, компанию или адрес")
    req = urllib.request.Request("https://offshoreleaks.icij.org/api/v1/reconcile", method="POST",
                                 data=json.dumps({"queries": {"q0": {"query": q, "limit": 25}}}).encode(),
                                 headers={"Content-Type": "application/json", "User-Agent": T.UA})
    with T._open(req, 40) as r:
        j = json.loads(r.read(3_000_000))
    res = []
    for r in j.get("q0", {}).get("result", []):
        t = (r.get("types") or [{}])[0].get("name", "")
        res.append({"Название": r.get("name"), "Роль": {"Officer": "участник (директор, акционер)", "Entity": "офшорная компания",
                                                        "Intermediary": "посредник", "Address": "адрес"}.get(t, t),
                    "Откуда": r.get("description", ""), "Совпадение, %": round(r.get("score") or 0),
                    "Карточка": f"https://offshoreleaks.icij.org/nodes/{r.get('id')}"})
    return {"Запрос": q, "Найдено": len(res), "Записи": res,
            "Поиск на сайте": f"https://offshoreleaks.icij.org/search?q={urllib.parse.quote(q)}",
            "Подсказка": "Присутствие в базе не означает нарушения закона: многие офшорные структуры легальны."}


# ================================================================= Companies House (Великобритания)
CH = "https://api.company-information.service.gov.uk"


def _ch(path, key):
    auth = base64.b64encode((key + ":").encode()).decode()
    return T._get_json(CH + path, headers={"Authorization": "Basic " + auth}, timeout=30)


def company_uk(p):
    """Компания в реестре Великобритании: статус, адрес, руководители, бенефициары (PSC), граф владения,
    признаки номинальных директоров и «массового» адреса регистрации. Нужен бесплатный ключ Companies House."""
    key = T.key("companies_house")
    q = p.get("q", "").strip()
    if not key:
        return {"Нужен ключ": "Бесплатный ключ: developer.company-information.service.gov.uk → Настройки Provenio → Companies House",
                "Поиск на сайте": f"https://find-and-update.company-information.service.gov.uk/search?q={urllib.parse.quote(q)}"}
    job = p.get("_job") or T.Job()
    num = q.upper().replace(" ", "")
    if not re.fullmatch(r"[A-Z]{0,2}\d{6,8}", num):
        s = _ch("/search/companies?q=" + urllib.parse.quote(q) + "&items_per_page=10", key)
        items = s.get("items", [])
        if not items:
            raise ValueError("Компания не найдена")
        num = items[0]["company_number"]
        others = [{"Название": i.get("title"), "Номер": i.get("company_number"), "Статус": i.get("company_status")} for i in items[1:]]
    else:
        others = []
    prof = _ch(f"/company/{num}", key)
    job.note("Руководители…")
    officers = _ch(f"/company/{num}/officers?items_per_page=100", key).get("items", [])
    try:
        psc = _ch(f"/company/{num}/persons-with-significant-control", key).get("items", [])
    except urllib.error.HTTPError:
        psc = []
    name = prof.get("company_name")
    links, offs = [], []
    for o in officers[:40]:
        appts = None
        link = ((o.get("links") or {}).get("officer") or {}).get("appointments")
        if link and not o.get("resigned_on"):
            try:
                appts = _ch(link + "?items_per_page=1", key).get("total_results")
            except Exception:
                pass
        role = o.get("officer_role", "")
        offs.append({"Имя": o.get("name"), "Роль": role, "Назначен": o.get("appointed_on"), "Ушёл": o.get("resigned_on", ""),
                     "Гражданство": o.get("nationality", ""), "Страна проживания": o.get("country_of_residence", ""),
                     "Всего назначений": appts,
                     "Номинальный?": "возможно: больше 20 компаний" if appts and appts > 20 else ""})
        if not o.get("resigned_on"):
            links.append({"from": o.get("name"), "to": name, "role": role})
    owners = []
    for x in psc:
        if x.get("ceased_on"):
            continue
        nat = ", ".join(n.replace("ownership-of-shares-", "доля ").replace("voting-rights-", "голоса ").replace("-percent", "%")
                        .replace("-to-", "–").replace("more-than-", "более ") for n in x.get("natures_of_control", []))
        owners.append({"Имя": x.get("name"), "Вид": x.get("kind", "").replace("-person-with-significant-control", ""),
                       "Контроль": nat, "Гражданство": x.get("nationality", ""), "С": x.get("notified_on")})
        links.append({"from": x.get("name"), "to": name, "role": "владелец: " + nat})
    addr = prof.get("registered_office_address") or {}
    addr_s = ", ".join(v for v in (addr.get("address_line_1"), addr.get("locality"), addr.get("postal_code")) if v)
    mass = None
    if addr.get("postal_code"):
        try:
            job.note("Сколько компаний по этому адресу…")
            a = _ch("/advanced-search/companies?size=1&location=" + urllib.parse.quote(addr.get("postal_code")), key)
            mass = a.get("hits")
        except Exception:
            pass
    flags = []
    if mass and mass > 50:
        flags.append(f"По индексу адреса зарегистрировано {mass} компаний — возможен «массовый» адрес (секретарская фирма)")
    flags += [f"{o['Имя']}: {o['Всего назначений']} назначений" for o in offs if o["Номинальный?"]]
    if not psc:
        flags.append("Бенефициары не раскрыты")
    return {"Организация": name, "Номер": num, "Статус": prof.get("company_status"), "Создана": prof.get("date_of_creation"),
            "Ликвидирована": prof.get("date_of_cessation", ""), "Вид": prof.get("type"), "Адрес": addr_s,
            "Компаний по индексу адреса": mass, "Коды деятельности (SIC)": prof.get("sic_codes", []),
            "Признаки риска": flags or ["не найдено"], "Бенефициары": owners, "Руководители": offs, "Связи": links,
            "Другие компании с похожим названием": others,
            "Карточка": f"https://find-and-update.company-information.service.gov.uk/company/{num}"}


def opencorporates(p):
    """Компании по всему миру (140+ реестров) через OpenCorporates. Нужен ключ API."""
    key = T.key("opencorporates")
    q = p.get("q", "").strip()
    link = f"https://opencorporates.com/companies?q={urllib.parse.quote(q)}"
    if not key:
        return {"Нужен ключ": "opencorporates.com/api_accounts/new → Настройки Provenio → OpenCorporates", "Поиск на сайте": link}
    j = T._get_json(f"https://api.opencorporates.com/v0.4/companies/search?q={urllib.parse.quote(q)}&per_page=30&api_token={key}", timeout=40)
    res = []
    for c in (j.get("results") or {}).get("companies", []):
        c = c.get("company", {})
        res.append({"Организация": c.get("name"), "Страна": c.get("jurisdiction_code"), "Номер": c.get("company_number"),
                    "Статус": c.get("current_status"), "Создана": c.get("incorporation_date"),
                    "Адрес": c.get("registered_address_in_full"), "Карточка": c.get("opencorporates_url")})
    return {"Запрос": q, "Найдено": (j.get("results") or {}).get("total_count"), "Компании": res, "Поиск на сайте": link}


# ================================================================= криптовалюты
BTC_RX = re.compile(r"^(bc1[0-9a-z]{20,90}|[13][1-9A-HJ-NP-Za-km-z]{25,34})$")
ETH_RX = re.compile(r"^0x[0-9a-fA-F]{40}$")


def _btc(addr, job):
    base = "https://mempool.space/api"
    info = T._get_json(f"{base}/address/{addr}", timeout=30)
    cs = info.get("chain_stats", {})
    txs = T._get_json(f"{base}/address/{addr}/txs", timeout=30)
    if len(txs) >= 25:
        job.note("Ещё транзакции…")
        try:
            txs += T._get_json(f"{base}/address/{addr}/txs/chain/{txs[-1]['txid']}", timeout=30)
        except Exception:
            pass
    senders, receivers, cluster = defaultdict(int), defaultdict(int), defaultdict(int)
    times = []
    for tx in txs:
        ins = [v.get("prevout") or {} for v in tx.get("vin", [])]
        in_addrs = {i.get("scriptpubkey_address") for i in ins if i.get("scriptpubkey_address")}
        if tx.get("status", {}).get("block_time"):
            times.append(tx["status"]["block_time"])
        if addr in in_addrs:   # тратит: остальные входы — вероятно тот же владелец
            for a in in_addrs - {addr}:
                cluster[a] += 1
            for o in tx.get("vout", []):
                a = o.get("scriptpubkey_address")
                if a and a not in in_addrs:
                    receivers[a] += o.get("value", 0)
        else:
            got = sum(o.get("value", 0) for o in tx.get("vout", []) if o.get("scriptpubkey_address") == addr)
            for a in in_addrs:
                senders[a] += got // max(1, len(in_addrs))
    btc = lambda s: round(s / 1e8, 8)   # noqa: E731
    top = lambda d: [{"Адрес": a, "BTC": btc(v), "Обозреватель": f"https://mempool.space/address/{a}"}   # noqa: E731
                     for a, v in sorted(d.items(), key=lambda x: -x[1])[:15]]
    return {"Сеть": "Bitcoin", "Адрес": addr,
            "Баланс, BTC": btc(cs.get("funded_txo_sum", 0) - cs.get("spent_txo_sum", 0)),
            "Получено всего, BTC": btc(cs.get("funded_txo_sum", 0)), "Транзакций": cs.get("tx_count"),
            "Разобрано транзакций": len(txs),
            "Период (по разобранным)": (time.strftime("%Y-%m-%d", time.gmtime(min(times))) + " — " +
                                        time.strftime("%Y-%m-%d", time.gmtime(max(times)))) if times else "",
            "Откуда приходили деньги": top(senders), "Куда уходили деньги": top(receivers),
            "Вероятно тот же владелец (общие входы)": [{"Адрес": a, "Совместных трат": n} for a, n in
                                                       sorted(cluster.items(), key=lambda x: -x[1])[:30]],
            "Обозреватель": f"https://mempool.space/address/{addr}"}


def _eth(addr, job):
    base = "https://eth.blockscout.com/api/v2"
    info = T._get_json(f"{base}/addresses/{addr}", timeout=30)
    try:
        cnt = T._get_json(f"{base}/addresses/{addr}/counters", timeout=30)
    except Exception:
        cnt = {}
    j = T._get_json(f"{base}/addresses/{addr}/transactions", timeout=40)
    items = j.get("items", [])
    if j.get("next_page_params"):
        job.note("Ещё транзакции…")
        try:
            items += T._get_json(f"{base}/addresses/{addr}/transactions?" + urllib.parse.urlencode(j["next_page_params"]),
                                 timeout=40).get("items", [])
        except Exception:
            pass
    inc, out = defaultdict(int), defaultdict(int)
    names = {}
    times = []
    low = addr.lower()
    for t in items:
        fr, to = (t.get("from") or {}), (t.get("to") or {})
        val = int(t.get("value") or 0)
        if t.get("timestamp"):
            times.append(t["timestamp"][:10])
        for side in (fr, to):
            if side.get("hash") and (side.get("name") or (side.get("ens_domain_name"))):
                names[side["hash"]] = side.get("name") or side.get("ens_domain_name")
        if (fr.get("hash") or "").lower() == low and to.get("hash"):
            out[to["hash"]] += val
        elif fr.get("hash"):
            inc[fr["hash"]] += val
    eth = lambda w: round(w / 1e18, 6)   # noqa: E731
    top = lambda d: [{"Адрес": a, "ETH": eth(v), "Метка": names.get(a, ""), "Обозреватель": f"https://eth.blockscout.com/address/{a}"}   # noqa: E731
                     for a, v in sorted(d.items(), key=lambda x: -x[1])[:15]]
    return {"Сеть": "Ethereum", "Адрес": addr, "Это контракт": bool(info.get("is_contract")),
            "Имя / ENS": info.get("ens_domain_name") or info.get("name") or "", "Баланс, ETH": eth(int(info.get("coin_balance") or 0)),
            "Транзакций": cnt.get("transactions_count"), "Переводов токенов": cnt.get("token_transfers_count"),
            "Разобрано транзакций": len(items), "Период (по разобранным)": f"{min(times)} — {max(times)}" if times else "",
            "Откуда приходили деньги": top(inc), "Куда уходили деньги": top(out),
            "Метки бирж и сервисов": [{"Адрес": a, "Метка": n} for a, n in names.items()][:20],
            "Обозреватель": f"https://eth.blockscout.com/address/{addr}"}


def crypto_trace(p):
    """Следы денег по адресу Bitcoin или Ethereum: баланс, период, главные отправители и получатели,
    адреса того же владельца (для Bitcoin — эвристика общих входов). Без ключей."""
    a = p.get("q", "").strip().split()[0] if p.get("q", "").strip() else ""
    a = re.sub(r"^(btc|eth|bitcoin|ethereum):", "", a, flags=re.I)
    job = p.get("_job") or T.Job()
    if BTC_RX.match(a):
        r = _btc(a, job)
    elif ETH_RX.match(a):
        r = _eth(a, job)
    else:
        raise ValueError("Введите адрес Bitcoin (1…, 3…, bc1…) или Ethereum (0x…)")
    r["Подсказка"] = ("Кластер по общим входам и метки — эвристика: CoinJoin и биржи дают ложные связи. "
                      "Чтобы идти дальше по цепочке, запустите инструмент для адреса-получателя.")
    return r


# ================================================================= места
def _pt(q):
    m = re.search(r"(-?\d{1,2}(?:\.\d+)?)\s*[,; ]\s*(-?\d{1,3}(?:\.\d+)?)", q or "")
    if not m:
        raise ValueError("Введите координаты: «широта, долгота»")
    return float(m.group(1)), float(m.group(2))


def webcams(p):
    """Веб-камеры рядом с точкой: что видно сейчас и в прошлом (Windy Webcams, бесплатный ключ)."""
    lat, lon = _pt(p.get("q"))
    links = {"Карта камер Windy": f"https://www.windy.com/-Webcams/webcams?{lat},{lon},12",
             "Поиск камер Google": f"https://www.google.com/search?q=webcam+live+near+{lat},{lon}"}
    key = T.key("windy")
    if not key:
        return {"Точка": f"{lat}, {lon}", "Нужен ключ": "api.windy.com/keys → Настройки → Windy Webcams", **links}
    j = T._get_json(f"https://api.windy.com/webcams/api/v3/webcams?nearby={lat},{lon},30&limit=25&include=location,images,urls,player",
                    headers={"x-windy-api-key": key}, timeout=30)
    cams = [{"Камера": w.get("title"), "Где": (w.get("location") or {}).get("city"),
             "Расстояние, км": round(((w.get("location") or {}).get("distance") or 0), 1) or "",
             "Снимок": ((w.get("images") or {}).get("current") or {}).get("preview"),
             "Страница": ((w.get("urls") or {}).get("detail")), "Обновлена": w.get("lastUpdatedOn")} for w in j.get("webcams", [])]
    return {"Точка": f"{lat}, {lon}", "Найдено": len(cams), "Камеры": cams, **links}


def street_photos(p):
    """Уличные фото рядом с точкой (Mapillary, бесплатный токен) с датами съёмки — для сверки вида места."""
    lat, lon = _pt(p.get("q"))
    links = {"Mapillary": f"https://www.mapillary.com/app/?lat={lat}&lng={lon}&z=17",
             "KartaView": f"https://kartaview.org/map/@{lat},{lon},17z",
             "Google Street View": f"https://www.google.com/maps/@?api=1&map_action=pano&viewpoint={lat},{lon}",
             "Яндекс Панорамы": f"https://yandex.ru/maps/?panorama%5Bpoint%5D={lon}%2C{lat}&l=stv%2Csta"}
    key = T.key("mapillary")
    if not key:
        return {"Точка": f"{lat}, {lon}", "Нужен токен": "mapillary.com/dashboard/developers → Настройки → Mapillary", **links}
    d = 0.0015
    j = T._get_json(f"https://graph.mapillary.com/images?access_token={key}&fields=id,captured_at,thumb_1024_url,compass_angle,"
                    f"computed_geometry&bbox={lon - d},{lat - d},{lon + d},{lat + d}&limit=30", timeout=30)
    ph = [{"Снято": time.strftime("%Y-%m-%d", time.gmtime((x.get("captured_at") or 0) / 1000)),
           "Направление, °": round(x.get("compass_angle") or 0), "Фото": x.get("thumb_1024_url"),
           "Открыть": f"https://www.mapillary.com/app/?pKey={x.get('id')}"} for x in j.get("data", [])]
    ph.sort(key=lambda x: x["Снято"])
    return {"Точка": f"{lat}, {lon}", "Найдено": len(ph), "Фото": ph, **links}


def _osm(url):
    req = urllib.request.Request(url, headers={"User-Agent": f"Provenio/{P.APP_VERSION}"})
    with T._open(req, 30) as r:
        return json.loads(r.read(5_000_000))


def osm_history(p):
    """Кто и когда менял объект на карте OpenStreetMap: название, теги, геометрия. Ввод: way/123, ссылка
    на объект OSM или координаты (берётся ближайший объект)."""
    q = p.get("q", "").strip()
    m = re.search(r"(node|way|relation)[/ ](\d+)", q)
    found = None
    if not m:
        lat, lon = _pt(q)
        r = _osm(f"https://nominatim.openstreetmap.org/reverse?lat={lat}&lon={lon}&format=jsonv2&zoom=18")
        if not r.get("osm_type"):
            raise ValueError("Рядом с точкой нет объектов OpenStreetMap")
        typ, oid = r["osm_type"], str(r["osm_id"])
        found = r.get("display_name")
    else:
        typ, oid = m.group(1), m.group(2)
    h = _osm(f"https://api.openstreetmap.org/api/0.6/{typ}/{oid}/history.json").get("elements", [])
    if not h:
        raise ValueError("История не найдена")
    vers, prev, prev_n = [], {}, None
    for v in h:
        tags = v.get("tags", {})
        ch = [f"+{k}={tags[k]}" for k in tags if k not in prev] + [f"-{k}" for k in prev if k not in tags] + \
             [f"{k}: {prev[k]} → {tags[k]}" for k in tags if k in prev and prev[k] != tags[k]]
        if typ == "way" and prev_n is not None and len(v.get("nodes", [])) != prev_n:
            ch.append(f"точек контура: {prev_n} → {len(v.get('nodes', []))}")
        prev_n = len(v.get("nodes", [])) if typ == "way" else None
        vers.append({"Версия": v.get("version"), "Когда": v.get("timestamp"), "Кто": v.get("user", "скрыт"),
                     "Правка": f"https://www.openstreetmap.org/changeset/{v.get('changeset')}",
                     "Изменения": ch[:15] or ["без изменения тегов (геометрия)"], "Удалён": v.get("visible") is False})
        prev = tags
    users = sorted({v["Кто"] for v in vers})
    return {"Объект": f"{typ}/{oid}", "Ближайший к точке": found or "", "Название сейчас": h[-1].get("tags", {}).get("name", ""),
            "Создан": h[0].get("timestamp"), "Версий": len(h), "Авторов правок": len(users), "Авторы": users[:30],
            "История (новые сверху)": vers[::-1][:60], "Открыть": f"https://www.openstreetmap.org/{typ}/{oid}/history",
            "Подсказка": "Резкая смена названия или геометрии незадолго до события — повод проверить, кто и зачем правил карту."}


TOOLS = {"sanctions": sanctions, "offshore_leaks": offshore_leaks, "company_uk": company_uk, "opencorporates": opencorporates,
         "crypto_trace": crypto_trace, "webcams": webcams, "street_photos": street_photos, "osm_history": osm_history}
T.TOOLS.update(TOOLS)
