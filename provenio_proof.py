# -*- coding: utf-8 -*-
"""Provenio 3.9 (партия 1): доказательства, которые выдержат спор.

* Протокол осмотра страницы: сверка часов (NTP), DNS, маршрут, TLS-цепочка, ответ сервера, снимки с хэшами,
  окно времени и пронумерованные приложения с QR-цепочкой.
* Окно времени: «не раньше» — хэш свежего блока Bitcoin и маяк случайности NIST, «не позже» — OpenTimestamps.
* TLS-свидетель: цепочка сертификатов сервера на момент осмотра и её наличие в журналах Certificate Transparency.
* Точная цитата: фраза проверяется по тексту снимка и сохраняется с контекстом.
* Доказательство отсутствия: фразы нет на странице сейчас и в последней архивной копии.
"""
import base64
import hashlib
import html
import json
import os
import platform
import re
import socket
import ssl
import struct
import subprocess
import time
import urllib.parse

import provenio as P
import provenio_qr as Q
import provenio_tools as T

e = html.escape


# ======================================================================= время
def ntp_check(server="pool.ntp.org", timeout=4):
    """Сверка часов по SNTP: разница между часами компьютера и эталоном."""
    pkt = b"\x1b" + 47 * b"\0"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        t0 = time.time()
        s.sendto(pkt, (server, 123))
        data, _ = s.recvfrom(512)
        t1 = time.time()
    finally:
        s.close()
    secs, frac = struct.unpack("!II", data[40:48])
    server_t = secs - 2208988800 + frac / 2 ** 32
    offset = server_t - (t0 + t1) / 2
    return {"Сервер": server, "Время эталона (UTC)": time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(server_t)),
            "Расхождение часов, мс": round(offset * 1000), "Задержка, мс": round((t1 - t0) * 1000),
            "Часы в порядке": abs(offset) < 2}


def time_window_start():
    """Доказательства «не раньше»: этих значений нельзя было знать заранее."""
    out = {}
    try:
        h = T._get("https://mempool.space/api/blocks/tip/hash", timeout=12)[3].decode().strip()
        b = T._get_json(f"https://mempool.space/api/block/{h}", timeout=12)
        out["bitcoin"] = {"Блок": b.get("height"), "Хэш": h,
                          "Время блока (UTC)": time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(b.get("timestamp", 0)))}
    except Exception as ex:   # noqa: BLE001 — сеть: окно без этой опоры
        out["bitcoin"] = {"Ошибка": f"{type(ex).__name__}: {str(ex)[:120]}"}
    try:
        p = T._get_json("https://beacon.nist.gov/beacon/2.0/pulse/last", timeout=12).get("pulse", {})
        out["nist"] = {"Импульс": p.get("pulseIndex"), "Время (UTC)": str(p.get("timeStamp", ""))[:19].replace("T", " "),
                       "Значение": p.get("outputValue", "")[:128]}
    except Exception as ex:   # noqa: BLE001
        out["nist"] = {"Ошибка": f"{type(ex).__name__}: {str(ex)[:120]}"}
    return out


# ======================================================================= сеть
def dns_snapshot(host):
    ips = {"IPv4": [], "IPv6": []}
    for fam, _, _, _, sa in socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP):
        key = "IPv6" if fam == socket.AF_INET6 else "IPv4"
        if sa[0] not in ips[key]:
            ips[key].append(sa[0])
    return ips


def traceroute(host, hops=18, timeout=60):
    cmd = ["tracert", "-d", "-h", str(hops), "-w", "500", host] if os.name == "nt" else ["traceroute", "-n", "-m", str(hops), host]
    try:
        out = subprocess.run(cmd, capture_output=True, timeout=timeout,
                             creationflags=0x08000000 if os.name == "nt" else 0).stdout.decode("cp866" if os.name == "nt" else "utf-8", "replace")
    except (OSError, subprocess.TimeoutExpired) as ex:
        return {"Ошибка": f"маршрут не построен: {type(ex).__name__}"}
    rows = []
    for line in out.splitlines():
        m = re.match(r"\s*(\d+)\s+(.*)$", line)
        if m:
            ip = re.findall(r"\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f:]{6,}", m.group(2))
            rows.append({"Шаг": int(m.group(1)), "Узел": ip[-1] if ip else "*", "Строка": " ".join(m.group(2).split())[:120]})
    return {"Шагов": len(rows), "Маршрут": rows}


def tls_chain(host, port=443, timeout=12):
    """Цепочка сертификатов, которую сервер предъявил сейчас, и её проверка в журналах CT (crt.sh)."""
    ctx = ssl.create_default_context()
    verified = True
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw, ctx.wrap_socket(raw, server_hostname=host) as s:
            leaf = s.getpeercert()
            chain = [bytes(c) for c in (s.get_verified_chain() if hasattr(s, "get_verified_chain") else [s.getpeercert(True)])]
            proto, cipher = s.version(), s.cipher()[0]
    except ssl.SSLCertVerificationError as ex:
        verified = False
        ctx = ssl._create_unverified_context()
        with socket.create_connection((host, port), timeout=timeout) as raw, ctx.wrap_socket(raw, server_hostname=host) as s:
            leaf = {}
            chain = [bytes(c) for c in (s.get_unverified_chain() if hasattr(s, "get_unverified_chain") else [s.getpeercert(True)])]
            proto, cipher = s.version(), s.cipher()[0]
        leaf["_error"] = str(ex)[:160]
    certs = []
    for i, der in enumerate(chain):
        fp = hashlib.sha256(der).hexdigest()
        certs.append({"№": i, "SHA-256": fp, "PEM": ssl.DER_cert_to_PEM_cert(der)})
    subj = dict(x[0] for x in leaf.get("subject", ())) if leaf.get("subject") else {}
    iss = dict(x[0] for x in leaf.get("issuer", ())) if leaf.get("issuer") else {}
    ct = None
    try:
        lst = T._get_json(f"https://crt.sh/?sha256={certs[0]['SHA-256']}&output=json", timeout=15)
        ct = (lst[0].get("id") if isinstance(lst, list) and lst else None) if lst is not None else None
    except Exception:   # noqa: BLE001 — crt.sh часто медленный
        ct = "не удалось проверить"
    return {"Узел": host, "Проверена цепочка": verified, "Протокол": proto, "Шифр": cipher,
            "Владелец": subj.get("commonName", ""), "Организация": subj.get("organizationName", ""),
            "Издатель": iss.get("organizationName", "") or iss.get("commonName", ""),
            "Действует с": leaf.get("notBefore", ""), "Действует до": leaf.get("notAfter", ""),
            "Имена": [v for k, v in leaf.get("subjectAltName", ()) if k == "DNS"][:30],
            "Отпечаток листа SHA-256": certs[0]["SHA-256"],
            "В журналах CT (crt.sh)": (f"да, запись {ct}" if isinstance(ct, int) else ct or "не найден"),
            "Сертификаты": certs, "Ошибка проверки": leaf.get("_error", "")}


def response_headers(url, timeout=20):
    import urllib.request
    req = urllib.request.Request(url, headers={"User-Agent": P.USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return {"Код": r.status, "Итоговый адрес": r.geturl(), "Заголовки": dict(r.headers.items())}
    except Exception as ex:   # noqa: BLE001
        return {"Ошибка": f"{type(ex).__name__}: {str(ex)[:160]}"}


# ======================================================================= QR-цепочка приложений
def chain_link(prev, sha):
    return hashlib.sha256(f"{prev}|{sha}".encode()).hexdigest()


def qr_block(label, payload, size=3):
    return (f'<div class="qr"><div>{Q.qr_svg(payload, scale=size, border=2)}</div>'
            f'<div><b>{e(label)}</b><br><code>{e(payload)}</code></div></div>')


def appendix_chain(items, case_id):
    """items: [(название, sha256)] → [(№, название, sha, звено, QR-полезная нагрузка)]. Звено = sha256(предыдущее|sha)."""
    out, prev = [], "GENESIS"
    for i, (name, sha) in enumerate(items, 1):
        link = chain_link(prev, sha)
        out.append((i, name, sha, link, f"PV|{case_id}|{i}|{sha[:16]}|{link[:16]}"))
        prev = link
    return out


# ======================================================================= протокол осмотра
CSS = """body{font:14px/1.55 Georgia,serif;color:#111;max-width:860px;margin:30px auto;padding:0 24px}
h1{font:600 20px Arial,sans-serif;letter-spacing:.04em;text-align:center;margin-bottom:4px}
.sub{text-align:center;color:#555;margin-bottom:22px}h2{font:600 14px Arial,sans-serif;letter-spacing:.08em;text-transform:uppercase;margin:24px 0 8px;border-bottom:1px solid #111;padding-bottom:4px}
table{border-collapse:collapse;width:100%;font-size:13px;table-layout:fixed}td,th{border:1px solid #bbb;padding:5px 7px;vertical-align:top;text-align:left}th{background:#f2f2f2;width:34%}
code{font:12px Consolas,monospace;word-break:break-all}.qr{display:flex;gap:12px;align-items:center;margin:8px 0;page-break-inside:avoid}
.qr svg{width:96px;height:96px}.note{color:#555;font-size:12.5px}.sig{margin-top:40px;display:flex;justify-content:space-between}
.app{page-break-before:always}pre{font:11px Consolas,monospace;white-space:pre-wrap;word-break:break-all}"""


def _val(v):
    if isinstance(v, bool):
        return "да" if v else "нет"
    return v if isinstance(v, str) and v.startswith("<") else e(str(v))


def _rows(d):
    return "".join(f"<tr><th>{e(str(k))}</th><td>{_val(v)}</td></tr>" for k, v in d.items() if not isinstance(v, (list, dict)))


def protocol_html(p):
    a = p["appendix"]
    head = (f"<!doctype html><html lang=\"ru\"><meta charset=\"utf-8\"><title>Протокол осмотра № {p['no']}</title><style>{CSS}</style><body>"
            f"<h1>ПРОТОКОЛ ОСМОТРА ИНТЕРНЕТ-СТРАНИЦЫ № {p['no']}</h1>"
            f"<div class=\"sub\">составлен программой Provenio {e(P.APP_VERSION)} · кейс «{e(p['case'])}»</div>")
    body = [f"<h2>1. Время и место осмотра</h2><table>{_rows(p['place'])}</table>",
            f"<h2>2. Сверка часов</h2><table>{_rows(p['ntp'])}</table>",
            f"<h2>3. Предмет осмотра</h2><table>{_rows({'Адрес': p['url'], 'Узел': p['host']})}</table>",
            "<h2>4. Ход осмотра</h2><p>4.1. Адреса узла по DNS на момент осмотра:</p><table>" +
            _rows({k: ", ".join(v) or "—" for k, v in p["dns"].items()}) + "</table>",
            "<p>4.2. Маршрут до сервера:</p><table>" + ("".join(f"<tr><th>{r['Шаг']}</th><td><code>{e(r['Строка'])}</code></td></tr>"
                                                          for r in p["route"].get("Маршрут", [])) or
                                                  f"<tr><td>{e(p['route'].get('Ошибка', 'нет данных'))}</td></tr>") + "</table>",
            f"<p>4.3. Сертификат сервера (TLS-свидетель):</p><table>{_rows({k: v for k, v in p['tls'].items() if k not in ('Сертификаты',)})}</table>",
            f"<p>4.4. Ответ сервера:</p><table>{_rows({k: v for k, v in p['headers'].items() if k != 'Заголовки'})}" +
            "".join(f"<tr><th><code>{e(k)}</code></th><td><code>{e(str(v)[:300])}</code></td></tr>"
                    for k, v in (p["headers"].get("Заголовки") or {}).items()) + "</table>",
            "<h2>5. Окно времени</h2><p class=\"note\">«Не раньше»: значения ниже нельзя было знать до их публикации. "
            "«Не позже»: хэш этого протокола закреплён в Bitcoin через OpenTimestamps (подтверждение — в течение нескольких часов).</p>"
            f"<table>{_rows({'Не раньше: блок Bitcoin': p['window'].get('bitcoin', {}).get('Блок', '—'), 'Хэш блока': p['window'].get('bitcoin', {}).get('Хэш', '—'), 'Время блока (UTC)': p['window'].get('bitcoin', {}).get('Время блока (UTC)', '—'), 'Не раньше: маяк NIST, импульс': p['window'].get('nist', {}).get('Импульс', '—'), 'Время импульса (UTC)': p['window'].get('nist', {}).get('Время (UTC)', '—'), 'Не позже: OpenTimestamps': p.get('ots', 'не закреплено')})}</table>",
            "<h2>6. Результат</h2><table>" + "".join(f"<tr><th>Приложение № {n}: {e(name)}</th><td><code>sha256 {e(sha)}</code></td></tr>"
                                                    for n, name, sha, _, _ in a) + "</table>",
            "<p class=\"note\">Приложения связаны цепочкой: звено каждого = SHA-256(звено предыдущего | хэш приложения). "
            "Если приложение потеряно или подменено, цепочка у следующих не сойдётся.</p>",
            "<h2>7. Приложения</h2>" + "".join(qr_block(f"Приложение № {n}: {name} · звено {link[:16]}…", payload) for n, name, _, link, payload in a),
            "<div class=\"sig\"><span>Осмотр провёл: ________________ / ________________</span><span>Дата: ____________</span></div>",
            "<p class=\"note\">Протокол составлен программой автоматически и не заменяет нотариальное заверение; "
            "он фиксирует процедуру так, чтобы её можно было проверить и повторить.</p></body></html>"]
    return head + "".join(body)


def inspection(store, case_id, url, capture=None, job=None):
    """Полный осмотр страницы с протоколом. Возвращает id источника и хэш протокола."""
    job = job or T.Job()
    url = P.normalize_url(url)
    host = urllib.parse.urlsplit(url).hostname or ""
    if not host:
        raise ValueError("Укажите адрес страницы")
    case = store.case(case_id)
    job.note("Окно времени: блок Bitcoin и маяк NIST…")
    window = time_window_start()
    job.note("Сверка часов (NTP)…")
    try:
        ntp = ntp_check()
    except OSError as ex:
        ntp = {"Ошибка": f"NTP недоступен: {type(ex).__name__}"}
    job.note("DNS…")
    try:
        dns = dns_snapshot(host)
    except OSError as ex:
        dns = {"IPv4": [], "IPv6": [], "Ошибка": [str(ex)[:120]]}
    job.note("Маршрут до сервера (до минуты)…")
    route = traceroute(host)
    job.note("Сертификат сервера…")
    try:
        tls = tls_chain(host) if url.startswith("https") else {"Узел": host, "Протокол": "без TLS (http)"}
    except OSError as ex:
        tls = {"Узел": host, "Ошибка проверки": f"{type(ex).__name__}: {str(ex)[:120]}"}
    headers = response_headers(url)
    job.note("Снимок страницы…")
    sid, status = store.add_source(case_id, url, capture=capture)
    src = store.source(sid)
    atts = store.attachments(case_id).get(sid, [])
    items = [("снимок HTML", src["sha256"] or "—")] + [(f"{a['kind']} ({a['file'].split('.')[-1]})", a["sha256"]) for a in atts]
    pem = "".join(c["PEM"] for c in tls.get("Сертификаты", []))
    if pem:
        store.add_attachment(sid, "tls", pem.encode(), "pem", note=f"цепочка сертификатов {host}")
        items.append(("цепочка сертификатов (PEM)", hashlib.sha256(pem.encode()).hexdigest()))
    meta = json.dumps({"window": window, "ntp": ntp, "dns": dns, "route": route, "headers": headers,
                       "tls": {k: v for k, v in tls.items() if k != "Сертификаты"}}, ensure_ascii=False, indent=1, default=str).encode()
    store.add_attachment(sid, "inspection", meta, "json", note="данные осмотра")
    items.append(("данные осмотра (JSON)", hashlib.sha256(meta).hexdigest()))
    place = {"Дата и время начала (UTC)": P.now_iso(), "Часовой пояс компьютера": time.strftime("%z"),
             "Компьютер": platform.node(), "Система": f"{platform.system()} {platform.release()}",
             "Программа": f"Provenio {P.APP_VERSION}", "Источник в кейсе": f"#{sid} · {status}"}
    p = {"no": sid, "case": case["name"] if case else "", "url": url, "host": host, "place": place, "ntp": ntp,
         "dns": dns, "route": route, "tls": tls, "headers": headers, "window": window,
         "appendix": appendix_chain(items, case_id)}
    page = protocol_html(p)
    digest = hashlib.sha256(page.encode()).hexdigest()
    try:
        import provenio_unique as UQ
        proof, _ = UQ.ots_stamp(bytes.fromhex(digest))
        store.add_anchor(case_id, "protocol", f"protocol:{sid}", digest, proof)
        p["ots"] = f"запрошено, sha256 протокола {digest[:16]}… (подтверждение — в «Якорях»)"
        page = protocol_html(p)
    except Exception as ex:   # noqa: BLE001 — без сети якорь не ставится, протокол остаётся
        p["ots"] = f"не закреплено: {type(ex).__name__}"
        page = protocol_html(p)
    fname = store.add_attachment(sid, "protocol", page.encode(), "html", note=f"Протокол осмотра № {sid}")
    store.audit("inspection", f"case={case_id} source={sid} {url}")
    return {"Источник": sid, "Статус": status, "Протокол": fname, "Приложений": len(p["appendix"]),
            "Часы": ntp.get("Расхождение часов, мс", ntp.get("Ошибка")), "TLS": tls.get("Отпечаток листа SHA-256", tls.get("Ошибка проверки", "")),
            "Не раньше": window.get("bitcoin", {}).get("Время блока (UTC)", "—")}


def tls_witness(store, sid):
    s = store.source(sid)
    host = urllib.parse.urlsplit(s["final_url"] or s["url"]).hostname
    t = tls_chain(host)
    pem = "".join(c["PEM"] for c in t["Сертификаты"])
    store.add_attachment(sid, "tls", pem.encode(), "pem", note=f"TLS-свидетель {host} {P.now_iso()}")
    return {k: v for k, v in t.items() if k != "Сертификаты"}


# ======================================================================= точная цитата
def ungzip(data):
    if isinstance(data, (bytes, bytearray)) and data[:2] == bytes((0x1F, 0x8B)):
        import gzip
        try:
            return gzip.decompress(data)
        except OSError:
            return data
    return data


def page_text(data):
    """Весь видимый текст страницы, включая заголовки (без скриптов и стилей) — для цитат и проверки отсутствия."""
    if not data:
        return ""
    data = ungzip(data)
    s = data.decode("utf-8", "replace") if isinstance(data, (bytes, bytearray)) else str(data)
    s = re.sub(r"(?is)<(script|style|noscript|template)[^>]*>.*?</\1\s*>", " ", s)
    s = re.sub(r"(?s)<!--.*?-->", " ", s)
    s = re.sub(r"(?s)<[^>]+>", " ", s)
    return " ".join(html.unescape(s).split())


def find_quote(store, sid, quote):
    s = store.source(sid)
    if not s:
        raise ValueError("Источник не найден")
    data = store.snapshot_bytes(s) or b""
    flat = page_text(data) if (s.get("ctype") or "text/html").startswith("text/html") else " ".join(data.decode("utf-8", "replace").split())
    q = " ".join(str(quote).split())
    if len(q) < 4:
        raise ValueError("Цитата слишком короткая")
    i = flat.lower().find(q.lower())
    if i < 0:
        raise ValueError("Такой фразы в снимке нет — проверьте точность цитаты")
    return {"source": sid, "quote": flat[i:i + len(q)], "before": flat[max(0, i - 160):i], "after": flat[i + len(q):i + len(q) + 160],
            "url": s["final_url"] or s["url"], "sha256": s["sha256"], "fragment": "#:~:text=" + urllib.parse.quote(flat[i:i + len(q)][:300])}


def add_quote(store, case_id, sid, quote, parent=None):
    q = find_quote(store, sid, quote)
    lst = store.kv_get(case_id, "quotes", []) or []
    q["id"] = len(lst) + 1
    q["ts"] = P.now_iso()
    lst.append(q)
    store.kv_set(case_id, "quotes", lst)
    step = store.chain_add(case_id, "source", f"«{q['quote'][:180]}»",
                           f"Точная цитата из источника #{sid} (sha256 {q['sha256'][:12]}…)", parent, str(sid))
    q["step"] = step
    store.kv_set(case_id, "quotes", lst)
    return q


def quotes_html(store, case_id):
    lst = store.kv_get(case_id, "quotes", []) or []
    if not lst:
        return ""
    return "<h2>Точные цитаты</h2>" + "".join(
        f"<blockquote style=\"border-left:3px solid #111;margin:10px 0;padding:4px 12px\"><small>…{e(q['before'][-120:])}</small>"
        f"<mark>{e(q['quote'])}</mark><small>{e(q['after'][:120])}…</small><br><small>Источник #{q['source']} · "
        f"<a href=\"{e(q['url'] + q['fragment'])}\">{e(q['url'])}</a> · sha256 <code>{e(q['sha256'][:16])}…</code></small></blockquote>"
        for q in lst)


# ======================================================================= приложения отчёта с QR-цепочкой
def report_appendix(store, case):
    srcs = [s for s in store.sources(case["id"]) if s.get("sha256")]
    if not srcs:
        return ""
    ch = appendix_chain([(f"#{s['id']} {s['url'][:80]}", s["sha256"]) for s in srcs], case["id"])
    return ("<h2>Приложения: нумерация и цепочка</h2><p><small>Звено каждого приложения = SHA-256(звено предыдущего | хэш снимка). "
            "QR на распечатке позволяет проверить номер, хэш и звено телефоном; пропуск или подмена страницы ломает цепочку.</small></p>"
            + "".join(qr_block(f"Приложение № {n}: {name}", payload, 2) for n, name, _, _, payload in ch))


# ======================================================================= доказательство отсутствия
def absence(p):
    """Фразы нет на странице сейчас и в последней копии Internet Archive. Результат — улика с хэшами."""
    raw = p.get("q", "")
    url, _, phr = raw.partition("|")
    url = P.normalize_url(url.strip())
    phrases = [x.strip() for x in re.split(r"[;\n]", phr) if x.strip()]
    if not url or not phrases:
        raise ValueError("Формат: адрес | фраза; ещё фраза")
    job = p.get("_job") or T.Job()
    job.note("Загружаю страницу…")
    code, hd, final, body = T._get(url, max_bytes=5_000_000, timeout=25)
    now_text = page_text(body).lower()
    now_sha = hashlib.sha256(body).hexdigest()
    arch = {}
    try:
        job.note("Ищу последнюю копию в Internet Archive…")
        rows = T._get_json(f"https://web.archive.org/cdx/search/cdx?url={urllib.parse.quote(url)}&output=json&limit=-1&filter=statuscode:200", timeout=25)
        if rows and len(rows) > 1:
            ts = rows[-1][1]
            _, _, _, ab = T._get(f"https://web.archive.org/web/{ts}id_/{url}", max_bytes=5_000_000, timeout=30)
            ab = ungzip(ab)
            arch = {"when": f"{ts[:4]}-{ts[4:6]}-{ts[6:8]} {ts[8:10]}:{ts[10:12]}", "text": page_text(ab).lower(),
                    "sha": hashlib.sha256(ab).hexdigest(), "url": f"https://web.archive.org/web/{ts}/{url}"}
    except Exception as ex:   # noqa: BLE001
        arch = {"error": f"{type(ex).__name__}: {str(ex)[:100]}"}
    res = []
    for ph in phrases:
        low = " ".join(ph.split()).lower()
        res.append({"Фраза": ph, "На странице сейчас": "есть" if low in now_text else "нет",
                    "В архиве": ("есть" if low in arch["text"] else "нет") if "text" in arch else "архива нет"})
    return {"Адрес": final, "Проверено (UTC)": P.now_iso(), "Ответ": code, "SHA-256 страницы": now_sha,
            "Архивная копия": arch.get("url", arch.get("error", "не найдена")), "Дата копии": arch.get("when", ""),
            "SHA-256 копии": arch.get("sha", ""), "Фразы": res,
            "Вывод": ("Ни одной фразы нет ни на странице, ни в архиве" if all(r["На странице сейчас"] == "нет" and r["В архиве"] != "есть" for r in res)
                      else "Часть фраз найдена — смотрите таблицу"),
            "Важно": "Отсутствие доказано на момент проверки и для этих копий; сохраните результат в кейс."}


TOOLS = {"absence": absence}
T.TOOLS.update(TOOLS)
