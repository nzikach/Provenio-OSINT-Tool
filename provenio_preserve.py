"""3.5: сохранение доказательств.

- живы ли источники (исчезнувшие страницы, мягкие 404, смена адреса);
- внешние архивы: Internet Archive и archive.today (готовые копии + ручная отправка);
- экспорт кейса в WARC (формат веб-архивов, открывается в ReplayWeb.page / pywb);
- полный архив публичного Telegram-канала (листание t.me/s/);
- скриншот всей страницы через протокол DevTools (не только первого экрана);
- сохранение видео со страницы как вложения;
- метаданные MP4/MOV: дата съёмки, длительность, размер кадра, координаты, устройство.
"""
import base64
import datetime as dt
import gzip
import hashlib
import html as _html
import http.client
import io
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import uuid
from concurrent.futures import ThreadPoolExecutor

import provenio_tools as T

# ================================================================= живы ли источники
SOFT404 = ("page not found", "not found", "страница не найдена", "страница удалена", "404",
           "this account doesn", "account suspended", "this page isn", "this content isn",
           "user not found", "профиль удал", "пользователь удал", "аккаунт удал", "запись удалена",
           "video unavailable", "видео недоступно", "this video has been removed", "post was deleted")


def _title(text):
    m = re.search(r"<title[^>]*>(.*?)</title>", text, re.S | re.I)
    h = re.search(r"<h1[^>]*>(.*?)</h1>", text, re.S | re.I)
    t = " ".join(re.sub(r"<[^>]+>", " ", x.group(1)) for x in (m, h) if x)
    return _html.unescape(" ".join(t.split()))[:200]


def check_alive(url, timeout=20):
    """Одна страница: жива, удалена (404/410/451), похожа на удалённую (мягкий 404), переехала, недоступна."""
    r = {"url": url, "code": None, "verdict": "", "final": url, "title": ""}
    try:
        code, hdr, final, data = T._get(url, headers={"User-Agent": T.BROWSER_UA}, timeout=timeout,
                                        max_bytes=400_000, retries=0)
        text = data.decode("utf-8", "replace")
        r.update(code=code, final=final, title=_title(text))
        low = r["title"].lower()
        if any(k in low for k in SOFT404):
            r["verdict"] = "похоже, удалена"
        elif T._host(final) != T._host(url) or urllib.parse.urlparse(final).path.rstrip("/") in ("", "/login", "/signin") \
                and urllib.parse.urlparse(url).path.rstrip("/") not in ("", "/login", "/signin"):
            r["verdict"] = "переадресует в другое место"
        else:
            r["verdict"] = "жива"
    except urllib.error.HTTPError as e:
        r["code"] = e.code
        r["verdict"] = "удалена" if e.code in (404, 410, 451) else \
            "закрыта (нужен вход или блокировка ботов)" if e.code in (401, 403, 429) else f"ошибка сервера {e.code}"
    except Exception as e:
        r["verdict"] = "недоступна: " + (str(getattr(e, "reason", "")) or type(e).__name__)[:80]
    return r


GONE = ("удалена", "похоже, удалена")


def alive_case(store, case_id, job=None):
    """Проверяет все веб-источники кейса (по одному адресу на цепочку версий)."""
    roots = [s for s in store.sources(case_id) if s.get("kind") == "web" and not s.get("parent_id")]
    out = []
    if job:
        job.all = len(roots)

    def one(s):
        r = check_alive(s["final_url"] or s["url"])
        if job:
            job.done += 1
            job.note(f"Проверено {job.done} из {len(roots)}")
        return s, r
    with ThreadPoolExecutor(6) as ex:
        for s, r in ex.map(one, roots):
            out.append({"Источник": s["id"], "Адрес": s["url"], "Код": r["code"], "Состояние": r["verdict"],
                        "Заголовок сейчас": r["title"], "Был заголовок": s.get("title") or "",
                        "Копия в кейсе": s.get("sha256") or "нет",
                        "Архивировано": s.get("fetched")})
            if r["verdict"] in GONE:
                store.notify(case_id, f"Источник исчез ({r['verdict']}): {s['url']}. "
                                      f"Копия #{s['id']} сохранена в кейсе {s.get('fetched') or ''}")
    store.audit("alive_check", f"case={case_id} проверено {len(out)}, исчезло "
                               f"{sum(1 for x in out if x['Состояние'] in GONE)}")
    order = {"удалена": 0, "похоже, удалена": 1}
    out.sort(key=lambda x: (order.get(x["Состояние"], 2 if x["Состояние"] != "жива" else 3), x["Источник"]))
    return out


# ================================================================= внешние архивы
def ext_archives(p):
    """Готовые копии страницы в Internet Archive и archive.today, сохранение в Internet Archive
    и ссылка для ручной отправки в archive.today (он защищён капчей — её Provenio не обходит)."""
    url = p["q"].strip()
    if not re.match(r"^https?://", url, re.I):
        url = "https://" + url
    job = p.get("_job") or T.Job()
    out = {"Адрес": url}
    enc = urllib.parse.quote(url, safe="")
    # Internet Archive: ближайшая копия
    try:
        _, _, _, data = T._get(f"https://web.archive.org/cdx/search/cdx?url={enc}&output=json&fl=timestamp,statuscode"
                               f"&filter=statuscode:[23]..&collapse=timestamp:8", timeout=40, max_bytes=3_000_000)
        rows = (json.loads(data.decode("utf-8", "replace") or "[]") or [[]])[1:]
        out["Internet Archive: копий (по дням)"] = len(rows)
        if rows:
            out["Internet Archive: первая копия"] = f"https://web.archive.org/web/{rows[0][0]}/{url}"
            out["Internet Archive: последняя копия"] = f"https://web.archive.org/web/{rows[-1][0]}/{url}"
    except Exception as e:
        out["Internet Archive: последняя копия"] = f"не ответил ({type(e).__name__})"
    # Internet Archive: сохранить сейчас
    if p.get("save", True):
        job.note("Internet Archive сохраняет страницу…")
        try:
            code, hdr, final, _ = T._get("https://web.archive.org/save/" + url,
                                         headers={"User-Agent": T.BROWSER_UA}, timeout=90, max_bytes=50_000)
            loc = hdr.get("Content-Location") or hdr.get("content-location") or ""
            out["Internet Archive: сохранено сейчас"] = ("https://web.archive.org" + loc) if loc.startswith("/web/") \
                else final if "/web/" in final else f"запрос принят (HTTP {code})"
        except Exception as e:
            out["Internet Archive: сохранено сейчас"] = f"не удалось ({type(e).__name__}: {str(e)[:60]})"
    # archive.today: список готовых копий (timemap)
    job.note("archive.today: ищу готовые копии…")
    mem = []
    for host in ("archive.ph", "archive.today"):
        try:
            _, _, _, data = T._get(f"https://{host}/timemap/{url}", headers={"User-Agent": T.BROWSER_UA},
                                   timeout=25, max_bytes=500_000, retries=0)
            for link, dtm in re.findall(r'<(https?://archive\.[a-z]+/[A-Za-z0-9]{4,}[^>]*)>;\s*rel="[^"]*memento[^"]*";'
                                        r'\s*datetime="([^"]+)"', data.decode("utf-8", "replace")):
                mem.append({"Копия": link, "Дата": dtm})
            break
        except urllib.error.HTTPError as e:
            if e.code == 404:
                break
        except Exception:
            continue
    out["archive.today: копий"] = len(mem)
    out["archive.today: копии"] = mem[-30:][::-1]
    out["Отправить в archive.today вручную"] = f"https://archive.ph/?run=1&url={enc}"
    out["Последняя копия archive.today"] = f"https://archive.ph/newest/{url}"
    out["Ghostarchive: поиск"] = f"https://ghostarchive.org/search?term={enc}"
    out["Подсказка"] = ("Копии в двух независимых архивах — сильный довод, что страница существовала именно в таком виде. "
                        "archive.today показывает капчу ботам, поэтому отправка туда — вручную по ссылке.")
    return out


# ================================================================= WARC
def _warc_date(s):
    for fmt in ("%Y-%m-%d %H:%M:%S UTC", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%d %H:%M:%S"):
        try:
            d = dt.datetime.strptime((s or "").strip(), fmt)
            return d.strftime("%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            continue
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _warc_record(rtype, block, ctype, date, uri=None, extra=()):
    rid = f"<urn:uuid:{uuid.uuid4()}>"
    sha1 = base64.b32encode(hashlib.sha1(block).digest()).decode()
    head = ["WARC/1.1", f"WARC-Type: {rtype}", f"WARC-Record-ID: {rid}", f"WARC-Date: {date}"]
    if uri:
        head.append(f"WARC-Target-URI: {uri}")
    head += [f"WARC-Block-Digest: sha1:{sha1}", f"Content-Type: {ctype}"]
    head += [f"{k}: {v}" for k, v in extra]
    head.append(f"Content-Length: {len(block)}")
    raw = ("\r\n".join(head) + "\r\n\r\n").encode("utf-8") + block + b"\r\n\r\n"
    return rid, gzip.compress(raw, 6)


def build_warc(store, case, app_version=""):
    """Кейс как .warc.gz: каждый снимок страницы — resource-запись с исходным адресом и датой,
    скриншоты/PDF/видео — связанные записи, заметки и надёжность — metadata."""
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    buf = io.BytesIO()
    info = (f"software: Provenio {app_version}\r\nformat: WARC File Format 1.1\r\n"
            f"description: кейс «{case['name']}», экспорт {now}\r\n"
            f"conformsTo: https://iipc.github.io/warc-specifications/specifications/warc-format/warc-1.1/\r\n").encode()
    buf.write(_warc_record("warcinfo", info, "application/warc-fields", now)[1])
    atts = store.attachments(case["id"])
    n = 0
    for s in store.sources(case["id"]):
        data = store.snapshot_bytes(s)
        if not data:
            continue
        date = _warc_date(s.get("fetched"))
        uri = s.get("final_url") or s["url"]
        if not re.match(r"^https?://", uri or ""):
            uri = f"urn:provenio:source:{s['id']}"
        ctype = (s.get("ctype") or "text/html") + ("; charset=utf-8" if (s.get("ctype") or "").startswith("text/")
                                                    and "charset" not in (s.get("ctype") or "") else "")
        rid, rec = _warc_record("resource", data, ctype, date, uri,
                                [("Provenio-Source-Id", s["id"]), ("Provenio-SHA256", s.get("sha256") or "")])
        buf.write(rec)
        n += 1
        meta = (f"status: {s.get('status')}\r\nreliability: {s.get('reliability')}\r\n"
                f"title: {(s.get('title') or '').replace(chr(10), ' ')}\r\nnote: {(s.get('note') or '').replace(chr(10), ' ')}\r\n").encode()
        buf.write(_warc_record("metadata", meta, "application/warc-fields", date, uri, [("WARC-Refers-To", rid)])[1])
        for a in atts.get(s["id"], []):
            path = os.path.join(store.snap_dir, a["file"])
            try:
                with open(path, "rb") as f:
                    blob = f.read()
            except OSError:
                continue
            ext = a["file"].rsplit(".", 1)[-1].lower()
            ct = {"png": "image/png", "pdf": "application/pdf", "json": "application/json", "mp4": "video/mp4",
                  "webm": "video/webm", "mov": "video/quicktime", "jpg": "image/jpeg"}.get(ext, "application/octet-stream")
            buf.write(_warc_record("resource", blob, ct, _warc_date(a.get("created")),
                                   f"urn:provenio:{a['kind']}:{s['id']}/{a['file']}",
                                   [("WARC-Refers-To", rid), ("Provenio-SHA256", a.get("sha256") or "")])[1])
    store.audit("warc_exported", f"{case['name']} записей={n}")
    return buf.getvalue()


# ================================================================= архив Telegram-канала
def _tg_posts(text):
    def clean(s):
        s = re.sub(r"<br\s*/?>", "\n", s)
        return _html.unescape(re.sub(r"<[^>]+>", "", s)).strip()
    posts = []
    for block in re.split(r'<div class="tgme_widget_message_wrap', text)[1:]:
        pid = re.search(r'data-post="([^"]+)"', block)
        if not pid:
            continue
        body = re.search(r'<div class="tgme_widget_message_text[^"]*"[^>]*>(.*?)</div>', block, re.S)
        when = re.search(r'<time[^>]+datetime="([^"]+)"', block)
        views = re.search(r'<span class="tgme_widget_message_views">([^<]+)', block)
        fwd = re.search(r'tgme_widget_message_forwarded_from_name"[^>]*>(.*?)</', block, re.S)
        edited = "edited" in block[:4000] and re.search(r'tgme_widget_message_meta">\s*edited', block)
        media = re.findall(r"background-image:url\('(https://[^']+)'\)", block)
        video = re.findall(r'<video[^>]+src="(https://[^"]+)"', block)
        links = re.findall(r'href="(https?://[^"]+)"', body.group(1)) if body else []
        posts.append({"id": pid.group(1), "num": int(pid.group(1).rsplit("/", 1)[-1] or 0),
                      "date": when.group(1) if when else None, "views": views.group(1) if views else None,
                      "forwarded_from": clean(fwd.group(1)) if fwd else None, "edited": bool(edited),
                      "text": clean(body.group(1))[:4000] if body else "",
                      "media": (media + video)[:10], "links": [l for l in links if "t.me/" not in l][:15]})
    return posts


def telegram_archive(p):
    """Все доступные посты публичного канала: листает t.me/s/ назад до начала (или до лимита страниц).
    Ввод: @канал [страниц], по умолчанию 30 страниц ≈ 600 постов, максимум 150."""
    job = p.get("_job") or T.Job()
    parts = p["q"].strip().split()
    n = re.sub(r"^(https?://)?(t\.me|telegram\.me)/(s/)?", "", parts[0].lstrip("@")).split("/")[0].split("?")[0]
    if not re.fullmatch(r"[A-Za-z0-9_]{4,64}", n):
        raise ValueError("Некорректное имя канала")
    pages = max(1, min(int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 30, 150))
    seen, before, title = {}, None, None
    job.all = pages
    for i in range(pages):
        url = f"https://t.me/s/{n}" + (f"?before={before}" if before else "")
        _, _, _, text = T._fetch_html(url, max_bytes=3_000_000)
        if title is None:
            m = re.search(r'<meta property="og:title" content="([^"]*)"', text)
            title = _html.unescape(m.group(1)) if m else n
        batch = [x for x in _tg_posts(text) if x["id"] not in seen]
        for x in batch:
            seen[x["id"]] = x
        job.done = i + 1
        job.note(f"Страница {i + 1}: всего постов {len(seen)}")
        if not batch:
            break
        low = min(x["num"] for x in batch)
        if low <= 1 or low == before:
            break
        before = low
        time.sleep(0.6)
    posts = sorted(seen.values(), key=lambda x: x["num"], reverse=True)
    if not posts:
        raise ValueError("Канал закрыт, не существует или у него нет веб-превью")
    dates = [x["date"] for x in posts if x["date"]]
    blob = json.dumps(posts, ensure_ascii=False).encode()
    return {"Канал": n, "Название": title, "Ссылка": f"https://t.me/{n}", "Постов": len(posts),
            "Первый пост": min(dates) if dates else "", "Последний пост": max(dates) if dates else "",
            "Дошли до начала канала": posts[-1]["num"] <= 1,
            "Пересланных": sum(1 for x in posts if x["forwarded_from"]),
            "Отредактированных": sum(1 for x in posts if x["edited"]),
            "SHA-256 архива постов": hashlib.sha256(blob).hexdigest(),
            "posts": [{k: v for k, v in x.items() if k != "num"} for x in posts]}


# ================================================================= скриншот всей страницы (DevTools)
class _WS:
    """Минимальный клиент WebSocket для протокола DevTools (только localhost)."""

    def __init__(self, url, timeout=30):
        u = urllib.parse.urlparse(url)
        if u.hostname not in ("127.0.0.1", "localhost"):
            raise ValueError("DevTools только на localhost")
        self.s = socket.create_connection((u.hostname, u.port), timeout=timeout)
        key = base64.b64encode(os.urandom(16)).decode()
        self.s.sendall((f"GET {u.path} HTTP/1.1\r\nHost: {u.hostname}:{u.port}\r\nUpgrade: websocket\r\n"
                        f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
        resp = b""
        while b"\r\n\r\n" not in resp:
            ch = self.s.recv(4096)
            if not ch:
                raise ConnectionError("DevTools закрыл соединение")
            resp += ch
        if b" 101 " not in resp.split(b"\r\n", 1)[0]:
            raise ConnectionError("DevTools не принял WebSocket")
        self.buf = resp.split(b"\r\n\r\n", 1)[1]
        self.n, self.events = 0, []

    def _read(self, k):
        while len(self.buf) < k:
            ch = self.s.recv(1 << 20)
            if not ch:
                raise ConnectionError("соединение закрыто")
            self.buf += ch
        out, self.buf = self.buf[:k], self.buf[k:]
        return out

    def _frame(self):
        b1, b2 = self._read(2)
        ln = b2 & 0x7F
        if ln == 126:
            ln = struct.unpack(">H", self._read(2))[0]
        elif ln == 127:
            ln = struct.unpack(">Q", self._read(8))[0]
        mask = self._read(4) if b2 & 0x80 else None
        data = self._read(ln)
        if mask:
            data = bytes(c ^ mask[i % 4] for i, c in enumerate(data))
        return b1 & 0x80, b1 & 0x0F, data

    def recv(self):
        msg = b""
        while True:
            fin, op, data = self._frame()
            if op == 8:
                raise ConnectionError("DevTools закрыл соединение")
            if op in (9, 10):
                continue
            msg += data
            if fin:
                return json.loads(msg.decode("utf-8"))

    def send(self, obj):
        data = json.dumps(obj).encode()
        mask = os.urandom(4)
        n = len(data)
        head = bytes([0x81]) + (bytes([0x80 | n]) if n < 126 else bytes([0x80 | 126]) + struct.pack(">H", n)
                                if n < 65536 else bytes([0x80 | 127]) + struct.pack(">Q", n))
        self.s.sendall(head + mask + bytes(c ^ mask[i % 4] for i, c in enumerate(data)))

    def call(self, method, **params):
        self.n += 1
        mid = self.n
        self.send({"id": mid, "method": method, "params": params})
        while True:
            m = self.recv()
            if m.get("id") == mid:
                if "error" in m:
                    raise RuntimeError(f"{method}: {m['error'].get('message')}")
                return m.get("result", {})
            if "method" in m:
                self.events.append(m["method"])

    def wait_event(self, name, timeout):
        end = time.time() + timeout
        while time.time() < end:
            if name in self.events:
                return True
            self.s.settimeout(max(0.2, end - time.time()))
            try:
                m = self.recv()
                if "method" in m:
                    self.events.append(m["method"])
            except (socket.timeout, TimeoutError):
                break
        self.s.settimeout(30)
        return name in self.events

    def close(self):
        try:
            self.s.close()
        except OSError:
            pass


def capture_full(url, exe, pdf=False, width=1366, max_h=16000, timeout=45, proxy="", shot=True):
    """Снимок ВСЕЙ страницы (с прокруткой) через DevTools: [(вид, байты, расширение, заметка)]."""
    work = tempfile.mkdtemp(prefix="provenio_full_")
    prof = os.path.join(work, "profile")
    args = [exe, "--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
            "--disable-extensions", "--hide-scrollbars", "--mute-audio", "--disable-sync",
            f"--user-data-dir={prof}", "--remote-debugging-port=0", "--remote-allow-origins=*",
            f"--user-agent={T.BROWSER_UA}", f"--window-size={width},900"]
    if proxy:
        args.append(f"--proxy-server={proxy}")
    flags = 0x08000000 if os.name == "nt" else 0
    proc = subprocess.Popen(args + ["about:blank"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            creationflags=flags)
    ws = None
    try:
        port_file, end = os.path.join(prof, "DevToolsActivePort"), time.time() + 20
        while time.time() < end and not (os.path.exists(port_file) and os.path.getsize(port_file) > 0):
            time.sleep(0.2)
        port = int(open(port_file, encoding="utf-8").read().split()[0])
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
        if not page:
            raise RuntimeError("браузер не открыл вкладку")
        ws = _WS(page["webSocketDebuggerUrl"])
        ws.call("Page.enable")
        ws.call("Page.navigate", url=url)
        ws.wait_event("Page.loadEventFired", timeout)
        # прокрутка вниз — подгружаются ленивые картинки и бесконечные ленты
        ws.call("Runtime.evaluate", awaitPromise=True, expression=(
            "new Promise(r=>{let y=0,n=0;const t=setInterval(()=>{y+=innerHeight;scrollTo(0,y);"
            "if(y>=document.documentElement.scrollHeight||++n>40){clearInterval(t);scrollTo(0,0);setTimeout(r,800)}},150)})"))
        m = ws.call("Page.getLayoutMetrics")
        cs = m.get("cssContentSize") or m.get("contentSize") or {}
        h = int(min(max(900, cs.get("height") or 900), max_h))
        name = os.path.basename(exe)
        if not shot:
            r = ws.call("Page.printToPDF", printBackground=True)
            return [("pdf", base64.b64decode(r["data"]), "pdf", name + " headless")]
        ws.call("Emulation.setDeviceMetricsOverride", width=width, height=h, deviceScaleFactor=1, mobile=False)
        time.sleep(0.6)
        shot = ws.call("Page.captureScreenshot", format="png", captureBeyondViewport=True,
                       clip={"x": 0, "y": 0, "width": width, "height": h, "scale": 1})
        name = os.path.basename(exe)
        out = [("screenshot", base64.b64decode(shot["data"]), "png",
                f"{name} headless · вся страница {width}×{h}"
                + (" (обрезано)" if (cs.get("height") or 0) > max_h else ""))]
        if pdf:
            ws.call("Emulation.clearDeviceMetricsOverride")
            r = ws.call("Page.printToPDF", printBackground=True)
            out.append(("pdf", base64.b64decode(r["data"]), "pdf", name + " headless"))
        return out
    finally:
        if ws:
            ws.close()
        try:
            proc.kill()
        except OSError:
            pass
        threading.Thread(target=lambda: (time.sleep(5), shutil.rmtree(work, ignore_errors=True)), daemon=True).start()


# ================================================================= видео со страницы
VIDEO_EXT = (".mp4", ".m4v", ".mov", ".webm", ".mkv")


def find_videos(text, base):
    """Адреса видео на странице: og:video, twitter:player:stream, <video>/<source>, VideoObject.contentUrl, ссылки на файлы."""
    c = []
    for rx in (r'<meta[^>]+(?:property|name)="(?:og:video(?::secure_url|:url)?|twitter:player:stream)"[^>]+content="([^"]+)"',
               r'<meta[^>]+content="([^"]+)"[^>]+(?:property|name)="(?:og:video(?::secure_url|:url)?|twitter:player:stream)"',
               r'<video[^>]+src="([^"]+)"', r'<source[^>]+src="([^"]+)"[^>]*type="video/',
               r'<source[^>]+type="video/[^"]*"[^>]+src="([^"]+)"', r'"contentUrl"\s*:\s*"([^"]+)"',
               r'(?:href|src)="([^"]+\.(?:mp4|m4v|mov|webm|m3u8)(?:\?[^"]*)?)"'):
        for u in re.findall(rx, text, re.I):
            u = urllib.parse.urljoin(base, _html.unescape(u).replace("\\/", "/"))
            if u.startswith("http") and u not in c:
                c.append(u)
    files = [u for u in c if not re.search(r"\.m3u8|\.mpd", u, re.I)]
    streams = [u for u in c if u not in files]
    files.sort(key=lambda u: 0 if urllib.parse.urlparse(u).path.lower().endswith(VIDEO_EXT) else 1)
    return files, streams


def _video_ext(data, ctype, url):
    if data[4:8] == b"ftyp":
        return "mov" if data[8:10] == b"qt" else "mp4"
    if data[:4] == b"\x1aE\xdf\xa3":
        return "webm"
    if "video/" in (ctype or ""):
        return {"video/webm": "webm", "video/quicktime": "mov"}.get(ctype.split(";")[0].strip(), "mp4")
    p = urllib.parse.urlparse(url).path.lower()
    return next((e[1:] for e in VIDEO_EXT if p.endswith(e)), None)


def save_video(store, sid, job=None, max_mb=300):
    src = store.source(sid)
    page = src.get("final_url") or src["url"]
    if urllib.parse.urlparse(page).path.lower().endswith(VIDEO_EXT):
        files, streams = [page], []
    else:
        raw = (store.snapshot_bytes(src) or b"").decode("utf-8", "replace")
        files, streams = find_videos(raw, page)
    saved, errors = [], []
    for u in files[:4]:
        if job:
            job.note("Загрузка видео: " + u[:90])
        try:
            code, hdr, final, data = T._get(u, headers={"User-Agent": T.BROWSER_UA, "Referer": page},
                                            timeout=180, max_bytes=max_mb * 1024 * 1024 + 1, retries=0)
        except Exception as e:
            errors.append(f"{u}: {type(e).__name__} {str(e)[:60]}")
            continue
        ct = hdr.get("Content-Type") or hdr.get("content-type") or ""
        if len(data) > max_mb * 1024 * 1024:
            errors.append(f"{u}: больше {max_mb} МБ")
            continue
        ext = _video_ext(data, ct, final)
        if not ext or len(data) < 2048:
            errors.append(f"{u}: это не видеофайл ({ct or 'неизвестный тип'})")
            continue
        meta = mp4_meta(data) if ext in ("mp4", "mov") else {}
        note = f"{final} · {len(data) / 1048576:.1f} МБ" + (f" · снято {meta['CreationTime']}" if meta.get("CreationTime") else "")
        store.add_attachment(sid, "video", data, ext, note)
        saved.append({"Файл": final, "Размер, МБ": round(len(data) / 1048576, 2),
                      "SHA-256": hashlib.sha256(data).hexdigest(), "Метаданные": meta})
        break
    return {"Сохранено": saved, "Найдено на странице": files, "Потоковое видео (HLS/DASH)": streams,
            "Ошибки": errors,
            "Подсказка": "" if saved else ("Потоковое видео (m3u8) склеивается из сотен кусков — сохраните его через "
                                           "yt-dlp и загрузите файл в «Метаданные файла»." if streams else
                                           "На сохранённой копии страницы видео не найдено. Многие соцсети подгружают "
                                           "его скриптом — используйте yt-dlp.")}


# ================================================================= метаданные MP4 / MOV
_EPOCH_1904 = dt.datetime(1904, 1, 1, tzinfo=dt.timezone.utc)
_QT_TEXT = {b"\xa9xyz": "Location", b"\xa9mak": "Make", b"\xa9mod": "Model", b"\xa9swr": "Software",
            b"\xa9day": "CreationDate", b"\xa9too": "Encoder", b"\xa9nam": "Title", b"\xa9cmt": "Comment",
            b"\xa9ART": "Artist", b"\xa9des": "Description"}
_KEYS = {"com.apple.quicktime.location.ISO6709": "Location", "com.apple.quicktime.make": "Make",
         "com.apple.quicktime.model": "Model", "com.apple.quicktime.software": "Software",
         "com.apple.quicktime.creationdate": "CreationDate", "com.android.version": "AndroidVersion",
         "com.android.capture.fps": "CaptureFPS", "com.apple.quicktime.content.identifier": "ContentIdentifier"}


def _atoms(b, s, e):
    i = s
    while i + 8 <= e:
        size, typ = struct.unpack(">I4s", b[i:i + 8])
        hdr = 8
        if size == 1:
            size, hdr = struct.unpack(">Q", b[i + 8:i + 16])[0], 16
        elif size == 0:
            size = e - i
        if size < hdr:
            break
        yield typ, i + hdr, min(i + size, e)
        i += size


def _t1904(sec):
    if not sec:
        return None
    try:
        return (_EPOCH_1904 + dt.timedelta(seconds=sec)).strftime("%Y-%m-%d %H:%M:%S UTC")
    except OverflowError:
        return None


def mp4_meta(b):
    """Разбор атомов MP4/MOV/3GP: mvhd (даты, длительность), tkhd (кадр), udta ©xyz/©mak/©mod,
    meta keys/ilst (iPhone и Android: координаты, модель, версия ПО)."""
    meta, keys, tracks = {}, [], []

    def walk(s, e, depth=0):
        if depth > 8:
            return
        for typ, a, z in _atoms(b, s, e):
            if typ in (b"moov", b"trak", b"mdia", b"minf", b"udta", b"edts"):
                walk(a, z, depth + 1)
            elif typ == b"meta":
                walk(a if b[a + 4:a + 8].isalpha() else a + 4, z, depth + 1)
            elif typ == b"mvhd":
                v = b[a]
                if v == 1:
                    c, m = struct.unpack(">QQ", b[a + 4:a + 20])
                    ts, du = struct.unpack(">IQ", b[a + 20:a + 32])
                else:
                    c, m, ts, du = struct.unpack(">IIII", b[a + 4:a + 20])
                meta["CreationTime"], meta["ModifyTime"] = _t1904(c), _t1904(m)
                if ts:
                    meta["Duration"] = round(du / ts, 2)
            elif typ == b"tkhd":
                off = a + (88 if b[a] == 1 else 76)
                w, h = struct.unpack(">II", b[off:off + 8])
                tracks.append((w >> 16, h >> 16))
            elif typ == b"hdlr":
                meta.setdefault("Handlers", [])
                meta["Handlers"].append(b[a + 8:a + 12].decode("latin-1"))
            elif typ in _QT_TEXT and z - a > 4:
                ln = struct.unpack(">H", b[a:a + 2])[0]
                if 0 < ln <= z - a - 4:
                    meta[_QT_TEXT[typ]] = b[a + 4:a + 4 + ln].decode("utf-8", "replace")
                else:
                    for _, da, dz in _atoms(b, a, z):
                        meta[_QT_TEXT[typ]] = b[da + 8:dz].decode("utf-8", "replace")
            elif typ == b"keys":
                for _, ka, kz in _atoms(b, a + 8, z):
                    keys.append(b[ka:kz].decode("utf-8", "replace"))
            elif typ == b"ilst":
                for it, ia, iz in _atoms(b, a, z):
                    idx = struct.unpack(">I", it)[0]
                    name = keys[idx - 1] if 0 < idx <= len(keys) else None
                    for dtyp, da, dz in _atoms(b, ia, iz):
                        if dtyp != b"data":
                            continue
                        kind = struct.unpack(">I", b[da:da + 4])[0] & 0xFFFFFF
                        raw = b[da + 8:dz]
                        val = raw.decode("utf-8", "replace") if kind in (1, 0) else \
                            struct.unpack(">f", raw)[0] if kind == 23 and len(raw) == 4 else \
                            int.from_bytes(raw, "big", signed=True) if kind in (21, 22) and len(raw) <= 8 else raw.hex()[:64]
                        label = _KEYS.get(name) or (name.rsplit(".", 1)[-1] if name else _QT_TEXT.get(it))
                        if label:
                            meta[label] = val
    try:
        walk(0, len(b))
    except (struct.error, IndexError):
        meta["_parse_error"] = "файл обрезан или повреждён"
    vids = [t for t in tracks if t[0] and t[1]]
    if vids:
        meta["ImageWidth"], meta["ImageHeight"] = max(vids)
    if b[4:8] == b"ftyp":
        meta["MajorBrand"] = b[8:12].decode("latin-1").strip()
    loc = meta.get("Location")
    if isinstance(loc, str):
        m = re.match(r"\s*([+-]\d+(?:\.\d+)?)([+-]\d+(?:\.\d+)?)", loc)
        if m:
            la, lo = float(m.group(1)), float(m.group(2))
            meta["GPSLatitude"], meta["GPSLatitudeRef"] = (abs(la), 0, 0), "S" if la < 0 else "N"
            meta["GPSLongitude"], meta["GPSLongitudeRef"] = (abs(lo), 0, 0), "W" if lo < 0 else "E"
    if meta.get("Handlers"):
        meta["Handlers"] = ", ".join(meta["Handlers"])
    return {k: v for k, v in meta.items() if v not in (None, "")}


def is_video(data):
    return data[4:8] in (b"ftyp", b"moov", b"wide", b"mdat", b"free", b"skip") and \
        data[8:12] not in (b"heic", b"heix", b"mif1", b"msf1", b"avif")


TOOLS = {
    "ext_archives": ext_archives,
    "telegram_archive": telegram_archive,
}
T.TOOLS.update(TOOLS)
