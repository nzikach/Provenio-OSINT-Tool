"""Provenio 3.7: совместная работа над кейсом на расстоянии.

Хозяин кейса включает доступ и создаёт приглашение в один кейс: «редактор» работает с кейсом наравне с хозяином,
«проверяющий» смотрит и подтверждает выводы. Гость открывает ссылку в браузере — всё хранится и считается
на компьютере хозяина, как в Figma: изменения видны всем сразу, видно, кто сейчас в кейсе и что смотрит.

Как дотянуться до компьютера хозяина:
  * локальная сеть (один Wi-Fi/офис);
  * Tailscale, ZeroTier или другой VPN — адреса 100.64.0.0/10 и частные сети (зашифровано самим VPN);
  * туннель Cloudflare (cloudflared, бесплатно, без аккаунта) — публичная https-ссылка.
Гость видит только свой кейс: каждый запрос проверяется — к какому кейсу относится источник, сущность, шаг.
"""
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import threading
import time
from http.server import ThreadingHTTPServer

import provenio as P

ROLES = {"editor": "Редактор", "reviewer": "Проверяющий", "blind": "Слепая проверка"}
COLORS = ["#e8a07a", "#8fb8f0", "#7bd88f", "#c9a8f0", "#f0c674", "#7fd6d0", "#f08a8a", "#d6c27f"]
HOST_COLOR = "#f2f2f2"
_LOCK = threading.RLock()


# ======================================================================= настройки и приглашения
def _path():
    return os.path.join(P.DATA_DIR, "collab.json")


def cfg():
    try:
        with open(_path(), encoding="utf-8") as f:
            d = json.load(f)
    except (OSError, ValueError):
        d = {}
    d.setdefault("port", 0)
    d.setdefault("invites", [])
    d.setdefault("allow_tools", True)
    return d


def cfg_save(d):
    os.makedirs(P.DATA_DIR, exist_ok=True)
    tmp = _path() + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(d, f, ensure_ascii=False)
    os.replace(tmp, _path())


def invite_create(case_id, role, label="", days=7):
    if role not in ROLES:
        raise ValueError("Неизвестная роль")
    label = " ".join(str(label or "").split())[:60]
    days = max(0, min(90, int(days or 0)))
    with _LOCK:
        d = cfg()
        inv = {"id": secrets.token_hex(4), "token": secrets.token_urlsafe(18), "case": int(case_id), "role": role,
               "label": label, "created": P.now_iso(), "expires": time.time() + days * 86400 if days else 0,
               "revoked": False}
        d["invites"].append(inv)
        cfg_save(d)
    return inv


def invite_valid(inv):
    return bool(inv) and not inv.get("revoked") and (not inv.get("expires") or inv["expires"] > time.time())


def invite_by_token(token):
    if not token:
        return None
    for inv in cfg()["invites"]:
        if secrets.compare_digest(str(inv.get("token", "")), str(token)) and invite_valid(inv):
            return inv
    return None


def invite_by_id(iid):
    return next((i for i in cfg()["invites"] if i["id"] == iid), None)


def invite_revoke(iid):
    with _LOCK:
        d = cfg()
        for inv in d["invites"]:
            if inv["id"] == iid:
                inv["revoked"] = True
        d["invites"] = [i for i in d["invites"] if not (i.get("revoked") and time.time() - _ts(i["created"]) > 30 * 86400)]
        cfg_save(d)


def _ts(iso):
    try:
        return time.mktime(time.strptime(iso[:19], "%Y-%m-%d %H:%M:%S"))
    except (TypeError, ValueError):
        return 0


# ======================================================================= сеть
def local_addresses():
    """IPv4-адреса этого компьютера, по которым до него может дотянуться гость."""
    ips = set()
    try:
        for fam, _, _, _, sa in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ips.add(sa[0])
    except OSError:
        pass
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))          # UDP-сокет только выбирает маршрут, трафика нет
        ips.add(s.getsockname()[0])
    except OSError:
        pass
    finally:
        s.close()
    out = []
    for ip in sorted(ips):
        a = ipaddress.ip_address(ip)
        if a.is_loopback or a.is_link_local:
            continue
        if a in ipaddress.ip_network("100.64.0.0/10"):
            out.append({"ip": ip, "kind": "vpn", "label": "Tailscale / VPN"})
        elif a.is_private:
            out.append({"ip": ip, "kind": "lan", "label": "Локальная сеть или VPN"})
    return out


def client_allowed(ip, tunnel_on=False):
    """Кто может подключаться: частные сети, Tailscale (100.64/10), а при включённом туннеле — cloudflared с этого же компьютера."""
    try:
        a = ipaddress.ip_address(str(ip).split("%")[0])
    except ValueError:
        return False
    if getattr(a, "ipv4_mapped", None):
        a = a.ipv4_mapped
    if a.is_loopback:
        return tunnel_on
    return a.is_private or a in ipaddress.ip_network("100.64.0.0/10")


class ExclusiveServer(ThreadingHTTPServer):
    """HTTP-сервер, порт которого не может занять другая программа.
    По умолчанию Python включает SO_REUSEADDR, а в Windows это позволяет второму процессу
    привязаться к тому же порту и перехватывать запросы."""
    allow_reuse_address = False
    daemon_threads = True

    def server_bind(self):
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()


TUN = {"proc": None, "url": "", "host": "", "error": ""}


def cloudflared_path():
    for p in (shutil.which("cloudflared"), os.path.join(P.DATA_DIR, "cloudflared.exe"),
              os.path.join(os.environ.get("ProgramFiles(x86)", ""), "cloudflared", "cloudflared.exe"),
              os.path.join(os.environ.get("ProgramFiles", ""), "cloudflared", "cloudflared.exe")):
        if p and os.path.isfile(p):
            return p
    return ""


def tunnel_start(port, timeout=40):
    """Быстрый туннель Cloudflare (trycloudflare.com): без аккаунта, ссылка живёт, пока открыт Provenio."""
    if TUN["proc"] and TUN["proc"].poll() is None and TUN["url"]:
        return TUN["url"]
    exe = cloudflared_path()
    if not exe:
        raise ValueError("Не найден cloudflared. Установите его (winget install Cloudflare.cloudflared) "
                         "или положите cloudflared.exe в папку данных Provenio")
    flags = 0x08000000 if os.name == "nt" else 0          # CREATE_NO_WINDOW
    proc = subprocess.Popen([exe, "tunnel", "--no-autoupdate", "--url", f"http://127.0.0.1:{int(port)}"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL,
                            creationflags=flags)
    TUN.update(proc=proc, url="", host="", error="")
    found = threading.Event()

    def reader():
        for raw in iter(proc.stderr.readline, b""):
            line = raw.decode("utf-8", "replace")
            m = re.search(r"https://[a-z0-9-]+\.trycloudflare\.com", line)
            if m and not TUN["url"]:
                TUN.update(url=m.group(0), host=m.group(0)[8:])
                found.set()
        found.set()
    threading.Thread(target=reader, daemon=True).start()
    found.wait(timeout)
    if not TUN["url"]:
        tunnel_stop()
        TUN["error"] = "Туннель не поднялся — проверьте интернет и попробуйте ещё раз"
        raise ValueError(TUN["error"])
    return TUN["url"]


def tunnel_stop():
    p = TUN["proc"]
    if p and p.poll() is None:
        p.terminate()
    TUN.update(proc=None, url="", host="")


def tunnel_on():
    return bool(TUN["proc"] and TUN["proc"].poll() is None and TUN["host"])


# ======================================================================= к какому кейсу относится запрос
def _one(store, sql, args):
    with store.lock:
        r = store.db.execute(sql, args).fetchone()
    return r[0] if r else None


def case_of_source(store, sid):
    return _one(store, "SELECT case_id FROM sources WHERE id=?", (int(sid),))


def case_of_entity(store, eid):
    return _one(store, "SELECT case_id FROM entities WHERE id=?", (int(eid),))


def case_of_step(store, sid):
    return _one(store, "SELECT case_id FROM chain WHERE id=?", (int(sid),))


def case_of_file(store, name):
    return _one(store, "SELECT case_id FROM sources WHERE snapshot=?", (name,)) or \
        _one(store, "SELECT s.case_id FROM attachments a JOIN sources s ON s.id=a.source_id WHERE a.file=?", (name,))


# Пути, которые гостю недоступны совсем (настройки, аккаунт хозяина, другие кейсы, ключи и деньги хозяина)
DENY = {"case", "settings", "lan", "collab_admin", "portable", "open_data_dir", "perf", "puppets", "package_check",
        "package_import", "update_check", "intersections", "ai_summary", "ct", "ransom_watch", "notifications",
        "search", "backup", "vault", "update_install", "update_run", "update_rollback", "update_state", "demo_case", "boot", "blind_compare"}
# Слепой проверяющий не видит чужих выводов и их оценок
BLIND_HIDE = {"weights", "dossier", "ach", "bias", "ai_log", "review", "trash", "taskbooks", "minds", "persona"}
BLIND_OK = {"collab", "blob", "qr", "auth/logout", "auth/me", "blind"}
READ_EXTRA = {"qr"}
# Только чтение — доступно проверяющему
READ = {"cases", "state", "timeline", "chain", "weights", "minds", "persona", "contradictions", "case_images", "berkeley", "mediacard",
        "bias", "ai_log", "custody", "info", "netmode", "taskbooks", "versions", "diff", "dossier", "job_status",
        "anchors", "ach", "watches", "playbooks", "brand", "globe", "geopuzzle_features", "trash"}
ALWAYS = {"collab", "discuss", "review", "auth/logout", "auth/me", "blob", "qr"}


class Denied(Exception):
    pass


def guest_filter(path, res, sess):
    """Что гость получает в ответе: только свой кейс, без путей хозяина; слепому — цепочка без выводов и рассуждений."""
    if path == "cases":
        return [c for c in res if c["id"] == sess["case"]]
    if path == "info":
        return {k: v for k, v in res.items() if k not in ("data_dir", "browser")}
    if path == "chain" and sess.get("role") == "blind" and isinstance(res, list):
        hid = {x["id"]: x.get("parent_id") for x in res if x["kind"] in ("conclusion", "reasoning")}

        def up(pid, depth=0):
            return up(hid[pid], depth + 1) if pid in hid and depth < 500 else pid
        return [dict(x, parent_id=up(x.get("parent_id"))) for x in res if x["id"] not in hid]
    return res


def check(store, path, q, body, sess, jobs=None):
    """Проверка запроса гостя. Возвращает id кейса, к которому он относится (или None). Чужое — Denied."""
    base = path.split("?")[0]
    body = body or {}
    qv = lambda k: (q.get(k) or [""])[0]   # noqa: E731
    mine = int(sess["case"])
    role = sess.get("role")
    if base.startswith("labs") or base in DENY or (base.startswith("auth/") and base not in ALWAYS):
        raise Denied("Недоступно гостю: это настройки и данные хозяина")
    if role == "reviewer":
        reading = base in READ and (not body or base in ("globe",))
        if not (reading or base in ALWAYS):
            raise Denied("Режим проверяющего: можно смотреть кейс, обсуждать и подтверждать выводы")
    if role == "blind":
        reading = base in READ and base not in BLIND_HIDE and not body
        if not (reading or base in BLIND_OK):
            raise Denied("Слепая проверка: видны улики и цепочка без чужих выводов; свой вывод — «Мой вывод вслепую»")
    if base == "job":
        if not cfg().get("allow_tools", True):
            raise Denied("Хозяин запретил гостям запускать инструменты")
        if body.get("case") and int(body["case"]) != mine:
            raise Denied("Чужой кейс")
        return mine
    if base in ("job_status", "job_cancel"):
        jid = qv("id") or str(body.get("id", ""))
        rec = (jobs or {}).get(jid)
        if rec and rec.get("owner") not in (None, sess.get("token")):
            raise Denied("Чужая задача")
        return None
    if base == "globe" and qv("layer") != "case":
        return None
    if base in ("blob", "playbooks", "geopuzzle_features", "geopuzzle", "info", "netmode", "auth/logout", "auth/me", "cases", "qr"):
        return None
    cases = []
    for k in ("case",):
        v = body.get(k) or qv(k)
        if v not in (None, ""):
            cases.append(int(v))
    sid_paths = {"save_video", "capture", "rel", "note", "delete", "monitor", "monitor_check", "witness", "redact_shot",
                 "tls_witness", "stamp", "quote"}
    if base in sid_paths:
        cases.append(case_of_source(store, body.get("id")))
    if base == "expand":
        cases.append(case_of_source(store, body.get("id")))
    if base == "versions":
        cases.append(case_of_source(store, qv("id")))
    if base == "diff":
        cases += [case_of_source(store, qv("a")), case_of_source(store, qv("b"))]
    if base == "dossier":
        cases.append(case_of_entity(store, qv("id")))
    if base == "mark" and body.get("kind", "entity") in ("entity", "source"):
        fn = case_of_entity if body.get("kind", "entity") == "entity" else case_of_source
        cases.append(fn(store, body.get("id")))
    if base == "merge":
        cases += [case_of_entity(store, body.get("keep")), case_of_entity(store, body.get("other"))]
    if base == "split":
        cases.append(_one(store, "SELECT case_id FROM merges WHERE id=?", (int(body.get("id") or 0),)))
    if base == "chain" and body.get("action") in ("update", "delete"):
        cases.append(case_of_step(store, body.get("id")))
    if base == "chain" and body.get("parent") not in (None, "", 0, "0"):
        cases.append(case_of_step(store, body.get("parent")))
    if base in ("icd", "review") and body.get("step"):
        cases.append(case_of_step(store, body.get("step")))
    if base == "ai_log" and body.get("id"):
        cases.append(_one(store, "SELECT case_id FROM ai_log WHERE id=?", (int(body["id"]),)))
    if base == "trash":
        if body.get("action") == "purge":
            raise Denied("Очищать корзину может только владелец кейса")
        if body.get("id"):
            cases.append(store.trash_case(body["id"]))
    if base == "anchor_check":
        cases.append(_one(store, "SELECT case_id FROM anchors WHERE id=?", (int(body.get("id") or 0),)))
    if not cases:
        raise Denied("Запрос без кейса недоступен гостю")
    if any(c != mine for c in cases):
        raise Denied("Это другой кейс — у вас доступ только к приглашённому")
    return mine


def case_hint(store, path, q, body):
    """К какому кейсу отнести событие хозяина (для ленты изменений)."""
    body = body or {}
    v = body.get("case") or (q.get("case") or [""])[0]
    if v not in (None, ""):
        return int(v)
    try:
        if path in ("rel", "note", "delete", "monitor", "capture", "save_video", "witness", "redact_shot", "tls_witness", "stamp"):
            return case_of_source(store, body.get("id"))
        if path == "chain" and body.get("id"):
            return case_of_step(store, body.get("id"))
    except (TypeError, ValueError):
        return None
    return None


# ======================================================================= присутствие и лента изменений
PRES = {}            # токен → {name, color, role, case, tab, focus, ts, guest}
EVENTS = []          # {seq, case, token, name, color, text, path, ts}
SEQ = [0]
ACTIONS = {"add": "архивировал(а) страницу", "chain": "изменил(а) цепочку", "mark": "отметил(а) элемент",
           "merge": "объединил(а) сущности", "split": "разделил(а) сущности", "note": "изменил(а) заметку к источнику",
           "rel": "оценил(а) надёжность источника", "delete": "удалил(а) источник", "job_save": "сохранил(а) результат инструмента",
           "discuss": "обновил(а) обсуждение", "review": "оценил(а) вывод", "icd": "указал(а) вероятность вывода",
           "mediacard": "заполнил(а) карточку медиа", "berkeley": "отметил(а) пункт Berkeley", "custody": "записал(а) передачу доказательств",
           "ach": "изменил(а) матрицу гипотез", "capture": "снял(а) скриншот", "save_video": "сохранил(а) видео",
           "globe_save": "сохранил(а) объект с глобуса", "bias": "ответил(а) на вопрос об искажениях",
           "watches": "изменил(а) наблюдения", "taskbooks": "отметил(а) шаг плана", "trash": "вернул(а) из корзины",
           "inspect": "провёл(а) осмотр страницы", "quote": "добавил(а) точную цитату", "stamp": "поставил(а) штамп улики",
           "tls_witness": "сохранил(а) TLS-свидетеля"}


def color_for(token):
    p = PRES.get(token)
    if p:
        return p["color"]
    used = {p["color"] for p in PRES.values()}
    return next((c for c in COLORS if c not in used), COLORS[len(PRES) % len(COLORS)])


def beat(token, name, role, guest, case, tab="", focus=None, since=0):
    now = time.time()
    with _LOCK:
        p = PRES.setdefault(token, {"name": name, "color": HOST_COLOR if not guest else color_for(token),
                                    "role": role, "guest": guest})
        p.update(name=name, case=int(case or 0), tab=str(tab or "")[:20], focus=focus if isinstance(focus, dict) else None, ts=now)
        for t in [t for t, x in PRES.items() if now - x["ts"] > 25]:
            PRES.pop(t, None)
        peers = [{"name": x["name"], "color": x["color"], "role": x["role"], "guest": x["guest"], "tab": x["tab"],
                  "focus": x["focus"], "me": t == token} for t, x in PRES.items() if x["case"] == int(case or 0)]
        ev = [{k: e[k] for k in ("seq", "name", "color", "text", "path", "ts")}
              for e in EVENTS if e["seq"] > int(since or 0) and e["case"] == int(case or 0) and e["token"] != token]
    return {"peers": peers, "events": ev[-30:], "seq": SEQ[0]}


def record(token, name, case, path, guest=False):
    if path not in ACTIONS or not case:
        return
    with _LOCK:
        SEQ[0] += 1
        EVENTS.append({"seq": SEQ[0], "case": int(case), "token": token, "name": name,
                       "color": (PRES.get(token) or {}).get("color", HOST_COLOR if not guest else COLORS[0]),
                       "text": ACTIONS[path], "path": path, "ts": P.now_iso()})
        del EVENTS[:-500]


def online(case=None):
    now = time.time()
    return [x for x in PRES.values() if now - x["ts"] < 25 and (case is None or x["case"] == case)]


# ======================================================================= обсуждение и задачи
def discuss(store, case_id, body, author, guest=False):
    """Комментарии к кейсу и его элементам и задачи с ответственным и сроком. Хранятся в кейсе (kv «discuss»)."""
    body = body or {}
    a = body.get("action") or "list"
    with _LOCK:
        d = store.kv_get(case_id, "discuss", None) or {"comments": [], "tasks": []}
        changed = True
        if a == "comment":
            text = str(body.get("text", "")).strip()[:4000]
            if not text:
                raise ValueError("Пустой комментарий")
            tgt = body.get("target") if isinstance(body.get("target"), dict) else None
            if tgt:
                tgt = {"kind": str(tgt.get("kind", ""))[:20], "id": str(tgt.get("id", ""))[:40], "label": str(tgt.get("label", ""))[:120]}
            d["comments"].append({"id": secrets.token_hex(5), "target": tgt, "author": author, "text": text,
                                  "ts": P.now_iso(), "resolved": False, "replies": []})
        elif a == "reply":
            c = _find(d["comments"], body.get("id"))
            text = str(body.get("text", "")).strip()[:4000]
            if not text:
                raise ValueError("Пустой ответ")
            c["replies"].append({"author": author, "text": text, "ts": P.now_iso()})
        elif a == "resolve":
            c = _find(d["comments"], body.get("id"))
            c["resolved"] = bool(body.get("value", True))
        elif a == "delete":
            c = _find(d["comments"], body.get("id"))
            if guest and c["author"] != author:
                raise ValueError("Удалять можно только свои комментарии")
            d["comments"].remove(c)
        elif a == "task":
            title = str(body.get("title", "")).strip()[:300]
            if not title:
                raise ValueError("Опишите задачу")
            d["tasks"].append({"id": secrets.token_hex(5), "title": title, "assignee": str(body.get("assignee", "")).strip()[:60],
                               "due": str(body.get("due", ""))[:10], "status": "open", "author": author, "ts": P.now_iso()})
        elif a == "task_set":
            t = _find(d["tasks"], body.get("id"))
            for k in ("status", "assignee", "due", "title"):
                if k in body:
                    v = str(body[k]).strip()
                    if k == "status" and v not in ("open", "doing", "done"):
                        raise ValueError("Неизвестный статус")
                    t[k] = v[:300]
        elif a == "task_delete":
            d["tasks"].remove(_find(d["tasks"], body.get("id")))
        else:
            changed = False
        if changed:
            store.kv_set(case_id, "discuss", d)
    today = time.strftime("%Y-%m-%d")
    for t in d["tasks"]:
        t["overdue"] = bool(t.get("due") and t["status"] != "done" and t["due"] < today)
    return d


def _find(lst, iid):
    x = next((c for c in lst if c["id"] == iid), None)
    if not x:
        raise ValueError("Не найдено — возможно, уже удалено")
    return x


def discuss_counts(store, case_id):
    d = store.kv_get(case_id, "discuss", None) or {"comments": [], "tasks": []}
    return {"open_comments": sum(1 for c in d["comments"] if not c["resolved"]),
            "open_tasks": sum(1 for t in d["tasks"] if t["status"] != "done")}
