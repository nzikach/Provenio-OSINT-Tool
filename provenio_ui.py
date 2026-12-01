#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Provenio UI — монохромный интерфейс 3.0.
Запуск: python provenio_ui.py   (provenio.py, provenio_tools.py, provenio_osint.py рядом)
Готовая сборка: Provenio.exe (см. build.ps1).

Окно: pywebview (движок Edge WebView2). Если его нет — интерфейс откроется в браузере.
Сервер слушает только 127.0.0.1 на случайном порту и защищён одноразовым токеном.
"""
import base64
import json
import os
import re
import secrets
import sys
import threading
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
import shutil
import uuid
import webbrowser
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler

import provenio as P
import provenio_tools as TL
import provenio_osint  # noqa: F401  (регистрирует новые инструменты в TL.TOOLS)
import provenio_people  # noqa: F401  (3.0: email, телефон, ФИО)
import provenio_recon  # noqa: F401  (3.2: защищённость сайтов, аккаунты, организации)
import provenio_plus as X   # 2.1: фишинг, IP-радар, утечки, глобус, сценарии, ИИ-сводка
import provenio_auth as A   # 2.2: локальная учётная запись
import provenio_labs as XL  # 2.3: XSS-лаборатория (отдельный сервер, другой origin)
import provenio_sec as SEC  # 2.4: магия, криминалистика фото, email, вымогатели, CT-поток
import provenio_collab as CB  # 3.7: совместная работа над кейсом на расстоянии
import provenio_proof as PF  # 3.9: протокол осмотра, окно времени, TLS-свидетель, цитаты, отсутствие
import provenio_web2 as WB  # 3.9: мультиракурс, стёртое, песочница, скрытые данные, первоисточник
import provenio_minds as MN  # 3.9: живые выводы, слепая проверка, часовой пояс, ферма, белые пятна, послужной список
import provenio_persona as PSN  # 3.9: удалённый профиль, хронология ника, почерк, самоописание, ящик, VK, Telegram ID, карты
import provenio_orgs as ORG  # 3.9: документы, галерея поддоменов, сайты-братья, утечки в коде, вакансии, реестры, суды
import provenio_dark as DRK  # 3.9: USDT в TRON и TON, пасты, Intelligence X, .onion
import provenio_field as FLD  # 3.9: борты и суда, рейсы, VIN и номера, место по тексту, страна, тень, кадастр, WiGLE, кадры, OCR
import provenio_tgdc as TGD  # 3.9: Telegram и Discord, распространение, приём материалов
import provenio_update as PU  # 3.9.1: лёгкие обновления без нового exe
TGD.STORE = lambda: S   # «где всплывал ID» ищет и по кейсам; S может смениться после разблокировки
import provenio_qr as QR
import provenio_team as TM  # 3.5: подписанный пакет кейса, «четыре глаза», наблюдения, планы
import provenio_ai_local as AL  # 3.5: локальная модель Ollama
import provenio_corp as CO  # 3.5: санкции, Offshore Leaks, реестры компаний, крипта, камеры, OSM
import provenio_opsec as OP  # 3.5: транслитерация, язык, перевод, анонимность, легенды
import provenio_analysis as AN  # 3.5: вес выводов, ICD 203, стилометрия, ритм двух аккаунтов, искажения
import provenio_media as MD  # 3.5: признаки ИИ, Sentinel-2, первое появление, горизонт, карточка 5W
import provenio_report as RP  # 3.5: Berkeley Protocol, журнал передачи и ИИ, DOCX/PDF, скрытие данных, презентация
import provenio_preserve as PR  # 3.5: живы ли источники, внешние архивы, WARC, видео, вся страница
import provenio_unique as UQ  # 2.5: якоря OpenTimestamps, свидетель, атрибуция, геопазл, самоаудит, ритм жизни
import hashlib
import html

# Консоль Windows бывает в cp1252: кириллица в print() не должна ронять программу.
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(errors="replace")
    except (AttributeError, ValueError):
        pass

import provenio_vault as VT  # 3.7: шифрование базы, бэкапы, обновление
LOCKED = [False]
if VT.locked_at_start():         # база зашифрована — до входа работаем на пустой временной базе
    import tempfile as _tf
    S = P.Store(os.path.join(_tf.mkdtemp(prefix="provenio_locked_"), "locked.db"), P.SNAP_DIR)
    LOCKED[0] = True
else:
    S = P.Store()
LOCK = S.lock
TOKEN = secrets.token_urlsafe(24)       # токен страницы: до входа открывает только вход/регистрацию и документы
SESSIONS = {}                            # токены сеансов после входа: {токен: {user, created}}, у гостей ещё guest, role, case
ACC = A.Accounts(os.path.join(P.DATA_DIR, "account.json"))
LEGAL_DOCS = {"terms": "TERMS.md", "privacy": "PRIVACY.md", "refund": "REFUND.md", "thirdparty": "THIRD_PARTY.md"}
TL.configure(P.load_settings())
JOBS = {}
BLOBS = {}
IMGS = {}            # картинки кейса для поиска одинаковых (скачаны сервером, чтобы браузер мог посчитать хэш)
AVATAR_HOSTS = re.compile(r"gravatar\.com/avatar|avatars\.githubusercontent\.com|avatars\.steamstatic\.com|steamcdn|cdn\.bsky\.app|"
                          r"mc-heads\.net|rbxcdn\.com|gitlab\.com/uploads|libravatar|tiktokcdn|telesco\.pe|keybase|lichess1\.org|"
                          r"images\.chesscomfiles|codeberg\.org/avatars|hub\.docker\.com.*avatar", re.I)
UPDATE = {"ts": 0, "data": None}
MAX_BODY = 45 * 1024 * 1024   # загрузка файлов для анализа метаданных / проверки пакета
PLATFORM = "desktop"


def capture_fn():
    """Функция снимка экрана/PDF по настройкам (или None, если выключено)."""
    st = P.load_settings()
    shot, pdf = bool(st.get("capture_screenshot")), bool(st.get("capture_pdf"))
    if not (shot or pdf) or not X.find_browser():
        return None
    return lambda url: X.capture_page(url, screenshot=shot, pdf=pdf)


def case_by_id(cid):
    return S.case(cid)


def state(cid):
    with LOCK:
        srcs, ents = S.sources(cid), S.entities(cid)
        ok, bad = S.verify_snapshots(cid)
        chain, _ = S.verify_audit()
        mons = {m["source_id"]: m for m in S.monitors(cid)}
        children = {}
        for s in srcs:
            if s.get("parent_id"):
                children[s["parent_id"]] = children.get(s["parent_id"], 0) + 1
        keys = ("id", "url", "title", "fetched", "status", "size", "sha256", "snapshot", "reliability",
                "note", "kind", "tool", "query", "parent_id", "found_on", "ctx")
        atts = S.attachments(cid)
        inter = {(x["type"], x["value"]): [c["name"] for c in x["cases"] if c["id"] != cid]
                 for x in S.intersections(cid)}
        audit = [dict(r) for r in S.db.execute(
            "SELECT id,ts,action,detail,hash FROM audit ORDER BY id DESC LIMIT 300")]
        marks = S.marks(cid)
        merges = S.merges(cid)
        copies = S.source_copies(cid)
    out_src = []
    for s in srcs:
        d = {k: s.get(k) for k in keys}
        m = mons.get(s["id"])
        d["monitor"] = {"interval": m["interval_min"], "last": m["last_check"], "changes": m["changes"]} if m else None
        d["versions"] = children.get(s["id"], 0)
        if s["id"] in copies:
            d["copy_of"], d["copy_sim"] = copies[s["id"]]
        d["att"] = [{"kind": a["kind"], "file": a["file"], "sha256": a["sha256"], "size": a["size"],
                     "note": a.get("note") or ""}
                    for a in atts.get(s["id"], [])]
        out_src.append(d)
    return {
        "sources": out_src,
        "entities": [{"id": e["id"], "type": e["type"], "value": e["value"],
                      "conf": e["confidence"], "src": [s["id"] for s in e["sources"]],
                      "other": inter.get((e["type"], e["value"]), [])} for e in ents],
        "audit": audit,
        "marks": marks,
        "merges": merges,
        "integrity": {"snap_ok": ok, "snap_bad": len(bad), "chain": chain},
    }


# ----------------------------------------------------------------- фоновые задачи
def start_job(body):
    name = str(body.get("name"))
    if name not in TL.TOOLS:
        raise KeyError(f"Неизвестный инструмент: {name}")
    jid = uuid.uuid4().hex[:12]
    job = TL.Job()
    rec = {"id": jid, "name": name, "q": str(body.get("q", ""))[:200], "job": job, "state": "running",
           "result": None, "error": None, "started": time.time(), "saved": None,
           "owner": TOKEN_CTX.get(threading.get_ident())}
    params = {k: v for k, v in body.items() if k not in ("name", "case", "pivot", "autosave")}
    JOBS[jid] = rec

    def work():
        try:
            rec["result"] = TL.run_tool(name, params, job)
            rec["state"] = "done"
            if body.get("autosave") and body.get("case"):
                rec["saved"] = save_job(rec, int(body["case"]), body.get("pivot"))
        except TL.Cancelled:
            rec["state"] = "cancelled"
        except Exception as e:
            rec["state"] = "error"
            rec["error"] = f"{type(e).__name__}: {str(e)[:300]}"
    threading.Thread(target=work, daemon=True).start()
    # уборка старых задач
    for k in [k for k, r in JOBS.items() if time.time() - r["started"] > 3600 and r["state"] != "running"]:
        JOBS.pop(k, None)
    return {"id": jid}


def start_custom(name, q, fn, saveable=True):
    """Фоновая задача из произвольной функции fn(job) -> результат."""
    jid = uuid.uuid4().hex[:12]
    job = TL.Job()
    rec = {"id": jid, "name": name, "q": str(q)[:200], "job": job, "state": "running", "result": None,
           "error": None, "started": time.time(), "saved": None, "saveable": saveable,
           "owner": TOKEN_CTX.get(threading.get_ident())}
    JOBS[jid] = rec

    def work():
        try:
            rec["result"] = fn(job)
            rec["state"] = "done"
        except TL.Cancelled:
            rec["state"] = "cancelled"
        except Exception as e:
            traceback.print_exc()
            rec["state"] = "error"
            rec["error"] = f"{type(e).__name__}: {str(e)[:300]}"
    threading.Thread(target=work, daemon=True).start()
    return {"id": jid}


def run_playbook(case_id, pid, q, job):
    steps = X.playbook_steps(pid, q)
    pb = X.PLAYBOOKS[pid]
    job.total(len(steps) + (1 if pb.get("archive") else 0))
    out = []
    if pb.get("archive"):
        job.note("Архивирование страницы…")
        sid, st = S.add_source(case_id, q if "://" in q else "https://" + q, capture=capture_fn())
        out.append({"tool": "archive", "q": q, "state": "done" if st.startswith("OK") else "error",
                    "source": sid, "error": None if st.startswith("OK") else st})
        job.step()

    def one(step):
        tool, val = step
        job.check()
        sub = TL.Job()
        sub.cancelled = job.cancelled
        try:
            res = TL.run_tool(tool, {"q": val}, sub)
            sid, n = S.add_tool_result(case_id, tool, val, res)
            return {"tool": tool, "q": val, "state": "done", "source": sid, "entities": n}
        except TL.Cancelled:
            raise
        except Exception as e:
            return {"tool": tool, "q": val, "state": "error", "error": f"{type(e).__name__}: {str(e)[:160]}"}
    job.note(f"Сценарий «{pb['title']}»: {len(steps)} инструментов…")
    for it, r, err in TL.pmap(one, steps, job, workers=3):
        out.append(r or {"tool": it[0], "q": it[1], "state": "error", "error": err})
    S.audit("playbook_run", f"{pb['title']} | {q} | шагов {len(out)}")
    return {"playbook": pb["title"], "query": q, "steps": out,
            "ok": sum(1 for x in out if x["state"] == "done"), "failed": sum(1 for x in out if x["state"] != "done")}


def run_expand(case_id, sid, depth, limit, same_host, job):
    """Обход ссылок источника на глубину N: каждая страница архивируется как отдельный источник."""
    src = S.source(sid)
    if not src or src.get("kind") != "web":
        raise ValueError("Обход возможен только для веб-источника")
    have = {s["url"] for s in S.sources(case_id)} | {s["final_url"] for s in S.sources(case_id)}
    root_host = P.host_of(src["final_url"] or src["url"])
    frontier, added, failed = [(sid, 0)], [], 0
    job.total(limit)
    while frontier and len(added) < limit:
        cur, d = frontier.pop(0)
        if d >= depth:
            continue
        for u in S.page_links(cur):
            if len(added) >= limit:
                break
            job.check()
            if u in have or X.O._SKIP_EXT.search(u):
                continue
            if same_host and P.host_of(u) != root_host:
                continue
            have.add(u)
            job.note(f"Архивирование {u[:80]}")
            nid, st = S.add_source(case_id, u, found_on=cur)
            added.append({"id": nid, "url": u, "status": st, "depth": d + 1})
            if st.startswith("OK"):
                frontier.append((nid, d + 1))
            else:
                failed += 1
            job.step()
    S.audit("links_expanded", f"id={sid} depth={depth} added={len(added)}")
    return {"root": sid, "added": len(added), "failed": failed, "pages": added}


def case_geo(cid):
    """Точки кейса для глобуса: IP-адреса (геолокация) и GPS из метаданных фото."""
    ents = S.entities(cid)
    ips = [e for e in ents if e["type"] == "ip"]
    geo = X.geolocate_ips([e["value"] for e in ips])
    pts = []
    for e in ips:
        g = geo.get(e["value"]) or {}
        if g.get("lat") is not None:
            pts.append({"kind": "ip", "label": e["value"], "lat": g["lat"], "lon": g["lon"], "entity": e["id"],
                        "conf": e["confidence"], "info": f"{g.get('city') or ''}, {g.get('country') or ''} · "
                                                         f"{g.get('isp') or ''}"})
    for s in S.sources(cid):
        if s.get("tool") != "file_meta":
            continue
        try:
            res = json.loads((S.snapshot_bytes(s) or b"{}").decode("utf-8")).get("result") or {}
        except ValueError:
            continue
        g = res.get("gps")
        if g and g.get("lat") is not None:
            pts.append({"kind": "photo", "label": res.get("name") or s.get("query"), "lat": g["lat"],
                        "lon": g["lon"], "source": s["id"], "info": "GPS из метаданных файла"})
    return {"items": pts, "ips_total": len(ips)}


def brand_loop_once():
    for m in S.due_brand_monitors():
        try:
            base = json.loads(m["baseline"] or "{}")
            snap = X.brand_snapshot(m["domain"])
            d = X.brand_diff(base, snap)
            changed = bool(d["new_lookalikes"] or d["new_subdomains"])
            if changed:
                S.add_tool_result(m["case_id"], "brand_monitor", m["domain"], {**d, "domain": m["domain"]})
                S.notify(m["case_id"], f"Бренд {m['domain']}: новых двойников {len(d['new_lookalikes'])}, "
                                       f"новых поддоменов {len(d['new_subdomains'])}")
            S.update_brand_monitor(m["id"], snap, changed)
        except Exception:
            traceback.print_exc()
            S.update_brand_monitor(m["id"], json.loads(m["baseline"] or "{}"), False)


def save_job(rec, case_id, pivot=None):
    if rec["state"] != "done":
        raise ValueError("Задача ещё не завершена")
    if rec.get("saveable") is False:
        raise ValueError("Результаты этой задачи уже сохранены в кейс")
    q = rec["q"] if rec["name"] not in ("file_meta", "evidence_verify") else \
        (rec["result"] or {}).get("name") or rec["q"] or "файл"
    result = json.loads(TL.redact(json.dumps(rec["result"], ensure_ascii=False, default=str)))
    sid, n = S.add_tool_result(case_id, rec["name"], q, result,
                               pivot=tuple(pivot) if pivot else None)
    rec["saved"] = {"source": sid, "entities": n}
    return rec["saved"]


def job_status(jid):
    rec = JOBS.get(jid)
    if not rec:
        raise KeyError("Задача не найдена")
    j = rec["job"]
    out = {"id": jid, "state": rec["state"], "done": j.done, "all": j.all, "msg": j.msg,
           "error": rec["error"], "saved": rec["saved"], "elapsed": round(time.time() - rec["started"], 1)}
    if rec["state"] == "done":
        out["result"] = rec["result"]
    return out


# ----------------------------------------------------------------- мониторинг страниц
def monitor_loop():
    last_brand = 0
    try:
        sec_init()
    except Exception:
        traceback.print_exc()
    while True:
        time.sleep(30)
        threading.Thread(target=SEC.RW.check, daemon=True).start()   # сама решает, пора ли (раз в 6 ч)
        if time.time() - globals().get("_LAST_ANCHOR", 0) > 3600:
            globals()["_LAST_ANCHOR"] = time.time()
            threading.Thread(target=anchors_loop_once, daemon=True).start()
        try:
            for sid in S.due_monitors():
                S.check_monitor(sid, capture=capture_fn())
        except Exception:
            traceback.print_exc()
        threading.Thread(target=auto_backup, daemon=True).start()
        if time.time() - globals().get("_LAST_LIVING", 0) > 600:
            globals()["_LAST_LIVING"] = time.time()
            threading.Thread(target=lambda: MN.living_scan(S), daemon=True).start()
        if time.time() - last_brand > 120:
            last_brand = time.time()
            threading.Thread(target=brand_loop_once, daemon=True).start()
            threading.Thread(target=lambda: TM.watches_due(S), daemon=True).start()


# ----------------------------------------------------------------- 3.7: совместная работа на расстоянии
COLLAB = {"srv": None, "port": None}


# ----------------------------------------------------------------- 3.7: шифрование, бэкапы, обновление
def reopen_store():
    global S, LOCK
    with LOCK:
        S.db.close()
        S = P.Store()
        LOCK = S.lock


def vault_login(password):
    """После входа: разблокировать ключ и, если база была только зашифрованной, расшифровать и открыть её."""
    if not VT.enabled():
        return
    VT.unlock(password)
    if LOCKED[0]:
        VT.decrypt_db()
        reopen_store()
        LOCKED[0] = False


def close_and_lock():
    """При выходе: закрыть базу и зашифровать её (если шифрование включено)."""
    if VT.enabled() and VT.unlocked() and not LOCKED[0]:
        with LOCK:
            S.db.close()
            VT.encrypt_db()


def vault_api(body):
    body = body or {}
    a = body.get("action")
    if a in ("enable", "disable"):
        ACC.login(current_user(), body.get("password"))           # пароль аккаунта — проверка
        if a == "enable":
            VT.enable(body.get("password"))
            S.audit("db_encryption_on", "")
        else:
            VT.disable(body.get("password"))
            S.audit("db_encryption_off", "")
    return {"available": VT.available(), "enabled": VT.enabled(), "unlocked": VT.unlocked()}


BACKUP = {"running": False}


def backup_run(tag=""):
    if BACKUP["running"]:
        raise ValueError("Копия уже делается")
    BACKUP["running"] = True
    try:
        r = VT.backup_now(S, tag)
        S.audit("backup_created", r["name"])
        return r
    finally:
        BACKUP["running"] = False


def backup_restore(name):
    global S, LOCK
    db = VT.restore_db_bytes(name)                  # сначала проверяем копию
    backup_run("restore")                           # текущее состояние — тоже в копию
    with LOCK:
        S.db.close()
        tmp = P.DB_PATH + ".restore"
        with open(tmp, "wb") as f:
            f.write(db)
        for p in (P.DB_PATH + "-wal", P.DB_PATH + "-shm"):
            try:
                os.remove(p)
            except OSError:
                pass
        os.replace(tmp, P.DB_PATH)
        S = P.Store()
        LOCK = S.lock
    n = VT.restore_snapshots(S.snap_dir)
    S.audit("backup_restored", f"{name}, возвращено снимков: {n}")
    return {"restored": name, "snapshots": n}


def backup_api(body):
    body = body or {}
    a = body.get("action")
    if a == "now":
        return start_custom("backup", "резервная копия", lambda job: backup_run(), saveable=False)
    if a == "restore":
        return backup_restore(str(body.get("name", "")))
    if a == "open":
        if os.name == "nt":
            os.startfile(VT.backup_dir())
        return {}
    st = VT.backup_state()
    return {"list": VT.backups(), "dir": VT.backup_dir(), "last": st.get("last"), "last_name": st.get("last_name"),
            "running": BACKUP["running"], "encrypted": VT.enabled()}


def auto_backup():
    try:
        if not LOCKED[0] and not BACKUP["running"] and VT.due():
            backup_run()
    except Exception:
        traceback.print_exc()


UPD = {"file": "", "installer": False, "version": "", "patch": False}


def _strict_get(url, max_bytes):
    """Скачивание обновления только с проверкой TLS (без запасного режима)."""
    import ssl
    op = urllib.request.build_opener(*TL.proxy_handlers(None, ssl.create_default_context()))
    req = urllib.request.Request(url, headers={"User-Agent": "Provenio/" + P.APP_VERSION, "Accept": "*/*"})
    with op.open(req, timeout=60) as r:
        data = r.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError("Файл обновления слишком большой")
    return data


def update_install(job):
    if not P.FROZEN:
        raise ValueError("Обновление внутри программы работает в собранной версии. Из исходников: git pull")
    job.note("Узнаю последнюю версию…")
    rel = json.loads(_strict_get(f"https://api.github.com/repos/{X.REPO}/releases/latest", 2_000_000))
    tag = str(rel.get("tag_name") or "").lstrip("v")
    ver = lambda v: tuple(int(x) for x in re.findall(r"\d+", v)[:3])   # noqa: E731
    if not tag or ver(tag) <= ver(P.APP_VERSION):
        return {"uptodate": True, "version": P.APP_VERSION}
    installed = os.path.exists(os.path.join(os.path.dirname(sys.executable), "unins000.exe"))
    asset = VT.pick_asset(rel.get("assets") or [], portable=not installed)
    sums_a = next((a for a in rel.get("assets") or [] if a.get("name") == "SHA256SUMS.txt"), None)
    if not sums_a:
        raise ValueError("В релизе нет контрольных сумм")
    sums = VT.parse_sums(_strict_get(sums_a["browser_download_url"], 100_000).decode("utf-8", "replace"))
    patch_a = next((a for a in rel.get("assets") or [] if a.get("name", "").endswith("-patch.zip")), None)
    note = ""
    if patch_a and PU.runtime()["patchable"]:
        job.note(f"Скачиваю лёгкое обновление {patch_a['name']}…")
        zb = _strict_get(patch_a["browser_download_url"], 60_000_000)
        got = hashlib.sha256(zb).hexdigest()
        if sums.get(patch_a["name"]) != got:
            raise ValueError("Контрольная сумма обновления не совпала — файл не используем")
        try:
            job.note("Проверяю и распаковываю…")
            m = PU.install(zb)
            UPD.update(file="", installer=False, version=tag, sha256=got, patch=True)
            S.audit("update_patch_installed", f"{patch_a['name']} sha256={got} files={len(m.get('files') or {})}")
            return {"version": tag, "file": patch_a["name"], "sha256": got, "patch": True, "size": len(zb)}
        except ValueError as e:
            note = str(e)
            job.note(f"Лёгкое обновление не подходит ({note}) — скачиваю полную версию…")
    if not asset:
        raise ValueError("В релизе нет нужного файла")
    job.note(f"Скачиваю {asset['name']}…")
    data = _strict_get(asset["browser_download_url"], 400_000_000)
    got = hashlib.sha256(data).hexdigest()
    if sums.get(asset["name"]) != got:
        raise ValueError("Контрольная сумма не совпала — файл не используем")
    d = os.path.join(P.DATA_DIR, "updates")
    os.makedirs(d, exist_ok=True)
    path = os.path.join(d, os.path.basename(asset["name"]))
    with open(path, "wb") as f:
        f.write(data)
    UPD.update(file=path, installer=installed, version=tag, sha256=got, patch=False)
    S.audit("update_downloaded", f"{asset['name']} sha256={got}")
    return {"version": tag, "file": asset["name"], "sha256": got, "installer": installed, "note": note}


def _restart_app(reason):
    PU.restart()
    S.audit("app_restart", reason)

    def bye():
        time.sleep(1.2)
        try:
            close_and_lock()
        finally:
            os._exit(0)
    threading.Thread(target=bye, daemon=True).start()
    return {"restarting": True}


def update_run():
    if UPD.get("patch"):
        return _restart_app(f"лёгкое обновление до {UPD['version']}")
    f = UPD.get("file")
    if not f or not os.path.exists(f):
        raise ValueError("Сначала скачайте обновление")
    with open(f, "rb") as fh:
        if hashlib.sha256(fh.read()).hexdigest() != UPD.get("sha256"):
            raise ValueError("Файл обновления изменился после проверки")
    if UPD["installer"]:
        import subprocess
        subprocess.Popen([f, "/SILENT", "/NOCANCEL", "/SUPPRESSMSGBOXES"], close_fds=True)
        S.audit("update_started", UPD["version"])

        def bye():
            time.sleep(1.5)
            try:
                close_and_lock()
            finally:
                os._exit(0)
        threading.Thread(target=bye, daemon=True).start()
        return {"restarting": True}
    dst = os.path.join(os.path.dirname(sys.executable), os.path.basename(f))
    shutil.copy2(f, dst)
    if os.name == "nt":
        os.startfile(os.path.dirname(dst))
    return {"portable": dst}


# ----------------------------------------------------------------- 3.8: проверка происхождения при запуске
def boot_info():
    """Настоящие проверки для экрана запуска: цепочка журнала, хэши последних снимков, якоря, шифрование, участники."""
    with LOCK:
        ok, _ = S.verify_audit()
        n_audit = S.db.execute("SELECT COUNT(*) FROM audit").fetchone()[0]
        head = (S.db.execute("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").fetchone() or [""])[0]
        rows = S.db.execute("SELECT snapshot, sha256 FROM sources WHERE snapshot<>? ORDER BY id DESC LIMIT 200", ("",)).fetchall()
        n_src = S.db.execute("SELECT COUNT(*) FROM sources").fetchone()[0]
        n_ent = S.db.execute("SELECT COUNT(*) FROM entities").fetchone()[0]
        n_case = S.db.execute("SELECT COUNT(*) FROM cases").fetchone()[0]
    good = 0
    for snap, sha in rows:
        data = S.snapshot_bytes({"snapshot": snap})
        good += data is not None and P.sha256_bytes(data) == sha
    anchors = S.anchors()
    guests = [x["user"] for x in SESSIONS.values() if x.get("guest")]
    return {"version": P.APP_VERSION, "audit_ok": ok, "audit_count": n_audit, "audit_head": head, "snap_ok": good,
            "snap_checked": len(rows), "sources": n_src, "entities": n_ent, "cases": n_case, "anchors": len(anchors),
            "anchors_confirmed": sum(1 for a in anchors if a["status"] == "confirmed"), "vault": VT.enabled(),
            "tools": len(TL.TOOLS), "langs": available_langs(), "collab": bool(COLLAB["srv"]), "guests": guests}


# ----------------------------------------------------------------- 3.7: учебный кейс
DEMO_PAGES = [
    ("https://primer-group.example/about", "ООО «Пример Групп» — о компании", "2019-05-14",
     "<p>ООО «Пример Групп» работает с 2015 года.</p><p>Контакты: info@primer-group.example, +7 900 000-00-01.</p>"
     "<p>Генеральный директор — Иван Образцов.</p>"),
    ("https://social.example/ivan.obraztsov", "Иван Образцов — профиль", "2023-08-01",
     "<p>Иван Образцов, руководитель ООО «Пример Групп».</p><p>Почта для связи: ivan.obraztsov@mail.example</p>"
     "<p>Код: https://github.com/obraztsov-demo</p>"),
    ("https://news.example/2023/primer", "Пример Групп открыла офис", "2023-10-20",
     "<p>Компания «Пример Групп» открыла второй офис. Связаться: info@primer-group.example, +7 900 000-00-01.</p>"),
]


def demo_case():
    """Учебный кейс без интернета: три страницы, результат WHOIS, цепочка, комментарий и задача.
    Все адреса — в зарезервированной зоне .example: ни одного настоящего человека или компании."""
    names = {c["name"] for c in S.cases()}
    name = next(n for n in ["Учебный кейс"] + [f"Учебный кейс {i}" for i in range(2, 50)] if n not in names)
    cid = S.add_case(name)
    sids = []
    for url, title, date, body in DEMO_PAGES:
        page = (f'<!doctype html><html><head><meta charset="utf-8"><title>{html.escape(title)}</title>'
                f'<meta property="article:published_time" content="{date}"></head><body><h1>{html.escape(title)}</h1>{body}</body></html>')
        data = page.encode("utf-8")
        dg, fn = S._save_snapshot(data, "html")
        with LOCK:
            sid = S.db.execute("INSERT INTO sources(case_id,url,final_url,fetched,status,title,sha256,size,snapshot,kind,ctype,reliability) "
                               "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", (cid, url, url, P.now_iso(), "OK 200 (учебный)", title, dg, len(data),
                                                                    fn, "web", "text/html", 3)).lastrowid
            S.db.commit()
        ents, _ = P.extract_entities(page, url)
        S._link_entities(cid, sid, ents)
        sids.append(sid)
    who, _ = S.add_tool_result(cid, "whois", "primer-group.example",
                               {"domain": "primer-group.example", "Создан": "2021-03-02", "created": "2021-03-02",
                                "Регистратор": "DEMO-REGISTRAR", "Учебные данные": True})
    st1 = S.chain_add(cid, "source", "Сайт компании: контакты и директор", ref=str(sids[0]))
    st2 = S.chain_add(cid, "source", "Новость с теми же почтой и телефоном", parent_id=st1, ref=str(sids[2]))
    S.chain_add(cid, "conclusion", "Почта info@primer-group.example принадлежит компании (два независимых сайта)", parent_id=st2)
    S.chain_add(cid, "reasoning", "Вопрос: почему страница «о компании» датирована 2019 годом, а домен зарегистрирован в 2021?", parent_id=st1)
    CB.discuss(S, cid, {"action": "comment", "text": "Посмотрите «Противоречия в датах»: страница старше домена.",
                        "target": {"kind": "source", "id": f"s{sids[0]}", "label": DEMO_PAGES[0][1]}}, "Provenio")
    CB.discuss(S, cid, {"action": "task", "title": "Найти историю WHOIS домена primer-group.example", "assignee": current_user()}, "Provenio")
    S.audit("demo_case_created", name)
    return {"id": cid, "name": name, "whois": who}


def collab_start():
    if COLLAB["srv"]:
        return
    d = CB.cfg()
    try:
        srv = CB.ExclusiveServer(("0.0.0.0", int(d["port"] or 0)), CollabHandler)
    except OSError:
        srv = CB.ExclusiveServer(("0.0.0.0", 0), CollabHandler)     # порт занят — берём любой и запоминаем
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    COLLAB.update(srv=srv, port=srv.server_address[1])
    d["port"] = COLLAB["port"]
    CB.cfg_save(d)
    S.audit("collab_on", f"port={COLLAB['port']}")
    print(f"[{time.strftime('%H:%M:%S')}] совместная работа включена: порт {COLLAB['port']}", flush=True)


def collab_stop():
    CB.tunnel_stop()
    srv = COLLAB["srv"]
    if srv:
        COLLAB.update(srv=None)
        threading.Thread(target=srv.shutdown, daemon=True).start()
        S.audit("collab_off", "")
    for t in [t for t, x in SESSIONS.items() if x.get("guest")]:
        SESSIONS.pop(t, None)                       # гости выходят
        CB.PRES.pop(t, None)


def collab_links(inv):
    if not COLLAB["srv"]:
        return []
    out = [{"kind": x["kind"], "label": x["label"], "url": f"http://{x['ip']}:{COLLAB['port']}/?inv={inv['token']}"}
           for x in CB.local_addresses()]
    if CB.tunnel_on():
        out.insert(0, {"kind": "tunnel", "label": "Интернет (туннель Cloudflare)", "url": f"{CB.TUN['url']}/?inv={inv['token']}"})
    return out


def collab_admin(body):
    body = body or {}
    a = body.get("action")
    if a == "start":
        collab_start()
    elif a == "stop":
        collab_stop()
    elif a == "tunnel_on":
        collab_start()
        S.audit("collab_tunnel_on", CB.tunnel_start(COLLAB["port"]))
    elif a == "tunnel_off":
        CB.tunnel_stop()
    elif a == "invite":
        cid = int(body["case"])
        case_by_id(cid)
        inv = CB.invite_create(cid, body.get("role", "editor"), body.get("label", ""), body.get("days", 7))
        S.audit("collab_invite", f"case={cid} role={inv['role']} {inv['label']}")
    elif a == "revoke":
        iid = str(body.get("id", ""))
        CB.invite_revoke(iid)
        for t in [t for t, x in SESSIONS.items() if x.get("guest") and x.get("invite") == iid]:
            SESSIONS.pop(t, None)
            CB.PRES.pop(t, None)
        S.audit("collab_revoke", iid)
    elif a == "kick":
        for t in [t for t, x in SESSIONS.items() if x.get("guest") and x.get("sid") == body.get("sid")]:
            S.audit("collab_kick", SESSIONS[t]["user"])
            SESSIONS.pop(t, None)
            CB.PRES.pop(t, None)
    elif a == "allow_tools":
        d = CB.cfg()
        d["allow_tools"] = bool(body.get("value"))
        CB.cfg_save(d)
    d = CB.cfg()
    names = {c["id"]: c["name"] for c in S.cases()}
    guests = [x for x in SESSIONS.values() if x.get("guest")]
    return {"on": bool(COLLAB["srv"]), "port": COLLAB["port"], "addresses": CB.local_addresses() if COLLAB["srv"] else [],
            "tunnel": CB.TUN["url"] if CB.tunnel_on() else "", "cloudflared": bool(CB.cloudflared_path()),
            "allow_tools": d["allow_tools"],
            "invites": [{k: i[k] for k in ("id", "case", "role", "label", "created", "expires")} |
                        {"case_name": names.get(i["case"], "?"), "links": collab_links(i),
                         "online": [g["user"] for g in guests if g.get("invite") == i["id"]]}
                        for i in d["invites"] if CB.invite_valid(i)],
            "guests": [{"sid": g["sid"], "name": g["user"], "role": g["role"], "case": names.get(g["case"], "?")} for g in guests]}


# ----------------------------------------------------------------- 2.5: якоря, свидетель, гипотезы, геопазл
def anchor_public(a):
    info = {}
    try:
        info = UQ.ots_info(a["proof"])
    except Exception:
        pass
    return {k: a[k] for k in ("id", "case_id", "created", "kind", "subject", "digest", "status", "height", "block_time")} | \
        {"calendars": info.get("pending", [])}


def anchor_check(aid):
    a = next((x for x in S.anchors() if x["id"] == aid), None)
    if not a:
        raise KeyError("Нет такого якоря")
    proof, _ = UQ.ots_upgrade(a["proof"])
    info = UQ.ots_verify(proof)
    ok = [v for v in info["verified"] if v.get("ok")]
    if ok:
        S.update_anchor(aid, proof, "confirmed", ok[0]["height"], ok[0]["time"])
    elif proof != a["proof"]:
        S.update_anchor(aid, proof, "pending")
    return anchor_public(next(x for x in S.anchors() if x["id"] == aid))


def anchors_loop_once():
    for a in S.anchors(pending_only=True):
        try:
            anchor_check(a["id"])
        except Exception:
            traceback.print_exc()


def unique_api(path, q, body):
    qv = lambda k: (q.get(k) or [""])[0]   # noqa: E731
    if path == "anchors":
        return [anchor_public(a) for a in S.anchors(int(qv("case")))]
    if path == "anchor":
        c = case_by_id(int(body["case"]))
        S.audit("anchor_requested", f"case={c['id']} {c['name']}")
        head = S.db.execute("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()["hash"]
        digest = hashlib.sha256(head.encode()).digest()
        proof, cals = UQ.ots_stamp(digest)
        aid = S.add_anchor(c["id"], "audit", f"audit_head:{head}", digest.hex(), proof)
        return {"id": aid, "calendars": cals, "audit_head": head}
    if path == "anchor_check":
        return anchor_check(int(body["id"]))
    if path == "witness":
        sid = int(body["id"])
        src = S.source(sid)
        ours = P.snapshot_text(S.snapshot_bytes(src) or b"")

        def work(job):
            job.note("Internet Archive сохраняет страницу (до 2 минут)…")
            r = UQ.witness(src["final_url"] or src["url"], ours)
            S.add_attachment(sid, "witness", json.dumps(r, ensure_ascii=False, indent=1).encode(), "json",
                             note=f"{r['verdict'] or ''} {r['similarity'] if r['similarity'] is not None else ''}%")
            return r
        return start_custom("witness", src["url"], work, saveable=False)
    if path == "review":
        _, s = session_now()
        by = s.get("user") if s.get("guest") else (body.get("by") or current_user())
        return TM.review_set(S, int(body["case"]), int(body["step"]), body.get("status", ""), by, body.get("comment", ""))
    if path == "watches":
        cid = int(body.get("case") or qv("case") or 0)
        if body.get("tool"):
            TM.watch_set(S, cid, str(body["tool"]), str(body.get("q", "")), int(body.get("interval") or 0))
            threading.Thread(target=lambda: TM.watches_due(S), daemon=True).start()   # первая проверка запоминает состояние
        if body.get("run"):
            w = next((x for x in TM.watches(S) if x["id"] == body["run"]), None)
            if w:
                lst = TM.watches(S)
                ww = next(x for x in lst if x["id"] == w["id"])
                new = TM.watch_run(S, ww)
                S.kv_set(0, "watches", lst)
                return {"new": new, "watches": [x for x in lst if x["case"] == cid]}
        return {"kinds": TM.WATCH_KINDS, "watches": [{k: v for k, v in w.items() if k != "baseline"} | {"items": len(w.get("baseline") or [])}
                                                     for w in TM.watches(S) if w["case"] == cid]}
    if path == "taskbooks":
        cid = int(body.get("case") or qv("case"))
        if body.get("book"):
            return TM.taskbook_mark(S, cid, body["book"], int(body["idx"]), body.get("done"))
        return TM.taskbook_state(S, cid)
    if path == "package_check":
        r = TM.check_package(base64.b64decode(body["data"]))
        r.pop("_z", None)
        return r
    if path == "package_import":
        return TM.import_package(S, base64.b64decode(body["data"]), body.get("into") or None)
    if path == "netmode":
        st = P.load_settings()
        px = (st.get("proxy") or "").strip()
        u = urllib.parse.urlparse(px if "://" in px else "http://" + px) if px else None
        tor = bool(u and u.hostname in ("127.0.0.1", "localhost") and u.port in (9050, 9150) and TL.is_socks(px))
        return {"mode": "tor" if tor else "socks" if TL.is_socks(px) else "proxy" if px else "direct",
                "stealth_ua": bool(st.get("stealth_ua")), "gentle": bool(st.get("gentle")),
                "break_min": int(st.get("break_min") or 0) if str(st.get("break_min") or "0").isdigit() else 0}
    if path == "puppets":
        act = (body or {}).get("action")
        if act == "save":
            return OP.puppet_save(S, body.get("data") or {})
        if act == "delete":
            return OP.puppet_delete(S, str(body["id"]))
        if act == "use":
            return OP.puppet_use(S, str(body["id"]), int(body["case"]), body.get("what", ""))
        return OP.puppets(S)
    if path == "weights":
        w = AN.conclusion_weights(S, int(qv("case")))
        try:
            lv = MN.living(S, int(qv("case")))
        except Exception:   # noqa: BLE001
            lv = {}
        for k, v in w.items():
            if k in lv:
                v["Живость"] = {"Состояние": lv[k]["Состояние"], "Причины": lv[k]["Причины"]}
        return w
    if path == "icd":
        return AN.set_icd(S, int(body["case"]), int(body["step"]), body.get("p"), body.get("conf"))
    if path == "bias":
        cid = int(body.get("case") or qv("case"))
        if body.get("key"):
            return AN.bias_set(S, cid, body["key"], body.get("answer"), body.get("note"))
        return AN.bias_check(S, cid)
    if path == "mediacard":
        cid = int(body.get("case") or qv("case"))
        if body.get("field"):
            return MD.media_card_set(S, cid, body["ref"], body["field"], body.get("status"), body.get("note"))
        return MD.media_cards(S, cid)
    if path == "berkeley":
        cid = int(body.get("case") or qv("case"))
        if body.get("key"):
            m = S.kv_get(cid, "berkeley", {}) or {}
            v = body.get("value")
            if v in (None, "auto"):
                m.pop(str(body["key"]), None)
            else:
                m[str(body["key"])] = v if v == "na" else bool(v)
            S.kv_set(cid, "berkeley", m)
            S.audit("berkeley_mark", f"case={cid} {body['key']}={v}")
        return RP.berkeley(S, cid)
    if path == "custody":
        cid = int(body.get("case") or qv("case"))
        if body.get("to"):
            S.custody_add(cid, body.get("from"), body.get("to"), body.get("what"), body.get("method"),
                          body.get("digest"), body.get("note"))
        return S.custody(cid)
    if path == "ai_log":
        cid = int(body.get("case") or qv("case"))
        if body.get("id"):
            S.ai_log_review(int(body["id"]), bool(body.get("reviewed", True)))
        return S.ai_logs(cid)
    if path == "redact_shot":
        sid = int(body["id"])
        data = base64.b64decode(body["data"])
        if data[:8] != b"\x89PNG\r\n\x1a\n" or len(data) > 40_000_000:
            raise ValueError("Ожидается PNG до 40 МБ")
        fname = S.add_attachment(sid, "redacted", data, "png",
                                 note=f"скрыто областей: {int(body.get('boxes') or 0)}; оригинал sha256 {str(body.get('orig') or '')[:64]}")
        return {"file": fname}
    if path == "ach":
        cid = int(body.get("case") or qv("case"))
        if body.get("data") is not None:
            S.ach_set(cid, body["data"])
        data, upd = S.ach_get(cid)
        return {"data": data, "updated": upd}
    if path == "geopuzzle_features":
        return [{"id": k, "label": v[0]} for k, v in UQ.FEATURES.items()] + [{"id": "custom", "label": "🏷 Свой тег OSM…"}]
    if path == "geopuzzle":
        params = {k: body.get(k) for k in ("area", "bbox", "anchor", "anchor_custom", "constraints", "name")}
        return start_custom("geopuzzle", params.get("area") or "вид глобуса", lambda job: UQ.geopuzzle({**params, "_job": job}))
    raise KeyError(path)


# ----------------------------------------------------------------- 2.4: CT-поток и наблюдение за вымогателями
def sec_api(path, body):
    if path == "ct":
        a = body.get("action")
        if a == "config":
            SEC.CT.configure(body.get("keywords"), body.get("allow"), body.get("background"))
        elif a == "start":
            SEC.CT.start()
        elif a == "stop":
            SEC.CT.stop()
        return SEC.CT.status()
    if path == "ransom_watch":
        if body.get("keywords") is not None:
            SEC.RW.set_keywords(body["keywords"])
            threading.Thread(target=SEC.RW.check, kwargs={"force": True}, daemon=True).start()
        return {"keywords": SEC.RW.cfg["keywords"], "last": SEC.RW.cfg.get("last", 0)}
    raise KeyError(path)


def sec_init():
    SEC.CT.notify = lambda text: S.notify(None, text)
    SEC.RW.notify = lambda text: S.notify(None, text)
    SEC.CT.load()
    SEC.RW.load()
    if SEC.CT.cfg.get("background"):
        SEC.CT.start()


# ----------------------------------------------------------------- учётная запись
def legal_doc(name):
    fn = LEGAL_DOCS.get(str(name))
    if not fn:
        raise KeyError("Нет такого документа")
    with open(TL.res_path(os.path.join("legal", fn)), encoding="utf-8") as f:
        return {"name": name, "text": f.read()}


TOKEN_CTX = {}   # поток → токен сеанса текущего запроса (кто действует: хозяин или гость)


def session_now():
    tok = TOKEN_CTX.get(threading.get_ident()) or ""
    return tok, SESSIONS.get(tok) or {}


def new_session(user):
    tok = secrets.token_urlsafe(32)
    SESSIONS[tok] = {"user": user["username"], "created": time.time()}
    return {"token": tok, "user": user}


def current_user():
    return ACC.public().get("username", "")


LANGS = [("ru", "Русский"), ("en", "English"), ("es", "Español"), ("pt", "Português"), ("fr", "Français"),
         ("de", "Deutsch"), ("it", "Italiano"), ("tr", "Türkçe"), ("uk", "Українська"), ("kk", "Қазақша"),
         ("uz", "Oʻzbekcha"), ("zh", "中文"), ("ja", "日本語"), ("ar", "العربية")]
LANG_CODES = {c for c, _ in LANGS}
_PACKS = {}


def lang_pack(code):
    """Словарь интерфейса «русская строка → перевод» (assets/i18n/<code>.json); для ru — пустой."""
    if code not in _PACKS:
        data = b"{}"
        if code != "ru":
            try:
                with open(TL.res_path(os.path.join("assets", "i18n", code + ".json")), "rb") as f:
                    data = f.read()
            except OSError:
                pass
        _PACKS[code] = data
    return _PACKS[code]


def available_langs():
    """Языки, для которых есть словарь (русский — всегда)."""
    return [c for c, _ in LANGS if c == "ru" or len(lang_pack(c)) > 2]


_RUN = re.compile(r"[А-Яа-яЁё][А-Яа-яЁё ,;«»()\-–—]*[А-Яа-яЁё»)]|[А-Яа-яЁё]")
_CYR = re.compile(r"[А-Яа-яЁё]")


def lang_dict(code):
    """Словарь языка с английским как запасным (как в интерфейсе)."""
    if not code or code == "ru" or code not in available_langs():
        return None
    d = json.loads(lang_pack(code))
    if code != "en":
        d = {**json.loads(lang_pack("en")), **d}
    return d or None


def tr_text(D, s):
    """Тот же алгоритм, что в странице: целая строка или все кириллические «прогоны» из словаря."""
    if not D or not _CYR.search(s):
        return s
    k = " ".join(s.split())
    if k in D:
        return s[:len(s) - len(s.lstrip())] + D[k] + s[len(s.rstrip()):]
    miss = []
    out = _RUN.sub(lambda m: D.get(m.group(0)) or miss.append(1) or m.group(0), " ".join(s.split()))
    return s if miss else out


def tr_markup(D, s):
    def one(m):
        raw = html.unescape(m.group(1))
        t = tr_text(D, raw)
        return ">" + (html.escape(t, quote=False) if t != raw else m.group(1)) + "<"
    parts = re.split(r"(<script[\s\S]*?</script>|<style[\s\S]*?</style>)", s)
    for i in range(0, len(parts), 2):
        parts[i] = re.sub(r">([^<>]*[А-Яа-яЁё][^<>]*)<", one, parts[i])
    return "".join(parts)


def report_translator(lang):
    st = P.load_settings()
    if st.get("report_ru"):
        return None
    D = lang_dict(lang if lang in LANG_CODES else (st.get("ui_lang") or ""))
    return (lambda s: tr_markup(D, s)) if D else None


def save_prefs(body):
    """Язык и тема интерфейса — без пересохранения ключей и прочих настроек."""
    st = P.load_settings()
    if "lang" in body:
        if body["lang"] not in available_langs() and body["lang"] != "":
            raise ValueError("Неизвестный язык")
        st["ui_lang"] = body["lang"]
    if "theme" in body:
        if body["theme"] not in ("dark", "light", "system"):
            raise ValueError("Неизвестная тема")
        st["theme"] = body["theme"]
    if "zoom" in body:
        if str(body["zoom"]) not in ZOOMS:
            raise ValueError("Неизвестный масштаб")
        st["ui_zoom"] = str(body["zoom"])
    if "contrast" in body:
        st["contrast"] = "high" if body["contrast"] == "high" else "normal"
    if "cvd" in body:
        st["cvd"] = bool(body["cvd"])
    if "tour_done" in body:
        st["tour_done"] = bool(body["tour_done"])
    P.save_settings(st)
    return {"lang": st["ui_lang"], "theme": st["theme"], "zoom": st["ui_zoom"], "contrast": st["contrast"], "cvd": st["cvd"]}


ZOOMS = ("1", "1.15", "1.3", "1.5")


def auth_api(path, body, logged_in, guest=False):
    """Запросы, доступные до входа (с токеном страницы или приглашением)."""
    if guest and path not in ("auth/status", "auth/join", "legal"):
        raise ValueError("Недоступно гостю")
    if path == "auth/status":
        if guest:
            return {"guest": True, "exists": True, "logged_in": logged_in, "platform": "guest"}
        return {**ACC.public(), "logged_in": logged_in, "platform": PLATFORM}
    if path == "auth/join":
        inv = CB.invite_by_token(body.get("inv"))
        if not guest or not inv:
            raise ValueError("Приглашение недействительно или истекло — попросите новое")
        name = " ".join(str(body.get("name", "")).split())[:60]
        if len(name) < 2:
            raise ValueError("Представьтесь: имя увидят участники и журнал аудита")
        c = case_by_id(inv["case"])
        tok = secrets.token_urlsafe(32)
        SESSIONS[tok] = {"user": name, "guest": True, "created": time.time(), "role": inv["role"], "case": inv["case"],
                         "invite": inv["id"], "sid": secrets.token_hex(4), "token": tok}
        S.audit("collab_join", f"{name} role={inv['role']} case={inv['case']}")
        return {"token": tok, "user": {"username": name, "guest": True, "role": inv["role"], "case": inv["case"],
                                       "case_name": c["name"], "terms_version": "-", "current_terms": "-"}}
    if path == "auth/register":
        user = ACC.register(body.get("username"), body.get("password"), body.get("password2"), body.get("birth"),
                            body.get("accept_terms"), body.get("accept_privacy"))
        cur = P.load_settings()
        cur["check_updates"] = body.get("check_updates") is True   # только по явному согласию
        TL.configure(P.save_settings(cur))
        S.audit("account_created", f"user={user['username']} terms={A.TERMS_VERSION} age_verified=18+")
        return new_session(user)
    if path == "auth/login":
        user = ACC.login(body.get("username"), body.get("password"))
        vault_login(body.get("password"))
        S.audit("login", f"user={user['username']}")
        return new_session(user)
    if path == "legal":
        return legal_doc(body.get("doc"))
    raise KeyError(path)


def account_api(path, body, tok=""):
    """Запросы, доступные только после входа."""
    global S, LOCK
    if path == "auth/logout":
        S.audit("logout", f"user={current_user()}")
        SESSIONS.pop(tok, None)
        return {}
    if path == "auth/password":
        ACC.change_password(body.get("old"), body.get("new"), body.get("new2"))
        if VT.enabled():
            VT.rewrap(body.get("old"), body.get("new"))
        S.audit("password_changed", f"user={current_user()}")
        for t in [t for t in SESSIONS if t != tok]:
            SESSIONS.pop(t, None)                       # смена пароля завершает остальные сеансы
        return {"message": "Пароль изменён"}
    if path == "auth/accept_terms":
        ACC.accept_terms()
        return ACC.public()
    if path == "auth/delete":
        ACC.check_password(body.get("password"))
        if str(body.get("confirm", "")).strip().upper() not in ("УДАЛИТЬ", "DELETE"):
            raise ValueError("Введите слово УДАЛИТЬ для подтверждения")
        for rec in JOBS.values():
            rec["job"].cancelled = True
        SEC.CT.stop()
        with LOCK:
            S.db.close()
            failed = A.wipe_data_dir(P.DATA_DIR)
            S = P.Store(P.DB_PATH, P.SNAP_DIR)   # пустая база; старые данные 1.x повторно не импортируются
            LOCK = S.lock
        JOBS.clear()
        BLOBS.clear()
        IMGS.clear()
        TL.configure(P.load_settings())
        SEC.CT.cfg.update({"keywords": [], "allow": [], "background": False})
        SEC.CT.load()
        SEC.RW.cfg.update({"keywords": [], "seen": {}, "last": 0})
        SESSIONS.clear()
        collab_stop()
        VT.forget()
        return {"deleted": True, "left": failed}
    raise KeyError(path)


# ----------------------------------------------------------------- XSS-лаборатория
def labs_progress_path():
    return os.path.join(P.DATA_DIR, "labs.json")


def labs_progress():
    try:
        with open(labs_progress_path(), encoding="utf-8") as f:
            d = json.load(f)
    except (OSError, ValueError):
        d = {}
    return {"solved": d.get("solved") or {}, "revealed": d.get("revealed") or [], "hints": d.get("hints") or {}}


def labs_save(d):
    os.makedirs(P.DATA_DIR, exist_ok=True)
    with open(labs_progress_path(), "w", encoding="utf-8") as f:
        json.dump(d, f, ensure_ascii=False)


def labs_api(path, q, body):
    qv = lambda k: (q.get(k) or [""])[0]   # noqa: E731
    if path == "labs":
        pr = labs_progress()
        fixes = {k: XL.BY_ID[int(k)]["fix"] for k in pr["solved"] if int(k) in XL.BY_ID}
        return {"port": XL.ensure_server(), "secret": XL.SECRET, "labs": XL.catalog(), "levels": XL.LEVELS,
                "progress": pr, "fixes": fixes}
    lab_id = int(body.get("id") or qv("id"))
    if lab_id not in XL.BY_ID:
        raise KeyError("Нет такой лабы")
    pr = labs_progress()
    if path == "labs_solved":
        if not secrets.compare_digest(str(body.get("k", "")), XL.SECRET):
            raise ValueError("Решение не подтверждено")
        first = str(lab_id) not in pr["solved"]
        pr["solved"].setdefault(str(lab_id), {"ts": P.now_iso(), "fn": str(body.get("fn", ""))[:20],
                                              "hints": pr["hints"].get(str(lab_id), 0),
                                              "revealed": lab_id in pr["revealed"]})
        labs_save(pr)
        return {"first": first, "fix": XL.BY_ID[lab_id]["fix"], "solved": len(pr["solved"])}
    if path == "labs_hint":
        pr["hints"][str(lab_id)] = max(pr["hints"].get(str(lab_id), 0), min(3, int(body.get("n") or 1)))
        labs_save(pr)
        return {}
    if path == "labs_reveal":
        if lab_id not in pr["revealed"]:
            pr["revealed"].append(lab_id)
            labs_save(pr)
        return XL.reveal(lab_id)
    if path == "labs_reset":
        XL.reset(lab_id)
        return {}
    if path == "labs_exploit":
        XL.set_exploit(lab_id, body.get("html", ""))
        return {}
    raise KeyError(path)


# ----------------------------------------------------------------- настройки
def settings_public():
    s = P.load_settings()
    keys = {k: (("•" * 6 + v[-4:]) if v else "") for k, v in s["keys"].items()}
    out = {"proxy": s["proxy"], "timeout": s["timeout"], "keys": keys}
    for k in P.OPTIONS:
        out[k] = s.get(k)
    return out


def settings_save(body):
    cur = P.load_settings()
    new_keys = dict(cur["keys"])
    for k, v in (body.get("keys") or {}).items():
        if v is None or (isinstance(v, str) and v.startswith("•")):
            continue   # поле не меняли
        new_keys[k] = str(v).strip()
    new = {"proxy": body.get("proxy", cur["proxy"]), "timeout": body.get("timeout", cur["timeout"]),
           "keys": new_keys}
    for k in P.OPTIONS:
        new[k] = body.get(k, cur.get(k))
    s = P.save_settings(new)
    TL.configure(s)
    S.audit("settings_changed", "proxy=" + ("да" if s["proxy"] else "нет") +
            " keys=" + ",".join(k for k, v in s["keys"].items() if v))
    return settings_public()


def api(path, q, body):
    qv = lambda k: (q.get(k) or [""])[0]   # noqa: E731
    if path == "cases":
        return S.cases()
    if path == "case":
        name = str(body.get("name", "")).strip()[:80]
        if not name:
            raise ValueError("Пустое название")
        return {"id": S.add_case(name)}
    if path == "state":
        return state(int(qv("case")))
    if path == "mark":
        S.mark(int(body["case"]), str(body.get("kind", "entity")), int(body["id"]), body.get("status") or None, body.get("reason", ""))
        return {}
    if path == "merge":
        S.merge_entities(int(body["case"]), int(body["keep"]), int(body["other"]))
        return {}
    if path == "split":
        return {"id": S.split_entity(int(body["id"]))}
    if path == "case_images":
        return case_images(int(qv("case")))
    if path == "contradictions":
        with LOCK:
            return P.contradictions(S, int(qv("case")))
    if path == "chain":
        act = (body or {}).get("action")
        if not act:
            return S.chain(int(qv("case")))
        pid = body.get("parent")
        pid = int(pid) if pid not in (None, "", 0, "0") else None
        if act == "add":
            return {"id": S.chain_add(int(body["case"]), str(body.get("kind", "note")), body.get("title", ""),
                                      body.get("note", ""), pid, str(body.get("ref", "")))}
        if act == "update":
            S.chain_update(int(body["id"]), title=body.get("title"), note=body.get("note"), kind=body.get("kind"),
                           parent_id=pid if "parent" in body else 0)
            return {}
        if act == "delete":
            S.chain_delete(int(body["id"]))
            return {}
        raise ValueError("Неизвестное действие с цепочкой")
    if path == "add":
        sid, status = S.add_source(int(body["case"]), str(body["url"])[:2000], capture=capture_fn())
        return {"id": sid, "status": status, "attachments": len(S.attachments(int(body["case"])).get(sid, []))}
    if path == "intersections":
        return S.intersections(int(qv("case")) if qv("case") else None)
    if path == "dossier":
        return S.dossier(int(qv("case")), int(qv("id")))
    if path == "expand":
        cid, sid = int(body["case"]), int(body["id"])
        depth, limit = max(1, min(3, int(body.get("depth") or 1))), max(1, min(80, int(body.get("limit") or 25)))
        return start_custom("expand", f"#{sid}", lambda job: run_expand(cid, sid, depth, limit,
                                                                         bool(body.get("same_host", True)), job),
                            saveable=False)
    if path == "playbooks":
        return [{"id": k, "title": v["title"], "ph": v["ph"], "steps": v["steps"], "archive": bool(v.get("archive"))}
                for k, v in X.PLAYBOOKS.items()]
    if path == "playbook":
        cid, pid, qq = int(body["case"]), str(body["id"]), str(body.get("q", "")).strip()[:300]
        if not qq:
            raise ValueError("Введите значение для сценария")
        return start_custom("playbook", qq, lambda job: run_playbook(cid, pid, qq, job), saveable=False)
    if path == "alive":
        cid = int(body["case"])
        return start_custom("alive", case_by_id(cid)["name"], lambda job: PR.alive_case(S, cid, job), saveable=False)
    if path == "save_video":
        sid = int(body["id"])
        src = S.source(sid)
        return start_custom("video", src["url"], lambda job: PR.save_video(S, sid, job), saveable=False)
    if path == "capture":
        sid = int(body["id"])
        src = S.source(sid)
        fn = capture_fn() or (lambda url: X.capture_page(url, True, True))
        return start_custom("capture", src["url"], lambda job: {
            "added": S.capture_into(sid, src["final_url"] or src["url"], fn)}, saveable=False)
    if path == "brand":
        if body:
            cid, dom, iv = int(body["case"]), TL._host(str(body["domain"])), int(body.get("interval") or 0)
            if not iv:
                S.set_brand_monitor(cid, dom, 0)
                return {"off": True}

            def first(job):
                snap = X.brand_snapshot(dom, job)
                S.set_brand_monitor(cid, dom, iv, snap)
                S.add_tool_result(cid, "brand_monitor", dom, {"domain": dom, "baseline": True, **snap})
                return {"domain": dom, "lookalikes": len(snap["lookalikes"]), "subdomains": len(snap["subdomains"])}
            return start_custom("brand", dom, first, saveable=False)
        return [{k: v for k, v in m.items() if k != "baseline"}
                for m in S.brand_monitors(int(qv("case")) if qv("case") else None)]
    if path == "update_check":
        if time.time() - UPDATE["ts"] > 6 * 3600 or qv("force"):
            UPDATE["data"], UPDATE["ts"] = X.check_update(), time.time()
        return UPDATE["data"]
    if path == "ai_summary":
        cid = int(body["case"])
        c = S.case(cid)
        st = P.load_settings()
        if body.get("local"):
            def work_local(job):
                job.note("Локальная модель читает кейс (может занять несколько минут)…")
                r = AL.generate(X.ai_case_payload(S, c), purpose="Сводка кейса (локально)", system=X.AI_SYSTEM,
                                store=S, case_id=cid)
                return {"case": c["name"], "model": r["model"] + " (Ollama, на этом компьютере)", "summary": r["text"],
                        "generated": P.now_iso(), "note": "Сводку составила локальная модель — проверяйте выводы по источникам."}
            return start_custom("ai_summary", c["name"], work_local)

        def work(job):
            job.note("Claude анализирует кейс…")
            r = X.ai_summary(S, c, st["keys"].get("anthropic"), st.get("ai_model") or "claude-opus-5-5", st.get("proxy"))
            S.ai_log_add(cid, "Anthropic", r.get("model") or "", "Сводка кейса", X.ai_case_payload(S, c), r.get("summary") or "")
            return r
        return start_custom("ai_summary", c["name"], work)
    if path == "globe":
        layer = qv("layer")
        if layer == "flights":
            bb = [float(x) for x in qv("bbox").split(",")] if qv("bbox") else None
            return X.globe_flights(bb)
        if layer == "sats":
            return X.globe_satellites(qv("group") or "stations")
        if layer == "quakes":
            return X.globe_quakes(qv("period") or "day")
        if layer == "events":
            return X.globe_events()
        if layer == "case":
            return case_geo(int(qv("case")))
        if layer == "groups":
            return X.SAT_GROUPS
        if layer == "geocode":
            return X.geocode(qv("q"))
        raise KeyError("Неизвестный слой")
    if path == "globe_save":
        obj = body.get("obj") or {}
        sid, n = S.add_tool_result(int(body["case"]), "globe", str(body.get("label") or "объект")[:150],
                                   {"layer": body.get("layer"), "object": obj, "observed": P.now_iso()})
        return {"source": sid, "entities": n}
    if path == "blob":
        data = base64.b64decode(str(body.get("data", "")).split(",")[-1])
        bid = uuid.uuid4().hex[:12]
        BLOBS.clear() if len(BLOBS) > 20 else None
        BLOBS[bid] = (data, str(body.get("ctype") or "image/png"), str(body.get("name") or "graph.png"))
        return {"id": bid}
    if path == "portable":
        return make_portable()
    if path == "rel":
        S.update_source(int(body["id"]), reliability=max(1, min(5, int(body["reliability"]))))
        return {}
    if path == "note":
        S.update_source(int(body["id"]), note=str(body["note"])[:500])
        return {}
    if path == "delete":
        S.delete_source(int(body["id"]))
        return {}
    if path == "job":
        return start_job(body)
    if path == "job_status":
        return job_status(qv("id"))
    if path == "job_cancel":
        rec = JOBS.get(str(body.get("id")))
        if rec:
            rec["job"].cancelled = True
        return {}
    if path == "job_save":
        rec = JOBS.get(str(body.get("id")))
        if not rec:
            raise KeyError("Задача не найдена (результаты хранятся 1 час)")
        if rec["saved"]:
            return rec["saved"]
        return save_job(rec, int(body["case"]), body.get("pivot"))
    if path == "monitor":
        S.set_monitor(int(body["id"]), int(body.get("interval") or 0))
        return {}
    if path == "monitor_check":
        return S.check_monitor(int(body["id"]))
    if path == "versions":
        return [{k: v.get(k) for k in ("id", "fetched", "status", "sha256", "size")}
                for v in S.versions(int(qv("id")))]
    if path == "diff":
        return S.diff(int(qv("a")), int(qv("b")))
    if path == "timeline":
        return S.timeline(int(qv("case")))
    if path == "notifications":
        return S.pop_notifications()
    if path == "settings":
        return settings_save(body) if body else settings_public()
    if path.startswith("labs"):
        return labs_api(path, q, body)
    if path in ("ct", "ransom_watch"):
        return sec_api(path, body)
    if path == "demo_case":
        return demo_case()
    if path == "inspect":
        cid, url = int(body["case"]), str(body.get("url", "")).strip()
        if not url:
            raise ValueError("Укажите адрес страницы")
        return start_custom("inspect", url, lambda job: PF.inspection(S, cid, url, capture_fn(), job), saveable=False)
    if path == "tls_witness":
        return PF.tls_witness(S, int(body["id"]))
    if path == "blind":
        _, s = session_now()
        who = s.get("user") or current_user()
        lst = MN.blind_add(S, int(body["case"]), who, body.get("text", ""))
        S.audit("blind_conclusion", f"case={body['case']} by={who}")
        return [x for x in lst if x["author"] == who]
    if path == "blind_compare":
        return MN.blind_compare(S, int(qv("case")))
    if path == "intake":
        b = body or {}
        files = []
        for f in b.get("files") or []:
            data = base64.b64decode(str(f.get("data", "")).split(",")[-1])
            files.append((str(f.get("name") or "файл")[:200], data))
        return TGD.intake(S, int(b["case"]), b.get("alias", ""), current_user(), str(b.get("method") or "не указан")[:120], files, str(b.get("note") or ""))
    if path == "ocr_case":
        cid = int(body["case"])
        return start_custom("ocr_case", "скриншоты кейса", lambda job: FLD.ocr_case(S, cid, job), saveable=False)
    if path == "persona":
        cid, kind = int(qv("case") or 0), qv("kind")
        if kind == "same":
            return PSN.same_person(S, cid, qv("a"), qv("b"))
        if kind == "mail":
            return PSN.mail_pattern_case(S, cid, qv("domain"), qv("name"))
        raise ValueError("Неизвестный вид анализа")
    if path == "minds":
        cid, kind = int(qv("case") or 0), qv("kind")
        if kind == "tz":
            return MN.timezone_profile(S, cid, qv("entity") or None)
        if kind == "farm":
            return MN.farm(S, cid)
        if kind == "spots":
            return MN.blind_spots(S, cid)
        if kind == "track":
            h = qv("host")
            return (MN.suggest_reliability(S, h) or {"Сайт": h, "Итог": "в других кейсах не встречался"}) if h else MN.track_record(S)
        if kind == "living":
            return MN.living(S, cid)
        raise ValueError("Неизвестный вид анализа")
    if path == "quote":
        return PF.add_quote(S, int(body["case"]), int(body["id"]), str(body.get("text", "")), body.get("parent") or None)
    if path == "qr":
        return {"m": QR.qr_matrix(str(qv("text") or (body or {}).get("text", ""))[:300])}
    if path == "stamp":
        data = base64.b64decode(str(body["data"]).split(",")[-1])
        if data[:8] != b"\x89PNG\r\n\x1a\n" or len(data) > 40_000_000:
            raise ValueError("Ожидается PNG до 40 МБ")
        return {"file": S.add_attachment(int(body["id"]), "stamped", data, "png", note=str(body.get("note", ""))[:300])}
    if path == "boot":
        return boot_info()
    if path == "vault":
        return vault_api(body)
    if path == "backup":
        return backup_api(body)
    if path == "update_install":
        return start_custom("update", "Provenio", update_install, saveable=False)
    if path == "update_run":
        return update_run()
    if path == "update_rollback":
        r = PU.rollback()
        S.audit("update_rollback", f"к {r['to']}")
        return _restart_app(f"откат лёгкого обновления к {r['to']}")
    if path == "update_state":
        return PU.runtime()
    if path == "search":
        return S.search(qv("q") or (body or {}).get("q", ""))
    if path == "trash":
        b = body or {}
        if b.get("action") == "restore":
            return S.restore(int(b["id"]))
        if b.get("action") == "purge":
            S.trash_purge(int(b["case"]), b.get("id"))
            return {}
        return S.trash(int(qv("case") or b.get("case")))
    if path == "collab_admin":
        return collab_admin(body)
    if path == "collab":
        tok, s = session_now()
        cid = int((body or {}).get("case") or qv("case") or 0)
        out = CB.beat(tok, s.get("user") or current_user(), s.get("role") or "owner", bool(s.get("guest")), cid,
                      (body or {}).get("tab"), (body or {}).get("focus"), int((body or {}).get("since") or 0))
        out["discuss"] = CB.discuss_counts(S, cid) if cid else {}
        return out
    if path == "discuss":
        _, s = session_now()
        return CB.discuss(S, int((body or {}).get("case") or qv("case")), body, s.get("user") or current_user(), bool(s.get("guest")))
    if path == "perf":     # локальный замер плавности интерфейса → журнал (никуда не отправляется)
        print(f"[{time.strftime('%H:%M:%S')}] замер интерфейса: " + json.dumps(body, ensure_ascii=False)[:1500], flush=True)
        return {}
    if path in ("anchors", "anchor", "anchor_check", "witness", "ach", "geopuzzle_features", "geopuzzle",
                "berkeley", "custody", "ai_log", "redact_shot", "mediacard", "weights", "icd", "bias",
                "puppets", "netmode", "review", "watches", "taskbooks", "package_check", "package_import"):
        return unique_api(path, q, body)
    if path == "info":
        return {"version": P.APP_VERSION, "data_dir": P.DATA_DIR, "frozen": P.FROZEN, "portable": P.PORTABLE,
                "build": P.BUILD_VERSION, "overlay": P.OVERLAY, "overlay_note": os.environ.get("PROVENIO_OVERLAY_NOTE", ""),
                "sites": len(TL.load_sites()), "tools": len(TL.TOOLS), "browser": X.find_browser(),
                "ai_models": list(X.AI_MODELS)}
    if path == "open_data_dir":
        if os.name == "nt":
            os.startfile(P.DATA_DIR)
        return {}
    raise KeyError(path)


def make_portable():
    """Копирует данные в папку ProvenioData рядом с exe и создаёт portable.txt."""
    if P.PORTABLE:
        return {"portable": True, "message": "Уже работает в портативном режиме"}
    import shutil
    import sqlite3
    dst = P.PORTABLE_DIR
    os.makedirs(os.path.join(dst, "snapshots"), exist_ok=True)
    with LOCK:
        con = sqlite3.connect(os.path.join(dst, "provenio.db"))
        S.db.backup(con)
        con.close()
    for name in os.listdir(S.snap_dir):
        a, b = os.path.join(S.snap_dir, name), os.path.join(dst, "snapshots", name)
        if not os.path.exists(b):
            shutil.copy2(a, b)
    if os.path.exists(P.SETTINGS_PATH):
        shutil.copy2(P.SETTINGS_PATH, os.path.join(dst, "settings.json"))
    with open(P.PORTABLE_MARK, "w", encoding="utf-8") as f:
        f.write("Provenio: портативный режим. Данные хранятся в папке ProvenioData рядом с программой.\n"
                "Удалите этот файл, чтобы вернуться к хранению в профиле пользователя.\n")
    S.audit("portable_enabled", dst)
    return {"portable": True, "message": f"Данные скопированы в {dst}. Перезапустите Provenio. "
                                        "Ключи API зашифрованы для этой учётной записи Windows — "
                                        "на другом компьютере их нужно будет ввести заново."}


def case_images(cid):
    """Картинки кейса: скриншоты источников и картинки (аватары и т. п.) из результатов инструментов."""
    items, urls = [], {}
    srcs = {s["id"]: s for s in S.sources(cid)}
    for sid, lst in S.attachments(cid).items():
        for a in lst:
            if a["kind"] == "screenshot":
                items.append({"url": "/snapshot/" + urllib.parse.quote(a["file"]), "label": f"Скриншот источника #{sid}",
                              "source": sid, "origin": srcs.get(sid, {}).get("url", "")})
    for s in srcs.values():
        if s.get("kind") != "tool":
            continue
        data = S.snapshot_bytes(s)
        for u in re.findall(r'https?://[^\s"\'<>\\]+', data.decode("utf-8", "replace") if data else ""):
            if re.search(r"\.(png|jpe?g|gif|webp)(\?|$)", u, re.I) or AVATAR_HOSTS.search(u):
                urls.setdefault(u, s)

    def fetch(item):
        u, s = item
        key = hashlib.sha1(u.encode()).hexdigest()[:16]
        if key not in IMGS:
            _, hd, _, b = TL._get(u, max_bytes=3_000_000, timeout=12, retries=0)
            ct = {k.lower(): v for k, v in hd.items()}.get("content-type", "")
            if not ct.startswith("image/") or ct.startswith("image/svg") or len(b) < 200:
                return None
            if len(IMGS) > 300:
                IMGS.clear()
            IMGS[key] = (b, ct.split(";")[0], "image")
        return {"url": f"/download/caseimg?id={key}", "label": f"{s.get('tool')}: {s.get('query')}", "source": s["id"], "origin": u}
    todo = list(urls.items())[:80]
    for _, r, _ in TL.pmap(fetch, todo, workers=10):
        if r:
            items.append(r)
    return {"images": items, "found_urls": len(urls), "checked_urls": len(todo)}


def download(kind, cid):
    if kind == "caseimg":
        if str(cid) not in IMGS:
            raise KeyError("Картинка не найдена")
        return IMGS[str(cid)]
    if kind == "blob":
        data, ctype, fname = BLOBS.pop(str(cid), (None, None, None))
        if data is None:
            raise KeyError("Файл не найден")
        return data, ctype, fname
    if kind == "ots":
        a = next((x for x in S.anchors() if x["id"] == int(cid)), None)
        if not a:
            raise KeyError("Нет такого якоря")
        return a["proof"], "application/octet-stream", f"provenio_anchor_{a['id']}_{a['digest'][:8]}.ots"
    c = case_by_id(cid)
    if not c:
        raise KeyError("Кейс не найден")
    safe = "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in c["name"])[:40] or "case"
    if kind in ("report", "report_redacted"):
        red = kind == "report_redacted"
        S.audit("report_exported", c["name"] + (" (персональные данные скрыты)" if red else ""))
        return RP.full_report(S, c, red).encode("utf-8"), "text/html; charset=utf-8", \
            f"provenio_{safe}{'_redacted' if red else ''}.html"
    if kind in ("docx", "docx_brief", "docx_redacted"):
        return RP.build_docx(S, c, brief=kind == "docx_brief", redact=kind == "docx_redacted"), \
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document", f"provenio_{safe}{kind[4:]}.docx"
    if kind in ("pdf", "pdf_redacted"):
        return RP.build_pdf(S, c, redact=kind == "pdf_redacted"), "application/pdf", f"provenio_{safe}{kind[3:]}.pdf"
    if kind == "slides":
        try:
            return RP.build_slides(S, c), "text/html; charset=utf-8", f"provenio_{safe}_slides.html"
        except ValueError as e:
            return (f'<!doctype html><meta charset="utf-8"><body style="background:#0b0b0c;color:#ededed;font:16px system-ui;'
                    f'padding:10vh 9vw">{html.escape(str(e))}</body>').encode(), "text/html; charset=utf-8", "slides.html"
    if kind == "json":
        S.audit("case_exported", f"{c['name']} json")
        data = json.dumps(P.export_case(S, c), ensure_ascii=False, indent=2, default=str).encode("utf-8")
        return data, "application/json", f"provenio_{safe}.json"
    if kind == "csv":
        S.audit("case_exported", f"{c['name']} csv")
        return P.entities_csv(S, c).encode("utf-8"), "text/csv; charset=utf-8", f"provenio_{safe}_entities.csv"
    if kind == "package":
        return TM.build_package(S, c, current_user()), "application/zip", f"{safe}.provenio"
    if kind == "warc":
        return PR.build_warc(S, c, P.APP_VERSION), "application/warc", f"provenio_{safe}.warc.gz"
    if kind in ("gexf", "graphml", "edges"):
        S.audit("graph_exported", f"{c['name']} {kind}")
        if kind == "gexf":
            return X.graph_gexf(S, c), "application/xml", f"provenio_{safe}.gexf"
        if kind == "graphml":
            return X.graph_graphml(S, c), "application/xml", f"provenio_{safe}.graphml"
        return X.graph_edges_csv(S, c), "text/csv; charset=utf-8", f"provenio_{safe}_maltego.csv"
    if kind == "evidence":
        st = P.load_settings()
        tsa = ((st.get("tsa_url") or "").strip() or P.TSA_DEFAULT) if st.get("tsa_enabled") else None
        data, mh = P.build_evidence_zip(S, c, tsa_url=tsa,
                                        ots=(lambda d: UQ.ots_stamp(d)) if st.get("ots_enabled", True) else None)
        return data, "application/zip", f"provenio_{safe}_evidence_{mh[:8]}.zip"
    if kind == "verify":
        anc = [{"kind": "OpenTimestamps → Bitcoin" + (f", блок {a['height']}" if a["height"] else ""),
                "when": a["block_time"] or a["created"], "digest": a["digest"],
                "status": "подтверждено в блокчейне" if a["status"] == "confirmed" else "ожидает включения в блок",
                "check": f"скачайте .ots в Provenio (⛓ Якоря) и проверьте на opentimestamps.org; хэшируется {a['subject'][:80]}"}
               for a in S.anchors(c["id"])]
        S.audit("verify_report_exported", c["name"])
        return UQ.build_verify_html(S, c, anc), "application/octet-stream", f"provenio_{safe}_verifiable.html"
    raise KeyError(kind)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def out(self, code, body, ctype="application/json; charset=utf-8", headers=()):
        if ctype.startswith("application/json") and not isinstance(body, (bytes, str)):
            body = json.dumps(body, ensure_ascii=False, default=str)
        if isinstance(body, str):
            if not ctype.startswith("text/html"):
                body = TL.redact(body)
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def token(self, q):
        return self.headers.get("X-Token") or (q.get("t") or [""])[0]

    guest = False

    def authorized(self, q):
        """Только после входа: токен сеанса, выданный при входе/регистрации (или гостю — по приглашению)."""
        s = SESSIONS.get(self.token(q))
        return self.host_ok() and bool(s) and s.get("guest", False) == self.guest

    def page_token_ok(self, q):
        return self.host_ok() and (secrets.compare_digest(self.token(q), TOKEN) or self.authorized(q))

    def host_ok(self):
        return self.headers.get("Host", "").split(":")[0] in ("127.0.0.1", "localhost")

    def read_body(self, method):
        if method != "POST":
            return {}
        n = int(self.headers.get("Content-Length") or 0)
        if n > MAX_BODY:
            raise ValueError("Слишком большой запрос (максимум 45 МБ)")
        return json.loads(self.rfile.read(n) or b"{}")

    def handle_any(self, method):
        t0 = time.time()
        try:
            self._handle(method)
        finally:
            dt = time.time() - t0
            if dt > 0.7 and not self.path.startswith(("/api/job_status", "/api/globe")):
                print(f"[{time.strftime('%H:%M:%S')}] медленный запрос {self.path.split('?')[0]}: {dt:.1f} с", flush=True)

    def _handle(self, method):
        u = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(u.query)
        try:
            if u.path == "/":
                if not self.host_ok():
                    return self.out(403, "forbidden", "text/plain")
                page_tok = TOKEN if not self.guest else (q.get("inv") or [""])[0]
                st = P.load_settings()
                lang = st.get("ui_lang") if st.get("ui_lang") in LANG_CODES else ""
                theme = st.get("theme") if st.get("theme") in ("dark", "light", "system") else "dark"
                zoom = st.get("ui_zoom") if st.get("ui_zoom") in ZOOMS else "1"
                return self.out(200, PAGE.replace("__TOKEN__", page_tok).replace("__VER__", P.APP_VERSION)
                                .replace("__LANG__", lang).replace("__THEME__", theme).replace("__ZOOM__", zoom)
                                .replace("__CONTRAST__", "high" if st.get("contrast") == "high" else "normal")
                                .replace("__CVD__", "1" if st.get("cvd") else "0").replace("__AVAIL__", ",".join(available_langs()))
                                .replace("__PLAT__", "guest" if self.guest else PLATFORM),
                                "text/html; charset=utf-8")
            if u.path == "/icon.png":
                with open(TL.res_path(os.path.join("assets", "provenio.png")), "rb") as f:
                    return self.out(200, f.read(), "image/png", [("Cache-Control", "max-age=86400")])
            if u.path.startswith("/i18n/") and u.path.endswith(".json"):
                code = u.path[6:-5]
                if not self.host_ok() or code not in LANG_CODES:
                    return self.out(404, {"error": "not found"})
                return self.out(200, lang_pack(code), "application/json; charset=utf-8", [("Cache-Control", "max-age=3600")])
            if u.path in ("/api/auth/status", "/api/auth/register", "/api/auth/login", "/api/legal", "/api/auth/join",
                          "/api/prefs"):
                if not self.page_token_ok(q):
                    return self.out(403, {"error": "forbidden"})
                body = self.read_body(method)
                if u.path == "/api/prefs":
                    if self.guest:
                        return self.out(403, {"error": "Недоступно гостю"})
                    return self.out(200, save_prefs(body))
                if u.path == "/api/legal" and not body:
                    body = {"doc": (q.get("doc") or [""])[0]}
                try:
                    return self.out(200, auth_api(u.path[5:], body, self.authorized(q), guest=self.guest))
                except (KeyError, ValueError) as e:
                    return self.out(400, {"error": str(e).strip("'")})
            if not self.authorized(q):
                return self.out(401 if self.page_token_ok(q) else 403,
                                {"error": "Войдите в аккаунт" if self.page_token_ok(q) else "forbidden"})
            sess = SESSIONS.get(self.token(q)) or {}
            if u.path.startswith("/api/auth/") and sess.get("guest"):
                if u.path == "/api/auth/logout":
                    S.audit("collab_leave", sess.get("user", ""))
                    SESSIONS.pop(self.token(q), None)
                    CB.PRES.pop(self.token(q), None)
                    return self.out(200, {})
                return self.out(403, {"error": "Недоступно гостю"})
            if u.path.startswith("/api/auth/"):
                try:
                    return self.out(200, account_api(u.path[5:], self.read_body(method), self.token(q)))
                except (KeyError, ValueError) as e:
                    return self.out(400, {"error": str(e).strip("'")})
            if u.path == "/api/tool" and not sess.get("guest"):   # совместимость с 1.x: синхронный вызов
                body = self.read_body(method)
                try:
                    return self.out(200, {"ok": True, "data": TL.run_tool(str(body.get("name")), body)})
                except Exception as e:
                    return self.out(200, {"ok": False, "error": f"{type(e).__name__}: {str(e)[:200]}"})
            if u.path.startswith("/api/"):
                body = self.read_body(method)
                p, tok, cid = u.path[5:], self.token(q), None
                if sess.get("guest"):
                    try:
                        cid = CB.check(S, p, q, body, sess, JOBS)
                    except CB.Denied as e:
                        return self.out(403, {"error": str(e)})
                    except (TypeError, ValueError):
                        return self.out(403, {"error": "Недоступно гостю"})
                TOKEN_CTX[threading.get_ident()] = tok
                try:
                    res = api(p, q, body)
                except (KeyError, ValueError) as e:
                    return self.out(400, {"error": str(e).strip("'")})
                if sess.get("guest"):
                    res = CB.guest_filter(p, res, sess)
                if body:
                    try:
                        CB.record(tok, sess.get("user") or current_user(), cid or CB.case_hint(S, p, q, body), p, bool(sess.get("guest")))
                    except Exception:
                        pass
                return self.out(200, res)
            if sess.get("guest") and (u.path.startswith("/download/") or u.path == "/report"):
                kind = u.path[10:] if u.path.startswith("/download/") else "report"
                ref = (q.get("case") or q.get("id") or ["0"])[0]
                if kind == "package" or (sess.get("role") == "blind" and kind not in ("caseimg", "blob")) or \
                        (kind not in ("caseimg", "blob") and str(ref) != str(sess["case"])):
                    return self.out(403, {"error": "Недоступно гостю"})
            if sess.get("guest") and u.path.startswith("/snapshot/"):
                if CB.case_of_file(S, os.path.basename(urllib.parse.unquote(u.path[10:]))) != sess["case"]:
                    return self.out(403, {"error": "Недоступно гостю"})
            if u.path.startswith("/download/"):
                RP.TR = report_translator((q.get("lang") or [""])[0])
                try:
                    data, ctype, fname = download(u.path[10:], (q.get("case") or q.get("id") or ["0"])[0])
                finally:
                    RP.TR = None
                disp = "attachment" if not ctype.startswith("text/html") else "inline"
                return self.out(200, data, ctype, [(
                    "Content-Disposition",
                    f"{disp}; filename=\"{fname.encode('ascii', 'replace').decode()}\"; "
                    f"filename*=UTF-8''{urllib.parse.quote(fname)}")])
            if u.path == "/report":
                data, ctype, _ = download("report", q["case"][0])
                return self.out(200, data, ctype)
            if u.path.startswith("/snapshot/"):
                name = os.path.basename(urllib.parse.unquote(u.path[10:]))
                with open(os.path.join(S.snap_dir, name), "rb") as f:
                    data = f.read()
                if name.endswith((".png", ".pdf")):
                    return self.out(200, data, "image/png" if name.endswith(".png") else "application/pdf")
                ctype = "text/plain; charset=utf-8" if name.endswith(".json") else "text/html"
                return self.out(200, data, ctype, [(
                    "Content-Security-Policy",
                    "sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:")])
            if u.path == "/static/world.json":
                with open(TL.res_path(os.path.join("assets", "world-110m.json")), "rb") as f:
                    return self.out(200, f.read(), "application/json")
            self.out(404, {"error": "not found"})
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            # нет интернета / сервис недоступен — коротко, без простыни в журнале
            reason = getattr(e, "reason", e)
            print(f"[{time.strftime('%H:%M:%S')}] сеть: {u.path} — {type(e).__name__}: {str(reason)[:120]}", flush=True)
            try:
                self.out(502, {"error": TL.redact(f"Нет связи с внешним сервисом: {str(reason)[:160]}")})
            except OSError:
                pass
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            pass        # клиент (вкладка, телефон) закрыл соединение
        except Exception as e:
            traceback.print_exc()
            try:
                self.out(500, {"error": TL.redact(f"{type(e).__name__}: {e}")})
            except OSError:
                pass

    def do_GET(self):
        self.handle_any("GET")

    def do_POST(self):
        self.handle_any("POST")


class CollabHandler(Handler):
    """Гости по приглашению: локальная сеть, Tailscale/VPN или туннель Cloudflare. Только приглашённый кейс."""
    guest = True

    def host_ok(self):
        if not COLLAB["srv"] or not CB.client_allowed(self.client_address[0], CB.tunnel_on()):
            return False
        h = self.headers.get("Host", "")
        if CB.tunnel_on() and h == CB.TUN["host"]:
            return True
        if self.client_address[0].startswith("127.") or self.client_address[0] == "::1":
            return False                                  # с этого компьютера — только через туннель
        return h in {f"{x['ip']}:{COLLAB['port']}" for x in CB.local_addresses()}   # защита от DNS rebinding

    def page_token_ok(self, q):
        return self.host_ok() and (bool(CB.invite_by_token(self.token(q))) or self.authorized(q))

    def handle_any(self, method):
        u = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(u.query)
        if not self.host_ok():
            return self.out(403, "forbidden", "text/plain")
        if u.path == "/" and not CB.invite_by_token((q.get("inv") or [""])[0]):
            return self.out(403, COLLAB_DENIED, "text/html; charset=utf-8")
        return super().handle_any(method)


COLLAB_DENIED = """<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Provenio</title><body style="margin:0;background:#0a0a0a;color:#f2f2f2;font:15px "Segoe UI",system-ui;display:grid;place-items:center;min-height:100vh;text-align:center;padding:24px">
<div><h2>Приглашение недействительно</h2><p style="color:#a3a3a3">Ссылка устарела или её отозвали.<br>Попросите у владельца кейса новое приглашение.</p></div></body>"""

# ----------------------------------------------------------------- запуск
def _message_box(text, title="Provenio", flags=0x40):
    if os.name == "nt":
        import ctypes
        ctypes.windll.user32.MessageBoxW(None, text, title, flags)
    else:
        print(text)


def _single_instance():
    """Один экземпляр на пользователя: второй запуск сообщает об уже открытом окне."""
    if os.name != "nt":
        return True
    import ctypes
    kernel32 = ctypes.windll.kernel32
    kernel32.CreateMutexW.restype = ctypes.c_void_p
    # один экземпляр на папку данных: портативная копия или другой PROVENIO_DATA не мешают друг другу
    import hashlib
    tag = hashlib.md5(os.path.abspath(P.DATA_DIR).lower().encode("utf-8")).hexdigest()[:10]
    handle = kernel32.CreateMutexW(None, False, "Local\\ProvenioOSINT_" + tag)
    globals()["_MUTEX"] = handle   # держим дескриптор до выхода
    return kernel32.GetLastError() != 183   # ERROR_ALREADY_EXISTS


def _setup_logging():
    """В exe без консоли пишем вывод и ошибки в файл журнала в каталоге данных."""
    if not P.FROZEN:
        return
    os.makedirs(P.DATA_DIR, exist_ok=True)
    log = open(os.path.join(P.DATA_DIR, "provenio.log"), "a", encoding="utf-8", buffering=1)
    log.write(f"\n=== Provenio {P.APP_VERSION} {time.strftime('%Y-%m-%d %H:%M:%S')} ===\n")
    if P.BUILD_VERSION:
        log.write(f"exe {P.BUILD_VERSION}; лёгкое обновление: {P.OVERLAY or 'нет'}"
                  f"{' (' + os.environ.get('PROVENIO_OVERLAY_NOTE', '') + ')' if os.environ.get('PROVENIO_OVERLAY_NOTE') else ''}\n")
    sys.stdout = sys.stderr = log
    import faulthandler
    faulthandler.enable(file=log, all_threads=True)       # падения интерпретатора — со стеком всех потоков

    def thread_hook(a):
        log.write(f"[{time.strftime('%H:%M:%S')}] ошибка в потоке {a.thread.name if a.thread else '?'}:\n")
        traceback.print_exception(a.exc_type, a.exc_value, a.exc_traceback, file=log)
    threading.excepthook = thread_hook


WINDOW_TITLE = f"Provenio {P.APP_VERSION} — OSINT с доказательной базой"


def _hang_watchdog():
    """Windows: если окно не отвечает дольше 6 с — пишем в журнал, чем заняты все потоки Python."""
    if os.name != "nt" or not P.FROZEN:
        return
    import ctypes
    import faulthandler
    user32 = ctypes.windll.user32
    since, reported = None, 0.0
    while True:
        time.sleep(2)
        try:
            hwnd = user32.FindWindowW(None, WINDOW_TITLE)
            if not hwnd or not user32.IsHungAppWindow(hwnd):
                since = None
                continue
            since = since or time.time()
            if time.time() - since > 6 and time.time() - reported > 120:
                reported = time.time()
                print(f"[{time.strftime('%H:%M:%S')}] ОКНО НЕ ОТВЕЧАЕТ {int(time.time() - since)} с — стеки потоков:", flush=True)
                faulthandler.dump_traceback(file=sys.stderr, all_threads=True)
        except Exception:
            pass


def main():
    _setup_logging()
    if not _single_instance():
        _message_box("Provenio уже запущен — переключитесь на открытое окно.")
        return
    srv = CB.ExclusiveServer(("127.0.0.1", 0), Handler)
    url = f"http://127.0.0.1:{srv.server_address[1]}/"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    threading.Thread(target=monitor_loop, daemon=True).start()
    try:
        import webview
        webview.settings["ALLOW_DOWNLOADS"] = True
        webview.settings["OPEN_EXTERNAL_LINKS_IN_BROWSER"] = True
        threading.Thread(target=_hang_watchdog, daemon=True, name="hang-watchdog").start()
        webview.create_window(WINDOW_TITLE, url,
                              width=1400, height=900, min_size=(1100, 680), background_color="#0a0a0a",
                              text_select=True)
        storage = os.path.join(P.DATA_DIR, "webview")
        try:
            webview.start(gui="edgechromium", private_mode=False, storage_path=storage)
        except TypeError:
            webview.start(private_mode=False, storage_path=storage)
    except Exception as e:   # нет pywebview или WebView2 — работаем в браузере
        traceback.print_exc()
        webbrowser.open(url)
        if P.FROZEN:
            _message_box(f"Provenio открыт в браузере:\n{url}\n\nНе закрывайте это окно, пока работаете.\n"
                         f"Нажмите OK, чтобы завершить работу.\n\n(Отдельное окно недоступно: {type(e).__name__})")
        else:
            print(f"Provenio запущен: {url}\n(Для отдельного окна: pip install pywebview)\nCtrl+C — выход")
            try:
                threading.Event().wait()
            except KeyboardInterrupt:
                pass
    try:
        close_and_lock()
    except Exception:
        traceback.print_exc()
    srv.shutdown()


LIGHT_VARS = "--bg:#f6f6f5; --panel:#efefed; --surface:#ffffff; --raised:#e9e9e7; --sel:#e0e0dd; --line:#dcdcd9; --line2:#c6c6c2; --tx:#151515; --mu:#4f4f4f; --mu2:#6b6b6b; --ac:#151515; --ac-tx:#ffffff; --ac-soft:rgba(0,0,0,.06); --ok:#1d7a37; --warn:#8a5d00; --bad:#c62828; --ac2:#262626; --ac3:#151515; --mag:#333; --blu:#333; --hl:#9a9a96; --chk:#8a8a86; --ac-h:#000; --glass:rgba(250,250,249,.95); --selc:rgba(0,0,0,.14); --flash:rgba(0,0,0,.08); --scr:#c9c9c5; --scr-h:#a9a9a5; --scrim:rgba(20,20,20,.38); --sh:rgba(0,0,0,.16); --g-edge:rgba(0,0,0,.16); --g-edge-d:rgba(0,0,0,.05); --g-edge-h:rgba(0,0,0,.72); --g-lab:#4f4f4f; --g-lab-h:#000; --g-ring:#000; color-scheme:light;"

PAGE = r"""<!doctype html><html lang="__LANG__" data-theme="__THEME__" data-contrast="__CONTRAST__" data-cvd="__CVD__" style="--z:__ZOOM__"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><title>Provenio</title><!--PWA-->
<style>
/* ================= Provenio 3 · монохром =================
   Один нейтральный материал, белый — единственный акцент. Цвет только для статуса (ок / внимание / ошибка)
   и для типов сущностей на графе. Без градиентов, свечения, стекла и бесконечных анимаций. */
:root{
 --bg:#0a0a0a; --panel:#0d0d0d; --surface:#121212; --raised:#1a1a1a; --sel:#202020;
 --line:#242424; --line2:#363636; --tx:#f2f2f2; --mu:#a3a3a3; --mu2:#7e7e7e;
 --ac:#f2f2f2; --ac-tx:#0a0a0a; --ac-soft:rgba(255,255,255,.08);
 --ok:#7bd88f; --warn:#e6c15a; --bad:#ff6b6b;
 /* старые имена переменных, на которые ссылается разметка из JS */
 --ac2:#e6e6e6; --ac3:#f2f2f2; --mag:#d4d4d4; --blu:#d4d4d4; --card:var(--surface); --card2:var(--raised);
 --bd:var(--line); --bd2:var(--line2); --edge:var(--line); --violet:var(--raised); --bg2:var(--panel);
 --font:"Segoe UI Variable Text","Segoe UI",system-ui,-apple-system,sans-serif;
 --mono:"Cascadia Mono","Cascadia Code",Consolas,"SF Mono",monospace;
 --r:6px; --r2:8px; --ease:cubic-bezier(.2,.8,.2,1); --out:cubic-bezier(.4,0,1,1);
 --vh:calc(1vh / var(--z,1));
 /* оттенки, которые различаются между тёмной и светлой темой */
 --hl:#4a4a4a; --chk:#5a5a5a; --ac-h:#fff; --glass:var(--glass); --selc:rgba(255,255,255,.22); --flash:rgba(255,255,255,.14);
 --scr:#2c2c2c; --scr-h:#3a3a3a; --scrim:rgba(0,0,0,.72); --sh:rgba(0,0,0,.6);
 --g-edge:rgba(255,255,255,.12); --g-edge-d:rgba(255,255,255,.05); --g-edge-h:rgba(255,255,255,.75); --g-lab:#bdbdbd; --g-lab-h:#fff; --g-ring:#fff;
 color-scheme:dark;
}
/*LIGHT*/
*{box-sizing:border-box;margin:0}
html{zoom:var(--z,1)}
:root[data-contrast=high]{--mu:#d4d4d4;--mu2:#bdbdbd;--line:#5c5c5c;--line2:#8a8a8a;--hl:#b0b0b0}
:root[data-contrast=high][data-theme=light]{--mu:#262626;--mu2:#333;--line:#8c8c8c;--line2:#555;--hl:#333}
@media (prefers-color-scheme:light){:root[data-contrast=high][data-theme=system]{--mu:#262626;--mu2:#333;--line:#8c8c8c;--line2:#555;--hl:#333}}
:root[data-contrast=high] :focus-visible{outline-width:3px;outline-offset:3px}
@media (prefers-reduced-motion:reduce){*,*::before,*::after{animation-duration:.01ms!important;animation-iteration-count:1!important;transition-duration:.01ms!important;scroll-behavior:auto!important}}
[hidden]{display:none!important}
html,body{height:100%}
html{-webkit-font-smoothing:antialiased;-moz-osx-font-smoothing:grayscale}
body{font:13px/1.5 var(--font);background:var(--bg);color:var(--tx);height:calc(100*var(--vh));overflow:hidden;
 display:grid;grid-template-columns:240px 1fr}
::selection{background:var(--selc)}
a{color:inherit}
:focus-visible{outline:2px solid var(--ac);outline-offset:2px}
svg.i{width:16px;height:16px;flex:0 0 16px;fill:none;stroke:currentColor;stroke-width:1.7;stroke-linecap:round;stroke-linejoin:round}
.num,.stat b,.m b,table.t,.kv,.ctstats b,.big,.rip{font-variant-numeric:tabular-nums}

@keyframes fade{from{opacity:0}}
@keyframes rise{from{opacity:0;transform:translateY(6px)}}
@keyframes pop{from{opacity:0;transform:translateY(-4px) scale(.98)}}
@keyframes spin{to{transform:rotate(360deg)}}
@keyframes indet{from{transform:translateX(-100%)}to{transform:translateX(300%)}}
@keyframes blink{50%{opacity:.35}}

/* ---------- поля ввода ---------- */
input,textarea,select{background:var(--surface);border:1px solid var(--line2);color:var(--tx);border-radius:var(--r);
 padding:8px 11px;font:inherit;outline:none;min-width:0;width:100%;transition:border-color .15s,background-color .15s}
input::placeholder,textarea::placeholder{color:var(--mu2)}
input:hover,textarea:hover,select:hover{border-color:var(--hl)}
input:focus,textarea:focus,select:focus{border-color:var(--ac);background:var(--bg)}
select option{background:var(--surface)}
textarea{resize:vertical}
input[type=checkbox]{appearance:none;-webkit-appearance:none;width:15px!important;min-width:15px;height:15px;padding:0;flex:0 0 15px;
 border-radius:3px;border:1.5px solid var(--chk);background:transparent;cursor:pointer;position:relative;vertical-align:middle;
 transition:background-color .15s,border-color .15s}
input[type=checkbox]:checked{background:var(--ac);border-color:var(--ac)}
input[type=checkbox]:checked::after{content:"";position:absolute;left:3.5px;top:1px;width:4px;height:7.5px;border:solid var(--ac-tx);
 border-width:0 2px 2px 0;transform:rotate(45deg);animation:fade .12s}
input[type=checkbox]:focus{background-color:transparent}input[type=checkbox]:checked:focus{background:var(--ac)}
input[type=range]{padding:0;border:0;background:none;accent-color:var(--ac)}
input[type=date]{color-scheme:dark}
.hint{font-size:12px;color:var(--mu);line-height:1.5}

/* ---------- кнопки ---------- */
.btn,.tbtn{position:relative;display:inline-flex;align-items:center;justify-content:center;gap:7px;height:32px;padding:0 14px;
 border-radius:var(--r);border:1px solid var(--ac);background:var(--ac);color:var(--ac-tx);font:600 13px var(--font);cursor:pointer;
 white-space:nowrap;transition:background-color .15s,border-color .15s,transform .1s,opacity .15s}
.btn:hover,.tbtn:hover{background:var(--ac-h)}
.btn:active,.tbtn:active,.ghost:active,.b:active{transform:scale(.97)}
.btn[disabled]{opacity:.4;pointer-events:none}
.btn.loading,.tbtn.loading{pointer-events:none;color:transparent}
.btn.loading::before,.tbtn.loading::before,.ghost.loading::before{content:"";position:absolute;inset:0;margin:auto;width:14px;height:14px;
 border-radius:50%;border:2px solid currentColor;border-color:var(--ac-tx);border-top-color:transparent;animation:spin .7s linear infinite}
.ghost.loading{pointer-events:none;color:transparent;position:relative}.ghost.loading::before{border-color:var(--tx);border-top-color:transparent}
.ghost,.b{display:inline-flex;align-items:center;gap:7px;height:32px;padding:0 12px;border-radius:var(--r);border:1px solid var(--line2);
 background:var(--surface);color:var(--tx);font:550 13px var(--font);cursor:pointer;white-space:nowrap;text-decoration:none;
 transition:background-color .15s,border-color .15s,color .15s,transform .1s}
.ghost:hover,.b:hover{background:var(--raised);border-color:var(--hl)}
.ghost.on{border-color:var(--ok);color:var(--ok)}
.ghost.del:hover{color:var(--bad);border-color:rgba(255,107,107,.5)}
.btn.danger,.ghost.danger{background:transparent;border-color:rgba(255,107,107,.6);color:var(--bad)}
.btn.danger:hover,.ghost.danger:hover{background:rgba(255,107,107,.1)}
.b.p{background:var(--ac);border-color:var(--ac);color:var(--ac-tx)}.b.p:hover{background:var(--ac-h)}
.b.q{background:transparent;border-color:transparent;color:var(--mu)}.b.q:hover{color:var(--tx);background:var(--raised)}
.ghost svg.i,.b svg.i,.btn svg.i{width:15px;height:15px;flex-basis:15px}
.iconb{width:32px;padding:0;justify-content:center}
.ghost.x2{width:30px;height:30px;padding:0;justify-content:center;flex:0 0 30px;color:var(--mu)}
.ghost.x2::before{content:"";width:11px;height:11px;background:linear-gradient(45deg,transparent 44%,currentColor 44%,currentColor 56%,transparent 56%),
 linear-gradient(-45deg,transparent 44%,currentColor 44%,currentColor 56%,transparent 56%)}
.ghost.x2:hover{color:var(--bad)}

/* ---------- боковая панель ---------- */
aside{background:var(--panel);border-right:1px solid var(--line);display:flex;flex-direction:column;gap:12px;padding:14px 10px 0;min-height:0;position:relative}
.logo{display:flex;gap:9px;align-items:center;font-weight:700;font-size:15px;letter-spacing:.2px;padding:2px 8px}
.logo b{width:22px;height:22px;border-radius:5px;background:var(--ac);color:var(--ac-tx);display:grid;place-items:center;font:700 12px var(--mono)}
.casebox{position:relative}
.casesw{display:flex;align-items:center;gap:10px;width:100%;padding:8px 10px;border:1px solid var(--line2);border-radius:var(--r2);
 background:var(--surface);color:var(--tx);text-align:left;cursor:pointer;font:inherit;transition:background-color .15s,border-color .15s}
.casesw:hover{background:var(--raised)}
.casesw .t{flex:1;min-width:0}.casesw b{display:block;font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.casesw small{color:var(--mu);font-size:11.5px}
.casepop{position:absolute;left:0;right:0;top:calc(100% + 6px);z-index:40;background:var(--surface);border:1px solid var(--line2);
 border-radius:var(--r2);padding:6px;box-shadow:0 16px 40px var(--sh);transform-origin:top;animation:pop .14s var(--ease)}
.cases{display:flex;flex-direction:column;gap:1px;max-height:calc(46*var(--vh));overflow:auto}
.case{display:flex;align-items:center;gap:8px;padding:7px 9px;border-radius:5px;cursor:pointer;color:var(--mu);font-weight:500;
 white-space:nowrap;overflow:hidden;text-overflow:ellipsis;transition:background-color .12s,color .12s}
.case:hover{background:var(--raised);color:var(--tx)}
.case.on{color:var(--tx);background:var(--sel)}
.case.on::after{content:"";margin-left:auto;width:6px;height:6px;border-radius:50%;background:var(--ac);flex:0 0 6px}
.newc{display:flex;gap:6px;border-top:1px solid var(--line);margin:6px -6px -6px;padding:8px}
.newc input{height:32px;padding:0 10px}.newc .btn{width:32px;padding:0;flex:0 0 32px}
.navwrap{position:relative;display:flex;flex-direction:column;gap:12px;overflow:auto;min-height:0;margin:0 -10px;padding:0 10px}
.navg{display:flex;flex-direction:column;gap:1px}
.cap{font-size:11px;font-weight:600;color:var(--mu2);padding:0 10px 5px;letter-spacing:.3px}
.tab{display:flex;align-items:center;gap:10px;height:32px;padding:0 10px;border-radius:var(--r);color:var(--mu);font:500 13px var(--font);
 background:none;border:0;cursor:pointer;text-align:left;width:100%;position:relative;z-index:1;transition:color .15s,background-color .15s}
.tab:hover{color:var(--tx);background:var(--raised)}
.tab.on{color:var(--tx)}.tab.on svg{color:var(--tx)}
.tab .c{margin-left:auto;font-size:11.5px;color:var(--mu2);font-variant-numeric:tabular-nums}
#ink{position:absolute;left:10px;right:10px;top:0;height:32px;border-radius:var(--r);background:var(--sel);z-index:0;pointer-events:none;
 transition:transform .28s var(--ease),opacity .2s}
#ink::before{content:"";position:absolute;left:0;top:8px;bottom:8px;width:2px;border-radius:2px;background:var(--ac)}
.side-foot{display:flex;flex-direction:column;gap:1px;margin-top:auto}
.side-foot .ghost{border:0;background:none;height:32px;padding:0 10px;color:var(--mu);font-weight:500;justify-content:flex-start;gap:10px}
.side-foot .ghost:hover{color:var(--tx);background:var(--raised)}
.side-foot .upd{color:var(--ok)}
.user{display:flex;gap:10px;align-items:center;margin:0 -10px;padding:10px 12px 10px 20px;border-top:1px solid var(--line)}
.user .av{width:26px;height:26px;border-radius:50%;display:grid;place-items:center;background:var(--raised);border:1px solid var(--line2);
 font-weight:600;font-size:11.5px;text-transform:uppercase;flex:0 0 26px}
.user b{display:block;font-weight:600;line-height:1.25;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.user small{color:var(--mu);font-size:11.5px;line-height:1.2}
.user .ghost{border:0;background:none;width:30px;padding:0;justify-content:center;color:var(--mu)}.user .ghost:hover{color:var(--tx);background:var(--raised)}
.sidelinks{display:flex;gap:12px;flex-wrap:wrap;align-items:center;padding:0 10px 8px;margin-top:-10px;font-size:11.5px;color:var(--mu2)}
.sidelinks button{background:none;border:0;color:var(--mu);font:inherit;cursor:pointer;padding:4px 0;min-height:24px}.sidelinks button:hover{color:var(--tx)}
.ver{margin-left:auto}

/* ---------- основная область ---------- */
main{display:flex;flex-direction:column;min-width:0;height:calc(100*var(--vh))}
header{height:52px;flex:0 0 52px;display:flex;align-items:center;gap:8px;padding:0 20px;border-bottom:1px solid var(--line)}
header .grow{flex:1}
.crumb{color:var(--mu);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;min-width:0}.crumb b{color:var(--tx);font-weight:600}
.pill{display:inline-flex;align-items:center;gap:7px;font-size:12px;color:var(--mu);white-space:nowrap;margin-right:4px}
.pill::before{content:"";width:7px;height:7px;border-radius:50%;background:var(--mu2)}
.pill.ok::before{background:var(--ok)}.pill.bad::before{background:var(--bad)}
.pill.ok b{color:var(--ok);font-weight:600}.pill.bad b{color:var(--bad);font-weight:600}
.casehead{display:flex;flex-direction:column;gap:12px;padding:16px 20px 0}
.capture{display:flex;gap:8px}
.field{flex:1;display:flex;align-items:center;gap:9px;height:36px;padding:0 0 0 12px;border:1px solid var(--line2);border-radius:var(--r);
 background:var(--surface);color:var(--mu);transition:border-color .15s,background-color .15s}
.field:focus-within{border-color:var(--ac);background:var(--bg)}
.field input{border:0;background:none;height:100%;padding:0 12px 0 0}.field input:focus{background:none}
.capture .btn{height:36px;padding:0 18px}
.stats{display:grid;grid-template-columns:repeat(4,1fr);border:1px solid var(--line);border-radius:var(--r2);background:var(--surface)}
.stat{padding:10px 14px;border-left:1px solid var(--line);min-width:0}.stat:first-child{border-left:0}
.stat .lbl{color:var(--mu);font-size:12px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;display:block}
.stat b{display:block;font-size:20px;font-weight:650;line-height:1.3}
.panels{flex:1;overflow:auto;padding:14px 20px 20px;min-height:0}
.panel{display:none}.panel.on{display:block;animation:rise .22s var(--ease)}
body.notcase .casehead{display:none}

.card{background:var(--surface);border:1px solid var(--line);border-radius:var(--r2);padding:16px;position:relative}
.row{display:flex;gap:10px;align-items:center;flex-wrap:wrap}.grow{flex:1;min-width:0}
.empty{text-align:center;color:var(--mu);padding:64px 20px;animation:fade .3s}
.empty b{display:block;font-size:15px;color:var(--tx);font-weight:600;margin-bottom:6px}
.empty .btn{margin-top:14px}
.pmsg{font-size:12px;color:var(--mu);margin-top:2px;min-height:16px}
.mu{color:var(--mu)}

/* ---------- источники: таблица + карточка доказательства ---------- */
#p-src.on{display:grid;grid-template-columns:minmax(0,1fr) 380px;border:1px solid var(--line);border-radius:var(--r2);background:var(--surface);
 overflow:hidden;min-height:100%}
#p-src.on.only{display:block}
.slist{min-width:0;display:flex;flex-direction:column}
.sbar{display:flex;align-items:center;gap:8px;padding:10px 12px;border-bottom:1px solid var(--line);flex-wrap:wrap}
.segs{display:inline-flex;border:1px solid var(--line2);border-radius:var(--r);overflow:hidden;flex-shrink:0}
.segs button{height:28px;padding:0 11px;color:var(--mu);font:550 12.5px var(--font);background:none;border:0;border-left:1px solid var(--line2);cursor:pointer;
 transition:background-color .15s,color .15s}
.segs button:first-child{border-left:0}.segs button:hover{color:var(--tx)}.segs button.on{background:var(--sel);color:var(--tx)}
.segs button span{color:var(--mu2);margin-left:5px;font-variant-numeric:tabular-nums}
.sbar .field{height:30px;flex:0 1 260px;background:var(--bg)}
table.srcs{width:100%;border-collapse:collapse;table-layout:fixed}
.srcs th{font-size:11.5px;font-weight:600;color:var(--mu2);text-align:left;padding:8px 12px;border-bottom:1px solid var(--line);white-space:nowrap}
.srcs td{padding:9px 12px;border-bottom:1px solid var(--line);vertical-align:middle;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.srcs tbody tr{cursor:pointer;transition:background-color .12s}
.srcs tbody tr:hover td{background:var(--raised)}
.srcs tr.on td{background:var(--sel)}.srcs tr.on td:first-child{box-shadow:inset 2px 0 0 var(--ac)}
@keyframes flash{from{background:var(--flash)}}
.srcs tr.new td{animation:flash 1.4s var(--ease)}
.srcs.enter tbody tr{animation:rise .32s var(--ease) both;animation-delay:calc(var(--i)*22ms)}
.srcs .ti{font-weight:550;overflow:hidden;text-overflow:ellipsis}
.srcs .u{color:var(--mu);font-size:12px;overflow:hidden;text-overflow:ellipsis}
.srcs .sh{font:12px var(--mono);color:var(--mu)}
.kind{font-size:11px;color:var(--mu);border:1px solid var(--line2);border-radius:4px;padding:0 5px;margin-left:6px;font-weight:500;vertical-align:1px}
.st{display:inline-flex;align-items:center;gap:6px;font-size:12px;color:var(--mu)}
.st i{width:6px;height:6px;border-radius:50%;background:var(--ok);flex:0 0 6px}
.st.w i{background:var(--warn)}.st.x i{background:var(--bad)}.st.x{color:var(--bad)}
.rel{display:inline-flex;gap:2px}.rel i{width:5px;height:12px;border-radius:1px;background:var(--line2)}.rel i.f{background:var(--mu)}
tr.on .rel i.f{background:var(--tx)}
.det{border-left:1px solid var(--line);display:flex;flex-direction:column;min-width:0;background:var(--surface)}
.det>*{animation:fade .2s}
.dh{padding:14px 16px 12px;border-bottom:1px solid var(--line)}
.dh b{display:block;font-size:14px;font-weight:600;line-height:1.35;text-wrap:balance;word-break:break-word}
.dh a,.dh .u2{color:var(--mu);font-size:12px;text-decoration:none;word-break:break-all;display:block;margin-top:2px}
.dh a:hover{color:var(--tx);text-decoration:underline}
.shot{display:block;margin:14px 16px 0;border-radius:var(--r);overflow:hidden;outline:1px solid var(--line2);background:#fff;max-height:200px}
.shot img{display:block;width:100%;height:200px;object-fit:cover;object-position:top}
.dsec{padding:12px 16px 0}
.kv2{display:grid;grid-template-columns:104px 1fr;row-gap:7px;column-gap:10px;font-size:12.5px}
.kv2 dt{color:var(--mu)}.kv2 dd{min-width:0;word-break:break-word;margin:0}
.kv2 dd.mono{font:11.5px/1.45 var(--mono);word-break:break-all}
.sha{cursor:pointer;transition:color .15s}.sha:hover{color:var(--mu)}
.ok{color:var(--ok)}.wn{color:var(--warn)}.bd{color:var(--bad)}
.tagx{display:inline-flex;align-items:center;gap:6px;height:24px;padding:0 8px;border:1px solid var(--line2);border-radius:4px;font-size:12px;
 margin:0 4px 5px 0;background:var(--bg);max-width:100%;overflow:hidden;white-space:nowrap;text-overflow:ellipsis}
.tagx em{font-style:normal;color:var(--mu2);font-size:11px}
.dact{margin-top:auto;padding:12px 16px;border-top:1px solid var(--line);display:flex;gap:6px;flex-wrap:wrap}
.dact .ghost{height:30px;padding:0 10px;font-size:12.5px}
.seg{display:inline-flex;gap:3px}.seg button{width:26px;height:26px;border-radius:5px;border:1px solid var(--line2);background:var(--surface);color:var(--mu);
 cursor:pointer;font:600 12px var(--font);transition:background-color .12s,color .12s,border-color .12s}
.seg button:hover{color:var(--tx);border-color:var(--hl)}.seg button.on{background:var(--ac);border-color:var(--ac);color:var(--ac-tx)}
.note{width:100%;margin-top:8px;height:32px}
.badge{display:inline-block;padding:1px 7px;border-radius:4px;font-size:11px;font-weight:600;border:1px solid var(--line2);color:var(--mu)}
.badge.mon{color:var(--ok);border-color:rgba(123,216,143,.4)}

/* ---------- сущности ---------- */
.chips,.toolcats,.lvls{display:flex;gap:6px;margin-bottom:14px;flex-wrap:wrap;align-items:center}
.fc{display:inline-flex;align-items:center;gap:6px;height:28px;padding:0 11px;border-radius:var(--r);border:1px solid var(--line2);background:var(--surface);color:var(--mu);
 cursor:pointer;font-size:12.5px;font-weight:550;transition:background-color .15s,color .15s,border-color .15s;white-space:nowrap}
.fc:hover{color:var(--tx);border-color:var(--hl)}
.fc.on{background:var(--ac);border-color:var(--ac);color:var(--ac-tx)}
#chips #eq{margin-left:auto;max-width:240px;height:30px}
#ents{border:1px solid var(--line);border-radius:var(--r2);background:var(--surface);overflow:hidden}
#ents:empty{display:none}
.ent{display:grid;grid-template-columns:10px 76px minmax(120px,1fr) 160px 46px 64px;gap:12px;align-items:center;padding:9px 14px;
 border-bottom:1px solid var(--line);cursor:pointer;transition:background-color .12s}
.ent:last-child{border-bottom:0}.ent:hover{background:var(--raised)}
.ent .ev{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-weight:500}
.ent b{font-weight:600}
.dot{width:8px;height:8px;border-radius:50%}
.bar{height:4px;background:var(--line);border-radius:4px;overflow:hidden}
.bar i{display:block;height:100%;width:0;border-radius:4px;transition:width .7s var(--ease)}

/* ---------- граф и глобус ---------- */
#p-graph,#p-globe{height:calc(calc(100*var(--vh)) - 230px);min-height:400px;border-radius:var(--r2);overflow:hidden;border:1px solid var(--line);
 background:var(--panel);padding:0;position:relative}
body.notcase #p-globe{height:calc(calc(100*var(--vh)) - 88px)}
#p-globe{background:#0a0a0a}
#cv,#gcv{width:100%;height:100%;display:block;cursor:grab;touch-action:none}
.legend{position:absolute;left:12px;bottom:10px;background:var(--glass);border:1px solid var(--line);border-radius:var(--r);padding:5px 10px;display:flex;gap:14px;font-size:11.5px;color:var(--mu);pointer-events:none;flex-wrap:wrap;align-items:center}
.legend span{display:inline-flex;align-items:center;gap:6px}
.gbar{position:absolute;left:12px;top:12px;right:12px;display:flex;gap:6px;align-items:center;flex-wrap:wrap;pointer-events:none;z-index:2}
.gbar>*{pointer-events:auto}
.gbar .gs{flex:0 0 230px;height:30px;background:var(--glass)}
.gbar .gf{display:flex;gap:4px;flex-wrap:wrap}
.gbar .fc,.gbar .fc.on{height:28px;padding:0 9px;font-size:12px;background:var(--glass);color:var(--tx);border-color:var(--line2)}
.gbar .fc i{width:7px;height:7px;border-radius:50%;display:inline-block}
.gbar .fc:not(.on){color:var(--mu2);text-decoration:line-through}.gbar .fc:not(.on) i{opacity:.35}
.gbar .fc[data-g2]:not(.on){text-decoration:none;color:var(--mu)}.gbar .fc[data-g2].on{background:var(--ac);color:var(--ac-tx);border-color:var(--ac)}
.gbar .gcnt{font-size:12px;color:var(--mu);background:var(--glass);border:1px solid var(--line);border-radius:var(--r);padding:5px 9px}
.gbar .ghost{height:28px;padding:0 10px;font-size:12px;background:var(--glass)}
.gside{position:absolute;right:12px;top:56px;bottom:50px;width:300px;overflow:auto;padding:14px;display:flex;flex-direction:column;gap:8px;
 background:var(--glass);z-index:2;animation:pop .16s var(--ease)}
.gsh{display:flex;align-items:center;justify-content:space-between}
.gst{font-size:14px;font-weight:600;word-break:break-word;line-height:1.35}
.gside .u2{color:var(--mu);font-size:12px;word-break:break-all}
.gmeta{font-size:12px;color:var(--mu)}
.gacts{display:flex;gap:6px;flex-wrap:wrap}.gacts .btn,.gacts .ghost{height:30px;padding:0 10px;font-size:12.5px}
.gitem{display:flex;gap:8px;align-items:center;width:100%;text-align:left;background:none;border:0;color:var(--tx);font:13px var(--font);
 padding:5px 6px;border-radius:5px;cursor:pointer;min-height:28px}
.gitem:hover{background:var(--raised)}.gitem i{width:7px;height:7px;border-radius:50%;flex:0 0 7px}
.gitem span{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.igrp{border:1px solid var(--line);border-radius:var(--r2);padding:10px 12px;margin:10px 0;background:var(--bg)}
.ithumbs{display:flex;gap:10px;flex-wrap:wrap;margin-top:8px}
.ithumbs figure{margin:0;width:140px;font-size:11.5px}.ithumbs img{width:140px;height:100px;object-fit:cover;border-radius:var(--r);outline:1px solid var(--line2);outline-offset:-1px;background:#000}
.ithumbs figcaption{margin-top:4px;word-break:break-word}
.ctr{margin:10px 0}.ctr .ghost{height:28px;padding:0 10px;font-size:12px}
.gtime{display:inline-flex;align-items:center;gap:8px;background:var(--glass);border:1px solid var(--line);border-radius:var(--r);padding:0 10px 0 2px;height:30px}
.gtime input[type=range]{width:160px}.gtime #gtl{font-size:12px;color:var(--mu);white-space:nowrap}.gtime .ghost{border:0;background:none}
.mk{font-size:11px;font-weight:600;border:1px solid var(--line2);border-radius:4px;padding:0 5px;margin-left:6px;vertical-align:1px}
.mk-important{color:var(--warn);border-color:rgba(230,193,90,.5)}.mk-reviewed{color:var(--ok);border-color:rgba(123,216,143,.45)}
.mk-discarded{color:var(--mu2);text-decoration:line-through}
.mkbar{display:flex;gap:6px;flex-wrap:wrap}.mkbar .ghost{height:28px;padding:0 10px;font-size:12px}
.mkbar .ghost.on{background:var(--ac);color:var(--ac-tx);border-color:var(--ac)}
.xbox{border:1px solid var(--line);border-radius:var(--r2);background:var(--surface);padding:10px 12px;margin-bottom:12px}
.lead{display:flex;gap:10px;align-items:center;width:100%;text-align:left;background:none;border:0;color:var(--tx);font:13px var(--font);
 padding:6px 4px;border-radius:5px;cursor:pointer;min-height:30px}
.lead:hover{background:var(--raised)}.lead i{width:7px;height:7px;border-radius:50%;flex:0 0 7px}
.lead b{font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:40%}.lead .mu{font-size:12px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.sug{display:flex;gap:10px;align-items:center;justify-content:space-between;padding:5px 0;border-bottom:1px solid var(--line);font-size:12.5px}
.sug:last-child{border-bottom:0}.sug .ghost{height:28px;padding:0 10px;font-size:12px;flex-shrink:0}
.dx{border:1px solid var(--line);border-radius:var(--r2);padding:10px 12px;margin:0 0 10px}
.chdrop{margin-top:22px;max-width:780px;border:1px solid var(--line);border-radius:var(--r2);padding:10px 12px;background:var(--surface)}
.ccard.k-reasoning{border-left-color:#c9a8f0}
.chbar{display:flex;gap:16px;align-items:flex-start;justify-content:space-between;margin-bottom:16px}
.chbar .hint{max-width:640px;margin-top:3px}
.ctree{display:flex;flex-direction:column;gap:10px}
.cnode{position:relative}
.ckids{margin:10px 0 0 22px;padding-left:20px;border-left:1px solid var(--line2);display:flex;flex-direction:column;gap:10px}
.ckids>.cnode::before{content:"";position:absolute;left:-20px;top:22px;width:18px;border-top:1px solid var(--line2)}
.ccard{background:var(--surface);border:1px solid var(--line);border-left:3px solid var(--line2);border-radius:var(--r2);padding:10px 12px;
 max-width:780px;cursor:pointer;transition:border-color .15s,background-color .15s;animation:rise .25s var(--ease) both}
.ccard:hover{border-color:var(--line2)}.ccard.cur{border-color:var(--chk);background:var(--raised)}
.ccard.k-entity{border-left-color:#8fb8f0}.ccard.k-source{border-left-color:var(--tx)}.ccard.k-tool{border-left-color:#e6c15a}
.ccard.k-note{border-left-color:var(--mu2)}.ccard.k-conclusion{border-left-color:var(--ok)}
.chd{display:flex;justify-content:space-between;gap:10px;font-size:11.5px;color:var(--mu)}
.ckind{font-weight:600}.ctl{display:block;margin-top:3px;font-weight:600;word-break:break-word}
.cnote{font-size:12.5px;color:var(--mu);margin-top:4px;white-space:pre-wrap;word-break:break-word}
.cact{display:flex;gap:6px;margin-top:8px;flex-wrap:wrap}.cact .ghost{height:28px;padding:0 10px;font-size:12px}
.gctl{position:absolute;right:12px;top:12px;display:flex;gap:6px;align-items:center;font-size:12px;color:var(--mu);background:var(--glass);border:1px solid var(--line);border-radius:var(--r);padding:4px 4px 4px 10px}
.gctl .ghost{height:28px;padding:0 10px;font-size:12px}.legend i{width:8px;height:8px;border-radius:50%;display:inline-block}
.legend i.sq{border-radius:2px}
.ghud{position:absolute;left:12px;top:12px;width:250px;padding:12px;display:flex;flex-direction:column;gap:7px;background:var(--glass);
 max-height:calc(100% - 24px);overflow:auto;border:1px solid var(--line2);border-radius:var(--r2)}
.gtitle{font-weight:600;display:flex;justify-content:space-between;align-items:center}
.gtitle span{font:500 11.5px var(--mono);color:var(--mu)}
.gl{display:flex;gap:9px;align-items:center;font-size:12.5px;color:var(--mu);cursor:pointer;padding:2px 0}
.gl:hover{color:var(--tx)}.gl b{margin-left:auto;color:var(--tx);font:500 11.5px var(--mono)}
.ghud select,.ghud input[type=text],#gq{padding:6px 9px;font-size:12.5px}
.ghud .ghost{justify-content:center}
#gres div,.gpres div{padding:6px 8px;border-radius:5px;font-size:12px;cursor:pointer;color:var(--mu)}
#gres div:hover,.gpres div:hover{background:var(--raised);color:var(--tx)}
.ginfo{position:absolute;right:12px;top:12px;width:300px;padding:14px;display:none;background:var(--glass);max-height:calc(100% - 24px);overflow:auto}
.ginfo.show{display:block;animation:pop .18s var(--ease)}
.ginfo h4{font-size:14px;margin-bottom:6px;display:flex;gap:8px;align-items:center}
.ginfo h4 .x,.modal h3 .x,.gsh .x{margin-left:auto;cursor:pointer;color:var(--mu);background:none;border:0;width:28px;height:28px;border-radius:5px;
 display:grid;place-items:center;font-size:0;flex:0 0 28px;transition:background-color .15s,color .15s}
.ginfo h4 .x::before,.modal h3 .x::before,.gsh .x::before{content:"";width:12px;height:12px;background:
 linear-gradient(45deg,transparent 45%,currentColor 45%,currentColor 55%,transparent 55%),
 linear-gradient(-45deg,transparent 45%,currentColor 45%,currentColor 55%,transparent 55%)}
.ginfo h4 .x:hover,.modal h3 .x:hover,.gsh .x:hover{background:var(--raised);color:var(--tx)}
.gcoord{position:absolute;right:14px;bottom:10px;font:11px var(--mono);color:var(--mu2);pointer-events:none;text-align:right}
.gcred{position:absolute;left:14px;bottom:10px;font-size:11px;color:var(--mu2);pointer-events:none}

/* ---------- хронология и аудит ---------- */
.tl{position:relative;padding-left:22px}
.tl::before{content:"";position:absolute;left:4px;top:8px;bottom:8px;width:1px;background:var(--line2)}
.ev2{position:relative;padding:8px 0 12px;animation:rise .3s var(--ease) both;animation-delay:calc(var(--i)*18ms)}
.ev2::before{content:"";position:absolute;left:-22px;top:14px;width:9px;height:9px;border-radius:50%;background:var(--bg);border:2px solid var(--mu)}
.ev2 b{font-weight:600}
.ev2 small{color:var(--mu2);font:11px var(--mono);word-break:break-all}
.tl2 .ev2.tool::before{border-color:var(--tx)}.tl2 .ev2.fact::before{border-color:var(--ok)}
.tl2 .ev2 .d{font:12px var(--mono);color:var(--tx)}
.toolnote{font-size:12px;color:var(--mu);border:1px solid var(--line);border-radius:var(--r);padding:10px 12px;margin-bottom:14px;line-height:1.5;background:var(--surface)}

/* ---------- инструменты ---------- */
.ttop{display:flex;gap:10px;align-items:center;margin-bottom:12px;flex-wrap:wrap}
.ttop #tsearch{max-width:300px;height:32px}
.ttop label{font-size:12.5px;color:var(--mu);display:flex;gap:8px;align-items:center;white-space:nowrap;cursor:pointer}
.tgrid{display:grid;grid-template-columns:repeat(auto-fill,minmax(320px,1fr));gap:10px;align-items:start}
.tool{display:flex;flex-direction:column;gap:10px;padding:14px;transition:border-color .15s}
#tgrid .tool{animation:rise .3s var(--ease) both;animation-delay:calc(var(--i)*14ms)}
.tool:hover{border-color:var(--line2)}
.tool .th{display:flex;gap:10px;align-items:flex-start}
.tool .ic{display:none}
.tool .tn{font-weight:600;font-size:13.5px}
.tool .td{font-size:12px;color:var(--mu);line-height:1.45;margin-top:2px}
.tool .tin{display:flex;gap:6px;align-items:flex-start}
.tool .tin input,.tool .tin select,.tool .tin textarea{padding:7px 10px;font-size:13px}
.tool .tin .ghost{height:auto;min-height:32px}
.tbtn{height:auto;min-height:32px;min-width:44px;padding:0 13px}
.tres{display:none;font-size:12.5px;border-top:1px solid var(--line);padding-top:10px;max-height:360px;overflow:auto}
.tres.show{display:block;animation:fade .2s}
.tres pre,.mout{font:11.5px/1.5 var(--mono);white-space:pre-wrap;word-break:break-word;color:var(--mu);margin:0}
.mout{color:var(--tx);background:var(--bg);border:1px solid var(--line);border-radius:var(--r);padding:10px 12px;max-height:280px;overflow:auto}
.kv{display:flex;gap:10px;padding:4px 0;border-bottom:1px solid var(--line)}
.kv:last-child{border-bottom:0}
.kv b{color:var(--mu);min-width:130px;flex-shrink:0;font-weight:500}
.kv span{word-break:break-word}
.tag{display:inline-block;padding:1px 8px;margin:2px 4px 2px 0;border-radius:4px;font-size:11.5px;background:var(--bg);border:1px solid var(--line2)}
.tag.good{color:var(--ok);border-color:rgba(123,216,143,.35)}.tag.miss{color:var(--bad);border-color:rgba(255,107,107,.35)}
.grade{display:inline-grid;place-items:center;width:40px;height:40px;border-radius:var(--r);font-weight:700;font-size:18px;border:1px solid var(--line2)}
.found{color:var(--ok);font-weight:600}.notfound{color:var(--mu2)}
.prog{height:3px;border-radius:3px;background:var(--line);overflow:hidden}
.prog i{display:block;height:100%;width:0;background:var(--ac);transition:width .3s var(--ease)}
.prog.ind i{width:30%!important;animation:indet 1.1s ease-in-out infinite}
.tacts{display:flex;gap:6px;margin-top:10px;flex-wrap:wrap}
.tacts .ghost{height:28px;padding:0 10px;font-size:12px}
.sev{font-weight:600;font-size:11px;padding:1px 6px;border-radius:4px;border:1px solid currentColor}
.sev.c{color:var(--bad)}.sev.h{color:#ff9f6b}.sev.m{color:var(--warn)}.sev.i{color:var(--mu)}
table.t{width:100%;border-collapse:collapse;font-size:12px}
.netb.warn{border-color:var(--warn);color:var(--warn)}
body.gentle img:not(.reveal),body.gentle video:not(.reveal){filter:blur(18px) grayscale(1);cursor:zoom-in}
body.gentle .nogentle img,body.gentle .auth img{filter:none}
.brk{position:fixed;right:18px;bottom:18px;z-index:90;max-width:340px;background:var(--bg2);border:1px solid var(--line2);padding:14px 16px;box-shadow:0 8px 30px var(--sh)}
.pup{display:flex;gap:10px;align-items:flex-start;padding:9px 0;border-bottom:1px solid var(--line)}
.ownv{display:block;width:100%;height:auto;margin:6px 0 10px}.ownv .ow-l{stroke:var(--line2)}.ownv .ow-n{fill:var(--tx);font-size:12px;font-weight:600}
.ownv .ow-r{fill:var(--mu);font-size:10px}.ownv .ow-c{fill:var(--bg2);stroke:var(--tx)}.ownv .ow-cn{fill:var(--tx);font-size:12px;font-weight:600}
.rvw{margin-top:6px}.rvbanner{position:fixed;top:0;left:50%;transform:translateX(-50%);z-index:80;background:var(--warn);color:#111;font-size:12px;font-weight:600;padding:3px 14px;border-radius:0 0 8px 8px;text-align:center;max-width:90vw;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;pointer-events:none}
body.reviewer #p-tools,body.reviewer .tab[data-t="tools"],body.reviewer #ssave,body.reviewer .capture{display:none}
body.guest .hostonly{display:none!important}
/* ================= 3.8: консольный стиль (тёмная тема) и пульт ================= */
html.console .cap,html.console .stat .lbl,html.console .sec>b,html.console th,html.console .pp h4,html.console .k{font-family:Bahnschrift,var(--font);letter-spacing:.2em;text-transform:uppercase;font-size:10.5px;font-weight:600}
html.console .stat b{font-family:Bahnschrift,var(--font);font-weight:600}
html.console .stat .lbl{letter-spacing:.1em}
html.console .stats,html.console .card,html.console .modal,html.console #p-graph,html.console .det,html.console .pp,html.console .tcard{
 background-image:linear-gradient(var(--tx),var(--tx)),linear-gradient(var(--tx),var(--tx)),linear-gradient(var(--tx),var(--tx)),linear-gradient(var(--tx),var(--tx)),
  linear-gradient(var(--tx),var(--tx)),linear-gradient(var(--tx),var(--tx)),linear-gradient(var(--tx),var(--tx)),linear-gradient(var(--tx),var(--tx));
 background-repeat:no-repeat;background-size:12px 1.5px,1.5px 12px,12px 1.5px,1.5px 12px,12px 1.5px,1.5px 12px,12px 1.5px,1.5px 12px;
 background-position:0 0,0 0,100% 0,100% 0,0 100%,0 100%,100% 100%,100% 100%}
html.console body::after{content:"";position:fixed;inset:0;pointer-events:none;z-index:400;background:repeating-linear-gradient(0deg,rgba(0,0,0,.09) 0 1px,transparent 1px 3px)}
body.assemble aside,body.assemble header,body.assemble .casehead,body.assemble .panel.on{animation:frameIn .55s var(--ease) both}
body.assemble header{animation-delay:.08s}body.assemble .casehead{animation-delay:.16s}body.assemble .panel.on{animation-delay:.26s}
@keyframes frameIn{from{clip-path:inset(0 100% 100% 0);opacity:.2}to{clip-path:inset(0 0 0 0);opacity:1}}
#boot{position:fixed;inset:0;z-index:500;background:var(--bg);cursor:pointer;transition:opacity .45s var(--ease)}#boot canvas{width:100%;height:100%;display:block}
#boot .skip{position:absolute;right:20px;bottom:16px;font:600 10.5px Bahnschrift,var(--font);letter-spacing:.2em;color:var(--mu2)}
.pult{display:grid;grid-template-columns:1.6fr 1fr .85fr;gap:14px}
.pp{border:1px solid var(--line);border-radius:var(--r);background-color:var(--surface);padding:14px 16px;min-height:0}
.pp h4{font-size:11px;color:var(--mu);font-weight:600;margin-bottom:12px}
.pp-sonar{grid-row:span 1}.pson{display:grid;grid-template-columns:minmax(240px,1fr) 165px;gap:14px;align-items:center}
#pcv{width:100%;aspect-ratio:1;display:block;cursor:crosshair}
.pcl div{display:grid;grid-template-columns:52px 1fr;gap:6px;font-size:12px;padding:5px 0;border-top:1px solid var(--line);cursor:pointer}
.pcl div span:first-child{color:var(--mu);font:600 10px Bahnschrift,var(--font);letter-spacing:.14em;padding-top:2px}.pcl div span:last-child{font-family:var(--mono);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.pcl div.hot span:last-child{color:var(--ac);font-weight:600}
.plog{display:flex;flex-direction:column;gap:9px;max-height:360px;overflow:auto}
.plog div{font:12px/1.4 var(--mono)}.plog b{display:block;font-weight:400;color:var(--mu);font-size:11px}
.pblocks{display:flex;align-items:center;margin:4px 0 8px}.pblocks i{width:18px;height:12px;border:1px solid var(--line2);display:grid;place-items:center}
.pblocks i::after{content:"";width:12px;height:6px;background:var(--mu2)}.pblocks i.last::after{background:var(--ac)}.pblocks s{width:7px;height:1px;background:var(--line2)}
.pint{font:12px/1.5 var(--mono);color:var(--mu)}.pint b{color:var(--tx);font-weight:600}.pint .bad{color:var(--bad)}
.ppl{display:flex;flex-direction:column;gap:8px}.ppl div{display:flex;align-items:center;gap:10px;font-size:13px}
.ppl i{width:26px;height:26px;border-radius:50%;border:1.5px solid var(--pc,var(--tx));display:grid;place-items:center;font:600 11.5px Bahnschrift,var(--font);font-style:normal}
.ppl small{display:block;color:var(--mu);font-size:11px}
.pp-time{grid-column:1/-1}#ptl{width:100%;height:96px;display:block}
@media (max-width:1100px){.pult{grid-template-columns:1fr}.pson{grid-template-columns:1fr}}

.toast.undo{display:flex;align-items:center;gap:12px}
.tring{position:fixed;z-index:120;border:2px solid var(--ac);border-radius:10px;box-shadow:0 0 0 9999px rgba(0,0,0,.45);pointer-events:none;transition:all .2s var(--ease)}
.tcard{position:fixed;z-index:121;padding:14px 16px;display:flex;flex-direction:column;gap:6px;animation:rise .2s var(--ease)}.toast.undo button{pointer-events:auto}
.gsr{margin-top:12px;max-height:calc(60*var(--vh));overflow:auto;display:flex;flex-direction:column;gap:14px}
.gsc>b{font-size:13px}.gsi{display:grid;grid-template-columns:110px 1fr;gap:2px 10px;width:100%;text-align:left;background:none;border:1px solid var(--line);
 border-radius:var(--r);padding:8px 10px;margin-top:6px;color:var(--tx);cursor:pointer;font:inherit}.gsi:hover{border-color:var(--hl);background:var(--raised)}
.gsi .kind{grid-row:span 2;align-self:start}.gsi .gst{font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.gsi .gss{color:var(--mu);font-size:12px}
mark{background:var(--warn);color:#111;border-radius:2px;padding:0 1px}
.peers{display:inline-flex;gap:0}.peer{width:26px;height:26px;border-radius:50%;display:grid;place-items:center;font:600 12px var(--font);
 background:var(--pc);color:#111;border:2px solid var(--bg);margin-left:-6px;cursor:default}.peer:first-child{margin-left:0}
.pdot{display:inline-block;width:9px;height:9px;border-radius:50%;background:var(--pc);margin-right:6px;vertical-align:middle;box-shadow:0 0 0 2px var(--bg)}
#discb .cnt:not(:empty){margin-left:6px;min-width:18px;height:18px;padding:0 5px;border-radius:9px;background:var(--ac);color:var(--ac-tx);font-size:11px;display:inline-grid;place-items:center}
.cinv{border:1px solid var(--line);border-radius:var(--r);padding:10px 12px;margin-top:8px}
.clink{display:grid;grid-template-columns:150px 1fr auto;gap:8px;align-items:center;margin-top:6px}.clink code{word-break:break-all;font-size:12px}
.dlist{margin-top:10px;display:flex;flex-direction:column;gap:8px;max-height:calc(46*var(--vh));overflow:auto}
.dcm{border:1px solid var(--line);border-radius:var(--r);padding:9px 11px}.dcm.res{opacity:.55}.dtx{white-space:pre-wrap;margin-top:4px}
.drp{margin:8px 0 0 14px;padding-left:10px;border-left:2px solid var(--line2)}.ghost.sm{height:24px;padding:0 8px;font-size:12px}
.dtask{margin-top:10px;width:100%}.dtask select{width:auto;padding:3px 6px}.dtask tr.done .dtt{text-decoration:line-through;color:var(--mu)}.dtask tr.od .dtt{color:var(--bad)}
.badge.bad{color:var(--bad);border-color:var(--bad)}
@media (max-width:760px){.clink{grid-template-columns:1fr}}
.palm{max-width:640px}.pall{max-height:calc(52*var(--vh));overflow:auto;margin-top:8px}.pali{display:flex;justify-content:space-between;gap:12px;padding:8px 10px;cursor:pointer;border-left:2px solid transparent}
.pali small{color:var(--mu);white-space:nowrap}.pali.on,.pali:hover{background:var(--bg2);border-left-color:var(--tx)}
.tlsw{display:flex;gap:6px;margin:0 0 12px -24px}.tlsw .on{border-color:var(--tx);color:var(--tx)}
.tl.lanesmode{padding-left:0}.tl.lanesmode::before{display:none}.tl.lanesmode .tlsw,.tl.lanesmode .ctrbox{margin-left:0!important}.lanes{overflow:hidden}.lanes svg{display:block;width:100%;height:auto}.lanes .ln{fill:var(--mu);font-size:11px}.lanes .lg{stroke:var(--line)}
.lanes .lx{stroke:var(--line);stroke-dasharray:2 4}.lanes .lt{fill:var(--mu);font-size:10px}.lanes .ld{fill:var(--tx)}.lanes .ld.tool{fill:var(--bg);stroke:var(--tx);stroke-width:1.5}
.cwt{margin:8px 0 4px;padding-top:8px;border-top:1px solid var(--line)}.cwrow{display:flex;gap:8px;flex-wrap:wrap;align-items:center}.cwrow select{max-width:220px}
.cwb{font-weight:600;font-size:12px;padding:2px 8px;border:1px solid var(--line2)}.cwb.ok{border-color:var(--tx)}.cwb.bad{border-color:var(--bad,#e5484d);color:var(--bad,#e5484d)}.cwb.strong{border-color:var(--tx)}.cwb.weak{border-style:dashed;color:var(--mu)}
.cww{font-size:12px;color:var(--mu);margin-top:4px}
.bsrow{display:flex;gap:12px;align-items:flex-start;padding:9px 0;border-bottom:1px solid var(--line)}.bsrow input{margin-top:6px}.bsrow select{flex:none;max-width:150px}
.w5{display:grid;grid-template-columns:150px 150px 1fr;gap:8px;align-items:center;padding:7px 0;border-bottom:1px solid var(--line)}
.satg,.pcg{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin:8px 0}.satc img,.pcg img{display:block;width:100%;max-height:320px;object-fit:contain;border:1px solid var(--line);background:#000}
.hzn{display:block;width:100%;height:auto;margin:8px 0}.hzn .hzf{fill:var(--tx);fill-opacity:.18;stroke:var(--tx);stroke-width:1.2}.hzn .hz0{stroke:var(--mu);stroke-dasharray:3 4}.hzn text{fill:var(--mu);font-size:11px}
@media(max-width:640px){.w5,.satg,.pcg{grid-template-columns:1fr}}
.bkrow{display:flex;gap:10px;align-items:flex-start;padding:7px 0;border-bottom:1px solid var(--line)}
.bkrow select{flex:none;max-width:170px}.bkst{flex:none;width:16px;text-align:center;color:var(--mu)}
.bkrow.done .bkst{color:var(--tx)}.bkrow.na{opacity:.6}
.cform{display:grid;grid-template-columns:1fr 1fr;gap:8px;margin:10px 0}.cform #cud,.cform #cuw{grid-column:1/-1}
@media(max-width:640px){.cform{grid-template-columns:1fr}}
table.t td,table.t th{padding:6px 8px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}
table.t th{color:var(--mu);font-weight:600}
.batch textarea{min-height:90px;font:12px var(--mono)}
.sec{margin-top:10px}.sec>b{color:var(--tx);display:block;margin-bottom:4px;font-weight:600}
.pbs{display:grid;grid-template-columns:repeat(auto-fill,minmax(250px,1fr));gap:8px;margin-bottom:12px}
.pb{padding:10px 12px;border-radius:var(--r2);border:1px solid var(--line2);background:var(--surface);cursor:pointer;transition:border-color .15s,background-color .15s}
.pb:hover{border-color:var(--hl)}.pb.on{border-color:var(--ac);background:var(--sel)}
.pb b{display:block;font-weight:600}.pb small{color:var(--mu);font-size:12px}

/* ---------- радар, утечки ---------- */
.bigin{display:flex;flex-direction:column;gap:10px;margin-bottom:14px}
.bigin .tool{padding:0;border:0}
.bigin textarea{min-height:72px;font:12.5px var(--mono)}
.mode{display:flex;gap:6px}
.rgrid{display:grid;grid-template-columns:repeat(auto-fill,minmax(420px,1fr));gap:10px}
.rcard{border-left:2px solid var(--c);display:flex;flex-direction:column;gap:8px;animation:rise .3s var(--ease) both}
.ring{width:56px;height:56px;border-radius:50%;flex-shrink:0;display:grid;place-items:center;
 background:conic-gradient(var(--c) calc(var(--p)*1%),var(--line) 0)}
.ring b{width:46px;height:46px;border-radius:50%;background:var(--surface);display:grid;place-items:center;font-size:14px;font-weight:650}
.rip{font:600 16px var(--mono)}.rv{font-weight:650;font-size:12.5px;letter-spacing:.3px}
.lhead{display:flex;gap:16px;align-items:center;margin-bottom:12px}
.lhead .big{font-size:36px;font-weight:650;line-height:1}
.lgrid{display:grid;grid-template-columns:repeat(auto-fill,minmax(300px,1fr));gap:10px;margin-top:12px}
.lcard{display:flex;flex-direction:column;gap:6px;animation:rise .3s var(--ease) both}
.lcard img{width:32px;height:32px;border-radius:5px;object-fit:contain;background:#fff;padding:3px}

/* ---------- меню, модальные окна, уведомления ---------- */
.menu{position:fixed;z-index:60;min-width:230px;max-width:360px;max-height:calc(70*var(--vh));overflow:auto;background:var(--surface);border:1px solid var(--line2);
 border-radius:var(--r2);padding:5px;box-shadow:0 16px 40px var(--sh);animation:pop .14s var(--ease);transform-origin:top left}
.menu .mh{font-size:11px;font-weight:600;color:var(--mu2);padding:7px 9px 4px;letter-spacing:.2px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.menu button{display:block;width:100%;text-align:left;background:none;border:0;color:var(--tx);padding:7px 9px;border-radius:5px;font:500 13px var(--font);
 cursor:pointer;transition:background-color .1s}
.menu button:hover{background:var(--raised)}
.modal-bg{position:fixed;inset:0;z-index:50;background:var(--scrim);display:grid;place-items:center;animation:fade .16s}
.modal{width:min(900px,92vw);max-height:calc(86*var(--vh));overflow:auto;background:var(--panel);border:1px solid var(--line2);border-radius:10px;
 padding:20px 22px;box-shadow:0 30px 80px var(--sh);animation:rise .2s var(--ease)}
.modal h3{font-size:16px;font-weight:600;margin-bottom:14px;display:flex;align-items:center;gap:10px}
.frow{display:grid;grid-template-columns:180px 1fr;gap:10px;align-items:center;margin:8px 0}
.frow label{color:var(--mu);font-size:12.5px}
.dl{font:12px var(--mono);white-space:pre-wrap;word-break:break-word;padding:1px 8px;border-radius:3px}
.dl.add{background:rgba(123,216,143,.1);color:var(--ok)}.dl.del{background:rgba(255,107,107,.1);color:var(--bad);text-decoration:line-through}
.dl.gap{color:var(--mu2);font-style:italic}.dl.eq{color:var(--mu)}
.chip{display:inline-flex;align-items:center;padding:1px 8px;border-radius:4px;font-size:12px;font-weight:600;border:1px solid currentColor}
.chip.ok{color:var(--ok)}.chip.bad{color:var(--bad)}
#toasts{position:fixed;right:20px;bottom:20px;display:flex;flex-direction:column;gap:8px;z-index:100;pointer-events:none}
.toast{pointer-events:auto;background:var(--surface);border:1px solid var(--line2);padding:10px 14px 10px 30px;border-radius:var(--r2);position:relative;
 max-width:400px;box-shadow:0 12px 32px var(--sh);animation:rise .22s var(--ease);transition:opacity .18s var(--out),transform .18s var(--out)}
.toast::before{content:"";position:absolute;left:13px;top:17px;width:7px;height:7px;border-radius:50%;background:var(--mu)}
.toast.ok::before{background:var(--ok)}.toast.bad::before{background:var(--bad)}
.toast.out{opacity:0;transform:translateX(12px)}
.md h1,.md h2,.md h3{margin:16px 0 6px;font-size:14px;font-weight:600}.md p{margin:6px 0}.md ul{margin:4px 0 4px 18px}
.md table{border-collapse:collapse;width:100%;font-size:12px;margin:6px 0;display:block;overflow-x:auto}
.md td,.md th{border-bottom:1px solid var(--line);padding:5px 7px;text-align:left}
.md code{font:12px var(--mono);background:var(--raised);padding:1px 5px;border-radius:4px}
.md a{color:var(--tx)}.md pre{background:var(--bg);border:1px solid var(--line);border-radius:var(--r);padding:10px 12px;overflow:auto;font:12px var(--mono)}

/* ---------- XSS-лаборатория ---------- */
.lhero{display:flex;gap:16px;align-items:center;margin-bottom:14px;flex-wrap:wrap}
.lhero h2{font:650 22px/1.2 var(--font)}
.lhero .sub{color:var(--mu);font-size:12.5px;max-width:560px}
.lring{width:56px;height:56px;border-radius:50%;display:grid;place-items:center;flex-shrink:0;background:conic-gradient(var(--ac) calc(var(--p)*1%),var(--line) 0)}
.lring b{width:46px;height:46px;border-radius:50%;background:var(--bg);display:grid;place-items:center;font-size:12.5px;font-weight:600}
.labgrid{display:grid;grid-template-columns:repeat(auto-fill,minmax(270px,1fr));gap:10px}
.lab{cursor:pointer;display:flex;flex-direction:column;gap:8px;min-height:170px;animation:rise .3s var(--ease) both;animation-delay:calc(var(--i)*20ms);
 transition:border-color .15s,background-color .15s}
.lab:hover{border-color:var(--hl);background:var(--raised)}
.lab .lt{display:flex;gap:10px;align-items:center}
.lab .li{width:36px;height:36px;border-radius:var(--r);display:grid;place-items:center;font:700 14px var(--mono);flex-shrink:0;
 border:1px solid var(--line2);color:var(--tx);background:var(--bg)}
.lab .ln{font-weight:600;font-size:14px;line-height:1.25}.lab .lb{font-size:12px;color:var(--mu)}
.lab .ld{font-size:12.5px;color:var(--mu);line-height:1.45;flex:1;display:-webkit-box;-webkit-line-clamp:3;-webkit-box-orient:vertical;overflow:hidden}
.lab .lf{display:flex;justify-content:space-between;align-items:center;gap:8px}
.lab.done{border-color:rgba(123,216,143,.45)}
.dots{display:inline-flex;gap:3px;align-items:center}.dots i{width:6px;height:6px;border-radius:50%;background:var(--line2)}
.dots i.on{background:var(--dc)}
.lvname{font-size:11px;font-weight:600;letter-spacing:.3px;color:var(--mu)}
.ok-badge{font-size:12px;font-weight:600;color:var(--ok)}
.labview{display:grid;grid-template-columns:minmax(300px,380px) 1fr;gap:14px;align-items:start}
.lbrief{display:flex;flex-direction:column;gap:10px;position:sticky;top:0}
.lbrief h3{font-size:18px;line-height:1.25;font-weight:600}
.goal{font-size:12.5px;padding:10px 12px;border-radius:var(--r);border:1px solid var(--line2);background:var(--bg)}
.lhint{font-size:12.5px;line-height:1.5}
.hintb{display:flex;width:100%;text-align:left;margin-top:6px}
.hintt{font:12px var(--mono);padding:9px 11px;border-radius:var(--r);background:var(--bg);border:1px solid var(--line);margin-top:6px;white-space:pre-wrap;word-break:break-word;animation:fade .2s}
.lsol{border-color:rgba(230,193,90,.4)}.lfix{border-color:rgba(123,216,143,.4)}
.browser{padding:0;overflow:hidden;display:flex;flex-direction:column}
.bbar{display:flex;gap:8px;align-items:center;padding:8px 10px;border-bottom:1px solid var(--line);background:var(--panel)}
.bdots{display:flex;gap:5px}.bdots i{width:9px;height:9px;border-radius:50%;background:var(--line2)}
.bbar input{height:30px;font:12px var(--mono)}
.bbar .ghost{height:30px;padding:0 10px}
.bframe{width:100%;height:calc(calc(100*var(--vh)) - 220px);min-height:440px;border:0;background:#fff;display:block}
.xpl{display:flex;flex-direction:column;gap:8px}
.xpl textarea{min-height:110px;font:12px var(--mono)}
.win{border-color:rgba(123,216,143,.6)!important;animation:rise .3s var(--ease)}
.win h3{color:var(--ok)}

/* ---------- криминалистика, CT-поток ---------- */
.fx{display:grid;grid-template-columns:repeat(auto-fill,minmax(260px,1fr));gap:10px;margin-top:10px}
.fx figure{margin:0;display:flex;flex-direction:column;gap:6px}
.fx canvas,.fx img{width:100%;border-radius:var(--r);outline:1px solid var(--line2);outline-offset:-1px;background:#000}
.fx figcaption{font-size:12px;color:var(--mu)}
.flag{padding:7px 11px;border-radius:var(--r);margin:5px 0;font-size:12.5px;border:1px solid var(--line);border-left-width:2px}
.flag.bad{border-left-color:var(--bad)}.flag.warn{border-left-color:var(--warn)}.flag.ok{border-left-color:var(--ok)}
.chain{display:flex;flex-wrap:wrap;gap:6px;align-items:center;margin:6px 0}
.chain span{padding:2px 9px;border-radius:4px;font:500 11.5px var(--mono);background:var(--raised);border:1px solid var(--line2)}
.chain i{color:var(--mu2);font-style:normal}
#p-ct .cthead{display:grid;grid-template-columns:minmax(280px,380px) 1fr;gap:12px;align-items:start}
.ctstats{display:grid;grid-template-columns:repeat(4,1fr);gap:8px}.ctstats .card{padding:10px 12px}
.ctstats b{display:block;font-size:20px;font-weight:650}
.ctfeed{font:11.5px var(--mono);height:300px;overflow:hidden;position:relative;mask-image:linear-gradient(#000 70%,transparent)}
.ctfeed div{padding:2px 0;color:var(--mu);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;animation:fade .3s}
.ctfeed div b{color:var(--tx);font-weight:500}
.live{display:inline-flex;align-items:center;gap:7px;font-weight:600;font-size:12px;letter-spacing:.5px}
.live i{width:7px;height:7px;border-radius:50%;background:var(--bad);animation:blink 1.6s steps(2,end) infinite}
.live.off i{background:var(--mu2);animation:none}
.ctm{border-left:2px solid var(--bad);padding:7px 11px;margin:6px 0;border-radius:4px;background:var(--bg);font-size:12.5px}
.tool[data-id="img_forensics"] .tres,.tool[data-id="email_headers"] .tres,.tool[data-id="magic"] .tres,.tool[data-id="ransomware"] .tres{max-height:none}
.chrono label{display:flex;flex-direction:column;gap:4px;font-size:12px;color:var(--mu);margin:5px 0}
.chrono input{padding:6px 9px;font-size:12.5px}

/* ---------- гипотезы, атрибуция, ритм, самоаудит, якоря ---------- */
.ach{overflow:auto;max-height:calc(62*var(--vh))}.ach table{border-collapse:separate;border-spacing:0;font-size:12.5px;min-width:100%}
.ach th,.ach td{padding:5px;border-bottom:1px solid var(--line);vertical-align:middle}
.ach th{position:sticky;top:0;background:var(--panel);z-index:1}.ach th input{min-width:130px;font-weight:600}
.ach td.ev{min-width:260px}.ach td.ev input{width:100%}.ach select{padding:4px 6px;font-size:12px;width:auto}
.ach .c-CC{background:rgba(123,216,143,.22)}.ach .c-C{background:rgba(123,216,143,.1)}.ach .c-I{background:rgba(255,107,107,.12)}
.ach .c-II{background:rgba(255,107,107,.26)}.ach .c-N{background:transparent}
.ach tr.nd td.ev input{opacity:.55}.ach tr.sens td.ev{box-shadow:inset 2px 0 0 var(--warn)}
.ach tfoot td{font-weight:650;border-top:1px solid var(--line2)}.ach .best{color:var(--ok)}
.clu{border-left:2px solid var(--tx);padding:9px 13px;margin:8px 0;border-radius:4px;background:var(--bg)}
.clu b.n{font-size:14px}.clu .tag{margin:3px 4px 0 0}
.heat{display:grid;grid-template-columns:34px repeat(24,1fr);gap:2px;font-size:10px;margin:8px 0}
.heat span{aspect-ratio:1;border-radius:2px;background:var(--line)}.heat i{font-style:normal;color:var(--mu2);text-align:center;align-self:center}
.score{display:flex;gap:16px;align-items:center;margin-bottom:10px}
.fnd{display:grid;grid-template-columns:78px 1fr;gap:8px;padding:8px 10px;border-radius:var(--r);margin:5px 0;border:1px solid var(--line);font-size:12.5px}
.fnd .sv{font-weight:650;font-size:11px}.fnd .fx2{color:var(--mu);font-size:12px;margin-top:3px}
.anc{display:flex;gap:10px;align-items:center;padding:8px 12px;border-radius:var(--r);border:1px solid var(--line);margin:6px 0;font-size:12.5px}
.anc .st{font-weight:600}.anc.confirmed{border-color:rgba(123,216,143,.45)}.anc.pending .st{color:var(--warn)}.anc.confirmed .st{color:var(--ok)}
.gp label{display:flex;flex-direction:column;gap:3px;font-size:12px;color:var(--mu);margin:4px 0}.gp select,.gp input{padding:5px 8px;font-size:12px}
.gp .cr{display:grid;grid-template-columns:1fr 78px 26px;gap:5px;align-items:center;margin:4px 0}

/* ---------- вход и регистрация ---------- */
#auth{position:fixed;inset:0;z-index:90;display:grid;place-items:center;overflow:auto;padding:28px 16px;background:var(--bg)}
.ahero{position:absolute;left:28px;top:24px;display:flex;align-items:center;gap:9px;font-weight:700;font-size:15px}
.ahero b{width:22px;height:22px;border-radius:5px;background:var(--ac);color:var(--ac-tx);display:grid;place-items:center;font:700 12px var(--mono)}
.abox{position:relative;width:min(420px,100%);padding:28px 28px 22px;display:flex;flex-direction:column;gap:10px;animation:rise .3s var(--ease)}
.abox h2{font:650 22px/1.2 var(--font)}
.abox h2 small{display:block;font:500 12px var(--mono);color:var(--mu);margin-bottom:8px}
.abox .sub{color:var(--mu);font-size:13px;margin-top:-2px}
.abox .btn{height:38px;margin-top:4px}
label.f{display:flex;flex-direction:column;gap:6px;margin:4px 0;font-size:12.5px;color:var(--mu);font-weight:500}
label.f input{height:36px}
.pw{position:relative}.pw input{padding-right:64px}
.pw button{position:absolute;right:6px;top:50%;transform:translateY(-50%);background:none;border:0;color:var(--mu);cursor:pointer;font:500 12px var(--font);
 padding:4px 6px;border-radius:4px}.pw button:hover{color:var(--tx);background:var(--raised)}
.meter{height:3px;border-radius:3px;background:var(--line);overflow:hidden}.meter i{display:block;height:100%;width:0;transition:width .3s var(--ease),background-color .3s}
.cons{display:flex;gap:10px;align-items:flex-start;font-size:12.5px;color:var(--tx);line-height:1.45;cursor:pointer}
.cons input{margin-top:2px}
.cons a,.alink{color:var(--tx);cursor:pointer;text-decoration:underline;text-decoration-color:var(--mu2);text-underline-offset:2px}
.cons a:hover,.alink:hover{text-decoration-color:var(--tx)}
.aerr{color:var(--bad);font-size:12.5px;min-height:18px}
.afoot{display:flex;justify-content:space-between;gap:10px;font-size:12px;color:var(--mu);flex-wrap:wrap}
.free{font-size:12px;color:var(--mu);padding:9px 12px;border-radius:var(--r);border:1px solid var(--line)}
.docs{display:flex;gap:6px;flex-wrap:wrap}

/* ---------- телефон и узкие окна ---------- */
.mnav,.mtop{display:none}
@media(max-width:1180px){#p-src.on{grid-template-columns:minmax(0,1fr) 320px}.srcs .c-sha{display:none}}
@media(max-width:820px){
 body{display:block;height:auto;min-height:calc(100*var(--vh));overflow:auto;padding:env(safe-area-inset-top) 0 calc(64px + env(safe-area-inset-bottom))}
 aside{position:sticky;top:0;z-index:30;flex-direction:row;align-items:center;gap:10px;padding:8px 12px;border-right:0;border-bottom:1px solid var(--line)}
 .logo span,.navwrap,.side-foot,.user,.sidelinks{display:none}
 .logo{padding:0}
 .casebox{flex:1;min-width:0}.casesw{padding:6px 10px}
 .casepop{left:-46px;right:-46px}
 .mtop{display:flex}
 main{height:auto;display:block}
 header{display:none}
 .casehead{padding:12px 12px 0}
 .capture{flex-wrap:wrap}.capture .field{flex:1 1 100%;height:42px}.capture .btn{flex:1;height:42px}
 .stats{grid-template-columns:repeat(2,1fr)}.stat:nth-child(3){border-left:0}.stat:nth-child(n+3){border-top:1px solid var(--line)}
 .stat b{font-size:18px}
 .panels{overflow:visible;padding:12px 12px 24px}
 #p-src.on{display:block;border:0;background:none;overflow:visible}
 .slist{border:1px solid var(--line);border-radius:var(--r2);background:var(--surface);overflow:hidden}
 .sbar .field{flex:1 1 100%}.sbar .segs{display:flex;flex:1 1 100%}.segs button{flex:1;height:34px}
 table.srcs thead{display:none}
 table.srcs,table.srcs tbody{display:block}
 table.srcs tr{display:grid;grid-template-columns:auto auto 1fr;column-gap:10px;padding:10px 12px;border-bottom:1px solid var(--line)}
 table.srcs td{display:block;padding:0;border:0;background:none!important;box-shadow:none!important}
 table.srcs td:first-child{grid-column:1/-1;margin-bottom:5px}
 table.srcs tr.on{background:var(--sel);box-shadow:inset 2px 0 0 var(--ac)}
 .srcs .c-sha{display:none}.srcs .c-rel{justify-self:end}
 .det{border:1px solid var(--line);border-radius:var(--r2);margin-top:12px}
 .shot img{height:180px}
 .tgrid,.rgrid,.lgrid,.pbs,.labgrid{grid-template-columns:1fr}
 .tool .tin{flex-wrap:wrap}.tool .tin input,.tool .tin textarea{flex:1 1 100%}
 .ent{grid-template-columns:8px 64px minmax(0,1fr) 42px;gap:8px;padding:10px 12px}.ent .bar,.ent>span:last-child{display:none}
 #chips #eq{max-width:none;flex:1 1 100%;margin-left:0}
 #p-graph,#p-globe,body.notcase #p-globe{height:calc(68*var(--vh));min-height:360px}
 .ghud{width:auto;left:8px;right:8px;top:8px;max-height:46%;padding:10px 12px;gap:6px}
 .ghud.min>:not(.gtitle){display:none}
 .gbar .gs{flex:1 1 100%}.gside{left:8px;right:8px;width:auto;top:auto;bottom:8px;max-height:55%}
 .ckids{margin-left:8px;padding-left:12px}.ckids>.cnode::before{left:-12px;width:10px}.chbar{flex-direction:column}
 .ginfo{width:auto;left:8px;right:8px;top:auto;bottom:8px;max-height:55%}
 .gcred{display:none}.gcoord{bottom:auto;top:8px;right:14px}
 .modal-bg{place-items:end center}
 .modal{width:100vw;max-height:calc(90*var(--vh));padding:16px;border-radius:12px 12px 0 0;border-bottom:0}
 .frow{grid-template-columns:1fr;gap:4px}
 .menu{max-width:92vw}
 #toasts{left:12px;right:12px;bottom:calc(72px + env(safe-area-inset-bottom))}.toast{max-width:none}
 table.t{display:block;overflow-x:auto}
 .labview{grid-template-columns:1fr}.lbrief{position:static}.bframe{height:calc(62*var(--vh));min-height:360px}
 #p-ct .cthead{grid-template-columns:1fr}.ctstats{grid-template-columns:repeat(2,1fr)}
 .ttop #tsearch{max-width:none;flex:1 1 100%}
 .abox{padding:22px 18px 18px}
 .mnav{display:grid;grid-template-columns:repeat(5,1fr);position:fixed;left:0;right:0;bottom:0;z-index:40;background:var(--panel);
  border-top:1px solid var(--line);padding:4px 4px calc(4px + env(safe-area-inset-bottom))}
 .mnav button{display:flex;flex-direction:column;align-items:center;justify-content:center;gap:3px;min-height:52px;background:none;border:0;
  color:var(--mu);font:500 11px var(--font);cursor:pointer;transition:color .15s}
 .mnav button svg.i{width:20px;height:20px;flex-basis:20px}
 .mnav button.on{color:var(--tx)}
}
@media(prefers-reduced-motion:reduce){*,*::before,*::after{animation-duration:.01ms!important;animation-iteration-count:1!important;transition-duration:.01ms!important}}
::-webkit-scrollbar{width:10px;height:10px}
::-webkit-scrollbar-thumb{background:var(--scr);border-radius:10px;border:2px solid var(--bg)}
::-webkit-scrollbar-thumb:hover{background:var(--scr-h)}
::-webkit-scrollbar-track{background:transparent}

/* ---------- язык ---------- */
.alang{position:fixed;top:14px;right:16px;z-index:95;width:auto;min-width:150px;font-size:12.5px;padding:6px 9px}
html[dir=rtl] body{direction:rtl}
html[dir=rtl] .modal,html[dir=rtl] .card{text-align:start}
</style></head><body>
<div id="auth"><span id="alangw"></span><div class="ahero"><b>P</b>Provenio</div>
 <div class="card abox" id="abox"><div class="hint">Загрузка…</div></div></div>
<aside>
 <div class="logo"><b>P</b><span>Provenio</span></div>
 <div class="casebox">
  <button class="casesw" id="casesw" aria-haspopup="true" aria-expanded="false"><span class="t"><b id="cname">Кейсы</b><small id="csub">выберите кейс</small></span><svg class="i" data-i="updown"></svg></button>
  <div class="casepop" id="casepop" hidden>
   <div class="cases" id="cases"></div>
   <div class="newc hostonly"><input id="ncase" placeholder="Новый кейс" aria-label="Название нового кейса"><button class="btn" id="addc" aria-label="Создать кейс"><svg class="i" data-i="plus"></svg></button></div>
  </div>
 </div>
 <div class="navwrap" id="nav">
  <span id="ink"></span>
  <nav class="navg"><div class="cap">Кейс</div>
   <button class="tab" data-t="pult"><svg class="i" data-i="target"></svg>Пульт</button>
   <button class="tab on" data-t="src"><svg class="i" data-i="file"></svg>Источники<span class="c" id="c-src"></span></button>
   <button class="tab" data-t="ents"><svg class="i" data-i="tag"></svg>Сущности<span class="c" id="c-ents"></span></button>
   <button class="tab" data-t="graph"><svg class="i" data-i="graph"></svg>Граф связей</button>
   <button class="tab" data-t="chain"><svg class="i" data-i="chain"></svg>Цепочка<span class="c" id="c-chain"></span></button>
   <button class="tab" data-t="time"><svg class="i" data-i="clock"></svg>Хронология</button>
   <button class="tab" data-t="audit"><svg class="i" data-i="audit"></svg>Журнал аудита</button>
  </nav>
  <nav class="navg"><div class="cap">Инструменты</div>
   <button class="tab" data-t="tools"><svg class="i" data-i="tool"></svg>Все инструменты<span class="c" id="c-tools"></span></button>
   <button class="tab" data-t="radar"><svg class="i" data-i="target"></svg>IP-радар</button>
   <button class="tab" data-t="leaks"><svg class="i" data-i="drop"></svg>Утечки</button>
   <button class="tab" data-t="globe"><svg class="i" data-i="globe"></svg>Глобус</button>
   <button class="tab hostonly" data-t="ct"><svg class="i" data-i="pulse"></svg>CT-поток</button>
   <button class="tab hostonly" data-t="labs"><svg class="i" data-i="flask"></svg>XSS-лаборатория</button>
  </nav>
  <nav class="side-foot">
   <a class="ghost upd" id="updb" target="_blank" rel="noopener" hidden></a>
   <button class="ghost hostonly" id="inter"><svg class="i" data-i="cross"></svg>Пересечения кейсов</button>
   <button class="ghost hostonly" id="brandb"><svg class="i" data-i="shield"></svg>Мониторинг бренда</button>
   <button class="ghost hostonly" id="collabb"><svg class="i" data-i="users"></svg>Совместная работа</button>
   <button class="ghost hostonly" id="set"><svg class="i" data-i="sliders"></svg>Настройки</button>
  </nav>
 </div>
 <div class="user" id="userbox"><div class="av" id="uav">?</div><div class="grow"><b id="uname">—</b><small>локальный аккаунт</small></div>
  <button class="ghost" id="logout" title="Выйти из аккаунта" aria-label="Выйти из аккаунта"><svg class="i" data-i="out"></svg></button></div>
 <div class="sidelinks"><button id="ddir" class="hostonly">Папка данных</button><button id="docsb">Документы</button><span class="ver">__VER__</span></div>
 <button class="b q iconb mtop" id="mmore" aria-label="Меню"><svg class="i" data-i="more"></svg></button>
</aside>
<main>
 <header>
  <div class="crumb">Кейсы / <b id="crumbc">—</b></div>
  <div class="grow"></div>
  <span class="peers" id="peers"></span>
  <button class="ghost" id="discb" title="Комментарии и задачи кейса"><svg class="i" data-i="msg"></svg>Обсуждение<span class="cnt" id="discn"></span></button>
  <button class="ghost netb" id="netb" title="Через какую сеть Provenio ходит на сайты">Сеть</button>
  <span class="pill" id="pill"></span>
  <button class="ghost" id="cmp">Сравнить</button>
  <button class="ghost" id="anb">Анализ<svg class="i" data-i="down"></svg></button>
  <button class="btn" id="rep">Экспорт<svg class="i" data-i="down"></svg></button>
  <span hidden><button id="ver"></button><button id="pbb"></button><button id="aib"></button><button id="achb"></button><button id="ancb"></button></span>
 </header>
 <div class="casehead">
  <div class="capture"><label class="field"><svg class="i" data-i="link"></svg><input id="url" placeholder="Вставьте один или несколько URL для архивации" aria-label="URL для архивации"></label>
   <button class="ghost" id="inspb" title="Протокол осмотра: сверка часов, DNS, маршрут, TLS, снимки, окно времени">Осмотр</button>
   <button class="btn" id="add">Архивировать</button></div>
  <div class="stats">
   <div class="stat"><span class="lbl">Источники</span><b id="n1" data-v="0">0</b></div>
   <div class="stat"><span class="lbl">Сущности</span><b id="n2" data-v="0">0</b></div>
   <div class="stat"><span class="lbl">Подтверждено 2+ источниками</span><b id="n3" data-v="0">0</b></div>
   <div class="stat"><span class="lbl">Средняя достоверность, %</span><b id="n4" data-v="0">0</b></div>
  </div>
 </div>
 <div class="panels">
  <div class="panel on" id="p-src"></div>
  <div class="panel" id="p-ents"><div id="entx"></div><div class="chips" id="chips"></div><div id="ents"></div></div>
  <div class="panel" id="p-graph"><canvas id="cv"></canvas>
   <div class="gbar" id="gbar"></div><aside class="gside card" id="gside" hidden></aside>
   <div class="legend"><span>клик — карточка узла · двойной клик — фокус на окружении · колесо — масштаб · перетаскивание — сдвиг</span></div></div>
  <div class="panel" id="p-time"><div class="tl tl2" id="tline"></div></div>
  <div class="panel" id="p-chain"></div>
  <div class="panel" id="p-tools">
   <div class="ttop"><input id="tsearch" placeholder="Поиск инструмента" aria-label="Поиск инструмента">
    <label><input type="checkbox" id="autosave">Сразу сохранять результаты в кейс</label>
    <span class="hint">Только публичные данные. «В кейс» сохраняет результат как доказательство.</span></div>
   <div class="toolcats" id="toolcats"></div>
   <div class="tgrid" id="tgrid"></div>
  </div>
  <div class="panel" id="p-audit"><div class="tl" id="tl"></div></div>
  <div class="panel" id="p-pult"><div class="pult">
   <section class="pp pp-sonar"><h4>Сонар связей</h4><div class="pson"><canvas id="pcv"></canvas><div class="pcl" id="pcl"></div></div></section>
   <section class="pp pp-log"><h4>Протокол</h4><div id="plog" class="plog"></div></section>
   <section class="pp pp-int"><h4>Целостность</h4><div id="pint"></div><h4 style="margin-top:18px">Участники</h4><div id="ppl" class="ppl"></div></section>
   <section class="pp pp-time"><h4>Хронология</h4><canvas id="ptl"></canvas></section></div></div>
  <div class="panel" id="p-labs"></div>
  <div class="panel" id="p-ct"></div>
  <div class="panel" id="p-globe"><canvas id="gcv"></canvas>
   <div class="ghud card">
    <div class="gtitle">Глобус <span id="gclock"></span></div>
    <div><input id="gq" type="text" placeholder="Найти место, Enter"><div id="gres"></div></div>
    <label class="gl"><input type="checkbox" data-l="flights" checked>Самолёты <b id="gn-flights">—</b></label>
    <label class="gl"><input type="checkbox" data-l="sats" checked>Спутники <b id="gn-sats">—</b></label>
    <select id="ggroup" aria-label="Группа спутников"></select>
    <label class="gl"><input type="checkbox" data-l="quakes" checked>Землетрясения <b id="gn-quakes">—</b></label>
    <label class="gl"><input type="checkbox" data-l="events">События NASA <b id="gn-events">—</b></label>
    <label class="gl"><input type="checkbox" data-l="cas" checked>Объекты кейса <b id="gn-cas">—</b></label>
    <label class="gl"><input type="checkbox" id="gnight" checked>День и ночь</label>
    <label class="gl"><input type="checkbox" id="gauto" checked>Вращение</label>
    <button class="ghost" id="gchrono">Хронолокация по тени</button>
    <button class="ghost" id="gpuzzle">Геопазл: место по приметам</button>
    <div class="pmsg" id="gstat"></div>
   </div>
   <div class="ginfo card" id="ginfo"></div>
   <div class="gcoord" id="gcoord"></div>
   <div class="gcred">OpenSky · CelesTrak · USGS · NASA EONET · OpenStreetMap · ip-api · идея: God's Eye View</div>
  </div>
  <div class="panel" id="p-radar">
   <div class="card bigin"><div class="tool"><div class="th"><div><div class="tn">IP-радар</div>
    <div class="td">Вердикт по каждому IP: около 20 открытых списков угроз, Tor, VPN и прокси, облака и CDN, гео и ASN, порты и CVE. Списки кэшируются на 12 часов.</div></div></div></div>
    <textarea id="rq" placeholder="IP-адреса через пробел, запятую или с новой строки, до 50. Понимает 1[.]2[.]3[.]4"></textarea>
    <div class="row"><button class="btn" id="rgo">Сканировать</button><button class="ghost" id="rcase">IP из кейса</button>
     <button class="ghost" id="rsave" hidden>В кейс</button><button class="ghost" id="rstop" hidden>Стоп</button><span class="pmsg grow" id="rmsg"></span></div>
    <div class="prog" id="rprog" hidden><i></i></div></div>
   <div id="rres"></div></div>
  <div class="panel" id="p-leaks">
   <div class="card bigin"><div class="tool"><div class="th"><div><div class="tn">Утечки данных · XposedOrNot</div>
    <div class="td">Email: в каких утечках он есть и что раскрыто. Домен: известные утечки сервиса. Пароль: проверка по k-anonymity, в сеть уходят только 10 символов хэша.</div></div></div></div>
    <div class="row"><div class="mode segs" id="lmode"><span class="fc on" data-m="email">Email</span><span class="fc" data-m="domain">Домен</span><span class="fc" data-m="password">Пароль</span></div></div>
    <div class="row"><input id="lq" class="grow" placeholder="user@example.com" aria-label="Значение для проверки"><button class="btn" id="lgo">Проверить</button>
     <button class="ghost" id="lsave" hidden>В кейс</button></div>
    <div class="pmsg" id="lmsg">Лимит бесплатного API: 25 запросов в час. Email отправляется в XposedOrNot.</div></div>
   <div id="lres"></div></div>
 </div>
</main>
<nav class="mnav" id="mnav">
 <button data-t="src" class="on"><svg class="i" data-i="file"></svg>Источники</button>
 <button data-t="ents"><svg class="i" data-i="tag"></svg>Сущности</button>
 <button data-t="graph"><svg class="i" data-i="graph"></svg>Граф</button>
 <button data-t="tools"><svg class="i" data-i="tool"></svg>Инструменты</button>
 <button data-t="more"><svg class="i" data-i="more"></svg>Ещё</button>
</nav>
<div id="toasts" role="status" aria-live="polite"></div>
<script>
const PLAT="__PLAT__",PAGE_T="__TOKEN__",$=s=>document.querySelector(s),$$=s=>[...document.querySelectorAll(s)];
const esc=s=>String(s==null?"":s).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const TY={email:"#e8a07a",phone:"#7bd88f",domain:"#8fb8f0",ip:"#f0c674",account:"#f08a8a",file:"#8a8a8a",person:"#c9a8f0",org:"#7fd6d0",address:"#d6c27f",wallet:"#f0a35e",iban:"#a8c96b",hash:"#9aa4b2",imei:"#b0b0d8",plate:"#e0e0e0",src:"#f2f2f2"};
/* ================= язык и тема интерфейса =================
   Разметка пишется по-русски; словарь «русская строка → перевод» применяется к тексту и подсказкам
   по мере появления на странице. Узел переводится, только если весь его русский текст есть в словаре —
   так снимки, заметки и прочие данные кейса не искажаются. Можно пометить блок translate="no". */
const LANGS=[["ru","Русский"],["en","English"],["es","Español"],["pt","Português"],["fr","Français"],["de","Deutsch"],["it","Italiano"],
 ["tr","Türkçe"],["uk","Українська"],["kk","Қазақша"],["uz","Oʻzbekcha"],["zh","中文"],["ja","日本語"],["ar","العربية"]]
 .filter(l=>"__AVAIL__".split(",").includes(l[0]));
const L10N={lang:"ru",dict:null,orig:new WeakMap(),attr:new WeakMap()};
const CYR=/[А-Яа-яЁё]/,RUN=/[А-Яа-яЁё][А-Яа-яЁё ,;«»()\-–—]*[А-Яа-яЁё»)]|[А-Яа-яЁё]/g,TRA=["placeholder","title","aria-label"];
function pickLang(saved){if(saved)return saved;const n=(navigator.languages||[navigator.language||"ru"]).map(x=>String(x).toLowerCase().slice(0,2));
 for(const c of n)if(LANGS.some(l=>l[0]===c))return c;return "en"}
function tr(s){const D=L10N.dict;if(!D||!s||!CYR.test(s))return s;const k=s.replace(/\s+/g," ").trim(),v=D[k];
 if(v!==undefined){const a=s.match(/^\s*/)[0],b=s.match(/\s*$/)[0];return a+v+b}
 let ok=true;const r=s.replace(/\s+/g," ").replace(RUN,x=>{const t=D[x];if(t===undefined){ok=false;return x}return t});return ok?r:s}
const NOTR="textarea,pre,code,script,style,[translate=no],[contenteditable=true],.notr";
function trText(n){const p=n.parentElement;if(!p||p.closest(NOTR))return;const o=L10N.orig.get(n);
 let src=n.data;if(o&&n.data===o.t)src=o.o;const t=tr(src);
 if(t!==src||o){L10N.orig.set(n,{o:src,t});if(n.data!==t)n.data=t}}
function trAttrs(el){if(el.closest("[translate=no],.notr"))return;let m=L10N.attr.get(el);for(const a of TRA){if(!el.hasAttribute(a))continue;const cur=el.getAttribute(a);
  let src=cur;if(m&&m[a]&&m[a].t===cur)src=m[a].o;const t=tr(src);
  if(t!==src||(m&&m[a])){m=m||{};m[a]={o:src,t};L10N.attr.set(el,m);if(cur!==t)el.setAttribute(a,t)}}}
function trTree(root){if(!root)return;if(root.nodeType===3)return trText(root);if(root.nodeType!==1)return;
 if(root.matches&&root.matches("script,style"))return;trAttrs(root);
 const w=document.createTreeWalker(root,NodeFilter.SHOW_TEXT|NodeFilter.SHOW_ELEMENT);let n;
 while((n=w.nextNode()))n.nodeType===3?trText(n):trAttrs(n)}
let TROBS=null;
function startL10n(){if(TROBS)return;TROBS=new MutationObserver(rs=>{if(!L10N.dict)return;for(const r of rs){
  if(r.type==="childList")r.addedNodes.forEach(trTree);else if(r.type==="characterData")trText(r.target);else trAttrs(r.target)}});
 TROBS.observe(document.body,{subtree:true,childList:true,characterData:true,attributes:true,attributeFilter:TRA})}
async function setLang(code){L10N.lang=code;document.documentElement.lang=code;document.documentElement.dir=code==="ar"?"rtl":"ltr";
 const pack=async c=>{try{return await (await fetch("/i18n/"+c+".json")).json()}catch(x){return {}}};
 // строки, которых ещё нет в словаре языка, показываем по-английски, а не по-русски
 if(code==="ru")L10N.dict=null;else{const d=await pack(code);L10N.dict=code==="en"?d:Object.assign(await pack("en"),d);if(!Object.keys(L10N.dict).length)L10N.dict=null}
 if(!L10N.dict){const w=document.createTreeWalker(document.body,NodeFilter.SHOW_TEXT|NodeFilter.SHOW_ELEMENT);let n;
  while((n=w.nextNode())){if(n.nodeType===3){const o=L10N.orig.get(n);if(o&&n.data===o.t)n.data=o.o}
   else{const m=L10N.attr.get(n);if(m)for(const a in m)if(n.getAttribute(a)===m[a].t)n.setAttribute(a,m[a].o)}}
  L10N.orig=new WeakMap();L10N.attr=new WeakMap()}
 else trTree(document.body);
 startL10n()}
for(const f of["alert","confirm","prompt"]){const o=window[f].bind(window);window[f]=(m,...r)=>o(tr(String(m??"")),...r)}
const GC={};
const TY0={...TY},TYCVD={email:"#E69F00",phone:"#009E73",domain:"#56B4E9",ip:"#F0E442",account:"#D55E00",file:"#999999",person:"#CC79A7",
 org:"#0072B2",address:"#E69F00",wallet:"#D55E00",iban:"#009E73",hash:"#999999",imei:"#CC79A7",plate:"#56B4E9"};
function themeColors(){Object.assign(TY,document.documentElement.dataset.cvd==="1"?TYCVD:TY0);
 {const h=getComputedStyle(document.documentElement).getPropertyValue("--bg").trim(),m=h.match(/^#?([0-9a-f]{6})$/i);
  const L=m?(parseInt(m[1].slice(0,2),16)*.3+parseInt(m[1].slice(2,4),16)*.59+parseInt(m[1].slice(4,6),16)*.11)/255:0;document.documentElement.classList.toggle("console",L<.5)}
 const cs=getComputedStyle(document.documentElement),g=k=>cs.getPropertyValue(k).trim();
 Object.assign(GC,{edge:g("--g-edge"),edged:g("--g-edge-d"),edgeh:g("--g-edge-h"),lab:g("--g-lab"),labh:g("--g-lab-h"),ring:g("--g-ring")});
 TY.src=g("--tx")||"#f2f2f2";TY.plate=document.documentElement.dataset.theme==="light"||(document.documentElement.dataset.theme==="system"&&matchMedia("(prefers-color-scheme: light)").matches)?"#7a7a7a":"#e0e0e0";
 try{drawGraph()}catch(x){}}
function setTheme(t){document.documentElement.dataset.theme=t;themeColors()}
matchMedia("(prefers-color-scheme: light)").addEventListener("change",themeColors);
async function savePrefs(p){try{await aget("prefs",p)}catch(x){toast(x.message,"bad")}}
function langSelect(id,cls){return `<select id="${id}" class="${cls||""}" aria-label="Язык интерфейса" translate="no">${LANGS.map(([c,n])=>`<option value="${c}" ${c===L10N.lang?"selected":""}>${n}</option>`).join("")}</select>`}

const IC={file:'<path d="M14 3H6.5A1.5 1.5 0 0 0 5 4.5v15A1.5 1.5 0 0 0 6.5 21h11a1.5 1.5 0 0 0 1.5-1.5V8z"/><path d="M14 3v5h5M9 13h6M9 17h4"/>',
 tag:'<path d="M3.5 12.5V4.5a1 1 0 0 1 1-1h8l8.5 8.5-9 9z"/><circle cx="8.5" cy="8.5" r="1.5"/>',
 graph:'<circle cx="6" cy="6" r="2.5"/><circle cx="18" cy="9" r="2.5"/><circle cx="9" cy="18" r="2.5"/><path d="M8.4 6.6l7.2 1.8M6.8 8.4l1.5 7.2M16.3 10.9l-5.4 5.4"/>',
 clock:'<circle cx="12" cy="12" r="8.5"/><path d="M12 7.5V12l3 2"/>',
 audit:'<path d="M10 6.5h10M10 12h10M10 17.5h10"/><path d="M4 6.5l1.3 1.3L7.5 5.5M4 12l1.3 1.3 2.2-2.3M4 17.5l1.3 1.3 2.2-2.3"/>',
 tool:'<path d="M14.5 6.5a4 4 0 0 0-5.3 5.3L3.5 17.5l3 3 5.7-5.7a4 4 0 0 0 5.3-5.3l-2.6 2.6-2.5-.5-.5-2.5z"/>',
 target:'<circle cx="12" cy="12" r="8.5"/><circle cx="12" cy="12" r="4.5"/><circle cx="12" cy="12" r=".8"/>',
 drop:'<path d="M12 3.5s5.5 6 5.5 10.5a5.5 5.5 0 0 1-11 0C6.5 9.5 12 3.5 12 3.5z"/>',
 globe:'<circle cx="12" cy="12" r="8.5"/><path d="M3.5 12h17M12 3.5c2.3 2.5 3.5 5.3 3.5 8.5s-1.2 6-3.5 8.5c-2.3-2.5-3.5-5.3-3.5-8.5s1.2-6 3.5-8.5z"/>',
 pulse:'<path d="M3 12h4l2.5-6.5 5 13L17 12h4"/>',
 flask:'<path d="M9 3.5h6M10 3.5v6L5.2 17.8A2 2 0 0 0 7 20.5h10a2 2 0 0 0 1.8-2.7L14 9.5v-6M7.6 15h8.8"/>',
 phone:'<rect x="7" y="2.5" width="10" height="19" rx="2"/><path d="M11 18h2"/>',
 users:'<circle cx="9" cy="8" r="3"/><path d="M3 20c0-3.3 2.7-6 6-6s6 2.7 6 6M16 5a3 3 0 0 1 0 6M18 14.5c1.8.7 3 2.8 3 5.5"/>',
 msg:'<path d="M4 5h16v11H10l-5 4v-4H4z"/>',
 sliders:'<path d="M4 7h9M17 7h3M4 12h3M11 12h9M4 17h11M19 17h1"/><circle cx="15" cy="7" r="2"/><circle cx="9" cy="12" r="2"/><circle cx="17" cy="17" r="2"/>',
 out:'<path d="M14 4h4.5a1 1 0 0 1 1 1v14a1 1 0 0 1-1 1H14M10 8l-4 4 4 4M6 12h10"/>',
 down:'<path d="M7 10l5 5 5-5"/>',updown:'<path d="M8 9l4-4 4 4M8 15l4 4 4-4"/>',plus:'<path d="M12 5v14M5 12h14"/>',
 link:'<path d="M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1"/><path d="M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1"/>',
 search:'<circle cx="11" cy="11" r="6.5"/><path d="M20 20l-4.4-4.4"/>',
 more:'<circle cx="5.5" cy="12" r="1.2"/><circle cx="12" cy="12" r="1.2"/><circle cx="18.5" cy="12" r="1.2"/>',
 cross:'<circle cx="9" cy="12" r="5.5"/><circle cx="15" cy="12" r="5.5"/>',
 shield:'<path d="M12 3.5l7 2.8v5.2c0 4.3-3 7.6-7 9-4-1.4-7-4.7-7-9V6.3z"/>',
 chain:'<rect x="3.5" y="3.5" width="7" height="5" rx="1"/><rect x="13.5" y="15.5" width="7" height="5" rx="1"/><path d="M7 8.5v5a2 2 0 0 0 2 2h4.5"/>'};
const ico=n=>`<svg class="i" viewBox="0 0 24 24" aria-hidden="true">${IC[n]||""}</svg>`;
function icons(root){(root||document).querySelectorAll("svg[data-i]").forEach(v=>{v.setAttribute("viewBox","0 0 24 24");v.setAttribute("aria-hidden","true");v.innerHTML=IC[v.dataset.i]||"";v.removeAttribute("data-i")})}
icons();
const CASE_TABS=["pult","src","ents","graph","chain","time","audit"];
const TL={email:"Email",phone:"Телефон",domain:"Домен",ip:"IP",account:"Аккаунт",file:"Файл",person:"Человек",org:"Организация",address:"Адрес",wallet:"Кошелёк",iban:"Счёт IBAN",hash:"Хэш файла",imei:"IMEI",plate:"Госномер"};
let T=PAGE_T,ME=null,STARTED=false;
let cases=[],cur=null,st=null,tab="src",ef="all",eq="";
const host=u=>{try{return new URL(u).hostname.replace(/^www\./,"")}catch(e){return u}};
async function api(p,b){const r=await fetch("/api/"+p,{method:b?"POST":"GET",headers:{"X-Token":T,"Content-Type":"application/json"},
 body:b?JSON.stringify(b):undefined});const j=await r.json();
 if(r.status===401&&!p.startsWith("auth/")){showAuth();throw new Error("Войдите в аккаунт")}if(!r.ok)throw new Error(j.error||r.status);return j}
function toast(m,k){const t=document.createElement("div");t.className="toast "+(k||"");t.textContent=m;$("#toasts").append(t);
 setTimeout(()=>{t.classList.add("out");setTimeout(()=>t.remove(),400)},3600)}
async function undoToast(m){if(!cur)return;let last;try{last=(await api("trash?case="+cur.id))[0]}catch(x){}
 const t=document.createElement("div");t.className="toast ok undo";t.innerHTML=`<span>${esc(m)}</span><button class="ghost sm">Вернуть</button>`;$("#toasts").append(t);
 const kill=()=>{t.classList.add("out");setTimeout(()=>t.remove(),400)};const tm=setTimeout(kill,9000);
 t.querySelector("button").onclick=async()=>{clearTimeout(tm);kill();if(!last)return;try{await api("trash",{action:"restore",id:last.id});await refresh();if(tab==="chain")loadChain();toast("Возвращено","ok")}catch(x){toast(x.message,"bad")}}}
async function openTrash(){if(!cur)return;let L;try{L=await api("trash?case="+cur.id)}catch(x){return toast(x.message,"bad")}
 const KL={source:"источник",step:"шаг цепочки"};
 const b=modal("Корзина",`<div class="hint">Удалённые источники (вместе со снимками, вложениями и сущностями) и шаги цепочки. Вернуть можно в любой момент, пока корзина не очищена.</div>
  ${L.length?`<table class="t" style="margin-top:10px;width:100%"><thead><tr><th>Что</th><th>Название</th><th>Удалено</th><th></th></tr></thead><tbody>${L.map(x=>`<tr><td>${KL[x.kind]||x.kind}</td><td>${esc(x.label||"")}</td><td class="pmsg">${esc(x.ts)}</td>
   <td style="white-space:nowrap"><button class="ghost sm" data-rs="${x.id}">Вернуть</button> <button class="ghost sm danger hostonly" data-pg="${x.id}">Удалить навсегда</button></td></tr>`).join("")}</tbody></table>
   <div class="row hostonly" style="margin-top:12px"><button class="ghost danger" id="tpall">Очистить корзину</button></div>`:'<div class="empty" style="padding:24px"><b>Корзина пуста</b></div>'}`);
 b.onclick=async e=>{const t=e.target;try{
  if(t.dataset.rs){await api("trash",{action:"restore",id:+t.dataset.rs});await refresh();toast("Возвращено","ok");openTrash()}
  if(t.dataset.pg&&confirm("Удалить навсегда? Вернуть будет нельзя.")){await api("trash",{action:"purge",case:cur.id,id:+t.dataset.pg});openTrash()}
  if(t.id==="tpall"&&confirm("Очистить корзину кейса? Вернуть будет нельзя.")){await api("trash",{action:"purge",case:cur.id});openTrash()}}catch(x){toast(x.message,"bad")}}}
async function openSearch(q0){const b=modal("Поиск по всем кейсам",`<label class="field">${ico("search")}<input id="gsq" placeholder="Слово, email, домен, фраза из страницы…" value="${esc(q0||"")}" aria-label="Поиск по всем кейсам"></label>
  <div class="pmsg" style="margin-top:6px">Ищет в тексте сохранённых страниц, результатах инструментов, заметках, сущностях, цепочке и обсуждениях всех кейсов.</div><div id="gsr" class="gsr"></div>`);
 const inp=b.querySelector("#gsq"),out=b.querySelector("#gsr");let tm=0;
 const KL={source:"источник",entity:"сущность",step:"шаг цепочки",comment:"комментарий"};
 const hl=s=>esc(s).replace(/\x02/g,"<mark>").replace(/\x03/g,"</mark>");
 const run=async()=>{const q=inp.value.trim();if(q.length<2){out.innerHTML="";return}out.innerHTML='<div class="pmsg">Ищу…</div>';
  try{const r=await api("search?q="+encodeURIComponent(q));const by={};r.forEach(x=>(by[x.case_name]=by[x.case_name]||[]).push(x));
   out.innerHTML=r.length?Object.entries(by).map(([cn,xs])=>`<div class="gsc"><b>${esc(cn)}</b> <span class="pmsg">${xs.length}</span>${xs.map(x=>`<button class="gsi" data-c="${x.case}" data-k="${x.kind}" data-r="${x.ref}">
    <span class="kind">${KL[x.kind]||x.kind}</span><span class="gst">${hl(x.title)}</span><span class="gss">${hl(x.snippet)}</span></button>`).join("")}</div>`).join(""):'<div class="pmsg" style="margin-top:10px">Ничего не найдено</div>'}
  catch(x){out.innerHTML=`<div class="aerr">${esc(x.message)}</div>`}};
 inp.oninput=()=>{clearTimeout(tm);tm=setTimeout(run,300)};setTimeout(()=>inp.focus(),30);if(q0)run();
 out.onclick=async e=>{const it=e.target.closest(".gsi");if(!it)return;closeModal();const c=cases.find(x=>x.id===+it.dataset.c);
  if(c&&(!cur||cur.id!==c.id)){cur=c;SEL=null;SEEN=null;renderCases();await refresh()}const k=it.dataset.k,r=+it.dataset.r;
  if(k==="source"){SEL=r;setTab("src")}else if(k==="entity"){openDossier(r)}else if(k==="step"){setTab("chain")}else openDiscuss()}}
function num(el,to){const f=+el.dataset.v||0;el.dataset.v=to;const t0=performance.now();
 (function s(t){const p=Math.min(1,(t-t0)/850),e=1-Math.pow(1-p,3);el.textContent=Math.round(f+(to-f)*e);if(p<1)requestAnimationFrame(s)})(t0)}
function moveInk(){const b=$(".tab.on"),k=$("#ink");if(!b||!k)return;k.style.opacity=b.offsetParent?1:0;k.style.transform="translateY("+b.offsetTop+"px)"}
function setTab(t){tab=t;$$(".tab,.mnav button").forEach(b=>b.classList.toggle("on",b.dataset.t===t));
 document.body.classList.toggle("notcase",!CASE_TABS.includes(t));if(innerWidth<=820)scrollTo(0,0);
 $$(".panel").forEach(p=>p.classList.toggle("on",p.id==="p-"+t));moveInk();if(t==="graph")setTimeout(()=>{sizeCv();loops()},30);if(t==="time")renderTimeline();if(t==="chain")loadChain();if(t==="pult")pultOpen();
 if(t==="globe")setTimeout(()=>{globeOpen();loops()},30);if(t==="labs")labsOpen();if(t==="ct")ctOpen();loops()}
// циклы отрисовки графа и глобуса работают только на своей вкладке и в видимом окне
function loops(){if(tab==="graph"&&!GRAF)GRAF=requestAnimationFrame(tick);if(tab==="globe"&&GW&&!GV.raf){GV.last=performance.now();GV.raf=requestAnimationFrame(gTick)}}
document.addEventListener("visibilitychange",()=>{if(!document.hidden)loops()});
$$(".tab").forEach(b=>b.onclick=()=>setTab(b.dataset.t));
const MORE=[["pult","Пульт"],["chain","Цепочка расследования"],["time","Хронология"],["audit","Журнал аудита"],["radar","IP-радар"],["leaks","Утечки"],["globe","Глобус"],["ct","CT-поток"],["labs","XSS-лаборатория"]];
function moreMenu(x,y){showMenu(x,y,[["Разделы",null],...MORE.map(([t,l])=>[l,()=>setTab(t)]),["Кейс",null],
 ["Сравнить снимки",openCompare],["Проверить целостность",()=>$("#ver").click()],["Противоречия в датах",openContradictions],["Одинаковые картинки",openImageDupes],["Сценарии",openPlaybooks],["Гипотезы",openAch],["Якоря в блокчейне",openAnchors],
 ["ИИ-сводка",openAi],["Экспорт",()=>$("#rep").click()],["Обсуждение и задачи",()=>openDiscuss()],["Корзина",openTrash],["Ещё",null],["Тур по программе",()=>startTour(0)],...(GUEST?[]:[["Создать учебный кейс",makeDemo]]),
 ...(GUEST?[]:[["Поиск по всем кейсам",()=>openSearch()]]),
 ...(GUEST?[]:[["Пересечения кейсов",openIntersections],["Мониторинг бренда",openBrand],["Совместная работа",openCollab],["Настройки",openSettings]]),["Документы",openDocs],["Выйти",logout]])}
$("#mnav").onclick=e=>{const b=e.target.closest("button");if(!b)return;e.stopPropagation();
 if(b.dataset.t==="more"){const r=b.getBoundingClientRect();moreMenu(r.right-260,r.top-12)}else setTab(b.dataset.t)};
$("#mmore").onclick=e=>{e.stopPropagation();const r=e.currentTarget.getBoundingClientRect();moreMenu(r.right-260,r.bottom+6)};
$("#anb").onclick=e=>{e.stopPropagation();const r=e.currentTarget.getBoundingClientRect();
 showMenu(r.left,r.bottom+6,[["Анализ кейса",null],["Проверить целостность",()=>$("#ver").click()],["Сценарии: набор инструментов",openPlaybooks],
  ["Планы расследования",openTaskbooks],["Наблюдения",openWatches],["Матрица гипотез",openAch],["Когнитивные искажения",openBias],["Легенды аналитика",openPuppets],["Моя анонимность",openOpsec],["Проверка фото",openPhotoCheck],["Berkeley Protocol: чек-лист",openBerkeley],["Журнал передачи доказательств",openCustody],["Журнал использования ИИ",openAiLog],["Живы ли источники",openAlive],["Противоречия в датах",openContradictions],["Одинаковые картинки",openImageDupes],["Якоря в блокчейне",openAnchors],["ИИ-сводка",openAi],
  ["Белые пятна",()=>openMinds("spots")],["Сводный часовой пояс",()=>openMinds("tz")],["Детектор фермы",()=>openMinds("farm")],["Послужной список сайтов",()=>openMinds("track")],["Слепая проверка: сравнение",openBlind],
  ["Один человек?",openSame],["Шаблон почты по кейсу",openMailPattern],["Текст со скриншотов",openOcrCase],["Принять материалы от источника",openIntake]])};
function casePop(open){const p=$("#casepop");if(open==null)open=p.hidden;p.hidden=!open;$("#casesw").setAttribute("aria-expanded",open);if(open)setTimeout(()=>$("#ncase").focus(),30)}
$("#casesw").onclick=e=>{e.stopPropagation();casePop()};
$("#casepop").onclick=e=>e.stopPropagation();
document.addEventListener("click",()=>{if(!$("#casepop").hidden)casePop(false)});

function renderCases(){$("#cases").innerHTML=cases.map(c=>`<div class="case ${cur&&cur.id===c.id?"on":""}" data-id="${c.id}" role="button" tabindex="0">${esc(c.name)}</div>`).join("")||'<div class="hint" style="padding:8px 9px">Кейсов пока нет. Введите название ниже.</div>';
 $("#cname").textContent=cur?cur.name:"Нет кейса";$("#crumbc").textContent=cur?cur.name:"—";
 $("#csub").textContent=cur?`Кейс ${cases.indexOf(cur)+1} из ${cases.length}`:"создайте первый кейс"}
$("#cases").onclick=e=>{const d=e.target.closest(".case");if(d){cur=cases.find(c=>c.id==d.dataset.id);SEL=null;SENTER=true;SEEN=null;renderCases();casePop(false);refresh()}};
$("#cases").onkeydown=e=>{if(e.key==="Enter")e.target.click()};
async function loadCases(sel){cases=await api("cases");cur=cases.find(c=>c.id===sel)||cur||cases[0]||null;renderCases();if(cur)refresh();else render()}
$("#addc").onclick=async()=>{const n=$("#ncase").value.trim();if(!n)return $("#ncase").focus();try{const r=await api("case",{name:n});$("#ncase").value="";SEL=null;SENTER=true;SEEN=null;await loadCases(r.id);casePop(false);toast("Кейс создан","ok")}catch(e){toast(e.message,"bad")}};
$("#ncase").onkeydown=e=>{if(e.key==="Enter")$("#addc").click()};

async function refresh(){if(!cur)return;st=await api("state?case="+cur.id);render();
 if(GV.inited&&GV.L.cas.on&&GV.L.cas.cid!==cur.id){GV.L.cas.cid=cur.id;gLoad("cas")}}
let SEL=null,SF="all",SQ="",SENTER=true,SEEN=null,SLIM=400,ELIM=400;
const okSt=s=>String(s.status||"").startsWith("OK");
function stCls(s){const t=String(s.status||"");return !t.startsWith("OK")?"x":/TLS|не провер/i.test(t)?"w":""}
function stTxt(s){const t=String(s.status||""),m=t.match(/\b([1-5]\d\d)\b/);return t.startsWith("OK")?(m?m[1]:"OK")+(stCls(s)==="w"?" · TLS?":""):(m?m[1]:t.slice(0,18))}
function srcTitle(s){if(s.kind==="tool"){const tn=(TOOLS.find(t=>t.id===s.tool)||{}).tn||s.tool;return tn+(s.query?": "+s.query:"")}return s.title||host(s.url)}
const relBars=n=>`<span class="rel" aria-label="надёжность ${n} из 5">${[1,2,3,4,5].map(k=>`<i class="${k<=n?"f":""}"></i>`).join("")}</span>`;
function render(){
 if(!st||!cur){$("#p-src").classList.add("only");$("#p-src").innerHTML='<div class="empty"><b>Нет активного кейса</b>Создайте кейс, чтобы начать собирать доказательства.<br><button class="btn" onclick="casePop(true)">Создать кейс</button></div>';
  $("#pill").className="pill";$("#pill").textContent="";["c-src","c-ents"].forEach(id=>$("#"+id).textContent="");return}
 const E=st.entities,multi=E.filter(e=>e.src.length>1).length,avg=E.length?Math.round(E.reduce((a,e)=>a+e.conf,0)/E.length):0;
 num($("#n1"),st.sources.length);num($("#n2"),E.length);num($("#n3"),multi);num($("#n4"),avg);
 $("#c-src").textContent=st.sources.length||"";$("#c-ents").textContent=E.length||"";
 const i=st.integrity,good=!i.snap_bad&&i.chain;$("#pill").className="pill "+(good?"ok":"bad");
 $("#pill").innerHTML=good?`<b>Журнал цел</b>${st.audit.length} записей`:`<b>Целостность нарушена</b>проверьте снимки`;
 renderSrc();
 renderEnts();
 $("#tl").innerHTML=st.audit.map((a,i)=>`<div class="ev2" style="--i:${Math.min(i,20)}"><b>${esc(a.action)}</b> <span style="color:var(--mu)">${esc(a.ts)}</span><br>${esc(a.detail)}<br><small>${esc(a.hash)}</small></div>`).join("")||'<div class="empty"><b>Журнал пуст</b>Здесь появится каждое действие с кейсом.</div>';
 buildGraph();moveInk();if(tab==="pult")pultOpen();if(tab==="time")renderTimeline();if(tab==="chain"||CHAIN_CASE!==cur.id)loadChain()}
function renderSrc(){const P=$("#p-src"),S=st.sources;
 if(!S.length){P.classList.add("only");P.innerHTML='<div class="empty"><b>Источников пока нет</b>Вставьте URL в поле сверху и нажмите «Архивировать» или сохраните в кейс результат инструмента.</div>';return}
 P.classList.remove("only");
 const fresh=new Set(SEEN?S.filter(s=>!SEEN.has(s.id)).map(s=>s.id):[]);SEEN=new Set(S.map(s=>s.id));if(fresh.size)SEL=Math.max(...fresh);
 const nt=S.filter(s=>s.kind==="tool").length,q=SQ.toLowerCase();
 const L=[...S].reverse().filter(s=>(SF==="all"||(SF==="tool")===(s.kind==="tool"))&&(!q||(srcTitle(s)+" "+s.url+" "+s.sha256).toLowerCase().includes(q)));
 if(!S.some(s=>s.id===SEL))SEL=(L[0]||S[S.length-1]).id;
 const keep=document.activeElement&&document.activeElement.id==="sq"?document.activeElement.selectionStart:null;
 P.innerHTML=`<div class="slist"><div class="sbar"><div class="segs" role="tablist">${[["all","Все",S.length],["page","Страницы",S.length-nt],["tool","Инструменты",nt]].map(([k,l,n])=>`<button data-sf="${k}" class="${SF===k?"on":""}">${l}<span>${n}</span></button>`).join("")}</div>
  <label class="field">${ico("search")}<input id="sq" placeholder="Адрес, заголовок или хэш" value="${esc(SQ)}" aria-label="Фильтр источников"></label></div>
  <table class="srcs ${SENTER?"enter":""}"><colgroup><col><col style="width:118px"><col style="width:160px" class="c-sha"><col style="width:96px"></colgroup>
  <thead><tr><th>Источник</th><th>Статус</th><th class="c-sha">SHA-256</th><th>Надёжность</th></tr></thead><tbody>${L.slice(0,SLIM).map((s,k)=>`<tr data-sid="${s.id}" class="${s.id===SEL?"on":""}${fresh.has(s.id)?" new":""}" style="--i:${Math.min(k,14)}" tabindex="0">
  <td><div class="ti">${esc(srcTitle(s))}${s.kind==="tool"?'<span class="kind">инструмент</span>':""}${s.monitor?'<span class="kind">мониторинг</span>':""}${s.copy_of?`<span class="kind" title="Копия текста источника #${s.copy_of}">копия #${s.copy_of}</span>`:""}${markBadge("source",s.id)}</div><div class="u">${esc(s.kind==="tool"?(s.fetched||""):s.url)}</div></td>
  <td><span class="st ${stCls(s)}"><i></i>${esc(stTxt(s))}</span></td>
  <td class="sh c-sha">${s.sha256?esc(s.sha256.slice(0,8)+"…"+s.sha256.slice(-8)):"—"}</td><td class="c-rel">${relBars(s.reliability||0)}</td></tr>`).join("")||'<tr><td colspan="4" style="text-align:center;color:var(--mu);padding:28px">Ничего не найдено</td></tr>'}
  ${L.length>SLIM?`<tr><td colspan="4" style="text-align:center;padding:12px"><button class="ghost" data-smore>Показать ещё ${Math.min(500,L.length-SLIM)} · всего ${L.length}</button></td></tr>`:""}</tbody></table></div>
  <section class="det" id="det">${detail(S.find(s=>s.id===SEL))}</section>`;
 SENTER=false;
 if(keep!=null){const n=$("#sq");n.focus();n.setSelectionRange(keep,keep)}}
function detail(s){if(!s)return"";const tool=s.kind==="tool",ok=okSt(s);
 const shot=(s.att||[]).find(a=>a.kind==="screenshot");
 const ents=st.entities.filter(e=>e.src.includes(s.id)).slice(0,10);
 return `<div class="dh"><b>${esc(srcTitle(s))}</b>${tool?`<span class="u2">${esc(s.url)}</span>`:`<a href="${esc(s.url)}" target="_blank" rel="noopener noreferrer">${esc(s.url)}</a>`}
  ${s.found_on?`<span class="badge" style="margin-top:6px">найдено на #${s.found_on}</span> `:""}${s.parent_id?`<span class="badge" style="margin-top:6px">версия #${s.parent_id}</span> `:""}${s.monitor?`<span class="badge mon" style="margin-top:6px">проверка каждые ${s.monitor.interval} мин · изменений: ${s.monitor.changes}</span>`:""}</div>
  ${shot?`<a class="shot" target="_blank" href="/snapshot/${encodeURIComponent(shot.file)}?t=${T}"><img src="/snapshot/${encodeURIComponent(shot.file)}?t=${T}" alt="Скриншот страницы" loading="lazy"></a>`:""}
  <div class="dsec"><dl class="kv2">
   <dt>Номер</dt><dd>#${s.id}</dd><dt>Архивировано</dt><dd>${esc(s.fetched)}</dd>
   <dt>Ответ</dt><dd class="${ok?(stCls(s)==="w"?"wn":""):"bd"}">${esc(s.status)}</dd><dt>Размер</dt><dd>${(s.size/1024).toFixed(1)} KB</dd>
   <dt>SHA-256</dt><dd class="mono sha" data-c="${esc(s.sha256)}" title="Скопировать">${esc(s.sha256||"нет снимка")}</dd>
   ${s.versions?`<dt>Версии</dt><dd>${s.versions}</dd>`:""}
   ${(s.att||[]).filter(a=>a.kind!=="screenshot").map(a=>`<dt>${ATL[a.kind]||a.kind}</dt><dd>${esc(a.note||a.kind)}</dd>`).join("")}
  </dl></div>
  ${ents.length?`<div class="dsec"><div class="cap" style="padding:0 0 6px">Найдено в источнике</div>${ents.map(e=>`<span class="tagx" title="${esc(e.value)}"><em>${esc(TL[e.type]||e.type)}</em>${esc(e.value)}</span>`).join("")}</div>`:""}
  ${s.copy_of?`<div class="dsec"><div class="flag warn">Текст почти совпадает с источником #${s.copy_of} (сходство ${s.copy_sim}%). Для достоверности они считаются одним источником.</div></div>`:""}
  ${ctxOf(s)?`<div class="dsec"><div class="cap" style="padding:0 0 6px">Условия сбора</div><dl class="kv2">${Object.entries(ctxOf(s)).map(([k,v])=>`<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join("")}</dl></div>`:""}
  <div class="dsec"><div class="cap" style="padding:0 0 6px">Метка</div>${markBar("source",s.id)}</div>
  <div class="dsec"><div class="cap" style="padding:0 0 6px">Надёжность источника</div>
   <div class="seg" data-id="${s.id}">${[1,2,3,4,5].map(n=>`<button data-r="${n}" class="${n<=s.reliability?"on":""}" aria-label="Надёжность ${n}">${n}</button>`).join("")}</div>
   <input class="note" data-id="${s.id}" placeholder="Заметка к источнику" value="${esc(s.note)}" aria-label="Заметка"></div>
  <div class="dact">
  ${s.snapshot?`<a class="ghost" target="_blank" href="/snapshot/${encodeURIComponent(s.snapshot)}?t=${T}">${tool?"JSON":"Снимок"}</a>`:""}
  ${(s.att||[]).map(a=>`<a class="ghost" target="_blank" title="SHA-256 ${esc(a.sha256)}" href="/snapshot/${encodeURIComponent(a.file)}?t=${T}">${ATL[a.kind]||a.kind}</a>`).join("")}
  ${!tool&&ok&&!(s.att||[]).some(a=>a.kind==="screenshot")?`<button class="ghost cap" data-id="${s.id}">Снять экран</button>`:""}
  ${!tool?`<button class="ghost w5b" data-id="${s.id}" title="Кто, что, где, когда, зачем — статус проверки">Карточка 5W</button>`:""}
  <button class="ghost dsc" data-id="${s.id}" title="Комментарии к этому источнику">Обсудить</button>
  ${!tool?`<button class="ghost insp" data-id="${s.id}" title="Сверка часов, DNS, маршрут, TLS, снимки, окно времени и протокол с приложениями">Протокол осмотра</button>`:""}
  ${!tool&&String(s.url).startsWith("https")?`<button class="ghost tlsw" data-id="${s.id}" title="Сохранить цепочку сертификатов сервера сейчас и проверить её в журналах CT">TLS-свидетель</button>`:""}
  ${!tool?`<button class="ghost qte" data-id="${s.id}" title="Фраза проверяется по снимку и становится шагом цепочки">Цитата</button>`:""}
  ${!tool?`<button class="ghost trk" data-host="${esc(hostOf(s.final_url||s.url))}" title="Как этот сайт вёл себя во всех ваших кейсах">Послужной список</button>`:""}
  ${!tool?`<button class="ghost qtool" data-tool="erased" data-id="${s.id}" title="Что убирали со страницы между версиями в архиве и сейчас">Стёртое</button>`:""}
  ${!tool?`<button class="ghost qtool" data-tool="hidden_data" data-id="${s.id}" title="Комментарии в коде, скрытые поля, данные для скриптов, метатеги">Скрытые данные</button>`:""}
  ${!tool?`<button class="ghost qtool" data-tool="multiview" data-id="${s.id}" title="Страница глазами разных посетителей: ПК, телефон, робот, Tor">Мультиракурс</button>`:""}
  ${shot?`<button class="ghost stmp" data-id="${s.id}" title="Хэш, время, адрес и QR-код впекаются в угол скриншота">Штамп улики</button>`:""}
  ${shot?`<button class="ghost rdx" data-id="${s.id}" title="Закрасить лица, номера и имена — оригинал сохранится">Скрыть фрагменты</button>`:""}
  ${!tool&&ok&&!(s.att||[]).some(a=>a.kind==="video")?`<button class="ghost vid" data-id="${s.id}" title="Скачать видео со страницы и сохранить как доказательство">Сохранить видео</button>`:""}
  ${!tool?`<button class="ghost xarc" data-id="${s.id}" title="Internet Archive и archive.today">Внешние архивы</button>`:""}
  ${!tool&&ok?`<button class="ghost exp" data-id="${s.id}">Обойти ссылки</button>`:""}
  ${!tool&&ok&&!(s.att||[]).some(a=>a.kind==="witness")?`<button class="ghost wit" data-id="${s.id}" title="Internet Archive сохранит страницу сейчас, Provenio сравнит его копию со своей">Свидетель</button>`:""}
  ${!tool&&!s.parent_id?`<button class="ghost mon ${s.monitor?"on":""}" data-id="${s.id}">${s.monitor?"Слежу":"Следить"}</button>`:""}
  ${s.monitor?`<button class="ghost chk" data-id="${s.id}">Проверить сейчас</button>`:""}
  ${s.versions||s.parent_id?`<button class="ghost vers" data-id="${s.id}">Версии</button>`:""}
  <button class="ghost chn" data-id="${s.id}">В цепочку</button><button class="ghost del" data-id="${s.id}">Удалить</button></div>`}
$("#p-src").oninput=e=>{if(e.target.id==="sq"){SQ=e.target.value;renderSrc()}};
$("#p-src").onkeydown=e=>{const r=e.target.closest("tr[data-sid]");if(r&&(e.key==="Enter"||e.key===" ")){e.preventDefault();r.click()}
 if(r&&(e.key==="ArrowDown"||e.key==="ArrowUp")){e.preventDefault();const n=e.key==="ArrowDown"?r.nextElementSibling:r.previousElementSibling;
  if(n&&n.dataset.sid){SEL=+n.dataset.sid;renderSrc();const m=$(`tr[data-sid="${SEL}"]`);m&&m.focus()}}};
$("#p-src").onclick=async e=>{
 if(e.target.closest("[data-smore]")){SLIM+=500;renderSrc();return}
 const sf=e.target.closest("[data-sf]");if(sf){SF=sf.dataset.sf;SLIM=400;renderSrc();return}
 const tr=e.target.closest("tr[data-sid]");if(tr&&!e.target.closest("a,button")){SEL=+tr.dataset.sid;renderSrc();const m=$(`tr[data-sid="${SEL}"]`);m&&m.focus({preventScroll:true});
  if(innerWidth<=820)$("#det").scrollIntoView({behavior:matchMedia("(prefers-reduced-motion:reduce)").matches?"auto":"smooth",block:"start"});return}
 const b=e.target.closest("button,.sha")||e.target;
 if(b.classList.contains("chn")){const s=st.sources.find(x=>x.id===+b.dataset.id);if(s)chainFrom({kind:"source",ref:s.id,title:srcTitle(s)});return}
 if(b.classList.contains("wit")){b.classList.add("loading");try{const r=await api("witness",{id:b.dataset.id});const f=await waitJob(r.id);
  toast(f.state==="done"?`Архив-свидетель: ${f.result.verdict||"сохранено"}${f.result.similarity!=null?" ("+f.result.similarity+"%)":""}`:"Свидетель не получен: "+(f.error||""),f.state==="done"?"ok":"bad")}catch(x){toast(x.message,"bad")}refresh();return}
 if(b.classList.contains("cap")){b.classList.add("loading");try{const r=await api("capture",{id:b.dataset.id});const f=await waitJob(r.id);
  toast(f.state==="done"&&f.result.added?"Скриншот сохранён как доказательство":"Не удалось снять экран: "+(f.error||"браузер не ответил"),f.state==="done"&&f.result.added?"ok":"bad")}catch(x){toast(x.message,"bad")}refresh();return}
 if(b.classList.contains("exp")){openExpand(+b.dataset.id);return}
 if(b.classList.contains("w5b")){open5W(+b.dataset.id);return}
 if(b.classList.contains("trk")){try{modal("Послужной список: "+b.dataset.host,fmtAny(await api("minds?kind=track&case="+cur.id+"&host="+encodeURIComponent(b.dataset.host))))}catch(x){toast(x.message,"bad")}return}
 if(b.classList.contains("qtool")){const s=st.sources.find(x=>x.id===+b.dataset.id);if(s)quickTool(b.dataset.tool,s.final_url||s.url,b);return}
 if(b.classList.contains("insp")){const s=st.sources.find(x=>x.id===+b.dataset.id);if(s)runInspection(s.final_url||s.url);return}
 if(b.classList.contains("tlsw")){b.classList.add("loading");try{const r=await api("tls_witness",{id:b.dataset.id});modal("TLS-свидетель",fmtAny(r));refresh()}catch(x){toast(x.message,"bad")}b.classList.remove("loading");return}
 if(b.classList.contains("qte")){const t=prompt("Точная фраза со страницы (будет проверена по снимку):");if(!t)return;
  try{const q=await api("quote",{case:cur.id,id:b.dataset.id,text:t});toast("Цитата подтверждена снимком и добавлена в цепочку","ok");refresh();if(tab==="chain")loadChain()}catch(x){toast(x.message,"bad")}return}
 if(b.classList.contains("stmp")){const s=st.sources.find(x=>x.id===+b.dataset.id);if(s)stampShot(s);return}
 if(b.classList.contains("dsc")){const x=st.sources.find(z=>z.id===+b.dataset.id);openDiscuss({kind:"source",id:"s"+b.dataset.id,label:x?srcTitle(x):"#"+b.dataset.id});return}
 if(b.classList.contains("rdx")){const s=st.sources.find(x=>x.id===+b.dataset.id),sh=(s.att||[]).find(a=>a.kind==="screenshot");if(sh)openRedact(s.id,sh.file,sh.sha256);return}
 if(b.classList.contains("vid")){b.classList.add("loading");try{const r=await api("save_video",{id:b.dataset.id});const f=await waitJob(r.id);
  const ok_=f.state==="done"&&f.result["Сохранено"].length;modal(ok_?"Видео сохранено":"Видео не сохранено",fmtAny(f.result||{"Ошибка":f.error}))}catch(x){toast(x.message,"bad")}refresh();return}
 if(b.classList.contains("xarc")){const s=st.sources.find(x=>x.id===+b.dataset.id);b.classList.add("loading");
  try{const r=await api("job",{name:"ext_archives",q:s.final_url||s.url,case:cur.id,autosave:1});const f=await waitJob(r.id);
   modal("Внешние архивы",f.state==="done"?fmtAny(f.result):`<div class="flag bad">${esc(f.error||"ошибка")}</div>`)}catch(x){toast(x.message,"bad")}refresh();return}
 if(b.classList.contains("mon")){const id=b.dataset.id;const r=b.getBoundingClientRect();
  showMenu(r.left,r.bottom+4,[["Следить за изменениями страницы",null],...[[15,"каждые 15 минут"],[60,"каждый час"],[360,"каждые 6 часов"],[1440,"раз в сутки"]].map(([m,l])=>[l,async()=>{await api("monitor",{id,interval:m});toast("Мониторинг включён: "+l,"ok");refresh()}]),
   ["Выключить мониторинг",async()=>{await api("monitor",{id,interval:0});toast("Мониторинг выключен","ok");refresh()}],
   ["Проверка идёт, пока Provenio открыт",null]]);return}
 if(b.classList.contains("chk")){b.classList.add("loading");try{const r=await api("monitor_check",{id:b.dataset.id});
  toast(r.changed?"Страница изменилась — сохранена новая версия":r.changed===false?"Изменений нет":"Не удалось проверить: "+r.status,r.changed?"ok":r.changed===false?"":"bad")}catch(x){toast(x.message,"bad")}refresh();return}
 if(b.classList.contains("vers")){openVersions(+b.dataset.id);return}
 if(b.dataset.r){await api("rel",{id:b.parentNode.dataset.id,reliability:+b.dataset.r});await refresh()}
 else if(b.classList.contains("del")){if(confirm("Удалить источник? Его можно будет вернуть из корзины.")){await api("delete",{id:b.dataset.id});await refresh();undoToast("Источник удалён")}}
 else if(b.classList.contains("sha")&&b.dataset.c){navigator.clipboard&&navigator.clipboard.writeText(b.dataset.c);toast("SHA-256 скопирован","ok")}};
$("#p-src").onchange=async e=>{if(e.target.classList.contains("note")){await api("note",{id:e.target.dataset.id,note:e.target.value});toast("Заметка сохранена","ok");refresh()}};

function renderEnts(){const types=[...new Set(st.entities.map(e=>e.type))];renderEntExtras();
 const mcount=k=>(st.marks||[]).filter(m=>m.kind==="entity"&&m.status===k).length;
 $("#chips").innerHTML=["all",...types].map(t=>`<span class="fc ${ef===t?"on":""}" data-t="${t}">${t==="all"?"Все":TL[t]||t} ${t==="all"?st.entities.length:st.entities.filter(e=>e.type===t).length}</span>`).join("")+
 Object.entries(MKL).map(([k,v])=>mcount(k)?`<span class="fc ${ef==="m:"+k?"on":""}" data-t="m:${k}">${v} ${mcount(k)}</span>`:"").join("")+
 '<input id="eq" placeholder="Поиск сущности" aria-label="Поиск сущности" value="'+esc(eq)+'">';
 const L=st.entities.filter(e=>(ef==="all"||e.type===ef||(ef.startsWith("m:")&&(markOf("entity",e.id)||{}).status===ef.slice(2)))&&e.value.toLowerCase().includes(eq)).sort((a,b)=>b.conf-a.conf);
 $("#ents").innerHTML=(L.slice(0,ELIM).map((e,i)=>{const g=e.conf>=75?"var(--ok)":e.conf>=45?"var(--warn)":"var(--bad)";
 return `<div class="ent" data-id="${e.id}" style="--i:${Math.min(i,25)}"><span class="dot" style="background:${TY[e.type]}"></span><span style="color:var(--mu)">${TL[e.type]||e.type}</span>
 <span class="ev" title="${esc(e.value)}">${(e.other||[]).length?`<span class="badge" title="Также в кейсах: ${esc(e.other.join(", "))}">ещё в ${e.other.length}</span> `:""}${esc(e.value)} ${markBadge("entity",e.id)}</span><div class="bar"><i data-w="${e.conf}" style="background:${g}"></i></div><b>${e.conf}%</b><span style="color:var(--mu)">${e.src.length} ист.</span></div>`}).join("")||`<div class="empty">${st.entities.length?"Ничего не найдено":"<b>Сущностей пока нет</b>Email, телефоны, домены, IP и аккаунты появятся здесь после архивации страниц."}</div>`)+
  (L.length>ELIM?`<button class="ghost" data-emore style="margin:12px auto;display:block">Показать ещё ${Math.min(500,L.length-ELIM)} · всего ${L.length}</button>`:"");
 requestAnimationFrame(()=>requestAnimationFrame(()=>$$(".bar i").forEach(b=>b.style.width=b.dataset.w+"%")));
 const q=$("#eq");if(q)q.oninput=()=>{eq=q.value.toLowerCase();const p=q.selectionStart;renderEnts();const n=$("#eq");n.focus();n.setSelectionRange(p,p)}}
$("#chips").onclick=e=>{const c=e.target.closest(".fc");if(c){ef=c.dataset.t;ELIM=400;renderEnts()}};
$("#ents").onclick=e=>{if(e.target.closest("[data-emore]")){ELIM+=500;renderEnts();return}const r=e.target.closest(".ent");if(r)openDossier(+r.dataset.id)};

/* ---------- граф с физикой ---------- */
/* ---------- граф связей 3.3: выбор узла с карточкой, фильтры, поиск, фокус ----------
   Физика: отталкивание только между соседями по сетке, граф остывает и замирает.
   Рисование пакетами. Размер узла — число связей. Подписи появляются по мере приближения. */
const cv=$("#cv"),cx=cv.getContext("2d"),G={nodes:[],edges:[],drag:null,hover:null,sel:null,alpha:0,view:{k:1,x:0,y:0},
 cap:200,total:0,fit:true,pan:null,hide:new Set(),min2:false,focus:null,hidden:new Set()};
let W=0,H=0,dpr=Math.min(window.devicePixelRatio||1,2);
const uiZ=()=>parseFloat(getComputedStyle(document.documentElement).getPropertyValue("--z"))||1;
function applyZoom(z){document.documentElement.style.setProperty("--z",z);dpr=Math.min((window.devicePixelRatio||1)*uiZ(),3);
 try{sizeCv()}catch(x){}try{gSize()}catch(x){}try{moveInk()}catch(x){}}
function sizeCv(){W=cv.clientWidth;H=cv.clientHeight;cv.width=Math.round(W*dpr);cv.height=Math.round(H*dpr);drawGraph()}
window.addEventListener("resize",()=>{sizeCv();moveInk()});
function egoSet(){if(!G.focus||!st)return null;const keep=new Set([G.focus]),srcOf=new Map(st.entities.map(e=>[e.id,e.src]));
 if(G.focus[0]==="e"){const src=srcOf.get(+G.focus.slice(1))||[];src.forEach(i=>keep.add("s"+i));
  st.entities.forEach(e=>{if(e.src.some(i=>src.includes(i)))keep.add("e"+e.id)})}
 else{const sid=+G.focus.slice(1);st.entities.forEach(e=>{if(e.src.includes(sid)){keep.add("e"+e.id);e.src.forEach(i=>keep.add("s"+i))}})}
 return keep}
const fts=s=>Date.parse(String(s.fetched||"").replace(" UTC","Z").replace(" ","T"))||0;
function buildGraph(){if(!st)return;const old=new Map(G.nodes.map(n=>[n.id,n])),idx=new Map(),ego=egoSet();
 const okSrc=G.until?new Set(st.sources.filter(s=>fts(s)<=G.until).map(s=>s.id)):null;
 const c0=G.nodes.length?null:{x:(W||800)/2,y:(H||500)/2},spread=Math.max(240,Math.sqrt(st.entities.length+st.sources.length)*40);
 const mk=(id,t,l,ref)=>{const o=old.get(id),base=c0||{x:(W/2-G.view.x)/G.view.k,y:(H/2-G.view.y)/G.view.k};
  const n=o?Object.assign(o,{t,l,ref}):{id,t,l,ref,x:base.x+(Math.random()-.5)*spread,y:base.y+(Math.random()-.5)*spread,vx:0,vy:0,age:0};idx.set(id,n);return n};
 let E=[...st.entities].filter(e=>!G.hide.has(e.type)&&!G.hidden.has("e"+e.id)&&(!G.min2||e.src.length>1)&&(!ego||ego.has("e"+e.id))&&(!okSrc||e.src.some(i=>okSrc.has(i)))&&(G.showDropped||(markOf("entity",e.id)||{}).status!=="discarded"));
 E.sort((a,b)=>b.src.length-a.src.length||b.conf-a.conf);G.total=E.length;if(G.cap&&!ego)E=E.slice(0,G.cap);
 const used=new Set(E.flatMap(e=>e.src));
 const nodes=st.sources.filter(s=>(!ego||ego.has("s"+s.id))&&!G.hidden.has("s"+s.id)&&(!okSrc||okSrc.has(s.id))&&(used.has(s.id)||!E.length||!G.min2)).map(s=>mk("s"+s.id,"src",host(s.url)+" #"+s.id,s)),edges=[];
 E.forEach(e=>{const n=mk("e"+e.id,e.type,e.value,e);nodes.push(n);e.src.forEach(i=>{const a=idx.get("s"+i);if(a&&(!okSrc||okSrc.has(i)))edges.push([a,n])})});
 for(const n of nodes)n.deg=0;for(const[a,b]of edges){a.deg++;b.deg++}
 const fresh=nodes.some(n=>!old.has(n.id));G.nodes=nodes;G.edges=edges;if(G.sel&&!idx.has(G.sel.id))G.sel=null;else if(G.sel)G.sel=idx.get(G.sel.id);
 if(fresh)G.alpha=Math.max(G.alpha,G.until?.6:1);if(!old.size||ego&&!G.until)G.fit=true;if(G.noBar)graphTimeLabel();else graphBar();graphSide();loops();drawGraph()}
function graphSpan(){const t=st.sources.map(fts).filter(Boolean);return t.length?[Math.min(...t),Math.max(...t)]:null}
function graphTimeLabel(){const l=$("#gtl"),c=$("#gbar .gcnt");const n=G.nodes.filter(x=>x.t==="src").length;
 if(l)l.textContent=G.until?`на ${new Date(G.until).toISOString().slice(0,16).replace("T"," ")} · источников ${n}`:"все даты";
 if(c)c.textContent=`${G.nodes.length-n} сущностей`}
let GPLAY=0;function graphPlay(){const sp=graphSpan();if(!sp)return;if(GPLAY){clearInterval(GPLAY);GPLAY=0;G.until=null;buildGraph();return}
 let k=0;G.until=sp[0];G.noBar=true;buildGraph();G.noBar=false;graphBar();
 GPLAY=setInterval(()=>{k++;G.until=sp[0]+(sp[1]-sp[0])*k/40;const r=$("#gtr");if(r)r.value=Math.round(k/40*1000);G.noBar=true;buildGraph();G.noBar=false;
  if(k>=40){clearInterval(GPLAY);GPLAY=0;G.until=null;graphBar()}},150)}
const rad=n=>(n.t==="src"?6:3.5)+Math.min(8,Math.sqrt(n.deg||0)*1.7);
function graphStep(){const N=G.nodes,a=G.alpha,R=110,R2=R*R,grid=new Map(),key=(x,y)=>x*73856093^y*19349663;
 for(const n of N){const k=key(Math.floor(n.x/R),Math.floor(n.y/R));let c=grid.get(k);if(!c)grid.set(k,c=[]);c.push(n)}
 let cxm=0,cym=0;for(const n of N){cxm+=n.x;cym+=n.y}cxm/=N.length||1;cym/=N.length||1;
 for(const n of N){n.age=Math.min(1,n.age+.05);const gx=Math.floor(n.x/R),gy=Math.floor(n.y/R);
  for(let i=-1;i<=1;i++)for(let j=-1;j<=1;j++){const c=grid.get(key(gx+i,gy+j));if(!c)continue;
   for(const m of c){if(m===n)continue;let dx=n.x-m.x,dy=n.y-m.y,d2=dx*dx+dy*dy;if(d2>R2)continue;if(d2<.01){dx=Math.random()-.5;dy=Math.random()-.5;d2=.5}
    const f=900*a/(d2+40);n.vx+=dx*f;n.vy+=dy*f}}
  n.vx+=(cxm-n.x)*.0025*a;n.vy+=(cym-n.y)*.0025*a}
 for(const[s,e]of G.edges){const dx=e.x-s.x,dy=e.y-s.y,d=Math.hypot(dx,dy)||1,f=(d-70)*.04*a/d;s.vx+=dx*f*.3;s.vy+=dy*f*.3;e.vx-=dx*f;e.vy-=dy*f}
 for(const n of N){if(n===G.drag){n.vx=n.vy=0;continue}n.vx*=.55;n.vy*=.55;n.x+=Math.max(-30,Math.min(30,n.vx));n.y+=Math.max(-30,Math.min(30,n.vy))}
 G.alpha*=N.length>1500?.93:.975}
function graphFit(quiet){const N=G.nodes;if(!N.length||!W)return;let x0=1e9,y0=1e9,x1=-1e9,y1=-1e9;
 for(const n of N){x0=Math.min(x0,n.x);y0=Math.min(y0,n.y);x1=Math.max(x1,n.x);y1=Math.max(y1,n.y)}
 const side=G.sel?300:0,k=Math.max(.15,Math.min(2.2,Math.min((W-side-80)/((x1-x0)||1),(H-140)/((y1-y0)||1))));
 G.view={k,x:(W-side)/2-(x0+x1)/2*k,y:(H+40)/2-(y0+y1)/2*k};if(!quiet)drawGraph()}
function neigh(n){const s=new Set();if(!n)return s;s.add(n);for(const[a,b]of G.edges){if(a===n)s.add(b);else if(b===n)s.add(a)}return s}
function drawGraph(){if(!W)return;const v=G.view,hv=G.hover||G.sel,N=G.nodes;
 cx.setTransform(dpr,0,0,dpr,0,0);cx.clearRect(0,0,W,H);cx.setTransform(dpr*v.k,0,0,dpr*v.k,dpr*v.x,dpr*v.y);
 const near=neigh(hv);
 const vx0=-v.x/v.k-40,vy0=-v.y/v.k-40,vx1=(W-v.x)/v.k+40,vy1=(H-v.y)/v.k+40,inV=n=>n.x>vx0&&n.x<vx1&&n.y>vy0&&n.y<vy1,big=N.length>1500;
 cx.lineWidth=1/v.k;cx.strokeStyle=hv?GC.edged:GC.edge;cx.beginPath();
 for(const[a,b]of G.edges){if(big&&!inV(a)&&!inV(b))continue;cx.moveTo(a.x,a.y);cx.lineTo(b.x,b.y)}cx.stroke();
 if(hv){cx.strokeStyle=GC.edgeh;cx.lineWidth=1.5/v.k;cx.beginPath();for(const[a,b]of G.edges)if(a===hv||b===hv){cx.moveTo(a.x,a.y);cx.lineTo(b.x,b.y)}cx.stroke()}
 const by={};for(const n of N)(by[n.t]||(by[n.t]=[])).push(n);
 for(const dim of[true,false])for(const t in by){cx.fillStyle=TY[t]||"#999";cx.globalAlpha=dim?.16:1;cx.beginPath();let any=false;
  for(const n of by[t]){if(!!(hv&&!near.has(n))!==dim||(big&&!inV(n)))continue;any=true;const r=rad(n)*Math.max(.2,1-Math.pow(1-n.age,3));
   if(t==="src")cx.rect(n.x-r,n.y-r,r*2,r*2);else{cx.moveTo(n.x+r,n.y);cx.arc(n.x,n.y,r,0,6.2832)}}
  if(any)cx.fill()}
 cx.globalAlpha=1;cx.lineWidth=1.6/v.k;cx.strokeStyle=GC.ring;
 for(const n of[G.sel,G.hover])if(n){cx.beginPath();cx.arc(n.x,n.y,rad(n)+4/v.k,0,6.2832);cx.stroke()}
 const fs=11.5/v.k,all=v.k>=1.35&&N.length<4000,bigk=v.k>=.7;cx.font=`${fs}px Segoe UI,sans-serif`;cx.textAlign="center";
 for(const n of N){const show=near.has(n)||all||(bigk&&n.deg>=4)||(n.t==="src"&&N.length<120);if(!show||!inV(n))continue;
  cx.fillStyle=near.has(n)&&hv?GC.labh:GC.lab;cx.fillText(n.l.length>36?n.l.slice(0,35)+"…":n.l,n.x,n.y+rad(n)+fs*1.2)}
 if(PEERS.length)drawPeers(v)}
const toWorld=(sx,sy)=>[(sx-G.view.x)/G.view.k,(sy-G.view.y)/G.view.k];
function nearest(x,y){let b=null,bd=1e9;const pad=(matchMedia("(pointer:coarse)").matches?20:8)/G.view.k;
 for(const n of G.nodes){const lim=rad(n)+pad,dx=n.x-x,dy=n.y-y;if(Math.abs(dx)>lim||Math.abs(dy)>lim)continue;const d=Math.hypot(dx,dy);if(d<lim&&d<bd){b=n;bd=d}}return b}
const pt=e=>{const r=cv.getBoundingClientRect(),z=r.width/(cv.clientWidth||r.width)||1;return[(e.clientX-r.left)/z,(e.clientY-r.top)/z]};
let downAt=null;
cv.onpointerdown=e=>{const[sx,sy]=pt(e),[x,y]=toWorld(sx,sy);downAt=[e.clientX,e.clientY];G.drag=nearest(x,y);
 if(G.drag){cv.style.cursor="grabbing";G.fit=false}else{G.pan={sx,sy,x:G.view.x,y:G.view.y};cv.style.cursor="grabbing"}
 cv.setPointerCapture&&cv.setPointerCapture(e.pointerId)};
window.addEventListener("pointerup",e=>{const n=G.drag,wasPan=G.pan;G.drag=null;G.pan=null;cv.style.cursor="grab";
 const click=downAt&&Math.hypot(e.clientX-downAt[0],e.clientY-downAt[1])<5;downAt=null;if(!click)return;
 if(n)graphSelect(n);else if(wasPan&&G.sel){G.sel=null;graphSide();drawGraph()}});
cv.onpointermove=e=>{const[sx,sy]=pt(e),[x,y]=toWorld(sx,sy);
 if(G.pan){G.view.x=G.pan.x+sx-G.pan.sx;G.view.y=G.pan.y+sy-G.pan.sy;G.fit=false;drawGraph();return}
 if(G.drag&&downAt&&Math.hypot(e.clientX-downAt[0],e.clientY-downAt[1])>=5){G.drag.x=x;G.drag.y=y;G.alpha=Math.max(G.alpha,.12);loops();return}
 const h=nearest(x,y);if(h!==G.hover){G.hover=h;cv.style.cursor=h?"pointer":"grab";if(!GRAF)drawGraph()}};
cv.onpointerleave=()=>{if(G.hover){G.hover=null;if(!GRAF)drawGraph()}};
cv.addEventListener("wheel",e=>{e.preventDefault();const[sx,sy]=pt(e),v=G.view,k=Math.max(.1,Math.min(6,v.k*Math.exp(-e.deltaY*.0015)));
 v.x=sx-(sx-v.x)*k/v.k;v.y=sy-(sy-v.y)*k/v.k;v.k=k;G.fit=false;if(!GRAF)drawGraph()},{passive:false});
cv.ondblclick=e=>{const[sx,sy]=pt(e);const n=nearest(...toWorld(sx,sy));if(n)graphFocus(n.id);else graphFit()};
function graphCenter(n){const k=Math.max(G.view.k,1.2),side=300;G.view={k,x:(W-side)/2-n.x*k,y:H/2-n.y*k};drawGraph()}
function graphSelect(n,center){G.sel=n;graphSide();if(center)graphCenter(n);else drawGraph()}
function graphFocus(id){G.focus=G.focus===id?null:id;G.fit=true;buildGraph()}
/* --- панель над графом: поиск, фильтры, счётчик --- */
function graphBar(){const el=$("#gbar");if(!el||!st)return;const types=[...new Set(st.entities.map(e=>e.type))];
 const shown=G.nodes.filter(n=>n.t!=="src").length;
 el.innerHTML=`<label class="field gs">${ico("search")}<input id="gsearch" placeholder="Найти на графе" aria-label="Найти на графе" value="${esc(G.q||"")}"></label>
  <div class="gf">${types.map(t=>`<button class="fc ${G.hide.has(t)?"":"on"}" data-gt="${t}"><i style="background:${TY[t]}"></i>${esc(TL[t]||t)}</button>`).join("")}
  <button class="fc ${G.min2?"on":""}" data-g2="1" title="Только сущности, которые нашлись в двух и более источниках">2+ источника</button></div>
  <span class="gcnt">${G.focus?"Фокус: окружение одного узла":G.total>shown?`Показано ${shown} из ${G.total}`:`${shown} сущностей`}</span>
  ${G.focus?`<button class="ghost" data-gx="focus">Выйти из фокуса</button>`:""}
  ${(st.marks||[]).some(m=>m.kind==="entity"&&m.status==="discarded")?`<button class="ghost" data-gx="dropped">${G.showDropped?"Скрыть отброшенные":"Показать отброшенные"}</button>`:""}
  ${G.hidden.size?`<button class="ghost" data-gx="unhide">Вернуть скрытые (${G.hidden.size})</button>`:""}
  ${!G.focus&&G.total>200?`<button class="ghost" data-gx="all">${G.cap?"Показать все":"Только 200 главных"}</button>`:""}
  <button class="ghost" data-gx="fit">По размеру</button>
  ${(()=>{const sp=graphSpan();if(!sp||sp[1]-sp[0]<60000)return"";const v=G.until?Math.round((G.until-sp[0])/(sp[1]-sp[0])*1000):1000;
   return `<span class="gtime"><button class="ghost" data-gx="play">${GPLAY?"Стоп":"Воспроизвести"}</button><input type="range" id="gtr" min="0" max="1000" value="${v}" aria-label="Время"><span id="gtl"></span></span>`})()}`;
 icons(el);graphTimeLabel()}
$("#gbar").onclick=e=>{const b=e.target.closest("button");if(!b)return;
 if(b.dataset.gt){G.hide.has(b.dataset.gt)?G.hide.delete(b.dataset.gt):G.hide.add(b.dataset.gt);G.fit=true;buildGraph()}
 else if(b.dataset.g2){G.min2=!G.min2;G.fit=true;buildGraph()}
 else if(b.dataset.gx==="fit")graphFit();
 else if(b.dataset.gx==="all"){G.cap=G.cap?0:200;G.fit=true;buildGraph()}
 else if(b.dataset.gx==="focus")graphFocus(G.focus);
 else if(b.dataset.gx==="unhide"){G.hidden.clear();buildGraph()}
 else if(b.dataset.gx==="play")graphPlay()
 else if(b.dataset.gx==="dropped"){G.showDropped=!G.showDropped;buildGraph()}};
$("#gbar").oninput=e=>{if(e.target.id!=="gtr")return;const sp=graphSpan();if(!sp)return;const v=+e.target.value;
 G.until=v>=1000?null:sp[0]+(sp[1]-sp[0])*v/1000;G.noBar=true;buildGraph();G.noBar=false};
$("#gbar").onkeydown=e=>{if(e.target.id!=="gsearch"||e.key!=="Enter")return;const q=e.target.value.trim().toLowerCase();G.q=e.target.value;if(!q)return;
 let n=G.nodes.find(n=>n.l.toLowerCase().includes(q));
 if(!n){const ent=st.entities.find(x=>x.value.toLowerCase().includes(q));if(ent){G.focus="e"+ent.id;buildGraph();n=G.nodes.find(x=>x.id==="e"+ent.id)}}
 if(n)graphSelect(n,true);else toast("На графе такого нет","bad")};
/* --- карточка выбранного узла --- */
function graphSide(){const el=$("#gside");if(!el)return;const n=G.sel;el.hidden=!n;if(!n)return;
 const nb=[...neigh(n)].filter(x=>x!==n);
 const list=(arr,lab)=>arr.length?`<div class="cap" style="padding:10px 0 4px">${lab} · ${arr.length}</div>`+arr.slice(0,40).map(x=>
  `<button class="gitem" data-gn="${x.id}"><i style="background:${TY[x.t]}"></i><span>${esc(x.l)}</span></button>`).join(""):"";
 if(n.t==="src"){const s=n.ref;
  el.innerHTML=`<div class="gsh"><span class="kind">источник</span><button class="x" data-gc="close" aria-label="Закрыть"></button></div>
   <b class="gst">${esc(srcTitle(s))}</b><div class="u2">${esc(s.url)}</div>
   <div class="gmeta">#${s.id} · ${esc(s.fetched)} · надёжность ${s.reliability}/5</div>
   <div class="gacts"><button class="btn" data-gc="opensrc">Открыть источник</button><button class="ghost" data-gc="focus">${G.focus===n.id?"Выйти из фокуса":"Фокус"}</button>
   <button class="ghost" data-gc="chain">В цепочку</button><button class="ghost" data-gc="discuss">Обсудить</button><button class="ghost" data-gc="hide">Скрыть</button></div>${list(nb,"Найдено в источнике")}`}
 else{const e=n.ref,srcs=nb.filter(x=>x.t==="src"),rel=new Set();
  for(const s of srcs)for(const x of neigh(s))if(x!==n&&x.t!=="src")rel.add(x);
  el.innerHTML=`<div class="gsh"><span class="kind">${esc(TL[e.type]||e.type)}</span><button class="x" data-gc="close" aria-label="Закрыть"></button></div>
   <b class="gst">${esc(e.value)}</b>
   <div class="gmeta">достоверность ${e.conf}% · источников ${e.src.length}${(e.other||[]).length?` · ещё в кейсах: ${esc(e.other.join(", "))}`:""}</div>
   <div class="gacts"><button class="btn" data-gc="tools">Инструменты</button><button class="ghost" data-gc="dossier">Досье</button>
   <button class="ghost" data-gc="focus">${G.focus===n.id?"Выйти из фокуса":"Фокус"}</button><button class="ghost" data-gc="chain">В цепочку</button>
   <button class="ghost" data-gc="copy">Копировать</button><button class="ghost" data-gc="discuss">Обсудить</button><button class="ghost" data-gc="hide">Скрыть</button></div>
   ${list(srcs,"Где найдено")}${list([...rel],"Связано через общие источники")}`}
 icons(el)}
$("#gside").onclick=e=>{const it=e.target.closest("[data-gn]");if(it){const n=G.nodes.find(x=>x.id===it.dataset.gn);if(n)graphSelect(n,true);return}
 const b=e.target.closest("[data-gc]");if(!b||!G.sel)return;const n=G.sel,a=b.dataset.gc;
 if(a==="close"){G.sel=null;graphSide();drawGraph()}
 else if(a==="tools"){const r=b.getBoundingClientRect();e.stopPropagation();pivotMenu(n,r.left,r.bottom+4)}
 else if(a==="dossier")openDossier(n.ref.id);
 else if(a==="focus")graphFocus(n.id);
 else if(a==="copy"){navigator.clipboard&&navigator.clipboard.writeText(n.ref.value||n.ref.url);toast("Скопировано","ok")}
 else if(a==="discuss")openDiscuss({kind:n.t==="src"?"source":"entity",id:n.id,label:n.l})
 else if(a==="hide"){G.hidden.add(n.id);G.sel=null;buildGraph()}
 else if(a==="opensrc"){SEL=n.ref.id;setTab("src")}
 else if(a==="chain")chainFrom(n.t==="src"?{kind:"source",ref:n.ref.id,title:srcTitle(n.ref)}:{kind:"entity",ref:n.ref.id,title:`${TL[n.ref.type]||n.ref.type}: ${n.ref.value}`})};
let GRAF=0;function tick(){if(tab!=="graph"||!W||document.hidden||modalOpen()){GRAF=0;return}
 if(G.alpha>.015||G.drag){graphStep();if(G.fit&&G.alpha<.5)graphFit(1);drawGraph();GRAF=requestAnimationFrame(tick)}
 else{GRAF=0;if(G.fit){graphFit();G.fit=false}drawGraph()}}

/* =================== ПИВОТЫ (Maltego-подобно) =================== */
const PIVOTS={
 domain:["site_recon","dns","whois","subdomains_multi","takeover","tech_cve","harvester","lookalikes","phishing","tracking","third_party","domain_history","reputation","leaks","email_sec","spf_tree","dnssec","cert_sans","wayback_urls","wayback_params","secrets"],
 ip:["ip_radar","ip_info","internetdb","greynoise","passive_dns","asn","reputation","reverse_dns","reverse_ip"],
 email:["email_profile","email_gravatar","email_pgp","email_github","email_to_username","email_provider","email_disposable","leaks","email_dorks","reputation"],
 phone:["phone_profile","phone_messengers","phone_dorks","phone_spam","phone_formats","phone_time"],
 account:["username","github","telegram","telegram_profile","steam","keybase","gravatar_user"],
 person:["name_variants","name_translit","username_gen","wikidata"],org:["lei","wikidata","cert_org"],
 wallet:["crypto","crypto_alt"],hash:["hashlookup"],imei:["imei"]};
function pivotMenu(n,x,y){
 if(n.t==="src"){const s=st.sources.find(s=>"s"+s.id===n.id);if(s&&s.snapshot)window.open("/snapshot/"+encodeURIComponent(s.snapshot)+"?t="+T,"_blank");return}
 const e=st.entities.find(e=>"e"+e.id===n.id);if(!e)return;
 let q=e.value,list=PIVOTS[e.type]||[];
 if(e.type==="account"){const[net,name]=e.value.split(":");q=name;list=net==="github"?["github","username"]:net==="telegram"?["telegram","username"]:["username"]}
 if(e.type==="email")list=list.concat([["domain",e.value.split("@")[1]]]);
 const items=[[`${TL[e.type]||e.type}: ${e.value}`,null],["Досье сущности",()=>openDossier(e.id)]];
 if(e.type==="ip")items.push(["Показать на глобусе",()=>{setTab("globe");setTimeout(()=>globeFindIp(e.value),200)}]);
 for(const it of list){if(Array.isArray(it)){const v=it[1];PIVOTS.domain.slice(0,5).forEach(id=>{const t=TOOLS.find(t=>t.id===id);items.push([`${t.tn} → ${v}`,()=>runPivot(id,v,e)])});continue}
  const t=TOOLS.find(t=>t.id===it);if(t)items.push([t.tn,()=>runPivot(it,q,e)])}
 items.push(["Копировать значение",()=>{navigator.clipboard&&navigator.clipboard.writeText(e.value);toast("Скопировано","ok")}]);
 showMenu(x,y,items)}
async function runPivot(id,q,e){if(!cur)return;const t=TOOLS.find(t=>t.id===id);
 toast(`${t.tn}: ${q} — запущено, результат попадёт в кейс`);
 try{const r=await api("job",{name:id,q,case:cur.id,autosave:1,pivot:[e.type,e.value]});
  const fin=await waitJob(r.id);
  if(fin.state==="done"){toast(`${t.tn}: готово, новых связей: ${fin.saved?fin.saved.entities:0}`,"ok");if(fin.saved)chainAuto(e,t,q,fin.saved);refresh()}
  else toast(`${t.tn}: ${fin.error||fin.state}`,"bad")}catch(x){toast(x.message,"bad")}}
async function waitJob(id,cb){for(;;){await new Promise(r=>setTimeout(r,450));const s=await api("job_status?id="+id);if(cb)cb(s);if(s.state!=="running")return s}}

/* =================== МЕНЮ И МОДАЛЬНЫЕ ОКНА =================== */
function closeMenu(){$$(".menu").forEach(m=>m.remove())}
function showMenu(x,y,items){closeMenu();const m=document.createElement("div");m.className="menu";
 items.forEach(([l,fn])=>{if(!fn){const h=document.createElement("div");h.className="mh";h.textContent=l;m.append(h);return}
  const b=document.createElement("button");b.textContent=l;b.onclick=()=>{closeMenu();fn()};m.append(b)});
 document.body.append(m);const r={width:m.offsetWidth,height:m.offsetHeight};
 const Z=uiZ();m.style.left=Math.max(8,Math.min(x/Z,innerWidth/Z-r.width-10))+"px";m.style.top=Math.max(8,Math.min(y/Z,innerHeight/Z-r.height-10))+"px";
 setTimeout(()=>document.addEventListener("click",closeMenu,{once:true}),0)}
function modal(title,html){closeModal();const bg=document.createElement("div");bg.className="modal-bg";
 bg.innerHTML=`<div class="modal"><h3>${title}<button class="x" title="Закрыть" aria-label="Закрыть"></button></h3><div class="mb">${html}</div></div>`;
 bg.onclick=e=>{if(e.target===bg||e.target.classList.contains("x"))closeModal()};document.body.append(bg);
 bg.querySelector(".modal").setAttribute("role","dialog");bg.querySelector(".modal").setAttribute("aria-modal","true");
 setTimeout(()=>{const f=bg.querySelector(".mb input,.mb select,.mb textarea,.mb button");(f||bg.querySelector(".x")).focus({preventScroll:true})},40);
 return bg.querySelector(".mb")}
function closeModal(){$$(".modal-bg").forEach(m=>m.remove());loops()}
document.addEventListener("keydown",e=>{if(e.key!=="Tab")return;const m=[...document.querySelectorAll(".modal-bg")].pop();if(!m)return;
 const f=[...m.querySelectorAll("button,a[href],input,select,textarea,[tabindex]")].filter(x=>!x.disabled&&x.offsetParent);if(!f.length)return;
 const a=f[0],z=f[f.length-1];if(e.shiftKey&&document.activeElement===a){e.preventDefault();z.focus()}else if(!e.shiftKey&&document.activeElement===z){e.preventDefault();a.focus()}});
const modalOpen=()=>!!document.querySelector(".modal-bg");
document.addEventListener("keydown",e=>{if(e.key==="Escape"){closeModal();closeMenu()}});

/* =================== ХРОНОЛОГИЯ =================== */
async function renderTimeline(){if(!cur){$("#tline").innerHTML="";return}
 const [ev,ctr]=await Promise.all([api("timeline?case="+cur.id),api("contradictions?case="+cur.id).catch(()=>[])]);
 setTimeout(()=>{const t=$("#tline");if(t&&ctr.length&&!t.querySelector(".ctrbox")){const d=document.createElement("div");d.className="flag warn ctrbox";d.style.marginLeft="-22px";
  d.innerHTML=`<b>Найдено противоречий в датах: ${ctr.length}</b> <button class="ghost" style="margin-left:8px">Показать</button>`;d.querySelector("button").onclick=openContradictions;t.prepend(d)}},0);
 const K={archive:"архив",tool:"инструмент",fact:"факт"};
 $("#tline").classList.toggle("lanesmode",TLMODE==="lanes"&&!!ev.length);if(TLMODE==="lanes"&&ev.length){$("#tline").innerHTML=tlSwitch()+lanesView(ev);return}
 $("#tline").innerHTML=ev.length?tlSwitch()+`<div class="toolnote" style="margin-left:-24px">Хронология собирается автоматически: даты архивации, даты публикации со страниц и даты из результатов инструментов
  (регистрация домена, выпуск сертификатов, первые снимки Wayback, создание аккаунтов…). Зелёные точки — факты, белые — результаты инструментов.</div>`+
  ev.map((e,i)=>`<div class="ev2 ${e.kind}" style="--i:${Math.min(i,20)}"><span class="d">${esc(e.date)}</span> <span class="badge" style="margin-left:6px">${K[e.kind]||e.kind}</span> <span style="color:var(--mu)">#${e.source}</span><br>${esc(e.label)}</div>`).join("")
  :'<div class="empty"><b>Хронология пуста</b>Добавьте источники или сохраните в кейс результаты инструментов (например «Хронология домена» или WHOIS)</div>'}

/* =================== ВЕРСИИ И СРАВНЕНИЕ =================== */
async function openVersions(id){const v=await api("versions?id="+id);
 const opts=v.map(x=>`<option value="${x.id}">#${x.id} · ${esc(x.fetched)} · ${esc(x.status)}</option>`).join("");
 const b=modal("Версии страницы и сравнение",`<div class="row"><select id="va">${opts}</select><span>→</span><select id="vb">${opts}</select><button class="btn" id="vgo">Сравнить</button></div><div id="vres" style="margin-top:14px"></div>`);
 if(v.length>1){b.querySelector("#va").value=v[v.length-2].id;b.querySelector("#vb").value=v[v.length-1].id}
 b.querySelector("#vgo").onclick=()=>showDiff(b.querySelector("#va").value,b.querySelector("#vb").value,b.querySelector("#vres"));
 if(v.length>1)b.querySelector("#vgo").click()}
function openCompare(){if(!st||st.sources.length<2)return toast("Нужно минимум два источника","bad");
 const opts=st.sources.map(s=>`<option value="${s.id}">#${s.id} · ${esc((s.kind==="tool"?""+s.tool+": "+s.query:(s.title||s.url)).slice(0,70))}</option>`).join("");
 const b=modal("Сравнение двух снимков",`<div class="hint" style="margin-bottom:10px">Сравнивается видимый текст страниц (или JSON результатов инструментов): что удалено, что добавлено.</div>
  <div class="row"><select id="va">${opts}</select><span>→</span><select id="vb">${opts}</select><button class="btn" id="vgo">Сравнить</button></div><div id="vres" style="margin-top:14px"></div>`);
 b.querySelector("#vb").selectedIndex=1;b.querySelector("#vgo").onclick=()=>showDiff(b.querySelector("#va").value,b.querySelector("#vb").value,b.querySelector("#vres"))}
async function showDiff(a,bb,el){el.innerHTML='<div class="prog ind"><i></i></div>';
 try{const d=await api(`diff?a=${a}&b=${bb}`);
  el.innerHTML=`<div class="row" style="margin-bottom:10px"><span class="chip ok">+${d.added} добавлено</span><span class="chip bad">−${d.removed} удалено</span><span class="pill">сходство ${d.similarity}%</span></div>`+
  (d.added||d.removed?d.lines.map(l=>`<div class="dl ${l.op}">${l.op==="add"?"+ ":l.op==="del"?"− ":"  "}${esc(l.text)}</div>`).join(""):'<div class="empty" style="padding:30px">Тексты совпадают</div>')}
 catch(x){el.innerHTML=`<span style="color:var(--bad)">${esc(x.message)}</span>`}}

/* =================== ИНСТРУМЕНТЫ =================== */
const TOOLS=[
 {id:"attribution",cat:"Разведка организации",tn:"Один оператор: атрибуция доменов",td:"Список доменов → кластеры «один хозяин»: общие ID аналитики, сертификаты, favicon, IP, NS/MX, регистрация, похожая вёрстка — с объяснением каждой связи",ph:"phish-1.com\nphish-2.net\n…",area:1,wide:1},
 {id:"exposure",cat:"Информационная безопасность",tn:"Ваш цифровой след (самоаудит)",td:"Что любой узнает о вашей организации без взлома: почта, сайт, поддомены, порты и CVE, утечки, метаданные документов, архив. Оценка и чек-лист «что закрыть»",ph:"company.com  (и email через пробел)",wide:1},
 {id:"pattern",cat:"OSINT: люди",tn:"Ритм жизни",td:"Тепловая карта активности → часовой пояс, сон, будни/выходные, аномальные недели. github:ник · reddit:ник · bsky:handle · @user@instance (Mastodon) — или вставьте свои временные метки",ph:"github:torvalds  ·  или список дат/unix-времени",area:1,wide:1},
 {id:"magic",cat:"Утилиты",tn:"Магия декодирования (как CyberChef)",td:"Сам подберёт цепочку: base64/32/58, hex, URL, ROT/Цезарь, XOR с перебором ключа, gzip/zlib, Морзе, JWT… Ручной рецепт: первая строка «recipe: b64 > gunzip > xor:0x2a»",ph:"вставьте непонятную строку",area:1,wide:1,file:1},
 {id:"tg_link",cat:"Telegram и Discord",tn:"Разбор ссылки Telegram",td:"Любая ссылка t.me и tg://: ID закрытого чата из t.me/c/, превью инвайта без вступления, прокси, стикеры, параметры start",ph:"https://t.me/…"},
 {id:"tg_bot_card",cat:"Telegram и Discord",tn:"Карточка чата (Bot API)",td:"Постоянный ID канала или группы, описание, связанный чат обсуждения, число участников — через ваш бот",ph:"@channel"},
 {id:"tg_deleted",cat:"Telegram и Discord",tn:"Удалённые посты",td:"Пропуски в нумерации постов канала и их копии в Internet Archive",ph:"@channel 20"},
 {id:"tg_ads",cat:"Telegram и Discord",tn:"Рекламная сеть канала",td:"Маркировка erid и ИНН рекламодателей, рекламируемые каналы; несколько каналов — общие рекламодатели",ph:"@канал1, @канал2"},
 {id:"tg_history",cat:"Telegram и Discord",tn:"Прежние имена канала",td:"Названия и описания канала по годам из Internet Archive и ссылки на каталоги с историей",ph:"@channel"},
 {id:"tg_catalogs",cat:"Telegram и Discord",tn:"Каталоги каналов",td:"TGStat, Telemetr, Tlgrm, Combot, Lyzem: динамика подписчиков, упоминания, похожие каналы",ph:"@channel или тема"},
 {id:"tg_reposts",cat:"Telegram и Discord",tn:"Карта репостов",td:"Откуда каналы берут посты и кого упоминают: источники репостов и связи между каналами",ph:"@канал1, @канал2 | 10"},
 {id:"narrative",cat:"Telegram и Discord",tn:"Распространение нарратива",td:"Фраза в публичных каналах по времени: кто опубликовал первым, кто репостнул, кто скопировал за минуты; плюс новости GDELT",ph:"фраза | @канал1, @канал2, @канал3"},
 {id:"discord_invite",cat:"Telegram и Discord",tn:"Разбор инвайта Discord",td:"Сервер, его ID и дата создания, число участников, кто пригласил и когда создан его аккаунт — официальный API без входа",ph:"discord.gg/abc123"},
 {id:"discord_widget",cat:"Telegram и Discord",tn:"Виджет сервера Discord",td:"Если виджет включён: участники в сети, их игры и активность, голосовые каналы, постоянный инвайт",ph:"ID сервера"},
 {id:"discord_links",cat:"Telegram и Discord",tn:"Разбор ссылок и ID Discord",td:"Ссылки на вложения, аватары, сообщения и любые ID → точное время создания аккаунта, канала, сообщения, загрузки файла",ph:"ссылки cdn.discordapp.com, discord.com/channels/…, ID"},
 {id:"discord_user",cat:"Telegram и Discord",tn:"Профиль Discord по ID",td:"Логин, имя, аватар, баннер, значки, дата создания — через вашего бота (официальный API)",ph:"ID пользователя"},
 {id:"discord_catalogs",cat:"Telegram и Discord",tn:"Каталоги серверов Discord",td:"Disboard, Top.gg, Discadia, Discord.me, DiscordServers — готовый поиск",ph:"название, тема или ID сервера"},
 {id:"secrets_offline",cat:"Telegram и Discord",tn:"Вебхуки и токены из вредоносов",td:"Офлайн-разбор строк или файла: ID и дата создания вебхуков, токенов Discord и ботов Telegram. Никаких обращений по ним",ph:"текст строк или путь к файлу"},
 {id:"id_traces",cat:"Telegram и Discord",tn:"Где всплывал ID или ник",td:"Ваши кейсы, GitHub и Intelligence X по вашим ключам, готовые запросы к поисковикам; дата создания по ID",ph:"ID Discord/Telegram или ник"},
 {id:"craft",cat:"Место и транспорт",tn:"Самолёты и суда",td:"Борт по коду ICAO, регистрации или позывному: тип, владелец, фото, где сейчас. Судно по MMSI (флаг) или IMO (проверка номера)",ph:"RA-73155 · 4b1805 · AFL1234 · 273123456 · IMO 9321483"},
 {id:"flight_check",cat:"Место и транспорт",tn:"Проверка рейса",td:"Маршрут по номеру рейса и сверка с городом, где человек якобы был; ссылки на историю по датам",ph:"SU1234 | Sochi"},
 {id:"vin_plate",cat:"Место и транспорт",tn:"VIN и номера",td:"VIN: страна, производитель, модельный год, контрольная цифра, данные NHTSA. Номер РФ, Казахстана, Беларуси, Украины → регион",ph:"VIN из 17 знаков или А123ВС777"},
 {id:"text_geolocate",cat:"Место и транспорт",tn:"Геолокация по тексту",td:"Адреса, города, индексы и телефоны из текста → точки на карте и страны",ph:"текст поста, объявления, переписки"},
 {id:"country_hints",cat:"Место и транспорт",tn:"Подсказчик страны",td:"Буквы алфавита, письменность, валюта, домены, телефонные коды и приметы (сторона движения, номера, столбы) → вероятные страны",ph:"надписи с фото и описание деталей"},
 {id:"shadow_height",cat:"Место и транспорт",tn:"Высота по тени",td:"Место, время и длина тени → высота объекта и направление тени. Или пропорция двух теней в одном кадре",ph:"55.75, 37.62 | 2025-06-21 09:00 | 1.6"},
 {id:"cadastre",cat:"Место и транспорт",tn:"Кадастровая карта",td:"Участок или здание по кадастровому номеру РФ: адрес, площадь, категория, стоимость (НСПД)",ph:"77:01:0001001:1001"},
 {id:"wigle",cat:"Место и транспорт",tn:"WiGLE: где видели Wi-Fi",td:"Сеть по имени (SSID) или MAC роутера (BSSID): координаты, город, когда видели. Нужен ваш ключ WiGLE",ph:"Ivanov_Home или 00:11:22:33:44:55"},
 {id:"video_frames",cat:"Место и транспорт",tn:"Кадры из видео",td:"Ключевые кадры при смене сцены — для поиска по картинке. Файл на компьютере или прямая ссылка на .mp4/.webm",ph:"C:/путь/к/видео.mp4 или https://…/video.mp4"},
 {id:"ocr_image",cat:"Место и транспорт",tn:"Текст с картинки",td:"Windows OCR на этом компьютере: текст, почты, телефоны, ники и подсказки страны. Все скриншоты кейса — «Анализ → Текст со скриншотов»",ph:"C:/путь/к/скриншоту.png"},
 {id:"usdt_trace",cat:"Деньги и даркнет",tn:"USDT в TRON и TON",td:"Баланс, оборот и главные контрагенты по USDT. Для TON — имя кошелька, метки мошенничества, купленные ники и номера Telegram. Ник @name → кошелёк владельца на Fragment",ph:"T… · EQ…/UQ… · @username"},
 {id:"paste_mentions",cat:"Деньги и даркнет",tn:"Упоминания в пастах",td:"Intelligence X (раздел паст), GitHub-код (по вашему токену) и готовые запросы к 14 сайтам паст",ph:"почта, ник, домен или фраза"},
 {id:"intelx_search",cat:"Деньги и даркнет",tn:"Intelligence X",td:"Поиск по вашему ключу: пасты, даркнет, архивы, WHOIS. Из баз утечек — только источник и дата, без содержимого",ph:"почта, домен, IP, кошелёк"},
 {id:"onion_search",cat:"Деньги и даркнет",tn:"Поиск .onion",td:"Адрес .onion: есть ли в индексе Ahmia, что на странице (через ваш Tor), ссылки на другие .onion. Слова — поиск Ahmia в браузере",ph:"адрес.onion или слова"},
 {id:"org_docs",cat:"Организации",tn:"Документы организации",td:"PDF и офисные файлы домена из Internet Archive: авторы (логины сотрудников), программы, даты, пути к папкам",ph:"example.com"},
 {id:"subdomain_gallery",cat:"Организации",tn:"Галерея поддоменов",td:"Живые поддомены с уменьшенными скриншотами, заголовками и серверами — видно панели входа и тестовые стенды",ph:"example.com"},
 {id:"siblings",cat:"Организации",tn:"Сайты-братья",td:"Сравнение 2–6 сайтов: одинаковая вёрстка, общий IP и NS, общие почты, телефоны и соцсети",ph:"site1.ru, site2.ru, site3.com"},
 {id:"internal_leaks",cat:"Организации",tn:"Внутренние адреса в публичном коде",td:"Скрипты сайта: внутренние домены, частные IP, стенды, облачные хранилища, карты исходников и похожие на ключи строки (маской)",ph:"https://example.com"},
 {id:"job_intel",cat:"Организации",tn:"Вакансии как разведка",td:"Вакансии hh.ru, Greenhouse и Lever: стек технологий, отделы, города, динамика найма",ph:"Название работодателя или greenhouse:слаг"},
 {id:"cis_registry",cat:"Организации",tn:"Реестры СНГ",td:"ЕГРЮЛ/ЕГРИП (Россия) по ИНН или названию, stat.gov.kz по БИН, ЕГР Беларуси по УНП",ph:"7707083893 · kz:БИН · by:УНП"},
 {id:"shell_network",cat:"Организации",tn:"Сеть однодневок",td:"Другие компании того же руководителя по ЕГРЮЛ, общие адреса, закрытые фирмы, «массовый» руководитель",ph:"ИНН или название компании"},
 {id:"gov_tenders",cat:"Организации",tn:"Госзакупки",td:"Контракты компании как поставщика и как заказчика (ClearSpending) и ссылки на ЕИС, РНП и площадки СНГ",ph:"ИНН"},
 {id:"courts",cat:"Организации",tn:"Суды и банкротства",td:"UK Gazette и CourtListener напрямую, точные ссылки на суды, ЕФРСБ и ФССП",ph:"Название компании или ФИО"},
 {id:"trademarks",cat:"Организации",tn:"Товарные знаки",td:"Готовые запросы к реестрам WIPO, EUIPO, USPTO, Роспатента и ведомств СНГ: правообладатель часто и есть хозяин бренда",ph:"Название бренда"},
 {id:"reverse_owner",cat:"Организации",tn:"Обратный поиск владельца",td:"Все домены, в сертификатах которых указана организация или почта (crt.sh)",ph:"Название организации или почта"},
 {id:"gdoc",cat:"Организации",tn:"Публичные Google-документы",td:"Открытый документ, таблица или презентация: текст, метаданные экспорта, почты и ссылки. Без ссылки — готовые поисковые запросы",ph:"https://docs.google.com/… или домен"},
 {id:"profile_rebuild",cat:"Люди за аккаунтами",tn:"Реконструкция удалённого профиля",td:"Копии страницы профиля в Internet Archive: как менялись имя, описание и аватар, когда профиль исчез",ph:"https://x.com/nick или https://github.com/nick"},
 {id:"nick_history",cat:"Люди за аккаунтами",tn:"Хронология ника",td:"Когда ник впервые и в последний раз попадал в архив на 18 площадках — где человек появился раньше всего",ph:"nickname"},
 {id:"writing_style",cat:"Люди за аккаунтами",tn:"Почерк",td:"Ошибки раскладки, пунктуация, сленг, ё, тире и кавычки. Два текста через «|||» — сходство авторов",ph:"текст A ||| текст B"},
 {id:"self_description",cat:"Люди за аккаунтами",tn:"Что человек сказал о себе",td:"Возраст, год рождения, город, работа, учёба, языки, семья, флаги и ссылки — из текста или страницы профиля, с цитатой",ph:"https://сайт/профиль или текст «о себе»"},
 {id:"smtp_check",cat:"Люди за аккаунтами",tn:"Существует ли ящик",td:"Один вопрос почтовому серверу (RCPT) без отправки письма, с проверкой на «принимает всё». Идёт напрямую с вашего IP",ph:"user@example.com"},
 {id:"email_pattern",cat:"Люди за аккаунтами",tn:"Шаблон почты компании",td:"Адреса с сайта и из ключей PGP → как строятся адреса на домене → вероятный адрес человека",ph:"example.com | Иван Петров | известный@адрес (необязательно)"},
 {id:"vk_profile",cat:"Люди за аккаунтами",tn:"ВКонтакте",td:"Официальный API с вашим сервисным ключом: город, вузы, работа, связанные аккаунты, последний вход, дата регистрации",ph:"durov или https://vk.com/id1"},
 {id:"tg_id_age",cat:"Люди за аккаунтами",tn:"Возраст аккаунта Telegram по ID",td:"Примерная дата появления ID пользователя по шкале; уточняется вашими точками «ID=дата»",ph:"123456789 | 987654321=2018-04-01"},
 {id:"map_traces",cat:"Люди за аккаунтами",tn:"Следы на картах",td:"Правки и заметки OpenStreetMap: районы и часы активности. ID автора Google Карт — ссылки на его отзывы",ph:"ник OSM или ID автора Google Карт"},
 {id:"multiview",cat:"Скрытое на сайтах",tn:"Мультиракурс",td:"Одна страница глазами разных посетителей: ПК, телефон, поисковый робот, другой язык, Tor и прокси. Ловит клоакинг и фишинг",ph:"https://подозрительный.сайт"},
 {id:"erased",cat:"Скрытое на сайтах",tn:"Стёртое",td:"Что убирали со страницы: версии Internet Archive и текущая, исчезнувшие абзацы, телефоны и почты по датам",ph:"https://сайт/страница"},
 {id:"sandbox",cat:"Скрытое на сайтах",tn:"Песочница для ссылок",td:"Ссылка открывается в изолированном браузере без окна: все запросы, редиректы, попытки скачать файлы, формы, трекеры, скриншот",ph:"https://подозрительная.ссылка"},
 {id:"hidden_data",cat:"Скрытое на сайтах",tn:"Что страница не показывает",td:"Комментарии в коде, скрытые поля и блоки, данные для скриптов (JSON), метатеги, alt — почты, ID и внутренние домены",ph:"https://сайт"},
 {id:"was_on_site",cat:"Скрытое на сайтах",tn:"Было ли это на сайте?",td:"Текст со скриншота сверяется с копиями Internet Archive вокруг даты",ph:"https://сайт/страница | 2024-06-01 | текст со скриншота"},
 {id:"first_source",cat:"Скрытое на сайтах",tn:"Первоисточник среди копий",td:"Кто опубликовал текст первым: копии в новостях GDELT и ваши адреса через «|», сходство текстов и даты",ph:"https://статья | https://копия | https://ещё копия"},
 {id:"absence",cat:"Доказательства",tn:"Доказательство отсутствия",td:"Фразы нет на странице сейчас и в последней копии Internet Archive — с хэшами обеих версий",ph:"https://сайт/страница | фраза; ещё фраза"},
 {id:"img_forensics",cat:"Файлы и медиа",tn:"Криминалистика фото",td:"ELA (вклейки и правки), битовые плоскости (стеганография), миниатюра EXIF против фото, качество JPEG, следы редакторов",ph:"URL изображения (или выберите файл)",file:1,wide:1,accept:"image/*"},
 {id:"email_headers",cat:"Информационная безопасность",tn:"Разбор email-заголовков",td:"Путь письма по серверам (и на глобусе), SPF/DKIM/DMARC, подмена отправителя и Reply-To, задержки",ph:"вставьте исходник письма («Показать оригинал») или выберите .eml",area:1,wide:1,file:1,accept:".eml,.txt,message/rfc822"},
 {id:"ransomware",cat:"Разведка организации",tn:"Утечки вымогателей",td:"Есть ли компания на сайтах утечек ransomware-группировок (ransomware.live). Можно поставить на наблюдение",ph:"название компании или домен"},
 {id:"phishing",cat:"Информационная безопасность",tn:"Проверка ссылки на фишинг",td:"Риск 0–100: признаки в адресе, бренд-двойник, возраст домена, сертификат, редиректы, форма пароля, репутация",ph:"https://подозрительная.ссылка",wide:1},
 {id:"ip_radar",cat:"Информационная безопасность",tn:"IP-радар",td:"Вердикт по IP из ~20 открытых источников: угрозы, C2, Tor, VPN, облака, гео (можно список; есть отдельная вкладка)",ph:"1.2.3.4, 5.6.7.8"},
 {id:"leaks",cat:"OSINT: люди",tn:"Утечки (XposedOrNot)",td:"Email, домен или пароль: в каких утечках, какие данные, уровень риска",ph:"user@example.com · домен · пароль"},
 {id:"capture",cat:"Разведка сайта",tn:"Скриншот и PDF страницы",td:"Снимок через Edge без окна — как страницу видит человек",ph:"https://example.com"},
 {id:"import_file",cat:"Файлы и медиа",tn:"Импорт Sherlock / SpiderFoot",td:"Загрузите результат другого инструмента (txt/csv/json) — находки попадут в кейс и граф",ph:"выберите файл →",file:1,fileOnly:1,accept:".txt,.csv,.json"},
 {id:"tsa",cat:"Файлы и медиа",tn:"Метка времени RFC 3161",td:"Независимая служба подписывает хэш файла или текста — доказательство, что он существовал к этому моменту",ph:"текст или выберите файл",file:1},
 {id:"harvester",cat:"Разведка организации",tn:"Харвестер (как theHarvester)",td:"Email, поддомены и хосты организации из CT-логов, Wayback, HackerTarget и страниц сайта",ph:"example.com",wide:1},
 {id:"lookalikes",cat:"Разведка организации",tn:"Двойники домена (как dnstwist)",td:"Опечатки, гомоглифы, смена зоны — какие похожие домены уже зарегистрированы (фишинг)",ph:"example.com",wide:1},
 {id:"tracking",cat:"Разведка организации",tn:"Связанные сайты по ID счётчиков",td:"Google Analytics, AdSense, Метрика, Pixel, верификации, favicon. Несколько URL через запятую — покажет общие ID",ph:"site1.com, site2.com",wide:1},
 {id:"domain_history",cat:"Разведка организации",tn:"Хронология домена",td:"Регистрация, первый SSL-сертификат, первый и последний снимок веб-архива, возраст домена",ph:"example.com"},
 {id:"asn",cat:"Разведка организации",tn:"ASN и сети организации",td:"Владелец IP/AS, анонсируемые сети; поиск AS по названию компании (RIPEstat)",ph:"8.8.8.8 · AS13335 · cloudflare"},
 {id:"crawl",cat:"Разведка сайта",tn:"Обход сайта (как Photon)",td:"До 60 страниц: email, телефоны, JS-файлы, формы, параметры, документы, комментарии в HTML",ph:"https://example.com",wide:1},
 {id:"wayback_urls",cat:"Разведка сайта",tn:"URL из веб-архива (как gau)",td:"Все известные архиву адреса: конфиги, бэкапы, документы, API, админки, параметры",ph:"example.com"},
 {id:"secrets",cat:"Информационная безопасность",tn:"Поиск утёкших ключей (как gitleaks)",td:"API-ключи и токены в странице, её JS-файлах или в вставленном тексте. Значения маскируются",ph:"https://example.com или вставьте текст"},
 {id:"reputation",cat:"Информационная безопасность",tn:"Репутация IOC",td:"IP / домен / URL / хэш: AlienVault OTX, urlscan, Shodan InternetDB, DNSBL (+VirusTotal, AbuseIPDB с ключом)",ph:"1.2.3.4 · evil.com · хэш"},
 {id:"internetdb",cat:"Информационная безопасность",tn:"Порты и CVE без сканирования",td:"Открытые порты, уязвимости и ПО по базе Shodan InternetDB (бесплатно, Provenio сам не сканирует)",ph:"1.1.1.1 или домен"},
 {id:"cve",cat:"Информационная безопасность",tn:"CVE: уязвимости",td:"По номеру или по «продукт версия»: CVSS, эксплуатируется ли (CISA KEV), вероятность атаки (EPSS)",ph:"CVE-2021-44228 или nginx 1.18.0"},
 {id:"ioc",cat:"Информационная безопасность",tn:"Извлечь IOC из текста",td:"URL, IP, домены, хэши, CVE, BTC/ETH, техники ATT&CK; понимает hxxp и [.]",ph:"вставьте отчёт/лог",ioc:1,area:1},
 {id:"file_meta",cat:"Файлы и медиа",tn:"Метаданные файла (как ExifTool)",td:"EXIF и GPS фото, дата съёмки и координаты видео MP4/MOV, автор/программа PDF и Office. Файл с компьютера или URL",ph:"URL файла (или выберите файл)",file:1,wide:1},
 {id:"reverse_image",cat:"Файлы и медиа",tn:"Обратный поиск фото",td:"Ссылки поиска картинки в Google Lens, Яндексе, Bing и TinEye",ph:"https://…/photo.jpg"},
 {id:"evidence_verify",cat:"Файлы и медиа",tn:"Проверка пакета доказательств",td:"Выберите ZIP, выгруженный из Provenio: хэши файлов и цепочка аудита будут пересчитаны",ph:"выберите ZIP-файл →",file:1,fileOnly:1,accept:".zip"},
 {id:"github",cat:"OSINT: люди",tn:"GitHub-разведка",td:"Профиль, организации, языки, email из публичных коммитов, SSH-ключи",ph:"username"},
 {id:"telegram",cat:"OSINT: люди",tn:"Telegram-канал",td:"Публичный канал: описание, подписчики, последние посты, упоминания и ссылки",ph:"@channel или t.me/channel"},
 {id:"sanctions",cat:"Деньги и компании",tn:"Санкции и ЛПВ",td:"Списки OFAC (США) и Совбеза ООН — локально, без ключа; с ключом OpenSanctions — 300+ списков и политически значимые лица. Русские имена ищутся и латиницей",ph:"Имя Фамилия или компания"},
 {id:"offshore_leaks",cat:"Деньги и компании",tn:"Offshore Leaks (ICIJ)",td:"Панамское досье, Paradise и Pandora Papers: офшорные компании, их директора, посредники и адреса",ph:"имя, компания или адрес"},
 {id:"company_uk",cat:"Деньги и компании",tn:"Компания в реестре Великобритании",td:"Companies House: руководители, бенефициары, граф владения, номинальные директора, «массовый» адрес. Бесплатный ключ",ph:"название или номер компании"},
 {id:"opencorporates",cat:"Деньги и компании",tn:"OpenCorporates",td:"Компании в 140+ реестрах мира: страна, номер, статус, адрес. Нужен ключ",ph:"название компании"},
 {id:"crypto_trace",cat:"Деньги и компании",tn:"Следы денег: BTC и ETH",td:"Баланс, период, главные отправители и получатели, адреса того же владельца по общим входам. Без ключей",ph:"bc1… / 1… / 3… / 0x…"},
 {id:"webcams",cat:"Файлы и медиа",tn:"Веб-камеры рядом",td:"Камеры возле точки с текущими снимками (Windy, бесплатный ключ) — сверить погоду и вид места",ph:"широта, долгота"},
 {id:"street_photos",cat:"Файлы и медиа",tn:"Уличные фото с датами",td:"Mapillary (токен) и ссылки на KartaView, Street View, Яндекс Панорамы — как место выглядело в разные годы",ph:"широта, долгота"},
 {id:"osm_history",cat:"Файлы и медиа",tn:"История объекта на карте",td:"Кто и когда менял объект OpenStreetMap: название, теги, контур. Координаты или way/123",ph:"48.8584, 2.2945 или way/5013364"},
 {id:"translit_world",cat:"OSINT: люди",tn:"Имя на всех алфавитах",td:"Написания имени по разным системам: паспорт, СМИ, немецкая и польская традиции, казахская латиница, грузинский, армянский, греческий, иврит, арабский, корейский, кана, китайские фамилии",ph:"Иван Щукин · ქეთევან · 김민준 · محمد"},
 {id:"lang_detect",cat:"OSINT: люди",tn:"Язык текста",td:"Определение языка без интернета: алфавит, особые буквы, служебные слова. Отличает русский, украинский, казахский, персидский и арабский",ph:"вставьте текст",area:1},
 {id:"translate",cat:"OSINT: люди",tn:"Перевод",td:"Через ваш сервис: DeepL, LibreTranslate или локальная модель Ollama. Начните с «en:», чтобы переводить на английский",ph:"текст на любом языке",area:1,wide:1},
 {id:"opsec_check",cat:"Информационная безопасность",tn:"Моя анонимность",td:"Какой IP видят сайты, работает ли прокси или Tor, утечки DNS, как Provenio представляется сайтам",ph:"без ввода — просто нажмите «Запустить»"},
 {id:"stylometry",cat:"OSINT: люди",tn:"Стилометрия: один ли автор",td:"Сравнение стиля текстов: служебные слова, триграммы, привычки (многоточия, скобки, тире, «ё», эмодзи). Тексты разделяйте строкой ---, подпись — строкой «# имя»",ph:"# аккаунт A\nтекст…\n---\n# аккаунт B\nтекст…",area:1,wide:1},
 {id:"rhythm_compare",cat:"OSINT: люди",tn:"Ритм двух аккаунтов",td:"Совпадают ли часы активности, «сон» и дни недели, отвечают ли аккаунты друг другу в пределах 10 минут. Два блока дат через ---",ph:"# A\n2025-03-01 14:05\n2025-03-01 18:40\n…\n---\n# B\n2025-03-01 14:09\n…",area:1,wide:1},
 {id:"telegram_archive",cat:"OSINT: люди",tn:"Архив Telegram-канала",td:"Все посты публичного канала с начала: даты, просмотры, пересылки, правки, медиа. Через пробел — сколько страниц (по 20 постов)",ph:"@channel 30"},
 {id:"crypto",cat:"OSINT: люди",tn:"Крипто-адрес",td:"Баланс и транзакции Bitcoin / Ethereum по публичным обозревателям",ph:"bc1… или 0x…"},
 {id:"mac",cat:"Утилиты",tn:"Производитель по MAC",td:"OUI-производитель, признак случайного (приватного) MAC",ph:"00:1A:2B:3C:4D:5E"},
 {id:"site_recon",cat:"Разведка сайта",tn:"Полная разведка сайта",td:"Технологии, мета, OpenGraph, ссылки, контакты, формы — одним запросом",ph:"example.com",wide:1},
 {id:"tech",cat:"Разведка сайта",tn:"Технологии (fingerprint)",td:"CMS, фреймворки, сервер, аналитика, CDN",ph:"example.com"},
 {id:"robots",cat:"Разведка сайта",tn:"robots.txt + sitemap",td:"Запрещённые пути и карта сайта (список URL)",ph:"example.com"},
 {id:"redirects",cat:"Разведка сайта",tn:"Цепочка редиректов",td:"Все переходы до конечного URL",ph:"http://example.com"},
 {id:"favicon",cat:"Разведка сайта",tn:"Favicon-хэш (Shodan)",td:"mmh3-хэш для пивотинга + готовый поиск Shodan",ph:"example.com"},
 {id:"email_sec",cat:"Разведка сайта",tn:"Антиспуфинг домена",td:"SPF, DMARC, DKIM, MX — защита почты",ph:"example.com"},
 {id:"security_txt",cat:"Разведка сайта",tn:"security.txt",td:"Контакты безопасности (RFC 9116)",ph:"example.com"},
 {id:"dns",cat:"Сеть и домены",tn:"DNS-записи",td:"A, AAAA, MX, NS, TXT, CNAME, SOA, CAA через DNS-over-HTTPS",ph:"example.com"},
 {id:"whois",cat:"Сеть и домены",tn:"WHOIS",td:"Регистратор, даты, статусы и NS домена",ph:"example.com"},
 {id:"rdap",cat:"Сеть и домены",tn:"RDAP",td:"Структурный WHOIS для домена / IP / ASN",ph:"example.com или 8.8.8.8"},
 {id:"subdomains",cat:"Сеть и домены",tn:"Поддомены",td:"Certificate Transparency (crt.sh, certspotter) + HackerTarget",ph:"example.com"},
 {id:"ssl",cat:"Сеть и домены",tn:"TLS-сертификат",td:"Издатель, срок действия, SAN, версия TLS",ph:"example.com"},
 {id:"headers",cat:"Сеть и домены",tn:"Заголовки безопасности",td:"Оценка HTTP security-заголовков (A–F)",ph:"https://example.com"},
 {id:"reverse_dns",cat:"Сеть и домены",tn:"Обратный DNS (PTR)",td:"Имя хоста по IP-адресу",ph:"8.8.8.8"},
 {id:"ip_info",cat:"Сеть и домены",tn:"Гео и ASN по IP",td:"Страна, город, провайдер, автономная система",ph:"1.1.1.1"},
 {id:"reverse_ip",cat:"Сеть и домены",tn:"Reverse IP (соседи)",td:"Другие домены на том же IP (лимит в сутки)",ph:"8.8.8.8"},
 {id:"wayback",cat:"Сеть и домены",tn:"Wayback Machine",td:"Ближайший архивный снимок страницы",ph:"https://example.com"},
 {id:"ext_archives",cat:"Сеть и домены",tn:"Внешние архивы",td:"Сохранить страницу в Internet Archive и найти готовые копии в archive.today. Две независимые копии — сильный довод",ph:"https://example.com/page"},
 {id:"username",cat:"OSINT: люди",tn:"Поиск по нику",td:"Публичные профили на ~460 сайтах (база Sherlock Project), параллельно",ph:"username"},
 {id:"email",cat:"OSINT: email",tn:"Разбор email",td:"Синтаксис, MX-домен, наличие Gravatar",ph:"user@example.com"},
 {id:"phone",cat:"OSINT: телефон",tn:"Разбор телефона",td:"Страна по коду, формат E.164, валидация",ph:"+7 912 345-67-89"},
 {id:"email_profile",cat:"OSINT: email",tn:"Профиль email",td:"Всё сразу: провайдер, тип домена, MX, SPF и DMARC, Gravatar, возраст домена, подсказки из имени ящика",ph:"user@example.com"},
 {id:"email_normalize",cat:"OSINT: email",tn:"Канонический адрес",td:"Правила Gmail, Яндекса и других: точки, метки «+», домены-синонимы. Все записи одного ящика",ph:"ivan.petrov+shop@gmail.com"},
 {id:"email_provider",cat:"OSINT: email",tn:"Почтовый провайдер",td:"Кто принимает почту домена (Google, Microsoft, Яндекс…), фильтры, сервисы рассылок по SPF",ph:"user@company.com или company.com"},
 {id:"email_disposable",cat:"OSINT: email",tn:"Одноразовая почта",td:"Временный ящик, алиас-сервис или обычный адрес: список доменов, MX и возраст домена",ph:"user@domain"},
 {id:"email_local",cat:"OSINT: email",tn:"Имя ящика",td:"Личный или ролевой адрес, имя и фамилия, год в адресе, варианты ников",ph:"ivan.petrov90@mail.ru"},
 {id:"email_gravatar",cat:"OSINT: email",tn:"Gravatar",td:"Аватар, публичный профиль, имя, привязанные аккаунты и ссылки",ph:"user@example.com"},
 {id:"email_libravatar",cat:"OSINT: email",tn:"Libravatar",td:"Открытая замена Gravatar: ей пользуются разработчики свободного ПО",ph:"user@example.com"},
 {id:"email_pgp",cat:"OSINT: email",tn:"PGP-ключи",td:"Ключи на keyserver.ubuntu.com и keys.openpgp.org: настоящее имя и другие адреса владельца",ph:"user@example.com"},
 {id:"email_github",cat:"OSINT: email",tn:"GitHub по email",td:"Коммиты с этим адресом: аккаунты, имена авторов, репозитории",ph:"user@example.com"},
 {id:"email_fediverse",cat:"OSINT: email",tn:"Fediverse",td:"Аккаунт Mastodon, Misskey или Pleroma, если адрес вида ник@сервер",ph:"user@mastodon.social"},
 {id:"email_domain",cat:"OSINT: email",tn:"Домен почты",td:"Возраст и срок регистрации, статус, сайт, IP, почтовый провайдер",ph:"user@company.com или company.com"},
 {id:"email_dnsbl",cat:"OSINT: email",tn:"Чёрные списки домена",td:"Spamhaus DBL, SURBL, URIBL: замечен ли домен в спаме и фишинге",ph:"domain.com"},
 {id:"email_infra",cat:"OSINT: email",tn:"Почтовая инфраструктура",td:"BIMI (логотип), MTA-STS, TLS-RPT и найденные селекторы DKIM",ph:"company.com"},
 {id:"email_hashes",cat:"OSINT: email",tn:"Хэши email",td:"MD5, SHA-1, SHA-256 адреса и канонического адреса для поиска в базах",ph:"user@example.com"},
 {id:"email_permute",cat:"OSINT: email",tn:"Подбор email по имени",td:"Варианты адреса по имени, фамилии и домену. Отмечаются адреса с Gravatar",ph:"Иван Петров company.com"},
 {id:"email_dorks",cat:"OSINT: email",tn:"Поиск email в интернете",td:"Готовые запросы для Google, Яндекса, Bing и DuckDuckGo: пасты, код, документы, соцсети",ph:"user@example.com"},
 {id:"email_to_username",cat:"OSINT: email",tn:"Ник из email",td:"Выделяет ник из адреса и ищет его на ~45 популярных сайтах",ph:"ivan.petrov@mail.ru"},
 {id:"phone_profile",cat:"OSINT: телефон",tn:"Профиль номера",td:"Страна, тип, оператор, регион, местное время, проверка длины, форматы",ph:"+7 999 123-45-67"},
 {id:"phone_formats",cat:"OSINT: телефон",tn:"Форматы записи",td:"Все варианты записи номера для поиска: +7, 8, скобки, дефисы, пробелы",ph:"+7 999 123-45-67"},
 {id:"phone_ru",cat:"OSINT: телефон",tn:"Оператор и регион: Россия",td:"По реестру нумерации Минцифры, если он доступен из вашей сети, иначе по коду DEF",ph:"+7 916 123-45-67"},
 {id:"phone_cis",cat:"OSINT: телефон",tn:"Оператор: СНГ",td:"Казахстан, Узбекистан, Кыргызстан, Беларусь, Украина, Азербайджан",ph:"+7 701 123 45 67"},
 {id:"phone_nanp",cat:"OSINT: телефон",tn:"США и Канада",td:"Штат или провинция и города по коду региона, местное время",ph:"+1 212 555 0100"},
 {id:"phone_type",cat:"OSINT: телефон",tn:"Платный или бесплатный",td:"Мобильный, стационарный, 8-800, платный 8-809 и 900: опасно ли перезванивать",ph:"8 809 505-00-00"},
 {id:"phone_time",cat:"OSINT: телефон",tn:"Местное время абонента",td:"Который час у абонента и стоит ли звонить сейчас",ph:"+7 914 123-45-67"},
 {id:"phone_messengers",cat:"OSINT: телефон",tn:"Мессенджеры",td:"Ссылки на чат в WhatsApp, Telegram, Viber, Signal. Provenio никому не пишет",ph:"+7 999 123-45-67"},
 {id:"phone_dorks",cat:"OSINT: телефон",tn:"Поиск номера в интернете",td:"Запросы по всем форматам: соцсети, объявления, документы, справочники",ph:"+7 999 123-45-67"},
 {id:"phone_spam",cat:"OSINT: телефон",tn:"Кто звонил",td:"Отзывы о номере на сайтах «кто звонил»: колл-центры, коллекторы, мошенники",ph:"+7 999 123-45-67"},
 {id:"phone_extract",cat:"OSINT: телефон",tn:"Номера из текста",td:"Находит все номера в тексте и разбирает каждый: страна, тип, оператор",ph:"вставьте текст",area:1},
 {id:"phone_bulk",cat:"OSINT: телефон",tn:"Список номеров",td:"Приводит к формату E.164, убирает дубликаты, считает по странам",ph:"номера по одному в строке",area:1},
 {id:"imei",cat:"OSINT: телефон",tn:"IMEI",td:"Проверка контрольной цифры, TAC (модель) и серийный номер. IMEI показывает *#06#",ph:"35 123456 789012 3"},
 {id:"name_translit",cat:"OSINT: люди",tn:"Транслитерация ФИО",td:"Как имя пишут в загранпаспорте, по ГОСТ и BGN, и обратно с латиницы",ph:"Пётр Щукин"},
 {id:"name_variants",cat:"OSINT: люди",tn:"Варианты имени",td:"Уменьшительные и международные формы, инициалы, фамилия в другом роде, запросы",ph:"Александр Петров"},
 {id:"username_gen",cat:"OSINT: люди",tn:"Ники по имени",td:"Варианты ников по имени, фамилии и году. Первый сразу проверяется на популярных сайтах",ph:"Иван Петров 1990"},
 {id:"inn",cat:"OSINT: люди",tn:"ИНН, ИИН и БИН",td:"Проверка контрольной суммы ИНН РФ и ИИН/БИН Казахстана, дата рождения из ИИН",ph:"7707083893"},
 {id:"pwned",cat:"Информационная безопасность",tn:"Пароль в утечках",td:"k-anonymity HIBP — сам пароль не передаётся",ph:"пароль для проверки",pw:1},
 {id:"strength",cat:"Информационная безопасность",tn:"Стойкость пароля",td:"Энтропия и оценка времени подбора (локально)",ph:"пароль для оценки",pw:1},
 {id:"hash",cat:"Утилиты",tn:"Хэши строки",td:"MD5, SHA-1, SHA-256, SHA-512",ph:"текст"},
 {id:"hash_id",cat:"Утилиты",tn:"Определить хэш",td:"Тип хэша по длине и алфавиту",ph:"5d41402abc4b2a76b9719d911017c592"},
 {id:"jwt",cat:"Утилиты",tn:"JWT-декодер",td:"Header, payload, срок действия (без проверки подписи)",ph:"eyJhbGci…"},
 {id:"cidr",cat:"Утилиты",tn:"Калькулятор подсети",td:"Диапазон, маска, число хостов",ph:"192.168.1.0/24"},
 {id:"timestamp",cat:"Утилиты",tn:"Конвертер времени",td:"unix ↔ ISO (пусто = сейчас)",ph:"1600000000 или 2020-09-13"},
 {id:"uuid",cat:"Утилиты",tn:"UUID",td:"Сгенерировать v4 или разобрать переданный",ph:"пусто = сгенерировать"},
 {id:"idn",cat:"Утилиты",tn:"Punycode / IDN",td:"Кодирование домена + детект гомоглифов",ph:"пример.рф"},
 {id:"entropy",cat:"Утилиты",tn:"Энтропия Шеннона",td:"Оценка случайности строки (поиск секретов)",ph:"строка"},
 {id:"luhn",cat:"Утилиты",tn:"Проверка Луна",td:"Валидность карты/IMEI по алгоритму Luhn",ph:"4111 1111 1111 1111"},
 {id:"base",cat:"Утилиты",tn:"Системы счисления",td:"dec · hex · oct · bin",ph:"255 или 0xff"},
 {id:"dork",cat:"Утилиты",tn:"Google Dorks",td:"Готовые поисковые запросы по домену",ph:"example.com"},
 {id:"cors",cat:"Защищённость сайта",tn:"CORS",td:"Отражает ли сайт чужой Origin и разрешает ли cookies: утечка данных на другие сайты",ph:"example.com"},
 {id:"cookies",cat:"Защищённость сайта",tn:"Флаги cookies",td:"Secure, HttpOnly, SameSite у каждой cookie, сессионные cookies без защиты",ph:"example.com"},
 {id:"csp",cat:"Защищённость сайта",tn:"Content-Security-Policy",td:"Разбор CSP: unsafe-inline, широкие источники, CDN с обходами, нет object-src и base-uri",ph:"example.com"},
 {id:"hsts",cat:"Защищённость сайта",tn:"HSTS и preload",td:"Срок HSTS, includeSubDomains и наличие в preload-списке браузеров",ph:"example.com"},
 {id:"tls_versions",cat:"Защищённость сайта",tn:"Версии TLS",td:"Какие версии TLS принимает сервер: устаревшие 1.0 и 1.1 пора отключать",ph:"example.com"},
 {id:"cert_sans",cat:"Защищённость сайта",tn:"Имена в сертификате",td:"Все домены из сертификата, срок действия, организация. Другие домены владельца",ph:"example.com"},
 {id:"http_methods",cat:"Защищённость сайта",tn:"HTTP-методы",td:"Что сервер отвечает на OPTIONS: объявлены ли PUT, DELETE, TRACE",ph:"example.com"},
 {id:"waf",cat:"Защищённость сайта",tn:"WAF и CDN",td:"Cloudflare, Akamai, Imperva, DDoS-Guard, Qrator и другие: по заголовкам и cookies",ph:"example.com"},
 {id:"js_endpoints",cat:"Защищённость сайта",tn:"Пути API из JavaScript",td:"Скрипты страницы: скрытые API, админки, внутренние адреса и внешние сервисы",ph:"example.com"},
 {id:"sourcemaps",cat:"Защищённость сайта",tn:"Карты исходников",td:"Открыты ли .map-файлы: по ним восстанавливается исходный код фронтенда",ph:"example.com"},
 {id:"mixed_content",cat:"Защищённость сайта",tn:"Смешанный контент",td:"Скрипты, формы и ресурсы по http на https-странице",ph:"example.com"},
 {id:"sri",cat:"Защищённость сайта",tn:"Целостность внешних скриптов",td:"Скрипты и стили с CDN без атрибута integrity",ph:"example.com"},
 {id:"forms",cat:"Защищённость сайта",tn:"Формы на странице",td:"Куда уходят данные, пароль по http или GET, POST без CSRF-токена",ph:"example.com/login"},
 {id:"clickjack",cat:"Защищённость сайта",tn:"Кликджекинг",td:"Можно ли встроить сайт в чужую страницу. Готовая проверочная страница",ph:"example.com"},
 {id:"http_raw",cat:"Защищённость сайта",tn:"Сырой ответ сервера",td:"Код ответа, все заголовки и начало тела без перехода по редиректам",ph:"example.com"},
 {id:"wayback_params",cat:"Защищённость сайта",tn:"Параметры из веб-архива",td:"Все параметры адресов сайта из архива. Кандидаты на редиректы, LFI, SSRF",ph:"example.com"},
 {id:"takeover",cat:"Защищённость сайта",tn:"Захват поддоменов",td:"CNAME поддоменов на удалённые облачные ресурсы: GitHub Pages, S3, Heroku, Azure",ph:"example.com"},
 {id:"tech_cve",cat:"Защищённость сайта",tn:"Версии ПО и CVE",td:"Версии сервера, PHP, CMS из заголовков и кандидаты CVE по базе NVD",ph:"example.com"},
 {id:"osv",cat:"Информационная безопасность",tn:"Уязвимости пакета (OSV)",td:"npm, PyPI, Maven, Go, NuGet, RubyGems, crates: известные уязвимости версии",ph:"npm lodash 4.17.15"},
 {id:"cve_poc",cat:"Информационная безопасность",tn:"PoC для CVE",td:"Публичные proof-of-concept на GitHub и ссылки по номеру CVE",ph:"CVE-2021-44228"},
 {id:"greynoise",cat:"Информационная безопасность",tn:"GreyNoise",td:"Сканирует ли IP интернет массово или это известный сервис",ph:"8.8.8.8"},
 {id:"hashlookup",cat:"Информационная безопасность",tn:"Хэш в базе известных файлов",td:"CIRCL hashlookup и NSRL: системный файл или неизвестный",ph:"MD5, SHA-1 или SHA-256"},
 {id:"spf_tree",cat:"Сеть и домены",tn:"Дерево SPF",td:"Все include с подсчётом DNS-запросов (лимит 10), +all и ?all",ph:"example.com"},
 {id:"dnssec",cat:"Сеть и домены",tn:"DNSSEC",td:"Подписана ли зона и проверяется ли цепочка резолвером",ph:"example.com"},
 {id:"subdomains_multi",cat:"Сеть и домены",tn:"Поддомены из 4 источников",td:"crt.sh, HackerTarget, Anubis, AlienVault OTX и проверка, какие резолвятся",ph:"example.com"},
 {id:"passive_dns",cat:"Сеть и домены",tn:"История DNS",td:"На какие IP указывал домен и какие домены были на IP (AlienVault OTX)",ph:"example.com или IP"},
 {id:"ptr_sweep",cat:"Сеть и домены",tn:"PTR по подсети",td:"Обратные DNS-имена всех адресов подсети до /24",ph:"93.184.216.0/28"},
 {id:"cert_org",cat:"Разведка организации",tn:"Сертификаты организации",td:"Домены компании по полю O= в сертификатах (crt.sh)",ph:"GitHub, Inc."},
 {id:"lei",cat:"Разведка организации",tn:"Компания по LEI",td:"Международный реестр юрлиц GLEIF: адреса, статус, регистрационный номер",ph:"Kaspersky"},
 {id:"wikidata",cat:"Разведка организации",tn:"Wikidata",td:"Человек или организация: даты, должности, сайты, соцсети, другие имена",ph:"Лаборатория Касперского"},
 {id:"third_party",cat:"Разведка организации",tn:"Трекеры и сторонние сервисы",td:"Аналитика, пиксели, ID счётчиков и все сторонние домены страницы",ph:"example.com"},
 {id:"ua_parse",cat:"Утилиты",tn:"Разбор User-Agent",td:"Браузер, система, устройство, бот или скрипт",ph:"строка User-Agent"},
 {id:"url_parse",cat:"Утилиты",tn:"Разбор URL",td:"Части адреса, Unicode-домен, трюки с @, подозрительные зоны и признаки атак",ph:"https://example.com/path?x=1"},
 {id:"password_gen",cat:"Утилиты",tn:"Генератор паролей",td:"Стойкие пароли и фразы-пароли на вашем компьютере",ph:"длина, например 24"},
 {id:"ai_image",cat:"Файлы и медиа",tn:"Признаки ИИ-генерации",td:"C2PA, метки IPTC, параметры Stable Diffusion и ComfyUI в PNG, названия генераторов, данные камеры, типичные размеры кадра",ph:"URL картинки (или выберите файл)",file:1,wide:1,accept:"image/*"},
 {id:"earliest",cat:"Файлы и медиа",tn:"Первое появление",td:"Где картинка или фраза появилась раньше всего: TinEye по дате, Lens, Яндекс, первая копия в Wayback, дата в EXIF",ph:"URL картинки или фраза"},
 {id:"sat_compare",cat:"Файлы и медиа",tn:"Спутник до и после",td:"Безоблачные снимки Sentinel-2 до и после даты события с превью, ссылки на Copernicus, Worldview и Esri Wayback",ph:"50.45, 30.52 2024-03-10"},
 {id:"horizon",cat:"Файлы и медиа",tn:"Профиль горизонта",td:"Силуэт гор вокруг точки по рельефу: угол и расстояние до вершин по всем направлениям. Добавьте «азимут 120» для направления съёмки",ph:"43.24, 76.95 азимут 160"},
 {id:"photo_weather",cat:"Файлы и медиа",tn:"Погода на момент съёмки",td:"Облачность, осадки, температура и высота солнца в месте и времени фото: сходится ли с тем, что на снимке",ph:"51.13, 71.43 2025-07-15 14:30 или файл",file:1,accept:"image/*"},
 {id:"steam",cat:"OSINT: аккаунты",tn:"Steam",td:"Ник, SteamID64, имя, место, дата регистрации, VAC-бан. Ник, ссылка или SteamID64",ph:"ник или ссылка на профиль"},
 {id:"telegram_profile",cat:"OSINT: аккаунты",tn:"Telegram: профиль по нику",td:"Тип (человек, бот, канал, группа), имя, описание, фото. Номер телефона по нику не узнать",ph:"@username"},
 {id:"youtube",cat:"OSINT: аккаунты",tn:"YouTube-канал",td:"Название, описание, ID канала, подписчики и 10 последних видео",ph:"@канал, ссылка или ID UC…"},
 {id:"minecraft",cat:"OSINT: аккаунты",tn:"Minecraft",td:"UUID аккаунта Java Edition, скин и история ников на NameMC",ph:"ник"},
 {id:"roblox",cat:"OSINT: аккаунты",tn:"Roblox",td:"ID, отображаемое имя, дата создания, описание",ph:"ник"},
 {id:"tiktok",cat:"OSINT: аккаунты",tn:"TikTok",td:"Профиль, дата создания, регион, подписчики. TikTok часто закрывает данные от программ",ph:"@ник"},
 {id:"snowflake",cat:"OSINT: аккаунты",tn:"Дата по ID Discord и X",td:"Когда создан аккаунт, сервер или сообщение: дата зашита в числовом ID",ph:"числовой ID"},
 {id:"hn_user",cat:"OSINT: аккаунты",tn:"Hacker News",td:"Профиль, карма, дата регистрации, о себе",ph:"ник"},
 {id:"keybase",cat:"OSINT: аккаунты",tn:"Keybase",td:"Имя и криптографически подтверждённые аккаунты в других сетях",ph:"ник"},
 {id:"bluesky",cat:"OSINT: аккаунты",tn:"Bluesky",td:"Профиль, DID, подписчики, дата создания",ph:"ник или ник.bsky.social"},
 {id:"gitlab_user",cat:"OSINT: аккаунты",tn:"GitLab",td:"Профиль и публичные проекты",ph:"ник"},
 {id:"dockerhub",cat:"OSINT: аккаунты",tn:"Docker Hub",td:"Профиль, компания, публичные образы и загрузки",ph:"ник"},
 {id:"npm_user",cat:"OSINT: аккаунты",tn:"npm",td:"Пакеты автора и email из метаданных пакетов",ph:"ник"},
 {id:"codeberg",cat:"OSINT: аккаунты",tn:"Codeberg",td:"Профиль, сайт, репозитории",ph:"ник"},
 {id:"chess",cat:"OSINT: аккаунты",tn:"Chess.com и Lichess",td:"Профили, имя, страна, даты активности",ph:"ник"},
 {id:"gravatar_user",cat:"OSINT: аккаунты",tn:"Gravatar по нику",td:"Профиль, имя, привязанные аккаунты и ссылки",ph:"ник"},
 {id:"crypto_alt",cat:"OSINT: люди",tn:"Litecoin, Dogecoin, Dash",td:"Баланс, обороты и последние транзакции адреса (BlockCypher)",ph:"адрес L…, D… или X…"},
 {id:"transform",cat:"Утилиты",tn:"Кодирование",td:"base64 · hex · url · rot13 · binary",ph:"текст",tf:1},
];
let toolCat="все",toolQ="";const RES={};
function renderTools(){
 const cats=["все",...new Set(TOOLS.map(t=>t.cat))];
 $("#toolcats").innerHTML=cats.map(c=>`<span class="fc ${toolCat===c?"on":""}" data-c="${esc(c)}">${esc(c)} ${c==="все"?TOOLS.length:TOOLS.filter(t=>t.cat===c).length}</span>`).join("")+`<span class="fc ${toolCat==="пакет"?"on":""}" data-c="пакет">Пакетный режим</span>`;
 if(toolCat==="пакет"){renderBatch();return}
 const ql=toolQ.toLowerCase();
 const list=TOOLS.filter(t=>(toolCat==="все"||t.cat===toolCat)&&(!ql||(t.tn+" "+t.td+" "+t.cat).toLowerCase().includes(ql)));
 $("#tgrid").innerHTML=list.map((t,i)=>`<div class="card tool" data-id="${t.id}" style="--i:${Math.min(i,24)};${t.wide?"grid-column:1/-1;":""}">
  <div class="th"><div><div class="tn">${esc(t.tn)}</div><div class="td">${esc(t.td)}</div></div></div>
  <div class="tin">
   ${t.tf?`<select class="tf-mode" style="max-width:110px"><option value="base64">base64</option><option value="hex">hex</option><option value="url">url</option><option value="rot13">rot13</option><option value="binary">binary</option></select>`:""}
   ${t.ioc?`<select class="tf-mode" style="max-width:150px"><option value="extract">извлечь</option><option value="defang">обезвредить</option><option value="refang">вернуть как было</option></select>`:""}
   ${t.fileOnly?"":t.area?`<textarea class="tq" rows="3" placeholder="${esc(t.ph)}"></textarea>`:`<input class="tq" type="${t.pw?"password":"text"}" placeholder="${esc(t.ph)}">`}
   ${t.file?`<label class="ghost" style="cursor:pointer">Файл<input type="file" class="tfile" ${t.accept?`accept="${t.accept}"`:""} hidden></label>`:""}
   ${t.tf?`<button class="tbtn tf-act" data-act="encode" title="Закодировать">Кодировать</button><button class="ghost tf-act" data-act="decode" title="Раскодировать">Декодировать</button>`:`<button class="tbtn tf-act">Запуск</button>`}
  </div>
  <div class="tres" id="r-${t.id}"></div></div>`).join("")||'<div class="empty">Ничего не найдено</div>';
 list.forEach(t=>{if(RES[t.id])showRes(t.id)});
}
$("#tsearch").oninput=e=>{toolQ=e.target.value;renderTools()};
$("#autosave").onchange=e=>{try{localStorage.setItem("pv_autosave",e.target.checked?"1":"")}catch(x){}};
try{$("#autosave").checked=!!localStorage.getItem("pv_autosave")}catch(x){}
$("#toolcats").onclick=e=>{const c=e.target.closest(".fc");if(c){toolCat=c.dataset.c;renderTools()}};
$("#tgrid").onclick=e=>{const btn=e.target.closest(".tf-act");if(btn)return runTool(btn);
 const a=e.target.closest("[data-act2]");if(a)resAction(a.dataset.act2,a.closest(".tool").dataset.id)};
$("#tgrid").onkeydown=e=>{if(e.key==="Enter"&&e.target.tagName==="INPUT"&&e.target.classList.contains("tq")){const b=e.target.closest(".tool").querySelector(".tf-act");runTool(b)}};
$("#tgrid").onchange=e=>{if(e.target.classList.contains("tfile")&&e.target.files[0]){const card=e.target.closest(".tool");
 const q=card.querySelector(".tq");if(q)q.value="Файл: "+e.target.files[0].name;runTool(card.querySelector(".tf-act"))}};
function readFile(f){return new Promise((ok,bad)=>{if(f.size>40*1024*1024)return bad(new Error("Файл больше 40 МБ"));
 const r=new FileReader();r.onload=()=>ok(String(r.result).split(",")[1]);r.onerror=()=>bad(r.error);r.readAsDataURL(f)})}
async function runTool(btn){
 const card=btn.closest(".tool"),id=card.dataset.id,t=TOOLS.find(t=>t.id===id),res=card.querySelector(".tres");
 if(RES[id]&&RES[id].state==="running")return;
 const qi=card.querySelector(".tq"),fi=card.querySelector(".tfile");let q=qi?qi.value.trim():"";
 const body={name:id,q};
 if(fi&&fi.files[0]&&(!q||q.startsWith("Файл: "))){try{body.file=await readFile(fi.files[0]);body.filename=fi.files[0].name;body.q=fi.files[0].name;LASTFILE[id]=fi.files[0]}catch(x){return toast(x.message,"bad")}}
 else if(t.fileOnly)return toast("Выберите файл","bad");
 if(!body.q&&!body.file&&!["timestamp","uuid","opsec_check"].includes(id))return toast("Введите значение","bad");
 if(q.startsWith("Файл: ")&&!body.file)return toast("Выберите файл заново","bad");
 const mode=card.querySelector(".tf-mode");if(mode)body.mode=mode.value;
 if(btn.dataset.act&&id==="transform")body.action=btn.dataset.act;
 const auto=$("#autosave").checked&&cur&&!["pwned","strength","transform","hash","base","uuid","timestamp","luhn"].includes(id);
 if(auto){body.case=cur.id;body.autosave=1}
 RES[id]={state:"running",q:body.q,done:0,all:0,msg:"Запуск…"};showRes(id);
 try{const r=await api("job",body);RES[id].job=r.id;
  const fin=await waitJob(r.id,s=>{Object.assign(RES[id],{done:s.done,all:s.all,msg:s.msg});showRes(id)});
  RES[id]={...RES[id],state:fin.state,data:fin.result,error:fin.error,saved:fin.saved,elapsed:fin.elapsed,body};
  if(fin.saved){toast("Сохранено в кейс: источник #"+fin.saved.source+", сущностей "+fin.saved.entities,"ok");refresh()}
 }catch(x){RES[id]={state:"error",error:x.message}}
 showRes(id)}
function showRes(id){const el=document.getElementById("r-"+id);if(!el)return;const R=RES[id],card=el.closest(".tool");
 const b=card.querySelector(".tf-act");el.classList.add("show");
 if(R.state==="running"){if(b)b.classList.add("loading");const p=R.all?Math.round(R.done/R.all*100):0;
  el.innerHTML=`<div class="prog ${R.all?"":"ind"}"><i style="width:${p}%"></i></div><div class="pmsg">${esc(R.msg||"")}${R.all?` · ${R.done}/${R.all}`:""}</div>
   <div class="tacts"><button class="ghost" data-act2="cancel">Остановить</button></div>`;return}
 if(b)b.classList.remove("loading");
 if(R.state==="cancelled"){el.innerHTML='<span class="mu">Остановлено</span>';return}
 if(R.state==="error"){el.innerHTML=`<span style="color:var(--bad)">${esc(R.error)}</span>`;return}
 let h="";try{h=fmtTool(id,R.data,R.body||{})}catch(x){h=fmtAny(R.data)}
 const saveable=!["pwned","strength","transform","hash","base","uuid","timestamp","luhn"].includes(id);
 el.innerHTML=h+`<div class="tacts">${saveable?(R.saved?`<span class="chip ok">✓ в кейсе: источник #${R.saved.source}</span>`:`<button class="ghost" data-act2="save">В кейс</button>`):""}
  <button class="ghost" data-act2="copy">⧉ JSON</button><span class="pmsg" style="margin-left:auto">${R.elapsed!=null?R.elapsed+" с":""}</span></div>`}
async function resAction(act,id){const R=RES[id];if(!R)return;
 if(act==="cancel"&&R.job){await api("job_cancel",{id:R.job});return}
 if(act==="copy"){navigator.clipboard&&navigator.clipboard.writeText(JSON.stringify(R.data,null,2));toast("JSON скопирован","ok");return}
 if(act==="save"){if(!cur)return toast("Сначала создайте кейс","bad");
  try{const s=await api("job_save",{id:R.job,case:cur.id});R.saved=s;showRes(id);toast("Сохранено в кейс: сущностей "+s.entities,"ok");refresh()}catch(x){toast(x.message,"bad")}}}

/* ---------- пакетный режим ---------- */
function renderBatch(){
 const opts=TOOLS.filter(t=>!t.file&&!t.tf&&!t.area&&!t.pw).map(t=>`<option value="${t.id}">${esc(t.cat)} · ${esc(t.tn)}</option>`).join("");
 $("#tgrid").innerHTML=`<div class="card tool batch" style="grid-column:1/-1"><div class="th"><div><div class="tn">Пакетный режим</div>
  <div class="td">Один инструмент для списка значений (по одному в строке). Запускается по 3 одновременно; результаты можно разом сохранить в кейс.</div></div></div>
  <div class="row"><select id="bt" style="max-width:420px">${opts}</select><button class="tbtn" id="bgo">Запуск</button><button class="ghost" id="bstop">Стоп</button><button class="ghost" id="bsave">Всё в кейс</button></div>
  <textarea id="bq" placeholder="example.com&#10;example.org&#10;1.1.1.1"></textarea>
  <div class="prog" id="bprog"><i></i></div><div class="pmsg" id="bmsg"></div><div id="bres"></div></div>`;
 $("#bgo").onclick=runBatch;$("#bstop").onclick=()=>{BATCH.stop=true;BATCH.items.forEach(it=>it.job&&it.state==="running"&&api("job_cancel",{id:it.job}))};
 $("#bsave").onclick=async()=>{if(!cur)return toast("Сначала создайте кейс","bad");let n=0;
  for(const it of BATCH.items)if(it.state==="done"&&!it.saved){try{it.saved=await api("job_save",{id:it.job,case:cur.id});n++}catch(x){}}
  toast("Сохранено результатов: "+n,"ok");refresh();drawBatch()};
 drawBatch()}
const BATCH={items:[],stop:false};
async function runBatch(){const tool=$("#bt").value,vals=[...new Set($("#bq").value.split(/\n|,|;/).map(x=>x.trim()).filter(Boolean))].slice(0,300);
 if(!vals.length)return toast("Добавьте значения","bad");BATCH.items=vals.map(v=>({q:v,state:"wait",tool}));BATCH.stop=false;drawBatch();
 let i=0;const worker=async()=>{while(i<BATCH.items.length&&!BATCH.stop){const it=BATCH.items[i++];it.state="running";drawBatch();
  try{const r=await api("job",{name:tool,q:it.q});it.job=r.id;const f=await waitJob(r.id);it.state=f.state;it.data=f.result;it.error=f.error}catch(x){it.state="error";it.error=x.message}
  drawBatch()}};
 await Promise.all([worker(),worker(),worker()]);toast("Пакет завершён","ok")}
function drawBatch(){const el=$("#bres");if(!el)return;const n=BATCH.items.length,d=BATCH.items.filter(x=>!["wait","running"].includes(x.state)).length;
 $("#bprog i").style.width=(n?d/n*100:0)+"%";$("#bmsg").textContent=n?`Готово ${d} из ${n}`:"";
 el.innerHTML=n?`<table class="t" style="margin-top:10px"><tr><th>Значение</th><th>Статус</th><th>Кратко</th></tr>${BATCH.items.map((it,k)=>`<tr><td>${esc(it.q)}</td>
  <td>${it.state==="done"?'<span class="found">✓</span>':it.state==="error"?'<span style="color:var(--bad)">ошибка</span>':it.state==="running"?"…":it.state==="cancelled"?"стоп":"ждёт"}${it.saved?' <span class="chip ok">в кейсе</span>':""}</td>
  <td style="color:var(--mu)">${esc(it.error||summary(it.data))}</td></tr>`).join("")}</table>`:""}
function summary(d){if(!d)return"";const parts=[];for(const k of Object.keys(d)){const v=d[k];if(v==null||typeof v==="object"&&!Array.isArray(v))continue;
 parts.push(k+": "+(Array.isArray(v)?v.length+" шт.":String(v).slice(0,40)));if(parts.length>=4)break}return parts.join(" · ")}

function kv(k,v){return `<div class="kv"><b>${esc(k)}</b><span>${v==null||v===""?"—":esc(v)}</span></div>`}
const lnk=(u,t)=>`<a class="url" style="display:inline" target="_blank" rel="noopener noreferrer" href="${esc(u)}">${esc(t||u)}</a>`;
const tags=(a,cls)=>(a&&a.length)?a.map(x=>`<span class="tag ${cls||""}">${esc(x)}</span>`).join(""):'<span class="mu" style="color:var(--mu2)">—</span>';
const sec=(t,h)=>`<div class="sec"><b>${esc(t)}</b>${h}</div>`;
const links=o=>Object.keys(o||{}).map(k=>`<div class="kv"><b>${esc(k)}</b><span>${lnk(o[k],"открыть ")}</span></div>`).join("");
const tbl=(cols,rows)=>`<table class="t"><tr>${cols.map(c=>`<th>${esc(c)}</th>`).join("")}</tr>${rows.map(r=>`<tr>${r.map(c=>`<td>${c}</td>`).join("")}</tr>`).join("")}</table>`;
function fmtAny(d,depth){depth=depth||0;if(d==null)return'<span class="mu">—</span>';
 if(Array.isArray(d)){if(!d.length)return'<span class="mu">—</span>';if(typeof d[0]!=="object")return tags(d.slice(0,200).map(String));
  return d.slice(0,60).map(x=>`<div style="border-left:2px solid var(--bd);padding-left:9px;margin:5px 0">${fmtAny(x,depth+1)}</div>`).join("")}
 if(typeof d==="object"){return Object.keys(d).map(k=>{const v=d[k];
  if(v!==null&&typeof v==="object")return depth>2?kv(k,JSON.stringify(v).slice(0,300)):sec(k,fmtAny(v,depth+1));
  if(typeof v==="string"&&/^data:image\/(png|jpeg|webp);base64,/.test(v))return `<div class="kv"><b>${esc(k)}</b><span><img src="${v}" style="max-width:100%;border:1px solid var(--line2);border-radius:var(--r)"></span></div>`;
  if(typeof v==="string"&&/^https?:\/\//.test(v))return `<div class="kv"><b>${esc(k)}</b><span>${lnk(v)}</span></div>`;
  return kv(k,typeof v==="boolean"?(v?"да":"нет"):v)}).join("")}
 return esc(d)}
const SEVC={"критический":"c","высокий":"h","средний":"m","инфо":"i"};
function fmtTool(id,d,body){
 if(id==="attribution")return attribView(d);
 if(id==="exposure")return exposureView(d);
 if(id==="pattern")return patternView(d);
 if(id==="magic")return magicView(d);
 if(id==="img_forensics")return forensicsView(d);
 if(id==="sat_compare")return satView(d);
 if(id==="company_uk"&&d["Связи"])return ownView(d)+fmtAny(Object.fromEntries(Object.entries(d).filter(([k])=>k!=="Связи")));
 if(id==="horizon")return horizonView(d);
 if(id==="email_headers")return mailView(d);
 if(id==="ransomware")return ransomView(d);
 if(id==="phishing")return phishView(d);
 if(id==="ip_radar")return radarView(d,true);
 if(id==="leaks")return leaksView(d);
 if(id==="capture")return (d.files||[]).map(f=>f.data_b64?`<img src="data:image/png;base64,${f.data_b64}" style="width:100%;border-radius:10px;border:1px solid var(--bd);margin:6px 0">`:kv(f.kind.toUpperCase(),(f.size/1024).toFixed(1)+" KB · sha256 "+f.sha256.slice(0,20)+"…")).join("")+'<div class="pmsg">Чтобы сохранить скриншот как доказательство, архивируйте страницу в кейс — снимок экрана сделается автоматически.</div>';
 if(id==="import_file"){let h=kv("Файл",d.file)+kv("Формат",d.format)+kv("SHA-256",d.sha256);
  if(d.found)h+=sec("Найдено профилей: "+d.found.length,d.found.slice(0,200).map(x=>`<div class="kv"><b>${esc(x.site||"")}</b><span>${lnk(x.url)}</span></div>`).join(""));
  if(d.types)h+=sec("Событий: "+d.events,Object.entries(d.types).map(([k,v])=>`<span class="tag">${esc(k)} ×${v}</span>`).join(""));
  if(d.iocs)h+=Object.entries(d.iocs).map(([k,v])=>sec(k.toUpperCase()+" ("+v.length+")",tags(v))).join("");
  return h+'<div class="pmsg">Нажмите «В кейс» — находки станут сущностями графа, а сам файл будет учтён по SHA-256.</div>'}
 if(id==="tsa")return kv("Объект",d.name)+kv("SHA-256",d.sha256)+`<div class="kv"><b>Время метки</b><span style="font-weight:800;color:var(--ok)">${esc(d.gen_time)}</span></div>`+kv("Служба (TSA)",d.tsa)+kv("Серийный номер",d.serial)+`<div class="pmsg">${esc(d.note)}</div>`;
 if(id==="harvester")return kv("Источники",(d.sources||[]).join(", "))+(Object.keys(d.errors||{}).length?kv("Недоступны",Object.keys(d.errors).join(", ")):"")+
  kv("Хостов",`${d.hosts_total} (отвечают: ${d.hosts_alive})`)+sec("Email ("+(d.emails||[]).length+")",tags(d.emails))+
  sec("Хосты и IP",tbl(["Хост","IP"],(d.hosts||[]).slice(0,300).map(h=>[esc(h.host),h.ips.length?esc(h.ips.join(", ")):'<span class="notfound">не резолвится</span>'])))+
  sec("Самые частые IP",tags((d.top_ips||[]).map(x=>x.ip+" ×"+x.hosts)));
 if(id==="lookalikes")return kv("Сгенерировано",d.generated)+kv("Проверено",d.checked)+`<div class="kv"><b>Зарегистрировано</b><span style="font-weight:700;color:${d.registered?"var(--warn)":"var(--ok)"}">${d.registered}</span></div>`+
  kv("По методам",Object.entries(d.by_method||{}).map(([k,v])=>k+": "+v).join(" · "))+
  sec("Найденные домены",tbl(["Домен","Метод","IP"],(d.results||[]).map(r=>[esc(r.domain)+(r.domain!==r.ascii?`<br><small class="mu">${esc(r.ascii)}</small>`:""),esc(r.method),esc(r.ips.slice(0,3).join(", "))+(r.same_ip_as_original?' <span class="chip ok">как у оригинала</span>':"")])))+
  `<div class="pmsg">${esc(d.note)}</div>`;
 if(id==="crawl")return kv("Страниц",d.pages_crawled)+sec("Email",tags(d.emails))+sec("Телефоны",tags(d.phones))+
  sec("Документы и файлы",(d.files||[]).slice(0,60).map(u=>`<div>${lnk(u)}</div>`).join("")||"—")+
  sec("Формы",tbl(["Страница","action","method"],(d.forms||[]).slice(0,30).map(f=>[esc(f.page),esc(f.action),esc(f.method)])))+
  sec("Параметры URL",tags(d.params))+sec("Комментарии в HTML",(d.comments||[]).map(c=>`<div class="pmsg">${esc(c.text)}</div>`).join("")||"—")+
  sec("JS-файлы",tags((d.scripts||[]).slice(0,60)))+sec("Внешние домены",tags((d.external_domains||[]).map(x=>x.domain+" ×"+x.links)))+
  sec("Страницы",tbl(["URL","Статус","Заголовок"],(d.pages||[]).map(p=>[esc(p.url),esc(p.status),esc(p.title||"")])));
 if(id==="wayback_urls")return kv("URL в архиве",d.total)+kv("Первый снимок",d.first_seen)+kv("Последний",d.last_seen)+
  Object.entries(d.groups||{}).map(([k,v])=>sec(k+" ("+v.length+")",v.slice(0,80).map(u=>`<div style="font-size:11.5px">${lnk("https://web.archive.org/web/2/"+u,u)}</div>`).join(""))).join("")+
  sec("Параметры",tags((d.params||[]).map(p=>p.param+" ×"+p.count)))+sec("Хосты",tags((d.hosts||[]).map(h=>h.host+" ×"+h.urls)));
 if(id==="secrets"){let h=kv("Проверено файлов",d.files_scanned)+`<div class="kv"><b>Находок</b><span style="font-weight:700;color:${d.count?"var(--bad)":"var(--ok)"}">${d.count?d.count:"✓ не найдено"}</span></div>`;
  if(d.count)h+=tbl(["Уровень","Тип","Значение","Где"],d.findings.map(f=>[`<span class="sev ${SEVC[f.severity]||"i"}">${esc(f.severity)}</span>`,esc(f.type),`<code>${esc(f.value)}</code>`,esc(String(f.where).slice(-60))+":"+f.line]));
  return h+`<div class="pmsg">${esc(d.note)}</div>`}
 if(id==="file_meta"){let h=kv("Файл",d.name)+kv("Тип",d.type)+kv("Размер",(d.size/1024).toFixed(1)+" KB")+kv("SHA-256",d.sha256)+kv("MD5",d.md5);
  if(d.gps)h+=`<div class="kv"><b style="color:var(--bad)">GPS</b><span>${d.gps.lat}, ${d.gps.lon} — ${lnk(d.gps.osm,"OpenStreetMap")} · ${lnk(d.gps.google,"Google Maps")}</span></div>`;
  if((d.sensitive_fields||[]).length)h+=`<div class="kv"><b style="color:var(--warn)">Чувствительное</b><span>${esc(d.sensitive_fields.join(", "))}</span></div>`;
  const m=d.metadata||{};h+=sec("Метаданные ("+Object.keys(m).length+")",Object.keys(m).length?Object.keys(m).map(k=>kv(k,Array.isArray(m[k])?m[k].join(", "):m[k])).join(""):'<span class="mu">метаданных нет — файл чистый</span>');
  return h+`<div class="pmsg">${esc(d.note)}</div>`}
 if(id==="internetdb")return (d.results||[]).map(r=>sec(r.ip,kv("Порты",(r.ports||[]).join(", ")||r.note)+kv("Хосты",(r.hostnames||[]).slice(0,15).join(", "))+
  kv("ПО (CPE)",(r.cpes||[]).join(", "))+kv("Метки",(r.tags||[]).join(", "))+`<div class="kv"><b>Уязвимости</b><span>${(r.vulns||[]).length?(r.vulns||[]).slice(0,60).map(v=>`<span class="tag miss">${esc(v)}</span>`).join(""):'<span class="found">не найдено</span>'}</span></div>`)).join("")+
  sec("Shodan",(d.shodan_links||[]).map(u=>lnk(u)).join("<br>"));
 if(id==="reputation"){const c=d.risk_score>=60?"var(--bad)":d.risk_score>=25?"var(--warn)":"var(--ok)";
  let h=`<div style="display:flex;gap:12px;align-items:center;margin-bottom:8px"><div class="grade" style="background:${c}22;color:${c};border:1px solid ${c}55;width:56px">${d.risk_score}</div><div><b style="color:${c}">${esc(d.verdict)}</b><br><span class="mu" style="font-size:11px">${esc(d.type)}: ${esc(d.ioc)}</span></div></div>`;
  const s=d.sources||{},o=s["AlienVault OTX"];
  if(o)h+=sec("AlienVault OTX",kv("Упоминаний в отчётах (pulses)",o.pulses)+kv("В белом списке",o.whitelisted?"да":"нет")+(o.pulse_names&&o.pulse_names.length?kv("Отчёты",o.pulse_names.join(" · ")):"")+(o.link?`<div class="kv"><b>Ссылка</b><span>${lnk(o.link,"открыть")}</span></div>`:""));
  const u=s["urlscan.io"];if(u&&!u.skipped)h+=sec("urlscan.io — сканов: "+u.total,(u.recent||[]).map(r=>`<div style="font-size:11.5px">${esc((r.time||"").slice(0,10))} · ${esc(r.url||"")} ${r.result?lnk(r.result,"открыть"):""}</div>`).join(""));
  const b=s["DNSBL"];if(b&&b.lists)h+=sec("Спам-листы (DNSBL) "+b.ip,Object.entries(b.lists).map(([k,v])=>kv(k,v)).join(""));
  const p=s["VirusTotal / AbuseIPDB"];if(p)h+=sec("VirusTotal / AbuseIPDB",fmtAny(p));
  const i=s["Shodan InternetDB"];if(Array.isArray(i))h+=sec("Shodan InternetDB",i.map(r=>kv(r.ip,"порты: "+(r.ports||[]).join(", ")+((r.vulns||[]).length?" · CVE: "+r.vulns.length:""))).join(""));
  if(Object.keys(d.errors||{}).length)h+=`<div class="pmsg">Недоступны: ${esc(Object.keys(d.errors).join(", "))}</div>`;return h}
 if(id==="asn"){if(d.search)return tbl(["Тип","Значение","Описание"],d.search.map(x=>[esc(x.category),esc(x.value),esc(x.description||"")]))+'<div class="pmsg">Запустите инструмент снова с нужным ASN (например AS13335)</div>';
  return kv("ASN",d.asn)+kv("Владелец",d.holder)+(d.prefix?kv("Сеть IP",d.prefix):"")+kv("Сетей анонсировано",d.prefix_count)+kv("IPv4-адресов",(d.ipv4_addresses||0).toLocaleString("ru"))+
  sec("IPv4-сети",tags((d.prefixes_v4||[]).slice(0,150)))+((d.prefixes_v6||[]).length?sec("IPv6-сети",tags(d.prefixes_v6.slice(0,40))):"")+sec("Ссылки",links(d.links))}
 if(id==="github")return `<div style="display:flex;gap:12px;align-items:center;margin-bottom:8px">${d.avatar?`<img src="${esc(d.avatar)}" style="width:54px;height:54px;border-radius:14px">`:""}<div><b>${esc(d.name||d.login)}</b><br>${lnk(d.profile)}</div></div>`+
  kv("Компания",d.company)+kv("Локация",d.location)+kv("Сайт",d.blog)+kv("Публичный email",d.email_public)+kv("Twitter",d.twitter)+kv("Создан",d.created_at)+kv("Подписчики",d.followers)+kv("Репозиториев",d.public_repos)+
  kv("Организации",(d.orgs||[]).join(", "))+kv("Языки",Object.entries(d.languages||{}).map(([k,v])=>k+" "+v).join(", "))+kv("SSH-ключей",d.ssh_keys&&d.ssh_keys.count)+
  sec("Email из коммитов",tbl(["Email","Коммитов",""],(d.commit_emails||[]).map(e=>[esc(e.email),e.commits,e.noreply?'<span class="mu">noreply</span>':'<span class="found">реальный</span>'])))+
  sec("Имена в коммитах",tags(d.commit_names))+sec("Репозитории",tbl(["Имя","Звёзды","Обновлён"],(d.repos||[]).slice(0,25).map(r=>[lnk(r.url,r.name)+(r.fork?' <span class="mu">fork</span>':""),r.stars,esc((r.pushed_at||"").slice(0,10))])));
 if(id==="telegram")return kv("Канал",d.title)+`<div class="kv"><b>Ссылка</b><span>${lnk(d.url)}</span></div>`+kv("Описание",d.description)+kv("Счётчики",Object.entries(d.counters||{}).map(([k,v])=>v+" "+k).join(" · "))+
  sec("Упоминания",tags((d.top_mentions||[]).map(m=>"@"+m.username+" ×"+m.count)))+sec("Домены в ссылках",tags((d.top_domains||[]).map(m=>m.domain+" ×"+m.count)))+
  sec("Последние посты",(d.posts||[]).map(p=>`<div style="border-left:2px solid var(--bd2);padding-left:9px;margin:7px 0"><div class="pmsg">${esc((p.date||"").replace("T"," ").slice(0,16))} · ${esc(p.views||"—")} · ${esc(p.id||"")}</div>${esc(p.text)}</div>`).join("")||'<span class="mu">постов нет (закрытый канал или пользователь)</span>');
 if(id==="ioc"){if(d.result!=null)return `<pre>${esc(d.result)}</pre>`;
  return kv("Всего",d.total)+Object.entries(d.iocs||{}).map(([k,v])=>sec(k.toUpperCase()+" ("+v.length+")",tags(v))).join("")}
 if(id==="cve")return kv("Найдено",d.total)+(d.results||[]).map(c=>{const col=c.score>=9?"var(--bad)":c.score>=7?"#fb923c":c.score>=4?"var(--warn)":"var(--ok)";
  return `<div class="card" style="padding:11px;margin:8px 0"><div class="row"><b>${lnk(c.nvd,c.id)}</b><span style="color:${col};font-weight:800">${c.score??"—"} ${esc(c.severity||"")}</span>
  ${c.kev?'<span class="sev c">эксплуатируется (CISA KEV)</span>':""}${c.epss!=null?`<span class="tag">EPSS ${c.epss}%</span>`:""}<span class="pmsg" style="margin-left:auto">${esc((c.published||"").slice(0,10))}</span></div>
  <div style="font-size:12px;margin-top:5px">${esc(c.description)}</div>${c.cwe.length?`<div class="pmsg">${esc(c.cwe.join(", "))}</div>`:""}</div>`}).join("");
 if(id==="crypto")return kv("Сеть",d.chain)+kv("Адрес",d.address)+(d.chain==="Bitcoin"?kv("Баланс",d.balance_btc+" BTC")+kv("Получено",d.received_btc+" BTC")+kv("Отправлено",d.sent_btc+" BTC"):
  kv("Баланс",d.balance_eth+" ETH")+kv("Контракт",d.is_contract?"да":"нет")+kv("Имя / ENS",[d.name,d.ens].filter(Boolean).join(" · "))+kv("Переводов токенов",d.token_transfers))+kv("Транзакций",d.transactions)+
  (d.recent&&d.recent.length?sec("Последние транзакции",tbl(["Время","BTC","txid"],d.recent.map(t=>[esc(t.time),`<span style="color:${t.btc<0?"var(--bad)":"var(--ok)"}">${t.btc}</span>`,`<code>${esc(t.txid.slice(0,20))}…</code>`]))):"")+sec("Обозреватели",links(d.explorers));
 if(id==="reverse_image")return links(d.links)+`<div class="pmsg">${esc(d.note)}</div>`;
 if(id==="mac")return kv("MAC",d.mac)+kv("Производитель",d.vendor)+kv("Случайный (локальный)",d.locally_administered?"да":"нет")+kv("Multicast",d.multicast?"да":"нет")+(d.note?`<div class="pmsg">${esc(d.note)}</div>`:"");
 if(id==="tracking"){let h="";if((d.shared||[]).length)h+=sec("Общие ID — признак одного владельца",tbl(["Тип","ID","Сайты"],d.shared.map(s=>[esc(s.kind),`<code>${esc(s.id)}</code>`,esc(s.sites.join(", "))])));
  h+=(d.sites||[]).map(s=>sec(s.url,s.error?`<span style="color:var(--bad)">${esc(s.error)}</span>`:(Object.keys(s.ids).length?Object.entries(s.ids).map(([k,v])=>kv(k,v.join(", "))).join(""):'<span class="mu">ID счётчиков не найдено</span>')+kv("Favicon mmh3",s.favicon_mmh3))).join("");
  h+=sec("Найти другие сайты с этими ID",tbl(["Тип","ID","Поиск"],(d.pivots||[]).map(p=>[esc(p.kind),`<code>${esc(p.id)}</code>`,Object.entries(p.links).map(([k,u])=>lnk(u,k)).join(" · ")])));
  return h+`<div class="pmsg">${esc(d.note)}</div>`}
 if(id==="domain_history")return kv("Домен",d.domain)+`<div class="kv"><b>Возраст</b><span style="font-weight:700;color:${d.age_years!=null&&d.age_years<1?"var(--bad)":"var(--ok)"}">${d.age_years!=null?d.age_years+" лет":"—"}</span></div>`+
  sec("Хронология",(d.timeline||[]).map(e=>`<div class="kv"><b style="font-family:Consolas,monospace">${esc(e.date.slice(0,16))}</b><span>${esc(e.event)} <span class="mu">· ${esc(e.source)}</span></span></div>`).join("")||"—")+
  (d.certificates?kv("Сертификатов в CT",d.certificates.total)+kv("Издатели",Object.entries(d.certificates.issuers||{}).map(([k,v])=>k+" ×"+v).join(" · ")):"")+
  kv("DNS сейчас",Object.entries(d.dns_now||{}).map(([k,v])=>k+": "+v.slice(0,3).join(", ")).join(" | "))+`<div class="pmsg">${esc(d.note)}</div>`;
 if(id==="evidence_verify"){const ok=d.verdict==="целостность подтверждена";
  return `<div class="kv"><b>Вердикт</b><span style="font-weight:800;color:${ok?"var(--ok)":"var(--bad)"}">${ok?"✓ ":""}${esc(d.verdict)}</span></div>`+kv("Кейс",d.case)+kv("Создан",d.created)+kv("Программа",d.app)+
  kv("Файлов совпало",d.files_ok)+kv("Изменены",(d.files_bad||[]).join(", ")||"нет")+kv("Отсутствуют",(d.files_missing||[]).join(", ")||"нет")+kv("Записей аудита",d.audit_records)+kv("Цепочка аудита",d.audit_chain_ok?"цела":"НАРУШЕНА")+kv("SHA-256 манифеста",d.manifest_sha256)}
 if(id==="dns"){const r=d.records||{};const keys=Object.keys(r);
  return keys.length?keys.map(k=>kv(k,r[k].join(" · "))).join(""):'<span class="mu">Записей не найдено</span>';}
 if(id==="reverse_dns")return kv("IP",d.ip)+kv("PTR",d.ptr||"нет записи");
 if(id==="ip_info")return kv("IP",d.ip)+kv("Страна",d.country)+kv("Город",`${d.city||""} ${d.region||""}`)+kv("Провайдер",d.isp)+kv("Организация",d.org)+kv("ASN",d.asn)+kv("Координаты",d.lat!=null?d.lat+", "+d.lon:"")+kv("Таймзона",d.timezone);
 if(id==="whois"){const f=d.fields||{};let h=kv("WHOIS-сервер",d.server);
  for(const k in f)h+=kv(k,f[k].join(" · "));return h||'<pre>'+esc((d.raw||"").slice(0,1500))+'</pre>';}
 if(id==="ssl"){const dl=d.days_left;const col=dl==null?"var(--mu)":dl<0?"var(--bad)":dl<21?"var(--warn)":"var(--ok)";
  return kv("CN",d.subject_cn)+kv("Издатель",d.issuer)+kv("Действует до",d.valid_to)+
  `<div class="kv"><b>Осталось дней</b><span style="color:${col};font-weight:700">${dl==null?"—":dl}</span></div>`+
  kv("TLS",d.tls_version)+kv("Шифр",d.cipher)+kv("SAN ("+(d.san||[]).length+")",(d.san||[]).slice(0,14).join(" · "));}
 if(id==="headers"){const gc=d.grade==="A"?"#34d399":d.grade==="B"?"#a3e635":d.grade==="C"?"#fbbf24":d.grade==="D"?"#fb923c":"#fb7185";
  let h=`<div style="display:flex;gap:12px;align-items:center;margin-bottom:10px"><div class="grade" style="background:${gc}22;color:${gc};border:1px solid ${gc}55">${d.grade}</div>
   <div><b>${d.score}%</b> security-заголовков<br><span class="mu" style="font-size:11px">${esc(d.server||"")}</span></div></div>`;
  h+='<div style="margin-bottom:6px">'+Object.keys(d.present).map(k=>`<span class="tag good">✓ ${esc(k)}</span>`).join("")+'</div>';
  h+='<div>'+Object.keys(d.missing).map(k=>`<span class="tag miss">✗ ${esc(k)}</span>`).join("")+'</div>';
  return h;}
 if(id==="subdomains"){const s=d.subdomains||[];return kv("Найдено",d.count)+kv("Источники",(d.sources||[]).join(", "))+(Object.keys(d.errors||{}).length?kv("Недоступны",Object.keys(d.errors).join(", ")):"")+'<div style="margin-top:8px">'+(s.length?s.slice(0,200).map(x=>`<span class="tag">${esc(x)}</span>`).join(""):'<span class="mu">нет</span>')+'</div>';}
 if(id==="wayback")return kv("В архиве",d.available?"да":"нет")+kv("Снимок",d.closest?'<a class="url" target="_blank" href="'+esc(d.closest)+'">открыть</a>':"—")+kv("Дата",d.timestamp);
 if(id==="username"){const f=d.found||[];let h=`<div style="margin-bottom:8px"><span class="found">Найдено: ${f.length}</span> <span class="mu">из ${d.checked} платформ</span></div>`;
  h+=f.map(x=>`<div class="kv"><b class="found">${esc(x.site)}</b><span><a class="url" target="_blank" href="${esc(x.url)}">${esc(x.url)}</a></span></div>`).join("");
  if((d.unreliable||[]).length)h+=`<div class="pmsg" style="margin-top:8px">Недостоверно (сайт «находит» и случайный ник): ${esc(d.unreliable.map(x=>x.site).join(", "))}</div>`;
  const ab=(d.absent||[]).length;h+=`<div class="pmsg" style="margin-top:8px">Не найдено на ${ab} сайтах · без ответа: ${(d.errors||[]).length} · ник не подходит по правилам: ${d.skipped||0}</div>`;
  if(d.note)h+=`<div class="pmsg">${esc(d.note)}</div>`;
  return h;}
 if(id==="email")return kv("Email",d.email)+kv("Синтаксис",d.valid_syntax?"✓ корректен":"✗ ошибка")+(d.valid_syntax?kv("Домен",d.domain)+kv("MX (почта)",d.has_mx?"✓ "+(d.mx||[]).slice(0,3).join(", "):"✗ нет")+kv("Gravatar",d.gravatar?'✓ есть — '+'<a class="url" target="_blank" href="'+esc(d.gravatar_url)+'">фото</a>':"нет"):"");
 if(id==="phone")return kv("Ввод",d.input)+kv("Страна",d.country||"неизвестно")+kv("Код страны",d.country_code?"+"+d.country_code:"—")+kv("E.164",d.e164)+kv("Нац. номер",d.national)+kv("Валиден",d.valid?"✓ да":"✗ нет");
 if(id==="pwned"){const c=d.breached?"var(--bad)":"var(--ok)";
  return `<div class="kv"><b>Статус</b><span style="color:${c};font-weight:700">${d.breached?"найден в утечках":"✓ не найден"}</span></div>`+
  (d.breached?kv("Встречался раз",d.count.toLocaleString("ru")):"")+`<div class="mu" style="margin-top:6px;font-size:11px">${esc(d.advice)}</div>`;}
 if(id==="strength"){const map={"очень слабый":"#fb7185","слабый":"#fb923c","средний":"#fbbf24","сильный":"#a3e635","очень сильный":"#34d399"};const c=map[d.verdict]||"#fbbf24";
  return `<div class="kv"><b>Вердикт</b><span style="color:${c};font-weight:700">${esc(d.verdict)}</span></div>`+
  kv("Длина",d.length)+kv("Энтропия",d.entropy_bits+" бит")+kv("Алфавит",d.charset_size+" симв.")+kv("Подбор (offline)",d.crack_time_offline)+
  (d.notes&&d.notes.length?`<div class="mu" style="margin-top:6px;font-size:11px;color:var(--bad)">${esc(d.notes.join("; "))}</div>`:"");}
 if(id==="hash"){const hh=d.hashes;return Object.keys(hh).map(k=>`<div class="kv"><b>${k.toUpperCase()}</b><span class="sha" style="font-family:monospace;font-size:11px;cursor:pointer" onclick="navigator.clipboard&&navigator.clipboard.writeText('${hh[k]}')">${esc(hh[k])}</span></div>`).join("");}
 if(id==="hash_id")return kv("Длина",d.length)+kv("Вероятный тип",(d.possible||[]).join(" / "));
 if(id==="transform")return `<pre>${esc(d.result)}</pre>`;
 // ----- разведка сайта -----
 if(id==="site_recon"){const tech=(d.technologies||[]).map(x=>`<span class="tag good">${esc(x)}</span>`).join("")||'<span class="mu">—</span>';
  const socn=(d.socials||[]).map(x=>`<span class="tag">${esc(x)}</span>`).join("")||"—";
  const em=(d.emails||[]).map(x=>`<span class="tag">${esc(x)}</span>`).join("")||'<span class="mu">не найдено</span>';
  const ed=(d.external_domains||[]).slice(0,40).map(x=>`<span class="tag">${esc(x)}</span>`).join("");
  let h=`<div style="display:grid;grid-template-columns:1fr 1fr;gap:4px 18px">`;
  h+=kv("Хост",d.host)+kv("Статус",d.status)+kv("Заголовок",d.title)+kv("Язык",d.language)+
     kv("Сервер",d.server)+kv("Powered-by",d.powered_by)+kv("Размер",d.page_size_kb+" KB")+
     kv("Ссылки",`${d.links_internal} внутр. / ${d.links_external} внеш.`)+
     kv("Формы",d.forms+(d.has_login_form?" (есть форма входа)":""))+
     kv("Sec-заголовки",`${(d.security_headers||[]).length}/${d.security_headers_total}`)+`</div>`;
  if(d.description)h+=kv("Описание",d.description);
  if(d.generator)h+=kv("Generator",d.generator);
  if(d.canonical)h+=kv("Canonical",d.canonical);
  h+=`<div style="margin-top:8px"><b style="color:var(--ac2)">Технологии</b><div style="margin-top:5px">${tech}</div></div>`;
  h+=`<div style="margin-top:8px"><b style="color:var(--ac2)">Соцсети</b><div style="margin-top:5px">${socn}</div></div>`;
  h+=`<div style="margin-top:8px"><b style="color:var(--ac2)">Email на странице</b><div style="margin-top:5px">${em}</div></div>`;
  if(ed)h+=`<div style="margin-top:8px"><b style="color:var(--ac2)">Внешние домены</b><div style="margin-top:5px">${ed}</div></div>`;
  return h;}
 if(id==="tech")return kv("URL",d.final)+kv("Сервер",d.server)+kv("Powered-by",d.powered_by)+
  `<div style="margin-top:6px">${(d.technologies||[]).map(x=>`<span class="tag good">${esc(x)}</span>`).join("")||'<span class="mu">не определено</span>'}</div>`;
 if(id==="robots"){let h=kv("robots.txt",d.robots_found?"✓ есть":"нет")+kv("User-agent блоков",d.user_agents)+kv("Sitemap",(d.sitemaps||[]).join(" "))+kv("URL в sitemap",d.sitemap_urls_count);
  if((d.disallow||[]).length)h+=`<div style="margin-top:8px"><b style="color:var(--ac2)">Disallow</b><div style="margin-top:5px">${d.disallow.slice(0,60).map(x=>`<span class="tag miss">${esc(x)}</span>`).join("")}</div></div>`;
  if((d.sitemap_urls||[]).length)h+=`<div style="margin-top:8px"><b style="color:var(--ac2)">URL из карты</b><div style="margin-top:5px;max-height:160px;overflow:auto">${d.sitemap_urls.slice(0,120).map(x=>`<div style="font-size:11px;color:var(--mu)">${esc(x)}</div>`).join("")}</div></div>`;
  return h;}
 if(id==="redirects"){let h=kv("Переходов",d.count)+kv("Конечный URL",d.final);
  h+=`<div style="margin-top:8px">`+(d.hops||[]).map((x,i)=>`<div class="kv"><b>${i+1}. ${x.status}</b><span>${esc(x.url)}</span></div>`).join("")+`</div>`;return h;}
 if(id==="favicon")return kv("Favicon",d.favicon_url?'<a class="url" target="_blank" href="'+esc(d.favicon_url)+'">открыть</a>':"—")+
  `<div class="kv"><b>mmh3 (Shodan)</b><span style="font-weight:700;color:var(--ac2)">${esc(d.mmh3)}</span></div>`+
  kv("MD5",d.md5)+kv("Размер",d.bytes+" байт")+
  kv("Shodan-поиск",'<a class="url" target="_blank" href="'+esc(d.shodan_url)+'">'+esc(d.shodan)+'</a>');
 if(id==="email_sec"){const b=v=>v?'<span style="color:var(--ok)">✓</span>':'<span style="color:var(--bad)">✗</span>';
  return `<div class="kv"><b>Постура</b><span style="font-weight:700">${esc(d.posture_score)}</span></div>`+
  `<div class="kv"><b>SPF</b><span>${b(d.spf)} ${d.spf?esc(d.spf.slice(0,80)):"нет"}</span></div>`+
  `<div class="kv"><b>DMARC</b><span>${b(d.dmarc)} ${d.dmarc?esc(d.dmarc.slice(0,80)):"нет"}</span></div>`+
  `<div class="kv"><b>DKIM</b><span>${b((d.dkim_selectors||[]).length)} ${(d.dkim_selectors||[]).join(", ")||"не найдены частые селекторы"}</span></div>`+
  `<div class="kv"><b>MX</b><span>${b(d.has_mx)} ${(d.mx||[]).slice(0,3).join(", ")}</span></div>`;}
 if(id==="security_txt")return d.found?kv("Найден",'✓ '+esc(d.url))+Object.keys(d.fields||{}).map(k=>kv(k,(d.fields[k]||[]).join(", "))).join(""):kv("security.txt","не найден");
 if(id==="rdap"){const ev=d.events||{};let h=kv("Тип",d.type)+kv("Имя/диапазон",d.name)+kv("Handle",d.handle)+kv("Страна",d.country)+kv("Статусы",(d.status||[]).join(", "));
  if(d.start)h+=kv("Диапазон",d.start+" – "+d.end);
  for(const k in ev)h+=kv(k,ev[k]);
  if((d.entities||[]).length)h+=kv("Контакты",(d.entities||[]).join("; "));return h;}
 if(id==="reverse_ip"){if(d.error)return `<span style="color:var(--bad)">${esc(d.error)}</span>`;
  return kv("Домены на IP",d.count)+`<div style="margin-top:6px;max-height:200px;overflow:auto">${(d.domains||[]).map(x=>`<span class="tag">${esc(x)}</span>`).join("")}</div>`;}
 // ----- утилиты -----
 if(id==="jwt"){let h=kv("Алгоритм",d.alg)+kv("Тип",d.typ)+kv("Подпись",d.signature_present?"есть":"нет");
  if(d.expiry)h+=`<div class="kv"><b>Срок</b><span style="color:${d.expiry.expired?"var(--bad)":"var(--ok)"}">${d.expiry.expired?"истёк":"действует"} — ${esc(d.expiry.expires)}</span></div>`;
  h+=`<div style="margin-top:6px"><b style="color:var(--ac2)">Payload</b><pre>${esc(JSON.stringify(d.payload,null,2))}</pre></div>`;return h;}
 if(id==="cidr")return kv("Сеть",d.network)+kv("Broadcast",d.broadcast)+kv("Маска",d.netmask+" (/"+d.prefix+")")+kv("Всего адресов",d.total_addresses.toLocaleString("ru"))+kv("Хостов",d.usable_hosts.toLocaleString("ru"))+kv("Диапазон",d.first+" – "+d.last)+kv("Приватная",d.is_private?"да":"нет");
 if(id==="timestamp")return kv("Unix",d.unix)+kv("Unix (мс)",d.unix_ms)+kv("ISO UTC",d.iso_utc)+kv("RFC",d.rfc)+kv("День недели",d.weekday);
 if(id==="uuid")return d.generated?kv("UUID v4",'<span class="sha" style="cursor:pointer" onclick="navigator.clipboard&&navigator.clipboard.writeText(\''+d.generated+'\')">'+esc(d.generated)+'</span>'):kv("UUID",d.uuid)+kv("Версия",d.version)+kv("Вариант",d.variant)+(d.timestamp?kv("Время (v1)",d.timestamp):"");
 if(id==="idn")return kv("Punycode (ASCII)",d.ascii_punycode)+kv("Unicode",d.unicode)+kv("Алфавиты",(d.scripts||[]).join(", "))+(d.homograph_warning?`<div style="margin-top:6px;color:var(--bad);font-size:12px">Смешанные алфавиты — возможна фишинг-подмена (гомоглифы)</div>`:"");
 if(id==="entropy")return kv("Энтропия",d.entropy+" бит/символ")+kv("Всего",d.bits_total+" бит")+kv("Длина",d.length)+kv("Уникальных",d.unique_chars)+(d.looks_like_secret?`<div style="margin-top:6px;color:var(--warn);font-size:12px">Похоже на ключ/токен/секрет</div>`:"");
 if(id==="luhn")return `<div class="kv"><b>Результат</b><span style="font-weight:700;color:${d.valid?"var(--ok)":"var(--bad)"}">${d.valid?"✓ валиден":"✗ невалиден"}</span></div>`+kv("Цифр",d.digits);
 if(id==="base")return kv("DEC",d.decimal)+kv("HEX",d.hex)+kv("OCT",d.octal)+kv("BIN",d.binary)+kv("Бит",d.bit_length);
 if(id==="dork"){const L=d.links||{};return Object.keys(L).map(k=>`<div class="kv"><b>${esc(k)}</b><span><a class="url" target="_blank" href="${esc(L[k])}">открыть поиск </a></span></div>`).join("");}
 return fmtAny(d)}

/* ---------- верхние действия ---------- */
async function addUrls(){const list=$("#url").value.split(/[\s,]+/).filter(Boolean);if(!list.length)return;
 if(!cur)return toast("Сначала создайте кейс","bad");const b=$("#add");b.classList.add("loading");let n=0;
 for(const u of list){try{const r=await api("add",{case:cur.id,url:u});n++;toast(n+"/"+list.length+": "+r.status,r.status.startsWith("OK")?"ok":"bad")}catch(e){toast(e.message,"bad")}await refresh()}
 b.classList.remove("loading");$("#url").value=""}
$("#add").onclick=addUrls;$("#url").onkeydown=e=>{if(e.key==="Enter")addUrls()};
$("#ver").onclick=async()=>{if(!cur)return;await refresh();const i=st.integrity;
 toast("Снимки: "+i.snap_ok+" целы, "+i.snap_bad+" нарушены. Журнал: "+(i.chain?"цел":"НАРУШЕН"),i.snap_bad||!i.chain?"bad":"ok")};
function dl(kind){if(!cur)return;const a=document.createElement("a");a.href=`/download/${kind}?case=${cur.id}&t=${T}&lang=${L10N.lang}`;
 if(kind==="report")a.target="_blank";else a.download="";document.body.append(a);a.click();a.remove();setTimeout(refresh,800)}
$("#rep").onclick=e=>{e.stopPropagation();if(!cur)return toast("Сначала выберите кейс","bad");const r=e.currentTarget.getBoundingClientRect();
 showMenu(Math.max(8,r.right-300),r.bottom+6,[["Экспорт кейса",null],["Отчёт HTML (откроется в браузере)",()=>dl("report")],["Пакет кейса для коллеги (с подписью)",()=>dl("package")],["Импорт пакета кейса…",openImport],["Пакет доказательств ZIP",()=>dl("evidence")],["Веб-архив WARC (ReplayWeb.page, pywb)",()=>dl("warc")],
  ["Отчёт Word (полный)",()=>dl("docx")],["Справка Word (кратко)",()=>dl("docx_brief")],["Отчёт PDF",()=>dl("pdf")],
  ["Отчёт без персональных данных: HTML",()=>dl("report_redacted")],["Без персональных данных: Word",()=>dl("docx_redacted")],["Без персональных данных: PDF",()=>dl("pdf_redacted")],
  ["Презентация цепочки (по шагам)",()=>window.open(`/download/slides?case=${cur.id}&t=${T}&lang=${L10N.lang}`,"_blank")],["Проверяемый отчёт HTML (сам себя проверяет)",()=>dl("verify")],["Якоря в блокчейне…",openAnchors],
  ["Весь кейс JSON",()=>dl("json")],["Сущности CSV (Excel)",()=>dl("csv")],["Граф связей",null],
  ["GEXF — для Gephi",()=>dl("gexf")],["GraphML — yEd, Gephi, Cytoscape",()=>dl("graphml")],["Таблица связей CSV — Maltego",()=>dl("edges")],
  ["Картинка графа PNG",exportPng]])};
$("#cmp").onclick=openCompare;
$("#ddir").onclick=async()=>{const i=await api("info");try{await api("open_data_dir",{})}catch(x){}toast("Данные: "+i.data_dir,"ok")};
$("#set").onclick=openSettings;
const KEYN={shodan:"Shodan",virustotal:"VirusTotal",abuseipdb:"AbuseIPDB",urlscan:"urlscan.io",otx:"AlienVault OTX",github:"GitHub token",anthropic:"Claude API (Anthropic)",
 deepl:"DeepL (перевод)",libretranslate:"LibreTranslate: ключ",opensanctions:"OpenSanctions",companies_house:"Companies House (Великобритания)",opencorporates:"OpenCorporates",
 etherscan:"Etherscan",mapillary:"Mapillary: токен",windy:"Windy Webcams",vk:"VK: сервисный ключ",intelx:"Intelligence X",wigle:"WiGLE: имя API:токен",
 tg_bot:"Telegram: токен своего бота",discord_bot:"Discord: токен своего бота"};
const chk=(id,on,t)=>`<label class="gl" style="color:var(--tx)"><input type="checkbox" id="${id}" ${on?"checked":""}> ${t}</label>`;
async function openSettings(){const s=await api("settings"),i=await api("info");
 const b=modal("Настройки",`<div class="hint" style="margin-bottom:10px">Все ключи необязательны: без них работают бесплатные источники. Ключи хранятся только на этом компьютере,
  зашифрованные средствами Windows (DPAPI) — их может расшифровать только ваша учётная запись. Здесь видны только последние 4 символа,
  а из ошибок, отчётов и сохранённых результатов ключи вырезаются. Платные сервисы вы оплачиваете им напрямую — Provenio ничего не берёт.</div>
  <div class="sec" style="margin:0 0 12px"><b>Интерфейс</b>
   <div class="frow"><label>Язык</label>${langSelect("slang")}</div>
   <div class="frow"><label>Тема</label><div class="segs" id="stheme" style="justify-self:start">${[["dark","Тёмная"],["light","Светлая"],["system","Как в системе"]].map(([v,l])=>`<button type="button" data-v="${v}" class="${(document.documentElement.dataset.theme||"dark")===v?"on":""}">${l}</button>`).join("")}</div></div>
   <div class="frow"><label>Размер интерфейса</label><div class="segs" id="szoom" style="justify-self:start">${[["1","100%"],["1.15","115%"],["1.3","130%"],["1.5","150%"]].map(([v,l])=>`<button type="button" data-v="${v}" class="${String(uiZ())===v?"on":""}">${l}</button>`).join("")}</div></div>
   ${chk("scontr",document.documentElement.dataset.contrast==="high","Высокий контраст: ярче подписи и границы, толще рамка фокуса")}
   ${chk("scvd",document.documentElement.dataset.cvd==="1","Цвета графа, различимые при дальтонизме")}
   ${chk("sboot",s.boot_anim!==false,"Анимация запуска: проверка происхождения при входе")}
   ${chk("sreprus",s.report_ru,"Отчёты всегда на русском (иначе — на языке интерфейса)")}
   <div class="hint">Меняется сразу. Перевод машинный; юридические документы остаются на русском.</div></div>
  <div class="frow"><label>Прокси: HTTP, SOCKS5 или Tor</label><input id="sproxy" placeholder="http://127.0.0.1:8080 или socks5h://127.0.0.1:9050" value="${esc(s.proxy)}"></div>
  <div class="row" style="gap:8px;margin:-2px 0 10px"><button class="ghost" id="stor" type="button">Tor Browser (9150)</button><button class="ghost" id="stor2" type="button">Служба Tor (9050)</button><button class="ghost" id="sopsec" type="button">Проверить анонимность</button></div>
  <div class="frow"><label>Таймаут запросов, с</label><input id="stime" type="number" min="5" max="120" value="${esc(s.timeout)}"></div>
  ${Object.keys(KEYN).map(k=>`<div class="frow"><label>${KEYN[k]}</label><input data-k="${k}" class="skey" placeholder="не задан" value="${esc(s.keys[k]||"")}"></div>`).join("")}
  <div class="frow"><label>Модель для ИИ-сводки</label><select id="smodel">${(i.ai_models||[]).map(m=>`<option ${m===s.ai_model?"selected":""}>${m}</option>`).join("")}</select></div>
  <div class="sec" style="margin-top:14px"><b>Архивация страниц</b>
   ${chk("scap",s.capture_screenshot,"Сохранять скриншот страницы (PNG) как доказательство")}
   ${chk("spdf",s.capture_pdf,"Сохранять страницу в PDF")}
   <div class="hint">${i.browser?"Браузер для снимков: "+esc(i.browser):"Не найден Microsoft Edge или Chrome — скриншоты недоступны"}</div></div>
  <div class="sec"><b>Метка времени RFC 3161 для пакета доказательств</b>
   ${chk("stsa",s.tsa_enabled,"Заверять manifest.json у независимой службы времени (TSA)")}
   ${chk("sots",s.ots_enabled!==false,"Закреплять пакет в блокчейне Bitcoin (OpenTimestamps, бесплатно)")}
   <div class="frow"><label>Служба TSA</label><input id="stsau" placeholder="http://timestamp.digicert.com (по умолчанию)" value="${esc(s.tsa_url||"")}"></div></div>
  <div class="sec"><b>Скрытность</b>${chk("sstealth",s.stealth_ua,"Представляться сайтам обычным браузером (иначе сайт видит «Provenio … OSINT-research»)")}</div>
  <div class="sec"><b>Забота о себе</b>${chk("sgentle",s.gentle,"Бережный режим: размывать картинки и скриншоты, пока не нажмёте на них")}
   <div class="frow"><label>Напоминать о перерыве каждые, мин</label><input id="sbreak" type="number" min="0" max="240" placeholder="0 — не напоминать" value="${esc(s.break_min||"")}"></div></div>
  <div class="sec"><b>Перевод и локальная модель</b>
   <div class="frow"><label>LibreTranslate: адрес</label><input id="strurl" placeholder="https://libretranslate.example.org" value="${esc(s.translate_url||"")}"></div>
   <div class="frow"><label>Ollama: адрес</label><input id="sollama" placeholder="http://127.0.0.1:11434" value="${esc(s.ollama_url||"")}"></div>
   <div class="frow"><label>Ollama: модель</label><input id="sollm" placeholder="qwen2.5:7b (пусто — первая установленная)" value="${esc(s.ollama_model||"")}"></div>
   <div class="hint">Локальная модель работает на вашем компьютере: текст кейса никуда не отправляется.</div></div>
  <div class="sec"><b>Резервные копии</b>${chk("sbak",s.backup_auto!==false,"Каждый день делать копию базы и настроек")}
   <div class="frow"><label>Папка для копий</label><input id="sbakdir" placeholder="пусто — папка данных\\backups (лучше — другой диск или флешка)" value="${esc(s.backup_dir||"")}"></div>
   <div class="frow"><label>Хранить копий</label><input id="sbakn" type="number" min="1" max="365" value="${esc(s.backup_keep||14)}"></div>
   <div class="row" style="gap:8px"><button class="ghost" id="sbaknow" type="button">Копии и восстановление</button></div></div>
  <div class="sec"><b>Шифрование базы</b><div class="hint" id="svault">…</div></div>
  <div class="sec"><b>Прочее</b>${chk("supd",s.check_updates,"Проверять обновления на GitHub при запуске")}</div>
  <div class="sec"><b>Портативный режим</b><div class="hint">${i.portable?"✓ Включён: данные хранятся в папке ProvenioData рядом с программой.":"Данные в профиле пользователя: "+esc(i.data_dir)}</div>
   ${i.portable?"":`<button class="ghost" id="sport" style="margin-top:6px">Перенести данные к программе (флешка)</button>`}</div>
  ${accountSection()}
  <div class="row" style="margin-top:14px"><button class="btn" id="ssave">Сохранить</button><span class="pmsg">Provenio ${esc(i.version)}${i.overlay?` (лёгкое обновление поверх exe ${esc(i.build)})`:""} · инструментов: ${i.tools} · сайтов для поиска по нику: ${i.sites}<br>Данные: ${esc(i.data_dir)}${i.overlay_note&&!i.overlay&&/не запустился/.test(i.overlay_note)?`<br>${esc(i.overlay_note)}`:""}</span>
   ${i.overlay?`<button class="ghost" id="srollback" title="Вернуться к версии, встроенной в exe">Откатить лёгкое обновление</button>`:""}</div>`);
 if(b.querySelector("#srollback"))b.querySelector("#srollback").onclick=async()=>{if(!confirm("Откатить лёгкое обновление? Provenio перезапустится в версии exe "+i.build+". Кейсы не затрагиваются."))return;
  try{await api("update_rollback",{});toast("Перезапуск…","ok")}catch(x){toast(x.message,"bad")}};
 b.querySelector("#ssave").onclick=async()=>{const keys={};b.querySelectorAll(".skey").forEach(x=>keys[x.dataset.k]=x.value);
  const g=id=>b.querySelector(id);
  try{await api("settings",{proxy:g("#sproxy").value,timeout:+g("#stime").value||15,keys,ai_model:g("#smodel").value,
   capture_screenshot:g("#scap").checked,capture_pdf:g("#spdf").checked,tsa_enabled:g("#stsa").checked,ots_enabled:g("#sots").checked,tsa_url:g("#stsau").value,check_updates:g("#supd").checked,
   stealth_ua:g("#sstealth").checked,report_ru:g("#sreprus").checked,boot_anim:g("#sboot").checked,backup_auto:g("#sbak").checked,backup_dir:g("#sbakdir").value,backup_keep:g("#sbakn").value,gentle:g("#sgentle").checked,break_min:g("#sbreak").value,translate_url:g("#strurl").value,ollama_url:g("#sollama").value,ollama_model:g("#sollm").value});
   toast("Настройки сохранены","ok");closeModal();loadCare()}catch(x){toast(x.message,"bad")}};
 b.querySelector("#slang").onchange=async e=>{await setLang(e.target.value);savePrefs({lang:e.target.value})};
 b.querySelector("#sbaknow").onclick=()=>{closeModal();openBackups()};vaultBox(b.querySelector("#svault"));
 b.querySelectorAll("#szoom button").forEach(x=>x.onclick=()=>{b.querySelectorAll("#szoom button").forEach(y=>y.classList.toggle("on",y===x));applyZoom(x.dataset.v);savePrefs({zoom:x.dataset.v})});
 b.querySelector("#scontr").onchange=e=>{document.documentElement.dataset.contrast=e.target.checked?"high":"normal";themeColors();savePrefs({contrast:e.target.checked?"high":"normal"})};
 b.querySelector("#scvd").onchange=e=>{document.documentElement.dataset.cvd=e.target.checked?"1":"0";themeColors();savePrefs({cvd:e.target.checked})};
 b.querySelectorAll("#stheme button").forEach(x=>x.onclick=()=>{b.querySelectorAll("#stheme button").forEach(y=>y.classList.toggle("on",y===x));
  setTheme(x.dataset.v);savePrefs({theme:x.dataset.v})});
 b.querySelector("#stor").onclick=()=>{b.querySelector("#sproxy").value="socks5h://127.0.0.1:9150"};
 b.querySelector("#stor2").onclick=()=>{b.querySelector("#sproxy").value="socks5h://127.0.0.1:9050"};
 b.querySelector("#sopsec").onclick=()=>{closeModal();openOpsec()};
 bindAccount(b);
 const sp=b.querySelector("#sport");if(sp)sp.onclick=async()=>{if(!confirm("Скопировать все данные в папку ProvenioData рядом с программой и включить портативный режим?"))return;
  try{const r=await api("portable",{});toast(r.message,"ok");closeModal()}catch(x){toast(x.message,"bad")}}}

/* =================== 2.1: ДОСЬЕ =================== */
async function openDossier(id){if(!cur)return;let d;try{d=await api(`dossier?case=${cur.id}&id=${id}`)}catch(x){return toast(x.message,"bad")}
 const e=d.entity,col=d.confidence>=75?"var(--ok)":d.confidence>=45?"var(--warn)":"var(--bad)";
 const b=modal(`Досье: ${esc(e.value)}`,`<div class="row" style="margin-bottom:10px"><span class="badge">${esc(TL[e.type]||e.type)}</span>
  <span class="pill" style="color:${col}">достоверность ${d.confidence}% · ${esc(d.label)}</span><span class="pill">источников: ${d.sources.length}</span>
  ${d.domains.length?`<span class="pill">независимых доменов: ${d.domains.length}</span>`:""}</div>
  <div class="row" id="dtools" style="margin-bottom:8px"></div>
  ${d.other_cases.length?sec("Встречается в других кейсах",d.other_cases.map(c=>`<span class="tag good">${esc(c.name)}</span>`).join("")):""}
  ${sec("Источники",tbl(["#","Что","Когда","Надёжн."],d.sources.map(s=>[s.id,(s.kind==="tool"?""+esc(s.tool)+": "+esc(s.query):esc(s.title||s.url))+`<br><small class="mu">${esc(s.url)}</small>`,esc(s.fetched),s.reliability+"/5"])))}
  ${d.context.length?sec("Контекст упоминаний",d.context.map(c=>`<div class="pmsg" style="border-left:2px solid var(--bd2);padding-left:8px;margin:6px 0"><b>#${c.source}</b> ${esc(c.text)}</div>`).join("")):""}
  ${d.related.length?sec("Связанные сущности (общие источники)",d.related.map(r=>`<span class="tag" style="cursor:pointer" data-rid="${r.id}">${esc(TL[r.type]||r.type)}: ${esc(r.value)} ×${r.shared}</span>`).join("")):""}
  ${d.timeline.length?sec("Хронология",d.timeline.map(t=>`<div class="kv"><b style="font-family:Consolas,monospace">${esc(t.date)}</b><span>${esc(t.label)} <span class="mu">#${t.source}</span></span></div>`).join("")):""}`);
 let q=e.value,list=PIVOTS[e.type]||[];if(e.type==="account"){q=e.value.split(":")[1];list=["username","github","telegram"]}
 b.querySelector("#dtools").insertAdjacentHTML("beforebegin",entityExtras(id));
 b.querySelector("#dtools").innerHTML=`<button class="btn" data-chain="1">В цепочку</button>`+list.map(id=>{const t=TOOLS.find(t=>t.id===id);return t?`<button class="ghost" data-tid="${id}">${esc(t.tn)}</button>`:""}).join("");
 b.onclick=async ev=>{if(await entityExtrasClick(ev,id))return;if(ev.target.closest("[data-chain]")){closeModal();chainFrom({kind:"entity",ref:id,title:`${TL[e.type]||e.type}: ${e.value}`});return}
  const t=ev.target.closest("[data-tid]");if(t){runPivot(t.dataset.tid,q,e);closeModal();return}
  const r=ev.target.closest("[data-rid]");if(r)openDossier(+r.dataset.rid)}}

/* =================== ЦЕПОЧКА РАССЛЕДОВАНИЯ: что нашли → где → к чему привело =================== */
const CK={entity:"Находка",source:"Источник",tool:"Инструмент",note:"Заметка",reasoning:"Рассуждение",conclusion:"Вывод"};
let CHAIN=[],CHAIN_CASE=null,CHAIN_CUR=null;
async function loadChain(){if(!cur)return;CHAIN=await api("chain?case="+cur.id);CHAIN_CASE=cur.id;
 if(!CHAIN.some(s=>s.id===CHAIN_CUR))CHAIN_CUR=CHAIN.length?CHAIN[CHAIN.length-1].id:null;renderChain();
 $("#c-chain").textContent=CHAIN.length||""}
function chainTree(){const ids=new Set(CHAIN.map(s=>s.id)),kids=new Map();
 for(const s of CHAIN){const p=ids.has(s.parent_id)?s.parent_id:null;if(!kids.has(p))kids.set(p,[]);kids.get(p).push(s)}return kids}
function renderChain(){const P=$("#p-chain");if(!P)return;if(!cur){P.innerHTML="";return}
 const kids=chainTree();
 const node=s=>`<div class="cnode"><div class="ccard k-${s.kind} ${s.id===CHAIN_CUR?"cur":""}" data-cid="${s.id}" tabindex="0">
   <div class="chd"><span class="ckind">${CK[s.kind]||s.kind}</span><span class="ctime">${esc((s.created||"").slice(0,16))}</span></div>
   <b class="ctl">${esc(s.title)}</b>${s.note?`<div class="cnote">${esc(s.note)}</div>`:""}
   <div class="cact"><button class="ghost" data-ca="child">Следующий шаг</button>${s.ref&&s.kind!=="note"&&s.kind!=="conclusion"?`<button class="ghost" data-ca="open">Открыть</button>`:""}
   <button class="ghost" data-ca="edit">Изменить</button><button class="ghost x2" data-ca="del" aria-label="Удалить шаг" title="Удалить шаг"></button></div></div>
   ${(kids.get(s.id)||[]).length?`<div class="ckids">${kids.get(s.id).map(node).join("")}</div>`:""}</div>`;
 const roots=kids.get(null)||[];
 const blind=ME&&ME.role==="blind"?`<div class="chbar"><div><b>Мой вывод вслепую</b><div class="hint">Вы видите улики и путь к ним, но не выводы владельца кейса. Сформулируйте свой — потом их сравнят.</div>
   <textarea id="blt" rows="2" style="width:100%;margin-top:8px" placeholder="Например: аккаунты принадлежат одному человеку, живущему в UTC+3"></textarea></div><button class="btn" id="blgo">Записать</button></div><div id="bll"></div>`:"";
 P.innerHTML=blind+`<div class="chbar"><div><b>Цепочка расследования</b><div class="hint">Путь от находки к находке: что нашли, где и к чему это привело. Когда вы запускаете инструмент из карточки на графе, шаг добавляется сам.</div></div>
  <button class="btn" id="chadd">Добавить шаг</button></div>
  ${roots.length?`<div class="ctree">${roots.map(node).join("")}</div>`
   :`<div class="empty"><b>Цепочка пуста</b>Начните с первой находки: «Добавить шаг», кнопка «В цепочку» в карточке графа или у источника.</div>`}
  ${(()=>{const d=(st.marks||[]).filter(m=>m.status==="discarded");if(!d.length)return"";
   return `<div class="chdrop"><div class="cap" style="padding:0 0 6px">Отброшенные зацепки · ${d.length}</div>${d.map(m=>{const x=m.kind==="entity"?st.entities.find(e=>e.id===m.ref_id):st.sources.find(s=>s.id===m.ref_id);
    return `<div class="sug"><span><b>${esc(x?(x.value||srcTitle(x)):"#"+m.ref_id)}</b> — ${esc(m.reason||"причина не указана")}</span><button class="ghost" data-undrop="${m.kind}:${m.ref_id}">Вернуть</button></div>`}).join("")}</div>`})()}`}
$("#p-chain").onclick=async e=>{if(e.target.id==="chadd")return chainModal({parent:CHAIN_CUR});
 if(e.target.id==="blgo"){const t=$("#blt").value.trim();if(!t)return toast("Сформулируйте вывод","bad");
  try{const l=await api("blind",{case:cur.id,text:t});$("#blt").value="";$("#bll").innerHTML=l.map(x=>`<div class="sug"><span>${esc(x.text)}</span><span class="mu">${esc(x.ts.slice(0,16))}</span></div>`).join("");toast("Вывод записан","ok")}catch(x){toast(x.message,"bad")}return}
 const ud=e.target.closest("[data-undrop]");if(ud){const[k,i]=ud.dataset.undrop.split(":");await api("mark",{case:cur.id,kind:k,id:+i,status:""});await refresh();renderChain();return}
 const card=e.target.closest("[data-cid]");if(!card)return;const s=CHAIN.find(x=>x.id===+card.dataset.cid);if(!s)return;
 CHAIN_CUR=s.id;$$("#p-chain .ccard.cur").forEach(c=>c.classList.remove("cur"));card.classList.add("cur");
 const b=e.target.closest("[data-ca]");if(!b)return;const a=b.dataset.ca;
 if(a==="child")chainModal({parent:s.id});
 else if(a==="edit")chainModal(s);
 else if(a==="del"){if(!confirm("Удалить шаг? Его продолжения перейдут к предыдущему шагу. Это попадёт в журнал аудита."))return;
  await api("chain",{action:"delete",id:s.id});loadChain();undoToast("Шаг удалён")}
 else if(a==="open")chainOpen(s)};
{const _rc=renderChain;renderChain=function(){_rc();chainWeights()}}
function chainOpen(s){const id=+s.ref;
 if(s.kind==="entity"){if(st.entities.some(e=>e.id===id))openDossier(id);else toast("Этой находки больше нет в кейсе","bad")}
 else if(st.sources.some(x=>x.id===id)){SEL=id;setTab("src")}else toast("Источник удалён","bad")}
function chainModal(s){const edit=!!s.id,opts=CHAIN.filter(x=>!edit||x.id!==s.id),kids=chainTree(),depth=new Map();
 (function walk(p,d){(kids.get(p)||[]).forEach(x=>{depth.set(x.id,d);walk(x.id,d+1)})})(null,0);
 const par=edit?s.parent_id:s.parent;
 const b=modal(edit?"Изменить шаг":"Новый шаг цепочки",`
  <div class="frow"><label for="chk">Что это</label><select id="chk">${Object.entries(CK).map(([k,v])=>`<option value="${k}" ${k===(s.kind||"note")?"selected":""}>${v}</option>`).join("")}</select></div>
  <div class="frow"><label for="cht">Коротко</label><input id="cht" maxlength="300" value="${esc(s.title||"")}" placeholder="Например: email на странице контактов"></div>
  <div class="frow"><label for="chn">Подробности</label><textarea id="chn" rows="4" placeholder="Где нашли, как проверили, почему это важно">${esc(s.note||"")}</textarea></div>
  <div class="frow"><label for="chp">После какого шага</label><select id="chp"><option value="">— это начало цепочки —</option>${opts.map(x=>
   `<option value="${x.id}" ${x.id===par?"selected":""}>${" ".repeat(depth.get(x.id)||0)}${esc(CK[x.kind]||x.kind)}: ${esc(x.title.slice(0,70))}</option>`).join("")}</select></div>
  ${edit||s.ref?"":`<div class="frow"><label for="chr">Связать с</label><select id="chr"><option value="">— ни с чем —</option>
   <optgroup label="Находки">${st.entities.slice(0,400).map(e=>`<option value="e${e.id}">${esc((TL[e.type]||e.type)+": "+e.value.slice(0,70))}</option>`).join("")}</optgroup>
   <optgroup label="Источники">${st.sources.map(x=>`<option value="s${x.id}">#${x.id} ${esc(srcTitle(x).slice(0,70))}</option>`).join("")}</optgroup></select></div>`}
  <div class="row" style="justify-content:flex-end;margin-top:14px"><button class="btn" id="chsave">${edit?"Сохранить":"Добавить шаг"}</button></div>`);
 const r=b.querySelector("#chr");
 if(r)r.onchange=()=>{const v=r.value,t=b.querySelector("#cht"),k=b.querySelector("#chk");if(!v)return;
  if(v[0]==="e"){const e=st.entities.find(x=>x.id===+v.slice(1));k.value="entity";if(!t.value)t.value=`${TL[e.type]||e.type}: ${e.value}`}
  else{const x=st.sources.find(y=>y.id===+v.slice(1));if(k.value!=="tool")k.value="source";if(!t.value)t.value=srcTitle(x)}};
 b.querySelector("#chsave").onclick=async ev=>{const g=id=>b.querySelector(id);
  const body={case:cur.id,kind:g("#chk").value,title:g("#cht").value,note:g("#chn").value,parent:g("#chp").value||null};
  if(!body.title.trim()){g("#cht").focus();return toast("Напишите коротко, что это за шаг","bad")}
  ev.target.classList.add("loading");
  try{if(edit)await api("chain",{action:"update",id:s.id,...body});
   else{body.ref=s.ref!=null&&s.ref!==""?String(s.ref):(r&&r.value?r.value.slice(1):"");CHAIN_CUR=(await api("chain",{action:"add",...body})).id}
   closeModal();await loadChain();if(tab!=="chain")toast("Шаг добавлен в цепочку","ok")}
  catch(x){toast(x.message,"bad");ev.target.classList.remove("loading")}}}
async function chainFrom(o){if(!cur)return;if(CHAIN_CASE!==cur.id)await loadChain();chainModal({...o,parent:CHAIN_CUR})}
async function chainAuto(e,t,q,saved){try{if(CHAIN_CASE!==cur.id)await loadChain();
  let es=CHAIN.find(s=>s.kind==="entity"&&s.ref===String(e.id));
  if(!es)es={id:(await api("chain",{action:"add",case:cur.id,kind:"entity",ref:String(e.id),title:`${TL[e.type]||e.type}: ${e.value}`,parent:CHAIN_CUR})).id};
  CHAIN_CUR=(await api("chain",{action:"add",case:cur.id,kind:"tool",ref:String(saved.source),parent:es.id,title:`${t.tn}: ${q}`,
   note:`Результат сохранён как источник #${saved.source}. Новых связей: ${saved.entities||0}.`})).id;
  await loadChain()}catch(x){}}

/* =================== 3.4: ОДИНАКОВЫЕ КАРТИНКИ И ПРОТИВОРЕЧИЯ =================== */
function dhash(url){return new Promise(res=>{const im=new Image();im.onload=()=>{try{
  const a=document.createElement("canvas");a.width=a.height=64;const ax=a.getContext("2d");ax.imageSmoothingQuality="high";ax.drawImage(im,0,0,64,64);
  const c=document.createElement("canvas");c.width=9;c.height=8;const x=c.getContext("2d");x.imageSmoothingQuality="high";x.drawImage(a,0,0,9,8);
  const d=x.getImageData(0,0,9,8).data,h=[];let m=0;
  for(let y=0;y<8;y++)for(let i=0;i<8;i++){const p=(y*9+i)*4,q=p+4,g=d[p]*.299+d[p+1]*.587+d[p+2]*.114;m+=g;h.push(g>d[q]*.299+d[q+1]*.587+d[q+2]*.114?1:0)}
  h.mean=m/64;res(h)}catch(e){res(null)}};im.onerror=()=>res(null);im.src=url})}
const hamming=(a,b)=>{let n=0;for(let i=0;i<64;i++)n+=a[i]!==b[i];return n};
async function openImageDupes(){if(!cur)return toast("Сначала выберите кейс","bad");
 const b=modal("Одинаковые картинки в кейсе",`<div class="hint">Скриншоты источников и картинки из результатов инструментов (аватары и т. п.) сравниваются по перцептивному хэшу:
  одно и то же фото находится даже после обрезки, сжатия и смены размера.</div><div class="prog ind" style="margin:14px 0"><i></i></div><div class="pmsg" id="imsg">Собираю картинки кейса…</div><div id="ires"></div>`);
 let r;try{r=await api("case_images?case="+cur.id)}catch(x){b.querySelector("#imsg").textContent=x.message;return}
 const items=r.images;b.querySelector("#imsg").textContent=`Считаю хэши: ${items.length} картинок…`;
 const tok=u=>u+(u.includes("?")?"&":"?")+"t="+T;
 const hs=await Promise.all(items.map(it=>dhash(tok(it.url))));
 const ok=items.map((it,i)=>({...it,h:hs[i]})).filter(x=>x.h);
 const par=ok.map((_,i)=>i),find=i=>par[i]===i?i:(par[i]=find(par[i]));
 for(let i=0;i<ok.length;i++)for(let j=i+1;j<ok.length;j++)if(hamming(ok[i].h,ok[j].h)<=10&&Math.abs(ok[i].h.mean-ok[j].h.mean)<=40)par[find(i)]=find(j);
 const groups={};ok.forEach((x,i)=>(groups[find(i)]||(groups[find(i)]=[])).push(x));
 const multi=Object.values(groups).filter(g=>g.length>1&&new Set(g.map(x=>x.origin||x.url)).size>1);
 const pb=b.querySelector(".prog");if(pb)pb.remove();
 b.querySelector("#imsg").textContent=`Проверено картинок: ${ok.length}${r.found_urls>r.checked_urls?` (из ${r.found_urls} адресов взяты первые ${r.checked_urls})`:""}. Групп совпадений: ${multi.length}.`;
 b.querySelector("#ires").innerHTML=multi.length?multi.map((g,k)=>`<div class="igrp"><div class="row"><b>Совпадение ${k+1} · ${g.length} картинки</b><span class="grow"></span>
   <button class="ghost" data-ig="${k}">В цепочку</button></div><div class="ithumbs">${g.map(x=>`<figure><img src="${esc(tok(x.url))}" alt="" loading="lazy">
   <figcaption>${esc(x.label)}<br><span class="mu">источник #${x.source}</span></figcaption></figure>`).join("")}</div></div>`).join("")
  :'<div class="empty" style="padding:30px"><b>Одинаковых картинок нет</b>Ни одна картинка не повторяется в разных источниках кейса.</div>';
 b.onclick=e=>{const t=e.target.closest("[data-ig]");if(!t)return;const g=multi[+t.dataset.ig];closeModal();
  chainFrom({kind:"conclusion",title:`Одна и та же картинка в ${g.length} местах`,note:g.map(x=>`${x.label} (источник #${x.source})`).join("\n")})}}
async function openContradictions(){if(!cur)return toast("Сначала выберите кейс","bad");let r;
 try{r=await api("contradictions?case="+cur.id)}catch(x){return toast(x.message,"bad")}
 const b=modal("Противоречия в датах",`<div class="hint">Даты из страниц, WHOIS и RDAP, веб-архива и профилей аккаунтов сверяются между собой.
  Каждая несостыковка — повод проверить вручную: подделка даты, смена владельца домена или ника.</div>
  ${r.length?r.map((c,i)=>`<div class="flag warn ctr"><b>${esc(c["Вид"])}</b><div>${esc(c["Что не сходится"])}</div>
   <div class="pmsg">${esc(c["Пояснение"])}</div><div class="row" style="margin-top:6px">${c["Источники"].map(id=>`<button class="ghost" data-cs="${id}">Источник #${id}</button>`).join("")}
   <button class="ghost" data-cc="${i}">В цепочку</button></div></div>`).join("")
  :'<div class="empty" style="padding:30px"><b>Противоречий не найдено</b>Чтобы проверка работала, сохраните в кейс WHOIS, RDAP или «Хронологию домена» и профили аккаунтов.</div>'}`);
 b.onclick=e=>{const s_=e.target.closest("[data-cs]");if(s_){closeModal();SEL=+s_.dataset.cs;setTab("src");return}
  const c=e.target.closest("[data-cc]");if(c){const x=r[+c.dataset.cc];closeModal();chainFrom({kind:"conclusion",title:x["Что не сходится"].slice(0,290),note:x["Пояснение"]})}}}

/* =================== 3.5: СОХРАНЕНИЕ ДОКАЗАТЕЛЬСТВ =================== */
const ATL={screenshot:"Скриншот",witness:"Свидетель",pdf:"PDF",video:"Видео",redacted:"Скриншот (скрыто)",protocol:"Протокол осмотра",
 tls:"TLS-цепочка",inspection:"Данные осмотра",stamped:"Скриншот со штампом",material:"Материал источника",receipt:"Квитанция"};
/* --- 3.5: сеть, легенды, бережный режим, перерывы --- */
const NETL={tor:"Tor",socks:"SOCKS5",proxy:"Прокси",direct:"Напрямую"};let CARE={break_min:0},ACTIVE=0,LASTIN=Date.now(),SNOOZE=0;
async function loadCare(){try{CARE=await api("netmode")}catch(_){return}const n=$("#netb");
 if(n){n.textContent="Сеть: "+NETL[CARE.mode];n.classList.toggle("warn",CARE.mode==="direct");n.title=CARE.mode==="direct"?"Сайты видят ваш IP-адрес. Нажмите, чтобы проверить анонимность":"Запросы идут через "+NETL[CARE.mode]}
 document.body.classList.toggle("gentle",!!CARE.gentle)}
$("#netb").onclick=()=>openOpsec();
["pointerdown","keydown","wheel"].forEach(t=>addEventListener(t,()=>{LASTIN=Date.now()},{passive:true}));
setInterval(()=>{if(!CARE.break_min||document.visibilityState!=="visible"||Date.now()-LASTIN>120000)return;ACTIVE+=30;
 if(ACTIVE>=CARE.break_min*60&&Date.now()>SNOOZE&&!$("#brk")){const d=document.createElement("div");d.id="brk";d.className="brk";d.setAttribute("role","status");
  d.innerHTML=`<b>Вы работаете ${Math.round(ACTIVE/60)} минут без перерыва</b><div class="mu">Отойдите от экрана хотя бы на 5 минут: тяжёлые материалы утомляют незаметно.</div><div class="row" style="gap:8px;margin-top:8px"><button class="btn" data-b="done">Сделал перерыв</button><button class="ghost" data-b="later">Через 10 минут</button></div>`;
  d.onclick=e=>{const b=e.target.closest("[data-b]");if(!b)return;if(b.dataset.b==="done")ACTIVE=0;else SNOOZE=Date.now()+600000;d.remove()};document.body.append(d)}},30000);
document.addEventListener("click",e=>{if(!document.body.classList.contains("gentle"))return;const im=e.target.closest("img,video");
 if(im&&!im.classList.contains("reveal")&&!im.closest(".nogentle")){e.preventDefault();e.stopPropagation();im.classList.add("reveal")}},true);
async function openOpsec(){const b=modal("Моя анонимность",`<div class="hint">Что о вас видят сайты, когда Provenio собирает данные. Проверка обращается к check.torproject.org напрямую и через ваш прокси.</div><div class="prog ind" style="margin:12px 0"><i></i></div><div id="opr"></div>`);
 try{const j=await api("job",{name:"opsec_check",q:"проверка"});const f=await waitJob(j.id);const pb=b.querySelector(".prog");if(pb)pb.remove();
  const r=f.result||{"Ошибка":f.error},box=b.querySelector("#opr");if(!box)return;
  box.innerHTML=`<div class="flag ${r["Итог"]==="в порядке"?"":"warn"}"><b>${esc(r["Итог"]||"")}</b>${(r["Предупреждения"]||[]).map(w=>`<div>${esc(w)}</div>`).join("")}</div>`+fmtAny(Object.fromEntries(Object.entries(r).filter(([k])=>!["Итог","Предупреждения"].includes(k))))}catch(x){toast(x.message,"bad")}}
const PUPF=[["name","Имя легенды"],["platform","Платформа"],["handle","Ник или ссылка"],["email","Почта легенды"],["phone","Телефон легенды"],["status","Статус: активна, заблокирована, выведена"],["persona","Биография и детали легенды"],["notes","Заметки (без паролей)"]];
async function openPuppets(){const b=modal("Легенды аналитика",`<div class="hint">Учёт подставных аккаунтов (sock puppets): какая легенда где зарегистрирована и в каких кейсах использовалась. Пароли сюда не вводятся — храните их в менеджере паролей.</div><div id="pul"></div>
  <details style="margin-top:12px"><summary class="cap" style="cursor:pointer">Добавить легенду</summary><div class="cform">${PUPF.map(([k,l])=>`<input data-pf="${k}" placeholder="${l}" aria-label="${l}">`).join("")}<button id="pua">Сохранить легенду</button></div></details>`);
 const draw=l=>{const box=b.querySelector("#pul");if(!box)return;box.innerHTML=l.length?l.map(x=>`<div class="pup"><div class="grow"><b>${esc(x.name)}</b> <span class="mu">· ${esc(x.platform)}${x.handle?" · "+esc(x.handle):""}${x.status?" · "+esc(x.status):""}</span>
   ${x.persona?`<div class="mu" style="font-size:12px">${esc(x.persona)}</div>`:""}<div class="mu" style="font-size:12px">Использована: ${(x.used||[]).length} раз${(x.used||[]).length?" · последний — "+esc(x.used[x.used.length-1].ts)+" в «"+esc(x.used[x.used.length-1].case_name)+"»":""}</div></div>
   <button class="ghost" data-pu="${x.id}" ${cur?"":"disabled"}>Отметить в этом кейсе</button><button class="ghost x2" data-pd="${x.id}" aria-label="Удалить легенду" title="Удалить легенду"></button></div>`).join(""):'<div class="empty" style="padding:20px">Легенд пока нет</div>'};
 draw(await api("puppets"));
 b.onclick=async e=>{try{if(e.target.id==="pua"){const data={};b.querySelectorAll("[data-pf]").forEach(i=>data[i.dataset.pf]=i.value);draw(await api("puppets",{action:"save",data}));b.querySelectorAll("[data-pf]").forEach(i=>i.value="");toast("Легенда сохранена","ok")}
  const u=e.target.closest("[data-pu]");if(u){const what=prompt("Что делали этой легендой в кейсе?","просмотр профилей");if(what===null)return;draw(await api("puppets",{action:"use",id:u.dataset.pu,case:cur.id,what}));toast("Использование записано в журнал аудита","ok")}
  const d=e.target.closest("[data-pd]");if(d&&confirm("Удалить легенду из списка? Запись останется в журнале аудита.")){draw(await api("puppets",{action:"delete",id:d.dataset.pd}))}}catch(x){toast(x.message,"bad")}}}
/* --- 3.5: наблюдения, планы, пакет кейса, палитра команд --- */
const IVL=[[60,"каждый час"],[360,"каждые 6 часов"],[1440,"раз в сутки"],[10080,"раз в неделю"]];
async function openWatches(){if(!cur)return toast("Сначала выберите кейс","bad");
 const b=modal("Наблюдения",`<div class="hint">Provenio сам перезапускает инструмент по расписанию и присылает уведомление, если в результате появилось новое: новый аккаунт с ником, утечка с почтой, пост с ключевым словом. Работает, пока Provenio открыт.</div>
  <div class="cform"><select id="wkt" aria-label="Что наблюдать"></select><input id="wkq" placeholder="ник, email или «канал1, канал2 | слово1, слово2»" aria-label="Запрос"><select id="wki" aria-label="Как часто">${IVL.map(([m,l])=>`<option value="${m}">${l}</option>`).join("")}</select><button id="wka">Наблюдать</button></div><div id="wkl"></div>`);
 const draw=r=>{const sel=b.querySelector("#wkt");if(!sel)return;if(!sel.options.length)sel.innerHTML=Object.entries(r.kinds).map(([k,v])=>`<option value="${k}">${v}</option>`).join("");
  b.querySelector("#wkl").innerHTML=r.watches.length?`<table class="t"><tr><th>Что</th><th>Запрос</th><th>Как часто</th><th>Последняя проверка</th><th>Новых находок</th><th></th></tr>${r.watches.map(w=>`<tr><td>${esc(r.kinds[w.tool]||w.tool)}</td><td>${esc(w.q)}</td><td>${esc((IVL.find(x=>x[0]===w.interval)||[0,w.interval+" мин"])[1])}</td><td>${esc(w.last||"ещё не было")}</td><td>${w.found||0}</td>
   <td><button class="ghost" data-wr="${w.id}">Проверить сейчас</button><button class="ghost" data-wd="${esc(w.tool)}|${esc(w.q)}">Снять</button></td></tr>`).join("")}</table>`:'<div class="empty" style="padding:20px">Наблюдений пока нет</div>'};
 draw(await api("watches?case="+cur.id));
 b.onclick=async e=>{const t=e.target;try{
  if(t.id==="wka"){const q=b.querySelector("#wkq").value.trim();if(!q)return toast("Введите запрос","bad");t.classList.add("loading");
   draw(await api("watches",{case:cur.id,tool:b.querySelector("#wkt").value,q,interval:+b.querySelector("#wki").value}));t.classList.remove("loading");toast("Наблюдение включено: первая проверка запомнит текущее состояние","ok")}
  const r=t.closest("[data-wr]");if(r){r.classList.add("loading");const x=await api("watches",{case:cur.id,run:r.dataset.wr});toast(x.new.length?"Новое: "+x.new.slice(0,3).join("; "):"Нового нет",x.new.length?"ok":"");draw(await api("watches?case="+cur.id))}
  const d=t.closest("[data-wd]");if(d){const[tool,...q]=d.dataset.wd.split("|");draw(await api("watches",{case:cur.id,tool,q:q.join("|"),interval:0}))}}catch(x){toast(x.message,"bad")}}}
function goStep(g){closeModal();const[k,v]=g.split(":");
 if(k==="tool"){setTab("tools");setTimeout(()=>{const c=document.querySelector(`.tool[data-id="${v}"]`);if(c){c.scrollIntoView({block:"center"});const i=c.querySelector(".tq");if(i)i.focus()}},120)}
 else if(k==="tab")setTab(v);else if(g==="chain")setTab("chain");
 else if(k==="menu")({berkeley:openBerkeley,photo:openPhotoCheck,contradictions:openContradictions,alive:openAlive}[v]||(()=>0))()}
async function openTaskbooks(){if(!cur)return toast("Сначала выберите кейс","bad");let r=await api("taskbooks?case="+cur.id),sel=r[0].id;
 const b=modal("Планы расследования",`<div class="hint">Пошаговые планы для типовых задач. Отмечайте сделанное — прогресс хранится в кейсе. «Открыть» ведёт к нужному инструменту или окну.</div><div id="tbk"></div>`);
 const draw=()=>{const box=b.querySelector("#tbk");if(!box)return;const bk=r.find(x=>x.id===sel);
  box.innerHTML=`<div class="tlsw" style="margin:10px 0;flex-wrap:wrap">${r.map(x=>`<button class="ghost ${x.id===sel?"on":""}" data-bk2="${x.id}">${esc(x.title)} · ${x.steps.filter(s=>s.done).length}/${x.steps.length}</button>`).join("")}</div>`+
  bk.steps.map((s,i)=>`<div class="bkrow ${s.done?"done":""}"><input type="checkbox" data-tk="${i}" ${s.done?"checked":""} aria-label="${esc(s.text)}"><div class="grow">${i+1}. ${esc(s.text)}</div><button class="ghost" data-go="${esc(s.go)}">Открыть</button></div>`).join("")};
 draw();
 b.onclick=e=>{const k=e.target.closest("[data-bk2]");if(k){sel=k.dataset.bk2;draw()}const g=e.target.closest("[data-go]");if(g)goStep(g.dataset.go)};
 b.onchange=async e=>{const c=e.target.closest("[data-tk]");if(c){r=await api("taskbooks",{case:cur.id,book:sel,idx:+c.dataset.tk,done:c.checked});draw()}}}
function openImport(){const b=modal("Импорт пакета кейса",`<div class="hint">Пакет .provenio от коллеги: Provenio проверит подпись Ed25519 и хэши всех файлов. Импортировать можно новым кейсом или слить с текущим: совпадающие источники не задвоятся.</div>
  <input type="file" id="pkf" accept=".provenio,.zip" aria-label="Файл пакета" style="margin:10px 0"><div id="pko"></div>`);
 b.querySelector("#pkf").onchange=async e=>{const f=e.target.files[0];if(!f)return;let data;try{data=await readFile(f)}catch(x){return toast(x.message,"bad")}
  let r;try{r=await api("package_check",{data})}catch(x){return toast(x.message,"bad")}
  b.querySelector("#pko").innerHTML=`<div class="flag ${r["Можно доверять"]?"":"bad"}"><b>${r["Можно доверять"]?"Подпись и файлы в порядке":"Пакет не прошёл проверку"}</b></div>`+fmtAny(r)+
   (r["Можно доверять"]?`<div class="row" style="gap:8px;margin-top:10px"><button class="btn" data-imp="new">Импортировать новым кейсом</button>${cur?`<button class="ghost" data-imp="${cur.id}">Слить с «${esc(cur.name)}»</button>`:""}</div>`:"");
  b.onclick=async ev=>{const i=ev.target.closest("[data-imp]");if(!i)return;i.classList.add("loading");
   try{const x=await api("package_import",{data,into:i.dataset.imp==="new"?null:+i.dataset.imp});closeModal();toast(`Импортировано источников: ${x["Добавлено источников"]}, совпало: ${x["Уже были"]}`,"ok");await loadCases(x["Кейс в Provenio"])}catch(x){toast(x.message,"bad");i.classList.remove("loading")}}}}
const PAL_TABS=[["src","Источники"],["ents","Сущности"],["graph","Граф связей"],["chain","Цепочка"],["time","Хронология"],["audit","Журнал аудита"],["tools","Все инструменты"]];
function palItems(){const it=[];PAL_TABS.forEach(([t,l])=>it.push({g:"Раздел",l,f:()=>setTab(t)}));
 [["Проверка фото",openPhotoCheck],["Планы расследования",openTaskbooks],["Наблюдения",openWatches],["Berkeley Protocol",openBerkeley],["Журнал передачи",openCustody],["Журнал ИИ",openAiLog],
  ["Когнитивные искажения",openBias],["Живы ли источники",openAlive],["Противоречия в датах",openContradictions],["Одинаковые картинки",openImageDupes],["Матрица гипотез",openAch],
  ["Белые пятна",()=>openMinds("spots")],["Сводный часовой пояс",()=>openMinds("tz")],["Детектор фермы",()=>openMinds("farm")],["Послужной список сайтов",()=>openMinds("track")],["Слепая проверка: сравнение",openBlind],["Один человек?",openSame],["Шаблон почты по кейсу",openMailPattern],["Текст со скриншотов",openOcrCase],["Принять материалы от источника",openIntake],
  ["Поиск по всем кейсам",()=>openSearch()],["Корзина",openTrash],["Тур по программе",()=>startTour(0)],["Создать учебный кейс",makeDemo],["Резервные копии",openBackups],["Обсуждение и задачи",()=>openDiscuss()],["Совместная работа",openCollab],
  ["Легенды аналитика",openPuppets],["Моя анонимность",openOpsec],["ИИ-сводка",openAi],["Настройки",openSettings]].forEach(([l,f])=>it.push({g:"Окно",l,f}));
 [["Отчёт HTML","report"],["Отчёт Word","docx"],["Отчёт PDF","pdf"],["Без персональных данных: HTML","report_redacted"],["Веб-архив WARC","warc"],["Пакет доказательств ZIP","evidence"],["Пакет кейса с подписью","package"]].forEach(([l,k])=>it.push({g:"Экспорт",l,f:()=>dl(k)}));
 TOOLS.forEach(t=>it.push({g:"Инструмент · "+t.cat,l:t.tn,s:t.td,f:()=>goStep("tool:"+t.id)}));
 (cases||[]).forEach(c=>it.push({g:"Кейс",l:c.name,f:()=>{cur=c;SEL=null;renderCases();refresh()}}));return it}
function openPalette(){const b=modal("Команды",`<input id="pal" placeholder="Найти раздел, окно, инструмент, кейс…" aria-label="Поиск команды" autocomplete="off"><div id="pall" class="pall" role="listbox"></div><div class="mu" style="font-size:12px;margin-top:6px">↑↓ — выбрать · Enter — открыть · Esc — закрыть</div>`);
 b.closest(".modal").classList.add("palm");const all=palItems();let shown=[],idx=0;
 const draw=()=>{const q=b.querySelector("#pal").value.trim().toLowerCase().split(/\s+/).filter(Boolean);
  shown=all.filter(x=>q.every(w=>(x.l+" "+x.g+" "+(x.s||"")).toLowerCase().includes(w))).slice(0,60);idx=Math.min(idx,Math.max(0,shown.length-1));
  b.querySelector("#pall").innerHTML=shown.map((x,i)=>`<div class="pali ${i===idx?"on":""}" role="option" aria-selected="${i===idx}" data-pi="${i}"><span>${esc(x.l)}</span><small>${esc(x.g)}</small></div>`).join("")||'<div class="mu" style="padding:10px">Ничего не найдено</div>';
  const on=b.querySelector(".pali.on");if(on)on.scrollIntoView({block:"nearest"})};
 const run=i=>{const x=shown[i];if(!x)return;closeModal();setTimeout(x.f,30)};
 b.querySelector("#pal").oninput=()=>{idx=0;draw()};
 b.querySelector("#pal").onkeydown=e=>{if(e.key==="ArrowDown"){idx=Math.min(shown.length-1,idx+1);draw();e.preventDefault()}if(e.key==="ArrowUp"){idx=Math.max(0,idx-1);draw();e.preventDefault()}if(e.key==="Enter"){run(idx);e.preventDefault()}};
 b.onclick=e=>{const p=e.target.closest("[data-pi]");if(p)run(+p.dataset.pi)};draw();setTimeout(()=>b.querySelector("#pal").focus(),30)}
addEventListener("keydown",e=>{if((e.ctrlKey||e.metaKey)&&!e.altKey&&(e.key==="k"||e.key==="K"||e.code==="KeyK")&&ME){e.preventDefault();openPalette()}
 if((e.ctrlKey||e.metaKey)&&e.shiftKey&&e.code==="KeyF"&&ME&&!GUEST){e.preventDefault();openSearch()}});
let TLMODE="list";
const tlSwitch=()=>`<div class="tlsw" role="group" aria-label="Вид хронологии"><button class="ghost ${TLMODE!=="lanes"?"on":""}" data-tlm="list">Список</button><button class="ghost ${TLMODE==="lanes"?"on":""}" data-tlm="lanes">Дорожки</button></div>`;
document.addEventListener("click",e=>{const b=e.target.closest("#tline [data-tlm]");if(b){TLMODE=b.dataset.tlm;renderTimeline()}});
function lanesView(ev){const host=u=>{try{return new URL(u).hostname.replace(/^www\./,"")}catch(_){return u}};
 const lane=e=>{const s=st.sources.find(x=>x.id===e.source);return !s?"источник #"+e.source:s.kind==="tool"?"инструмент: "+s.tool:host(s.url)};
 const pts=ev.map(e=>({...e,t:Date.parse(String(e.date).replace(" ","T"))})).filter(e=>!isNaN(e.t));if(!pts.length)return '<div class="empty">Нет дат для дорожек</div>';
 const t0=Math.min(...pts.map(e=>e.t)),t1=Math.max(...pts.map(e=>e.t)),span=Math.max(864e5,t1-t0),G={};pts.forEach(e=>(G[lane(e)]||(G[lane(e)]=[])).push(e));
 const names=Object.keys(G).sort((a,b)=>Math.min(...G[a].map(e=>e.t))-Math.min(...G[b].map(e=>e.t))).slice(0,40);
 const W=1000,L=200,RH=24,H=names.length*RH+34,x=t=>(L+(t-t0)/span*(W-L-46)).toFixed(1);
 const ticks=Array.from({length:6},(_,i)=>t0+span*i/5).map(t=>`<line x1="${x(t)}" x2="${x(t)}" y1="0" y2="${H-22}" class="lx"/><text x="${x(t)}" y="${H-6}" class="lt" text-anchor="middle">${new Date(t).toISOString().slice(0,span>4e10?7:10)}</text>`).join("");
 return `<div class="lanes"><div class="toolnote">Каждая дорожка — сайт или инструмент. Видно, кто сообщил о событии раньше и где пробелы. Наведите на точку, чтобы увидеть событие.</div>
  <svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Хронология по дорожкам">${ticks}${names.map((n,i)=>`<text x="0" y="${i*RH+17}" class="ln">${esc(n.slice(0,30))}</text><line x1="${L}" x2="${W-8}" y1="${i*RH+13}" y2="${i*RH+13}" class="lg"/>${G[n].map(e=>`<circle cx="${x(e.t)}" cy="${i*RH+13}" r="4" class="ld ${e.kind}"><title>${esc(e.date)} — ${esc(e.label)}</title></circle>`).join("")}`).join("")}</svg>
  ${Object.keys(G).length>40?`<div class="mu">Показаны первые 40 дорожек из ${Object.keys(G).length}</div>`:""}</div>`}
const ICD=[["p01","почти исключено","1–5%"],["p05","очень маловероятно","5–20%"],["p20","маловероятно","20–45%"],["p45","примерно равновероятно","45–55%"],["p55","вероятно","55–80%"],["p80","очень вероятно","80–95%"],["p95","почти наверняка","95–99%"]];
const ICDC={low:"низкая",mid:"умеренная",high:"высокая"},WCL={"сильный":"strong","средний":"mid","слабый":"weak"};
async function chainWeights(){if(!cur||!CHAIN.some(s=>s.kind==="conclusion"))return;let w;try{w=await api("weights?case="+cur.id)}catch(_){return}
 for(const[id,v]of Object.entries(w)){const card=document.querySelector(`#p-chain .ccard[data-cid="${id}"]`);if(!card||card.querySelector(".cwt"))continue;
  const box=document.createElement("div");box.className="cwt";
  box.innerHTML=`<div class="cwrow"><span class="cwb ${WCL[v["Оценка"]]}">Вес ${v["Вес"]} · ${v["Оценка"]}</span><span class="mu">независимых опор: ${v["Независимых опор"]}</span>
   <select data-icd="p" data-step="${id}" aria-label="Вероятность по шкале ICD 203"><option value="">вероятность…</option>${ICD.map(([k,l,r])=>`<option value="${k}" ${v.p===k?"selected":""}>${l} (${r})</option>`).join("")}</select>
   <select data-icd="conf" data-step="${id}" aria-label="Уверенность аналитика"><option value="">уверенность…</option>${Object.entries(ICDC).map(([k,l])=>`<option value="${k}" ${v.conf===k?"selected":""}>${l}</option>`).join("")}</select></div>
   ${v["Живость"]?`<div class="cwrow"><span class="cwb ${{"держится":"ok","ослаблен":"mid","под угрозой":"bad","без опор":"weak"}[v["Живость"]["Состояние"]]||""}">Опоры: ${esc(v["Живость"]["Состояние"])}</span></div>${v["Живость"]["Причины"].map(x=>`<div class="cww">${esc(x)}</div>`).join("")}`:""}
   ${v["Слабые места"].map(x=>`<div class="cww">${esc(x)}</div>`).join("")}${v["Расплывчатые слова"].map(x=>`<div class="cww">«${esc(x["Слово"])}» — ${esc(x["Совет"])}</div>`).join("")}
   <div class="cwrow rvw"><span class="mu">Второй аналитик:</span><b>${(v["Проверка"]||{}).status==="confirmed"?"подтвердил":(v["Проверка"]||{}).status==="disputed"?"возразил":"не проверял"}</b>${(v["Проверка"]||{}).by?`<span class="mu">${esc(v["Проверка"].by)} · ${esc((v["Проверка"].ts||"").slice(0,16))}${v["Проверка"].comment?" — "+esc(v["Проверка"].comment):""}</span>`:""}
    <button class="ghost" data-rv="confirmed" data-step="${id}">Подтверждаю</button><button class="ghost" data-rv="disputed" data-step="${id}">Возражаю</button></div>`;
  card.querySelector(".cact").before(box)}}
document.addEventListener("click",async e=>{const b=e.target.closest("#p-chain [data-rv]");if(!b)return;e.stopPropagation();
 let by=ME&&ME.reviewer?ME.username:prompt("Кто проверял вывод? Имя второго аналитика (попадёт в журнал аудита)",(ME&&ME.username)||"");if(by===null)return;
 const comment=prompt(b.dataset.rv==="confirmed"?"Комментарий (необязательно)":"Что не так с выводом?","");if(comment===null)return;
 try{await api("review",{case:cur.id,step:+b.dataset.step,status:b.dataset.rv,by,comment});toast("Проверка записана","ok");renderChain()}catch(x){toast(x.message,"bad")}},true);
document.addEventListener("change",async e=>{const s=e.target.closest("#p-chain [data-icd]");if(!s)return;
 try{await api("icd",{case:cur.id,step:+s.dataset.step,[s.dataset.icd]:s.value});toast("Оценка сохранена","ok")}catch(x){toast(x.message,"bad")}});
async function openBias(){if(!cur)return toast("Сначала выберите кейс","bad");
 const b=modal("Когнитивные искажения",`<div class="hint">Десять ловушек мышления, на которых чаще всего ошибаются аналитики. Provenio подсвечивает сигналы по данным кейса; ответьте честно на каждый вопрос.</div><div id="bsl"></div>`);
 async function draw(r){r=r||await api("bias?case="+cur.id);const box=b.querySelector("#bsl");if(!box)return;
  box.innerHTML=`<div class="row" style="gap:16px;margin:8px 0"><span><b>${r.signals}</b> сигналов без ответа</span><span><b>${r.answered}</b> из ${r.items.length} разобрано</span></div>`+
  r.items.map(it=>`<div class="bsrow"><div class="grow"><b>${esc(it["Искажение"])}</b><div>${esc(it["Вопрос"])}</div>${it["Сигнал"]?`<div class="cww">Сигнал: ${esc(it["Сигнал"])}</div>`:""}
   <input data-bn="${it.key}" value="${esc(it["Заметка"])}" placeholder="Что сделано, чтобы этого избежать" aria-label="Заметка: ${esc(it["Искажение"])}"></div>
   <select data-ba="${it.key}" aria-label="Ответ: ${esc(it["Искажение"])}"><option value="" ${!it["Ответ"]?"selected":""}>не разобрано</option><option value="ok" ${it["Ответ"]==="ok"?"selected":""}>учтено</option><option value="risk" ${it["Ответ"]==="risk"?"selected":""}>есть риск</option></select></div>`).join("")}
 b.onchange=async e=>{const t=e.target;try{if(t.dataset.ba)draw(await api("bias",{case:cur.id,key:t.dataset.ba,answer:t.value}));
  if(t.dataset.bn){await api("bias",{case:cur.id,key:t.dataset.bn,note:t.value});toast("Заметка сохранена","ok")}}catch(x){toast(x.message,"bad")}};draw()}
const W5=[["who","Кто снял"],["what","Что изображено"],["where","Где снято"],["when","Когда снято"],["why","Зачем опубликовано"]];
const W5S={"":"не проверено",ok:"подтверждено",bad:"опровергнуто",unclear:"неясно"};
async function open5W(sid){const s=st.sources.find(x=>x.id===sid);let cards;try{cards=await api("mediacard?case="+cur.id)}catch(x){return toast(x.message,"bad")}
 const b=modal("Карточка проверки медиа (5W)",`<div class="hint">Пять вопросов проверки фото или видео из источника #${sid}. Статусы и заметки попадут в отчёт.</div><div class="mu mono" style="margin:6px 0;word-break:break-all">${esc(s.url)}</div>
  ${W5.map(([k,t])=>{const f=((cards[sid]||{})[k])||{status:"",note:""};return `<div class="w5"><b>${t}</b><select data-w="${k}" aria-label="${t}: статус">${Object.entries(W5S).map(([v,l])=>`<option value="${v}" ${f.status===v?"selected":""}>${l}</option>`).join("")}</select><input data-wn="${k}" value="${esc(f.note)}" placeholder="Чем подтверждено" aria-label="${t}: на чём основано"></div>`}).join("")}`);
 b.onchange=async e=>{const t=e.target;try{if(t.dataset.w)await api("mediacard",{case:cur.id,ref:sid,field:t.dataset.w,status:t.value});
  if(t.dataset.wn)await api("mediacard",{case:cur.id,ref:sid,field:t.dataset.wn,note:t.value});toast("Карточка сохранена","ok")}catch(x){toast(x.message,"bad")}}}
function fft1(re,im){const n=re.length;for(let i=1,j=0;i<n;i++){let b=n>>1;for(;j&b;b>>=1)j^=b;j^=b;if(i<j){let t=re[i];re[i]=re[j];re[j]=t;t=im[i];im[i]=im[j];im[j]=t}}
 for(let len=2;len<=n;len<<=1){const a=-2*Math.PI/len,wr=Math.cos(a),wi=Math.sin(a),h=len>>1;for(let i=0;i<n;i+=len){let cr=1,ci=0;for(let k=0;k<h;k++){const p=i+k,q=p+h,tr=re[q]*cr-im[q]*ci,ti=re[q]*ci+im[q]*cr;re[q]=re[p]-tr;im[q]=im[p]-ti;re[p]+=tr;im[p]+=ti;const t=cr*wr-ci*wi;ci=cr*wi+ci*wr;cr=t}}}}
function spectrum(url){return new Promise(res=>{const img=new Image();img.onload=()=>{try{const N=256,c=document.createElement("canvas");c.width=c.height=N;const g=c.getContext("2d");
  const s=Math.min(img.naturalWidth,img.naturalHeight,N),sx=(img.naturalWidth-s)/2|0,sy=(img.naturalHeight-s)/2|0;g.drawImage(img,sx,sy,s,s,0,0,N,N);
  const d=g.getImageData(0,0,N,N).data,RE=[],IM=[],han=i=>0.5-0.5*Math.cos(2*Math.PI*i/(N-1));
  for(let y=0;y<N;y++){const R=new Float64Array(N),I=new Float64Array(N);for(let x=0;x<N;x++){const p=(y*N+x)*4;R[x]=(d[p]*.299+d[p+1]*.587+d[p+2]*.114)*han(x)*han(y)}fft1(R,I);RE.push(R);IM.push(I)}
  for(let x=0;x<N;x++){const R=new Float64Array(N),I=new Float64Array(N);for(let y=0;y<N;y++){R[y]=RE[y][x];I[y]=IM[y][x]}fft1(R,I);for(let y=0;y<N;y++){RE[y][x]=R[y];IM[y][x]=I[y]}}
  const M=new Float64Array(N*N);let mx=0;for(let y=0;y<N;y++)for(let x=0;x<N;x++){const v=Math.log1p(Math.hypot(RE[y][x],IM[y][x]));M[((y+N/2)%N)*N+(x+N/2)%N]=v;if(v>mx)mx=v}
  let peaks=0;for(let y=4;y<N-4;y++)for(let x=4;x<N-4;x++){const dx=x-N/2,dy=y-N/2;if(Math.hypot(dx,dy)<16||Math.abs(dx)<=2||Math.abs(dy)<=2)continue;
   const v=M[y*N+x];let sm=0,n=0,top=true;for(let j=-4;j<=4&&top;j++)for(let i=-4;i<=4;i++){if(!i&&!j)continue;const u=M[(y+j)*N+x+i];if(u>=v){top=false;break}sm+=u;n++}if(top&&v-sm/n>1.6)peaks++}
  const out=g.createImageData(N,N);for(let i=0;i<N*N;i++){const v=Math.round(255*M[i]/mx);out.data[i*4]=out.data[i*4+1]=out.data[i*4+2]=v;out.data[i*4+3]=255}g.putImageData(out,0,0);
  res({img:c.toDataURL(),peaks})}catch(e){res(null)}};img.onerror=()=>res(null);img.src=url})}
async function openPhotoCheck(){
 const b=modal("Проверка фото",`<div class="hint">Все проверки одного снимка сразу: метаданные и признаки ИИ, спектр пикселей, погода и солнце по GPS и дате, совпадения с картинками кейса, поиск первого появления. Снимок не отправляется в интернет, кроме запроса погоды по координатам.</div>
  <input type="file" id="pcf" accept="image/*" aria-label="Выберите снимок" style="margin:10px 0"><div id="pco"></div>`);
 b.querySelector("#pcf").onchange=async e=>{const f=e.target.files[0];if(!f)return;const o=b.querySelector("#pco");o.innerHTML='<div class="pmsg" id="pcm">Проверяю…</div>';
  const url=URL.createObjectURL(f),msg=t=>{const m=b.querySelector("#pcm");if(m)m.textContent=t};let data;try{data=await readFile(f)}catch(x){return msg(x.message)}
  const job=async name=>{try{const j=await api("job",{name,q:f.name,file:data,filename:f.name});const r=await waitJob(j.id);return r.state==="done"?r.result:{"Нет данных":r.error}}catch(x){return {"Нет данных":x.message}}};
  msg("Спектр пикселей…");const sp=await spectrum(url);
  msg("Метаданные и признаки ИИ…");const ai=await job("ai_image");
  msg("Погода и солнце…");const wx=await job("photo_weather");
  const dup=[];if(cur){msg("Сравниваю с картинками кейса…");try{const r=await api("case_images?case="+cur.id),h=await dhash(url),tok=u=>u+(u.includes("?")?"&":"?")+"t="+T;
   if(h)for(const it of r.images.slice(0,120)){const h2=await dhash(tok(it.url));if(h2&&hamming(h,h2)<=10)dup.push(it)}}catch(_){}}
  const spTxt=!sp?"не удалось прочитать изображение":sp.peaks>=6?`регулярных пиков в спектре: ${sp.peaks}. Так выглядят следы увеличения, повторного сжатия или генерации — проверьте вручную`:`выраженных регулярных пиков нет (${sp.peaks})`;
  if(!b.isConnected)return;
  o.innerHTML=`<div class="pcg"><div><div class="cap">Снимок</div><img src="${url}" alt="Проверяемый снимок"></div><div><div class="cap">Спектр яркости (Фурье)</div>${sp?`<img src="${sp.img}" alt="Спектр яркости снимка">`:""}<div class="mu" style="font-size:12px">${esc(spTxt)}</div></div></div>
   <div class="cap" style="padding:14px 0 4px">Метаданные и признаки ИИ</div>${fmtAny(ai)}
   <div class="cap" style="padding:14px 0 4px">Погода и солнце в момент съёмки</div>${fmtAny(wx)}
   <div class="cap" style="padding:14px 0 4px">Совпадения с картинками кейса: ${dup.length}</div>${dup.map(x=>`<div class="mu">${esc(x.label)} · ${esc(x.origin||"")}</div>`).join("")||'<div class="mu">нет</div>'}
   <div class="cap" style="padding:14px 0 4px">Первое появление</div><div class="mu">Загрузите снимок в <a href="https://tineye.com/" target="_blank" rel="noopener">TinEye</a> (сортировка по дате), <a href="https://lens.google.com/" target="_blank" rel="noopener">Google Lens</a> или <a href="https://yandex.ru/images/" target="_blank" rel="noopener">Яндекс Картинки</a>. Для картинки по адресу есть инструмент «Первое появление».</div>`}}
function ownView(d){const L=d["Связи"]||[];if(!L.length)return "";const own=L.filter(x=>/^владелец/.test(x.role)),off=L.filter(x=>!/^владелец/.test(x.role));
 const W=760,rowH=34,H=Math.max(160,Math.max(own.length,off.length)*rowH+60),cx=W/2,cy=H/2;
 const col=(arr,x)=>arr.map((n,i)=>{const y=cy+(i-(arr.length-1)/2)*rowH;return `<line x1="${x<cx?x+150:x-150}" y1="${y}" x2="${x<cx?cx-90:cx+90}" y2="${cy}" class="ow-l"/><text x="${x}" y="${y-2}" text-anchor="${x<cx?"start":"end"}" class="ow-n">${esc(String(n.from).slice(0,34))}</text><text x="${x}" y="${y+11}" text-anchor="${x<cx?"start":"end"}" class="ow-r">${esc(String(n.role).slice(0,46))}</text>`}).join("");
 return `<div class="cap" style="padding:4px 0">Граф владения: слева владельцы, справа руководители</div><svg viewBox="0 0 ${W} ${H}" class="ownv" role="img" aria-label="Граф владения компании">${col(own,8)}${col(off,W-8)}
  <rect x="${cx-90}" y="${cy-18}" width="180" height="36" class="ow-c"/><text x="${cx}" y="${cy+4}" text-anchor="middle" class="ow-cn">${esc(String(d["Организация"]||"").slice(0,26))}</text></svg>`}
function satView(d){const pv=(arr,t)=>{const s=(arr||[])[0];return `<div class="satc"><div class="cap">${t}</div>${s&&s.preview_b64?`<img src="data:image/jpeg;base64,${s.preview_b64}" alt="${t}: снимок Sentinel-2 от ${esc(s["Дата"])}">`:'<div class="empty" style="padding:20px">нет безоблачного снимка</div>'}${s?`<div class="mu" style="font-size:12px">${esc(s["Дата"])} · облачность ${s["Облачность, %"]}%</div>`:""}</div>`};
 const strip=a=>(a||[]).map(({preview_b64,...x})=>x);return `<div class="satg">${pv(d["До"],"До")}${pv(d["После"],"После")}</div>`+fmtAny({...d,"До":strip(d["До"]),"После":strip(d["После"])})}
function horizonView(d){const P=d.profile||[],W=720,H=170;if(!P.length)return fmtAny(d);const vs=P.map(p=>p["Угол, °"]),mn=Math.min(-1,...vs),mx=Math.max(1,...vs),y=v=>(H-16-(v-mn)/(mx-mn)*(H-30)).toFixed(1);
 const pts=P.map(p=>`${(p["Азимут"]/360*W).toFixed(1)},${y(p["Угол, °"])}`).join(" ");const {profile,...rest}=d;
 return `<svg viewBox="0 0 ${W} ${H}" class="hzn" role="img" aria-label="Профиль горизонта по азимутам"><line x1="0" x2="${W}" y1="${y(0)}" y2="${y(0)}" class="hz0"/><polygon points="0,${H-14} ${pts} ${W},${y(P[0]["Угол, °"])} ${W},${H-14}" class="hzf"/>${[["С",0],["СВ",45],["В",90],["ЮВ",135],["Ю",180],["ЮЗ",225],["З",270],["СЗ",315]].map(([t,a])=>`<text x="${(a/360*W+3).toFixed(0)}" y="${H-2}">${t}</text>`).join("")}</svg>`+fmtAny(rest)}
function ctxOf(s){try{return s.ctx?JSON.parse(s.ctx):null}catch(_){return null}}
const BKS={done:"выполнено",todo:"не выполнено",na:"не применимо"};
async function openBerkeley(){if(!cur)return toast("Сначала выберите кейс","bad");
 const b=modal("Berkeley Protocol",`<div class="hint">Чек-лист по Берклийскому протоколу (ООН, 2022) для расследований по открытым источникам. Большинство пунктов Provenio проверяет сам по данным кейса; любой пункт можно отметить вручную.</div><div id="bkb"></div>`);
 async function draw(r){r=r||await api("berkeley?case="+cur.id);const box=b.querySelector("#bkb");if(!box)return;
  box.innerHTML=`<div class="row" style="gap:12px;margin:10px 0"><b>${r.done} из ${r.total}</b><span class="mu">${r.percent}%</span><div class="pbar" style="flex:1;height:4px;background:var(--line)"><i style="display:block;height:100%;width:${r.percent}%;background:var(--tx)"></i></div></div>`+
  r.sections.map(s_=>`<div class="cap" style="padding:10px 0 4px">${esc(s_.section)}</div>`+s_.items.map(it=>`<div class="bkrow ${it.state}">
   <span class="bkst" aria-hidden="true">${it.state==="done"?"✓":it.state==="na"?"–":"·"}</span><div class="grow"><div>${esc(it.text)}</div><div class="mu" style="font-size:12px">${esc(it.manual==null?it.hint:"отмечено вручную")}</div></div>
   <select data-bk="${it.key}" aria-label="Статус: ${esc(it.text)}"><option value="auto" ${it.manual==null?"selected":""}>${it.auto==null?"не отмечено":"авто: "+(it.auto?"да":"нет")}</option><option value="1" ${it.manual===true?"selected":""}>выполнено</option><option value="0" ${it.manual===false?"selected":""}>не выполнено</option><option value="na" ${it.manual==="na"?"selected":""}>не применимо</option></select></div>`).join("")).join("")}
 b.onchange=async e=>{const s_=e.target.closest("[data-bk]");if(!s_)return;const v=s_.value;
  draw(await api("berkeley",{case:cur.id,key:s_.dataset.bk,value:v==="auto"?null:v==="na"?"na":v==="1"}))};draw()}
async function openCustody(){if(!cur)return toast("Сначала выберите кейс","bad");
 const b=modal("Журнал передачи доказательств",`<div class="hint">Кто, кому, когда и как передал материалы кейса. Каждая запись попадает в журнал аудита с хэш-цепочкой и в отчёт.</div>
  <div class="cform"><input id="cuf" placeholder="Кто передал" aria-label="Кто передал"><input id="cut" placeholder="Кому" aria-label="Кому">
  <input id="cuw" placeholder="Что: пакет доказательств, отчёт, флешка…" aria-label="Что передано"><input id="cum" placeholder="Способ: лично, почта, облако" aria-label="Способ">
  <input id="cud" placeholder="SHA-256 переданного файла (необязательно)" class="mono" aria-label="SHA-256"><button id="cua">Записать передачу</button></div><div id="cul"></div>`);
 async function draw(l){l=l||await api("custody?case="+cur.id);const box=b.querySelector("#cul");if(!box)return;
  box.innerHTML=l.length?`<table class="t"><tr><th>Когда</th><th>Кто</th><th>Кому</th><th>Что</th><th>Способ</th><th>SHA-256</th></tr>${l.map(c=>`<tr><td>${esc(c.ts)}</td><td>${esc(c.from_who)}</td><td>${esc(c.to_who)}</td><td>${esc(c.what)}</td><td>${esc(c.method)}</td><td class="mono" style="word-break:break-all">${esc(c.digest||"—")}</td></tr>`).join("")}</table>`:'<div class="empty" style="padding:20px">Передач пока не было</div>'}
 b.querySelector("#cua").onclick=async()=>{const g=id=>b.querySelector(id).value.trim();
  try{draw(await api("custody",{case:cur.id,from:g("#cuf"),to:g("#cut"),what:g("#cuw"),method:g("#cum"),digest:g("#cud")}));["#cut","#cuw","#cud"].forEach(i=>b.querySelector(i).value="");toast("Передача записана","ok")}catch(x){toast(x.message,"bad")}};draw()}
async function openAiLog(){if(!cur)return toast("Сначала выберите кейс","bad");
 const b=modal("Журнал использования ИИ",`<div class="hint">Каждый запрос к языковой модели: когда, какая модель, зачем, хэши запроса и ответа. Отметьте, что вывод проверил человек — это требование Berkeley Protocol и большинства редакций.</div><div id="ail"></div>`);
 async function draw(l){l=l||await api("ai_log?case="+cur.id);const box=b.querySelector("#ail");if(!box)return;
  box.innerHTML=l.length?`<table class="t"><tr><th>Когда</th><th>Модель</th><th>Зачем</th><th>Запрос</th><th>Ответ</th><th>Проверено</th></tr>${l.map(x=>`<tr><td>${esc(x.ts)}</td><td>${esc(x.provider)} / ${esc(x.model)}</td><td>${esc(x.purpose)}</td><td class="mono">${esc(x.prompt_sha.slice(0,16))}… · ${x.prompt_chars}</td><td class="mono">${esc(x.output_sha.slice(0,16))}… · ${x.output_chars}</td><td><input type="checkbox" data-ai="${x.id}" ${x.reviewed?"checked":""} aria-label="Проверено человеком"></td></tr>`).join("")}</table>`:'<div class="empty" style="padding:20px">ИИ в этом кейсе не использовался</div>'}
 b.onchange=async e=>{const c=e.target.closest("[data-ai]");if(c)draw(await api("ai_log",{case:cur.id,id:+c.dataset.ai,reviewed:c.checked}))};draw()}
function openRedact(sid,file,sha){
 const b=modal("Скрыть фрагменты скриншота",`<div class="hint">Обведите мышью лица, номера, имена посторонних людей. Оригинал не меняется: сохранится отдельная копия со своим хэшем.</div>
  <div class="row" style="margin:8px 0;gap:8px"><button class="ghost" id="rdu">Отменить последнюю</button><button id="rds">Сохранить копию</button><span class="mu" id="rdn">Областей: 0</span></div>
  <div style="max-height:62vh;overflow:auto;border:1px solid var(--line)"><canvas id="rdc" style="display:block;max-width:100%;cursor:crosshair;touch-action:none" aria-label="Скриншот: обведите области для скрытия"></canvas></div>`);
 const img=new Image(),boxes=[],c=b.querySelector("#rdc"),g=c.getContext("2d");let drag=null;
 const draw=()=>{g.drawImage(img,0,0);g.fillStyle="#000";boxes.forEach(r=>g.fillRect(r[0],r[1],r[2],r[3]));
  if(drag){g.strokeStyle="#fff";g.lineWidth=Math.max(2,c.width/600);g.strokeRect(drag[0],drag[1],drag[2],drag[3])}const n=b.querySelector("#rdn");if(n)n.textContent="Областей: "+boxes.length};
 img.onload=()=>{c.width=img.naturalWidth;c.height=img.naturalHeight;draw()};img.src=`/snapshot/${encodeURIComponent(file)}?t=${T}`;
 const pt=e=>{const r=c.getBoundingClientRect();return[(e.clientX-r.left)*c.width/r.width,(e.clientY-r.top)*c.height/r.height]};
 c.onpointerdown=e=>{c.setPointerCapture(e.pointerId);const p=pt(e);drag=[p[0],p[1],0,0]};
 c.onpointermove=e=>{if(!drag)return;const p=pt(e);drag[2]=p[0]-drag[0];drag[3]=p[1]-drag[1];draw()};
 c.onpointerup=()=>{if(drag&&Math.abs(drag[2])>4&&Math.abs(drag[3])>4){const[a,y,w,h]=drag;boxes.push([Math.min(a,a+w),Math.min(y,y+h),Math.abs(w),Math.abs(h)])}drag=null;draw()};
 b.querySelector("#rdu").onclick=()=>{boxes.pop();draw()};
 b.querySelector("#rds").onclick=async()=>{if(!boxes.length)return toast("Обведите хотя бы одну область","bad");drag=null;draw();
  try{await api("redact_shot",{id:sid,data:c.toDataURL("image/png").split(",")[1],boxes:boxes.length,orig:sha});closeModal();toast("Сохранена копия со скрытыми областями","ok");refresh()}catch(x){toast(x.message,"bad")}}}
async function openAlive(){if(!cur)return toast("Сначала выберите кейс","bad");
 const b=modal("Живы ли источники",`<div class="hint">Provenio заново открывает каждую сохранённую страницу и сравнивает с копией в кейсе. Исчезнувшие страницы — повод сослаться на копию и внешние архивы.</div><div id="alv" class="pmsg">Проверяю…</div>`);
 let r;try{const j=await api("alive",{case:cur.id});const f=await waitJob(j.id,s_=>{const m=$("#alv");if(m)m.textContent=s_.msg||"Проверяю…"});
  if(f.state!=="done")throw new Error(f.error||"ошибка");r=f.result}catch(x){const m=$("#alv");if(m)m.textContent=x.message;return}
 const gone=r.filter(x=>/удалена/.test(x["Состояние"])).length,odd=r.filter(x=>x["Состояние"]!=="жива"&&!/удалена/.test(x["Состояние"])).length;
 const m=$("#alv");if(!m)return;
 m.outerHTML=`<div class="row" style="gap:16px;margin:8px 0"><span><b>${r.length-gone-odd}</b> живы</span><span><b>${gone}</b> исчезли</span><span><b>${odd}</b> недоступны или переехали</span></div>
  <table class="t"><tr><th>#</th><th>Адрес</th><th>Состояние</th><th>Заголовок сейчас</th></tr>${r.map(x=>`<tr><td><button class="ghost" data-cs="${x["Источник"]}">#${x["Источник"]}</button></td>
  <td class="mono" style="word-break:break-all">${esc(x["Адрес"])}</td><td class="${/удалена/.test(x["Состояние"])?"bd":x["Состояние"]==="жива"?"":"wn"}">${esc(x["Состояние"])}${x["Код"]?" · "+x["Код"]:""}</td><td>${esc(x["Заголовок сейчас"]||"—")}</td></tr>`).join("")}</table>`;
 b.onclick=e=>{const s_=e.target.closest("[data-cs]");if(s_){closeModal();SEL=+s_.dataset.cs;setTab("src")}}}

/* =================== 3.5: МЕТКИ, СЛИЯНИЕ, «ЧТО ПРОВЕРИТЬ ДАЛЬШЕ» =================== */
const MKL={reviewed:"Проверено",important:"Важно",discarded:"Отброшено"};
const markOf=(kind,id)=>st&&(st.marks||[]).find(m=>m.kind===kind&&m.ref_id===id);
const markBadge=(kind,id)=>{const m=markOf(kind,id);return m?`<span class="mk mk-${m.status}" title="${esc(m.reason||"")}">${MKL[m.status]}</span>`:""};
const markBar=(kind,id)=>{const m=markOf(kind,id);return `<div class="mkbar" data-mkind="${kind}" data-mid="${id}">${Object.entries(MKL).map(([k,v])=>
 `<button class="ghost ${m&&m.status===k?"on":""}" data-mk="${k}">${v}</button>`).join("")}</div>${m&&m.reason?`<div class="pmsg">Причина: ${esc(m.reason)}</div>`:""}`};
async function setMark(kind,id,status){const m=markOf(kind,id);if(m&&m.status===status)status="";let reason="";
 if(status==="discarded"){reason=prompt("Почему отбрасываете эту зацепку? Причина попадёт в отчёт.","");if(reason===null)return}
 try{await api("mark",{case:cur.id,kind,id,status,reason});await refresh();toast(status?`Метка: ${MKL[status]}`:"Метка снята","ok")}catch(x){toast(x.message,"bad")}}
document.addEventListener("click",e=>{const b=e.target.closest("[data-mk]");if(!b)return;const bar=b.closest(".mkbar");if(!bar)return;e.stopPropagation();
 setMark(bar.dataset.mkind,+bar.dataset.mid,b.dataset.mk).then(()=>{const mb=document.querySelector(".modal [data-mkbox]");if(mb)mb.innerHTML=markBar(bar.dataset.mkind,+bar.dataset.mid)})},true);
function normKey(e){let v=e.value.toLowerCase().trim();
 if(e.type==="email"){let[l,d]=v.split("@");l=l.split("+")[0];if(d==="googlemail.com")d="gmail.com";if(d==="gmail.com")l=l.replace(/\./g,"");return l+"@"+d}
 if(e.type==="phone")return v.replace(/\D/g,"").slice(-10);
 if(e.type==="domain")return v.replace(/^www\./,"");
 if(e.type==="person"||e.type==="org")return v.replace(/[«»"'.,]/g,"").replace(/\s+/g," ").split(" ").sort().join(" ");
 if(e.type==="account")return v.split(":").pop();
 return v}
function mergeSuggestions(){const g={};for(const e of st.entities){const k=e.type+"|"+normKey(e);(g[k]||(g[k]=[])).push(e)}return Object.values(g).filter(x=>x.length>1)}
const TW={email:3,phone:3,person:3,account:2,org:2,wallet:3,iban:3,domain:1,ip:1,address:1,hash:2,imei:2,plate:2,file:0};
function nextLeads(){const inChain=new Set((CHAIN_CASE===cur.id?CHAIN:[]).filter(s=>s.kind==="entity").map(s=>+s.ref));
 return st.entities.map(e=>{const m=markOf("entity",e.id);if(m&&m.status!=="important")return null;const why=[];let sc=TW[e.type]||1;
  if(m&&m.status==="important"){sc+=6;why.push("отмечено как важное")}
  if(e.src.length>1){sc+=3+e.src.length;why.push(`в ${e.src.length} источниках`)}
  if((e.other||[]).length){sc+=5;why.push(`ещё в кейсах: ${e.other.join(", ")}`)}
  if(inChain.has(e.id)){sc-=6}else why.push("ещё не в цепочке");
  return{e,sc,why}}).filter(Boolean).sort((a,b)=>b.sc-a.sc).slice(0,8)}
function renderEntExtras(){const box=$("#entx");if(!box||!st)return;const nl=nextLeads(),ms=mergeSuggestions();
 const drop=(st.marks||[]).filter(m=>m.kind==="entity"&&m.status==="discarded").length;
 box.innerHTML=(nl.length?`<div class="xbox"><div class="cap" style="padding:0 0 6px">Что проверить дальше</div>${nl.map(x=>`<button class="lead" data-lead="${x.e.id}">
   <i style="background:${TY[x.e.type]}"></i><b>${esc(x.e.value)}</b><span class="mu">${esc(x.why.join(" · "))}</span></button>`).join("")}</div>`:"")+
  (ms.length?`<div class="xbox"><div class="cap" style="padding:0 0 6px">Похоже на одно и то же · ${ms.length}</div>${ms.slice(0,8).map(g=>`<div class="sug"><span>${g.map(e=>esc(e.value)).join(" = ")}</span>
   <button class="ghost" data-mg="${g.map(e=>e.id).join(",")}">Объединить</button></div>`).join("")}</div>`:"")+
  (drop?`<div class="pmsg">Отброшено зацепок: ${drop}. Они видны в фильтре «Отброшено» и во вкладке «Цепочка».</div>`:"")}
$("#entx").onclick=async e=>{const l=e.target.closest("[data-lead]");if(l)return openDossier(+l.dataset.lead);
 const g=e.target.closest("[data-mg]");if(g){const ids=g.dataset.mg.split(",").map(Number);
  if(!confirm("Объединить эти записи в одну сущность? Это попадёт в журнал аудита, отменить можно в досье («Разделить»)."))return;
  try{for(const o of ids.slice(1))await api("merge",{case:cur.id,keep:ids[0],other:o});await refresh();toast("Объединено","ok")}catch(x){toast(x.message,"bad")}}};
function entityExtras(id){const e=st.entities.find(x=>x.id===id);if(!e)return"";const al=(st.merges||[]).filter(m=>m.kept_id===id);
 const same=st.entities.filter(x=>x.type===e.type&&x.id!==id);
 return `<div class="dx"><div class="cap" style="padding:0 0 6px">Метка</div><div data-mkbox>${markBar("entity",id)}</div>
  ${al.length?`<div class="cap" style="padding:10px 0 6px">Также записывалось как</div>${al.map(m=>`<div class="sug"><span>${esc(m.merged_value)}</span><button class="ghost" data-split="${m.id}">Разделить</button></div>`).join("")}`:""}
  ${same.length?`<div class="row" style="margin-top:10px"><select id="mgsel" style="max-width:360px"><option value="">Объединить с такой же сущностью…</option>${same.slice(0,300).map(x=>`<option value="${x.id}">${esc(x.value)}</option>`).join("")}</select>
   <button class="ghost" data-domerge="${id}">Объединить</button></div>`:""}</div>`}
async function entityExtrasClick(ev,id){const sp=ev.target.closest("[data-split]");if(sp){await api("split",{id:+sp.dataset.split});closeModal();await refresh();toast("Снова две отдельные сущности","ok");return true}
 const dm=ev.target.closest("[data-domerge]");if(dm){const o=+document.querySelector("#mgsel").value;if(!o)return true;
  await api("merge",{case:cur.id,keep:id,other:o});closeModal();await refresh();toast("Объединено","ok");return true}return false}

/* =================== ПЕРЕСЕЧЕНИЯ КЕЙСОВ =================== */
async function openIntersections(){const all=await api("intersections");
 const b=modal("Пересечения кейсов",`<div class="hint" style="margin-bottom:10px">Одни и те же email, домены, IP, телефоны и аккаунты в разных расследованиях — возможная связь между делами.</div>
  ${all.length?tbl(["Тип","Значение","Кейсы"],all.map(x=>[esc(TL[x.type]||x.type),esc(x.value),x.cases.map(c=>`<span class="tag ${cur&&c.id===cur.id?"good":""}" data-cid="${c.id}" style="cursor:pointer">${esc(c.name)}</span>`).join("")])):'<div class="empty" style="padding:30px"><b>Пересечений нет</b>Сущности не повторяются между кейсами</div>'}`);
 b.onclick=e=>{const t=e.target.closest("[data-cid]");if(t){cur=cases.find(c=>c.id==t.dataset.cid);renderCases();refresh();closeModal()}}}

/* =================== ОБХОД ССЫЛОК =================== */
function openExpand(id){if(!cur)return;
 const b=modal("Обойти ссылки страницы",`<div class="hint" style="margin-bottom:10px">Каждая найденная страница будет архивирована как отдельный источник (снимок, SHA-256, сущности) с пометкой, где её нашли.</div>
  <div class="frow"><label>Глубина</label><select id="xd"><option value="1">1 — ссылки этой страницы</option><option value="2">2 — и ссылки на них</option></select></div>
  <div class="frow"><label>Максимум страниц</label><input id="xl" type="number" min="1" max="80" value="20"></div>
  ${chk("xs",true,"Только в пределах того же сайта")}
  <div class="row" style="margin-top:12px"><button class="btn" id="xgo">Начать</button><button class="ghost" id="xstop">Стоп</button></div>
  <div class="prog" style="margin-top:12px"><i id="xp"></i></div><div class="pmsg" id="xm"></div>`);
 let jid=null;b.querySelector("#xstop").onclick=()=>jid&&api("job_cancel",{id:jid});
 b.querySelector("#xgo").onclick=async ev=>{ev.target.classList.add("loading");
  try{const r=await api("expand",{case:cur.id,id,depth:+b.querySelector("#xd").value,limit:+b.querySelector("#xl").value,same_host:b.querySelector("#xs").checked});jid=r.id;
   const f=await waitJob(r.id,s=>{b.querySelector("#xp").style.width=(s.all?s.done/s.all*100:5)+"%";b.querySelector("#xm").textContent=(s.msg||"")+(s.all?` · ${s.done}/${s.all}`:"")});
   ev.target.classList.remove("loading");
   b.querySelector("#xm").textContent=f.state==="done"?`Готово: добавлено ${f.result.added}, ошибок ${f.result.failed}`:(f.error||f.state);refresh()}catch(x){toast(x.message,"bad")}}}

/* =================== СЦЕНАРИИ =================== */
async function openPlaybooks(){if(!cur)return toast("Сначала выберите кейс","bad");const pbs=await api("playbooks");let sel=pbs[0];
 const b=modal("Сценарий расследования",`<div class="hint" style="margin-bottom:10px">Сценарий запускает набор инструментов по одному значению и сохраняет каждый результат в кейс как доказательство.</div>
  <div class="pbs">${pbs.map((p,i)=>`<div class="pb ${i?"":"on"}" data-i="${i}"><b>${esc(p.title)}</b><small>${p.archive?"архив страницы + ":""}${p.steps.map(s=>{const t=TOOLS.find(t=>t.id===s.split(":").pop());return t?t.tn:s}).join(" · ")}</small></div>`).join("")}</div>
  <div class="row"><input id="pq" class="grow" placeholder="${esc(sel.ph)}"><button class="btn" id="pgo">Запустить</button><button class="ghost" id="pstop">Стоп</button></div>
  <div class="prog" style="margin-top:12px"><i id="pp"></i></div><div class="pmsg" id="pm"></div><div id="pr"></div>`);
 b.querySelector(".pbs").onclick=e=>{const c=e.target.closest(".pb");if(!c)return;b.querySelectorAll(".pb").forEach(x=>x.classList.toggle("on",x===c));sel=pbs[+c.dataset.i];b.querySelector("#pq").placeholder=sel.ph};
 let jid=null;b.querySelector("#pstop").onclick=()=>jid&&api("job_cancel",{id:jid});
 b.querySelector("#pgo").onclick=async ev=>{const q=b.querySelector("#pq").value.trim();if(!q)return toast("Введите значение","bad");ev.target.classList.add("loading");
  try{const r=await api("playbook",{case:cur.id,id:sel.id,q});jid=r.id;
   const f=await waitJob(r.id,s=>{b.querySelector("#pp").style.width=(s.all?s.done/s.all*100:5)+"%";b.querySelector("#pm").textContent=(s.msg||"")+(s.all?` · ${s.done}/${s.all}`:"")});
   ev.target.classList.remove("loading");
   if(f.state==="done"){b.querySelector("#pm").textContent=`Готово: успешно ${f.result.ok}, с ошибкой ${f.result.failed}`;
    b.querySelector("#pr").innerHTML=tbl(["Инструмент","Значение","Итог"],f.result.steps.map(x=>{const t=TOOLS.find(t=>t.id===x.tool);return[esc(t?t.tn:x.tool==="archive"?"Архив страницы":x.tool),esc(x.q),x.state==="done"?`<span class="found">✓ #${x.source}${x.entities!=null?" · сущн. "+x.entities:""}</span>`:`<span style="color:var(--bad)">${esc(x.error||"ошибка")}</span>`]}));refresh()}
   else b.querySelector("#pm").textContent=f.error||f.state}catch(x){toast(x.message,"bad")}}}

/* =================== ИИ-СВОДКА =================== */
function md(t){const L=esc(t).split("\n");let h="",inT=false,inL=false,inC=false;
 const il=s=>s.replace(/\\([*_|])/g,"$1").replace(/\*\*(.+?)\*\*/g,"<b>$1</b>").replace(/(^|[\s(])\*([^*\s][^*]*?)\*(?=[\s.,;:)!?]|$)/g,"$1<i>$2</i>").replace(/`([^`]+)`/g,"<code>$1</code>");
 for(const raw of L){const l=raw.trim();
  if(/^```/.test(l)){h+=inC?"</pre>":"<pre>";inC=!inC;continue}if(inC){h+=raw+"\n";continue}
  if(/^\|/.test(l)){if(/^\|[\s:|-]+\|$/.test(l))continue;const cells=l.replace(/^\||\|$/g,"").split("|").map(c=>il(c.trim()));
   if(!inT){h+="<table><tr>"+cells.map(c=>`<th>${c}</th>`).join("")+"</tr>";inT=true}else h+="<tr>"+cells.map(c=>`<td>${c}</td>`).join("")+"</tr>";continue}
  if(inT){h+="</table>";inT=false}
  if(/^[-*] /.test(l)||/^\d+\. /.test(l)){if(!inL){h+="<ul>";inL=true}h+="<li>"+il(l.replace(/^([-*]|\d+\.) /,""))+"</li>";continue}
  if(inL){h+="</ul>";inL=false}
  const m=l.match(/^(#{1,4}) (.*)/);if(m){h+=`<h3>${il(m[2])}</h3>`;continue}
  if(l)h+=`<p>${il(l)}</p>`}
 return h+(inT?"</table>":"")+(inL?"</ul>":"")}
async function openAi(){if(!cur)return toast("Сначала выберите кейс","bad");const s=await api("settings");
 const b=modal("ИИ-сводка кейса",`<div class="hint" style="margin-bottom:10px">Claude прочитает источники, сущности, хронологию и пересечения кейса и составит сводку: главное, ключевые сущности, связи, слабые места и следующие шаги.
  <br><b style="color:var(--warn)">Данные кейса будут отправлены в Anthropic API</b>. Запрос тратит кредиты вашего аккаунта Anthropic по его тарифу — Provenio ничего не берёт. (модель ${esc(s.ai_model||"claude-opus-5-5")}). ${s.keys.anthropic?"Ключ задан.":"Ключ не задан. Добавьте его в настройках."}</div>
  <div class="row"><button class="btn" id="ago" ${s.keys.anthropic?"":"disabled"}>Составить сводку</button><button class="ghost" id="aloc" title="Ollama на этом компьютере: данные никуда не отправляются">Локальной моделью</button><button class="ghost" id="asave" hidden>В кейс</button><button class="ghost" id="acopy" hidden>⧉ Копировать</button></div>
  <div class="prog ind" id="ap" hidden style="margin-top:12px"><i></i></div><div class="pmsg" id="am"></div><div class="md" id="ares" style="margin-top:10px"></div>`);
 let jid=null,text="";
 b.querySelector("#aloc").onclick=b.querySelector("#ago").onclick=async ev=>{ev.target.classList.add("loading");b.querySelector("#ap").hidden=false;
  try{const r=await api("ai_summary",{case:cur.id,local:ev.target.id==="aloc"});jid=r.id;const f=await waitJob(r.id,x=>b.querySelector("#am").textContent=x.msg||"");
   b.querySelector("#ap").hidden=true;ev.target.classList.remove("loading");
   if(f.state!=="done"){b.querySelector("#am").innerHTML=`<span style="color:var(--bad)">${esc(f.error||f.state)}</span>`;return}
   text=f.result.summary;b.querySelector("#ares").innerHTML=md(text);
   b.querySelector("#am").textContent=`${f.result.model} · вход ${f.result.usage.input_tokens} ток. · выход ${f.result.usage.output_tokens} ток. · ${f.elapsed} с. ${f.result.note}`;
   b.querySelector("#asave").hidden=b.querySelector("#acopy").hidden=false}catch(x){toast(x.message,"bad")}};
 b.querySelector("#asave").onclick=async ev=>{try{const r=await api("job_save",{id:jid,case:cur.id});ev.target.outerHTML=`<span class="chip ok">✓ источник #${r.source}</span>`;refresh()}catch(x){toast(x.message,"bad")}};
 b.querySelector("#acopy").onclick=()=>{navigator.clipboard&&navigator.clipboard.writeText(text);toast("Скопировано","ok")}}

/* =================== МОНИТОРИНГ БРЕНДА =================== */
async function openBrand(){if(!cur)return toast("Сначала выберите кейс","bad");const list=await api("brand?case="+cur.id);
 const b=modal("Мониторинг бренда",`<div class="hint" style="margin-bottom:10px">Provenio периодически ищет новые зарегистрированные домены-двойники (опечатки, гомоглифы, другие зоны) и новые поддомены/сертификаты
  в логах Certificate Transparency. Новые находки сохраняются в кейс и приходят уведомлением. Проверка идёт, пока Provenio открыт.</div>
  <div class="row"><input id="bd" class="grow" placeholder="ваш-бренд.ru"><select id="bi" style="max-width:170px"><option value="360">каждые 6 часов</option><option value="720">каждые 12 часов</option><option value="1440" selected>раз в сутки</option><option value="10080">раз в неделю</option></select><button class="btn" id="bgo2">Следить</button></div>
  <div class="prog" style="margin-top:12px"><i id="bp"></i></div><div class="pmsg" id="bm"></div>
  <div style="margin-top:12px">${list.length?tbl(["Домен","Интервал","Последняя проверка","Изменений",""],list.map(m=>[esc(m.domain),Math.round(m.interval_min/60)+" ч",esc(m.last_check||"ещё нет"),m.changes,`<button class="ghost del" data-off="${esc(m.domain)}">Выключить</button>`])):'<span class="mu">Мониторинг ещё не настроен</span>'}</div>`);
 b.onclick=async e=>{const o=e.target.closest("[data-off]");if(o){await api("brand",{case:cur.id,domain:o.dataset.off,interval:0});toast("Мониторинг выключен","ok");closeModal()}};
 b.querySelector("#bgo2").onclick=async ev=>{const d=b.querySelector("#bd").value.trim();if(!d)return;ev.target.classList.add("loading");
  try{const r=await api("brand",{case:cur.id,domain:d,interval:+b.querySelector("#bi").value});
   const f=await waitJob(r.id,s=>{b.querySelector("#bp").style.width=(s.all?s.done/s.all*100:5)+"%";b.querySelector("#bm").textContent=s.msg||""});
   ev.target.classList.remove("loading");
   b.querySelector("#bm").textContent=f.state==="done"?`Исходное состояние сохранено: двойников ${f.result.lookalikes}, поддоменов ${f.result.subdomains}. Дальше — только новые.`:(f.error||f.state);refresh()}catch(x){toast(x.message,"bad")}}}

/* =================== ЭКСПОРТ ГРАФА PNG =================== */
async function exportPng(){if(tab!=="graph"){setTab("graph");await new Promise(r=>setTimeout(r,900))}
 const c=document.createElement("canvas");c.width=cv.width;c.height=cv.height;const x=c.getContext("2d");
 x.fillStyle="#0a0a0a";x.fillRect(0,0,c.width,c.height);x.drawImage(cv,0,0);
 x.fillStyle="#a3a3a3";x.font=(12*dpr)+"px Segoe UI";x.fillText(`Provenio · ${cur?cur.name:""} · ${new Date().toISOString().slice(0,16).replace("T"," ")} UTC`,14*dpr,22*dpr);
 const r=await api("blob",{data:c.toDataURL("image/png"),ctype:"image/png",name:`provenio_graph_${(cur&&cur.name||"case").replace(/[^\w-]+/g,"_")}.png`});
 const a=document.createElement("a");a.href=`/download/blob?id=${r.id}&t=${T}`;a.download="";document.body.append(a);a.click();a.remove()}

/* =================== IP-РАДАР =================== */
function vcol(r){const v=r.verdict;return r.confidence>=70||v.startsWith("C2")?"#fb7185":r.confidence>=35?"#fbbf24":/Tor|прокси/.test(v)?"#d4d4d4":/инфраструктура/.test(v)?"#8fb8f0":"#34d399"}
function radarView(d,compact){return `<div class="${compact?"":"rgrid"}">`+d.results.map((r,i)=>{const c=vcol(r);return `<div class="card rcard" style="--c:${c};--i:${i};animation-delay:${Math.min(i,12)*50}ms">
 <div class="row"><div class="ring" style="--p:${r.confidence};--c:${c}"><b>${r.confidence}</b></div>
 <div class="grow"><div class="rip">${esc(r.ip)}</div><div class="rv" style="color:${c}">${esc(r.verdict)}</div>
 <div class="pmsg">${esc([r.geo.city,r.geo.country].filter(Boolean).join(", ")||"—")} · ${esc(r.network.as||"")}</div></div></div>
 <div>${r.tags.map(t=>`<span class="tag">${esc(t)}</span>`).join("")}${r.infrastructure.map(t=>`<span class="tag good">${esc(t)}</span>`).join("")}</div>
 ${r.evidence.length?tbl(["Источник","Категория","Детали"],r.evidence.map(e=>[esc(e.source),esc(e.category),esc(e.detail)])):'<div class="pmsg">Ни один источник не отметил этот адрес</div>'}
 ${kv("Провайдер",r.network.isp||r.network.org)}${r.network.ptr?kv("PTR",r.network.ptr):""}${r.ports.length?kv("Открытые порты",r.ports.join(", ")):""}
 ${r.vulns.length?`<div class="kv"><b>CVE</b><span>${r.vulns.map(v=>`<span class="tag miss">${esc(v)}</span>`).join("")}</span></div>`:""}${r.hostnames.length?kv("Хосты",r.hostnames.join(", ")):""}
 ${r.geo.lat!=null&&!compact?`<div><button class="ghost" data-go="${r.geo.lon},${r.geo.lat}" data-lbl="${esc(r.ip)}">На глобусе</button></div>`:""}</div>`}).join("")+`</div>`+
 `<details class="pmsg" style="margin-top:12px"><summary>Открытые списки (${d.feeds.length})</summary>${d.feeds.map(f=>`${esc(f.name)}: ${f.records} записей${f.age_h!=null?", обновлён "+f.age_h+" ч назад":""}${f.error?" · ошибка "+esc(f.error):""}`).join("<br>")}</details><div class="pmsg">${esc(d.note)}</div>`}
const RADAR={job:null};
$("#rgo").onclick=async()=>{const q=$("#rq").value.trim();if(!q)return toast("Введите IP","bad");$("#rgo").classList.add("loading");$("#rprog").hidden=false;$("#rstop").hidden=false;$("#rsave").hidden=true;
 try{const r=await api("job",{name:"ip_radar",q});RADAR.job=r.id;
  const f=await waitJob(r.id,s=>{$("#rprog i").style.width=(s.all?s.done/s.all*100:5)+"%";$("#rmsg").textContent=s.msg||""});
  if(f.state==="done"){$("#rres").innerHTML=radarView(f.result);$("#rmsg").textContent=`Проверено ${f.result.count} IP за ${f.elapsed} с`;$("#rsave").hidden=false}
  else $("#rmsg").textContent=f.error||f.state}catch(x){toast(x.message,"bad")}
 $("#rgo").classList.remove("loading");$("#rprog").hidden=true;$("#rstop").hidden=true};
$("#rq").onkeydown=e=>{if(e.key==="Enter"&&e.ctrlKey)$("#rgo").click()};
$("#rstop").onclick=()=>RADAR.job&&api("job_cancel",{id:RADAR.job});
$("#rcase").onclick=()=>{if(!st)return;const ips=st.entities.filter(e=>e.type==="ip").map(e=>e.value);if(!ips.length)return toast("В кейсе нет IP-адресов","bad");$("#rq").value=ips.slice(0,50).join("\n")};
$("#rsave").onclick=async()=>{if(!cur)return toast("Сначала создайте кейс","bad");try{const r=await api("job_save",{id:RADAR.job,case:cur.id});$("#rsave").hidden=true;toast("Сохранено в кейс: источник #"+r.source+", сущностей "+r.entities,"ok");refresh()}catch(x){toast(x.message,"bad")}};
$("#rres").onclick=e=>{const g=e.target.closest("[data-go]");if(g){const[lon,lat]=g.dataset.go.split(",").map(Number);globeGo(lon,lat,g.dataset.lbl)}};

/* =================== УТЕЧКИ =================== */
function leaksView(d){
 if(d.kind==="password")return `<div class="lhead"><div class="big" style="color:${d.exposed?"var(--bad)":"var(--ok)"}">${d.exposed?d.count.toLocaleString("ru"):"✓"}</div>
  <div><b style="color:${d.exposed?"var(--bad)":"var(--ok)"}">${d.exposed?"Пароль найден в утечках — раз":"Пароль не найден в известных утечках"}</b><div class="pmsg">${esc(d.note)}</div></div></div>
  ${d.composition?kv("Состав",Object.entries(d.composition).map(([k,v])=>k+": "+v).join(" · ")):""}${kv("Отправлено в API",d.hash_prefix_sent+"…")}`;
 const risk=d.risk&&d.risk.label?`<span class="pill" style="color:${/high|critical/i.test(d.risk.label)?"var(--bad)":/medium/i.test(d.risk.label)?"var(--warn)":"var(--ok)"}">риск: ${esc(d.risk.label)} ${d.risk.score??""}</span>`:"";
 return `<div class="lhead"><div class="big" style="color:${d.exposed?"var(--bad)":"var(--ok)"}">${d.exposed?d.breaches_count:"✓"}</div>
  <div><b>${d.exposed?(d.kind==="email"?"утечек с этим адресом":"известных утечек сервиса"):"В известных утечках не найдено"}</b> <span class="mu">${esc(d.query||"")}</span>
  <div class="row" style="margin-top:6px">${risk}${d.password_strength?`<span class="pill">пароли: ${esc(JSON.stringify(d.password_strength).replace(/[{}"\[\]]/g," ").slice(0,90))}</span>`:""}</div></div></div>
  ${(d.data_types||[]).length?sec("Какие данные раскрыты",d.data_types.map(t=>`<span class="tag miss">${esc(t.type)} ×${t.breaches}</span>`).join("")):""}
  <div class="lgrid">${(d.breaches||[]).map((x,i)=>`<div class="card lcard" style="animation-delay:${Math.min(i,20)*30}ms"><div class="row">${x.logo?`<img src="${esc(x.logo)}" alt="" onerror="this.remove()">`:""}<div class="grow"><b>${esc(x.name)}</b><div class="pmsg">${esc(x.domain||"")} · ${esc((x.date||"").slice(0,10))}</div></div>
   ${x.password_risk?`<span class="sev ${/plain|easy/.test(x.password_risk)?"c":"m"}">${esc(x.password_risk)}</span>`:""}</div>
   ${x.records?`<div class="pmsg">записей: ${Number(x.records).toLocaleString("ru")}${x.industry?" · "+esc(x.industry):""}</div>`:""}
   ${x.data?`<div>${String(x.data).split(";").filter(Boolean).slice(0,10).map(t=>`<span class="tag">${esc(t)}</span>`).join("")}</div>`:""}
   ${x.details?`<div class="pmsg">${esc(x.details)}</div>`:""}</div>`).join("")}</div><div class="pmsg" style="margin-top:10px">${esc(d.note||"")} · Источник: ${esc(d.source||"XposedOrNot")}</div>`}
let lmode="email",LJOB=null;
$("#lmode").onclick=e=>{const c=e.target.closest(".fc");if(!c)return;lmode=c.dataset.m;$$("#lmode .fc").forEach(x=>x.classList.toggle("on",x===c));
 $("#lq").type=lmode==="password"?"password":"text";$("#lq").placeholder={email:"user@example.com",domain:"example.com",password:"пароль для проверки"}[lmode];$("#lq").value=""};
$("#lgo").onclick=async()=>{const q=$("#lq").value.trim();if(!q)return;
 if(lmode==="email"&&!q.includes("@"))return toast("Введите email","bad");if(lmode==="domain"&&(q.includes("@")||!q.includes(".")))return toast("Введите домен","bad");
 $("#lgo").classList.add("loading");$("#lsave").hidden=true;
 try{const r=await api("job",{name:"leaks",q:lmode==="password"&&/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(q)?q+" ":q});LJOB=r.id;const f=await waitJob(r.id,s=>$("#lmsg").textContent=s.msg||"");
  if(f.state==="done"){$("#lres").innerHTML=leaksView(f.result);$("#lmsg").textContent=`Готово за ${f.elapsed} с`;if(lmode!=="password")$("#lsave").hidden=false}
  else{$("#lres").innerHTML=`<div class="card" style="color:var(--bad)">${esc(f.error||f.state)}</div>`;$("#lmsg").textContent=""}}catch(x){toast(x.message,"bad")}
 $("#lgo").classList.remove("loading")};
$("#lq").onkeydown=e=>{if(e.key==="Enter")$("#lgo").click()};
$("#lsave").onclick=async()=>{if(!cur)return toast("Сначала создайте кейс","bad");try{const r=await api("job_save",{id:LJOB,case:cur.id});$("#lsave").hidden=true;toast("Сохранено в кейс: источник #"+r.source,"ok");refresh()}catch(x){toast(x.message,"bad")}};

/* =================== ФИШИНГ =================== */
function phishView(d){const c=d.risk_score>=60?"var(--bad)":d.risk_score>=30?"var(--warn)":"var(--ok)";
 return `<div class="row" style="margin-bottom:10px"><div class="ring" style="--p:${d.risk_score};--c:${c}"><b>${d.risk_score}</b></div><div class="grow"><b style="color:${c};font-size:15px;text-transform:uppercase">${esc(d.verdict)}</b>
  <div class="pmsg">${esc(d.host)}${d.final_url!==d.url?" · итоговый адрес: "+esc(d.final_url):""}</div></div></div>
  ${d.signals.map(s=>`<div class="kv"><b style="min-width:44px;color:${s.weight<0?"var(--ok)":s.level==="bad"?"var(--bad)":"var(--warn)"}">${s.weight>0?"+":""}${s.weight}</b><span>${esc(s.text)}</span></div>`).join("")||'<div class="pmsg">Подозрительных признаков нет</div>'}
  ${kv("Домен создан",d.domain_created?(d.domain_created.slice(0,10)+(d.domain_age_days!=null?` (${d.domain_age_days} дн.)`:"")):"неизвестно")}
  ${d.certificate?kv("Сертификат",(d.certificate.issuer||"")+" · с "+(d.certificate.valid_from||"")):""}
  ${d.page&&d.page.title?kv("Заголовок страницы",d.page.title):""}${d.reputation?kv("Репутация",d.reputation.risk_score+"/100 · "+d.reputation.verdict):""}
  <div class="pmsg">${esc(d.note)}</div>`}

/* =================== ОБНОВЛЕНИЯ =================== */
async function checkUpdates(){try{const s=await api("settings");if(!s.check_updates)return;const u=await api("update_check");
 if(u&&u.newer){const a=$("#updb");a.hidden=false;a.href=u.url;a.textContent="Доступна версия "+u.latest;
  a.onclick=e=>{e.preventDefault();openUpdate(u)};
  let later="";try{later=localStorage.getItem("upd_later")||""}catch(_){}
  if(later!==u.latest&&!GUEST)setTimeout(()=>{if(!document.querySelector(".modal-bg"))openUpdate(u)},2500);
  else toast("Вышла Provenio "+u.latest+" — кнопка слева внизу","ok")}}catch(x){}}
const MB=n=>n?(n/1048576).toFixed(n<10485760?1:0)+" МБ":"";
function openUpdate(u){const b=modal("Вышло обновление Provenio",`<div class="hint" style="line-height:1.6">Сейчас ${esc(u.current)}, вышла <b>${esc(u.latest)}</b>.
  ${u.patch?`Это <b>лёгкое обновление</b>: Provenio скачает только изменившиеся файлы программы (${esc(MB(u.patch_size))} вместо ${esc(MB(u.exe_size))}), сверит контрольные суммы и перезапустится. Новый exe скачивать не нужно.`
   :`Provenio скачает новую версию с GitHub${u.exe_size?" ("+esc(MB(u.exe_size))+")":""}, сверит контрольную сумму из SHA256SUMS.txt и установит.`} Кейсы и настройки сохранятся.</div>
  ${u.notes?`<div class="md" style="margin-top:10px;max-height:240px;overflow:auto;white-space:pre-wrap">${esc(u.notes)}</div>`:""}
  <div class="row" style="gap:8px;margin-top:12px"><button class="btn" id="ugo">${u.patch?"Обновить и перезапустить":"Скачать и установить"}</button><button class="ghost" id="ulater">Позже</button><a class="ghost" href="${esc(u.url)}" target="_blank" rel="noopener">Страница релиза</a></div>
  <div class="pmsg" id="umsg" style="margin-top:8px"></div>`);
 b.querySelector("#ulater").onclick=()=>{try{localStorage.setItem("upd_later",u.latest)}catch(_){}closeModal();toast("Напомню о следующей версии; эта — кнопка слева внизу","ok")};
 b.querySelector("#ugo").onclick=async e=>{const t=e.target;t.classList.add("loading");const m=b.querySelector("#umsg");
  try{const j=await api("update_install",{});let r;for(;;){await new Promise(z=>setTimeout(z,900));r=await api("job_status?id="+j.id);m.textContent=r.msg||"";if(r.state!=="running")break}
   if(r.state!=="done")throw new Error(r.error||"Не удалось скачать");if(r.result.uptodate){m.textContent="У вас последняя версия";t.classList.remove("loading");return}
   if(r.result.patch){m.textContent=`Обновление ${r.result.version} проверено (SHA-256 ${r.result.sha256.slice(0,12)}…) и установлено. Перезапускаю…`;
    try{await api("update_run",{})}catch(y){toast(y.message,"bad")}return}
   m.textContent=`Файл ${r.result.file} проверен (SHA-256 ${r.result.sha256.slice(0,12)}…).`+(r.result.note?` Лёгкое обновление не подошло: ${r.result.note}.`:"");
   t.classList.remove("loading");t.textContent=r.result.installer?"Установить и перезапустить":"Положить рядом с программой";
   t.onclick=async()=>{try{const x=await api("update_run",{});if(x.restarting){m.textContent="Устанавливаю… Provenio закроется и откроется заново."}else{m.textContent="Новая версия лежит рядом: "+x.portable+". Закройте эту и запустите новую."}}catch(y){toast(y.message,"bad")}}}
  catch(x){m.textContent="";toast(x.message,"bad");t.classList.remove("loading")}}}

/* =================== ГЛОБУС =================== */
const RAD=Math.PI/180,MU=398600.4418,RE=6378.137,J2=1.08263e-3;
const GV={lon:40,lat:35,zoom:1,auto:true,night:true,drag:null,sel:null,track:false,hits:[],land:null,borders:null,inited:false,mark:null,last:performance.now(),
 L:{flights:{on:true,items:[],t:0},sats:{on:true,group:"stations",items:[]},quakes:{on:true,items:[]},events:{on:false,items:[]},cas:{on:true,items:[]}}};
const gc=$("#gcv"),gx=gc.getContext("2d");let GW=0,GH=0;
function gSize(){GW=gc.clientWidth;GH=gc.clientHeight;gc.width=GW*dpr;gc.height=GH*dpr}
window.addEventListener("resize",()=>{if(tab==="globe")gSize()});
function gR(){return Math.min(GW,GH)*.43*GV.zoom}
function proj(lon,lat,r){r=r||1;const l=(lon-GV.lon)*RAD,p=lat*RAD,p0=GV.lat*RAD,cp=Math.cos(p),cl=Math.cos(l);
 const x=r*cp*Math.sin(l),y=r*(Math.cos(p0)*Math.sin(p)-Math.sin(p0)*cp*cl),z=r*(Math.sin(p0)*Math.sin(p)+Math.cos(p0)*cp*cl),R=gR();
 return{x:GW/2+x*R,y:GH/2-y*R,z,ux:x,uy:y,vis:z>0||x*x+y*y>1}}
function unproj(sx,sy){const R=gR(),x=(sx-GW/2)/R,y=-(sy-GH/2)/R,r2=x*x+y*y;if(r2>1)return null;const z=Math.sqrt(1-r2),p0=GV.lat*RAD;
 const lat=Math.asin(y*Math.cos(p0)+z*Math.sin(p0)),lon=GV.lon+Math.atan2(x,z*Math.cos(p0)-y*Math.sin(p0))/RAD;return{lat:lat/RAD,lon:((lon+540)%360)-180}}
function topo(t){const sc=t.transform.scale,tr=t.transform.translate;
 const arcs=t.arcs.map(a=>{let x=0,y=0;return a.map(p=>{x+=p[0];y+=p[1];return[x*sc[0]+tr[0],y*sc[1]+tr[1]]})});
 const arc=i=>i<0?arcs[~i].slice().reverse():arcs[i];
 const ring=r=>{let o=[];r.forEach((i,k)=>{const a=arc(i);o=o.concat(k?a.slice(1):a)});return o};
 const polys=g=>g.type==="Polygon"?[g.arcs.map(ring)]:g.type==="MultiPolygon"?g.arcs.map(p=>p.map(ring)):[];
 const land=[],brd=[];t.objects.land.geometries.forEach(g=>polys(g).forEach(p=>p.forEach(r=>land.push(r))));
 t.objects.countries.geometries.forEach(g=>polys(g).forEach(p=>p.forEach(r=>brd.push({r,n:(g.properties||{}).name}))));return{land,brd}}
function satPos(o,t){if(!o._p){const n=o.MEAN_MOTION*2*Math.PI/86400,a=Math.cbrt(MU/(n*n)),e=o.ECCENTRICITY,i=o.INCLINATION*RAD,pp=a*(1-e*e),f=1.5*n*J2*(RE/pp)**2;
  o._p={n,a,e,i,O:o.RA_OF_ASC_NODE*RAD,w:o.ARG_OF_PERICENTER*RAD,M:o.MEAN_ANOMALY*RAD,ep:Date.parse(o.EPOCH+"Z"),dO:-f*Math.cos(i),dw:f*(2-2.5*Math.sin(i)**2)}}
 const q=o._p,dt=(t-q.ep)/1000,M=q.M+q.n*dt,O=q.O+q.dO*dt,w=q.w+q.dw*dt;let E=M;for(let k=0;k<6;k++)E-=(E-q.e*Math.sin(E)-M)/(1-q.e*Math.cos(E));
 const nu=2*Math.atan2(Math.sqrt(1+q.e)*Math.sin(E/2),Math.sqrt(1-q.e)*Math.cos(E/2)),r=q.a*(1-q.e*Math.cos(E)),u=w+nu,ci=Math.cos(q.i),si=Math.sin(q.i);
 const x=r*(Math.cos(O)*Math.cos(u)-Math.sin(O)*Math.sin(u)*ci),y=r*(Math.sin(O)*Math.cos(u)+Math.cos(O)*Math.sin(u)*ci),z=r*Math.sin(u)*si;
 const jd=t/864e5+2440587.5,g=((280.46061837+360.98564736629*(jd-2451545))%360)*RAD,lon=(Math.atan2(y,x)-g)/RAD;
 return{lon:((lon%360)+540)%360-180,lat:Math.atan2(z,Math.hypot(x,y))/RAD,alt:r-RE,v:Math.sqrt(MU*(2/r-1/q.a)),period:2*Math.PI/q.n/60}}
let LM=null;const lc=document.createElement("canvas"),lctx=lc.getContext("2d");
function buildMask(){const w=2048,h=1024,c=document.createElement("canvas");c.width=w;c.height=h;const x=c.getContext("2d");x.fillStyle="#fff";x.beginPath();
 for(const r of GV.land){r.forEach(([lo,la],i)=>{const X=(lo+180)/360*w,Y=(90-la)/180*h;i?x.lineTo(X,Y):x.moveTo(X,Y)});x.closePath()}x.fill("evenodd");x.fillRect(0,(90+85.5)/180*h,w,h);
 const d=x.getImageData(0,0,w,h).data,m=new Uint8Array(w*h);for(let i=0;i<w*h;i++)m[i]=d[i*4]>127?1:0;LM={w,h,m}}
function drawSphere(now){const R=gR(),cx=GW/2,cy=GH/2,step=R>700?3:2;
 const x0=Math.max(0,Math.floor(cx-R)),x1=Math.min(GW,Math.ceil(cx+R)),y0=Math.max(0,Math.floor(cy-R)),y1=Math.min(GH,Math.ceil(cy+R));
 const w=Math.ceil((x1-x0)/step),h=Math.ceil((y1-y0)/step);if(w<=0||h<=0)return;
 if(lc.width<w||lc.height<h){lc.width=Math.max(w,lc.width);lc.height=Math.max(h,lc.height)}
 const id=lctx.createImageData(w,h),d=id.data,p0=GV.lat*RAD,sp=Math.sin(p0),cp=Math.cos(p0),l0=GV.lon*RAD;
 const sun=sunPos(now),sd=sun.lat*RAD,ssd=Math.sin(sd),csd=Math.cos(sd),sl=sun.lon*RAD,night=GV.night,M=LM;
 for(let j=0;j<h;j++){const yy=-(y0+j*step-cy)/R;for(let i=0;i<w;i++){const xx=(x0+i*step-cx)/R,r2=xx*xx+yy*yy;if(r2>1)continue;
  const z=Math.sqrt(1-r2),sl_=yy*cp+z*sp,lat=Math.asin(sl_),lon=l0+Math.atan2(xx,z*cp-yy*sp);
  let land=0;if(M){let u=((lon/RAD+180)%360+360)%360/360*M.w|0,v=(90-lat/RAD)/180*M.h|0;if(v>=M.h)v=M.h-1;land=M.m[v*M.w+u]}
  let day=1;if(night){const cz=sl_*ssd+Math.cos(lat)*csd*Math.cos(lon-sl);day=cz>.12?1:cz<-.12?0:(cz+.12)/.24}
  const sh=.55+.45*z,k=(j*w+i)*4;
  if(land){const g=(30+74*day)*sh;d[k]=g;d[k+1]=g;d[k+2]=g}else{const g=(9+13*day)*sh;d[k]=g;d[k+1]=g;d[k+2]=g+2}
  d[k+3]=255}}
 lctx.putImageData(id,0,0);gx.imageSmoothingEnabled=true;gx.drawImage(lc,0,0,w,h,x0,y0,w*step,h*step)}
function sunPos(t){const d=new Date(t),doy=(t-Date.UTC(d.getUTCFullYear(),0,0))/864e5,decl=-23.44*Math.cos(2*Math.PI/365*(doy+10)),
 h=d.getUTCHours()+d.getUTCMinutes()/60+d.getUTCSeconds()/3600;return{lat:decl,lon:((-(h-12)*15)+540)%360-180}}
async function gLoad(layer){const L=GV.L[layer];try{
 if(layer==="flights"){const r=await api("globe?layer=flights");L.items=r.items;L.t=performance.now();L.src=r.source+(r.note?" · "+r.note:"")}
 if(layer==="sats"){const r=await api("globe?layer=sats&group="+L.group);L.items=r.items}
 if(layer==="quakes"){const r=await api("globe?layer=quakes");L.items=r.items}
 if(layer==="events"){const r=await api("globe?layer=events");L.items=r.items}
 if(layer==="cas"){L.items=cur?(await api("globe?layer=case&case="+cur.id)).items:[]}
 $("#gn-"+layer).textContent=L.items.length}catch(x){$("#gn-"+layer).textContent="ошибка";$("#gstat").textContent=layer+": "+x.message}}
async function globeOpen(){gSize();if(GV.inited)return;GV.inited=true;
 try{const r=await fetch("/static/world.json",{headers:{"X-Token":T}});const w=topo(await r.json());GV.land=w.land;GV.borders=w.brd;buildMask()}catch(x){$("#gstat").textContent="Карта не загрузилась"}
 api("globe?layer=groups").then(g=>{$("#ggroup").innerHTML=Object.entries(g).map(([k,v])=>`<option value="${k}">${esc(v)}</option>`).join("")});
 for(const l of Object.keys(GV.L))if(GV.L[l].on)gLoad(l);
 setInterval(()=>{if(tab==="globe"&&GV.L.flights.on)gLoad("flights")},30000);loops()}
$$("#p-globe [data-l]").forEach(c=>c.onchange=()=>{const L=GV.L[c.dataset.l];L.on=c.checked;if(L.on&&!L.items.length)gLoad(c.dataset.l)});
$("#ggroup").onchange=e=>{GV.L.sats.group=e.target.value;GV.L.sats.items=[];gLoad("sats")};
$("#gauto").onchange=e=>GV.auto=e.target.checked;
$(".gtitle").onclick=()=>$(".ghud").classList.toggle("min");if(innerWidth<820)$(".ghud").classList.add("min");$("#gnight").onchange=e=>GV.night=e.target.checked;
$("#gq").onkeydown=async e=>{if(e.key!=="Enter")return;try{const r=await api("globe?layer=geocode&q="+encodeURIComponent(e.target.value));
 $("#gres").innerHTML=r.map((x,i)=>`<div data-i="${i}">${esc(x.name)}</div>`).join("")||'<div>Ничего не найдено</div>';
 $("#gres").onclick=ev=>{const d=ev.target.closest("[data-i]");if(d){const x=r[+d.dataset.i];globeGo(x.lon,x.lat,x.name.split(",")[0]);$("#gres").innerHTML=""}}}catch(x){toast(x.message,"bad")}};
function globeGo(lon,lat,label){setTab("globe");GV.auto=false;$("#gauto").checked=false;GV.fly={lon,lat};GV.mark={lon,lat,label};GV.zoom=Math.max(GV.zoom,2.2)}
async function globeFindIp(ip){const L=GV.L.cas;if(!L.items.length)await gLoad("cas");const p=L.items.find(x=>x.label===ip);if(p){globeGo(p.lon,p.lat,ip);gSelect("cas",p)}else toast("Нет координат для "+ip,"bad")}
let gDown=null;const GP=new Map();let pinch0=null;
gc.onpointerdown=e=>{GP.set(e.pointerId,[e.clientX,e.clientY]);
 if(GP.size===2){const[a,b]=[...GP.values()];pinch0={d:Math.hypot(a[0]-b[0],a[1]-b[1])||1,z:GV.zoom};gDown=null;return}
 gDown={x:e.clientX,y:e.clientY,lon:GV.lon,lat:GV.lat,moved:false,touch:e.pointerType==="touch"};gc.style.cursor="grabbing"};
window.addEventListener("pointermove",e=>{if(GP.has(e.pointerId))GP.set(e.pointerId,[e.clientX,e.clientY]);
 if(pinch0&&GP.size===2){const[a,b]=[...GP.values()];GV.zoom=Math.max(.6,Math.min(30,pinch0.z*Math.hypot(a[0]-b[0],a[1]-b[1])/pinch0.d));return}const r=gc.getBoundingClientRect(),gz=r.width/(gc.clientWidth||r.width)||1;if(tab==="globe"){const u=unproj((e.clientX-r.left)/gz,(e.clientY-r.top)/gz);$("#gcoord").textContent=u?`${u.lat.toFixed(3)}°, ${u.lon.toFixed(3)}°`:""}
 if(!gDown)return;const dx=e.clientX-gDown.x,dy=e.clientY-gDown.y;if(Math.abs(dx)+Math.abs(dy)>3)gDown.moved=true;
 const k=90/gR();GV.lon=gDown.lon-dx*k;GV.lat=Math.max(-85,Math.min(85,gDown.lat+dy*k));GV.fly=null;GV.track=false});
window.addEventListener("pointerup",e=>{GP.delete(e.pointerId);if(GP.size<2)pinch0=null;if(!gDown)return;const m=gDown.moved,tch=gDown.touch;gDown=null;gc.style.cursor="grab";if(m)return;
 const r=gc.getBoundingClientRect(),gz=r.width/(gc.clientWidth||r.width)||1,x=(e.clientX-r.left)/gz,y=(e.clientY-r.top)/gz;let best=null,bd=tch?24:10;
 for(const h of GV.hits){const d=Math.hypot(h.x-x,h.y-y);if(d<bd){bd=d;best=h}}if(best)gSelect(best.l,best.o);else{GV.sel=null;$("#ginfo").classList.remove("show")}});
gc.addEventListener("wheel",e=>{e.preventDefault();GV.zoom=Math.max(.6,Math.min(30,GV.zoom*(e.deltaY<0?1.15:1/1.15)))},{passive:false});
function gSelect(l,o){GV.sel={l,o};GV.track=false;const el=$("#ginfo");el.classList.add("show");const now=Date.now();let h="";
 if(l==="flights")h=`<h4>${esc(o.cs||o.id)}<button class="x" aria-label="Закрыть"></button></h4>${kv("ICAO24",o.id)}${kv("Страна регистрации",o.co)}${kv("Высота",o.alt+" м")}${kv("Скорость",o.v+" км/ч")}${kv("Курс",o.hd+"°")}${o.sq?kv("Squawk",o.sq):""}
  <div class="tacts"><a class="ghost" target="_blank" href="https://globe.adsbexchange.com/?icao=${esc(o.id)}">ADS-B Exchange </a><a class="ghost" target="_blank" href="https://www.flightradar24.com/${esc(o.cs||"")}">Flightradar24 </a></div>`;
 if(l==="sats"){const p=satPos(o,now);h=`<h4>${esc(o.OBJECT_NAME)}<button class="x" aria-label="Закрыть"></button></h4>${kv("NORAD",o.NORAD_CAT_ID)}${kv("COSPAR",o.OBJECT_ID)}${kv("Высота",Math.round(p.alt)+" км")}${kv("Скорость",p.v.toFixed(2)+" км/с")}${kv("Период",p.period.toFixed(1)+" мин")}${kv("Наклонение",o.INCLINATION+"°")}${kv("Эпоха TLE",o.EPOCH)}
  <div class="tacts"><a class="ghost" target="_blank" href="https://www.n2yo.com/satellite/?s=${o.NORAD_CAT_ID}">N2YO </a></div><div class="pmsg">Положение рассчитано по орбитальным элементам (Кеплер + J2), точность — километры.</div>`}
 if(l==="quakes")h=`<h4>M${o.mag}<button class="x" aria-label="Закрыть"></button></h4>${kv("Место",o.place)}${kv("Время",new Date(o.time).toISOString().replace("T"," ").slice(0,19)+" UTC")}${kv("Глубина",o.depth+" км")}${o.tsunami?kv("Цунами","возможна угроза"):""}<div class="tacts"><a class="ghost" target="_blank" href="${esc(o.url)}">USGS </a></div>`;
 if(l==="events")h=`<h4>${esc(o.title)}<button class="x" aria-label="Закрыть"></button></h4>${kv("Категория",o.cat)}${kv("Дата",o.date)}${o.url?`<div class="tacts"><a class="ghost" target="_blank" href="${esc(o.url)}">Источник </a></div>`:""}`;
 if(l==="cas")h=`<h4>${esc(o.label)}<button class="x" aria-label="Закрыть"></button></h4>${kv("Тип",o.kind==="ip"?"IP-адрес кейса":"GPS из фото")}${kv("Где",o.info)}${o.conf!=null?kv("Достоверность",o.conf+"%"):""}${o.entity?`<div class="tacts"><button class="ghost" data-dos="${o.entity}">Досье</button></div>`:""}`;
 const pos=gPos(l,o,now);h+=kv("Координаты",pos?pos.lat.toFixed(4)+", "+pos.lon.toFixed(4):"—");
 h+=`<div class="tacts"><button class="ghost" data-gtrack>Следить</button>${l!=="cas"?`<button class="ghost" data-gsave>В кейс</button>`:""}<a class="ghost" target="_blank" href="https://www.openstreetmap.org/?mlat=${pos?pos.lat:0}&mlon=${pos?pos.lon:0}#map=9/${pos?pos.lat:0}/${pos?pos.lon:0}">Карта </a></div>`;
 el.innerHTML=h}
$("#ginfo").onclick=async e=>{if(e.target.classList.contains("x")){GV.sel=null;$("#ginfo").classList.remove("show");return}
 if(e.target.closest("[data-gtrack]")){GV.track=true;GV.auto=false;$("#gauto").checked=false;GV.zoom=Math.max(GV.zoom,2);return}
 const d=e.target.closest("[data-dos]");if(d){openDossier(+d.dataset.dos);return}
 if(e.target.closest("[data-gsave]")&&GV.sel){if(!cur)return toast("Сначала создайте кейс","bad");const{l,o}=GV.sel,pos=gPos(l,o,Date.now());
  const obj={...o};delete obj._p;delete obj.dlat;delete obj.dlon;obj.position_at_save=pos;
  const label=l==="flights"?"рейс "+(o.cs||o.id):l==="sats"?"спутник "+o.OBJECT_NAME:l==="quakes"?"землетрясение M"+o.mag+" "+o.place:o.title;
  try{const r=await api("globe_save",{case:cur.id,layer:l,label,obj});toast("Сохранено в кейс: источник #"+r.source,"ok");refresh()}catch(x){toast(x.message,"bad")}}};
function gPos(l,o,now){if(l==="sats")return satPos(o,now);if(l==="flights"){const dt=(performance.now()-GV.L.flights.t)/3600000,dist=o.v*dt,h=o.hd*RAD;
  return{lat:o.lat+dist*Math.cos(h)/111.32,lon:o.lon+dist*Math.sin(h)/(111.32*Math.max(.1,Math.cos(o.lat*RAD)))}}return{lat:o.lat,lon:o.lon}}
function gPath(ring,clamp){let first=true;for(const[lon,lat]of ring){const p=proj(lon,lat);let x=p.x,y=p.y;
 if(p.z<0){if(!clamp){first=true;continue}const n=Math.hypot(p.ux,p.uy)||1,R=gR();x=GW/2+p.ux/n*R;y=GH/2-p.uy/n*R}
 if(first){gx.moveTo(x,y);first=false}else gx.lineTo(x,y)}}
function gTick(t){if(tab!=="globe"||!GW||document.hidden||modalOpen()){GV.raf=0;return}GV.raf=requestAnimationFrame(gTick);if(t-(GV.drawn||0)<(document.hasFocus()?32:120))return;GV.drawn=t;const dt=Math.min(100,t-GV.last);GV.last=t;const now=Date.now();
 if(GV.auto&&!gDown&&!GV.sel)GV.lon+=dt*.004;
 if(GV.fly){GV.lon+=(((GV.fly.lon-GV.lon+540)%360)-180)*.08;GV.lat+=(GV.fly.lat-GV.lat)*.08;if(Math.abs(GV.fly.lat-GV.lat)<.05)GV.fly=null}
 if(GV.track&&GV.sel){const p=gPos(GV.sel.l,GV.sel.o,now);if(p){GV.lon+=(((p.lon-GV.lon+540)%360)-180)*.1;GV.lat+=(p.lat-GV.lat)*.1}}
 const R=gR(),cx=GW/2,cy=GH/2;gx.setTransform(dpr,0,0,dpr,0,0);gx.clearRect(0,0,GW,GH);GV.hits=[];
 const atm=gx.createRadialGradient(cx,cy,R*.95,cx,cy,R*1.25);atm.addColorStop(0,"rgba(255,255,255,.10)");atm.addColorStop(1,"rgba(255,255,255,0)");gx.fillStyle=atm;gx.beginPath();gx.arc(cx,cy,R*1.25,0,7);gx.fill();
 drawSphere(now);
 gx.save();gx.beginPath();gx.arc(cx,cy,R,0,7);gx.clip();
 gx.strokeStyle="rgba(255,255,255,.06)";gx.lineWidth=1;
 for(let lo=-180;lo<180;lo+=30){gx.beginPath();const ring=[];for(let la=-90;la<=90;la+=3)ring.push([lo,la]);gPath(ring,false);gx.stroke()}
 for(let la=-60;la<=60;la+=30){gx.beginPath();const ring=[];for(let lo=-180;lo<=180;lo+=3)ring.push([lo,la]);gPath(ring,false);gx.stroke()}
 if(GV.land){gx.strokeStyle="rgba(255,255,255,.32)";gx.lineWidth=.7;gx.beginPath();for(const b of GV.borders)gPath(b.r,false);gx.stroke()}
 if(GV.night){const s=sunPos(now),sp=proj(s.lon,s.lat);if(sp.z>0){gx.fillStyle="#fde68a";gx.shadowColor="#fde68a";gx.shadowBlur=18;gx.beginPath();gx.arc(sp.x,sp.y,4,0,7);gx.fill();gx.shadowBlur=0}}
 gx.restore();
 const L=GV.L,sel=GV.sel;
 if(L.events.on)for(const o of L.events.items){const p=proj(o.lon,o.lat);if(p.z<=0)continue;gx.strokeStyle=/fire|volcan/i.test(o.cat)?"#ff6b6b":/storm/i.test(o.cat)?"#8fb8f0":"#e6c15a";gx.lineWidth=1.6;gx.beginPath();gx.arc(p.x,p.y,4.5,0,7);gx.stroke();gx.textAlign="center";gx.fillText("",p.x,p.y+4);GV.hits.push({x:p.x,y:p.y,l:"events",o})}
 if(L.quakes.on)for(const o of L.quakes.items){const p=proj(o.lon,o.lat);if(p.z<=0)continue;const r=Math.max(2.5,(o.mag-2)*2.6),ph=(now/900+o.mag)%1;
  gx.strokeStyle=`rgba(251,113,133,${.7*(1-ph)})`;gx.lineWidth=1.2;gx.beginPath();gx.arc(p.x,p.y,r+ph*10,0,7);gx.stroke();gx.fillStyle="rgba(251,113,133,.85)";gx.beginPath();gx.arc(p.x,p.y,r*.55,0,7);gx.fill();GV.hits.push({x:p.x,y:p.y,l:"quakes",o})}
 if(L.flights.on){gx.fillStyle="#fbbf24";const fdt=(performance.now()-L.flights.t)/3600000;
  for(const o of L.flights.items){const dist=o.v*fdt,h=o.hd*RAD,la=o.lat+dist*Math.cos(h)/111.32,lo=o.lon+dist*Math.sin(h)/(111.32*Math.max(.1,Math.cos(o.lat*RAD)));
   const p=proj(lo,la,1+o.alt/6371000*20);if(p.z<=0)continue;
   if(GV.zoom>2.5){gx.save();gx.translate(p.x,p.y);gx.rotate(h);gx.beginPath();gx.moveTo(0,-4);gx.lineTo(3,3);gx.lineTo(-3,3);gx.closePath();gx.fill();gx.restore()}else gx.fillRect(p.x-1,p.y-1,2,2);
   GV.hits.push({x:p.x,y:p.y,l:"flights",o})}}
 if(L.sats.on){for(const o of L.sats.items){const s=satPos(o,now),p=proj(s.lon,s.lat,1+s.alt/RE);if(!p.vis)continue;
  gx.fillStyle="#22d3ee";gx.shadowColor="#22d3ee";gx.shadowBlur=8;gx.beginPath();gx.arc(p.x,p.y,2.2,0,7);gx.fill();gx.shadowBlur=0;
  if(L.sats.items.length<=40){gx.fillStyle="rgba(165,243,252,.8)";gx.font="10px Segoe UI";gx.textAlign="left";gx.fillText(o.OBJECT_NAME.slice(0,18),p.x+5,p.y-4)}
  GV.hits.push({x:p.x,y:p.y,l:"sats",o})}}
 if(sel&&sel.l==="sats"){const o=sel.o,per=satPos(o,now).period;gx.strokeStyle="rgba(34,211,238,.55)";gx.lineWidth=1.2;gx.beginPath();let first=true;
  for(let k=0;k<=120;k++){const s=satPos(o,now+k/120*per*60000),p=proj(s.lon,s.lat,1+s.alt/RE);if(!p.vis){first=true;continue}if(first){gx.moveTo(p.x,p.y);first=false}else gx.lineTo(p.x,p.y)}gx.stroke()}
 if(L.cas.on)for(const o of L.cas.items){const p=proj(o.lon,o.lat);if(p.z<=0)continue;gx.fillStyle="#ffffff";gx.shadowBlur=0;
  gx.beginPath();gx.moveTo(p.x,p.y-6);gx.lineTo(p.x+5,p.y);gx.lineTo(p.x,p.y+6);gx.lineTo(p.x-5,p.y);gx.closePath();gx.fill();gx.shadowBlur=0;
  gx.fillStyle="#f2f2f2";gx.font="11px Segoe UI";gx.textAlign="left";gx.fillText(o.label,p.x+8,p.y+4);GV.hits.push({x:p.x,y:p.y,l:"cas",o})}
 drawOverlays(now);
 if(GV.puzzle&&GV.puzzle.length){gx.save();for(const x of GV.puzzle){const p=proj(x.lon,x.lat);if(p.z<=0)continue;gx.fillStyle="#f472b6";gx.shadowColor="#f472b6";gx.shadowBlur=10;
  gx.beginPath();gx.arc(p.x,p.y,3.5,0,7);gx.fill()}gx.restore()}
 if(GV.mark){const p=proj(GV.mark.lon,GV.mark.lat);if(p.z>0){const ph=(now/1000)%1;gx.strokeStyle=`rgba(255,255,255,${1-ph})`;gx.lineWidth=1.5;gx.beginPath();gx.arc(p.x,p.y,4+ph*16,0,7);gx.stroke();
  gx.fillStyle="#fff";gx.font="600 12px Segoe UI";gx.textAlign="left";gx.fillText(GV.mark.label||"",p.x+10,p.y-8)}}
 if(sel){const pos=gPos(sel.l,sel.o,now),p=pos&&proj(pos.lon,pos.lat,sel.l==="sats"?1+pos.alt/RE:1);if(p&&p.vis){gx.strokeStyle="#fff";gx.lineWidth=1.5;gx.strokeRect(p.x-8,p.y-8,16,16)}}
 if(now%1000<dt+20){$("#gclock").textContent=new Date(now).toISOString().slice(11,19)+" UTC";
  $("#gstat").textContent=(GV.L.flights.src?"Самолёты: "+GV.L.flights.src:"")}}


/* =================== 2.2: АККАУНТ =================== */
const DOCN={terms:"Условия использования",privacy:"Политика конфиденциальности",refund:"Политика возврата и отмены",thirdparty:"Сторонние сервисы и SDK"};
async function aget(p,b){const r=await fetch("/api/"+p,{method:b?"POST":"GET",headers:{"X-Token":T,"Content-Type":"application/json"},body:b?JSON.stringify(b):undefined});
 const j=await r.json();if(!r.ok)throw new Error(j.error||r.status);return j}
async function openDoc(name){try{const d=await aget("legal?doc="+name);const b=modal(""+esc(DOCN[name]||name),`<div class="md">${md(d.text)}</div>`);
  b.closest(".modal-bg").style.zIndex=95}catch(x){toast(x.message,"bad")}}
function openDocs(){const b=modal("Документы",`<div class="docs">${Object.keys(DOCN).map(k=>`<button class="ghost" data-doc="${k}">${DOCN[k]}</button>`).join("")}</div>
 <div class="hint" style="margin-top:12px">Provenio бесплатен: без подписок, платных функций и скрытых платежей. Нет телеметрии, рекламы и рассылок — нечего «отписывать».</div>`);
 b.onclick=e=>{const d=e.target.closest("[data-doc]");if(d)openDoc(d.dataset.doc)}}
const eye=id=>`<div class="pw"><input id="${id}" type="password" autocomplete="${id==="ap"?"current-password":"new-password"}"><button type="button" data-eye="${id}" title="Показать пароль">Показать</button></div>`;
function pwScore(p){let s=0;if(p.length>=8)s++;if(p.length>=12)s++;if(/[a-zа-я]/.test(p)&&/[A-ZА-Я]/.test(p))s++;if(/\d/.test(p))s++;if(/[^\w\s]/.test(p))s++;return Math.min(4,s)}
async function showAuth(){if(GUEST)return guestJoin();
 STARTED&&closeModal();const a=$("#auth");a.hidden=false;let st;
 $("#alangw").innerHTML=langSelect("alang","alang");$("#alang").onchange=async e=>{await setLang(e.target.value);savePrefs({lang:e.target.value})};
 try{st=await aget("auth/status")}catch(x){$("#abox").innerHTML=`<div class="aerr">${esc(x.message)}</div>`;return}
 const box=$("#abox"),today=new Date().toISOString().slice(0,10);
 if(!st.exists){box.innerHTML=`<h2><small>Provenio __VER__</small>Создайте аккаунт</h2>
  <div class="sub">Аккаунт локальный: он хранится только на этом устройстве и никуда не отправляется.</div>
  <label class="f">Имя пользователя<input id="au" autocomplete="username" maxlength="32" placeholder="латиница, цифры, . _ -"></label>
  <label class="f">Пароль${eye("ap1")}<div class="meter"><i id="am"></i></div></label>
  <label class="f">Повторите пароль${eye("ap2")}</label>
  <label class="f"><span>Дата рождения <span style="font-weight:400;color:var(--mu2)">— только для проверки возраста 18+, не сохраняется</span></span><input id="ab" type="date" max="${today}" min="1900-01-01"></label>
  <label class="cons"><input type="checkbox" id="at"> <span>Я принимаю <a data-doc="terms">Условия использования</a></span></label>
  <label class="cons"><input type="checkbox" id="apr"> <span>Я прочитал(а) <a data-doc="privacy">Политику конфиденциальности</a></span></label>
  <label class="cons"><input type="checkbox" id="aupd"> <span>Проверять обновления на GitHub при запуске <span class="mu">(необязательно)</span></span></label>
  <div class="free">✓ Бесплатно навсегда: без подписок, пробных периодов, скрытых платежей и рассылок. <a class="alink" data-doc="refund">Политика возврата</a></div>
  <div class="aerr" id="aerr"></div>
  <button class="btn" id="ago">Создать аккаунт</button>
  <div class="afoot"><span>Пароль нельзя восстановить — запомните его</span><a class="alink" data-doc="thirdparty">Сторонние сервисы</a></div>`;
  const p1=box.querySelector("#ap1");p1.oninput=()=>{const sc=pwScore(p1.value),m=box.querySelector("#am");m.style.width=(sc*25)+"%";
   m.style.background=["#ff6b6b","#ff6b6b","#e6c15a","#b5d96b","#7bd88f"][sc]};
  box.querySelector("#ago").onclick=async e=>{const g=id=>box.querySelector(id);e.target.classList.add("loading");g("#aerr").textContent="";
   try{const r=await aget("auth/register",{username:g("#au").value,password:g("#ap1").value,password2:g("#ap2").value,birth:g("#ab").value,
     accept_terms:g("#at").checked,accept_privacy:g("#apr").checked,check_updates:g("#aupd").checked});enter(r)}
   catch(x){g("#aerr").textContent=x.message}finally{e.target.classList.remove("loading")}}}
 else{box.innerHTML=`<h2><small>Provenio __VER__</small>С возвращением</h2>
  <div class="sub">Войдите, чтобы открыть кейсы.</div>
  <label class="f">Имя пользователя<input id="au" autocomplete="username" value="${esc(st.username)}"></label>
  <label class="f">Пароль${eye("ap")}</label>
  <div class="aerr" id="aerr"></div>
  <button class="btn" id="ago">Войти</button>
  <div class="afoot"><a class="alink" id="aforgot">Забыли пароль?</a><span><a class="alink" data-doc="terms">Условия</a> · <a class="alink" data-doc="privacy">Конфиденциальность</a></span></div>`;
  const go=async()=>{const g=id=>box.querySelector(id),b=g("#ago");b.classList.add("loading");g("#aerr").textContent="";
   try{enter(await aget("auth/login",{username:g("#au").value,password:g("#ap").value}))}catch(x){g("#aerr").textContent=x.message}finally{b.classList.remove("loading")}};
  box.querySelector("#ago").onclick=go;box.querySelector("#ap").onkeydown=e=>{if(e.key==="Enter")go()};
  box.querySelector("#aforgot").onclick=()=>{const m=modal("Забыли пароль?",`<div class="md"><p>Сервера и почты у Provenio нет, поэтому сбросить пароль письмом нельзя.</p>
   <p>Пароль защищает доступ к программе на этом устройстве. Если вы его забыли, закройте Provenio и удалите файл <code>account.json</code> в папке данных
   (<code>%LOCALAPPDATA%\\Provenio</code>). При следующем запуске создайте аккаунт заново, кейсы останутся на месте —
   если не было включено шифрование базы: зашифрованные кейсы без пароля не открыть.</p>
   <p>Доступ к папке данных защищает ваша учётная запись Windows. Ключи API зашифрованы для неё же.</p></div>`);m.closest(".modal-bg").style.zIndex=95};
  setTimeout(()=>box.querySelector(st.username?"#ap":"#au").focus(),60)}
 box.onclick=e=>{const d=e.target.closest("[data-doc]");if(d){e.preventDefault();openDoc(d.dataset.doc)}
  const y=e.target.closest("[data-eye]");if(y){const i=box.querySelector("#"+y.dataset.eye);i.type=i.type==="password"?"text":"password"}}}
function enter(r){T=r.token;ME=r.user;$("#auth").hidden=true;$("#uname").textContent=ME.username;$("#uav").textContent=ME.username.slice(0,1);
 if(ME.terms_version!==ME.current_terms)termsUpdate();
 else if(!ME.guest)api("settings").then(async s=>{if(s.boot_anim!==false)await bootSeq();if(!s.tour_done)setTimeout(welcome,400)}).catch(()=>{});
 if(!STARTED){STARTED=true;renderTools();moveInk();sizeCv();setTimeout(checkUpdates,4000)}cur=null;loadCases();loadCare()}
function termsUpdate(){const b=modal("Обновлены условия",`<div class="hint">Условия использования и Политика конфиденциальности изменились. Прочитайте их и примите, чтобы продолжить, или выйдите.</div>
 <div class="docs" style="margin:12px 0"><button class="ghost" data-doc="terms">Условия</button><button class="ghost" data-doc="privacy">Конфиденциальность</button></div>
 <div class="row"><button class="btn" id="tacc">Принимаю</button><button class="ghost" id="tdec">Не принимаю — выйти</button></div>`);
 b.closest(".modal-bg").onclick=null;
 b.onclick=async e=>{const d=e.target.closest("[data-doc]");if(d)return openDoc(d.dataset.doc);
  if(e.target.id==="tacc"){await api("auth/accept_terms",{});closeModal();api("settings").then(s=>{if(!s.tour_done)setTimeout(welcome,400)}).catch(()=>{})}if(e.target.id==="tdec")logout()}}
function guestJoin(){const a=$("#auth");a.hidden=false;const box=$("#abox");
 box.innerHTML=`<h2><small>Provenio __VER__</small>Приглашение в кейс</h2><div class="sub">Вас пригласили поработать над расследованием вместе. Данные остаются на компьютере владельца кейса; ваши действия видны участникам и попадают в журнал аудита.</div>
  <label class="f">Ваше имя<input id="gn" maxlength="60" autocomplete="name"></label><button class="btn" id="ggo" style="width:100%;margin-top:10px">Войти в кейс</button><div class="aerr" id="gerr"></div>`;
 const go=async()=>{try{const r=await aget("auth/join",{inv:PAGE_T,name:$("#gn").value});enter(r);document.body.classList.add("guest");
   if(r.user.role==="reviewer"||r.user.role==="blind")document.body.classList.add("reviewer");if(r.user.role==="blind")document.body.classList.add("blind");$("#userbox small").textContent="гость · "+ROLEL[r.user.role].toLowerCase();
   const bn=document.createElement("div");bn.className="rvbanner";bn.textContent=`Вы в кейсе «${r.user.case_name}» как ${ROLEL[r.user.role].toLowerCase()} · ${r.user.username}`;document.body.prepend(bn)}
  catch(x){$("#gerr").textContent=x.message}};
 $("#ggo").onclick=go;$("#gn").onkeydown=e=>{if(e.key==="Enter")go()};setTimeout(()=>$("#gn").focus(),50)}
async function logout(){try{await api("auth/logout",{})}catch(x){}T=PAGE_T;ME=null;cases=[];cur=null;st=null;closeModal();showAuth()}
$("#logout").onclick=logout;$("#docsb").onclick=openDocs;
function accountSection(){return `<div class="sec" style="margin-top:14px"><b>Аккаунт</b>
  <div class="hint">Пользователь <b style="color:var(--tx)">${esc(ME?ME.username:"")}</b> · создан ${esc(ME?ME.created:"")}. Аккаунт и данные хранятся только на этом устройстве.</div>
  <div class="row" style="margin-top:8px;gap:7px"><button class="ghost" id="spw">Сменить пароль</button><button class="ghost" id="sdocs">Документы</button>
  <button class="ghost" id="sout">Выйти</button><button class="ghost danger" id="sdel">Удалить аккаунт</button></div></div>`}
function bindAccount(b){b.querySelector("#sout").onclick=logout;b.querySelector("#sdocs").onclick=openDocs;
 b.querySelector("#spw").onclick=()=>{const m=modal("Смена пароля",`<label class="f">Текущий пароль${eye("po")}</label><label class="f">Новый пароль${eye("pn")}</label>
  <label class="f">Повторите новый пароль${eye("pn2")}</label><div class="aerr" id="perr"></div>
  <div class="row"><button class="btn" id="pgo">Сменить</button><button class="ghost" id="pcancel">Отмена</button></div>`);m.classList.add("abox");m.style.width="auto";m.style.padding="0";
  m.onclick=async e=>{const y=e.target.closest("[data-eye]");if(y){const i=m.querySelector("#"+y.dataset.eye);i.type=i.type==="password"?"text":"password"}
   if(e.target.id==="pcancel")closeModal();
   if(e.target.id==="pgo")try{const r=await api("auth/password",{old:m.querySelector("#po").value,new:m.querySelector("#pn").value,new2:m.querySelector("#pn2").value});toast(r.message,"ok");closeModal()}
   catch(x){m.querySelector("#perr").textContent=x.message}}};
 b.querySelector("#sdel").onclick=()=>{const m=modal("Удаление аккаунта",`<div class="md"><p>Будут <b>безвозвратно</b> удалены с этого устройства:</p>
  <ul><li>аккаунт <b>${esc(ME.username)}</b> и пароль;</li><li>все кейсы, источники, сущности и журнал аудита;</li><li>снимки страниц, скриншоты и PDF;</li><li>ключи API и настройки.</li></ul>
  <p>Если нужны копии — сначала сделайте <b>Экспорт → Пакет доказательств</b> для каждого кейса.</p></div>
  <label class="f" style="margin-top:8px">Пароль${eye("dp")}</label>
  <label class="f"><span>Для подтверждения введите слово <b style="color:var(--bad)">УДАЛИТЬ</b></span><input id="dc" autocomplete="off"></label>
  <div class="aerr" id="derr"></div>
  <div class="row"><button class="btn danger" id="dgo">Удалить навсегда</button><button class="ghost" id="dcancel">Отмена</button></div>`);
  m.onclick=async e=>{const y=e.target.closest("[data-eye]");if(y){const i=m.querySelector("#"+y.dataset.eye);i.type=i.type==="password"?"text":"password"}
   if(e.target.id==="dcancel")closeModal();
   if(e.target.id==="dgo"){e.target.classList.add("loading");
    try{const r=await api("auth/delete",{password:m.querySelector("#dp").value,confirm:m.querySelector("#dc").value});
     T=PAGE_T;ME=null;cases=[];cur=null;st=null;closeModal();render&&render();renderCases();
     toast(r.left&&r.left.length?"Аккаунт удалён. Не удалось стереть: "+r.left.join(", "):"Аккаунт и все данные удалены","ok");showAuth()}
    catch(x){m.querySelector("#derr").textContent=x.message}finally{e.target.classList.remove("loading")}}}}}

/* =================== 2.3: XSS-ЛАБОРАТОРИЯ =================== */
const LVC={1:"#7bd88f",2:"#b5b5b5",3:"#d9d9d9",4:"#e6c15a",5:"#ff6b6b"};
let LAB=null,labLvl=0,labCur=null,labNav="";
const dots=l=>`<span class="dots" style="--dc:${LVC[l]}">${[1,2,3,4,5].map(i=>`<i class="${i<=l?"on":""}"></i>`).join("")}</span>`;
async function labsOpen(){if(GUEST){$("#p-labs").innerHTML='<div class="empty"><b>XSS-лаборатория — только на компьютере</b>Лабы работают на отдельном защищённом сервере, доступном лишь с этого компьютера.</div>';return}try{LAB=await api("labs")}catch(x){$("#p-labs").innerHTML=`<div class="empty"><b>Лаборатория недоступна</b>${esc(x.message)}</div>`;return}
 labCur?labOpen(labCur.id):labsGrid()}
function labsGrid(){labCur=null;const L=LAB.labs,sol=LAB.progress.solved,n=Object.keys(sol).length,pc=Math.round(n/L.length*100);
 $("#p-labs").innerHTML=`<div class="lhero"><div class="lring" style="--p:${pc}"><b>${n}/${L.length}</b></div>
  <div><h2>XSS-лаборатория</h2><div class="sub">14 намеренно уязвимых сайтов: от отражённой XSS до обхода CSP, побега из песочницы шаблонов и DOM clobbering.
  Цель в каждой — выполнить <code>alert()</code>, <code>confirm()</code>, <code>prompt()</code> или <code>print()</code> в контексте сайта.
  Лабы работают на отдельном локальном сервере в изолированной песочнице — они не могут навредить Provenio и вашим данным.</div></div></div>
  <div class="lvls"><span class="fc ${!labLvl?"on":""}" data-lv="0">Все уровни</span>${Object.keys(LAB.levels).map(k=>`<span class="fc ${labLvl==k?"on":""}" data-lv="${k}">${dots(+k)} ${esc(LAB.levels[k])}</span>`).join("")}</div>
  <div class="labgrid">${L.filter(l=>!labLvl||l.level==labLvl).map((l,i)=>`<div class="card lab ${sol[l.id]?"done":""}" data-lab="${l.id}" style="--i:${i};--lc:${l.color}">
   <div class="lt"><div class="li">${String(l.id).padStart(2,"0")}</div><div><div class="ln">${l.id}. ${esc(l.title)}</div><div class="lb">${esc(l.brand)} · ${esc(l.ctx)}</div></div></div>
   <div class="ld">${esc(l.story)}</div>
   <div class="lf"><span style="--dc:${LVC[l.level]}" class="row" ><span class="lvname">${esc(l.level_name)}</span>${dots(l.level)}</span>
    ${sol[l.id]?`<span class="ok-badge">✓ решено</span>`:(LAB.progress.revealed.includes(l.id)?`<span class="mu" style="font-size:11px">решение открыто</span>`:"")}</div></div>`).join("")}</div>`;
 $("#p-labs").onclick=e=>{const f=e.target.closest("[data-lv]");if(f){labLvl=+f.dataset.lv;labsGrid();return}
  const c=e.target.closest("[data-lab]");if(c)labOpen(+c.dataset.lab)}}
function labOrigin(){return `http://127.0.0.1:${LAB.port}`}
function labGo(path){const fr=$("#lframe");if(!fr)return;if(!path.startsWith("/"))path="/"+path;labNav=path;$("#laddr").value=path;fr.src=labOrigin()+path}
function labOpen(id){const l=LAB.labs.find(x=>x.id===id);labCur=l;const pr=LAB.progress,solved=pr.solved[id],h=pr.hints[id]||0;
 $("#p-labs").innerHTML=`<div class="row" style="margin-bottom:12px"><button class="ghost" id="lback">← Все лабы</button>
  <span class="lvname" style="--dc:${LVC[l.level]}">${esc(l.level_name)}</span>${dots(l.level)}<span class="mu" style="font-size:12px">${esc(l.ctx)}</span></div>
 <div class="labview"><div class="lbrief">
  <div class="card ${solved?"win":""}" id="lcard"><h3>${l.id}. ${esc(l.title)}</h3><div class="pmsg" style="margin-bottom:8px">${esc(l.brand)}</div>
   <div style="font-size:13px;line-height:1.55">${esc(l.story)}</div>
   <div class="goal" style="margin-top:10px"><b>Цель:</b> выполнить <code>alert()</code> / <code>confirm()</code> / <code>prompt()</code> / <code>print()</code> на этом сайте${l.exploit?" — атакуя жертву со своего exploit-сервера":""}.</div>
   <div id="lstat" class="pmsg" style="margin-top:8px">${solved?"✓ Решено "+esc(solved.ts):"Меняйте адрес и формы во встроенном браузере справа."}</div></div>
  <div class="card"><b style="font-size:13px">Подсказки</b>${l.hints.map((t,i)=>i<h?`<div class="hintt">${esc(t)}</div>`:`<button class="ghost hintb" data-h="${i+1}" ${i>h?"disabled style='opacity:.45'":""}>Подсказка ${i+1}</button>`).join("")}
   <div class="row" style="margin-top:10px;gap:7px"><button class="ghost" id="lsolb">Показать решение</button><button class="ghost" id="lreset" title="Сбросить состояние сайта">Сброс</button></div>
   <div id="lsol"></div></div>
  <div id="lfixc">${solved&&LAB.fixes[id]?`<div class="card lfix"><b>Как исправить</b><div class="lhint" style="margin-top:6px">${esc(LAB.fixes[id])}</div></div>`:""}</div>
 </div>
 <div class="flexcol" style="display:flex;flex-direction:column;gap:12px">
  <div class="card browser"><div class="bbar"><span class="bdots"><i></i><i></i><i></i></span>
   <input id="laddr" spellcheck="false" autocomplete="off"><button class="ghost" id="lgo" title="Перейти">→</button><button class="ghost" id="lreload" title="Обновить">⟳</button></div>
   <iframe id="lframe" class="bframe" sandbox="allow-scripts allow-forms" referrerpolicy="no-referrer"></iframe></div>
  ${l.exploit?`<div class="card xpl"><b>Exploit-сервер</b><div class="pmsg">Ваша страница-ловушка. «Доставить жертве» откроет её в браузере жертвы — справа.</div>
   <textarea id="lx" spellcheck="false" placeholder="<iframe src=&quot;/lab/${l.id}/&quot; onload=&quot;…&quot;></iframe>"></textarea>
   <div class="row"><button class="btn" id="lxgo">Доставить жертве</button><button class="ghost" id="lxsite">Открыть сайт</button></div></div>`:""}
 </div></div>`;
 labGo(`/lab/${id}/`);
 const P=$("#p-labs");P.onclick=async e=>{const t=e.target;
  if(t.id==="lback"){labsGrid();return}
  if(t.dataset.h){await api("labs_hint",{id,n:+t.dataset.h});LAB.progress.hints[id]=+t.dataset.h;labOpen(id);labGo(labNav);return}
  if(t.id==="lsolb"){if(!confirm("Показать готовое решение? Лаба будет отмечена как «решение открыто».")) return;
   const r=await api("labs_reveal",{id});if(!LAB.progress.revealed.includes(id))LAB.progress.revealed.push(id);
   $("#lsol").innerHTML=`<div class="hintt lsol">${esc(r.solution)}</div><div class="lhint" style="margin-top:8px"><b>Как исправить:</b> ${esc(r.fix)}</div>`;return}
  if(t.id==="lreset"){await api("labs_reset",{id});labGo(`/lab/${id}/`);toast("Состояние сайта сброшено","ok");return}
  if(t.id==="lgo")labGo($("#laddr").value.trim()||`/lab/${id}/`);
  if(t.id==="lreload")labGo(labNav);
  if(t.id==="lxsite")labGo(`/lab/${id}/`);
  if(t.id==="lxgo"){try{await api("labs_exploit",{id,html:$("#lx").value});labGo(`/exploit/${id}`);toast("Ловушка доставлена жертве","ok")}catch(x){toast(x.message,"bad")}}};
 $("#laddr").onkeydown=e=>{if(e.key==="Enter")labGo(e.target.value.trim())}}
async function labWin(m){if(!LAB||!labCur||m.provenioLab!==labCur.id||m.k!==LAB.secret)return;
 const id=labCur.id;if(LAB.progress.solved[id]){toast(`✓ ${m.fn}(${m.arg}) — уже решено`,"ok");return}
 try{const r=await api("labs_solved",{id,k:m.k,fn:m.fn});LAB.progress.solved[id]={ts:"только что",fn:m.fn};LAB.fixes[id]=r.fix;
  const c=$("#lcard");if(c){c.classList.add("win");$("#lstat").innerHTML=`<b style="color:var(--ok)">Решено.</b> Ваш payload вызвал <code>${esc(m.fn)}(${esc(m.arg)})</code> на сайте ${esc(labCur.brand)}.`}
  $("#lfixc").innerHTML=`<div class="card lfix"><b>Как исправить</b><div class="lhint" style="margin-top:6px">${esc(r.fix)}</div></div>`;
  toast(`Лаба «${labCur.title}» решена! Всего: ${r.solved}/${LAB.labs.length}`,"ok")}catch(x){toast(x.message,"bad")}}
window.addEventListener("message",e=>{const m=e.data;if(!m||typeof m!=="object"||!m.provenioLab)return;
 const fr=$("#lframe");if(!fr||e.origin!=="null"&&e.origin!==labOrigin())return;
 if(m.nav&&e.source===fr.contentWindow){labNav=m.nav;$("#laddr").value=m.nav;return}
 if(m.fn)labWin(m)});

/* =================== 2.4: МАГИЯ =================== */
function outView(o){if(!o)return"";if(o.type==="text")return `<div class="mout">${esc(o.text)}</div>`;
 if(o.type==="file")return kv("Файл",o.file_type+" · "+o.size+" байт")+`<div class="mout">${esc(o.hex)}</div>`+
  (o.b64?`<a class="ghost" style="margin-top:6px" download="decoded.${(o.file_type||"bin").split("/")[0].toLowerCase()}" href="data:application/octet-stream;base64,${o.b64}">Сохранить файл</a>`:"");
 return kv("Двоичные данные",o.size+" байт")+`<div class="mout">${esc(o.hex)}</div>`}
function magicView(d){const ch=d.steps.length?`<div class="chain">${d.steps.map((s,i)=>`${i?"<i>→</i>":""}<span title="${esc(s.preview)}">${esc(s.op)}</span>`).join("")}</div>`:`<div class="pmsg">Похоже, это уже обычный текст — декодировать нечего.</div>`;
 return (d.mode==="magic"?`<div class="row" style="gap:8px"><b>Найденная цепочка</b><span class="pmsg">уверенность ${Math.round(d.score*100)}%</span></div>`:`<b>Рецепт</b>`)+ch+
  (d.recipe&&d.mode==="magic"?`<div class="pmsg">Рецепт для повтора: <code>recipe: ${esc(d.recipe)}</code></div>`:"")+outView(d.output)+
  (d.steps.length>1?sec("Шаги",d.steps.map((s,i)=>`<div class="kv"><b>${i+1}. ${esc(s.op)}</b><span class="pmsg" style="font-family:Consolas,monospace">${esc(s.preview)}</span></div>`).join("")):"")+
  ((d.alternatives||[]).length?sec("Другие варианты",d.alternatives.map(a=>`<div class="kv"><b>${esc(a.chain.join(" → "))}</b><span>${esc(a.preview)}</span></div>`).join("")):"")}

/* =================== 2.4: КРИМИНАЛИСТИКА ФОТО =================== */
const LASTFILE={};
function forensicsView(d){const j=d.jpeg||{},fid="fx"+Math.random().toString(36).slice(2,8);
 const flags=(d.flags||[]).map(f=>`<div class="flag ${f.level==="warn"?"warn":""}">${f.level==="warn"?"":"ℹ"} ${esc(f.text)}</div>`).join("")||`<div class="flag ok">Явных следов обработки в метаданных нет. Смотрите ELA ниже.</div>`;
 setTimeout(()=>forensicsCanvas(fid,d),30);
 return kv("Файл",`${d.name} · ${d.type} · ${(d.size/1024).toFixed(0)} KB`)+(j.quality?kv("Качество JPEG",`≈${j.quality}${j.standard_tables?" (стандартные таблицы)":" (нестандартные таблицы)"}${j.progressive?" · progressive":""}`):"")+
  (j.size?kv("Размер",j.size.join("×")+" px"):"")+(d.xmp&&d.xmp.creator_tool?kv("Создано в",d.xmp.creator_tool):"")+(d.xmp&&d.xmp.history.length?kv("История правок",d.xmp.history.join(", ")):"")+
  sec("Признаки",flags)+
  `<div class="fx" id="${fid}"><div class="pmsg">Готовлю ELA и битовые плоскости…</div></div>
  <div class="row" style="margin-top:8px;gap:10px"><label class="pmsg" style="display:flex;gap:8px;align-items:center">Усиление ELA <input type="range" min="5" max="60" value="20" data-ela="${fid}" style="width:160px;padding:0"></label>
   <label class="pmsg" style="display:flex;gap:8px;align-items:center">Бит <select data-bit="${fid}" style="width:auto;padding:4px 8px"><option>0</option><option>1</option><option>2</option></select></label></div>
  <div class="pmsg" style="margin-top:6px">ELA: области с иной историей сжатия светятся ярче — у вклеек и подретушированных мест «другая яркость шума». Однородный шум по всему кадру — норма.
  Битовая плоскость: у обычного фото младший бит похож на шум; чёткие узоры и полосы — признак скрытых данных (LSB-стеганография).</div>`}
async function fxImage(d){let src;if(d.image_b64)src=`data:${d.mime||"image/jpeg"};base64,${d.image_b64}`;
 else if(LASTFILE.img_forensics)src=URL.createObjectURL(LASTFILE.img_forensics);else return null;
 const im=new Image();im.src=src;await im.decode();return im}
function fxCanvas(w,h){const c=document.createElement("canvas");c.width=w;c.height=h;return c}
async function forensicsCanvas(fid,d){const box=document.getElementById(fid);if(!box)return;let im;
 try{im=await fxImage(d)}catch(x){im=null}if(!im){box.innerHTML='<div class="pmsg">Изображение недоступно для анализа в окне (формат не поддерживается браузером).</div>';return}
 const sc=Math.min(1,1400/Math.max(im.naturalWidth,im.naturalHeight)),W=Math.round(im.naturalWidth*sc),H=Math.round(im.naturalHeight*sc);
 const a=fxCanvas(W,H),ax=a.getContext("2d",{willReadFrequently:true});ax.drawImage(im,0,0,W,H);const A=ax.getImageData(0,0,W,H).data;
 const blob=await new Promise(r=>a.toBlob(r,"image/jpeg",.9));const im2=new Image();im2.src=URL.createObjectURL(blob);await im2.decode();
 const b=fxCanvas(W,H),bx=b.getContext("2d",{willReadFrequently:true});bx.drawImage(im2,0,0);const B=bx.getImageData(0,0,W,H).data;
 const ela=fxCanvas(W,H),ex=ela.getContext("2d"),bit=fxCanvas(W,H),btx=bit.getContext("2d");
 function drawEla(k){const o=ex.createImageData(W,H);for(let i=0;i<A.length;i+=4){o.data[i]=Math.min(255,Math.abs(A[i]-B[i])*k);o.data[i+1]=Math.min(255,Math.abs(A[i+1]-B[i+1])*k);
  o.data[i+2]=Math.min(255,Math.abs(A[i+2]-B[i+2])*k);o.data[i+3]=255}ex.putImageData(o,0,0)}
 // для LSB берём исходный размер без масштабирования (масштаб портит младшие биты)
 const fw=Math.min(im.naturalWidth,1400),fh=Math.min(im.naturalHeight,1400),f=fxCanvas(fw,fh),fxx=f.getContext("2d",{willReadFrequently:true});fxx.drawImage(im,0,0);
 const F=fxx.getImageData(0,0,fw,fh).data;bit.width=fw;bit.height=fh;
 function drawBit(n){const o=btx.createImageData(fw,fh);for(let i=0;i<F.length;i+=4){o.data[i]=(F[i]>>n&1)*255;o.data[i+1]=(F[i+1]>>n&1)*255;o.data[i+2]=(F[i+2]>>n&1)*255;o.data[i+3]=255}btx.putImageData(o,0,0)}
 drawEla(20);drawBit(0);
 // LSB-извлечение: биты RGB подряд → байты; ищем текст или сигнатуру файла
 let bytes=[],cur=0,nb=0;for(let i=0;i<F.length&&bytes.length<4096;i++){if(i%4===3)continue;cur=cur<<1|F[i]&1;if(++nb===8){bytes.push(cur);cur=0;nb=0}}
 const pr=bytes.slice(0,400).filter(x=>x>=32&&x<127||x===10).length/400,txt=String.fromCharCode(...bytes.slice(0,240)).replace(/[^\x20-\x7e\n]/g,"·");
 const sig=bytes.slice(0,4).map(x=>x.toString(16).padStart(2,"0")).join(" ");
 const lsbNote=pr>.85?`<div class="flag warn">Младшие биты складываются в читаемый текст — вероятно, скрытое сообщение: <code>${esc(txt.slice(0,160))}</code></div>`:
  ["89 50 4e 47","ff d8 ff e0","ff d8 ff e1","50 4b 03 04","25 50 44 46"].includes(sig)?`<div class="flag warn">В младших битах сигнатура файла (${sig}) — спрятан файл.</div>`:`<div class="pmsg">LSB-поток (RGB, бит 0) на текст и файлы не похож.</div>`;
 let thumb="";if(d.thumbnail){thumb=`<figure><img id="${fid}t" src="data:image/jpeg;base64,${d.thumbnail.b64}"><figcaption>Миниатюра из EXIF <span id="${fid}tm"></span></figcaption></figure>`}
 box.innerHTML=`<figure><img src="${a.toDataURL("image/jpeg",.85)}"><figcaption>Оригинал</figcaption></figure><figure id="${fid}e"></figure><figure id="${fid}b"></figure>${thumb}<div style="grid-column:1/-1">${lsbNote}</div>`;
 const fe=document.getElementById(fid+"e");fe.append(ela);fe.insertAdjacentHTML("beforeend","<figcaption>ELA — анализ уровня ошибок</figcaption>");
 const fb=document.getElementById(fid+"b");fb.append(bit);fb.insertAdjacentHTML("beforeend","<figcaption>Битовая плоскость (стеганография)</figcaption>");
 if(d.thumbnail){const ti=document.getElementById(fid+"t");await ti.decode().catch(()=>{});const tw=32,th=32,c1=fxCanvas(tw,th),c2=fxCanvas(tw,th),x1=c1.getContext("2d"),x2=c2.getContext("2d");
  x1.drawImage(a,0,0,tw,th);x2.drawImage(ti,0,0,tw,th);const p1=x1.getImageData(0,0,tw,th).data,p2=x2.getImageData(0,0,tw,th).data;let df=0;for(let i=0;i<p1.length;i+=4)df+=Math.abs(p1[i]-p2[i])+Math.abs(p1[i+1]-p2[i+1])+Math.abs(p1[i+2]-p2[i+2]);
  df=df/(tw*th*3);document.getElementById(fid+"tm").innerHTML=df>28?`<b style="color:var(--warn)">— НЕ совпадает с фото (разница ${df.toFixed(0)}): снимок обрезали или изменили после съёмки</b>`:`— совпадает с фото (разница ${df.toFixed(0)})`}
 document.querySelector(`[data-ela="${fid}"]`).oninput=e=>drawEla(+e.target.value);
 document.querySelector(`[data-bit="${fid}"]`).onchange=e=>drawBit(+e.target.value)}

/* =================== 2.4: EMAIL =================== */
const MAILROUTE={};
function mailView(d){const col={bad:"var(--bad)",warn:"var(--warn)",ok:"var(--ok)",info:"var(--mu)"};
 const v=d.verdict==="подозрительное"?"bad":d.verdict==="есть вопросы"?"warn":"ok",rid="m"+Math.random().toString(36).slice(2,8);MAILROUTE[rid]=d.hops;
 return `<div class="flag ${v}" style="font-size:14px"><b>Вердикт: ${esc(d.verdict)}</b></div>`+kv("Тема",d.subject)+kv("От",d.from)+kv("Кому",d.to)+kv("Reply-To",d.reply_to)+kv("Return-Path",d.return_path)+kv("Дата",d.date)+kv("Почтовый клиент",d.x_mailer)+
  `<div class="row" style="gap:6px;margin:8px 0">${["spf","dkim","dmarc"].map(k=>{const r=(d.auth[k]||"нет").toLowerCase();return `<span class="pill ${r==="pass"?"ok":r==="нет"?"":"bad"}">${k.toUpperCase()}: ${esc(r)}</span>`}).join("")}</div>`+
  sec("Признаки",(d.flags||[]).map(f=>`<div class="flag ${f.level==="bad"?"bad":f.level==="warn"?"warn":f.level==="ok"?"ok":""}" style="color:${col[f.level]}">${esc(f.text)}</div>`).join("")||"—")+
  sec(`Путь письма — ${d.hops.length} хопов${d.transit_sec!=null?`, ${d.transit_sec} с в пути`:""}`,tbl(["#","Откуда","Куда","IP","Где","Задержка","TLS"],d.hops.map((h,i)=>[i+1,esc(h.from||"—"),esc(h.by||"—"),esc(h.ips.join(", ")),
   h.geo?esc([h.geo.city,h.geo.country].filter(Boolean).join(", "))+`<br><small class="mu">${esc(h.geo.isp||"")}</small>`:"—",h.delay!=null?h.delay+" с":"",h.tls?"TLS":""])))+
  (d.hops.some(h=>h.geo)?`<button class="ghost" style="margin-top:8px" onclick="mailOnGlobe('${rid}')">Показать путь на глобусе</button>`:"")+(d.origin_ip?kv("Исходный IP отправителя",d.origin_ip):"")}
function mailOnGlobe(rid){const pts=(MAILROUTE[rid]||[]).filter(h=>h.geo&&h.geo.lat!=null).map((h,i)=>({lon:h.geo.lon,lat:h.geo.lat,label:`${i+1}. ${h.geo.city||h.geo.country||h.geo.ip}`}));
 if(!pts.length)return toast("Нет координат серверов","bad");GV.route=pts;globeGo(pts[0].lon,pts[0].lat,pts[0].label)}

/* =================== 2.4: ВЫМОГАТЕЛИ =================== */
function ransomView(d){return `<div class="flag ${d.count?"bad":"ok"}" style="font-size:13.5px">${d.count?`Найдено упоминаний на сайтах утечек: <b>${d.count}</b>`:"✓ По этому запросу жертв на сайтах утечек не найдено"}</div>`+
 (d.groups.length?`<div class="row" style="gap:6px;margin:6px 0">${d.groups.map(([g,n])=>`<span class="tag">${esc(g)} ×${n}</span>`).join("")}</div>`:"")+
 (d.victims.length?tbl(["Жертва","Группа","Страна","Атака / обнаружено","Описание"],d.victims.map(v=>[`<b>${esc(v.victim)}</b>${v.domain?`<br><small class="mu">${esc(v.domain)}</small>`:""}`,esc(v.group),esc(v.country),
  `${esc(v.attackdate)}<br><small class="mu">${esc(v.discovered)}</small>`,`<small>${esc(v.description)}</small>`])):"")+
 `<div class="row" style="margin-top:8px;gap:8px"><button class="ghost" data-rw="${esc(d.query)}" onclick="ransomWatch(this.dataset.rw)">Следить за «${esc(d.query)}»</button><span class="pmsg">${esc(d.source)}. ${esc(d.note)}</span></div>`}
async function ransomWatch(kw){try{const c=await api("ransom_watch");const k=[...new Set([...(c.keywords||[]),kw])];await api("ransom_watch",{keywords:k});
 toast(`Наблюдение включено: ${k.join(", ")}. Проверка раз в 6 часов, новое — в уведомлениях`,"ok")}catch(x){toast(x.message,"bad")}}

/* =================== 2.4: ХРОНОЛОКАЦИЯ ПО ТЕНЯМ =================== */
function solar(t){const n=t/864e5+2440587.5-2451545,L=(280.46+.9856474*n)%360,g=((357.528+.9856003*n)%360)*RAD,
 lam=(L+1.915*Math.sin(g)+.02*Math.sin(2*g))*RAD,eps=(23.439-4e-7*n)*RAD,ra=Math.atan2(Math.cos(eps)*Math.sin(lam),Math.cos(lam)),
 dec=Math.asin(Math.sin(eps)*Math.sin(lam)),gmst=(280.46061837+360.98564736629*n)%360;let lon=(ra/RAD-gmst)%360;lon=(lon+540)%360-180;return{lat:dec/RAD,lon}}
function sunElAz(lat,lon,t){const s=solar(t),p=lat*RAD,d=s.lat*RAD,H=(lon-s.lon)*RAD;
 const el=Math.asin(Math.sin(p)*Math.sin(d)+Math.cos(p)*Math.cos(d)*Math.cos(H))/RAD;
 const az=(Math.atan2(-Math.sin(H)*Math.cos(d),Math.cos(p)*Math.sin(d)-Math.sin(p)*Math.cos(d)*Math.cos(H))/RAD+360)%360;return{el,az}}
function gDest(lat,lon,brg,dist){const p1=lat*RAD,l1=lon*RAD,th=brg*RAD,de=dist*RAD,p2=Math.asin(Math.sin(p1)*Math.cos(de)+Math.cos(p1)*Math.sin(de)*Math.cos(th)),
 l2=l1+Math.atan2(Math.sin(th)*Math.sin(de)*Math.cos(p1),Math.cos(de)-Math.sin(p1)*Math.sin(p2));return[((l2/RAD+540)%360)-180,p2/RAD]}
const angDiff=(a,b)=>Math.abs(((a-b)%360+540)%360-180);
function chronoPanel(){const el=$("#ginfo");el.classList.add("show");GV.sel=null;const now=new Date().toISOString().slice(0,16);
 el.innerHTML=`<h4>Хронолокация по тени<button class="x" aria-label="Закрыть"></button></h4><div class="chrono">
  <div class="pmsg">Измерьте на фото высоту любого вертикального объекта и длину его тени (в одних единицах: пикселях, метрах, шагах).</div>
  <div class="row" style="gap:8px;flex-wrap:nowrap"><label>Высота<input id="ch-h" type="number" step="any" value="1"></label><label>Тень<input id="ch-l" type="number" step="any" value="1.2"></label></div>
  <label>Дата и время снимка (UTC)<input id="ch-t" type="datetime-local" value="${now}"></label>
  <label>Направление тени, ° (необязательно; 0 — север, 90 — восток)<input id="ch-az" type="number" step="any" placeholder="например 315"></label>
  <div class="row" style="gap:6px;margin-top:6px"><button class="btn" id="ch-where" style="padding:8px 13px">Где?</button><button class="ghost" id="ch-when">Когда? (для метки на глобусе)</button><button class="ghost x2" id="ch-clear" aria-label="Очистить" title="Очистить"></button></div>
  <div class="pmsg" id="ch-res" style="margin-top:8px"></div></div>`;
 const g=id=>+el.querySelector(id).value,ts=()=>Date.parse(el.querySelector("#ch-t").value+":00Z");
 el.querySelector("#ch-where").onclick=()=>{const h=g("#ch-h"),L=g("#ch-l"),t=ts();if(!(h>0&&L>0)||isNaN(t))return toast("Заполните высоту, тень и время","bad");
  const e=Math.atan(h/L)/RAD,s=solar(t),ring=[];for(let b=0;b<=360;b+=1)ring.push(gDest(s.lat,s.lon,b,90-e));
  const azs=el.querySelector("#ch-az").value.trim(),hits=[];if(azs!==""){const sa=(+azs+180)%360;for(const[lo,la]of ring){if(angDiff(sunElAz(la,lo,t).az,sa)<4)hits.push([lo,la])}}
  GV.chrono={ring,hits,sun:s};const c=hits.length?hits[Math.floor(hits.length/2)]:[s.lon,s.lat];GV.fly={lon:c[0],lat:c[1]};GV.auto=false;$("#gauto").checked=false;
  el.querySelector("#ch-res").innerHTML=`Высота солнца <b>${e.toFixed(1)}°</b>. Снимок сделан где-то на <b style="color:#fde68a">жёлтой окружности</b> (все точки, где солнце в это время стоит на ${e.toFixed(1)}°).`+
   (azs!==""?(hits.length?` По направлению тени остаётся <b style="color:#f43f5e">красный участок</b> — ${hits.length>1?"примерно "+Math.round(hits.length*111.2*Math.sin((90-e)*RAD))+" км":"точка"}: от ${hits[0][1].toFixed(1)}°, ${hits[0][0].toFixed(1)}° до ${hits[hits.length-1][1].toFixed(1)}°, ${hits[hits.length-1][0].toFixed(1)}°.`:" С таким направлением тени точек нет — проверьте время (UTC!) и угол."):" Укажите направление тени, чтобы сузить до участка.")+
   `<br><span class="mu">Точность ±1–2°: рельеф, наклон поверхности и рефракция у горизонта.</span>`};
 el.querySelector("#ch-when").onclick=()=>{const m=GV.mark||{lon:GV.lon,lat:GV.lat,label:"центр глобуса"},h=g("#ch-h"),L=g("#ch-l"),t=ts();if(!(h>0&&L>0)||isNaN(t))return toast("Заполните высоту, тень и дату","bad");
  const e=Math.atan(h/L)/RAD,day=Date.UTC(new Date(t).getUTCFullYear(),new Date(t).getUTCMonth(),new Date(t).getUTCDate()),azs=el.querySelector("#ch-az").value.trim(),out=[];let prev=-9;
  for(let k=0;k<1440;k++){const tt=day+k*6e4,p=sunElAz(m.lat,m.lon,tt);if(Math.abs(p.el-e)<.35&&(azs===""||angDiff(p.az,(+azs+180)%360)<6)){if(k-prev>5)out.push({tt,az:p.az});prev=k}}
  const loc=x=>new Date(x+m.lon/15*36e5).toISOString().slice(11,16);
  el.querySelector("#ch-res").innerHTML=`Для «${esc(m.label||"точки")}» (${m.lat.toFixed(2)}°, ${m.lon.toFixed(2)}°) в этот день солнце на ${e.toFixed(1)}° `+
   (out.length?`было в: ${out.map(o=>`<b>${new Date(o.tt).toISOString().slice(11,16)} UTC</b> (≈${loc(o.tt)} по солнцу, тень на ${((o.az+180)%360).toFixed(0)}°)`).join("; ")}.`:"не стояло ни разу — проверьте дату или место.")};
 el.querySelector("#ch-clear").onclick=()=>{GV.chrono=null;el.querySelector("#ch-res").textContent=""}}
function drawOverlays(now){
 if(GV.chrono){gx.save();gx.setLineDash([6,5]);gx.strokeStyle="rgba(253,230,138,.85)";gx.lineWidth=1.6;gx.beginPath();gPath(GV.chrono.ring,false);gx.stroke();gx.setLineDash([]);
  if(GV.chrono.hits.length){gx.strokeStyle="#f43f5e";gx.lineWidth=4;gx.shadowColor="#f43f5e";gx.shadowBlur=12;gx.beginPath();gPath(GV.chrono.hits,false);gx.stroke();gx.shadowBlur=0}
  const sp=proj(GV.chrono.sun.lon,GV.chrono.sun.lat);if(sp.z>0){gx.fillStyle="#e6c15a";gx.beginPath();gx.arc(sp.x,sp.y,6,0,7);gx.fill()}gx.restore()}
 if(GV.route&&GV.route.length){gx.save();gx.strokeStyle="#22d3ee";gx.lineWidth=2;gx.shadowColor="#22d3ee";gx.shadowBlur=10;
  for(let i=1;i<GV.route.length;i++){const a=GV.route[i-1],b=GV.route[i],seg=[];for(let k=0;k<=40;k++){const f=k/40;seg.push(gInterp(a,b,f))}gx.beginPath();gPath(seg,false);gx.stroke()}
  gx.shadowBlur=0;GV.route.forEach(r=>{const p=proj(r.lon,r.lat);if(p.z<=0)return;gx.fillStyle="#22d3ee";gx.beginPath();gx.arc(p.x,p.y,4,0,7);gx.fill();gx.fillStyle="#cffafe";gx.font="11px Segoe UI";gx.textAlign="left";gx.fillText(r.label,p.x+7,p.y-6)});gx.restore()}}
function gInterp(a,b,f){const p1=a.lat*RAD,l1=a.lon*RAD,p2=b.lat*RAD,l2=b.lon*RAD,d=2*Math.asin(Math.sqrt(Math.sin((p2-p1)/2)**2+Math.cos(p1)*Math.cos(p2)*Math.sin((l2-l1)/2)**2));
 if(d<1e-9)return[a.lon,a.lat];const A=Math.sin((1-f)*d)/Math.sin(d),B=Math.sin(f*d)/Math.sin(d),x=A*Math.cos(p1)*Math.cos(l1)+B*Math.cos(p2)*Math.cos(l2),
 y=A*Math.cos(p1)*Math.sin(l1)+B*Math.cos(p2)*Math.sin(l2),z=A*Math.sin(p1)+B*Math.sin(p2);return[Math.atan2(y,x)/RAD,Math.atan2(z,Math.hypot(x,y))/RAD]}

/* =================== 2.4: CT-ПОТОК =================== */
let CTT=null;
async function ctOpen(){let s;try{s=await api("ct")}catch(x){$("#p-ct").innerHTML=`<div class="empty"><b>Недоступно</b>${esc(x.message)}</div>`;return}
 if(!$("#ctkw")){$("#p-ct").innerHTML=`<div class="lhero"><div><h2>Поток сертификатов</h2>
  <div class="sub">Каждый TLS-сертификат публикуется в журналах Certificate Transparency. Provenio читает свежие записи логов Let's Encrypt (через них выпускается
  большинство фишинговых сертификатов) и сразу сообщает, если появился домен, похожий на ваш бренд: <code>paypa1-login.com</code>, <code>secure-sberbanc.ru</code>…</div></div></div>
  <div class="cthead"><div class="card" style="display:flex;flex-direction:column;gap:9px">
   <div class="row"><span class="live off" id="ctlive"><i></i>ВЫКЛЮЧЕН</span><span class="grow"></span><button class="btn" id="ctgo">Запустить</button></div>
   <label class="f">Ключевые слова бренда (по одному в строке)<textarea id="ctkw" rows="4" placeholder="paypal&#10;sberbank&#10;mycompany"></textarea></label>
   <label class="f">Свои домены — не считать угрозой<textarea id="ctal" rows="2" placeholder="paypal.com&#10;paypal.me"></textarea></label>
   <label class="cons"><input type="checkbox" id="ctbg"> <span>Работать в фоне, пока открыт Provenio</span></label>
   <button class="ghost" id="ctsave">Сохранить</button>
   <div class="pmsg">Ищем вхождение слова и «опечатки» (1 символ, 0→o, 1→l…). Трафик — примерно <b id="ctmb">90</b> МБ в час, пока поток включён.
   Охват: логи Let's Encrypt, не все центры сертификации.</div></div>
   <div style="display:flex;flex-direction:column;gap:12px"><div class="ctstats"><div class="card"><span class="pmsg">сертификатов/с</span><b id="ct-rate">—</b></div>
    <div class="card"><span class="pmsg">прочитано</span><b id="ct-n">0</b></div><div class="card"><span class="pmsg">совпадений</span><b id="ct-m">0</b></div><div class="card"><span class="pmsg">трафик</span><b id="ct-mb">0</b></div></div>
    <div class="card"><div class="row"><b style="font-size:13px">Живая лента</b><span class="pmsg grow" id="ct-err"></span></div><div class="ctfeed" id="ctfeed"></div></div></div></div>
  <div class="card" style="margin-top:14px"><b style="font-size:13px">Совпадения</b><div id="ctmatch"><div class="pmsg">Пока пусто.</div></div></div>`;
  $("#ctkw").value=(s.cfg.keywords||[]).join("\n");$("#ctal").value=(s.cfg.allow||[]).join("\n");$("#ctbg").checked=!!s.cfg.background;$("#ctmb").textContent=s.est_mb_per_hour;
  const cfg=()=>({keywords:$("#ctkw").value.split(/\n|,/),allow:$("#ctal").value.split(/\n|,/),background:$("#ctbg").checked});
  $("#ctsave").onclick=async()=>{await api("ct",{action:"config",...cfg()});toast("Сохранено","ok")};
  ctBind();$("#ctgo").onclick=async()=>{const r=await api("ct");await api("ct",{action:"config",...cfg()});await api("ct",{action:r.running?"stop":"start"});ctPoll()}}
 ctDraw(s);clearInterval(CTT);CTT=setInterval(()=>{if(tab!=="ct")return clearInterval(CTT);ctPoll()},2000)}
async function ctPoll(){try{ctDraw(await api("ct"))}catch(x){}}
function ctDraw(s){const l=$("#ctlive");if(!l)return;l.className="live"+(s.running?"":" off");l.innerHTML=`<i></i>${s.running?"В ЭФИРЕ":"ВЫКЛЮЧЕН"}`;$("#ctgo").textContent=s.running?"Остановить":"Запустить";
 const st=s.stats;$("#ct-rate").textContent=s.running?st.rate:"—";$("#ct-n").textContent=st.certs.toLocaleString("ru");$("#ct-m").textContent=s.matches.length;
 $("#ct-mb").textContent=(st.bytes/1e6).toFixed(1)+" МБ";$("#ct-err").textContent=st.last_error?""+st.last_error:(st.skipped?`пропущено при догоне: ${st.skipped}`:"");
 $("#ctfeed").innerHTML=s.feed.slice().reverse().map(f=>`<div>${new Date(f.t).toISOString().slice(11,19)} <b>${esc(f.d)}</b>${f.n>1?` +${f.n-1}`:""}</div>`).join("")||'<div>Запустите поток, и здесь побегут свежие сертификаты.</div>';
 $("#ctmatch").innerHTML=s.matches.length?s.matches.map(m=>`<div class="ctm"><b>${esc(m.domains.join(", "))}</b> <span class="mu">· ключ «${esc(m.keyword)}» · ${esc(m.time)} · ${esc(m.log)}</span>
  <div class="row" style="gap:6px;margin-top:5px">${m.domains.slice(0,3).map(d=>`<button class="ghost" style="padding:5px 10px" data-ctd="${esc(d.replace(/^\*\./,""))}">Проверить ${esc(d.replace(/^\*\./,""))}</button>`).join("")}</div></div>`).join(""):'<div class="pmsg">Пока пусто. Добавьте ключевые слова и запустите поток.</div>'}
function ctBind(){const m=$("#ctmatch");if(m)m.onclick=e=>{const b=e.target.closest("[data-ctd]");if(b)ctCheck(b.dataset.ctd)}}
function ctCheck(d){setTab("tools");setTimeout(()=>{const c=document.querySelector('.tool[data-id="phishing"]');if(!c)return;c.querySelector(".tq").value="https://"+d;runTool(c.querySelector(".tf-act"))},200)}

/* =================== 2.5: АТРИБУЦИЯ =================== */
function attribView(d){const cl=d.clusters.map((c,i)=>`<div class="clu"><b class="n">Оператор ${i+1}</b> <span class="pmsg">· ${c.domains.length} домен(а) · сила связи ${Math.round(c.strength*100)}%</span>
  <div>${c.domains.map(x=>`<span class="tag good">${esc(x)}</span>`).join("")}</div><div class="pmsg" style="margin-top:5px">Почему: ${esc(c.why.join(" · "))}</div></div>`).join("")||'<div class="flag">Общих операторов не найдено — домены выглядят независимыми.</div>';
 return `<div class="row" style="gap:8px;margin-bottom:4px"><b>Найдено групп: ${d.clusters.length}</b><span class="pmsg">из ${d.domains.length} доменов</span></div>`+cl+
  (d.alone.length?sec("Без связей",d.alone.map(x=>`<span class="tag">${esc(x)}</span>`).join("")):"")+
  (d.pairs.length?sec("Все связи",tbl(["Пара","Сила","Признаки"],d.pairs.slice(0,40).map(p=>[`${esc(p.a)}<br>${esc(p.b)}`,`<b style="color:${p.score>=.55?"var(--ok)":"var(--mu)"}">${Math.round(p.score*100)}%</b>`,esc(p.reasons.join("; "))]))):"")+
  `<div class="pmsg" style="margin-top:6px">${esc(d.method)}</div>`}

/* =================== 2.5: САМОАУДИТ =================== */
function exposureView(d){const C={critical:"#f43f5e",high:"#fb923c",medium:"#fbbf24",low:"#60a5fa"},L={critical:"критично",high:"высокий",medium:"средний",low:"низкий"},col=d.score>=50?"#f43f5e":d.score>=20?"#fbbf24":"#34d399";
 return `<div class="score"><div class="ring" style="--c:${col};--p:${d.score}"><b>${d.score}</b></div><div><b style="font-size:16px">Открытость: ${esc(d.level)}</b><div class="pmsg">${esc(d.domain)}${d.emails.length?" · "+esc(d.emails.join(", ")):""} · поддоменов ${d.subdomains} · документов проверено ${d.docs_checked}</div></div></div>`+
  (d.findings.length?d.findings.map(f=>`<div class="fnd"><span class="sv" style="color:${C[f.sev]}">${L[f.sev]}</span><div><b>${esc(f.area)}:</b> ${esc(f.text)}<div class="fx2">${esc(f.fix)}</div></div></div>`).join(""):'<div class="flag ok">Явных проблем не найдено.</div>')+
  `<div class="pmsg" style="margin-top:6px">${esc(d.note)}</div>`}

/* =================== 2.5: РИТМ ЖИЗНИ =================== */
const DOW=["Пн","Вт","Ср","Чт","Пт","Сб","Вс"];
function patternView(d){const id="pl"+Math.random().toString(36).slice(2,7);const off=d.utc_offset;
 const draw=(local)=>{const h=d.heat_utc;let mx=1;h.forEach(r=>r.forEach(v=>mx=Math.max(mx,v)));let g=`<i></i>${[...Array(24).keys()].map(x=>`<i>${x}</i>`).join("")}`;
  for(let w=0;w<7;w++){g+=`<i>${DOW[w]}</i>`;for(let x=0;x<24;x++){const src=local?(x-off+24)%24:x;const v=h[w][src],a=v/mx;g+=`<span title="${DOW[w]} ${x}:00 — ${v}" style="background:rgba(242,242,242,${(.05+a*.95).toFixed(2)})"></span>`}}return g};
 setTimeout(()=>{const t=document.getElementById(id+"t");if(t)t.onchange=()=>{document.getElementById(id).innerHTML=draw(t.checked)}},20);
 const tz=`UTC${off>=0?"+":""}${off}`;
 return `<div class="score"><div class="ring" style="--c:#f2f2f2;--p:${d.confidence}"><b>${d.confidence}%</b></div><div><b style="font-size:16px">Вероятный часовой пояс: ${tz}</b>
  <div class="pmsg">${esc(d.tz_examples)} · уверенность ${d.confidence}% (±1–2 ч) · ${d.events} событий · ${esc(d.first)} — ${esc(d.last)}</div></div></div>`+
  kv("Сон (местное время)",`${d.sleep_local[0]}:00 — ${d.sleep_local[1]}:00`)+kv("Пик активности",`${d.peak_local}:00 местного`)+
  kv("Выходные / будни",d.weekend_ratio==null?"—":`${d.weekend_ratio} ${d.weekend_ratio<.6?"— активность в основном в будни (работа?)":d.weekend_ratio>1.3?"— больше в выходные (хобби?)":""}`)+
  (d.url?kv("Источник",d.url):"")+
  `<label class="pmsg" style="display:flex;gap:8px;align-items:center;margin-top:8px"><input type="checkbox" id="${id}t"> показать по местному времени (${tz})</label>
  <div class="heat" id="${id}">${draw(false)}</div>`+
  (d.anomalies.length?sec("Аномальные недели",d.anomalies.map(a=>`<div class="flag warn">${esc(a.week)}: режим сдвинут на ${a.shift_h>0?"+":""}${a.shift_h} ч (${a.events} событий) — поездка, смена режима или другой человек</div>`).join("")):"")+
  `<div class="pmsg">${esc(d.note)}</div>`}

/* =================== 2.5: ЯКОРЯ, СВИДЕТЕЛЬ, ПРОВЕРЯЕМЫЙ ОТЧЁТ =================== */
async function openAnchors(){if(!cur)return toast("Сначала выберите кейс","bad");let L;try{L=await api("anchors?case="+cur.id)}catch(x){return toast(x.message,"bad")}
 const b=modal("Якоря в блокчейне Bitcoin",`<div class="hint" style="margin-bottom:10px">Хэш журнала аудита кейса записывается в календари <b>OpenTimestamps</b>, а они раз в несколько часов
  заносят его в блокчейн Bitcoin. После подтверждения любой человек сможет доказать, что все собранные доказательства существовали в этот момент и с тех пор не менялись —
  не доверяя ни вам, ни нам. Бесплатно и без ключей; в сеть уходит только хэш.</div>
  <div class="row" style="gap:8px;margin-bottom:8px"><button class="btn" id="anew">Закрепить кейс сейчас</button><button class="ghost" id="arep">Проверяемый отчёт HTML</button></div>
  <div id="alist">${L.map(anchorRow).join("")||'<div class="pmsg">Якорей пока нет. Они создаются и автоматически при экспорте пакета доказательств.</div>'}</div>`);
 b.onclick=async e=>{const t=e.target;
  if(t.id==="anew"){t.classList.add("loading");try{const r=await api("anchor",{case:cur.id});toast(`Отправлено в ${r.calendars.length} календаря OpenTimestamps`,"ok");openAnchors()}catch(x){toast(x.message,"bad")}finally{t.classList.remove("loading")}}
  if(t.id==="arep")dl("verify");
  if(t.dataset.ach){t.classList.add("loading");try{const r=await api("anchor_check",{id:+t.dataset.ach});toast(r.status==="confirmed"?`Подтверждено: блок ${r.height}`:"Пока ждёт блок Bitcoin (обычно 1–12 ч)",r.status==="confirmed"?"ok":"");openAnchors()}catch(x){toast(x.message,"bad")}}
  if(t.dataset.aots){const a=document.createElement("a");a.href=`/download/ots?id=${t.dataset.aots}&t=${T}`;a.download="";document.body.append(a);a.click();a.remove()}}}
function anchorRow(a){return `<div class="anc ${a.status}"><span class="st">${a.status==="confirmed"?"✓ В блокчейне":"Ожидает блок"}</span>
 <div class="grow"><b>${a.kind==="evidence"?"Пакет доказательств":"Журнал кейса"}</b> · ${esc(a.created)}${a.height?` · блок <b>${a.height}</b> (${esc(a.block_time)})`:""}<br><code style="font-size:11px">${esc(a.digest)}</code></div>
 <button class="ghost" data-ach="${a.id}">Проверить</button><button class="ghost" data-aots="${a.id}">.ots</button></div>`}

/* =================== 2.5: МАТРИЦА ГИПОТЕЗ (ACH) =================== */
const ACHV=["","CC","C","N","I","II"],ACHN={"":"—",CC:"++ очень согласуется",C:"+ согласуется",N:"нейтрально",I:"− противоречит",II:"−− сильно противоречит"};
const RELW={L:.5,M:1,H:1.5};let ACH=null,ACHT=null;
async function openAch(){if(!cur)return toast("Сначала выберите кейс","bad");const r=await api("ach?case="+cur.id);
 ACH=r.data||{hyps:[{id:1,text:"Гипотеза А"},{id:2,text:"Гипотеза Б"}],ev:[],cells:{}};
 modal("Матрица конкурирующих гипотез",`<div class="hint" style="margin-bottom:8px">Метод аналитиков разведки (ACH): побеждает не та версия, которую больше всего подтверждают,
  а та, которой <b>меньше всего противоречат</b> улики. Отметьте для каждой улики, как она соотносится с каждой гипотезой. Надёжность улики берётся из надёжности источника.</div>
  <div class="row" style="gap:7px;margin-bottom:8px"><button class="ghost" id="ah">Гипотеза</button><button class="ghost" id="ae">Улика</button><button class="ghost" id="as">Улики из источников кейса</button>
  <span class="pmsg grow" id="ast">${r.updated?"сохранено "+esc(r.updated):""}</span></div><div class="ach" id="achbox"></div>
  <div class="pmsg" style="margin-top:8px">Бледные улики ничего не различают (одинаковы для всех версий). Отмеченные слева — на них держится вывод: без любой из них лидер меняется.</div>`);
 document.querySelector(".modal").style.width="min(1280px,96vw)";achDraw();const box=document.querySelector(".modal .mb");
 box.onclick=e=>{const t=e.target;if(t.id==="ah"){ACH.hyps.push({id:Date.now(),text:"Новая гипотеза"});achChanged()}
  if(t.id==="ae"){ACH.ev.push({id:Date.now(),text:"",cred:3,rel:"M"});achChanged()}
  if(t.id==="as"&&st){const have=new Set(ACH.ev.map(e=>e.src));st.sources.filter(s=>!have.has(s.id)).forEach(s=>ACH.ev.push({id:Date.now()+s.id,src:s.id,text:`#${s.id} ${s.title||s.url}`,cred:s.reliability,rel:"M"}));achChanged()}
  if(t.dataset.delh){ACH.hyps=ACH.hyps.filter(h=>h.id!=t.dataset.delh);achChanged()}
  if(t.dataset.dele){ACH.ev=ACH.ev.filter(x=>x.id!=t.dataset.dele);achChanged()}};
 box.onchange=box.oninput=e=>{const t=e.target,d=t.dataset;
  if(d.h)ACH.hyps.find(h=>h.id==d.h).text=t.value;
  if(d.e)ACH.ev.find(x=>x.id==d.e)[d.f]=d.f==="cred"?+t.value:t.value;
  if(d.ce){(ACH.cells[d.ce]=ACH.cells[d.ce]||{})[d.ch]=t.value}
  if(e.type==="change"&&(d.ce||d.f==="cred"||d.f==="rel"))achDraw(true);achSave()}}
function achChanged(){achDraw();achSave()}
function achSave(){clearTimeout(ACHT);ACHT=setTimeout(async()=>{try{const r=await api("ach",{case:cur.id,data:ACH});const s=$("#ast");if(s)s.textContent="сохранено "+r.updated}catch(x){}},600)}
function achScore(ev){const s={};ACH.hyps.forEach(h=>s[h.id]=0);for(const e of ev){const w=(e.cred||3)/5*(RELW[e.rel]||1),c=ACH.cells[e.id]||{};
  for(const h of ACH.hyps){const v=c[h.id];if(v==="I")s[h.id]+=w;if(v==="II")s[h.id]+=2*w}}return s}
function achBest(s){let b=null;for(const h of ACH.hyps)if(b===null||s[h.id]<s[b])b=h.id;return b}
function achDraw(keepFocus){const box=$("#achbox");if(!box)return;const s=achScore(ACH.ev),best=achBest(s);
 const sens=new Set(ACH.ev.filter(e=>achBest(achScore(ACH.ev.filter(x=>x!==e)))!==best&&ACH.hyps.length>1).map(e=>e.id));
 const nd=e=>{const c=ACH.cells[e.id]||{},vals=ACH.hyps.map(h=>c[h.id]||"");return vals.every(v=>v===vals[0])};
 if(keepFocus){box.querySelectorAll("tfoot td[data-s]").forEach(td=>{const id=td.dataset.s;td.textContent=s[id].toFixed(1);td.className=id==best?"best":""});
  box.querySelectorAll("tr[data-row]").forEach(tr=>{const e=ACH.ev.find(x=>x.id==tr.dataset.row);tr.className=(nd(e)?"nd ":"")+(sens.has(e.id)?"sens":"")});
  box.querySelectorAll("select[data-ce]").forEach(x=>x.parentElement.className="c-"+(x.value||"x"));return}
 box.innerHTML=`<table><thead><tr><th>Улика</th><th>Надёжн.</th><th>Важн.</th>${ACH.hyps.map(h=>`<th><div class="row" style="gap:4px;flex-wrap:nowrap"><input data-h="${h.id}" value="${esc(h.text)}"><button class="ghost x2" data-delh="${h.id}" aria-label="Удалить гипотезу" title="Удалить"></button></div></th>`).join("")}<th></th></tr></thead>
 <tbody>${ACH.ev.map(e=>`<tr data-row="${e.id}" class="${nd(e)?"nd ":""}${sens.has(e.id)?"sens":""}"><td class="ev"><input data-e="${e.id}" data-f="text" value="${esc(e.text)}" placeholder="Факт или улика…"></td>
  <td><select data-e="${e.id}" data-f="cred">${[1,2,3,4,5].map(n=>`<option ${n==e.cred?"selected":""}>${n}</option>`).join("")}</select></td>
  <td><select data-e="${e.id}" data-f="rel">${["L","M","H"].map(n=>`<option value="${n}" ${n==e.rel?"selected":""}>${{L:"низкая",M:"средняя",H:"высокая"}[n]}</option>`).join("")}</select></td>
  ${ACH.hyps.map(h=>{const v=(ACH.cells[e.id]||{})[h.id]||"";return `<td class="c-${v||"x"}"><select data-ce="${e.id}" data-ch="${h.id}">${ACHV.map(o=>`<option value="${o}" ${o===v?"selected":""}>${ACHN[o]}</option>`).join("")}</select></td>`}).join("")}
  <td><button class="ghost x2" data-dele="${e.id}" aria-label="Удалить улику" title="Удалить"></button></td></tr>`).join("")||`<tr><td colspan="${ACH.hyps.length+4}" class="pmsg">Добавьте улики — вручную или из источников кейса.</td></tr>`}</tbody>
 <tfoot><tr><td colspan="3">Противоречий (меньше — вероятнее)</td>${ACH.hyps.map(h=>`<td data-s="${h.id}" class="${h.id==best?"best":""}">${s[h.id].toFixed(1)}</td>`).join("")}<td></td></tr></tfoot></table>`}

/* =================== 2.5: ГЕОПАЗЛ =================== */
let GPF=null;
async function geoPuzzlePanel(){if(!GPF)try{GPF=await api("geopuzzle_features")}catch(x){return toast(x.message,"bad")}
 const el=$("#ginfo");el.classList.add("show");GV.sel=null;const opts=GPF.map(f=>`<option value="${f.id}">${esc(f.label)}</option>`).join("");
 el.innerHTML=`<h4>Геопазл<button class="x" aria-label="Закрыть"></button></h4><div class="gp"><div class="pmsg">Опишите, что видно на фото — Provenio найдёт в OpenStreetMap места, где всё это есть рядом.</div>
  <label>Где искать (город, район) — или пусто: текущий вид глобуса<input id="gp-area" placeholder="например: Казань"></label>
  <label>Главная примета<select id="gp-a">${opts}</select></label><input id="gp-ac" placeholder="свой тег: key=value" hidden>
  <label>Название содержит (необязательно)<input id="gp-n" placeholder="например: Никол"></label>
  <div class="pmsg" style="margin-top:6px">…а рядом с ней (в пределах, м):</div><div id="gp-c"></div>
  <button class="ghost" id="gp-add" style="margin:4px 0">примета рядом</button>
  <div class="row" style="gap:6px;margin-top:4px"><button class="btn" id="gp-go" style="padding:8px 14px">Найти места</button><button class="ghost x2" id="gp-clr" aria-label="Очистить" title="Очистить"></button></div>
  <div class="pmsg" id="gp-msg" style="margin-top:6px"></div><div class="gpres" id="gp-res"></div></div>`;
 const addRow=(k="river",d=300)=>{const r=document.createElement("div");r.className="cr";r.innerHTML=`<select>${opts}</select><input type="number" value="${d}" min="10" max="5000"><button class="ghost x2" aria-label="Удалить" title="Удалить"></button>`;
  r.querySelector("select").value=k;r.querySelector("button").onclick=()=>r.remove();$("#gp-c").append(r)};
 addRow("river",300);$("#gp-add").onclick=()=>{if($$("#gp-c .cr").length<4)addRow("fuel",500)};
 $("#gp-a").onchange=e=>{$("#gp-ac").hidden=e.target.value!=="custom"};
 $("#gp-clr").onclick=()=>{GV.puzzle=null;$("#gp-res").innerHTML="";$("#gp-msg").textContent=""};
 $("#gp-go").onclick=async e=>{const b=e.target,area=$("#gp-area").value.trim();let bbox=null;
  if(!area){const span=Math.max(.05,Math.min(1.2,30/GV.zoom));bbox=[GV.lat-span,GV.lon-span*1.6,GV.lat+span,GV.lon+span*1.6]}
  const cons=$$("#gp-c .cr").map(r=>({key:r.querySelector("select").value,dist:+r.querySelector("input").value}));
  b.classList.add("loading");$("#gp-msg").textContent="Ищу в OpenStreetMap…";
  try{const j=await api("geopuzzle",{area,bbox,anchor:$("#gp-a").value,anchor_custom:$("#gp-ac").value,name:$("#gp-n").value,constraints:cons});
   const f=await waitJob(j.id);if(f.state!=="done")throw new Error(f.error||"не удалось");const d=f.result;GV.puzzle=d.items;
   $("#gp-msg").innerHTML=d.count?`Кандидатов: <b>${d.count}</b>${d.count>=150?" (показаны первые 150 — уточните)":""}. ${esc(d.note)}`:"Мест с таким сочетанием нет — ослабьте условия или увеличьте расстояния.";
   $("#gp-res").innerHTML=d.items.map((x,i)=>`<div data-gi="${i}">${esc(x.name||"без названия")} <span class="mu">${x.lat.toFixed(4)}, ${x.lon.toFixed(4)}</span></div>`).join("");
   $("#gp-res").onclick=ev=>{const r=ev.target.closest("[data-gi]");if(!r)return;const x=d.items[+r.dataset.gi];globeGo(x.lon,x.lat,x.name||"кандидат");GV.zoom=Math.max(GV.zoom,40);
    showMenu(ev.clientX,ev.clientY,[["Открыть",null],["OpenStreetMap",()=>window.open(x.osm,"_blank")],["Панорама Google",()=>window.open(x.gmaps,"_blank")],["Спутник Яндекса",()=>window.open(x.yandex,"_blank")]])};
   if(d.items.length){const c=d.items[0];GV.fly={lon:c.lon,lat:c.lat};GV.auto=false;$("#gauto").checked=false;GV.zoom=Math.max(GV.zoom,25)}}
  catch(x){$("#gp-msg").textContent=""+x.message}finally{b.classList.remove("loading")}}}

const GUEST=PLAT==="guest";

/* ---------- замер плавности (локально, в журнал Provenio) ---------- */
let PERFON=false;
function perfWatch(label,ms){if(PERFON||GUEST)return;PERFON=true;const t0=performance.now(),lt=[];let last=t0,worst=0,frames=0,slow=0,obs=null;
 try{obs=new PerformanceObserver(l=>l.getEntries().forEach(e=>lt.push(Math.round(e.duration))));obs.observe({entryTypes:["longtask"]})}catch(x){}
 (function f(t){frames++;const d=t-last;if(d>50)slow++;worst=Math.max(worst,d);last=t;if(t-t0<ms){requestAnimationFrame(f);return}
  obs&&obs.disconnect();PERFON=false;let gl={};try{gl=Object.fromEntries(Object.entries(GV.L).map(([k,v])=>[k,v.on?(v.items||[]).length:"off"]))}catch(x){}
  api("perf",{label,fps:Math.round(frames/(ms/1000)),worst_ms:Math.round(worst),slow_frames:slow,longtasks:lt.slice(0,15),tab,modal:modalOpen(),
   focus:document.hasFocus(),sources:st?st.sources.length:0,entities:st?st.entities.length:0,graph_nodes:G.nodes.length,globe:gl,
   screen:`${innerWidth}x${innerHeight}@${devicePixelRatio}`,ct:!!(window.CTT)}).catch(()=>{})})(t0)}


/* =================== 3.9: ДОКАЗАТЕЛЬСТВА =================== */
async function openIntake(){if(!cur)return toast("Сначала выберите кейс","bad");
 const b=modal("Принять материалы от источника",`<div class="hint">Файлы сохраняются в кейс без изменений, для каждого считается SHA-256, в журнал передачи доказательств пишется запись, а для источника готовится квитанция с отпечатками и QR-кодом. Указывайте псевдоним, а не настоящее имя источника.</div>
  <div class="row" style="margin:10px 0;gap:8px;flex-wrap:wrap"><input id="ina" placeholder="Псевдоним источника" style="flex:1;min-width:180px"><input id="inm" placeholder="Способ: Signal, флешка, почта…" style="flex:1;min-width:180px"></div>
  <input type="file" id="inf" multiple style="margin-bottom:8px"><textarea id="inn" rows="2" style="width:100%" placeholder="Заметка (необязательно): что это за файлы и при каких обстоятельствах получены"></textarea>
  <div class="row" style="margin-top:10px"><button class="btn" id="ingo">Принять в кейс</button></div><div id="ino"></div>`);
 b.querySelector("#ingo").onclick=async e=>{const fs=[...b.querySelector("#inf").files];if(!fs.length)return toast("Выберите файлы","bad");
  const total=fs.reduce((a,f)=>a+f.size,0);if(total>30e6)return toast("За один раз — до 30 МБ","bad");
  e.target.classList.add("loading");
  try{const files=await Promise.all(fs.map(f=>new Promise((ok,no)=>{const r=new FileReader();r.onload=()=>ok({name:f.name,data:r.result});r.onerror=no;r.readAsDataURL(f)})));
   const res=await api("intake",{case:cur.id,alias:b.querySelector("#ina").value,method:b.querySelector("#inm").value,note:b.querySelector("#inn").value,files});
   b.querySelector("#ino").innerHTML=fmtAny(res);toast("Материалы приняты, квитанция готова","ok");refresh()}catch(x){toast(x.message,"bad")}
  e.target.classList.remove("loading")}}

async function openOcrCase(){if(!cur)return toast("Сначала выберите кейс","bad");
 const b=modal("Текст со скриншотов",`<div class="hint">Windows OCR распознаёт текст на всех скриншотах кейса прямо на этом компьютере. Найденные почты, телефоны, ссылки и ники становятся сущностями и связываются с источником. Уже распознанные скриншоты повторно не обрабатываются.</div><div id="oco"><div class="pmsg">Распознаю…</div></div>`);
 try{const r=await api("ocr_case",{case:cur.id});const f=await waitJob(r.id);b.querySelector("#oco").innerHTML=f.state==="done"?fmtAny(f.result):`<div class="flag bad">${esc(f.error||"ошибка")}</div>`;if(f.state==="done")refresh()}
 catch(x){b.querySelector("#oco").innerHTML=`<div class="flag bad">${esc(x.message)}</div>`}}

function entOpts(types){return (st&&st.entities||[]).filter(e=>!types||types.includes(e.type)).map(e=>`<option value="${esc(e.value)}">${esc((TL[e.type]||e.type)+": "+e.value)}</option>`).join("")}
async function openSame(){if(!cur)return toast("Сначала выберите кейс","bad");
 const o=entOpts(["account","email","phone","person","domain"]);if(!o)return toast("В кейсе нет аккаунтов или контактов","bad");
 const b=modal("Один человек?",`<div class="hint">Сравнение двух сущностей кейса: общие контакты в их источниках, почерк текстов, часовой пояс, похожесть ников.</div>
  <div class="row" style="margin:10px 0;gap:8px;flex-wrap:wrap"><select id="sma" style="flex:1;min-width:200px">${o}</select><select id="smb" style="flex:1;min-width:200px">${o}</select><button class="btn" id="smgo">Сравнить</button></div><div id="smo"></div>`);
 const sb=b.querySelector("#smb");if(sb.options.length>1)sb.selectedIndex=1;
 b.querySelector("#smgo").onclick=async e=>{const a=b.querySelector("#sma").value,c=sb.value;if(a===c)return toast("Выберите две разные сущности","bad");
  e.target.classList.add("loading");try{b.querySelector("#smo").innerHTML=fmtAny(await api(`persona?kind=same&case=${cur.id}&a=${encodeURIComponent(a)}&b=${encodeURIComponent(c)}`))}catch(x){toast(x.message,"bad")}e.target.classList.remove("loading")}}
async function openMailPattern(){if(!cur)return toast("Сначала выберите кейс","bad");
 const doms=[...new Set((st.entities||[]).filter(e=>e.type==="email").map(e=>e.value.split("@")[1]))];
 const b=modal("Шаблон почты по кейсу",`<div class="hint">Как строятся адреса на домене по почтам, уже собранным в кейсе, и какой адрес вероятен у человека. Поиск по сайту и ключам PGP — инструмент «Шаблон почты компании».</div>
  <div class="row" style="margin:10px 0;gap:8px;flex-wrap:wrap"><input id="mpd" list="mpdl" placeholder="домен" style="flex:1;min-width:160px"><datalist id="mpdl">${doms.map(d=>`<option value="${esc(d)}">`).join("")}</datalist>
  <input id="mpn" placeholder="Имя Фамилия (необязательно)" style="flex:1;min-width:160px"><button class="btn" id="mpgo">Показать</button></div><div id="mpo"></div>`);
 if(doms.length)b.querySelector("#mpd").value=doms[0];
 b.querySelector("#mpgo").onclick=async()=>{const d=b.querySelector("#mpd").value.trim();if(!d)return toast("Укажите домен","bad");
  try{b.querySelector("#mpo").innerHTML=fmtAny(await api(`persona?kind=mail&case=${cur.id}&domain=${encodeURIComponent(d)}&name=${encodeURIComponent(b.querySelector("#mpn").value.trim())}`))}catch(x){toast(x.message,"bad")}}}

function hostOf(u){try{const h=new URL(u).hostname.toLowerCase();return h.startsWith("www.")?h.slice(4):h}catch(_){return ""}}
const MINDS_T={spots:"Белые пятна",tz:"Сводный часовой пояс",farm:"Детектор фермы",track:"Послужной список сайтов"};
async function openMinds(kind){if(!cur)return toast("Сначала выберите кейс","bad");
 const b=modal(MINDS_T[kind],`<div class="hint">${{spots:"Чего не хватает кейсу: сущности с одним источником, слабые выводы, источники без скриншота, провалы в хронологии, непроверенные ответы ИИ.",
  tz:"Явные смещения времени из результатов (коммиты, письма, EXIF, заголовки) и ритм активности: в какое время по UTC человек обычно активен.",
  farm:"Аккаунты и сайты, похожие на одну сеть: ники по одному шаблону, создание в один короткий период, общие счётчики аналитики на разных сайтах.",
  track:"Как сайты вели себя во всех ваших кейсах: сколько раз использовались, сколько раз их отбрасывали и ловили на противоречиях."}[kind]}</div>
  ${kind==="tz"?`<div class="row" style="margin:8px 0"><input id="mze" placeholder="Только про… (ник, почта — необязательно)"><button class="ghost" id="mzr">Пересчитать</button></div>`:""}<div id="mzo"><div class="pmsg">Считаю…</div></div>`);
 const run=async()=>{try{const e=b.querySelector("#mze");const r=await api(`minds?kind=${kind}&case=${cur.id}`+(e&&e.value.trim()?"&entity="+encodeURIComponent(e.value.trim()):""));
  const rows=kind==="spots"?r["Список"]:kind==="track"?r["Таблица"]:null;
  b.querySelector("#mzo").innerHTML=rows?(rows.length?`<div class="pmsg" style="margin:6px 0">${kind==="spots"?"Пятен: "+r["Пятен"]:"Сайтов: "+r["Сайтов"]}</div><table class="t"><tr>${Object.keys(rows[0]).map(k=>`<th>${esc(k)}</th>`).join("")}</tr>${rows.map(x=>`<tr>${Object.values(x).map(v=>`<td>${esc(String(v))}</td>`).join("")}</tr>`).join("")}</table>${r["Как читать"]?`<div class="hint" style="margin-top:8px">${esc(r["Как читать"])}</div>`:""}`:'<div class="empty" style="padding:20px">Ничего не найдено</div>'):fmtAny(r)}
  catch(x){b.querySelector("#mzo").innerHTML=`<div class="flag bad">${esc(x.message)}</div>`}};
 run();const r=b.querySelector("#mzr");if(r)r.onclick=run}
async function openBlind(){if(!cur)return toast("Сначала выберите кейс","bad");
 const b=modal("Слепая проверка",`<div class="hint">Пригласите коллегу с ролью «Слепая проверка» (Совместная работа). Он увидит источники, сущности и цепочку без ваших выводов и рассуждений и запишет свои. Здесь — сравнение.</div>
  <div class="row" style="margin:8px 0"><button class="ghost" id="blinv">Совместная работа</button></div><div id="blo"><div class="pmsg">Сравниваю…</div></div>`);
 b.querySelector("#blinv").onclick=()=>{closeModal();openCollab()};
 try{b.querySelector("#blo").innerHTML=fmtAny(await api("blind_compare?case="+cur.id))}catch(x){b.querySelector("#blo").innerHTML=`<div class="flag bad">${esc(x.message)}</div>`}}

async function quickTool(name,q,btn){if(!cur)return;btn&&btn.classList.add("loading");
 try{const r=await api("job",{name,q,case:cur.id,autosave:1});const f=await waitJob(r.id);const t=(TOOLS.find(x=>x.id===name)||{}).tn||name;
  modal(t,f.state==="done"?fmtAny(f.result):`<div class="flag bad">${esc(f.error||"ошибка")}</div>`);if(f.state==="done")refresh()}
 catch(x){toast(x.message,"bad")}btn&&btn.classList.remove("loading")}

async function runInspection(url){if(!cur)return toast("Сначала выберите кейс","bad");if(!url)return toast("Вставьте адрес страницы","bad");
 const b=modal("Протокол осмотра",`<div class="hint">Сверка часов, DNS, маршрут до сервера, TLS-цепочка, ответ сервера, снимки с хэшами, окно времени
  (блок Bitcoin и маяк NIST — «не раньше», OpenTimestamps — «не позже») и пронумерованные приложения с QR-цепочкой. Около минуты.</div>
  <div class="pmsg" id="inspm" style="margin-top:12px">Начинаю…</div>`);
 try{const j=await api("inspect",{case:cur.id,url});let r;for(;;){await new Promise(z=>setTimeout(z,900));r=await api("job_status?id="+j.id);
   const m=b.querySelector("#inspm");if(m)m.textContent=r.msg||"";if(r.state!=="running")break}
  if(r.state!=="done")throw new Error(r.error||"Осмотр не удался");await refresh();SEL=r.result["Источник"];setTab("src");
  const p=st.sources.find(x=>x.id===SEL),f=p&&(p.att||[]).find(a=>a.kind==="protocol");
  b.innerHTML=fmtAny(r.result)+(f?`<div class="row" style="margin-top:12px"><a class="btn" target="_blank" href="/snapshot/${encodeURIComponent(f.file)}?t=${T}">Открыть протокол</a></div>`:"")}
 catch(x){const m=b.querySelector("#inspm");if(m)m.textContent=x.message;toast(x.message,"bad")}}
$("#inspb").onclick=()=>runInspection(($("#url").value||"").trim().split(/\s+/)[0]);
async function stampShot(s){const sh=(s.att||[]).find(a=>a.kind==="screenshot");if(!sh)return;
 const img=new Image();img.src=`/snapshot/${encodeURIComponent(sh.file)}?t=${T}`;await img.decode();
 const when=s.fetched,payload=`PV|${cur.id}|${s.id}|${(sh.sha256||"").slice(0,32)}|${when}`,m=(await api("qr?text="+encodeURIComponent(payload))).m;
 const W=img.naturalWidth,band=Math.max(130,Math.round(W*0.075)),c=document.createElement("canvas");c.width=W;c.height=img.naturalHeight+band;
 const g=c.getContext("2d");g.drawImage(img,0,0);g.fillStyle="#0b0b0b";g.fillRect(0,img.naturalHeight,W,band);
 const q=band-24,cell=q/m.length,x0=W-q-14,y0=img.naturalHeight+12;g.fillStyle="#fff";g.fillRect(x0-6,y0-6,q+12,q+12);g.fillStyle="#000";
 m.forEach((row,r)=>row.forEach((v,k)=>{if(v)g.fillRect(x0+k*cell,y0+r*cell,Math.ceil(cell),Math.ceil(cell))}));
 const fs=Math.max(13,Math.round(band/8));g.fillStyle="#fff";g.font=`600 ${fs}px Bahnschrift,Segoe UI`;
 const lines=[`PROVENIO · УЛИКА · ИСТОЧНИК #${s.id} · КЕЙС «${cur.name}»`,`${s.final_url||s.url}`.slice(0,140),`Архивировано: ${when}`,`SHA-256 скриншота: ${sh.sha256}`,`SHA-256 страницы: ${s.sha256||"—"}`];
 lines.forEach((t,i)=>{g.font=(i?"":"600 ")+`${i?fs-2:fs}px ${i>2?"Consolas":"Bahnschrift"},Segoe UI`;g.fillText(t,16,img.naturalHeight+fs+6+i*(fs+4),x0-30)});
 const data=c.toDataURL("image/png");try{await api("stamp",{id:s.id,data,note:"штамп улики: "+payload});toast("Скриншот со штампом сохранён как отдельное доказательство","ok");refresh()}catch(x){toast(x.message,"bad")}}
/* =================== 3.8: ЗАПУСК — ПРОВЕРКА ПРОИСХОЖДЕНИЯ =================== */
function bootSeq(){return new Promise(async done=>{
 if(GUEST||matchMedia("(prefers-reduced-motion: reduce)").matches)return done();let B;try{B=await api("boot")}catch(x){return done()}
 const el=document.createElement("div");el.id="boot";el.innerHTML='<canvas></canvas><span class="skip">НАЖМИТЕ, ЧТОБЫ ПРОПУСТИТЬ</span>';document.body.append(el);trTree(el);
 const cv=el.querySelector("canvas"),g=cv.getContext("2d"),cs=getComputedStyle(document.documentElement),C=k=>cs.getPropertyValue(k).trim();
 const BG=C("--bg"),TX=C("--tx"),MU=C("--mu"),MU2=C("--mu2"),BAD=C("--bad");let W=0,H=0,DP=1;
 const fit=()=>{DP=Math.min(devicePixelRatio||1,2);W=el.clientWidth;H=el.clientHeight;cv.width=W*DP;cv.height=H*DP};fit();
 const cl=(x,a=0,b=1)=>x<a?a:x>b?b:x,ease=x=>{x=cl(x);return x*x*(3-2*x)},seg=(s,a,b)=>ease((s-a)/(b-a));
 const sp=s=>s.split("").join(String.fromCharCode(8202));
 const tx=(s,x,y,f,c,a=1,al="left")=>{g.globalAlpha=a;g.fillStyle=c;g.font=f;g.textAlign=al;g.fillText(s,x,y);g.globalAlpha=1;g.textAlign="left"};
 const snapBad=B.snap_checked-B.snap_ok,allOk=B.audit_ok&&!snapBad;
 const L=[["СБОРКА",`provenio ${B.version}`,"ОК",1],["ЖУРНАЛ АУДИТА",`${B.audit_count} записей · цепочка хэшей`,B.audit_ok?"ЦЕЛ":"НАРУШЕН",B.audit_ok],
  ["СНИМКИ",`${B.snap_ok} из ${B.snap_checked} последних · sha256`,snapBad?`${snapBad} НЕ СОВПАДАЮТ`:"ОК",!snapBad],
  ["ЯКОРЯ",B.anchors?`OpenTimestamps · ${B.anchors}, в Bitcoin ${B.anchors_confirmed}`:"OpenTimestamps · пока нет","ОК",1],
  ["БАЗА",B.vault?"AES-256-GCM · ключ из пароля":"без шифрования","ОТКРЫТА",1],["ИНСТРУМЕНТЫ",`${B.tools} загружено`,"ОК",1],
  ["ЯЗЫКИ",B.langs.join(" · "),"ОК",1],["КЕЙСЫ",`${B.cases} · ${B.sources} источников · ${B.entities} сущностей`,"ОК",1],
  ["СОВМЕСТНО",B.guests.length?`в сети: ${B.guests.join(", ")}`:B.collab?"доступ включён":"доступ выключен",B.guests.length?"СВЯЗЬ":"—",1]];
 if(L10N.dict)L.forEach(r=>{r[0]=tr(r[0]);r[1]=tr(r[1]);r[2]=tr(r[2])});
 const hx=(i,n)=>{const h=B.audit_head||"0000000000000000";let s="";for(let k=0;k<n;k++)s+=h[(i*7+k*3)%h.length];return s};
 const D=4.6;let t0=performance.now(),skip=false,raf=0;
 const finish=()=>{if(el.dataset.out)return;el.dataset.out=1;cancelAnimationFrame(raf);el.style.opacity=0;document.body.classList.add("assemble");
  setTimeout(()=>{el.remove();document.body.classList.remove("assemble")},1300);if(cur&&tab==="src")setTab("pult");done()};
 el.onclick=finish;const kd=e=>{removeEventListener("keydown",kd);finish()};addEventListener("keydown",kd);
 function frame(now){const s=(now-t0)/1000;if(s>D)return finish();g.setTransform(DP,0,0,DP,0,0);g.fillStyle=BG;g.fillRect(0,0,W,H);
  const x0=Math.max(40,W/2-400),y0=Math.max(120,H/2-190),a=1-seg(s,2.25,2.6);
  if(a>0){tx(sp(tr("ПРОВЕРКА ПРОИСХОЖДЕНИЯ")),x0,y0-40,"600 12px Bahnschrift",MU,a);
   g.strokeStyle=TX;g.globalAlpha=a;g.lineWidth=1;g.beginPath();const lw=800*seg(s,0,.35);g.moveTo(x0,y0-28);g.lineTo(x0+lw,y0-28);g.stroke();g.globalAlpha=1;
   L.forEach((r,i)=>{const st=.15+i*.17,v=seg(s,st,st+.07);if(v<=0)return;const y=y0+i*28,ok=s>st+.14,n=Math.round(r[1].length*cl((s-st)/.12));
    tx(r[0],x0,y,"600 12px Bahnschrift",MU,v*a);tx(r[1].slice(0,n),x0+160,y,"13px Consolas",TX,v*a);
    g.fillStyle=MU2;g.globalAlpha=.6*v*a;g.font="13px Consolas";for(let d=x0+160+g.measureText(r[1].slice(0,n)).width+10;d<x0+600;d+=6)g.fillRect(d,y-3,1.5,1.5);g.globalAlpha=1;
    const bad=!r[3];if(ok&&bad){g.fillStyle=BAD;g.globalAlpha=v*a;g.fillRect(x0+610,y-13,190,18);g.globalAlpha=1}
    tx(ok?r[2]:["◐","◓","◑","◒"][Math.floor(s*12)%4],ok&&bad?x0+705:x0+800,y,"600 12px Bahnschrift",ok&&bad?BG:ok?TX:MU,v*a,ok&&bad?"center":"right")});
   const by=y0+L.length*28+26,nb=Math.min(24,Math.max(4,Math.round((W-2*x0)/34)));
   for(let i=0;i<nb;i++){const x=x0+i*32;g.globalAlpha=a;g.strokeStyle=MU2;g.strokeRect(x,by,18,12);if(s>.2+i*1.7/nb){g.fillStyle=i===nb-1?TX:MU;g.fillRect(x+3,by+3,12,6)}if(i<nb-1){g.fillStyle=MU2;g.fillRect(x+18,by+5.5,14,1)}g.globalAlpha=1}
   const pr=seg(s,.2,1.9),cnt=Math.round(B.audit_count*pr);tx(cnt.toLocaleString(),x0,by+82,"600 56px Bahnschrift",pr>=1&&!B.audit_ok?BAD:TX,a);
   tx(tr("записей журнала проверено"),x0+g.measureText(cnt.toLocaleString()).width+16,by+82,"15px Georgia",MU,a)}
  const lv=seg(s,2.45,2.8)*(1-seg(s,4.1,4.6));if(lv>0){const word="PROVENIO",gap=Math.min(64,W/14),cy=H/2;
   word.split("").forEach((c,i)=>{const v=seg(s,2.45+i*.06,2.6+i*.06)*lv,x=W/2+(i-3.5)*gap;tx(c,x,cy+(1-v)*12,`600 ${Math.round(gap)}px Bahnschrift`,TX,v,"center");tx(hx(i,4),x,cy+32,"11px Consolas",MU2,v*.8,"center")});
   const u=seg(s,3,3.3)*lv;g.fillStyle=TX;g.fillRect(W/2-gap*4*u,cy+48,gap*8*u,2);
   const sv=seg(s,3.2,3.35)*lv;if(sv>0){g.save();g.translate(W/2,cy+96);g.rotate(-.04);const sc=1+(1-seg(s,3.2,3.35))*.5;g.scale(sc,sc);g.globalAlpha=sv;g.strokeStyle=allOk?TX:BAD;g.lineWidth=2;g.strokeRect(-200,-20,400,40);g.lineWidth=1;g.strokeRect(-195,-15,390,30);
    tx(sp(tr(allOk?"ПРОИСХОЖДЕНИЕ ПОДТВЕРЖДЕНО":"ЦЕЛОСТНОСТЬ НАРУШЕНА — ПРОВЕРЬТЕ")),0,6,"600 14px Bahnschrift",allOk?TX:BAD,sv,"center");g.restore()}}
  g.fillStyle="#000";g.globalAlpha=.08;for(let y=0;y<H;y+=3)g.fillRect(0,y,W,1);g.globalAlpha=1;
  raf=requestAnimationFrame(frame)}
 raf=requestAnimationFrame(frame)})}

/* =================== 3.8: ПУЛЬТ =================== */
const PU={raf:0,tl:null,ctr:[],hits:[]};
const hashA=s=>{let h=2166136261;for(const c of String(s))h=Math.imul(h^c.charCodeAt(0),16777619);return((h>>>0)%3600)/10};
function pultContacts(){if(!st)return[];return[...st.entities].sort((a,b)=>b.src.length-a.src.length||b.conf-a.conf).slice(0,40).map((e,k,A)=>({e,ang:hashA(e.type+e.value),ring:.55+2.3*(A.length>1?k/(A.length-1):0)+((hashA(e.value)%10)/10-.5)*.25}))}
async function pultOpen(){if(!cur||!st)return;const P=$("#p-pult");
 $("#plog").innerHTML=st.audit.slice(0,14).map(a=>`<div><b>${esc(a.ts)}</b>${esc(a.action)} ${esc(String(a.detail||"").slice(0,90))}</div>`).join("")||'<div class="pmsg">Журнал пуст</div>';
 const i=st.integrity,last=st.audit.slice(0,10).reverse();
 $("#pint").innerHTML=`<div class="pblocks">${last.map((a,k)=>`<i class="${k===last.length-1?"last":""}" title="${esc(a.hash)}"></i>${k<last.length-1?"<s></s>":""}`).join("")}</div>
  <div class="pint">Журнал: <b class="${i.chain?"":"bad"}">${i.chain?"цел":"НАРУШЕН"}</b> · записей ${st.audit.length}<br>Снимки: <b>${i.snap_ok}</b> целы${i.snap_bad?` · <b class="bad">${i.snap_bad} нарушены</b>`:""}<br>Последний блок: ${esc((st.audit[0]||{}).hash||"—").slice(0,16)}</div>
  <button class="ghost" style="margin-top:10px" onclick="$('#ver').click()">Проверить сейчас</button>`;
 api("weights?case="+cur.id).then(w=>{const v=Object.values(w);if(!v.length)return;const n=k=>v.filter(x=>(x["Живость"]||{})["Состояние"]===k).length;
  const el=document.createElement("div");el.className="pint";el.style.marginTop="10px";el.innerHTML=`Выводы: <b>${n("держится")}</b> держатся${n("ослаблен")?` · <b class="bad">${n("ослаблен")} ослаблены</b>`:""}${n("под угрозой")?` · <b class="bad">${n("под угрозой")} под угрозой</b>`:""}`;
  const p=$("#pint");if(p&&!p.querySelector(".plive")){el.classList.add("plive");p.append(el)}}).catch(()=>{});
 pultPeople();const C=pultContacts();
 $("#pcl").innerHTML=C.slice(0,9).map((c,k)=>`<div data-e="${c.e.id}"><span>${esc((TL[c.e.type]||c.e.type).slice(0,6))}</span><span title="${esc(c.e.value)}">${esc(c.e.value)}</span></div>`).join("")||'<div class="pmsg">Сущностей пока нет</div>';
 $("#pcl").onclick=e=>{const r=e.target.closest("[data-e]");if(r)openDossier(+r.dataset.e)};
 try{const[ev,ctr]=await Promise.all([api("timeline?case="+cur.id),api("contradictions?case="+cur.id).catch(()=>[])]);PU.tl=ev;PU.ctr=ctr}catch(x){PU.tl=[]}
 pultTimeline();if(!PU.raf)PU.raf=requestAnimationFrame(pultTick)}
function pultPeople(){const me=`<div><i>${esc((ME&&ME.username||"?").slice(0,1).toUpperCase())}</i><span>${esc(ME?ME.username:"")}<small>${ME&&ME.guest?"гость":"владелец кейса"} · вы</small></span></div>`;
 const el=$("#ppl");if(el)el.innerHTML=me+PEERS.map(p=>`<div style="--pc:${p.color}"><i>${esc(p.name.slice(0,1).toUpperCase())}</i><span>${esc(p.name)}<small>${ROLEL[p.role]||""} · ${TABL[p.tab]||p.tab||"кейс"}</small></span></div>`).join("")}
function pultTick(now){PU.raf=0;if(tab!=="pult"||document.hidden||!st)return;const c=$("#pcv");if(!c||!c.clientWidth)return;
 const dp=Math.min((devicePixelRatio||1)*uiZ(),3),w=c.clientWidth,h=c.clientHeight;if(c.width!==Math.round(w*dp)){c.width=Math.round(w*dp);c.height=Math.round(h*dp)}
 const g=c.getContext("2d"),cs=getComputedStyle(document.documentElement),TX=cs.getPropertyValue("--tx").trim(),MU=cs.getPropertyValue("--mu2").trim();
 g.setTransform(dp,0,0,dp,0,0);g.clearRect(0,0,w,h);const cx=w/2,cy=h/2,R=Math.min(w,h)/2-18,sw=(now/1000*1.2)%6.2832-Math.PI/2;
 g.strokeStyle=MU;g.lineWidth=1;g.globalAlpha=.6;g.beginPath();for(const r of[R/3,R*2/3,R]){g.moveTo(cx+r,cy);g.arc(cx,cy,r,0,7)}g.moveTo(cx-R,cy);g.lineTo(cx+R,cy);g.moveTo(cx,cy-R);g.lineTo(cx,cy+R);g.stroke();
 g.globalAlpha=.7;g.font="10px Bahnschrift";g.fillStyle=MU;g.textAlign="center";for(let a=0;a<360;a+=90){const an=a*Math.PI/180-Math.PI/2;g.fillText(String(a).padStart(3,"0"),cx+Math.cos(an)*(R+11),cy+Math.sin(an)*(R+11)+3)}g.textAlign="left";
 for(let i=0;i<36;i++){g.globalAlpha=.2*(1-i/36)**2;g.fillStyle=TX;g.beginPath();g.moveTo(cx,cy);g.arc(cx,cy,R,sw-i*.022-.023,sw-i*.022);g.closePath();g.fill()}
 g.globalAlpha=.9;g.strokeStyle=TX;g.beginPath();g.moveTo(cx,cy);g.lineTo(cx+Math.cos(sw)*R,cy+Math.sin(sw)*R);g.stroke();
 const C=pultContacts(),hot=new Set(),focus=new Map(PEERS.filter(p=>p.focus&&p.focus.id&&p.focus.id[0]==="e").map(p=>[+p.focus.id.slice(1),p]));PU.hits=[];
 C.forEach(({e,ang,ring})=>{const an=ang*Math.PI/180-Math.PI/2,r=ring/3*R,x=cx+Math.cos(an)*r,y=cy+Math.sin(an)*r;let d=(sw-an)%6.2832;if(d<0)d+=6.2832;const br=Math.exp(-d/1.2);if(d<.6)hot.add(e.id);
  g.globalAlpha=.3+.7*br;g.fillStyle=TX;g.beginPath();g.arc(x,y,2.5+br*2,0,7);g.fill();PU.hits.push({x,y,id:e.id});
  if(br>.8){g.globalAlpha=br;g.font="11px Consolas";const lb=e.value.length>22?e.value.slice(0,21)+"…":e.value,lw=g.measureText(lb).width;g.fillText(lb,x+8+lw>w-4?x-8-lw:x+8,y-6)}
  const p=focus.get(e.id);if(p){const s=12+3*Math.sin(now/200);g.globalAlpha=1;g.strokeStyle=p.color;g.lineWidth=2;g.beginPath();
   for(const[sx,sy]of[[-1,-1],[1,-1],[1,1],[-1,1]]){g.moveTo(x+sx*s,y+sy*(s-5));g.lineTo(x+sx*s,y+sy*s);g.lineTo(x+sx*(s-5),y+sy*s)}g.stroke();g.fillStyle=p.color;g.font="600 11px Bahnschrift";g.fillText(p.name,x+s+4,y+s+2);g.lineWidth=1}});
 g.globalAlpha=1;g.fillStyle=TX;g.beginPath();g.arc(cx,cy,3.5,0,7);g.fill();
 $$("#pcl [data-e]").forEach(r=>r.classList.toggle("hot",hot.has(+r.dataset.e)));
 PU.raf=requestAnimationFrame(pultTick)}
$("#pcv").onclick=e=>{const c=e.currentTarget,r=c.getBoundingClientRect(),z=r.width/(c.clientWidth||r.width)||1,x=(e.clientX-r.left)/z,y=(e.clientY-r.top)/z;
 let best=null,bd=12;for(const h of PU.hits){const d=Math.hypot(h.x-x,h.y-y);if(d<bd){bd=d;best=h}}if(best)openDossier(best.id)};
function pultTimeline(){const c=$("#ptl");if(!c||!c.clientWidth)return;const dp=Math.min((devicePixelRatio||1)*uiZ(),3),w=c.clientWidth,h=c.clientHeight;c.width=w*dp;c.height=h*dp;
 const g=c.getContext("2d"),cs=getComputedStyle(document.documentElement),TX=cs.getPropertyValue("--tx").trim(),MU=cs.getPropertyValue("--mu").trim(),BG=cs.getPropertyValue("--surface").trim();
 g.setTransform(dp,0,0,dp,0,0);g.clearRect(0,0,w,h);const ev=(PU.tl||[]).map(e=>({t:Date.parse(String(e.date).replace(" ","T")),e})).filter(x=>x.t>0);
 if(!ev.length){g.fillStyle=MU;g.font="13px Georgia";g.fillText(tr("Дат пока нет — они появятся после архивации страниц и WHOIS"),0,40);return}
 let y0=new Date(Math.min(...ev.map(x=>x.t))).getFullYear(),y1=new Date(Math.max(...ev.map(x=>x.t))).getFullYear()+1;if(y1-y0<2)y0=y1-2;
 const X=22,Wd=w-44,Y=50,px=t=>X+(new Date(t).getFullYear()-y0+(new Date(t).getMonth()+new Date(t).getDate()/31)/12)/(y1-y0)*Wd,n=y1-y0;
 for(let i=0;i<n;i++){g.fillStyle=i%2?BG:TX;g.globalAlpha=i%2?1:.7;g.fillRect(X+i*Wd/n,Y,Wd/n,6)}g.globalAlpha=1;g.strokeStyle=MU;g.strokeRect(X,Y,Wd,6);
 g.font="10.5px Bahnschrift";g.fillStyle=MU;const step=Math.ceil(n/14);for(let i=0;i<=n;i+=step)g.fillText(String(y0+i),X+i*Wd/n-12,Y+24);
 for(const c of PU.ctr||[]){const a=Date.parse(String(c["Дата 1"]).replace(" ","T")),b=Date.parse(String(c["Дата 2"]).replace(" ","T"));if(!(a&&b))continue;
  const xa=px(Math.min(a,b)),xb=px(Math.max(a,b));g.fillStyle=TX;g.fillRect(xa,Y-4,Math.max(3,xb-xa),14);g.font="italic 12.5px Georgia";g.fillText(tr("противоречие")+": "+tr(c["Вид"]||""),xa,Y-10)}
 const seen=new Set();ev.forEach(({t,e})=>{const x=px(t);g.fillStyle=e.kind==="fact"?TX:MU;g.beginPath();g.arc(x,Y+3,e.kind==="fact"?4:2.5,0,7);g.fill();
  const yr=new Date(t).getFullYear();if(e.kind==="fact"&&!seen.has(yr)&&!(PU.ctr||[]).length){seen.add(yr);g.font="italic 11.5px Georgia";g.fillStyle=MU;g.fillText(String(e.label).slice(0,28),x+5,Y-8)}})}
addEventListener("resize",()=>{if(tab==="pult")pultTimeline()});
/* =================== 3.7: ПЕРВЫЙ ЗАПУСК — ТУР И УЧЕБНЫЙ КЕЙС =================== */
const TOUR=[["#casesw","Кейсы","Расследование живёт в кейсе: источники, сущности, граф и цепочка. Здесь — переключение и новый кейс."],
 [".capture","Архивация","Вставьте адрес страницы и нажмите «Архивировать»: Provenio сохранит копию с хэшем SHA-256, скриншотом и меткой времени."],
 ['.tab[data-t="tools"]',"Инструменты","170+ инструментов: домены, IP, ники, утечки, фото и видео. Результат сохраняется в кейс как доказательство."],
 ['.tab[data-t="graph"]',"Граф связей","Email, телефоны, домены и аккаунты из всех источников связываются сами. Клик — карточка узла, двойной клик — фокус."],
 ['.tab[data-t="chain"]',"Цепочка расследования","Что нашли, где и к чему это привело. Выводы с весом и вероятностью попадают в отчёт."],
 ["#discb","Обсуждение","Комментарии к источникам и задачи. Через «Совместную работу» коллега подключается к кейсу по ссылке."],
 ["#rep","Экспорт","Отчёт Word и PDF, пакет доказательств с проверкой хэшей, версия без персональных данных."]];
function startTour(i=0){$$(".tourx").forEach(x=>x.remove());if(i>=TOUR.length){savePrefs({tour_done:true});return}
 const [sel,t,d]=TOUR[i],el=[...document.querySelectorAll(sel)].find(x=>x.offsetParent);if(!el)return startTour(i+1);
 el.scrollIntoView({block:"nearest"});const r=el.getBoundingClientRect(),Z=uiZ();
 const ring=document.createElement("div");ring.className="tourx tring";Object.assign(ring.style,{left:(r.left/Z-6)+"px",top:(r.top/Z-6)+"px",width:(r.width/Z+12)+"px",height:(r.height/Z+12)+"px"});
 const c=document.createElement("div");c.className="tourx tcard card";c.setAttribute("role","dialog");c.setAttribute("aria-label",t);
 c.innerHTML=`<div class="pmsg">${i+1} из ${TOUR.length}</div><b>${esc(t)}</b><div class="hint">${esc(d)}</div>
  <div class="row" style="gap:6px;margin-top:10px">${i?'<button class="ghost sm" data-tb>Назад</button>':""}<div class="grow"></div><button class="ghost sm" data-ts>Пропустить</button><button class="btn" data-tn>${i===TOUR.length-1?"Готово":"Дальше"}</button></div>`;
 document.body.append(ring,c);const cw=320,below=r.bottom/Z+14,left=Math.max(12,Math.min(r.left/Z,innerWidth/Z-cw-12));
 Object.assign(c.style,{left:left+"px",top:(below+170<innerHeight/Z?below:Math.max(12,r.top/Z-190))+"px",width:cw+"px"});
 c.onclick=e=>{if(e.target.dataset.tn!==undefined)startTour(i+1);if(e.target.dataset.tb!==undefined)startTour(i-1);if(e.target.dataset.ts!==undefined){$$(".tourx").forEach(x=>x.remove());savePrefs({tour_done:true})}};
 c.querySelector("[data-tn]").focus()}
addEventListener("keydown",e=>{if(e.key==="Escape"&&$(".tourx")){$$(".tourx").forEach(x=>x.remove());savePrefs({tour_done:true})}});
async function makeDemo(){try{const r=await api("demo_case",{});await loadCases(r.id);toast(`Создан «${r.name}» — в нём есть подсказка в обсуждении`,"ok")}catch(x){toast(x.message,"bad")}}
function welcome(){const b=modal("Добро пожаловать в Provenio",`<div class="hint" style="line-height:1.6">Provenio собирает публичные источники в кейсы и сохраняет каждую находку как доказательство.
  За минуту покажем главное. Учебный кейс — готовое маленькое расследование без интернета: можно потрогать граф, цепочку, противоречия и отчёт.</div>
  <div class="row" style="gap:8px;margin-top:14px;flex-wrap:wrap"><button class="btn" id="wtour">Пройти тур</button><button class="ghost" id="wdemo">Создать учебный кейс</button><button class="ghost" id="wskip">Не сейчас</button></div>`);
 b.querySelector("#wtour").onclick=()=>{closeModal();setTimeout(()=>startTour(0),250)};
 b.querySelector("#wdemo").onclick=async()=>{closeModal();await makeDemo();setTimeout(()=>startTour(0),600)};
 b.querySelector("#wskip").onclick=()=>{closeModal();savePrefs({tour_done:true})}}

/* =================== 3.7: РЕЗЕРВНЫЕ КОПИИ И ШИФРОВАНИЕ =================== */
async function openBackups(){let s;try{s=await api("backup")}catch(x){return toast(x.message,"bad")}
 const sz=n=>n>1048576?(n/1048576).toFixed(1)+" МБ":Math.max(1,Math.round(n/1024))+" КБ";
 const b=modal("Резервные копии",`<div class="hint" style="line-height:1.6">Копия базы и настроек делается раз в день, пока Provenio открыт. Снимки страниц копируются в общую папку
   один раз — они не меняются. ${s.encrypted?"Копии зашифрованы ключом базы.":"Включите шифрование базы, чтобы копии тоже шифровались."}</div>
  <div class="row" style="gap:8px;margin:12px 0;flex-wrap:wrap"><button class="btn" id="bnow">Сделать копию сейчас</button><button class="ghost" id="bopen">Открыть папку</button>
   <span class="pmsg">Папка: <code translate="no">${esc(s.dir)}</code>${s.last?" · последняя: "+new Date(s.last*1000).toLocaleString():""}</span></div>
  ${s.list.length?`<table class="t" style="width:100%"><thead><tr><th>Копия</th><th>Размер</th><th></th></tr></thead><tbody>${s.list.map(x=>`<tr><td>${esc(x.created)}${x.name.includes("-restore")?' <span class="badge">до восстановления</span>':""}${x.encrypted?' <span class="badge">зашифрована</span>':""}</td>
   <td>${sz(x.size)}</td><td><button class="ghost sm" data-rs="${esc(x.name)}">Восстановить</button></td></tr>`).join("")}</tbody></table>`:'<div class="empty" style="padding:20px"><b>Копий пока нет</b></div>'}`);
 b.onclick=async e=>{const t=e.target;try{
  if(t.id==="bopen")api("backup",{action:"open"});
  if(t.id==="bnow"){t.classList.add("loading");const j=await api("backup",{action:"now"});let r;for(;;){await new Promise(z=>setTimeout(z,700));r=await api("job_status?id="+j.id);if(r.state!=="running")break}
   if(r.state!=="done")throw new Error(r.error||"Не получилось");toast("Копия готова","ok");openBackups()}
  if(t.dataset.rs&&confirm("Вернуть базу к этой копии? Текущее состояние сначала сохранится отдельной копией.")){t.classList.add("loading");
   const r=await api("backup",{action:"restore",name:t.dataset.rs});toast(`Восстановлено, снимков возвращено: ${r.snapshots}`,"ok");closeModal();loadCases()}}
  catch(x){toast(x.message,"bad");t.classList.remove("loading")}}}
async function vaultBox(el){if(!el)return;let v;try{v=await api("vault")}catch(x){el.textContent=x.message;return}
 if(!v.available){el.textContent="Доступно только в Windows.";return}
 el.innerHTML=v.enabled?`<span style="color:var(--ok)">✓ Включено.</span> При выходе из Provenio база шифруется (AES-256-GCM) ключом от пароля аккаунта; без пароля её не открыть.
   Снимки страниц хранятся отдельно и не шифруются — для полной защиты включите BitLocker.<div class="row" style="margin-top:6px"><button class="ghost" id="vdis" type="button">Выключить</button></div>`
  :`База кейсов хранится открыто. Включите, чтобы при выходе её шифровал пароль аккаунта. <b>Если забудете пароль, кейсы будет не вернуть.</b>
   <div class="row" style="margin-top:6px"><button class="ghost" id="ven" type="button">Включить шифрование</button></div>`;
 el.onclick=async e=>{const a=e.target.id==="ven"?"enable":e.target.id==="vdis"?"disable":null;if(!a)return;
  const pw=prompt(a==="enable"?"Пароль аккаунта (им будет защищена база):":"Пароль аккаунта, чтобы выключить шифрование:");if(!pw)return;
  try{await api("vault",{action:a,password:pw});toast(a==="enable"?"Шифрование включено: база зашифруется при выходе":"Шифрование выключено","ok");vaultBox(el)}catch(x){toast(x.message,"bad")}}}

/* =================== 3.7: СОВМЕСТНАЯ РАБОТА =================== */
const ROLEL={editor:"Редактор",reviewer:"Проверяющий",blind:"Слепая проверка",owner:"Владелец"};
async function openCollab(){let s;try{s=await api("collab_admin",{})}catch(x){return toast(x.message,"bad")}
 const inv=s.invites.map(i=>`<div class="cinv"><div class="row" style="gap:8px;align-items:baseline"><b>${esc(i.label||"Без имени")}</b><span class="badge">${ROLEL[i.role]}</span>
   <span class="pmsg">кейс «${esc(i.case_name)}» · ${i.expires?"до "+new Date(i.expires*1000).toLocaleDateString():"бессрочно"}${i.online.length?" · сейчас в кейсе: "+esc(i.online.join(", ")):""}</span>
   <div class="grow"></div><button class="ghost danger" data-rv="${i.id}">Отозвать</button></div>
   ${i.links.length?i.links.map(l=>`<div class="clink"><span class="pmsg">${esc(l.label)}</span><code translate="no">${esc(l.url)}</code><button class="ghost" data-cp="${esc(l.url)}">Копировать</button></div>`).join(""):'<div class="pmsg">Включите доступ, чтобы получить ссылку.</div>'}</div>`).join("");
 const b=modal("Совместная работа",`<div class="hint" style="line-height:1.6">Пригласите коллегу в кейс: он откроет ссылку в браузере и будет работать с вами одновременно —
   изменения видны сразу, видно, кто что смотрит. Всё хранится и считается на этом компьютере; гость видит только приглашённый кейс.</div>
  <div class="row" style="gap:8px;margin:12px 0"><button class="btn" id="con">${s.on?"Выключить доступ":"Включить доступ"}</button>
   ${s.on?(s.tunnel?`<button class="ghost" id="ctoff">Закрыть интернет-туннель</button>`:`<button class="ghost" id="cton" ${s.cloudflared?"":"disabled"}>Открыть доступ через интернет</button>`):""}
   <span class="pmsg">${s.on?"Порт "+s.port:"Сейчас никто не может подключиться"}</span></div>
  <div class="sec"><b>Как коллега дотянется до вас</b><div class="hint" style="line-height:1.6">
   <b>Одна сеть</b> (офис, Wi-Fi) — ссылка работает сразу.<br>
   <b>Далеко друг от друга</b> — установите оба <a href="https://tailscale.com/download" target="_blank" rel="noopener">Tailscale</a> (бесплатно, шифрует соединение) и войдите в одну сеть: появится ссылка «Tailscale / VPN».<br>
   <b>Без установки у коллеги</b> — интернет-туннель Cloudflare: нужна программа cloudflared на этом компьютере (<code translate="no">winget install Cloudflare.cloudflared</code>). ${s.cloudflared?"✓ найдена":"не найдена"}.
   ${s.tunnel?`<br>Туннель открыт: <code translate="no">${esc(s.tunnel)}</code>`:""}</div></div>
  <div class="sec"><b>Новое приглашение в кейс «${esc(cur?cur.name:"—")}»</b>
   <div class="row" style="gap:8px;flex-wrap:wrap;margin-top:6px"><input id="cil" placeholder="Кому (имя или пометка)" style="flex:1;min-width:160px">
    <select id="cir" style="width:auto"><option value="editor">Редактор — работает с кейсом</option><option value="reviewer">Проверяющий — смотрит и подтверждает выводы</option><option value="blind">Слепая проверка — видит улики без ваших выводов и пишет свои</option></select>
    <select id="cid" style="width:auto"><option value="1">на 1 день</option><option value="7" selected>на 7 дней</option><option value="30">на 30 дней</option><option value="0">бессрочно</option></select>
    <button class="btn" id="cinew" ${cur?"":"disabled"}>Создать ссылку</button></div></div>
  <div class="sec"><b>Приглашения</b>${inv||'<div class="pmsg">Пока нет.</div>'}</div>
  ${s.guests.length?`<div class="sec"><b>Гости сейчас</b>${s.guests.map(g=>`<div class="row" style="gap:8px;margin-top:6px"><span>${esc(g.name)}</span><span class="badge">${ROLEL[g.role]}</span><span class="pmsg">«${esc(g.case)}»</span><div class="grow"></div><button class="ghost" data-kick="${g.sid}">Отключить</button></div>`).join("")}</div>`:""}
  <div class="sec">${chk("ctools",s.allow_tools,"Редакторы могут запускать инструменты")}<div class="hint">Инструменты гостей работают с этого компьютера: сайты видят ваш IP (или прокси/Tor из настроек), используются ваши ключи API.</div></div>
  <div class="toolnote" style="margin-top:12px">Ссылки по локальной сети и Tailscale — http: в общей сети без VPN не включайте доступ в общественном Wi-Fi.
   Туннель Cloudflare шифрует соединение (https), но ссылка публичная — не пересылайте её посторонним, отзывайте ненужные приглашения.
   При первом включении Windows спросит разрешение для Provenio — разрешите частные сети.</div>`);
 b.onclick=async e=>{const t=e.target;
  try{if(t.id==="con"){t.classList.add("loading");await api("collab_admin",{action:s.on?"stop":"start"});return openCollab()}
   if(t.id==="cton"){t.classList.add("loading");toast("Открываю туннель (до 40 с)…");await api("collab_admin",{action:"tunnel_on"});return openCollab()}
   if(t.id==="ctoff"){await api("collab_admin",{action:"tunnel_off"});return openCollab()}
   if(t.id==="cinew"){await api("collab_admin",{action:"invite",case:cur.id,role:b.querySelector("#cir").value,label:b.querySelector("#cil").value,days:+b.querySelector("#cid").value});return openCollab()}
   if(t.dataset.rv){if(!confirm("Отозвать приглашение? Гость сразу выйдет из кейса."))return;await api("collab_admin",{action:"revoke",id:t.dataset.rv});return openCollab()}
   if(t.dataset.kick){await api("collab_admin",{action:"kick",sid:t.dataset.kick});return openCollab()}
   if(t.dataset.cp){navigator.clipboard&&navigator.clipboard.writeText(t.dataset.cp);toast("Ссылка скопирована","ok")}}
  catch(x){toast(x.message,"bad");t.classList.remove("loading")}};
 b.querySelector("#ctools").onchange=e=>api("collab_admin",{action:"allow_tools",value:e.target.checked})}
$("#collabb").onclick=openCollab;

/* ---------- кто сейчас в кейсе: присутствие и лента изменений ---------- */
let PEERS=[],CSEQ=0,CINIT=null,CBUSY=false,CREF=0,DISC={};
function myFocus(){if(tab==="graph"&&G.sel)return{id:G.sel.id,label:G.sel.l};if(tab==="src"&&SEL)return{id:"s"+SEL};return null}
async function collabBeat(){if(!ME||!cur||CBUSY||document.hidden)return;CBUSY=true;
 try{const r=await api("collab",{case:cur.id,tab,focus:myFocus(),since:CSEQ});const first=CINIT!==cur.id;CINIT=cur.id;CSEQ=r.seq;PEERS=r.peers.filter(p=>!p.me);DISC=r.discuss||{};
  renderPeers();const ev=first?[]:r.events;
  if(ev.length){ev.slice(-3).forEach(x=>toast(`${x.name} ${x.text}`,"ok"));clearTimeout(CREF);CREF=setTimeout(()=>{if(!modalOpen()||!$(".modal .dsc-l"))refresh()},400)}}
 catch(x){}finally{CBUSY=false}}
setInterval(collabBeat,2500);
const TABL={src:"источники",ents:"сущности",graph:"граф",chain:"цепочку",time:"хронологию",audit:"журнал",tools:"инструменты",globe:"глобус"};
function renderPeers(){const el=$("#peers");if(!el)return;
 el.innerHTML=PEERS.map(p=>`<span class="peer" style="--pc:${p.color}" title="${esc(p.name)} · ${ROLEL[p.role]||""} · смотрит ${TABL[p.tab]||p.tab||"кейс"}">${esc(p.name.slice(0,1).toUpperCase())}</span>`).join("");
 const n=(DISC.open_comments||0)+(DISC.open_tasks||0),c=$("#discn");if(c)c.textContent=n?n:"";
 $$("#p-src tr[data-sid] .pdot").forEach(x=>x.remove());
 for(const p of PEERS)if(p.focus&&p.focus.id&&p.focus.id[0]==="s"){const r=$(`#p-src tr[data-sid="${+p.focus.id.slice(1)}"] .ti`);
  if(r)r.insertAdjacentHTML("afterbegin",`<span class="pdot" style="--pc:${p.color}" title="${esc(p.name)} смотрит этот источник"></span>`)}
 if(tab==="graph")drawGraph();if(tab==="pult")pultPeople()}
function drawPeers(v){for(const p of PEERS){if(!p.focus||!p.focus.id)continue;const n=G.nodes.find(x=>x.id===p.focus.id);if(!n)continue;
 cx.strokeStyle=p.color;cx.lineWidth=2.4/v.k;cx.beginPath();cx.arc(n.x,n.y,rad(n)+7/v.k,0,6.2832);cx.stroke();
 cx.fillStyle=p.color;cx.font=`600 ${11/v.k}px Segoe UI,sans-serif`;cx.textAlign="left";cx.fillText(p.name,n.x+rad(n)+9/v.k,n.y-rad(n)-4/v.k)}}

/* ---------- обсуждение и задачи ---------- */
async function openDiscuss(target){if(!cur)return toast("Сначала выберите кейс","bad");let d;
 try{d=await api("discuss?case="+cur.id)}catch(x){return toast(x.message,"bad")}
 const same=c=>!target||(c.target&&c.target.id===target.id);
 const cm=d.comments.filter(same).slice().reverse(),ts=d.tasks;
 const one=c=>`<div class="dcm ${c.resolved?"res":""}"><div class="row" style="gap:6px;align-items:baseline"><b>${esc(c.author)}</b><span class="pmsg">${esc(c.ts)}</span>
   ${c.target&&!target?`<a class="pmsg" data-tg="${esc(c.target.id)}">· ${esc(c.target.label||c.target.id)}</a>`:""}<div class="grow"></div>
   <button class="ghost sm" data-res="${c.id}" data-v="${c.resolved?0:1}">${c.resolved?"Открыть снова":"Решено"}</button>${ME.guest&&c.author!==ME.username?"":`<button class="x" data-del="${c.id}" aria-label="Удалить"></button>`}</div>
   <div class="dtx">${esc(c.text)}</div>${c.replies.map(r=>`<div class="drp"><b>${esc(r.author)}</b> <span class="pmsg">${esc(r.ts)}</span><div class="dtx">${esc(r.text)}</div></div>`).join("")}
   <div class="row" style="gap:6px;margin-top:6px"><input class="drin" data-rp="${c.id}" placeholder="Ответить…"></div></div>`;
 const tr=t=>`<tr class="${t.status}${t.overdue?" od":""}"><td><select data-ts="${t.id}">${[["open","Открыта"],["doing","В работе"],["done","Готово"]].map(([v,l])=>`<option value="${v}" ${t.status===v?"selected":""}>${l}</option>`).join("")}</select></td>
   <td class="dtt">${esc(t.title)}</td><td>${esc(t.assignee||"—")}</td><td>${esc(t.due||"—")}${t.overdue?' <span class="badge bad">просрочено</span>':""}</td><td><button class="x" data-tdel="${t.id}" aria-label="Удалить"></button></td></tr>`;
 const names=[...new Set([ME.username,...PEERS.map(p=>p.name),...ts.map(t=>t.assignee).filter(Boolean)])];
 const b=modal(target?`Обсуждение: ${target.label||target.id}`:"Обсуждение и задачи",`<div class="dsc-l">
  <div class="sec" style="margin-top:0"><b>${target?"Комментарии":"Комментарии к кейсу"}</b>
   <textarea id="dnew" rows="2" placeholder="Что заметили, что проверить, с чем не согласны…" style="margin-top:6px"></textarea>
   <div class="row" style="margin-top:6px"><button class="btn" id="dpost">Отправить</button>${target?`<button class="ghost" id="dall">Все комментарии</button>`:""}</div>
   <div class="dlist">${cm.map(one).join("")||'<div class="pmsg" style="margin-top:8px">Комментариев пока нет.</div>'}</div></div>
  ${target?"":`<div class="sec"><b>Задачи</b><div class="row" style="gap:6px;flex-wrap:wrap;margin-top:6px"><input id="tt" placeholder="Что сделать" style="flex:2;min-width:180px">
   <input id="ta" list="tal" placeholder="Кто" style="flex:1;min-width:110px"><datalist id="tal">${names.map(n=>`<option value="${esc(n)}">`).join("")}</datalist>
   <input id="td" type="date" style="width:auto"><button class="btn" id="tadd">Добавить</button></div>
   ${ts.length?`<table class="t dtask"><thead><tr><th>Статус</th><th>Задача</th><th>Кто</th><th>Срок</th><th></th></tr></thead><tbody>${ts.map(tr).join("")}</tbody></table>`:'<div class="pmsg" style="margin-top:8px">Задач пока нет.</div>'}</div>`}</div>`);
 const go=async p=>{try{await api("discuss",{case:cur.id,...p});collabBeat();openDiscuss(target)}catch(x){toast(x.message,"bad")}};
 b.querySelector("#dpost").onclick=()=>go({action:"comment",text:b.querySelector("#dnew").value,target:target||null});
 if(b.querySelector("#dall"))b.querySelector("#dall").onclick=()=>openDiscuss();
 if(b.querySelector("#tadd"))b.querySelector("#tadd").onclick=()=>go({action:"task",title:b.querySelector("#tt").value,assignee:b.querySelector("#ta").value,due:b.querySelector("#td").value});
 b.onclick=e=>{const t=e.target;if(t.dataset.res)go({action:"resolve",id:t.dataset.res,value:t.dataset.v==="1"});
  if(t.dataset.del&&confirm("Удалить комментарий?"))go({action:"delete",id:t.dataset.del});
  if(t.dataset.tdel&&confirm("Удалить задачу?"))go({action:"task_delete",id:t.dataset.tdel});
  if(t.dataset.tg){closeModal();const n=G.nodes.find(x=>x.id===t.dataset.tg);if(t.dataset.tg[0]==="s"){SEL=+t.dataset.tg.slice(1);setTab("src")}else if(n){setTab("graph");graphSelect(n,true)}}};
 b.onchange=e=>{if(e.target.dataset.ts)go({action:"task_set",id:e.target.dataset.ts,status:e.target.value})};
 b.onkeydown=e=>{if(e.key==="Enter"&&e.target.dataset.rp&&e.target.value.trim())go({action:"reply",id:e.target.dataset.rp,text:e.target.value})}}
$("#discb").onclick=()=>openDiscuss();
$("#gchrono").onclick=chronoPanel;$("#gpuzzle").onclick=geoPuzzlePanel;$("#achb").onclick=openAch;$("#ancb").onclick=openAnchors;
$("#inter").onclick=openIntersections;$("#brandb").onclick=openBrand;$("#pbb").onclick=openPlaybooks;$("#aib").onclick=openAi;
setInterval(async()=>{if(!ME||GUEST)return;try{const n=await api("notifications");if(n.length){n.forEach(x=>toast(x.text,"ok"));refresh()}}catch(x){}},20000);
window.addEventListener("load",async()=>{applyZoom(uiZ());themeColors();await setLang(pickLang("__LANG__"));showAuth()});
</script></body></html>
"""
PAGE = PAGE.replace("/*LIGHT*/", ":root[data-theme=light]{%s}@media (prefers-color-scheme:light){:root[data-theme=system]{%s}}" % (LIGHT_VARS, LIGHT_VARS))

if __name__ == "__main__":
    main()
