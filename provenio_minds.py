# -*- coding: utf-8 -*-
"""Provenio 3.9 (партия 3): выводы, которые живут.

* Живые выводы — вывод помнит свои опоры; если опорная страница изменилась, исчезла или отброшена, вывод «ослаблен».
* Слепая проверка — второй аналитик видит улики без чужих выводов и пишет свои; потом выводы сравниваются.
* Сводный часовой пояс — явные смещения времени и ритм активности из всех результатов кейса.
* Детектор фермы — аккаунты и домены, похожие на одну сеть: шаблоны ников, даты создания, общие счётчики.
* Белые пятна — чего кейсу не хватает.
* Послужной список источника — как часто сайт подводил по всем кейсам.
"""
import collections
import difflib
import json
import re
import time

import provenio as P

# ======================================================================= опоры вывода
def supports(store, case_id):
    """{id вывода: {источники}} — по цепочке предков, как в весе вывода."""
    chain = store.chain(case_id)
    by_id = {s["id"]: s for s in chain}
    ents = {e["id"]: e for e in store.entities(case_id)}
    srcs = {s["id"] for s in store.sources(case_id)}
    out = {}
    for c in chain:
        if c["kind"] != "conclusion":
            continue
        use, p, seen = set(), c.get("parent_id"), set()
        while p in by_id and p not in seen:
            seen.add(p)
            s = by_id[p]
            ref = str(s.get("ref") or "")
            if ref.isdigit():
                if s["kind"] in ("source", "tool") and int(ref) in srcs:
                    use.add(int(ref))
                elif s["kind"] == "entity" and int(ref) in ents:
                    use |= {x["id"] for x in ents[int(ref)]["sources"]}
            p = s.get("parent_id")
        out[c["id"]] = {"title": c["title"], "sources": sorted(use)}
    return out


# ======================================================================= живые выводы
def living(store, case_id):
    srcs = {s["id"]: s for s in store.sources(case_id)}
    kids = collections.defaultdict(list)
    for s in srcs.values():
        if s.get("parent_id"):
            kids[s["parent_id"]].append(s)
    dropped = {m["ref_id"] for m in store.marks(case_id) if m["kind"] == "source" and m["status"] == "discarded"}
    with store.lock:
        mons = {r["source_id"]: dict(r) for r in store.db.execute("SELECT * FROM monitors WHERE case_id=?", (case_id,))}
    out = {}
    for cid, info in supports(store, case_id).items():
        reasons, level = [], 0
        for sid in info["sources"]:
            s = srcs.get(sid)
            if not s:
                continue
            name = f"#{sid} {P.host_of(s['final_url'] or s['url']) if s.get('kind') != 'tool' else 'инструмент ' + str(s.get('tool'))}"
            if sid in dropped:
                reasons.append(f"{name}: опора отброшена аналитиком")
                level = max(level, 2)
            vs = sorted(kids.get(sid, []), key=lambda x: x["id"])
            if vs:
                last = vs[-1]
                if not str(last["status"]).startswith("OK"):
                    reasons.append(f"{name}: страница сейчас недоступна ({last['status']}, {last['fetched']})")
                    level = max(level, 2)
                elif last["sha256"] and last["sha256"] != s["sha256"]:
                    reasons.append(f"{name}: страница изменилась после снимка (версия #{last['id']} от {last['fetched']})")
                    level = max(level, 1)
            m = mons.get(sid)
            if m and m.get("changes"):
                reasons.append(f"{name}: мониторинг заметил изменения ({m['changes']})")
                level = max(level, 1)
        status = ["держится", "ослаблен", "под угрозой"][level] if info["sources"] else "без опор"
        out[str(cid)] = {"Вывод": info["title"], "Состояние": status, "Опор": len(info["sources"]), "Причины": reasons,
                         "level": level if info["sources"] else 0}
    return out


def living_scan(store):
    """Для фонового цикла: сообщить, если вывод ослаб с прошлой проверки."""
    for c in store.cases():
        cur = living(store, c["id"])
        prev = store.kv_get(c["id"], "living", {}) or {}
        for k, v in cur.items():
            if v["level"] > (prev.get(k) or {}).get("level", 0):
                store.notify(c["id"], f"Вывод «{v['Вывод'][:80]}» {v['Состояние']}: {v['Причины'][0] if v['Причины'] else ''}")
        store.kv_set(c["id"], "living", {k: {"level": v["level"]} for k, v in cur.items()})


# ======================================================================= слепая проверка
def blind_add(store, case_id, author, text):
    text = " ".join(str(text or "").split())[:1000]
    if len(text) < 5:
        raise ValueError("Сформулируйте вывод")
    lst = store.kv_get(case_id, "blind", []) or []
    lst.append({"author": author, "text": text, "ts": P.now_iso()})
    store.kv_set(case_id, "blind", lst)
    return lst


def blind_compare(store, case_id):
    mine = [c for c in store.chain(case_id) if c["kind"] == "conclusion"]
    theirs = store.kv_get(case_id, "blind", []) or []
    pairs, used = [], set()
    for t in theirs:
        best, bs = None, 0
        for c in mine:
            sc = difflib.SequenceMatcher(None, t["text"].lower(), c["title"].lower()).ratio()
            if sc > bs:
                best, bs = c, sc
        if best and bs >= .45:
            used.add(best["id"])
        pairs.append({"Слепой вывод": t["text"], "Автор": t["author"], "Ближайший вывод владельца": best["title"] if best else "—",
                      "Совпадение, %": round(bs * 100), "Итог": "совпал" if bs >= .6 else "похоже" if bs >= .45 else "расхождение"})
    missed = [c["title"] for c in mine if c["id"] not in used]
    return {"Слепых выводов": len(theirs), "Выводов владельца": len(mine), "Сравнение": pairs,
            "Не нашли при слепой проверке": missed,
            "Как читать": "Вывод владельца, который никто не повторил вслепую, держится на интерпретации — проверьте его опоры ещё раз."}


# ======================================================================= сводный часовой пояс
OFFSET = re.compile(r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d(?::\d\d)?(?:\.\d+)?\s?([+-]\d\d):?(\d\d)\b|\b\d\d:\d\d:\d\d ([+-]\d{4})\b")
UTC_TS = re.compile(r"\b(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d)(?::\d\d)?(?:\.\d+)?(Z|\s?UTC|\+00:?00)")


def timezone_profile(store, case_id, entity=None):
    """Явные смещения из коммитов, писем, EXIF и др. + оценка пояса по часам активности (сон — 1–7 утра)."""
    offs, hours, where = collections.Counter(), collections.Counter(), collections.defaultdict(set)
    for s in store.sources(case_id):
        if s.get("kind") != "tool":
            continue
        data = store.snapshot_bytes(s)
        if not data:
            continue
        txt = data.decode("utf-8", "replace")
        if entity and entity.lower() not in txt.lower():
            continue
        for m in OFFSET.finditer(txt):
            if m.group(3):
                o = m.group(3)
                off = f"{o[:3]}:{o[3:]}"
            else:
                off = f"{m.group(1)}:{m.group(2)}"
            if off in ("+00:00", "-00:00"):
                continue
            offs[off] += 1
            where[off].add(str(s.get("tool")))
        for m in UTC_TS.finditer(txt):
            hours[int(m.group(4))] += 1
    guess, total = None, sum(hours.values())
    if total >= 20:
        sleep_w = {0: .5, 1: 1, 2: 2, 3: 3, 4: 3, 5: 2, 6: 1, 7: .5}      # сон глубже всего около 3–4 утра
        best = None
        for shift in range(-11, 15):
            score = sum(w * hours[(h - shift) % 24] for h, w in sleep_w.items())
            if best is None or score < best[0] - 1e-9:
                best = (score, shift)
        night = sum(hours[(h - best[1]) % 24] for h in range(1, 7))
        guess = {"Вероятный пояс": f"UTC{best[1]:+d}", "Активности ночью (1–7 местного), %": round(100 * night / total),
                 "Событий учтено": total}
    return {"Явные смещения времени": [{"Смещение": k, "Раз": v, "Откуда": sorted(where[k])[:6]} for k, v in offs.most_common(8)],
            "По ритму активности": guess or "мало событий с временем (нужно хотя бы 20)",
            "Часы активности (UTC)": {f"{h:02d}": hours[h] for h in range(24) if hours[h]},
            "Вывод": (f"Чаще всего встречается смещение {offs.most_common(1)[0][0]}" if offs else "Явных смещений нет")
            + (f"; ритм указывает на {guess['Вероятный пояс']}" if guess else ""),
            "Как читать": "Явное смещение (коммит, письмо, EXIF) — сильнее ритма. Совпадение обоих — серьёзная опора."}


# ======================================================================= детектор фермы
DATE = re.compile(r"\b(20\d\d|19\d\d)-(\d\d)-(\d\d)")
TRACK_ID = re.compile(r"\b(UA-\d{4,10}-\d{1,4}|G-[A-Z0-9]{8,12}|GTM-[A-Z0-9]{5,9}|ca-pub-\d{10,20}|AW-\d{6,12})\b")


def farm(store, case_id):
    ents = store.entities(case_id)
    accs = [e for e in ents if e["type"] == "account"]
    doms = [e for e in ents if e["type"] == "domain"]
    groups = []
    stems = collections.defaultdict(list)
    for e in accs:
        nick = e["value"].split(":", 1)[-1].lower()
        stem = re.sub(r"[\d_.-]+$", "", nick)
        if len(stem) >= 3 and stem != nick:
            stems[stem].append(e["value"])
    for st, lst in stems.items():
        if len(lst) >= 3:
            groups.append({"Признак": f"ники по одному шаблону «{st}…»", "Объекты": lst[:20], "Вес": min(40, 10 * len(lst))})
    created = collections.defaultdict(list)
    for s in store.sources(case_id):
        if s.get("kind") != "tool":
            continue
        data = store.snapshot_bytes(s)
        if not data:
            continue
        try:
            payload = json.loads(data.decode("utf-8", "replace"))
        except ValueError:
            continue
        res = payload.get("result", payload) if isinstance(payload, dict) else {}
        if not isinstance(res, dict):
            continue
        for k in ("Создан", "created", "created_at", "creation_date", "Дата регистрации", "Зарегистрирован"):
            v = res.get(k)
            m = DATE.search(str(v or ""))
            if m:
                created[m.group(0)].append(f"{s.get('tool')}: {s.get('query')}")
                break
    days = sorted(created)
    for i, d in enumerate(days):
        win = [x for x in days[i:] if (time.mktime(time.strptime(x, "%Y-%m-%d")) - time.mktime(time.strptime(d, "%Y-%m-%d"))) <= 3 * 86400]
        objs = [o for x in win for o in created[x]]
        if len(objs) >= 3:
            groups.append({"Признак": f"созданы в пределах трёх дней ({win[0]} — {win[-1]})", "Объекты": objs[:20], "Вес": min(45, 12 * len(objs))})
            break
    trackers = collections.defaultdict(set)
    for s in store.sources(case_id):
        if s.get("kind") == "tool":
            continue
        data = store.snapshot_bytes(s)
        if not data:
            continue
        host = P.host_of(s["final_url"] or s["url"])
        for t in set(TRACK_ID.findall(data.decode("utf-8", "replace"))):
            trackers[t if isinstance(t, str) else t[0]].add(host)
    for t, hosts in trackers.items():
        if len(hosts) >= 2:
            groups.append({"Признак": f"общий счётчик {t} на разных сайтах", "Объекты": sorted(hosts)[:20], "Вес": 40})
    score = min(100, sum(g["Вес"] for g in groups))
    return {"Аккаунтов": len(accs), "Доменов": len(doms), "Оценка «одна сеть», %": score,
            "Вывод": "похоже на одну сеть" if score >= 60 else "есть признаки координации" if score >= 30 else "явных признаков сети нет",
            "Признаки": groups,
            "Как читать": "Каждый признак по отдельности бывает случайным; вес растёт, когда сходятся несколько независимых."}


# ======================================================================= белые пятна
def blind_spots(store, case_id):
    import provenio_analysis as AN
    spots = []
    for e in store.entities(case_id):
        if len(e["sources"]) == 1 and e["type"] in ("email", "phone", "person", "account", "domain"):
            spots.append({"Что": f"{e['type']}: {e['value']}", "Почему": "только один источник", "Как закрыть": "найдите независимое подтверждение"})
    titles = {str(c["id"]): c["title"] for c in store.chain(case_id)}
    for sid, w in AN.conclusion_weights(store, case_id).items():
        for weak in w.get("Слабые места", [])[:2]:
            spots.append({"Что": f"вывод «{titles.get(sid, sid)[:70]}»", "Почему": weak, "Как закрыть": "добавьте опору в цепочку"})
    srcs = store.sources(case_id)
    atts = store.attachments(case_id)
    for s in srcs:
        if s.get("kind") != "tool" and str(s["status"]).startswith("OK") and not any(a["kind"] == "screenshot" for a in atts.get(s["id"], [])):
            spots.append({"Что": f"источник #{s['id']}", "Почему": "нет скриншота страницы", "Как закрыть": "«Снять экран» или «Протокол осмотра»"})
    dates = sorted(d for d in (P.parse_date(ev["date"]) for ev in store.timeline(case_id)) if d)
    for a, b in zip(dates, dates[1:]):
        try:
            gap = (time.mktime(time.strptime(b[:10], "%Y-%m-%d")) - time.mktime(time.strptime(a[:10], "%Y-%m-%d"))) / 86400
        except ValueError:
            continue
        if gap > 365:
            spots.append({"Что": f"хронология {a[:10]} — {b[:10]}", "Почему": f"провал {int(gap)} дней без событий", "Как закрыть": "архивы и реестры за этот период"})
    ai = [x for x in store.ai_logs(case_id) if not x["reviewed"]]
    if ai:
        spots.append({"Что": f"ИИ-ответы: {len(ai)}", "Почему": "не проверены человеком", "Как закрыть": "отметьте в журнале ИИ"})
    order = {"нет скриншота страницы": 3, "только один источник": 4}
    spots.sort(key=lambda x: order.get(x["Почему"], 1 if x["Что"].startswith("вывод") else 2))
    return {"Пятен": len(spots), "Список": spots[:120]}


# ======================================================================= послужной список источника
def track_record(store):
    """По всем кейсам: сколько раз сайт использовался, отбрасывался, участвовал в противоречиях, средняя оценка аналитиков."""
    stat = collections.defaultdict(lambda: {"использован": 0, "отброшен": 0, "противоречий": 0, "оценки": []})
    for c in store.cases():
        cid = c["id"]
        dropped = {m["ref_id"] for m in store.marks(cid) if m["kind"] == "source" and m["status"] == "discarded"}
        srcs = {s["id"]: s for s in store.sources(cid) if s.get("kind") != "tool"}
        for s in srcs.values():
            h = P.host_of(s["final_url"] or s["url"])
            stat[h]["использован"] += 1
            stat[h]["оценки"].append(s["reliability"])
            if s["id"] in dropped:
                stat[h]["отброшен"] += 1
        try:
            for x in P.contradictions(store, cid):
                for sid in x.get("Источники", []):
                    if sid in srcs:
                        stat[P.host_of(srcs[sid]["final_url"] or srcs[sid]["url"])]["противоречий"] += 1
        except Exception:   # noqa: BLE001
            pass
    rows = []
    for h, v in stat.items():
        avg = sum(v["оценки"]) / len(v["оценки"])
        bad = (v["отброшен"] + v["противоречий"]) / max(1, v["использован"])
        sug = max(1, min(5, round(avg - 2 * bad)))
        rows.append({"Сайт": h, "Использован": v["использован"], "Отброшен": v["отброшен"], "Противоречий": v["противоречий"],
                     "Средняя оценка": round(avg, 1), "Предлагаемая надёжность": sug})
    rows.sort(key=lambda r: (-r["Использован"], r["Сайт"]))
    return {"Сайтов": len(rows), "Таблица": rows[:300],
            "Как читать": "Предложение = средняя оценка аналитиков минус штраф за отброшенные опоры и противоречия по всем кейсам."}


def suggest_reliability(store, host):
    for r in track_record(store)["Таблица"]:
        if r["Сайт"] == host:
            return r
    return None
