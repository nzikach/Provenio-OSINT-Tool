"""3.5: аналитика выводов.

- вес вывода: на сколько независимых источников он опирается и что в нём слабо;
- шкала вероятностей ICD 203 (стандарт аналитики разведсообщества США) и подсказки к расплывчатым словам;
- стилометрия: похож ли стиль двух и более текстов (один ли автор);
- сравнение ритма активности двух аккаунтов (одни и те же часы, сон, «перекличка»);
- чек-лист когнитивных искажений с автоматическими подсказками по кейсу.
"""
import datetime as dt
import math
import re
from collections import Counter

import provenio as P
import provenio_tools as T

# ================================================================= ICD 203
ICD_SCALE = [("p01", "почти исключено", "1–5%"), ("p05", "очень маловероятно", "5–20%"), ("p20", "маловероятно", "20–45%"),
             ("p45", "примерно равновероятно", "45–55%"), ("p55", "вероятно", "55–80%"),
             ("p80", "очень вероятно", "80–95%"), ("p95", "почти наверняка", "95–99%")]
ICD_CONF = {"low": "низкая", "mid": "умеренная", "high": "высокая"}
VAGUE = {"возможно": "укажите вероятность по шкале", "может быть": "укажите вероятность по шкале",
         "скорее всего": "«вероятно» (55–80%) или «очень вероятно» (80–95%)?",
         "очевидно": "что именно это доказывает? назовите источник",
         "несомненно": "«почти наверняка» (95–99%) — абсолютной уверенности в OSINT не бывает",
         "наверняка": "«почти наверняка» (95–99%)?", "явно": "на чём основано?", "конечно": "на чём основано?",
         "вроде": "укажите вероятность по шкале", "похоже": "«вероятно»? укажите основание",
         "предположительно": "укажите вероятность и уверенность", "100%": "в OSINT честнее «почти наверняка»",
         "доказано": "доказано чем? укажите источники", "известно, что": "кому и откуда известно?"}


def icd_phrase(p, conf):
    s = next((x for x in ICD_SCALE if x[0] == p), None)
    if not s:
        return ""
    return f"{s[1].capitalize()} ({s[2]})" + (f", уверенность {ICD_CONF[conf]}" if conf in ICD_CONF else "")


def vague_words(text):
    low = (text or "").lower()
    return [{"Слово": w, "Совет": tip} for w, tip in VAGUE.items() if re.search(r"(?<!\w)" + re.escape(w) + r"(?!\w)", low)]


# ================================================================= вес вывода
def conclusion_weights(store, case_id):
    chain = store.chain(case_id)
    by_id = {s["id"]: s for s in chain}
    srcs = {s["id"]: s for s in store.sources(case_id)}
    ents = {e["id"]: e for e in store.entities(case_id)}
    dropped = {(m["kind"], m["ref_id"]) for m in store.marks(case_id) if m["status"] == "discarded"}
    icd = store.kv_get(case_id, "icd", {}) or {}
    rev = store.kv_get(case_id, "review", {}) or {}
    out = {}
    for c in chain:
        if c["kind"] != "conclusion":
            continue
        anc, p, seen = [], c.get("parent_id"), set()
        while p in by_id and p not in seen:
            seen.add(p)
            anc.append(by_id[p])
            p = by_id[p].get("parent_id")
        use_src, use_ent, drop = set(), set(), []
        for s in anc:
            ref = str(s.get("ref") or "")
            if not ref.isdigit():
                continue
            if s["kind"] in ("source", "tool") and int(ref) in srcs:
                use_src.add(int(ref))
                if ("source", int(ref)) in dropped:
                    drop.append(s["title"])
            elif s["kind"] == "entity" and int(ref) in ents:
                use_ent.add(int(ref))
                use_src |= {x["id"] for x in ents[int(ref)]["sources"]}
                if ("entity", int(ref)) in dropped:
                    drop.append(s["title"])
        lst = [srcs[i] for i in use_src if i in srcs]
        doms = {("инструмент " + s["tool"]) if s.get("kind") == "tool" else P.host_of(s["final_url"] or s["url"]) for s in lst}
        rel = sum(s["reliability"] for s in lst) / len(lst) if lst else 0
        best = max((ents[i]["confidence"] for i in use_ent), default=0)
        score = {0: 5, 1: 30, 2: 60}.get(len(doms), 80) + (rel - 3) * 5 * (1 if lst else 0) + (10 if best >= 70 else 0) - 25 * len(drop)
        score = int(max(0, min(100, round(score))))
        weak = []
        if not lst:
            weak.append("вывод не связан ни с одним источником — добавьте его продолжением шага-источника")
        elif len(doms) == 1:
            weak.append("все опоры с одного сайта или из одного инструмента — нужен независимый второй источник")
        if lst and rel < 3:
            weak.append(f"средняя надёжность источников {rel:.1f} из 5")
        if drop:
            weak.append("опирается на отброшенные зацепки: " + "; ".join(drop[:3]))
        if not any(s.get("kind") == "web" for s in lst) and lst:
            weak.append("только результаты инструментов — нет сохранённой страницы-первоисточника")
        w = icd.get(str(c["id"])) or {}
        out[str(c["id"])] = {"Вес": score, "Оценка": "сильный" if score >= 65 else "средний" if score >= 35 else "слабый",
                             "Источников": len(lst), "Независимых опор": len(doms), "Надёжность": round(rel, 1),
                             "Слабые места": weak, "p": w.get("p", ""), "conf": w.get("conf", ""),
                             "Формулировка": icd_phrase(w.get("p"), w.get("conf")),
                             "Расплывчатые слова": vague_words(c["title"] + " " + (c.get("note") or "")),
                             "Проверка": {k: v for k, v in (rev.get(str(c["id"])) or {}).items() if k != "history"}}
    return out


def set_icd(store, case_id, step_id, p=None, conf=None):
    d = store.kv_get(case_id, "icd", {}) or {}
    cur = d.setdefault(str(int(step_id)), {})
    if p is not None:
        if p and p not in dict((x[0], 1) for x in ICD_SCALE):
            raise ValueError("Неизвестная степень вероятности")
        cur["p"] = p
    if conf is not None:
        if conf and conf not in ICD_CONF:
            raise ValueError("Неизвестная степень уверенности")
        cur["conf"] = conf
    store.kv_set(case_id, "icd", d)
    store.audit("icd_set", f"case={case_id} step={step_id} {cur}")
    return cur


def conclusions_html(store, case):
    import html
    ws = conclusion_weights(store, case["id"])
    if not ws:
        return ""
    steps = {str(s["id"]): s for s in store.chain(case["id"])}
    e = html.escape
    rows = "".join(f"<tr><td>{e(steps[k]['title'])}</td><td>{e(v['Формулировка'] or 'не оценено')}</td>"
                   f"<td>{v['Вес']} ({v['Оценка']}), независимых опор: {v['Независимых опор']}</td>"
                   f"<td>{e('; '.join(v['Слабые места']) or '—')}</td><td>{e(_rev_text(v['Проверка']))}</td></tr>"
                   for k, v in ws.items() if k in steps)
    return ("<h2>Выводы: вероятность и вес</h2><p><small>Вероятность — по шкале ICD 203; вес — по числу независимых "
            "источников, их надёжности и отброшенным зацепкам.</small></p><table><tr><th>Вывод</th><th>Вероятность</th>"
            f"<th>Вес</th><th>Слабые места</th><th>Второй аналитик</th></tr>{rows}</table>")


def _rev_text(r):
    if not r or not r.get("status"):
        return "не проверено"
    return ("подтвердил " if r["status"] == "confirmed" else "возразил ") + f"{r.get('by', '')}, {r.get('ts', '')}" + \
        (f": {r['comment']}" if r.get("comment") else "")


# ================================================================= стилометрия
FUNC_WORDS = ("и в не на что с как а то по но это к у из за от так же бы для о все ли только уже вот его ее её мы вы они "
              "он она я ты был была было есть нет да или если когда чтобы потому тоже даже ещё еще очень просто "
              "the a an and of to in is it that for on with as was at by be this have from or not but are you i "
              "we they he she my your so just very also then than there what when which who").split()


def _blocks(q):
    parts = [b.strip() for b in re.split(r"\n\s*(?:-{3,}|={3,})\s*\n", "\n" + q + "\n") if b.strip()]
    out = []
    for i, b in enumerate(parts):
        lines = b.split("\n")
        label = lines[0][1:].strip() if lines[0].startswith("#") else f"Текст {i + 1}"
        body = "\n".join(lines[1:]) if lines[0].startswith("#") else b
        out.append((label, body))
    return out


def _style(t):
    words = re.findall(r"[^\W\d_]+", t.lower())
    sents = [s for s in re.split(r"[.!?…]+\s", t) if s.strip()]
    n = max(1, len(words))
    chars = max(1, len(t))
    letters = re.findall(r"[^\W\d_]", t)
    fw = Counter(w for w in words if w in FUNC_WORDS)
    grams = Counter(t.lower()[i:i + 3] for i in range(len(t) - 2))
    return {"words": n, "fw": {w: fw[w] / n for w in FUNC_WORDS}, "grams": grams,
            "m": {"Средняя длина предложения, слов": round(n / max(1, len(sents)), 1),
                  "Средняя длина слова": round(sum(map(len, words)) / n, 2),
                  "Многоточия на 1000 знаков": round(1000 * (t.count("...") + t.count("…")) / chars, 2),
                  "Скобки-смайлы «)» на 1000 знаков": round(1000 * len(re.findall(r"\)+(?=\s|$)", t)) / chars, 2),
                  "Длинное тире «—», доля": round(t.count("—") / max(1, t.count("—") + t.count(" - ")), 2),
                  "Буква «ё», доля от е/ё": round(t.lower().count("ё") / max(1, t.lower().count("ё") + t.lower().count("е")), 3),
                  "Восклицаний на 1000 знаков": round(1000 * t.count("!") / chars, 2),
                  "Вопросов на 1000 знаков": round(1000 * t.count("?") / chars, 2),
                  "Предложения со строчной буквы, доля": round(sum(1 for s in sents if s.strip()[:1].islower()) / max(1, len(sents)), 2),
                  "Латиница, доля букв": round(sum(1 for c in letters if c.isascii()) / max(1, len(letters)), 2),
                  "Эмодзи на 1000 знаков": round(1000 * len(re.findall(r"[\U0001F300-\U0001FAFF☀-➿]", t)) / chars, 2),
                  "Двойные пробелы на 1000 знаков": round(1000 * t.count("  ") / chars, 2)}}


def _cos(a, b):
    keys = set(a) | set(b)
    dot = sum(a.get(k, 0) * b.get(k, 0) for k in keys)
    na, nb = math.sqrt(sum(v * v for v in a.values())), math.sqrt(sum(v * v for v in b.values()))
    return dot / (na * nb) if na and nb else 0.0


def stylometry(p):
    """Похож ли стиль текстов (один ли автор). Тексты разделяйте строкой «---»; первая строка «# имя» — подпись.
    Сравниваются служебные слова, буквенные триграммы и привычки: многоточия, скобки, тире, «ё», эмодзи."""
    blocks = _blocks(p.get("q", ""))
    if len(blocks) < 2:
        raise ValueError("Нужно минимум два текста, разделённых строкой ---")
    st = [(l, _style(b)) for l, b in blocks[:8]]
    short = [l for l, s in st if s["words"] < 60]
    pairs = []
    for i in range(len(st)):
        for j in range(i + 1, len(st)):
            (la, a), (lb, b) = st[i], st[j]
            fw = _cos(a["fw"], b["fw"])
            gr = _cos({k: v for k, v in a["grams"].items() if v > 1}, {k: v for k, v in b["grams"].items() if v > 1})
            ma, mb = a["m"], b["m"]
            diffs = sum(min(1, abs(ma[k] - mb[k]) / (abs(ma[k]) + abs(mb[k]) + 1e-9)) for k in ma) / len(ma)
            score = round(100 * (0.4 * fw + 0.35 * gr + 0.25 * (1 - diffs)))
            common = [k for k in ma if ma[k] > 0 and mb[k] > 0 and abs(ma[k] - mb[k]) / (ma[k] + mb[k]) < 0.25
                      and k not in ("Средняя длина слова", "Средняя длина предложения, слов")]
            pairs.append({"Тексты": f"{la} ↔ {lb}", "Сходство, %": score,
                          "Вывод": "очень похожий стиль" if score >= 80 else "похожий стиль" if score >= 65 else "стиль различается",
                          "Общие привычки": common})
    return {"Сравнение": sorted(pairs, key=lambda x: -x["Сходство, %"]),
            "Признаки текстов": {l: s["m"] | {"Слов": s["words"]} for l, s in st},
            "Мало текста": short or "нет",
            "Подсказка": "Стилометрия — косвенный довод, а не доказательство. Нужно 300+ слов на автора; "
                         "сравнивайте тексты одного жанра (посты с постами, письма с письмами)."}


# ================================================================= ритм двух аккаунтов
_TS = re.compile(r"(\d{4}-\d{2}-\d{2})[ T](\d{1,2}):(\d{2})(?::(\d{2}))?(?:\.\d+)?\s*(Z|[+-]\d{2}:?\d{2})?|(?<!\d)(1[0-9]{9})(?!\d)")


def _times(block):
    out = []
    for m in _TS.finditer(block):
        if m.group(6):
            out.append(dt.datetime.fromtimestamp(int(m.group(6)), dt.timezone.utc))
            continue
        d = dt.datetime.fromisoformat(f"{m.group(1)}T{int(m.group(2)):02d}:{m.group(3)}:{m.group(4) or '00'}")
        tz = m.group(5)
        if tz and tz != "Z":
            sign = 1 if tz[0] == "+" else -1
            hh, mm = int(tz[1:3]), int(tz[-2:])
            d = d.replace(tzinfo=dt.timezone(sign * dt.timedelta(hours=hh, minutes=mm)))
        else:
            d = d.replace(tzinfo=dt.timezone.utc)
        out.append(d.astimezone(dt.timezone.utc))
    return sorted(out)


def _quiet(hist):
    best, start = 0, 0
    for s in range(24):
        n = 0
        while n < 24 and hist[(s + n) % 24] == 0:
            n += 1
        if n > best:
            best, start = n, s
    return best, start


def rhythm_compare(p):
    """Сравнение времени активности двух аккаунтов (UTC): часы, «сон», дни недели и перекличка —
    как часто один пишет сразу после другого. Два блока дат, разделённых «---»."""
    blocks = _blocks(p.get("q", ""))
    if len(blocks) != 2:
        raise ValueError("Нужно два блока дат, разделённых строкой ---")
    (la, ta), (lb, tb) = [(l, _times(b)) for l, b in blocks]
    if len(ta) < 10 or len(tb) < 10:
        raise ValueError(f"Мало отметок времени: {len(ta)} и {len(tb)} (нужно хотя бы по 10)")
    ha, hb = [0] * 24, [0] * 24
    for t in ta:
        ha[t.hour] += 1
    for t in tb:
        hb[t.hour] += 1
    wa, wb = Counter(t.weekday() for t in ta), Counter(t.weekday() for t in tb)
    sim_h = _cos(dict(enumerate(ha)), dict(enumerate(hb)))
    sim_w = _cos(dict(wa), dict(wb))
    qa, qb = _quiet(ha), _quiet(hb)
    # перекличка: ответ другого аккаунта в пределах 10 минут
    j, near, same = 0, 0, 0
    for t in ta:
        while j < len(tb) and tb[j] < t - dt.timedelta(minutes=10):
            j += 1
        k = j
        while k < len(tb) and tb[k] <= t + dt.timedelta(minutes=10):
            near += 1
            if abs((tb[k] - t).total_seconds()) < 60:
                same += 1
            k += 1
    span_a = (ta[-1] - ta[0]).total_seconds() or 1
    expected = len(ta) * len(tb) * 1200 / max(span_a, (tb[-1] - tb[0]).total_seconds() or 1)
    overlap = max(ta[0], tb[0]) <= min(ta[-1], tb[-1])
    verdict = ("ритм почти совпадает — возможен один человек или одна смена операторов" if sim_h >= 0.85 and abs(qa[1] - qb[1]) <= 2
               else "ритм похож" if sim_h >= 0.7 else "ритм различается")
    hours = lambda h: " ".join(f"{i:02d}:{'█' * round(8 * v / max(h))}" for i, v in enumerate(h) if v)
    return {"Вывод": verdict, "Сходство по часам, %": round(100 * sim_h), "Сходство по дням недели, %": round(100 * sim_w),
            la: {"Отметок": len(ta), "Период": f"{ta[0]:%Y-%m-%d} — {ta[-1]:%Y-%m-%d}",
                 "Тишина (сон), UTC": f"{qa[1]:02d}:00, {qa[0]} ч", "Часы": hours(ha)},
            lb: {"Отметок": len(tb), "Период": f"{tb[0]:%Y-%m-%d} — {tb[-1]:%Y-%m-%d}",
                 "Тишина (сон), UTC": f"{qb[1]:02d}:00, {qb[0]} ч", "Часы": hours(hb)},
            "Периоды пересекаются": overlap,
            "Ответов друг другу в пределах 10 минут": near,
            "Ожидалось бы случайно": round(expected, 1),
            "Одновременных (разница < 1 мин)": same,
            "Подсказка": ("Один человек редко пишет с двух аккаунтов в одну и ту же минуту, но часто — один за другим. "
                          "Много ответов в пределах 10 минут при почти нуле одновременных — признак одного оператора."
                          + ("" if overlap else " Периоды не пересекаются — перекличку оценить нельзя."))}


# ================================================================= когнитивные искажения
BIASES = [
    ("confirmation", "Предвзятость подтверждения", "Ищете ли вы факты, которые опровергают вашу версию, а не только подтверждают её?"),
    ("anchoring", "Якорение", "Не держитесь ли вы за первую версию только потому, что она появилась первой?"),
    ("alternatives", "Мало альтернатив", "Рассмотрены ли хотя бы три гипотезы, включая «это совпадение» и «это подделка»?"),
    ("single", "Один источник", "Подтверждены ли ключевые факты независимыми источниками, а не копиями одной публикации?"),
    ("vividness", "Яркость", "Не перевешивает ли эффектная деталь (фото, громкая цитата) скучные, но надёжные данные?"),
    ("mirror", "Зеркальное мышление", "Не приписываете ли вы людям в материалах свою логику и мотивы?"),
    ("satisficing", "Первое подходящее", "Не остановились ли вы на первом объяснении, которое «подошло»?"),
    ("sunk", "Невозвратные затраты", "Не продолжаете ли вы версию из-за потраченного на неё времени?"),
    ("groupthink", "Групповое мышление", "Смотрел ли выводы человек, не участвовавший в расследовании?"),
    ("automation", "Доверие инструментам", "Проверены ли вручную результаты инструментов и ИИ, на которые опираются выводы?"),
]


def bias_check(store, case_id):
    ans = store.kv_get(case_id, "bias", {}) or {}
    marks = store.marks(case_id)
    ach, _ = store.ach_get(case_id)
    hyps = len((ach or {}).get("hyps") or [])
    ents = store.entities(case_id)
    srcs = [s for s in store.sources(case_id) if s.get("kind") == "web"]
    doms = Counter(P.host_of(s["final_url"] or s["url"]) for s in srcs)
    top = doms.most_common(1)[0] if doms else ("", 0)
    one_src = sum(1 for e in ents if len({P.host_of(s["url"]) for s in e["sources"]}) == 1)
    ai = store.ai_logs(case_id)
    tools = sum(1 for s in store.sources(case_id) if s.get("kind") == "tool")
    auto = {
        "confirmation": "ничего не отброшено — похоже, опровержения не искали" if not any(m["status"] == "discarded" for m in marks) else "",
        "alternatives": f"в матрице гипотез {hyps} — мало" if hyps < 3 else "",
        "satisficing": "матрица гипотез не заполнена" if not hyps else "",
        "single": f"у {one_src} из {len(ents)} находок опора на один сайт" if ents and one_src / len(ents) > 0.6 else "",
        "vividness": f"{round(100 * top[1] / len(srcs))}% страниц — с одного сайта ({top[0]})" if srcs and top[1] / len(srcs) > 0.5 and len(srcs) >= 3 else "",
        "automation": (f"ИИ использован {len(ai)} раз, проверено {sum(1 for x in ai if x['reviewed'])}" if ai and not all(x["reviewed"] for x in ai)
                       else f"результатов инструментов: {tools}, отметок «проверено»: {sum(1 for m in marks if m['status'] == 'reviewed')}"
                       if tools > 5 and not any(m["status"] == "reviewed" for m in marks) else ""),
    }
    rows = [{"key": k, "Искажение": n, "Вопрос": q, "Сигнал": auto.get(k, ""), "Ответ": (ans.get(k) or {}).get("a", ""),
             "Заметка": (ans.get(k) or {}).get("note", "")} for k, n, q in BIASES]
    return {"items": rows, "signals": sum(1 for r in rows if r["Сигнал"] and r["Ответ"] != "ok"),
            "answered": sum(1 for r in rows if r["Ответ"])}


def bias_set(store, case_id, key, answer=None, note=None):
    if key not in {k for k, _, _ in BIASES}:
        raise ValueError("Неизвестный пункт")
    d = store.kv_get(case_id, "bias", {}) or {}
    cur = d.setdefault(key, {})
    if answer is not None:
        if answer not in ("", "ok", "risk"):
            raise ValueError("Ответ: ok, risk или пусто")
        cur["a"] = answer
    if note is not None:
        cur["note"] = str(note)[:1000]
    store.kv_set(case_id, "bias", d)
    return bias_check(store, case_id)


TOOLS = {"stylometry": stylometry, "rhythm_compare": rhythm_compare}
T.TOOLS.update(TOOLS)
