"""3.5: проверка фото и видео.

- признаки ИИ-генерации по метаданным: C2PA, IPTC digitalSourceType, параметры генераторов в PNG,
  названия генераторов, отсутствие данных камеры, типичные размеры кадра (пиксельный спектр — в окне «Проверка фото»);
- снимки Sentinel-2 до и после даты (каталог Element 84 Earth Search, без ключа);
- поиск первого появления картинки или фразы;
- профиль горизонта по рельефу (Open-Meteo Elevation) — сверка с горами на фото;
- карточка проверки медиа «5W» (хранится в кейсе).
"""
import base64
import datetime as dt
import json
import math
import re
import struct
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib

import provenio_tools as T

# ================================================================= признаки ИИ-генерации
GENERATORS = ("midjourney", "stable diffusion", "stablediffusion", "sdxl", "dall-e", "dall·e", "dalle", "openai",
              "chatgpt", "firefly", "imagen", "gemini", "nano banana", "flux.1", "black forest labs", "leonardo.ai",
              "ideogram", "novelai", "comfyui", "automatic1111", "invokeai", "fooocus", "runway", "sora", "kling",
              "grok", "aurora", "bing image creator", "microsoft designer", "dreamstudio", "nightcafe", "playground ai",
              "krea", "recraft", "hailuo", "pika", "luma")
TYPICAL_AI_SIZES = {(512, 512), (768, 768), (1024, 1024), (2048, 2048), (1024, 1792), (1792, 1024), (1344, 768),
                    (768, 1344), (1216, 832), (832, 1216), (1152, 896), (896, 1152), (1536, 1024), (1024, 1536),
                    (1456, 816), (816, 1456), (1536, 640), (640, 1536), (1408, 768), (768, 1408)}


def _load(p, limit=30_000_000):
    if p.get("file"):
        return base64.b64decode(p["file"]), p.get("filename") or "файл"
    url = p.get("q", "").strip()
    if not re.match(r"^https?://", url, re.I):
        raise ValueError("Укажите URL картинки или выберите файл")
    _, _, final, data = T._get(url, headers={"User-Agent": T.BROWSER_UA}, timeout=60, max_bytes=limit)
    return data, final


def _meta_region(data):
    """Только служебные части файла (без сжатых пикселей) — чтобы не ловить случайные совпадения."""
    if data[:3] == b"\xff\xd8\xff":
        out, i = [], 2
        while i + 4 <= len(data) and data[i] == 0xFF:
            mk = data[i + 1]
            if mk in (0xD9, 0xDA):
                break
            ln = struct.unpack(">H", data[i + 2:i + 4])[0]
            out.append(data[i + 4:i + 2 + ln])
            i += 2 + ln
        return b"".join(out) + data[-4096:]
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        out, i = [], 8
        while i + 8 <= len(data):
            ln, typ = struct.unpack(">I4s", data[i:i + 8])
            if typ != b"IDAT":
                out.append(typ + data[i + 8:i + 8 + ln])
            i += 12 + ln
        return b"".join(out)
    return data[:65536] + data[-65536:]


def png_text(data):
    """Текстовые блоки PNG: tEXt, zTXt, iTXt (здесь Automatic1111 и ComfyUI пишут промпт и параметры)."""
    out, i = {}, 8
    while i + 8 <= len(data):
        ln, typ = struct.unpack(">I4s", data[i:i + 8])
        body = data[i + 8:i + 8 + ln]
        try:
            if typ == b"tEXt":
                k, v = body.split(b"\0", 1)
                out[k.decode("latin-1")] = v.decode("latin-1")
            elif typ == b"zTXt":
                k, v = body.split(b"\0", 1)
                out[k.decode("latin-1")] = zlib.decompress(v[1:]).decode("latin-1")
            elif typ == b"iTXt":
                k, rest = body.split(b"\0", 1)
                comp = rest[0]
                rest = rest[2:].split(b"\0", 2)[2]
                out[k.decode("latin-1")] = (zlib.decompress(rest) if comp else rest).decode("utf-8", "replace")
        except (ValueError, IndexError, zlib.error):
            pass
        if typ == b"IEND":
            break
        i += 12 + ln
    return out


def image_size(data):
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return struct.unpack(">II", data[16:24])
    if data[:3] == b"\xff\xd8\xff":
        i = 2
        while i + 9 < len(data) and data[i] == 0xFF:
            mk = data[i + 1]
            ln = struct.unpack(">H", data[i + 2:i + 4])[0]
            if mk in (0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF):
                h, w = struct.unpack(">HH", data[i + 5:i + 9])
                return w, h
            i += 2 + ln
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        if data[12:16] == b"VP8X":
            return 1 + int.from_bytes(data[24:27], "little"), 1 + int.from_bytes(data[27:30], "little")
        if data[12:16] == b"VP8 ":
            w, h = struct.unpack("<HH", data[26:30])
            return w & 0x3FFF, h & 0x3FFF
    return None


def c2pa_info(data):
    if b"c2pa" not in data and b"jumb" not in data:
        return None
    info = {"Манифест C2PA": "есть"}
    i = data.find(b"claim_generator")
    if i >= 0:
        j = i + len(b"claim_generator")
        hb = data[j] if j < len(data) else 0
        if 0x60 <= hb <= 0x77:          # CBOR: короткая текстовая строка
            gen = data[j + 1:j + 1 + hb - 0x60]
        elif hb == 0x78 and j + 1 < len(data):
            gen = data[j + 2:j + 2 + data[j + 1]]
        else:
            m = re.match(rb"[^\x20-\x7e]{0,12}([\x20-\x7e]{3,60})", data[j:j + 80])
            gen = m.group(1) if m else b""
        if gen:
            info["Создан программой"] = gen.decode("utf-8", "replace").strip(" \"'")
    acts = sorted({a.decode() for a in re.findall(rb"c2pa\.(created|edited|opened|placed|converted|cropped|resized|"
                                                  rb"color_adjustments|drawing|filtered|published|transcoded)", data)})
    if acts:
        info["Действия"] = ", ".join(acts)
    m = re.search(rb"digitalsourcetype/([A-Za-z]+)", data, re.I)
    if m:
        info["Тип источника"] = m.group(1).decode()
    m = re.search(rb"(?:issuer|organization)[^\x20-\x7e]{0,6}([\x20-\x7e]{3,80})", data)
    if m:
        info["Подписал"] = m.group(1).decode("latin-1").strip(" \"'")
    return info


def ai_image_signals(p):
    """Признаки того, что картинку создала нейросеть, по метаданным файла. Отсутствие признаков
    не доказывает подлинность: метаданные легко удалить, а соцсети стирают их при загрузке."""
    import provenio_osint as O
    data, name = _load(p)
    meta_raw = _meta_region(data)
    low = meta_raw.lower()
    strong, weak, against = [], [], []
    c2 = c2pa_info(data)
    if c2:
        src = (c2.get("Тип источника") or "").lower()
        gen = (c2.get("Создан программой") or "").lower()
        if "trainedalgorithmic" in src or any(g in gen for g in GENERATORS):
            strong.append(f"C2PA: изображение создано генератором ({c2.get('Создан программой') or c2.get('Тип источника')})")
        else:
            weak.append("Есть манифест C2PA — откройте его на contentcredentials.org/verify, чтобы увидеть историю правок")
    if b"compositewithtrainedalgorithmicmedia" in low:
        strong.append("IPTC: изображение — монтаж с участием ИИ (compositeWithTrainedAlgorithmicMedia)")
    elif b"trainedalgorithmicmedia" in low:
        strong.append("IPTC: изображение создано ИИ (digitalSourceType = trainedAlgorithmicMedia)")
    texts = png_text(data) if data[:8] == b"\x89PNG\r\n\x1a\n" else {}
    for k in ("parameters", "prompt", "workflow", "invokeai_metadata", "sd-metadata", "Dream"):
        if k in texts:
            strong.append(f"PNG содержит блок «{k}» — так сохраняют картинки Stable Diffusion / ComfyUI / InvokeAI")
    found = sorted({g for g in GENERATORS if g.encode() in low or any(g in str(v).lower() for v in texts.values())})
    if found:
        (strong if not strong else weak).append("В метаданных упомянут генератор: " + ", ".join(found))
    fm = O.file_meta({"file": base64.b64encode(data).decode(), "filename": name})
    md = fm.get("metadata") or {}
    cam = " ".join(str(md.get(k, "")) for k in ("Make", "Model")).strip()
    exposure = [k for k in ("ExposureTime", "FNumber", "ISOSpeedRatings", "FocalLength", "LensModel") if k in md]
    if cam and len(exposure) >= 2:
        against.append(f"Есть данные камеры: {cam}, параметры съёмки ({', '.join(exposure)})")
    elif not cam:
        weak.append("Нет данных о камере (бывает и у настоящих фото после соцсетей и мессенджеров)")
    size = image_size(data)
    if size and tuple(size) in TYPICAL_AI_SIZES:
        weak.append(f"Размер {size[0]}×{size[1]} — типичный для генераторов")
    elif size and size[0] % 64 == 0 and size[1] % 64 == 0 and max(size) <= 2048:
        weak.append(f"Обе стороны кратны 64 ({size[0]}×{size[1]}) — так работают диффузионные модели")
    if fm.get("gps"):
        against.append("Есть GPS-координаты съёмки")
    nocam = sum(1 for w in weak if w.startswith("Нет данных о камере"))
    verdict = ("есть явные метки ИИ-генерации" if strong else
               "только косвенные признаки — нужна ручная проверка" if len(weak) > nocam and not against else
               "явных признаков генерации нет")
    return {"Файл": name, "Вывод": verdict, "Явные признаки": strong, "Косвенные признаки": weak,
            "Говорит против генерации": against, "C2PA": c2 or "нет", "Размер кадра": f"{size[0]}×{size[1]}" if size else "—",
            "Камера": cam or "—", "Текстовые блоки PNG": {k: v[:600] for k, v in texts.items()} or "нет",
            "SHA-256": fm.get("sha256"),
            "Подсказка": "Метаданные легко стереть. Посмотрите и на изображение: руки, текст, отражения, тени, "
                         "повторяющиеся узоры. Спектр пикселей — в окне «Анализ → Проверка фото»."}


# ================================================================= Sentinel-2 до и после
def _stac(lat, lon, start, end, desc, limit=4):
    body = {"collections": ["sentinel-2-l2a"], "intersects": {"type": "Point", "coordinates": [lon, lat]},
            "datetime": f"{start}T00:00:00Z/{end}T23:59:59Z", "limit": limit,
            "query": {"eo:cloud_cover": {"lt": 35}},
            "sortby": [{"field": "properties.datetime", "direction": "desc" if desc else "asc"}]}
    req = urllib.request.Request("https://earth-search.aws.element84.com/v1/search", data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json", "User-Agent": T.UA})
    with T._open(req, 40) as r:
        return json.loads(r.read(3_000_000)).get("features", [])


def _parse_point_date(q):
    m = re.search(r"(-?\d{1,2}(?:\.\d+)?)\s*[,; ]\s*(-?\d{1,3}(?:\.\d+)?)(?:\s+(\d{4}-\d{2}-\d{2}))?", q or "")
    if not m:
        raise ValueError("Формат: «широта, долгота ГГГГ-ММ-ДД», например «50.45, 30.52 2024-03-10»")
    lat, lon = float(m.group(1)), float(m.group(2))
    if not (-90 <= lat <= 90 and -180 <= lon <= 180):
        raise ValueError("Координаты вне диапазона")
    day = dt.date.fromisoformat(m.group(3)) if m.group(3) else None
    return lat, lon, day


def sat_compare(p):
    """Спутниковые снимки Sentinel-2 (10 м/пиксель) ближайшие до и после даты события + ссылки
    на Copernicus Browser, NASA Worldview, Esri Wayback и Google Earth."""
    lat, lon, day = _parse_point_date(p["q"])
    day = day or dt.date.today()
    job = p.get("_job") or T.Job()
    job.note("Ищу снимки до даты…")
    before = _stac(lat, lon, (day - dt.timedelta(days=120)).isoformat(), day.isoformat(), True)
    job.note("Ищу снимки после даты…")
    after = _stac(lat, lon, (day + dt.timedelta(days=1)).isoformat(), (day + dt.timedelta(days=120)).isoformat(), False) \
        if day < dt.date.today() else []

    def scene(f, preview=False):
        pr = f.get("properties", {})
        d = (pr.get("datetime") or "")[:10]
        out = {"Дата": d, "Облачность, %": round(pr.get("eo:cloud_cover", 0), 1), "Снимок": f.get("id"),
               "Превью": (f.get("assets", {}).get("thumbnail") or {}).get("href"),
               "Открыть в Copernicus": f"https://browser.dataspace.copernicus.eu/?zoom=15&lat={lat}&lng={lon}"
                                       f"&fromTime={d}T00%3A00%3A00.000Z&toTime={d}T23%3A59%3A59.999Z&datasetId=S2_L2A_CDAS"}
        if preview and out["Превью"]:
            try:
                _, _, _, img = T._get(out["Превью"], timeout=30, max_bytes=3_000_000)
                out["preview_b64"] = base64.b64encode(img).decode()
            except Exception:
                pass
        return out
    res = {"Точка": f"{lat}, {lon}", "Дата события": day.isoformat(),
           "До": [scene(f, i == 0) for i, f in enumerate(before)],
           "После": [scene(f, i == 0) for i, f in enumerate(after)],
           "NASA Worldview (ежедневно, 250 м)": f"https://worldview.earthdata.nasa.gov/?v={lon - 0.3},{lat - 0.2},{lon + 0.3},{lat + 0.2}&t={day.isoformat()}-T12%3A00%3A00Z",
           "Esri Wayback (история высокодетальных снимков)": f"https://livingatlas.arcgis.com/wayback/#mapCenter={lon}%2C{lat}%2C16",
           "Google Earth": f"https://earth.google.com/web/@{lat},{lon},500a,1500d,35y,0h,0t,0r",
           "Подсказка": "Сравните снимок до и после: следы пожара, разрушения, новые постройки, техника. "
                        "Sentinel-2 снимает каждую точку примерно раз в 5 дней; облачные снимки отброшены."}
    if not before and not after:
        res["Итог"] = "Безоблачных снимков рядом с датой не найдено — расширьте поиск в Copernicus Browser"
    return res


# ================================================================= первое появление
def earliest(p):
    """Где и когда картинка или фраза впервые появилась в сети: TinEye по дате индексации,
    Lens/Яндекс/Bing, первая копия в Wayback, дата в EXIF и заголовок Last-Modified."""
    q = p.get("q", "").strip()
    if not q:
        raise ValueError("Введите URL картинки или фразу")
    enc = urllib.parse.quote(q, safe="")
    if re.match(r"^https?://", q, re.I):
        out = {"Картинка": q,
               "TinEye: сначала самые старые": f"https://tineye.com/search?url={enc}&sort=crawl_date&order=asc",
               "Google Lens": f"https://lens.google.com/uploadbyurl?url={enc}",
               "Яндекс Картинки": f"https://yandex.ru/images/search?rpt=imageview&url={enc}",
               "Bing Visual Search": f"https://www.bing.com/images/search?view=detailv2&iss=sbi&q=imgurl:{enc}"}
        try:
            _, hdr, _, data = T._get(q, headers={"User-Agent": T.BROWSER_UA}, timeout=40, max_bytes=20_000_000)
            out["Сервер: Last-Modified"] = hdr.get("Last-Modified") or hdr.get("last-modified") or "не сообщает"
            import provenio_osint as O
            md = O.file_meta({"file": base64.b64encode(data).decode(), "filename": "img"}).get("metadata") or {}
            out["Дата съёмки в EXIF"] = md.get("DateTimeOriginal") or md.get("DateTime") or "нет"
        except Exception as e:
            out["Файл"] = f"не удалось скачать ({type(e).__name__})"
        try:
            _, _, _, cdx = T._get(f"https://web.archive.org/cdx/search/cdx?url={enc}&output=json&limit=1&fl=timestamp",
                                  timeout=30)
            rows = json.loads(cdx.decode() or "[]")[1:]
            out["Wayback: первая копия этого адреса"] = f"https://web.archive.org/web/{rows[0][0]}/{q}" if rows else "нет"
        except Exception:
            out["Wayback: первая копия этого адреса"] = "архив не ответил"
        out["Подсказка"] = ("TinEye с сортировкой по дате показывает самые ранние известные копии. "
                            "Если копия старше заявленного события — фото переиспользовано.")
        return out
    qq = urllib.parse.quote(f'"{q}"')
    return {"Фраза": q,
            "Google: точная фраза": f"https://www.google.com/search?q={qq}",
            "Google: до 2020 года": f"https://www.google.com/search?q={qq}+before%3A2020-01-01",
            "Яндекс: точная фраза": f"https://yandex.ru/search/?text={qq}",
            "X: по возрастанию времени (используйте until:)": f"https://x.com/search?q={qq}%20until%3A2020-01-01&f=live",
            "Reddit": f"https://www.reddit.com/search/?q={qq}&sort=new",
            "Telegram (через поисковик)": f"https://www.google.com/search?q={qq}+site%3At.me",
            "Подсказка": "Сдвигайте дату в операторах before: и until: назад, пока результаты не исчезнут — "
                         "так находится самое раннее появление."}


# ================================================================= профиль горизонта
_DIST_KM = (0.5, 1, 2, 3, 4, 6, 8, 11, 15, 20, 27, 35)   # 36 направлений × 12 = 432 точки: в пределах бесплатного лимита
R_EARTH = 6371.0


def _dest(lat, lon, az, km):
    la1, lo1, b, d = math.radians(lat), math.radians(lon), math.radians(az), km / R_EARTH
    la2 = math.asin(math.sin(la1) * math.cos(d) + math.cos(la1) * math.sin(d) * math.cos(b))
    lo2 = lo1 + math.atan2(math.sin(b) * math.sin(d) * math.cos(la1), math.cos(d) - math.sin(la1) * math.sin(la2))
    return round(math.degrees(la2), 5), round((math.degrees(lo2) + 540) % 360 - 180, 5)


def _elev(points):
    out = []
    for i in range(0, len(points), 100):
        part = points[i:i + 100]
        url = ("https://api.open-meteo.com/v1/elevation?latitude=" + ",".join(str(a) for a, _ in part)
               + "&longitude=" + ",".join(str(b) for _, b in part))
        for attempt in range(3):
            try:
                j = T._get_json(url, timeout=30)
                break
            except urllib.error.HTTPError as e:
                if e.code != 429:
                    raise
                if attempt == 2:
                    raise ConnectionError("Сервис высот Open-Meteo ограничил частоту запросов — повторите через минуту") from e
                time.sleep(20)
        out += j.get("elevation", [])
    return out


def horizon(p):
    """Линия горизонта из точки съёмки по цифровой модели рельефа (Copernicus DEM 90 м через Open-Meteo):
    угол над горизонтом и расстояние до самой высокой точки в каждом направлении. Сверьте с горами на фото."""
    lat, lon, _ = _parse_point_date(p["q"])
    m = re.search(r"(?:азимут|az|направление)\s*[:=]?\s*(\d{1,3})", p["q"], re.I)
    focus = int(m.group(1)) % 360 if m else None
    step = 10
    azs = list(range(0, 360, step))
    pts = [(lat, lon)] + [_dest(lat, lon, a, d) for a in azs for d in _DIST_KM]
    job = p.get("_job") or T.Job()
    job.note(f"Рельеф: {len(pts)} точек…")
    el = _elev(pts)
    if len(el) != len(pts):
        raise ConnectionError("Сервис высот вернул неполные данные")
    h0 = el[0] + 1.7
    prof, k = [], 1
    for a in azs:
        best = (-90.0, 0, 0)
        for d in _DIST_KM:
            h = el[k]
            k += 1
            drop = (d * 1000) ** 2 / (2 * R_EARTH * 1000) * 0.87   # кривизна Земли с поправкой на рефракцию
            ang = math.degrees(math.atan2(h - h0 - drop, d * 1000))
            if ang > best[0]:
                best = (ang, d, h)
        prof.append({"Азимут": a, "Угол, °": round(best[0], 2), "До вершины, км": best[1], "Высота вершины, м": round(best[2])})
    hi = max(prof, key=lambda x: x["Угол, °"])
    res = {"Точка": f"{lat}, {lon}", "Высота точки, м": round(el[0]), "Самый высокий горизонт":
           f"азимут {hi['Азимут']}°: {hi['Угол, °']}° над горизонтом, вершина {hi['Высота вершины, м']} м в {hi['До вершины, км']} км",
           "profile": prof,
           "PeakVisor (названия вершин)": f"https://peakvisor.com/panorama.html?lat={lat}&lng={lon}",
           "Подсказка": "Если на фото горы — их силуэт должен совпасть с профилем в направлении съёмки. "
                        "Разрешение рельефа ~90 м: близкие здания и деревья не учитываются."}
    if focus is not None:
        near = [x for x in prof if min(abs(x["Азимут"] - focus), 360 - abs(x["Азимут"] - focus)) <= 30]
        res["В направлении съёмки (±30°)"] = near
    return res


# ================================================================= карточка проверки 5W
W5 = [("who", "Кто снял"), ("what", "Что изображено"), ("where", "Где снято"), ("when", "Когда снято"), ("why", "Зачем опубликовано")]
W5_STATUS = {"": "не проверено", "ok": "подтверждено", "bad": "опровергнуто", "unclear": "неясно"}


def media_cards(store, case_id):
    return store.kv_get(case_id, "media5w", {}) or {}


def media_card_set(store, case_id, ref, field, status=None, note=None):
    if field not in dict(W5):
        raise ValueError("Неизвестное поле карточки")
    cards = media_cards(store, case_id)
    c = cards.setdefault(str(ref), {})
    f = c.setdefault(field, {"status": "", "note": ""})
    if status is not None:
        if status not in W5_STATUS:
            raise ValueError("Неизвестный статус")
        f["status"] = status
    if note is not None:
        f["note"] = str(note)[:2000]
    store.kv_set(case_id, "media5w", cards)
    store.audit("media_card", f"case={case_id} {ref} {field}={f['status']}")
    return cards


def media_cards_html(store, case):
    import html
    cards = media_cards(store, case["id"])
    if not cards:
        return ""
    srcs = {str(s["id"]): s for s in store.sources(case["id"])}
    e = html.escape
    rows = []
    for ref, c in cards.items():
        s = srcs.get(ref.split(":")[-1])
        title = (s or {}).get("url") or ref
        rows.append(f"<tr><td>{e(title)}</td>" + "".join(
            f"<td><b>{e(W5_STATUS.get((c.get(k) or {}).get('status', ''), ''))}</b>"
            f"{'<br><small>' + e((c.get(k) or {}).get('note', '')) + '</small>' if (c.get(k) or {}).get('note') else ''}</td>"
            for k, _ in W5) + "</tr>")
    return ("<h2>Карточки проверки медиа (5W)</h2><table><tr><th>Медиа</th>" + "".join(f"<th>{e(t)}</th>" for _, t in W5)
            + "</tr>" + "".join(rows) + "</table>")


TOOLS = {
    "ai_image": ai_image_signals,
    "sat_compare": sat_compare,
    "earliest": earliest,
    "horizon": horizon,
}
T.TOOLS.update(TOOLS)
