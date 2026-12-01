# -*- coding: utf-8 -*-
"""Provenio 3.9 (партия 7): место, транспорт, изображения.

* Самолёты и суда — борт по ICAO-коду, регистрации или позывному (hexdb, airplanes.live, adsbdb); судно по MMSI/IMO.
* Проверка рейса — маршрут по номеру рейса и сверка с заявленным городом.
* VIN и номера — расшифровка VIN (NHTSA vPIC + своя проверка), регион по номеру РФ, Казахстана, Беларуси, Украины.
* Геолокация по тексту — адреса, индексы, телефоны и топонимы из текста → точки на карте.
* Подсказчик страны — алфавит, буквы, валюта, телефонные коды, домены, приметы на фото.
* Высота по тени — место, время и длина тени → высота объекта (обратная задача к хронолокации).
* Кадастровая карта — участок или здание по кадастровому номеру (НСПД / ПКК Росреестра).
* WiGLE — где видели Wi-Fi сеть по имени (SSID) или MAC (BSSID), по вашему ключу.
* Кадры из видео — ключевые кадры при смене сцены, готовые к поиску по картинке.
* Текст со скриншотов — распознавание Windows OCR, найденные почты, телефоны, ссылки и ники становятся сущностями.
"""
import base64
import collections
import datetime
import json
import math
import os
import re
import shutil
import subprocess
import tempfile
import time
import urllib.parse

import provenio_tools as T

RAD = math.pi / 180


def _q(p):
    q = str(p.get("q") or "").strip()
    if not q:
        raise ValueError("Пустой запрос")
    return q


# ======================================================================= 29. самолёты и суда
MID = {"201": "Албания", "202": "Андорра", "205": "Бельгия", "209": "Кипр", "210": "Кипр", "211": "Германия", "212": "Кипр",
       "215": "Мальта", "218": "Германия", "219": "Дания", "220": "Дания", "224": "Испания", "225": "Испания", "226": "Франция",
       "227": "Франция", "228": "Франция", "229": "Мальта", "230": "Финляндия", "231": "Фарерские о-ва", "232": "Великобритания",
       "233": "Великобритания", "234": "Великобритания", "235": "Великобритания", "236": "Гибралтар", "237": "Греция",
       "238": "Хорватия", "239": "Греция", "240": "Греция", "241": "Греция", "244": "Нидерланды", "245": "Нидерланды",
       "246": "Нидерланды", "247": "Италия", "248": "Мальта", "249": "Мальта", "250": "Ирландия", "251": "Исландия",
       "253": "Люксембург", "255": "Португалия (Мадейра)", "256": "Мальта", "257": "Норвегия", "258": "Норвегия", "259": "Норвегия",
       "261": "Польша", "263": "Португалия", "264": "Румыния", "265": "Швеция", "266": "Швеция", "267": "Словакия",
       "269": "Швейцария", "271": "Турция", "272": "Украина", "273": "Россия", "275": "Латвия", "276": "Эстония", "277": "Литва",
       "278": "Словения", "279": "Сербия", "305": "Антигуа и Барбуда", "308": "Багамы", "309": "Багамы", "311": "Багамы",
       "312": "Белиз", "314": "Барбадос", "316": "Канада", "319": "Каймановы о-ва", "338": "США", "339": "Ямайка",
       "341": "Сент-Китс и Невис", "351": "Панама", "352": "Панама", "353": "Панама", "354": "Панама", "355": "Панама",
       "356": "Панама", "357": "Панама", "366": "США", "367": "США", "368": "США", "369": "США", "370": "Панама", "371": "Панама",
       "372": "Панама", "373": "Панама", "374": "Панама", "375": "Сент-Винсент и Гренадины", "376": "Сент-Винсент и Гренадины",
       "377": "Сент-Винсент и Гренадины", "403": "Саудовская Аравия", "412": "Китай", "413": "Китай", "414": "Китай",
       "416": "Тайвань", "419": "Индия", "422": "Иран", "423": "Азербайджан", "428": "Израиль", "431": "Япония", "432": "Япония",
       "436": "Казахстан", "440": "Южная Корея", "441": "Южная Корея", "445": "КНДР", "447": "Кувейт", "450": "Ливан",
       "461": "Оман", "463": "Пакистан", "466": "Катар", "468": "Сирия", "470": "ОАЭ", "471": "ОАЭ", "473": "Йемен", "477": "Гонконг",
       "503": "Австралия", "525": "Индонезия", "533": "Малайзия", "538": "Маршалловы о-ва", "548": "Филиппины", "563": "Сингапур",
       "564": "Сингапур", "565": "Сингапур", "566": "Сингапур", "567": "Таиланд", "574": "Вьетнам", "576": "Вануату",
       "577": "Вануату", "620": "Коморы", "622": "Египет", "636": "Либерия", "637": "Либерия", "657": "Нигерия", "667": "Сьерра-Леоне",
       "671": "Того", "677": "Танзания", "710": "Бразилия", "725": "Чили", "770": "Уругвай", "775": "Венесуэла"}


def _imo_ok(imo):
    return sum(int(imo[i]) * (7 - i) for i in range(6)) % 10 == int(imo[6])


def craft(p):
    q = _q(p).strip()
    u = q.upper().replace(" ", "")
    job = p.get("_job") or T.Job()
    m = re.fullmatch(r"(?:MMSI)?(\d{9})", u)
    if m:
        mmsi = m.group(1)
        mid = mmsi[:3] if mmsi[0] in "234567" else mmsi[2:5] if mmsi.startswith("00") else mmsi[1:4]
        kind = "судно" if mmsi[0] in "234567" else "береговая станция" if mmsi.startswith("00") else "группа судов" if mmsi[0] == "0" \
            else "спасательный передатчик / AIS-маяк" if mmsi.startswith(("970", "972", "974")) else "воздушное судно SAR" if mmsi.startswith("111") else "другое"
        return {"MMSI": mmsi, "Что это": kind, "Флаг (по коду MID)": MID.get(mid, f"код {mid} — нет в таблице"),
                "Открыть": {"MarineTraffic": f"https://www.marinetraffic.com/en/ais/details/ships/mmsi:{mmsi}",
                            "VesselFinder": f"https://www.vesselfinder.com/vessels/details/{mmsi}",
                            "MyShipTracking": f"https://www.myshiptracking.com/vessels/mmsi-{mmsi}"},
                "Как читать": "Флаг — страна регистрации, а не владельца: «удобные» флаги (Панама, Либерия, Маршалловы о-ва) часто скрывают хозяина."}
    m = re.fullmatch(r"(?:IMO)?(\d{7})", u)
    if m:
        imo = m.group(1)
        return {"IMO": imo, "Контрольная цифра": "верна" if _imo_ok(imo) else "неверна — номер с ошибкой",
                "Открыть": {"Equasis (владелец и оператор, нужна регистрация)": "https://www.equasis.org/",
                            "VesselFinder": f"https://www.vesselfinder.com/vessels/details/{imo}",
                            "MarineTraffic": f"https://www.marinetraffic.com/en/ais/details/ships/imo:{imo}"},
                "Как читать": "IMO не меняется за всю жизнь судна, в отличие от названия, флага и MMSI — по нему ищут историю переименований."}
    out = {"Запрос": q}
    hexid = u.lower() if re.fullmatch(r"[0-9A-F]{6}", u) else None
    if not hexid and re.fullmatch(r"[A-Z0-9]{1,3}-?[A-Z0-9]{2,6}", u) and any(c.isalpha() for c in u):
        job.note("регистрация → код ICAO")
        try:
            _, _, _, b = T._get(f"https://hexdb.io/reg-hex?reg={urllib.parse.quote(u)}", timeout=15)
            h = b.decode().strip()
            if re.fullmatch(r"[0-9A-Fa-f]{6}", h):
                hexid = h.lower()
        except Exception:   # noqa: BLE001
            pass
    if hexid:
        job.note("борт")
        try:
            a = T._get_json(f"https://hexdb.io/api/v1/aircraft/{hexid}", timeout=15)
            out["Борт"] = {"ICAO": hexid.upper(), "Регистрация": a.get("Registration"), "Тип": a.get("Type"),
                           "Код типа": a.get("ICAOTypeCode"), "Производитель": a.get("Manufacturer"),
                           "Владелец / оператор": a.get("RegisteredOwners"), "Флаг владельца": a.get("OperatorFlagCode")}
        except Exception as e:   # noqa: BLE001
            out["Борт"] = f"нет в базе hexdb ({str(e)[:40]})"
        try:
            ph = T._get_json(f"https://api.planespotters.net/pub/photos/hex/{hexid}", timeout=15).get("photos", [])
            if ph:
                out["Фото"] = [{"Ссылка": x.get("link"), "Автор": x.get("photographer")} for x in ph[:3]]
        except Exception:   # noqa: BLE001
            pass
        live_url = f"https://api.airplanes.live/v2/hex/{hexid}"
    else:
        live_url = f"https://api.airplanes.live/v2/callsign/{urllib.parse.quote(u)}"
        try:
            r = T._get_json(f"https://api.adsbdb.com/v0/callsign/{urllib.parse.quote(u)}", timeout=15).get("response", {})
            fr = r.get("flightroute") or {}
            if fr:
                out["Маршрут рейса"] = _route(fr)
        except Exception:   # noqa: BLE001
            pass
    job.note("в воздухе сейчас?")
    try:
        ac = T._get_json(live_url, timeout=20).get("ac") or []
        out["Сейчас в воздухе"] = [{"Позывной": (x.get("flight") or "").strip(), "Регистрация": x.get("r"), "Тип": x.get("t"),
                                    "Широта": x.get("lat"), "Долгота": x.get("lon"),
                                    "Высота, м": round(x["alt_geom"] * 0.3048) if isinstance(x.get("alt_geom"), (int, float)) else x.get("alt_baro"),
                                    "Скорость, км/ч": round((x.get("gs") or 0) * 1.852), "Сквок": x.get("squawk")} for x in ac] or "нет сигнала ADS-B"
    except Exception as e:   # noqa: BLE001
        out["Сейчас в воздухе"] = f"airplanes.live не ответил ({str(e)[:40]})"
    key = hexid or u
    out["История полётов"] = {"ADS-B Exchange": f"https://globe.adsbexchange.com/?icao={hexid}" if hexid else f"https://globe.adsbexchange.com/?callsign={u}",
                              "Flightradar24": f"https://www.flightradar24.com/data/aircraft/{key}",
                              "FlightAware": f"https://flightaware.com/live/flight/{u}"}
    out["Как читать"] = "Военные и государственные борты часто отключают ADS-B или скрыты у FR24 — ADS-B Exchange их не фильтрует."
    return out


def _route(fr):
    def ap(x):
        x = x or {}
        return f"{x.get('municipality') or ''} ({x.get('iata_code') or x.get('icao_code') or ''}), {x.get('country_name') or ''}".strip(", ")
    return {"Авиакомпания": (fr.get("airline") or {}).get("name"), "Позывной": fr.get("callsign_icao") or fr.get("callsign"),
            "Откуда": ap(fr.get("origin")), "Куда": ap(fr.get("destination")),
            "Промежуточный": ap(fr.get("midpoint")) if fr.get("midpoint") else None}


# ======================================================================= 50. проверка рейса
def flight_check(p):
    q = _q(p)
    parts = [x.strip() for x in q.split("|")]
    num = parts[0].upper().replace(" ", "")
    claim = parts[1] if len(parts) > 1 else ""
    if not re.fullmatch(r"[A-Z0-9]{2,3}\d{1,4}[A-Z]?", num):
        raise ValueError("Формат: номер рейса | город, где человек якобы был (необязательно). Например: SU1234 | Сочи")
    r = T._get_json(f"https://api.adsbdb.com/v0/callsign/{urllib.parse.quote(num)}", timeout=20).get("response", {})
    fr = r.get("flightroute") if isinstance(r, dict) else None
    out = {"Рейс": num}
    if not fr:
        out["Итог"] = "рейс с таким номером в базе маршрутов не найден — номер мог быть выдуман или устарел"
    else:
        rt = _route(fr)
        out["Маршрут"] = rt
        if claim:
            hay = (json.dumps(fr, ensure_ascii=False)).lower()
            ok = claim.lower() in hay
            out["Сверка"] = (f"«{claim}» есть в маршруте рейса" if ok else
                             f"«{claim}» в маршруте нет: рейс летает {rt['Откуда']} → {rt['Куда']}. Проверьте название города по-английски.")
    out["История по датам"] = {"FlightAware": f"https://flightaware.com/live/flight/{num}/history",
                               "Flightradar24": f"https://www.flightradar24.com/data/flights/{num.lower()}",
                               "ADS-B Exchange": f"https://globe.adsbexchange.com/?callsign={num}"}
    out["Как читать"] = ("База маршрутов (adsbdb) показывает текущее расписание номера. Был ли рейс в конкретную дату — смотрите историю "
                         "по ссылкам; фото посадочного с номером рейса сверяйте с маршрутом и временем вылета.")
    return out


# ======================================================================= 30. VIN и номера
VIN_W = [8, 7, 6, 5, 4, 3, 2, 10, 0, 9, 8, 7, 6, 5, 4, 3, 2]
VIN_V = {**{str(i): i for i in range(10)}, **dict(zip("ABCDEFGH", range(1, 9))), **dict(zip("JKLMN", range(1, 6))), "P": 7, "R": 9,
         **dict(zip("STUVWXYZ", range(2, 10)))}
WMI_REGION = [("A", "H", "Африка"), ("J", "R", "Азия"), ("S", "Z", "Европа"), ("1", "5", "Северная Америка"), ("6", "7", "Океания"),
              ("8", "9", "Южная Америка")]
WMI_COUNTRY = {"J": "Япония", "K": "Южная Корея", "L": "Китай", "S": "Великобритания", "V": "Франция / Испания", "W": "Германия",
               "X": "Россия / СНГ (XTA — ВАЗ)", "Y": "Швеция / Финляндия", "Z": "Италия", "1": "США", "4": "США", "5": "США",
               "2": "Канада", "3": "Мексика", "9": "Бразилия", "T": "Швейцария / Чехия / Венгрия", "U": "Румыния / Словакия"}
YEARS = "ABCDEFGHJKLMNPRSTVWXY123456789"


def vin_decode(v):
    v = v.upper()
    if not re.fullmatch(r"[A-HJ-NPR-Z0-9]{17}", v):
        raise ValueError("VIN — 17 символов без букв I, O, Q")
    s = sum(VIN_V[c] * w for c, w in zip(v, VIN_W)) % 11
    check = "X" if s == 10 else str(s)
    reg = next((n for a, b, n in WMI_REGION if a <= v[0] <= b), "?")
    yi = YEARS.find(v[9])
    years = [1980 + yi + 30 * k for k in range(3) if yi >= 0 and 1980 + yi + 30 * k <= datetime.date.today().year + 1]
    out = {"VIN": v, "Регион производства": reg, "Страна (по WMI)": WMI_COUNTRY.get(v[0], "—"), "Код производителя (WMI)": v[:3],
           "Модельный год (по 10-му знаку)": " или ".join(map(str, years)) or "—", "Заводской номер": v[11:],
           "Контрольная цифра (9-й знак)": ("верна" if v[8] == check else f"не совпадает (ожидалось {check})") +
           " — обязательна для машин Северной Америки, в Европе и СНГ часто не используется"}
    try:
        d = T._get_json(f"https://vpic.nhtsa.dot.gov/api/vehicles/DecodeVinValues/{v}?format=json", timeout=20)["Results"][0]
        keep = {"Make": "Марка", "Model": "Модель", "ModelYear": "Год", "VehicleType": "Тип", "BodyClass": "Кузов",
                "Manufacturer": "Завод-изготовитель", "PlantCountry": "Страна завода", "PlantCity": "Город завода",
                "EngineModel": "Двигатель", "DisplacementL": "Объём, л", "FuelTypePrimary": "Топливо", "ErrorText": "Замечания NHTSA"}
        out["NHTSA vPIC"] = {ru: d[k] for k, ru in keep.items() if d.get(k) not in (None, "", "Not Applicable")}
    except Exception as e:   # noqa: BLE001
        out["NHTSA vPIC"] = f"не ответил ({str(e)[:40]})"
    out["Проверить историю"] = {"Автотека (РФ)": "https://autoteka.ru/", "ГИБДД: проверка авто": "https://xn--90adear.xn--p1ai/check/auto",
                                "Розыск Интерпола (SMV)": "https://www.interpol.int/How-we-work/Databases/Stolen-Motor-Vehicles-database"}
    return out


RU_REG = {1: "Адыгея", 2: "Башкортостан", 3: "Бурятия", 4: "Республика Алтай", 5: "Дагестан", 6: "Ингушетия", 7: "Кабардино-Балкария",
          8: "Калмыкия", 9: "Карачаево-Черкесия", 10: "Карелия", 11: "Коми", 12: "Марий Эл", 13: "Мордовия", 14: "Якутия",
          15: "Северная Осетия", 16: "Татарстан", 17: "Тыва", 18: "Удмуртия", 19: "Хакасия", 20: "Чечня", 21: "Чувашия",
          22: "Алтайский край", 23: "Краснодарский край", 24: "Красноярский край", 25: "Приморский край", 26: "Ставропольский край",
          27: "Хабаровский край", 28: "Амурская обл.", 29: "Архангельская обл.", 30: "Астраханская обл.", 31: "Белгородская обл.",
          32: "Брянская обл.", 33: "Владимирская обл.", 34: "Волгоградская обл.", 35: "Вологодская обл.", 36: "Воронежская обл.",
          37: "Ивановская обл.", 38: "Иркутская обл.", 39: "Калининградская обл.", 40: "Калужская обл.", 41: "Камчатский край",
          42: "Кемеровская обл.", 43: "Кировская обл.", 44: "Костромская обл.", 45: "Курганская обл.", 46: "Курская обл.",
          47: "Ленинградская обл.", 48: "Липецкая обл.", 49: "Магаданская обл.", 50: "Московская обл.", 51: "Мурманская обл.",
          52: "Нижегородская обл.", 53: "Новгородская обл.", 54: "Новосибирская обл.", 55: "Омская обл.", 56: "Оренбургская обл.",
          57: "Орловская обл.", 58: "Пензенская обл.", 59: "Пермский край", 60: "Псковская обл.", 61: "Ростовская обл.",
          62: "Рязанская обл.", 63: "Самарская обл.", 64: "Саратовская обл.", 65: "Сахалинская обл.", 66: "Свердловская обл.",
          67: "Смоленская обл.", 68: "Тамбовская обл.", 69: "Тверская обл.", 70: "Томская обл.", 71: "Тульская обл.",
          72: "Тюменская обл.", 73: "Ульяновская обл.", 74: "Челябинская обл.", 75: "Забайкальский край", 76: "Ярославская обл.",
          77: "Москва", 78: "Санкт-Петербург", 79: "Еврейская АО", 82: "Крым", 83: "Ненецкий АО", 86: "Ханты-Мансийский АО",
          87: "Чукотский АО", 89: "Ямало-Ненецкий АО", 92: "Севастополь", 94: "Байконур"}
RU_EXTRA = {97: 77, 99: 77, 177: 77, 197: 77, 199: 77, 777: 77, 797: 77, 799: 77, 977: 77, 98: 78, 178: 78, 198: 78,
            90: 50, 150: 50, 190: 50, 750: 50, 790: 50, 93: 23, 123: 23, 193: 23, 96: 66, 196: 66, 95: 20, 91: 39, 81: 59,
            80: 75, 84: 24, 88: 24, 85: 38, 116: 16, 716: 16, 102: 2, 702: 2, 174: 74, 774: 74, 161: 61, 761: 61, 163: 63, 763: 63}
KZ_REG = {1: "Астана", 2: "Алматы", 3: "Акмолинская обл.", 4: "Актюбинская обл.", 5: "Алматинская обл.", 6: "Атырауская обл.",
          7: "Западно-Казахстанская обл.", 8: "Жамбылская обл.", 9: "Карагандинская обл.", 10: "Костанайская обл.",
          11: "Кызылординская обл.", 12: "Мангистауская обл.", 13: "Туркестанская обл.", 14: "Павлодарская обл.",
          15: "Северо-Казахстанская обл.", 16: "Восточно-Казахстанская обл.", 17: "Шымкент", 18: "Абайская обл.",
          19: "Жетысуская обл.", 20: "Улытауская обл."}
BY_REG = {"1": "Брестская обл.", "2": "Витебская обл.", "3": "Гомельская обл.", "4": "Гродненская обл.", "5": "Минская обл.",
          "6": "Могилёвская обл.", "7": "Минск", "8": "транспорт силовых ведомств"}
UA_REG = {"AA": "Киев", "KA": "Киев", "AB": "Винницкая обл.", "KB": "Винницкая обл.", "AC": "Волынская обл.", "AE": "Днепропетровская обл.",
          "KE": "Днепропетровская обл.", "AH": "Донецкая обл.", "AI": "Киевская обл.", "KI": "Киевская обл.", "AM": "Житомирская обл.",
          "AO": "Закарпатская обл.", "AP": "Запорожская обл.", "AT": "Ивано-Франковская обл.", "AX": "Харьковская обл.",
          "KX": "Харьковская обл.", "BA": "Кировоградская обл.", "BB": "Луганская обл.", "BC": "Львовская обл.", "HC": "Львовская обл.",
          "BE": "Николаевская обл.", "BH": "Одесская обл.", "HH": "Одесская обл.", "BI": "Полтавская обл.", "BK": "Ровенская обл.",
          "BM": "Сумская обл.", "BO": "Тернопольская обл.", "BT": "Херсонская обл.", "BX": "Хмельницкая обл.", "CA": "Черкасская обл.",
          "CB": "Черниговская обл.", "CE": "Черновицкая обл.", "AK": "Крым", "CH": "Севастополь"}
LAT2CYR = str.maketrans("ABEKMHOPCTYX", "АВЕКМНОРСТУХ")


def plate(q):
    s = q.upper().replace(" ", "").replace("-", "")
    cyr = s.translate(LAT2CYR)
    m = re.fullmatch(r"([АВЕКМНОРСТУХ])(\d{3})([АВЕКМНОРСТУХ]{2})(\d{2,3})", cyr)
    if m:
        code = int(m.group(4))
        base = RU_EXTRA.get(code, code if code < 100 else code % 100)
        return {"Номер": q, "Страна": "Россия", "Код региона": code, "Регион": RU_REG.get(base, "код не распознан"),
                "Проверить": {"ГИБДД: проверка авто (по VIN)": "https://xn--90adear.xn--p1ai/check/auto"},
                "Как читать": "Код региона — место постановки на учёт, а не жительства: машину могли купить с номером другого региона."}
    m = re.fullmatch(r"(\d{3})([A-Z]{2,3})(\d{2})", s)
    if m and 1 <= int(m.group(3)) <= 20:
        return {"Номер": q, "Страна": "Казахстан", "Регион": KZ_REG.get(int(m.group(3)), "—")}
    m = re.fullmatch(r"(\d{4})([A-Z]{2})(\d)", s)
    if m:
        return {"Номер": q, "Страна": "Беларусь", "Регион": BY_REG.get(m.group(3), "—")}
    m = re.fullmatch(r"([A-Z]{2})(\d{4})([A-Z]{2})", s)
    if m:
        return {"Номер": q, "Страна": "Украина", "Регион": UA_REG.get(m.group(1), "код не распознан")}
    return {"Номер": q, "Итог": "формат не распознан (поддерживаются номера РФ, Казахстана, Беларуси, Украины)"}


def vin_plate(p):
    q = _q(p)
    s = q.upper().replace(" ", "").replace("-", "")
    if len(s) == 17 and re.fullmatch(r"[A-HJ-NPR-Z0-9]{17}", s):
        return vin_decode(s)
    return plate(q)


# ======================================================================= 31. геолокация по тексту
ADDR = [r"(?:ул\.|улица|пр-т|проспект|пер\.|переулок|ш\.|шоссе|наб\.|набережная|пл\.|площадь|бульвар|б-р|мкр\.?|микрорайон)\s+[А-ЯЁA-Z][\w\- .]{2,40}?(?:,?\s*(?:д\.|дом)?\s*\d+[а-я]?)?(?=[,.;\n]|\s|$)",
        r"\b\d{1,5}\s+[A-Z][a-z]+(?:\s[A-Z][a-z]+)?\s(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr|Way|Place|Square)\b\.?",
        r"\b[A-ZÄÖÜ][a-zäöüß]+(?:straße|strasse|weg|platz|allee|gasse)\s+\d+[a-z]?\b"]
PHONE_CC = {"7": "Россия / Казахстан", "375": "Беларусь", "380": "Украина", "998": "Узбекистан", "996": "Кыргызстан",
            "992": "Таджикистан", "993": "Туркменистан", "994": "Азербайджан", "995": "Грузия", "374": "Армения", "373": "Молдова",
            "371": "Латвия", "370": "Литва", "372": "Эстония", "48": "Польша", "49": "Германия", "44": "Великобритания", "33": "Франция",
            "39": "Италия", "34": "Испания", "90": "Турция", "971": "ОАЭ", "972": "Израиль", "1": "США / Канада", "86": "Китай",
            "91": "Индия", "66": "Таиланд", "62": "Индонезия", "84": "Вьетнам", "81": "Япония", "82": "Южная Корея", "357": "Кипр",
            "420": "Чехия", "36": "Венгрия", "40": "Румыния", "359": "Болгария", "381": "Сербия", "30": "Греция", "351": "Португалия",
            "31": "Нидерланды", "32": "Бельгия", "41": "Швейцария", "43": "Австрия", "46": "Швеция", "47": "Норвегия", "358": "Финляндия",
            "45": "Дания", "20": "Египет", "212": "Марокко", "55": "Бразилия", "52": "Мексика", "54": "Аргентина", "61": "Австралия"}


def _cc(num):
    d = re.sub(r"\D", "", num)
    for n in (3, 2, 1):
        if d[:n] in PHONE_CC:
            return PHONE_CC[d[:n]]
    return None


def _nominatim(q):
    time.sleep(1.1)   # правило Nominatim: не чаще раза в секунду
    return T._get_json("https://nominatim.openstreetmap.org/search?format=jsonv2&limit=3&accept-language=ru&q=" + urllib.parse.quote(q),
                       headers={"User-Agent": "Provenio OSINT (desktop app)"}, timeout=20)


def _city(word):
    """«Москве» → «Москва»: перебираем начальные формы и берём первую, что нашлась как населённый пункт."""
    forms = [word]
    if word[-1:] in "еиуы" and len(word) > 4:
        forms += [word[:-1] + "а", word[:-1] + "ь", word[:-1], word[:-1] + "я", word[:-2] + "ий" if word.endswith("ом") else word]
    for f in dict.fromkeys(forms):
        time.sleep(1.1)
        try:
            r = T._get_json("https://nominatim.openstreetmap.org/search?format=jsonv2&limit=1&featureType=settlement&accept-language=ru&q="
                            + urllib.parse.quote(f), headers={"User-Agent": "Provenio OSINT (desktop app)"}, timeout=20)
        except Exception:   # noqa: BLE001
            continue
        if r:
            return f, r[0]
    return None, None


def text_geolocate(p):
    text = _q(p)
    job = p.get("_job") or T.Job()
    cands = collections.Counter()
    addrs = []
    for rx in ADDR:
        for m in re.finditer(rx, text, re.I | re.M):
            addrs.append(m.group(0).strip(" ,."))
    cities = []
    for w in dict.fromkeys(re.findall(r"(?:\b(?:в|во|из|около|возле|near|in|at|from)\s+)([А-ЯЁA-Z][а-яёa-z\-]{3,}(?:[ \-][А-ЯЁA-Z][а-яёa-z\-]+)?)", text)):
        if len(cities) >= 3:
            break
        job.note(f"город: {w}")
        name, hit = _city(w)
        if hit:
            cities.append((name, hit))
    city = cities[0][0] if cities else ""
    abbr = [(r"ул\.\s*", "улица "), (r"пр-т\s*|пр\.\s*", "проспект "), (r"пер\.\s*", "переулок "), (r"ш\.\s*", "шоссе "),
            (r"наб\.\s*", "набережная "), (r"пл\.\s*", "площадь "), (r"б-р\s*", "бульвар "), (r",?\s*(?:д\.|дом)\s*", " ")]
    for a in addrs:
        for rx, full in abbr:
            a = re.sub(rx, full, a, flags=re.I)
        a = re.sub(r"\s+", " ", a).strip()
        a = re.sub(r"(?i)^(улица|проспект|переулок|шоссе|набережная|площадь|бульвар)\s+(.+?)(\s+\d+\S*)?$",
                   lambda m: f"{m.group(2)} {m.group(1).lower()}{m.group(3) or ''}", a)
        cands[f"{a}, {city}" if city else a] += 3
    phones = [(x, _cc(x)) for x in re.findall(r"\+\d[\d\s()\-]{8,}\d", text)]
    posts = re.findall(r"(?:индекс|index|zip|postcode)\D{0,5}(\d{5,6})|\b(\d{6})\b(?=,\s*(?:г\.|город|Россия|Казахстан|Беларусь))", text, re.I)
    for a, b in posts:
        cands[a or b] += 2
    pick = [c for c, _ in cands.most_common(8)]
    job.all = len(pick)
    pts = [{"Из текста": n, "Найдено": h.get("display_name", "")[:160], "Тип": "населённый пункт",
            "Широта": round(float(h["lat"]), 5), "Долгота": round(float(h["lon"]), 5),
            "Карта": f"https://www.openstreetmap.org/?mlat={h['lat']}&mlon={h['lon']}#map=11/{h['lat']}/{h['lon']}", "Вес": 1}
           for n, h in cities]
    for c in pick:
        job.note(c)
        try:
            for r in _nominatim(c)[:1]:
                pts.append({"Из текста": c, "Найдено": r.get("display_name", "")[:160], "Тип": r.get("type"),
                            "Широта": round(float(r["lat"]), 5), "Долгота": round(float(r["lon"]), 5),
                            "Карта": f"https://www.openstreetmap.org/?mlat={r['lat']}&mlon={r['lon']}#map=15/{r['lat']}/{r['lon']}",
                            "Вес": cands[c]})
        except Exception:   # noqa: BLE001
            pass
        job.done += 1
    countries = collections.Counter(x["Найдено"].split(",")[-1].strip() for x in pts)
    for _, cc in phones:
        if cc:
            countries[cc] += 1
    hints = country_clues(text)["Кандидаты"]
    return {"Точки": sorted(pts, key=lambda x: -x["Вес"]) or "адресов и топонимов, которые нашлись на карте, нет",
            "Телефоны": [{"Номер": n, "Страна по коду": c or "—"} for n, c in phones] or "нет",
            "Страны по точкам и телефонам": dict(countries.most_common()) or "—",
            "Подсказки по алфавиту, валюте и доменам": hints[:5] if isinstance(hints, list) else hints,
            "Как читать": "Чем конкретнее найденное (улица с домом, индекс) и чем больше независимых подсказок совпадает, тем надёжнее место."}


# ======================================================================= 48. подсказчик страны
LETTERS = [("ї", "Украина"), ("є", "Украина"), ("ґ", "Украина"), ("ў", "Беларусь"), ("ә", "Казахстан"), ("ғ", "Казахстан"),
           ("қ", "Казахстан"), ("ң", "Казахстан"), ("ө", "Казахстан / Монголия"), ("ұ", "Казахстан"), ("ү", "Казахстан / Кыргызстан / Монголия"),
           ("ѓ", "Северная Македония"), ("ќ", "Северная Македония"), ("љ", "Сербия / Черногория / Македония"), ("ђ", "Сербия"),
           ("ћ", "Сербия"), ("џ", "Сербия / Македония"), ("ъ", "Россия / Болгария"), ("ы", "Россия / Беларусь / Казахстан"),
           ("ő", "Венгрия"), ("ű", "Венгрия"), ("ř", "Чехия"), ("ů", "Чехия"), ("ě", "Чехия"), ("ľ", "Словакия"), ("ĺ", "Словакия"),
           ("ł", "Польша"), ("ś", "Польша"), ("ź", "Польша"), ("ż", "Польша"), ("ą", "Польша / Литва"), ("ę", "Польша / Литва"),
           ("ş", "Турция / Азербайджан"), ("ğ", "Турция / Азербайджан"), ("ı", "Турция / Азербайджан"), ("ə", "Азербайджан"),
           ("ț", "Румыния / Молдова"), ("ș", "Румыния / Молдова"), ("ă", "Румыния / Молдова / Вьетнам"), ("ā", "Латвия"), ("ē", "Латвия"),
           ("ī", "Латвия"), ("ņ", "Латвия"), ("ė", "Литва"), ("ų", "Литва"), ("ū", "Литва / Латвия"), ("õ", "Эстония / Португалия"),
           ("æ", "Дания / Норвегия"), ("ø", "Дания / Норвегия"), ("å", "Швеция / Норвегия / Дания / Финляндия"),
           ("ñ", "Испания / Латинская Америка"), ("ß", "Германия / Австрия"), ("ð", "Исландия"), ("þ", "Исландия"),
           ("ã", "Португалия / Бразилия"), ("ơ", "Вьетнам"), ("ư", "Вьетнам"), ("đ", "Вьетнам / Хорватия")]
SCRIPTS = [("[Ⴀ-ჿ]", "Грузия"), ("[԰-֏]", "Армения"), ("[֐-׿]", "Израиль"), ("[؀-ۿ]", "арабский мир / Иран"),
           ("[฀-๿]", "Таиланд"), ("[가-힯]", "Южная Корея"), ("[぀-ヿ]", "Япония"), ("[ऀ-ॿ]", "Индия / Непал"),
           ("[຀-໿]", "Лаос"), ("[ក-៿]", "Камбоджа"), ("[က-႟]", "Мьянма"), ("[Ͱ-Ͽ]", "Греция / Кипр"),
           ("[一-鿿]", "Китай / Тайвань / Гонконг / Япония"), ("[඀-෿]", "Шри-Ланка"), ("[ሀ-፿]", "Эфиопия")]
MONEY = [("₽", "Россия"), ("руб", "Россия / Беларусь"), ("₴", "Украина"), ("грн", "Украина"), ("₸", "Казахстан"), ("тг", "Казахстан"),
         ("₾", "Грузия"), ("֏", "Армения"), ("₼", "Азербайджан"), ("zł", "Польша"), ("Kč", "Чехия"), ("Ft", "Венгрия"), ("lei", "Румыния / Молдова"),
         ("₺", "Турция"), ("₪", "Израиль"), ("₹", "Индия"), ("฿", "Таиланд"), ("₫", "Вьетнам"), ("₩", "Южная Корея"), ("¥", "Япония / Китай"),
         ("£", "Великобритания"), ("€", "еврозона"), ("сум", "Узбекистан"), ("сом", "Кыргызстан"), ("AED", "ОАЭ"), ("CHF", "Швейцария")]
CLUES = [("левостороннее", "Великобритания, Ирландия, Кипр, Мальта, Япония, Индия, Таиланд, Индонезия, Малайзия, Австралия, ЮАР, Кения"),
         ("левосторон", "Великобритания, Ирландия, Кипр, Мальта, Япония, Индия, Таиланд, Индонезия, Малайзия, Австралия, ЮАР, Кения"),
         ("жёлтые номера", "Нидерланды, Люксембург, Великобритания (задний номер), Израиль"),
         ("желтые номера", "Нидерланды, Люксембург, Великобритания (задний номер), Израиль"),
         ("синяя полоса", "страны ЕС и Украина (синяя полоса на номере слева)"),
         ("жёлтая разметка", "США, Канада (жёлтая осевая), Норвегия/Финляндия (жёлтая осевая)"),
         ("желтая разметка", "США, Канада (жёлтая осевая), Норвегия/Финляндия (жёлтая осевая)"),
         ("бетонные столбы", "Россия, страны СНГ, Румыния, Венгрия"),
         ("бордюр чёрно-белый", "Россия, страны СНГ, Польша, Турция"),
         ("газовые трубы", "Россия, Казахстан, Узбекистан, Украина (жёлтые газовые трубы вдоль домов)"),
         ("хрущёвк", "Россия и страны бывшего СССР"), ("панельк", "Россия, СНГ, Восточная Европа"),
         ("кириллиц", "Россия, Беларусь, Украина, Казахстан, Кыргызстан, Сербия, Болгария, Македония, Монголия")]
TLD = {"ru": "Россия", "by": "Беларусь", "ua": "Украина", "kz": "Казахстан", "uz": "Узбекистан", "kg": "Кыргызстан", "ge": "Грузия",
       "am": "Армения", "az": "Азербайджан", "md": "Молдова", "pl": "Польша", "de": "Германия", "fr": "Франция", "it": "Италия",
       "es": "Испания", "tr": "Турция", "uk": "Великобритания", "cz": "Чехия", "lv": "Латвия", "lt": "Литва", "ee": "Эстония",
       "fi": "Финляндия", "rs": "Сербия", "bg": "Болгария", "ro": "Румыния", "hu": "Венгрия", "ae": "ОАЭ", "il": "Израиль",
       "jp": "Япония", "cn": "Китай", "in": "Индия", "th": "Таиланд", "vn": "Вьетнам", "br": "Бразилия", "cy": "Кипр"}


def country_clues(text):
    low = text.lower()
    score, why = collections.Counter(), collections.defaultdict(list)

    def add(country, w, reason):
        for c in [x.strip() for x in country.split("/")]:
            score[c] += w
            why[c].append(reason)
    for ch, c in LETTERS:
        if ch in low:
            add(c, 3, f"буква «{ch}»")
    for rx, c in SCRIPTS:
        if re.search(rx, text):
            add(c, 4, "письменность")
    for sym, c in MONEY:
        if sym.lower() in low:
            add(c, 2, f"валюта «{sym}»")
    for kw, c in CLUES:
        if kw in low:
            for x in c.split(","):
                add(x.split("(")[0].strip(), 1, f"примета «{kw}»")
    for t in set(re.findall(r"\.([a-z]{2})\b(?:/|\s|$)", low)):
        if t in TLD:
            add(TLD[t], 2, f"домен .{t}")
    for n in re.findall(r"\+\d[\d\s()\-]{8,}\d", text):
        c = _cc(n)
        if c:
            add(c, 3, f"телефон {n[:6]}…")
    rows = [{"Страна": c, "Баллы": s, "Почему": "; ".join(dict.fromkeys(why[c]))[:200]} for c, s in score.most_common(12)]
    return {"Кандидаты": rows or "подсказок не найдено — опишите детали: надписи, валюту, номера машин, сторону движения, столбы"}


def country_hints(p):
    r = country_clues(_q(p))
    r["Как читать"] = ("Это подсказки, а не ответ: вывески бывают на языке туристов, а машины — с чужими номерами. "
                       "Проверьте лидера на карте и по панорамам («Уличные фото»), затем закрепите тенью и погодой.")
    return r


# ======================================================================= 49. высота по тени
def sun_position(lat, lon, when):
    n = (when - datetime.datetime(2000, 1, 1, 12, tzinfo=datetime.timezone.utc)).total_seconds() / 86400
    L = (280.46 + 0.9856474 * n) % 360
    g = ((357.528 + 0.9856003 * n) % 360) * RAD
    lam = (L + 1.915 * math.sin(g) + 0.02 * math.sin(2 * g)) * RAD
    eps = (23.439 - 4e-7 * n) * RAD
    ra = math.atan2(math.cos(eps) * math.sin(lam), math.cos(lam))
    dec = math.asin(math.sin(eps) * math.sin(lam))
    gmst = (280.46061837 + 360.98564736629 * n) % 360
    H = (gmst + lon - ra / RAD) * RAD
    p = lat * RAD
    el = math.asin(math.sin(p) * math.sin(dec) + math.cos(p) * math.cos(dec) * math.cos(H)) / RAD
    az = (math.atan2(-math.sin(H) * math.cos(dec), math.cos(p) * math.sin(dec) - math.sin(p) * math.cos(dec) * math.cos(H)) / RAD + 360) % 360
    return el, az


def shadow_height(p):
    q = _q(p)
    m = re.search(r"(?i)тень\s*a\s*([\d.,]+).*?тень\s*b\s*([\d.,]+).*?высота\s*a\s*([\d.,]+)", q)
    if m:
        la, lb, ha = (float(x.replace(",", ".")) for x in m.groups())
        return {"Способ": "пропорция в одном кадре", "Высота B, м": round(ha * lb / la, 2),
                "Как читать": "Работает, когда тени лежат на одной ровной поверхности и измерены в одном направлении."}
    parts = [x.strip() for x in q.split("|")]
    if len(parts) < 3:
        raise ValueError("Формат: широта, долгота | ГГГГ-ММ-ДД ЧЧ:ММ (UTC) | длина тени, м. "
                         "Или: тень A 120, тень B 300, высота A 1.8 — для двух объектов в одном кадре")
    lat, lon = (float(x) for x in re.findall(r"-?\d+(?:\.\d+)?", parts[0])[:2])
    when = datetime.datetime.strptime(parts[1][:16].replace("T", " "), "%Y-%m-%d %H:%M").replace(tzinfo=datetime.timezone.utc)
    L = float(parts[2].replace(",", ".").split()[0])
    el, az = sun_position(lat, lon, when)
    if el <= 0.5:
        return {"Высота солнца, °": round(el, 2), "Итог": "солнце у горизонта или ниже — теней такой длины не бывает; проверьте время и пояс"}
    h = L * math.tan(el * RAD)
    err = [L * math.tan((el + d) * RAD) for d in (-1, 1)]
    return {"Высота солнца, °": round(el, 2), "Азимут солнца, °": round(az, 1), "Тень должна падать на, °": round((az + 180) % 360, 1),
            "Высота объекта, м": round(h, 2), "Диапазон при ошибке ±1°": f"{min(err):.2f}–{max(err):.2f} м",
            "Как читать": "Сравните направление тени на фото с расчётным: расхождение больше 10° — время или место неверны."}


# ======================================================================= 54. кадастровая карта
def cadastre(p):
    q = _q(p)
    num = re.sub(r"\s", "", q)
    if not re.fullmatch(r"\d{2}:\d{2}:\d{6,7}:\d{1,6}", num):
        raise ValueError("Кадастровый номер РФ: 77:01:0001001:1234")
    out = {"Кадастровый номер": num}
    try:
        body = T._get("https://nspd.gov.ru/api/geoportal/v2/search/geoportal?thematicSearchId=1&query=" + urllib.parse.quote(num),
                      headers={"Referer": "https://nspd.gov.ru/map", "Accept": "application/json"}, timeout=15, retries=0)[3]
        j = json.loads(body.decode("utf-8", "replace"))
        feats = ((j.get("data") or {}).get("features")) or []
        if feats:
            props = (feats[0].get("properties") or {})
            opts = props.get("options") or {}
            out["Источник"] = "НСПД (nspd.gov.ru)"
            out["Объект"] = props.get("descr") or props.get("label")
            keep = {"readable_address": "Адрес", "land_record_category_type": "Категория земель", "permitted_use_established_by_document": "Разрешённое использование",
                    "specified_area": "Площадь, м²", "declared_area": "Площадь (декл.), м²", "cost_value": "Кадастровая стоимость, ₽",
                    "ownership_type": "Форма собственности", "status": "Статус", "land_record_reg_date": "Дата постановки на учёт",
                    "build_record_area": "Площадь здания, м²", "purpose": "Назначение", "floors": "Этажей", "year_built": "Год постройки"}
            out["Сведения"] = {ru: opts[k] for k, ru in keep.items() if opts.get(k) not in (None, "")}
            geom = feats[0].get("geometry") or {}
            if geom:
                out["Геометрия"] = geom.get("type")
    except Exception as e:   # noqa: BLE001
        out["НСПД"] = f"не отвечает на запросы отсюда ({str(e)[:50]}) — сервис доступен в основном из России; откройте ссылку ниже"
    out["Открыть на карте"] = {"НСПД": f"https://nspd.gov.ru/map?thematic=PKK&query={num}",
                               "Выписка ЕГРН (платно, Росреестр)": "https://lk.rosreestr.ru/eservices/real-estate-objects-online"}
    out["Важно"] = "Собственника публичная карта не показывает: его даёт только выписка ЕГРН."
    return out


# ======================================================================= 65. WiGLE
def wigle(p):
    q = _q(p)
    k = T.key("wigle")
    if not k or ":" not in k:
        raise ValueError("Нужен ключ WiGLE в виде «имя API:токен» (wigle.net → Account → Show my token)")
    auth = "Basic " + base64.b64encode(k.encode()).decode()
    mac = re.fullmatch(r"(?i)([0-9a-f]{2}[:-]){5}[0-9a-f]{2}", q)
    param = f"netid={urllib.parse.quote(q.replace('-', ':').upper())}" if mac else f"ssid={urllib.parse.quote(q)}"
    j = T._get_json(f"https://api.wigle.net/api/v2/network/search?{param}&resultsPerPage=50", headers={"Authorization": auth}, timeout=30)
    if not j.get("success", True) and j.get("message"):
        raise ValueError("WiGLE: " + j["message"])
    rows = [{"SSID": r.get("ssid"), "BSSID": r.get("netid"), "Широта": r.get("trilat"), "Долгота": r.get("trilong"),
             "Страна": r.get("country"), "Город": r.get("city"), "Улица": r.get("road"), "Впервые": (r.get("firsttime") or "")[:10],
             "Последний раз": (r.get("lasttime") or "")[:10], "Шифрование": r.get("encryption"),
             "Карта": f"https://www.openstreetmap.org/?mlat={r.get('trilat')}&mlon={r.get('trilong')}#map=17/{r.get('trilat')}/{r.get('trilong')}"}
            for r in j.get("results", [])]
    return {"Запрос": q, "Найдено": j.get("totalResults", len(rows)), "Сети": rows or "не найдено",
            "Как читать": "Имя сети вроде «Ivanov_Home» или уникальный BSSID с фото роутера указывает на конкретный дом. Популярные имена (TP-LINK_…) — тысячи совпадений."}


# ======================================================================= 37. кадры из видео
FRAMES_HTML = """<!doctype html><meta charset=utf-8><body><video id=v muted preload=auto src="%s"></video><div id=out></div><script>
const v=document.getElementById('v'),out=document.getElementById('out'),N=%d,TH=%f;let prev=null,k=0,times=[];
function small(){const c=document.createElement('canvas');c.width=32;c.height=18;const x=c.getContext('2d');x.drawImage(v,0,0,32,18);return x.getImageData(0,0,32,18).data}
function shot(t){const c=document.createElement('canvas'),s=Math.min(1,480/v.videoWidth);c.width=Math.round(v.videoWidth*s);c.height=Math.round(v.videoHeight*s);
 c.getContext('2d').drawImage(v,0,0,c.width,c.height);const i=document.createElement('img');i.dataset.t=t.toFixed(2);i.src=c.toDataURL('image/jpeg',.8);out.appendChild(i)}
v.addEventListener('loadedmetadata',()=>{const d=v.duration||0;out.dataset.d=d;out.dataset.w=v.videoWidth;out.dataset.h=v.videoHeight;
 const step=Math.max(.5,d/120);for(let t=0;t<d;t+=step)times.push(t);next()});
v.addEventListener('seeked',()=>{const s=small();let diff=1;if(prev){let a=0;for(let j=0;j<s.length;j+=4)a+=Math.abs(s[j]-prev[j])+Math.abs(s[j+1]-prev[j+1])+Math.abs(s[j+2]-prev[j+2]);diff=a/(s.length/4*765)}
 if(diff>TH&&out.children.length<N)shot(v.currentTime);prev=s;next()});
v.addEventListener('error',()=>{out.dataset.err='видео не открывается в браузере (формат или кодек)';done()});
function next(){if(k>=times.length||out.children.length>=N)return done();v.currentTime=times[k++]}
function done(){document.title='DONE'}
</script>"""


def video_frames(p):
    import provenio_plus as X
    q = _q(p).strip('"')
    exe = X.find_browser()
    if not exe:
        raise ValueError("Нужен Microsoft Edge или Google Chrome")
    job = p.get("_job") or T.Job()
    work = tempfile.mkdtemp(prefix="provenio_vid_")
    try:
        if re.match(r"https?://", q):
            job.note("скачиваю видео")
            _, hd, _, body = T._get(q, max_bytes=300_000_000, timeout=180)
            ext = ".webm" if "webm" in (hd.get("Content-Type") or "") else ".mp4"
            src = os.path.join(work, "video" + ext)
            with open(src, "wb") as f:
                f.write(body)
        else:
            if not os.path.isfile(q):
                raise ValueError("Укажите путь к видеофайлу на компьютере или прямую ссылку на файл .mp4/.webm")
            src = os.path.join(work, "video" + os.path.splitext(q)[1].lower())
            shutil.copyfile(q, src)
        page = os.path.join(work, "frames.html")
        with open(page, "w", encoding="utf-8") as f:
            f.write(FRAMES_HTML % (os.path.basename(src), 16, 0.12))
        job.note("ищу смены сцен")
        args = [exe, "--headless=new", "--disable-gpu", "--no-first-run", "--disable-extensions", "--mute-audio",
                f"--user-data-dir={os.path.join(work, 'p')}", "--allow-file-access-from-files", "--autoplay-policy=no-user-gesture-required",
                "--virtual-time-budget=120000", "--run-all-compositor-stages-before-draw", "--dump-dom", "file:///" + page.replace("\\", "/")]
        r = subprocess.run(args, capture_output=True, timeout=240, creationflags=0x08000000 if os.name == "nt" else 0)
        dom = r.stdout.decode("utf-8", "replace")
    finally:
        shutil.rmtree(work, ignore_errors=True)
    err = re.search(r'data-err="([^"]+)"', dom)
    imgs = re.findall(r'<img data-t="([\d.]+)" src="(data:image/jpeg;base64,[^"]+)"', dom)
    meta = re.search(r'id="out"[^>]*data-d="([\d.]+)"[^>]*data-w="(\d+)"[^>]*data-h="(\d+)"', dom)
    if not imgs:
        return {"Видео": q, "Итог": err.group(1) if err else "кадры не получены",
                "Совет": "Браузер понимает MP4 (H.264) и WebM. Другие форматы откройте в плеере и сделайте снимки экрана вручную."}
    frames = [{"Время": f"{int(float(t) // 60)}:{float(t) % 60:05.2f}", "Кадр": img} for t, img in imgs]
    return {"Видео": q, "Длительность, с": round(float(meta.group(1)), 1) if meta else "—",
            "Размер": f"{meta.group(2)}×{meta.group(3)}" if meta else "—", "Ключевых кадров": len(frames), "Кадры": frames,
            "Искать по картинке": {"Google Lens": "https://lens.google.com/", "Яндекс Картинки": "https://yandex.ru/images/",
                                   "Bing Visual Search": "https://www.bing.com/visualsearch", "TinEye": "https://tineye.com/"},
            "Как искать": "Сохраните кадр (правая кнопка → сохранить) и загрузите в поиск. Лучше всего ищутся кадры с вывесками, зданиями и лицами крупным планом."}


# ======================================================================= 38. текст со скриншотов (Windows OCR)
OCR_PS = r"""
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[Text.Encoding]::UTF8
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$null=[Windows.Storage.StorageFile,Windows.Storage,ContentType=WindowsRuntime]
$null=[Windows.Media.Ocr.OcrEngine,Windows.Foundation,ContentType=WindowsRuntime]
$null=[Windows.Graphics.Imaging.BitmapDecoder,Windows.Graphics,ContentType=WindowsRuntime]
$asTask=([System.WindowsRuntimeSystemExtensions].GetMethods()|?{$_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'})[0]
function Await($op,$t){$x=$asTask.MakeGenericMethod($t).Invoke($null,@($op));$x.Wait(-1)|Out-Null;$x.Result}
$eng=[Windows.Media.Ocr.OcrEngine]::TryCreateFromUserProfileLanguages()
foreach($path in ($env:PROVENIO_OCR -split '\|')){
 try{
  $f=Await ([Windows.Storage.StorageFile]::GetFileFromPathAsync($path)) ([Windows.Storage.StorageFile])
  $s=Await ($f.OpenAsync([Windows.Storage.FileAccessMode]::Read)) ([Windows.Storage.Streams.IRandomAccessStream])
  $d=Await ([Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($s)) ([Windows.Graphics.Imaging.BitmapDecoder])
  $b=Await ($d.GetSoftwareBitmapAsync()) ([Windows.Graphics.Imaging.SoftwareBitmap])
  $r=Await ($eng.RecognizeAsync($b)) ([Windows.Media.Ocr.OcrResult])
  Write-Output ("@@FILE "+$path); $r.Lines|%{Write-Output $_.Text}; $s.Dispose()
 }catch{Write-Output ("@@FILE "+$path); Write-Output ("@@ERR "+$_.Exception.Message)}
}
"""


def ocr_files(paths, timeout=300):
    if os.name != "nt":
        raise ValueError("Распознавание текста использует Windows OCR и работает только в Windows")
    env = dict(os.environ, PROVENIO_OCR="|".join(os.path.abspath(x) for x in paths))
    r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", OCR_PS],
                       capture_output=True, timeout=timeout, env=env, creationflags=0x08000000)
    out, cur = {}, None
    for line in r.stdout.decode("utf-8", "replace").splitlines():
        if line.startswith("@@FILE "):
            cur = line[7:].strip()
            out[cur] = []
        elif cur is not None:
            out[cur].append(line)
    return {k: "\n".join(v) for k, v in out.items()}


def ocr_entities(text):
    ents = set()
    for e in re.findall(r"[\w.+-]+@[\w-]+\.[a-z]{2,}", text, re.I):
        ents.add(("email", e.lower()))
    for ph in re.findall(r"\+\d[\d\s()\-]{8,}\d", text):
        ents.add(("phone", re.sub(r"[^\d+]", "", ph)))
    for u in re.findall(r"https?://[^\s\"'<>]+", text):
        ents.add(("url", u.rstrip(".,)")))
    for n in re.findall(r"(?<![\w@])@([A-Za-z0-9_]{4,32})\b", text):
        ents.add(("account", "telegram:" + n.lower() if re.search(r"t\.me|te[lI1|]egram|телеграм", text, re.I) else "nick:" + n.lower()))
    return ents


def ocr_case(store, case_id, job=None):
    """Распознать текст на всех скриншотах кейса; найденные контакты связать с источниками как сущности."""
    atts = store.attachments(case_id)
    items = []
    done = store.kv_get(case_id, "ocr", {}) or {}
    for sid, lst in atts.items():
        for a in lst:
            if a["kind"] in ("screenshot", "stamped", "redacted") and a["file"] not in done and all(a["file"] != x[1] for x in items):
                path = os.path.join(store.snap_dir, a["file"])
                if os.path.exists(path):
                    items.append((sid, a["file"], path))
    res = ocr_files([x[2] for x in items]) if items else {}
    added = 0
    for sid, fn, path in items:
        text = res.get(os.path.abspath(path), "")
        if text.startswith("@@ERR"):
            done[fn] = {"source": sid, "error": text[6:200]}
            continue
        ents = ocr_entities(text)
        with store.lock:
            store._link_entities(case_id, sid, sorted(ents))
            store.db.commit()
        added += len(ents)
        done[fn] = {"source": sid, "text": text[:20000], "entities": sorted(f"{t}:{v}" for t, v in ents)}
    store.kv_set(case_id, "ocr", done)
    if items:
        store.audit("ocr_case", f"case={case_id} images={len(items)} entities={added}")
    rows = [{"Источник": v["source"], "Файл": k, "Найдено": ", ".join(v.get("entities", [])) or "—",
             "Текст (начало)": (v.get("text") or v.get("error", ""))[:400]} for k, v in done.items()]
    return {"Распознано сейчас": len(items), "Всего скриншотов с текстом": len(done), "Новых сущностей": added, "Скриншоты": rows,
            "Как читать": "Текст распознан Windows OCR на этом компьютере — изображения никуда не отправлялись."}


def ocr_tool(p):
    q = _q(p).strip('"')
    if not os.path.isfile(q):
        raise ValueError("Укажите путь к картинке на компьютере (PNG, JPG). Все скриншоты кейса — «Анализ → Текст со скриншотов».")
    text = ocr_files([q]).get(os.path.abspath(q), "")
    if text.startswith("@@ERR"):
        raise ValueError("Windows OCR: " + text[6:200])
    ents = ocr_entities(text)
    return {"Файл": q, "Текст": text or "текст не найден", "Найдено": sorted(f"{t}: {v}" for t, v in ents) or "нет",
            "Подсказки страны": country_clues(text)["Кандидаты"]}


TOOLS = {"craft": craft, "flight_check": flight_check, "vin_plate": vin_plate, "text_geolocate": text_geolocate,
         "country_hints": country_hints, "shadow_height": shadow_height, "cadastre": cadastre, "wigle": wigle,
         "video_frames": video_frames, "ocr_image": ocr_tool}
T.TOOLS.update(TOOLS)
