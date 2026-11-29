"""3.5: локальная языковая модель через Ollama (http://127.0.0.1:11434).

Текст кейса не покидает компьютер. Каждый запрос записывается в журнал использования ИИ
(хэши запроса и ответа), если известен кейс.
"""
import json
import urllib.parse
import urllib.request

import provenio as P

DEFAULT_URL = "http://127.0.0.1:11434"


def _base():
    st = P.load_settings()
    url = (st.get("ollama_url") or DEFAULT_URL).strip().rstrip("/")
    host = urllib.parse.urlparse(url).hostname or ""
    return url, (st.get("ollama_model") or "").strip(), host


def _open(req, timeout):
    # локальный сервер: без прокси из настроек, иначе запрос уйдёт в Tor/прокси и не дойдёт
    return urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=timeout)


def models():
    url, _, _ = _base()
    try:
        with _open(urllib.request.Request(url + "/api/tags"), 5) as r:
            return [m["name"] for m in json.loads(r.read()).get("models", [])]
    except Exception as e:
        raise ConnectionError(f"Ollama не отвечает по адресу {url}. Установите её с ollama.com и скачайте модель, "
                              f"например «ollama pull qwen2.5:7b» ({type(e).__name__})")


def generate(prompt, purpose="", system="", store=None, case_id=None, timeout=600):
    url, model, host = _base()
    if not model:
        ms = models()
        if not ms:
            raise ValueError("В Ollama нет ни одной модели. Выполните, например: ollama pull qwen2.5:7b")
        model = ms[0]
    body = {"model": model, "prompt": prompt, "stream": False, "options": {"temperature": 0.2}}
    if system:
        body["system"] = system
    req = urllib.request.Request(url + "/api/generate", data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json"})
    try:
        with _open(req, timeout) as r:
            j = json.loads(r.read())
    except Exception as e:
        raise ConnectionError(f"Ollama не ответила ({type(e).__name__}: {str(e)[:80]})")
    text = (j.get("response") or "").strip()
    if store is not None and case_id:
        store.ai_log_add(case_id, "Ollama" + ("" if host in ("127.0.0.1", "localhost", "::1") else f" ({host})"),
                         model, purpose, (system + "\n\n" + prompt).strip(), text)
    return {"text": text, "model": model, "local": host in ("127.0.0.1", "localhost", "::1")}
