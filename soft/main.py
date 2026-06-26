import os
import json
import httpx
from fastapi import FastAPI
from pydantic import BaseModel
from typing import Optional

# Импортируем ML-инструменты для мгновенного локального ИИ-анализа текста
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression

app = FastAPI(title="AI Shield: Fast Local Core v2")

# ─── ЭКСПРЕСС ОБУЧЕНИЕ ЛОКАЛЬНОГО NLP-ДВИЖКА (0 МБ памяти) ────────────────────
X_train = [
    "официальный сайт афм подтвердите пароль",
    "вход в личный кабинет дбо авторизация",
    "срочно введите ваши данные для отмены блокировки счета",
    "выиграйте грант проверка эцп получить деньги",
    "уважаемый сотрудник, срочно обновите пароль дбо",
    "обычный рабочий отчет по транзакциям за квартал",
    "график отпусков сотрудников департамента",
    "инструкция по настройке локальной сети",
    "привет высылаю обновленное расписание совещаний"
]
y_train = [1, 1, 1, 1, 1, 0, 0, 0, 0]  # 1 — угроза, 0 — легитимно

vectorizer = TfidfVectorizer()
X_train_vectorized = vectorizer.fit_transform(X_train)
nlp_model = LogisticRegression()
nlp_model.fit(X_train_vectorized, y_train)

# ─── ЛОКАЛЬНЫЙ ДВИЖОК ДАТАСЕТОВ (Абсолютные пути на Kali) ─────────────────────
def load_set(path: str, comment_char="#") -> set:
    try:
        with open(path) as f:
            return {
                line.strip().lower()
                for line in f
                if line.strip() and not line.startswith(comment_char)
            }
    except FileNotFoundError:
        print(f"⚠️ База фидов не найдена по пути: {path}")
        return set()

def load_hashes(path: str) -> set:
    try:
        with open(path) as f:
            data = json.load(f)
        return {e["md5_hash"].lower() for e in data.get("data", [])}
    except Exception:
        print(f"⚠️ Ошибка загрузки хэшей по пути: {path}")
        return set()

# Путь к твоему датасету на Kali Linux
DATASET_DIR = "/home/amir/Hackathon/dataset"
MALICIOUS_IPS     = load_set(os.path.join(DATASET_DIR, "feodo_ips.txt"))
MALICIOUS_DOMAINS = load_set(os.path.join(DATASET_DIR, "urlhaus_domains.txt"))
MALICIOUS_HASHES  = load_hashes(os.path.join(DATASET_DIR, "malware_hashes.json"))

def local_feed_check(url: str = "", md5: str = "") -> dict | None:
    domain = url.replace("https://","").replace("http://","").split("/")[0].split(":")[0].lower()
    if domain in MALICIOUS_IPS:
        return {"found": True, "source": "feodo_tracker", "ioc": domain, "threat_type": "C2"}
    if domain in MALICIOUS_DOMAINS:
        return {"found": True, "source": "urlhaus", "ioc": domain, "threat_type": "malware_distribution"}
    if md5 and md5.lower() in MALICIOUS_HASHES:
        return {"found": True, "source": "malwarebazaar", "ioc": md5, "threat_type": "malware"}
    return None

# ─── Внешний ThreatFox API (С полной изоляцией ошибок и таймаутом 5 сек) ──────
THREATFOX_API = "https://threatfox-api.abuse.ch/api/v1/"

async def threatfox_check(ioc: str) -> dict | None:
    """Проверка URL/IP/домена/хэша в базе ThreatFox. Полностью изолирована try/except."""
    if not ioc:
        return None
    
    clean = ioc.replace("https://","").replace("http://","").split("/")[0].split(":")[0]
    
    try:
        # Уменьшили таймаут до 5 секунд. Ловим любые ConnectError / Timeout
        async with httpx.AsyncClient(timeout=5) as c:
            r = await c.post(THREATFOX_API, json={"query": "search_ioc", "search_term": clean})
        
        # Защита от кривого ответа сети (например, если Wi-Fi площадки перенаправил на авторизацию)
        try:
            data = r.json()
        except Exception:
            return None

        if data.get("query_status") != "ok":
            return None
            
        entries = data.get("data", [])
        if not entries:
            return None
            
        e = entries[0]
        return {
            "found":       True,
            "ioc":         e.get("ioc"),
            "malware":     e.get("malware"),
            "threat_type": e.get("threat_type"),
            "tags":        e.get("tags", []),
            "confidence":  e.get("confidence_level"),
            "reporter":    e.get("reporter"),
        }
    except Exception:
        # Любая сетевая ошибка (включая Name or service not known) безопасно возвращает None
        return None

# ─── Whitelist ────────────────────────────────────────────────────────────────
WHITELIST_FILE = "whitelist.json"

def load_whitelist() -> dict:
    if os.path.exists(WHITELIST_FILE):
        with open(WHITELIST_FILE) as f:
            return json.load(f)
    return {"domains": [], "hashes": []}

def save_whitelist(wl: dict):
    with open(WHITELIST_FILE, "w") as f:
        json.dump(wl, f, ensure_ascii=False, indent=2)

def is_whitelisted(url: str = "", md5: str = "") -> bool:
    wl = load_whitelist()
    domain = url.replace("https://","").replace("http://","").split("/")[0]
    return domain in wl["domains"] or md5 in wl["hashes"]

# ─── Pydantic Models ──────────────────────────────────────────────────────────
class TestPayload(BaseModel):
    url:       str
    text:      str
    file_name: str
    file_md5:  str
    file_bytes_b64: Optional[str] = None

class WhitelistAddRequest(BaseModel):
    domain: Optional[str] = ""
    md5:    Optional[str] = ""

# ─── Endpoints ────────────────────────────────────────────────────────────────
@app.post("/api/v1/browser/analyze")
async def analyze_input(payload: TestPayload):
    # 1. Проверка белого списка
    if is_whitelisted(url=payload.url, md5=payload.file_md5):
        return {
            "anomaly_score": 0,
            "severity": "SAFE",
            "reasons": ["Ресурс/файл находится в белом списке."],
            "agent_advice": "Действий не требуется. Исключение добавлено администратором.",
        }

    # 2. Мгновенная проверка по локальным фидам (Feodo, URLhaus, Bazaar)
    local_res = local_feed_check(url=payload.url, md5=payload.file_md5)
    if local_res:
        return {
            "anomaly_score": 100,
            "severity": "CRITICAL",
            "reasons": [f"IoC обнаружен в локальном фиде ({local_res['source']}): {local_res['ioc']}"],
            "agent_advice": "Заблокировано локальной сигнатурной базой АФМ. Не открывать.",
            "threatfox_result": local_res
        }

    # 3. Внешний ThreatFox API (теперь вызывается абсолютно безопасно)
    tf_result = None
    if payload.url:
        tf_result = await threatfox_check(payload.url)
    if tf_result is None and payload.file_md5:
        tf_result = await threatfox_check(payload.file_md5)

    # 4. Локальный контентный ИИ-анализ текста (NLP)
    reasons = []
    agent_advice = "Ресурс выглядит легитимно. Дополнительных действий не требуется."
    
    # Считаем вероятность угрозы через модель машинного обучения
    text_to_analyze = payload.text.lower() if payload.text else ""
    vec = vectorizer.transform([text_to_analyze])
    prob = float(nlp_model.predict_proba(vec)[0][1] * 100)
    
    anomaly_score = int(prob)
    severity = "SAFE"

    # Эвристические правила
    if "пароль" in text_to_analyze or "password" in text_to_analyze or "дбо" in text_to_analyze:
        anomaly_score = max(anomaly_score, 65)
        reasons.append("Обнаружены критические ключевые слова (Запрос пароля / Авторизация ДБО).")
    
    # Сборка финального вердикта
    if tf_result:
        anomaly_score = 95
        severity = "CRITICAL"
        reasons.append(f"ThreatFox подтвердил угрозу: {tf_result.get('malware', 'Unknown Threat')}")
        agent_advice = "Срочно изолируйте хост. IoC подтвержден глобальной базой ThreatFox."
    elif anomaly_score >= 75:
        severity = "CRITICAL"
        reasons.append(f"Локальный ИИ-анализатор зафиксировал паттерны фишинга/социальной инженерии (Уверенность {anomaly_score}%).")
        agent_advice = "Потенциальная атака. Запретите ввод учетных данных на данном ресурсе."
    elif anomaly_score >= 35:
        severity = "SUSPICIOUS"
        reasons.append(f"Повышенный фон аномалии контента (Рейтинг подозрения: {anomaly_score}%).")
        agent_advice = "Будьте внимательны. Проверьте легитимность отправителя формы."

    if not reasons:
        reasons.append("Контент прошел проверку. Паттернов угроз не обнаружено.")

    response_data = {
        "anomaly_score": anomaly_score,
        "severity": severity,
        "reasons": reasons,
        "agent_advice": agent_advice
    }
    
    if tf_result:
        response_data["threatfox_result"] = tf_result
        
    return response_data


@app.get("/api/v1/whitelist")
def get_whitelist(): 
    return load_whitelist()

@app.post("/api/v1/whitelist/add")
def add_to_whitelist(req: WhitelistAddRequest):
    wl = load_whitelist()
    added = []
    if req.domain and req.domain not in wl["domains"]:
        wl["domains"].append(req.domain)
        added.append(f"domain: {req.domain}")
    if req.md5 and req.md5 not in wl["hashes"]:
        wl["hashes"].append(req.md5)
        added.append(f"md5: {req.md5}")
    save_whitelist(wl)
    return {"status": "ok", "added": added, "whitelist": wl}

@app.delete("/api/v1/whitelist/remove")
def remove_from_whitelist(req: WhitelistAddRequest):
    wl = load_whitelist()
    removed = []
    if req.domain and req.domain in wl["domains"]:
        wl["domains"].remove(req.domain)
        removed.append(f"domain: {req.domain}")
    if req.md5 and req.md5 in wl["hashes"]:
        wl["hashes"].remove(req.md5)
        removed.append(f"md5: {req.md5}")
    save_whitelist(wl)
    return {"status": "ok", "removed": removed, "whitelist": wl}
