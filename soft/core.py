import re
import os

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
    import json
    try:
        with open(path) as f:
            data = json.load(f)
        return {e["md5_hash"].lower() for e in data.get("data", [])}
    except Exception:
        print(f"⚠️ Ошибка загрузки хэшей по пути: {path}")
        return set()

# Базовый путь к твоему датасету на Kali Linux
DATASET_DIR = "/home/amir/Hackathon/dataset"

# Загружаем базы по абсолютным путям при старте приложения
MALICIOUS_IPS     = load_set(os.path.join(DATASET_DIR, "feodo_ips.txt"))
MALICIOUS_DOMAINS = load_set(os.path.join(DATASET_DIR, "urlhaus_domains.txt"))
MALICIOUS_HASHES  = load_hashes(os.path.join(DATASET_DIR, "malware_hashes.json"))

def local_check(url: str = "", md5: str = "") -> dict | None:
    """Быстрая локальная проверка. Если найдено — возвращает результат, Gemini не вызываем."""
    domain = url.replace("https://","").replace("http://","").split("/")[0].split(":")[0].lower()
    ip     = domain  # если URL это IP

    if ip in MALICIOUS_IPS:
        return {"found": True, "source": "feodo_tracker", "ioc": ip, "threat_type": "C2"}

    if domain in MALICIOUS_DOMAINS:
        return {"found": True, "source": "urlhaus", "ioc": domain, "threat_type": "malware_distribution"}

    if md5 and md5.lower() in MALICIOUS_HASHES:
        return {"found": True, "source": "malwarebazaar", "ioc": md5, "threat_type": "malware"}

    return None
