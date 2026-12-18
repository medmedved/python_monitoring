import json
import logging
import re
from collections import Counter
from ipaddress import ip_address

import pandas as pd
import requests


VULNERS_URL = "https://vulners.com/api/v3/search/id/"


def read_events(path):
    dns = []
    hits = Counter()
    skipped = 0
    try:
        # Читаю по одной строке, чтобы не потерять весь журнал из-за одной ошибки.
        with path.open("rb") as file:
            for number, line in enumerate(file, 1):
                if not line.strip():
                    continue
                try:
                    event = json.loads(line)
                    kind = event["event_type"]
                    if kind not in ("dns", "alert"):
                        continue
                    if not isinstance(event["timestamp"], str) or not isinstance(event["src_ip"], str):
                        raise ValueError
                    ip = str(ip_address(event["src_ip"]))
                    time = pd.to_datetime(event["timestamp"], utc=True)
                    if not isinstance(time, pd.Timestamp) or not 1 <= time.year <= 9999:
                        raise ValueError
                    if kind == "dns":
                        if event["dns"]["type"] in ("request", "query"):
                            dns.append((ip, time))
                    else:
                        codes = event["alert"].get("metadata", {}).get("cve", [])
                        if isinstance(codes, str):
                            codes = [codes]
                        if not isinstance(codes, list):
                            raise ValueError
                        cves = {code.upper().replace("_", "-") for code in codes}
                        for cve in sorted(cves):
                            if re.fullmatch(r"CVE-\d{4}-\d{4,}", cve):
                                hits[ip, cve] += 1
                except (ValueError, KeyError, TypeError, AttributeError, OverflowError):
                    skipped += 1
                    logging.warning("Suricata: пропущена поврежденная строка %d", number)
    except OSError as error:
        logging.warning("Не удалось прочитать журнал %s (%s)", path, error.strerror)
    if not dns and not hits:
        logging.warning("В журнале нет подходящих DNS-запросов или событий с CVE")
    logging.info("Suricata: DNS-запросов %d, событий с CVE %d", len(dns), sum(hits.values()))
    return dns, hits, skipped


def request_documents(ids, key, timeout):
    docs = {}
    try:
        if key:
            response = requests.post(
                VULNERS_URL, headers={"X-Api-Key": key},
                json={"id": ids, "fields": ["id", "cvelist", "cvss"]},
                timeout=timeout, allow_redirects=False
            )
            response.raise_for_status()
            docs = response.json()["data"]["documents"]
        else:
            # У публичных JSON-карточек Vulners один идентификатор на запрос.
            for code in ids:
                response = requests.get(VULNERS_URL, params={"id": code}, timeout=timeout)
                response.raise_for_status()
                docs[code] = response.json()["data"]["documents"][code]
    except requests.Timeout:
        logging.warning("Vulners: истекло время ожидания ответа")
    except requests.HTTPError as error:
        status = getattr(error.response, "status_code", None)
        if status == 429:
            logging.warning("Vulners: превышен лимит запросов (HTTP 429)")
        else:
            logging.warning("Vulners: ошибка HTTP %s", status)
    except (ValueError, KeyError, TypeError):
        logging.warning("Vulners: некорректный ответ API")
    except requests.RequestException:
        logging.warning("Vulners: ошибка соединения с API")
    # Если запрос оборвался, уже полученные карточки остаются в словаре.
    return docs


def parse_document(code, doc, source, limit):
    if doc["id"] != code:
        raise ValueError
    score = float(doc["cvss"]["score"])
    if not 0 <= score <= 10:
        raise ValueError
    # Для бюллетеней Ubuntu номер USN и номер CVE различаются.
    cves = [code] if code.startswith("CVE-") else doc["cvelist"]
    if not isinstance(cves, list) or not cves:
        raise ValueError
    for cve in cves:
        if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve):
            raise ValueError
    return {"id": code, "cves": cves, "cvss": score, "alert": score >= limit, "source": source}


def load_vulners(cfg, offline):
    ids = cfg["bulletin_ids"]
    cache = cfg["cache_path"]
    try:
        saved = json.loads(cache.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        logging.warning("Не удалось прочитать сохраненные данные Vulners: %s", cache)
        saved = {}

    docs = {} if offline else request_documents(ids, cfg["vulners_api_key"], cfg["timeout"])
    bulletins = []
    for code in ids:
        for records, source in [(docs, "Vulners API"), (saved, cache.name)]:
            try:
                item = parse_document(code, records[code], source, cfg["cvss_limit"])
            except (KeyError, ValueError, TypeError, OverflowError):
                if records is docs and docs:
                    logging.warning("Vulners: нет корректного ответа для %s", code)
                continue
            bulletins.append(item)
            break
        else:
            logging.warning("Нет данных для %s", code)
    if not offline and any(item["source"] == cache.name for item in bulletins):
        logging.warning("Для недостающих оценок использую сохраненные данные %s", cache.name)
    sources = sorted({item["source"] for item in bulletins})
    logging.info("Vulners: загружено бюллетеней %d, источники %s", len(bulletins), sources)
    return bulletins, ", ".join(sources) or "нет данных"
