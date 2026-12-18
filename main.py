import argparse
import csv
import json
import logging
import os
from pathlib import Path

from analysis import LEVELS, analyze_dns, correlate
from charts import draw_dns, draw_risks
from sources import load_vulners, read_events


FOLDER = Path(__file__).resolve().parent


def settings():
    parser = argparse.ArgumentParser(description="Анализ журнала Suricata и данных Vulners")
    parser.add_argument("--log", "--log-file", type=Path, help="Путь к журналу Suricata")
    parser.add_argument("--dns-limit", type=int, help="Порог DNS-запросов за 60 секунд")
    parser.add_argument("--cvss", "--cvss-threshold", type=float, help="Порог CVSS от 0 до 10")
    parser.add_argument("--format", choices=["json", "csv"], help="Формат отчета")
    parser.add_argument("--offline", action="store_true", help="Не обращаться к сети")
    args = parser.parse_args()

    cfg = json.loads((FOLDER / "config.example.json").read_text(encoding="utf-8-sig"))
    local = FOLDER / "config.json"
    if local.exists():
        try:
            cfg.update(json.loads(local.read_text(encoding="utf-8-sig")))
        except (ValueError, TypeError, OSError):
            parser.error("Не удалось прочитать config.json. Проверьте формат настроек.")
    cfg["vulners_api_key"] = os.getenv("VULNERS_API_KEY") or cfg["vulners_api_key"]
    for field in ("log_path", "cache_path", "output_dir"):
        cfg[field] = FOLDER / cfg[field]
    if args.log is not None:
        cfg["log_path"] = args.log.resolve()
    if args.cvss is not None:
        cfg["cvss_limit"] = args.cvss
    if args.dns_limit is not None:
        cfg["dns_limit"] = args.dns_limit
    if args.format:
        cfg["report_format"] = args.format

    if cfg["report_format"] not in ("json", "csv"):
        parser.error("Формат должен быть json или csv")
    if not 0 <= cfg["cvss_limit"] <= 10:
        parser.error("Порог CVSS должен быть от 0 до 10")
    if min(cfg["dns_limit"], cfg["timeout"], cfg["dns_cap"], cfg["alert_cap"]) <= 0:
        parser.error("Лимиты и время ожидания должны быть положительными")
    medium, high, critical = cfg["risk_limits"]
    if not 0 < medium < high < critical <= 100:
        parser.error("Проверьте границы уровней риска")
    return cfg, args.offline


def setup_logging(folder):
    folder.mkdir(parents=True, exist_ok=True)
    console = logging.StreamHandler()
    console.setLevel(logging.WARNING)
    log = logging.FileHandler(folder / "monitoring.log", encoding="utf-8")
    log.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    logging.basicConfig(level=logging.INFO, handlers=[log, console], format="%(message)s", force=True)


def respond(threats, folder):
    # Файл уведомлений содержит сообщения только за последний запуск.
    with (folder / "notifications.txt").open("w", encoding="utf-8") as file:
        for row in threats:
            level = row["risk_level"]
            target = " / ".join(x for x in (row["ip"], row["cve"]) if x)
            message = f'{target} - риск {level} ({row["risk_score"]:g} из 100)'
            if level == "низкий":
                row["action"] = "Запись в журнал"
                logging.info(message)
            elif level == "средний":
                row["action"] = "Предупреждение в консоли"
                logging.warning("[Проверить] " + message)
            else:
                row["action"] = "Локальное уведомление"
                if level == "критический" and row["ip"]:
                    row["action"] += " и имитация блокировки IP"
                notice = f'{row["action"]}: {message}'
                logging.warning(notice)
                print(notice, file=file)


def save_report(report, folder, fmt):
    if fmt == "json":
        with (folder / "report.json").open("w", encoding="utf-8") as file:
            json.dump(report, file, ensure_ascii=False, indent=4)
    else:
        columns = ["ip", "cve", "bulletin", "cvss", "peak_60s", "alert_count",
                   "matched", "risk_score", "risk_level", "action"]
        with (folder / "report.csv").open("w", encoding="utf-8-sig", newline="") as file:
            writer = csv.DictWriter(file, fieldnames=columns)
            writer.writeheader()
            writer.writerows(report["threats"])


def main():
    cfg, offline = settings()
    folder = cfg["output_dir"]
    setup_logging(folder)
    logging.info("Начало проверки")
    dns, hits, skipped = read_events(cfg["log_path"])
    stats = analyze_dns(dns, cfg["dns_limit"])
    bulletins, source = load_vulners(cfg, offline)

    # Сохраняю исходные срабатывания отдельно от итогового списка угроз.
    alerts = []
    for row in stats:
        if row["alert"]:
            alerts.append(f'{row["ip"]} - {row["peak_60s"]} DNS-запросов за 60 секунд')
    for item in bulletins:
        if item["alert"]:
            alerts.append(f'{item["id"]} - оценка CVSS {item["cvss"]:.1f} из 10')

    for message in alerts:
        logging.warning("[Базовое правило] " + message)

    threats = correlate(stats, hits, bulletins, cfg)
    counts = {level: 0 for level in LEVELS}
    for row in threats:
        counts[row["risk_level"]] += 1
    respond(threats, folder)
    report = {
        "suricata": {"requests": len(dns), "limit_60s": cfg["dns_limit"], "by_ip": stats,
                     "cve_events": sum(hits.values()), "skipped": skipped},
        "vulners": {"source": source, "cvss_limit": cfg["cvss_limit"], "bulletins": bulletins},
        "alerts": alerts,
        "risk_limits": cfg["risk_limits"],
        "dns_cap": cfg["dns_cap"], "alert_cap": cfg["alert_cap"],
        "risk_distribution": counts,
        "threats": threats
    }
    fmt = cfg["report_format"]
    save_report(report, folder, fmt)
    draw_dns(stats, cfg["dns_limit"], folder)
    draw_risks(counts, folder)
    print(f"DNS-запросов: {len(dns)}. Бюллетеней Vulners: {len(bulletins)} ({source}).")
    print(f"Срабатываний базовых правил: {len(alerts)}. Угроз: {len(threats)}.")
    print(f"Сохранены report.{fmt}, dns.png и risk.png.")
    logging.info("Проверка завершена. Отчет report.%s. Распределение: %s", fmt, counts)


if __name__ == "__main__":
    main()
