import json
import os
from pathlib import Path

import matplotlib.pyplot as plt
import pandas as pd
import requests
from matplotlib.ticker import MaxNLocator

plt.switch_backend("Agg")

FOLDER = Path(__file__).resolve().parent
VULNERS_URL = "https://vulners.com/api/v3/search/id/"
DNS_LIMIT = 10
CVSS_LIMIT = 7.0


def analyze_dns():
    rows = []
    with open(FOLDER / "eve.jsonl", encoding="utf-8") as file:
        for line in file:
            if not line.strip():
                continue
            event = json.loads(line)
            if event.get("event_type") != "dns":
                continue
            # В Suricata 7 запрос называется query, в Suricata 8 - request.
            if event["dns"]["type"] in ("request", "query"):
                rows.append([event["src_ip"], event["timestamp"]])

    dns = pd.DataFrame(rows, columns=["ip", "time"])
    dns["time"] = pd.to_datetime(dns["time"], utc=True)
    dns = dns.sort_values("time").set_index("time")

    stats = []
    for ip, group in dns.groupby("ip"):
        # Для каждого запроса считаю, сколько их было за последние 60 секунд.
        peak = int(group["ip"].rolling("60s").count().max())
        stats.append({
            "ip": ip,
            "total": len(group),
            "peak_60s": peak,
            "alert": peak >= DNS_LIMIT
        })
    return sorted(stats, key=lambda row: row["peak_60s"], reverse=True)


def get_scores():
    with open(FOLDER / "vulners.json", encoding="utf-8") as file:
        saved = json.load(file)

    key = os.getenv("VULNERS_API_KEY")
    try:
        if key:
            response = requests.post(
                VULNERS_URL, headers={"X-Api-Key": key},
                json={"id": list(saved), "fields": ["id", "cvss"]}, timeout=5
            )
            response.raise_for_status()
            docs = response.json()["data"]["documents"]
        else:
            # Без ключа пробую открыть публичную JSON-карточку каждого бюллетеня.
            docs = {}
            for code in saved:
                response = requests.get(VULNERS_URL, params={"id": code}, timeout=5)
                response.raise_for_status()
                docs[code] = response.json()["data"]["documents"][code]

        scores = {code: float(docs[code]["cvss"]["score"]) for code in saved}
        if not all(0 <= score <= 10 for score in scores.values()):
            raise ValueError("Оценка CVSS вне диапазона")
        return scores, "Vulners API"

    except (requests.RequestException, KeyError, TypeError, ValueError):
        # Если запрос не удался, беру весь набор оценок из одной сохраненной копии.
        print("Не удалось обновить весь список. Использую сохраненные оценки Vulners.")
        return {code: item["cvss"]["score"] for code, item in saved.items()}, "vulners.json"


def draw_chart(stats):
    top = stats[:5]
    ips = [row["ip"] for row in top]
    peaks = [row["peak_60s"] for row in top]
    colors = ["#c34532" if row["alert"] else "#28758a" for row in top]

    fig, ax = plt.subplots(figsize=(9, 4.5))
    bars = ax.barh(ips, peaks, color=colors, height=0.58)
    ax.invert_yaxis()
    if not top:
        ax.text(0.5, 0.5, "Нет DNS-запросов", transform=ax.transAxes, ha="center")
    ax.bar_label(bars, padding=6, fontsize=11, fontweight="bold")
    ax.axvline(DNS_LIMIT, color="#303b4f", linestyle="--", label=f"Порог срабатывания: {DNS_LIMIT}")
    ax.set_xlim(0, max(peaks + [DNS_LIMIT]) * 1.17)
    ax.xaxis.set_major_locator(MaxNLocator(integer=True))
    ax.set_title("Топ-5 IP-адресов по числу DNS-запросов", loc="left", fontsize=16, pad=15)
    ax.set_xlabel("Максимальное число запросов за 60 секунд", labelpad=9)
    ax.spines[["top", "right", "left"]].set_visible(False)
    ax.tick_params(axis="y", length=0, pad=8)
    ax.legend(loc="lower right", frameon=False)
    fig.tight_layout()
    fig.savefig(FOLDER / "dns.png", dpi=160)
    plt.close(fig)


def main():
    stats = analyze_dns()
    alerts = []
    for row in stats:
        if row["alert"]:
            alerts.append(f'{row["ip"]} - {row["peak_60s"]} DNS-запросов за 60 секунд')

    scores, source = get_scores()
    bulletins = []
    for code, score in scores.items():
        bulletins.append({"id": code, "cvss": score, "alert": score >= CVSS_LIMIT})
        if score >= CVSS_LIMIT:
            alerts.append(f"{code} - оценка CVSS {score:.1f} из 10")

    total = sum(row["total"] for row in stats)
    print(f"DNS-запросов: {total}. IP-адресов: {len(stats)}.")
    print(f"Бюллетеней Vulners: {len(bulletins)}. Источник: {source}.")
    for message in alerts:
        print("[ВНИМАНИЕ]", message)
    print("Всего предупреждений:", len(alerts))

    report = {
        "suricata": {"requests": total, "limit_60s": DNS_LIMIT, "by_ip": stats},
        "vulners": {"source": source, "cvss_limit": CVSS_LIMIT, "bulletins": bulletins},
        "alerts": alerts
    }
    with open(FOLDER / "report.json", "w", encoding="utf-8") as file:
        json.dump(report, file, ensure_ascii=False, indent=4)
    draw_chart(stats)
    print("Сохранены report.json и dns.png")


if __name__ == "__main__":
    main()
