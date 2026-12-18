import pandas as pd


LEVELS = ["низкий", "средний", "высокий", "критический"]


def analyze_dns(rows, limit):
    dns = pd.DataFrame(rows, columns=["ip", "time"])
    dns = dns.sort_values("time").set_index("time")
    stats = []
    for ip, group in dns.groupby("ip"):
        # Запросы по обе стороны границы минуты могут относиться к одному всплеску.
        peak = int(group["ip"].rolling("60s").count().max())
        stats.append({"ip": ip, "total": len(group), "peak_60s": peak, "alert": peak >= limit})
    return sorted(stats, key=lambda row: row["peak_60s"], reverse=True)


def risk_score(cvss, peak, count, cfg):
    # До 50 баллов за CVSS, 40 за частоту DNS и 10 за повторные срабатывания.
    score = 5 * (cvss or 0)
    score += 40 * min(peak / cfg["dns_cap"], 1)
    score += 10 * min(count / cfg["alert_cap"], 1)
    return round(score, 1)


def risk_level(score, limits):
    medium, high, critical = limits
    if score >= critical:
        return "критический"
    if score >= high:
        return "высокий"
    if score >= medium:
        return "средний"
    return "низкий"


def correlate(stats, hits, bulletins, cfg):
    peaks = {row["ip"]: row["peak_60s"] for row in stats}
    by_cve = {}
    for item in bulletins:
        for cve in item["cves"]:
            if cve not in by_cve or item["cvss"] > by_cve[cve]["cvss"]:
                by_cve[cve] = item

    # Повторные события с одной парой (IP, CVE) считаю одной угрозой.
    cases = [(ip, cve, n, by_cve.get(cve)) for (ip, cve), n in hits.items()]
    seen_ips = {ip for ip, cve in hits}
    seen_cves = {cve for ip, cve in hits}

    # Если доступен только один источник, сохраняю его срабатывания отдельно.
    for row in stats:
        if row["alert"] and row["ip"] not in seen_ips:
            cases.append((row["ip"], None, 0, None))
    for item in bulletins:
        if item["alert"] and seen_cves.isdisjoint(item["cves"]):
            cases.append((None, item["cves"][0], 0, item))

    threats = []
    for ip, cve, count, bulletin in cases:
        peak = peaks.get(ip, 0)
        cvss = bulletin["cvss"] if bulletin else None
        score = risk_score(cvss, peak, count, cfg)
        threats.append({
            "ip": ip, "cve": cve, "bulletin": bulletin["id"] if bulletin else None,
            "cvss": cvss, "peak_60s": peak, "alert_count": count,
            "matched": bool(count and bulletin),
            "risk_score": score, "risk_level": risk_level(score, cfg["risk_limits"])
        })
    return sorted(threats, key=lambda row: row["risk_score"], reverse=True)
