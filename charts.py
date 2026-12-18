import matplotlib.pyplot as plt
from matplotlib.ticker import MaxNLocator

from analysis import LEVELS

plt.switch_backend("Agg")


def draw_dns(stats, limit, folder):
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
    ax.axvline(limit, color="#303b4f", linestyle="--", label=f"Порог срабатывания: {limit}")
    ax.set_xlim(0, max(peaks + [limit]) * 1.17)
    ax.xaxis.set_major_locator(MaxNLocator(integer=True))
    ax.set_title("Топ-5 IP-адресов по числу DNS-запросов", loc="left", fontsize=16, pad=15)
    ax.set_xlabel("Максимальное число запросов за 60 секунд", labelpad=9)
    ax.spines[["top", "right", "left"]].set_visible(False)
    ax.tick_params(axis="y", length=0, pad=8)
    ax.legend(loc="lower right", frameon=False)
    fig.tight_layout()
    fig.savefig(folder / "dns.png", dpi=160)
    plt.close(fig)


def draw_risks(counts, folder):
    labels = [level.capitalize() for level in LEVELS]
    values = [counts[level] for level in LEVELS]
    colors = ["#28758a", "#d99b26", "#d86931", "#aa3144"]
    fig, ax = plt.subplots(figsize=(9, 4.5))
    bars = ax.bar(labels, values, color=colors, width=0.56)
    ax.bar_label(bars, padding=5, fontsize=12, fontweight="bold")
    ax.set_title("Распределение угроз по уровням риска", loc="left", fontsize=16, pad=15)
    ax.set_ylabel("Количество угроз", labelpad=10)
    ax.set_ylim(0, max(values) + 1)
    ax.yaxis.set_major_locator(MaxNLocator(integer=True))
    ax.set_axisbelow(True)
    ax.grid(axis="y", color="#e2e8ec")
    ax.spines[["top", "right", "left"]].set_visible(False)
    ax.tick_params(length=0, pad=8, labelsize=11)
    fig.tight_layout()
    fig.savefig(folder / "risk.png", dpi=160)
    plt.close(fig)
