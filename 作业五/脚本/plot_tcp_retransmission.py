from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch

from plot_tcp_congestion import DARK_THEME


BACKGROUND = DARK_THEME["figure.facecolor"]
DATA = "#6ebaff"
ACK = "#7dd3bf"
LOSS = "#ff8f91"
TIMEOUT = "#ffad66"


def draw_message(ax, start, end, label, label_at, color, *, ack=False, lost=False):
    ax.add_patch(FancyArrowPatch(
        start, end, arrowstyle="-" if lost else "-|>",
        mutation_scale=13, shrinkA=0, shrinkB=0,
        linewidth=1.8, color=color, linestyle=(0, (4, 2.5)) if ack else "solid",
    ))
    if lost:
        ax.plot(*end, marker="x", markersize=8, markeredgewidth=2, color=color)
    ax.text(
        *label_at, label, ha="center", va="center", fontsize=11.5, color=color,
        bbox={"facecolor": BACKGROUND, "edgecolor": "none", "pad": 2},
    )


def main():
    with plt.rc_context(DARK_THEME):
        figure, ax = plt.subplots(figsize=(8.9, 5.6))
        figure.subplots_adjust(left=0.02, right=0.98, top=0.98, bottom=0.03)
        ax.set(xlim=(0, 14), ylim=(10.9, 0), facecolor=BACKGROUND)
        ax.set_axis_off()
        ax.text(
            7, 0.43, "第 3 题（4） TCP 确认丢失与超时重传",
            ha="center", va="center", fontsize=17,
        )

        host_a, host_b = 2.35, 11.6
        for position, name in [(host_a, "主机 A"), (host_b, "主机 B")]:
            ax.vlines(position, 1.62, 10.59, color="#65758a", linestyle=(0, (4, 4)))
            ax.text(
                position, 1.34, name, ha="center", va="center", fontsize=13,
                bbox={"boxstyle": "round,pad=0.5", "facecolor": "#1b2431", "edgecolor": "#54677f"},
            )

        first_send, timeout = 2.2, 6.58
        ax.vlines(1.55, first_send, timeout, color="#9baabb", linewidth=1.1)
        ax.hlines([first_send, timeout], 1.43, 1.67, color="#9baabb", linewidth=1.1)
        ax.text(1.25, (first_send + timeout) / 2, "首段计时", ha="right", va="center", fontsize=10)
        ax.text(1.39, timeout, "RTO 到期", ha="right", va="center", fontsize=10, color=TIMEOUT)

        # 纵坐标只表示事件先后，向下为时间推进。
        draw_message(ax, (host_a, first_send), (host_b, 3.11), "Seq=127 · 80 字节", (7.15, 2.32), DATA)
        draw_message(ax, (host_a, 2.96), (host_b, 4.57), "Seq=207 · 40 字节", (6.85, 3.28), DATA)
        draw_message(ax, (host_b, 3.11), (9.56, 3.53), "ACK=207 · 丢失", (10.28, 3.87), LOSS, ack=True, lost=True)
        draw_message(ax, (host_b, 4.57), (host_a, 8.05), "ACK=247 · 超时后到达", (8.05, 5.15), ACK, ack=True)
        draw_message(ax, (host_a, timeout), (host_b, 8.96), "重传 Seq=127 · 80 字节", (8.15, 7.45), TIMEOUT)
        draw_message(ax, (host_b, 8.96), (host_a, 10.35), "ACK=247 · 重复确认", (6.65, 9.23), ACK, ack=True)

        output = Path(__file__).resolve().parents[1] / "figure" / "第3题_TCP确认丢失与超时重传_Matplotlib.png"
        output.parent.mkdir(parents=True, exist_ok=True)
        figure.savefig(output, dpi=200)
        plt.close(figure)
        print(output)


if __name__ == "__main__":
    main()
