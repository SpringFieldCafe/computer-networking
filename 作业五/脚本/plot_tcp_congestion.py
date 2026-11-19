from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt


# 第 4 题题表，RTT 1 至 26，单位为报文段。
Q4_CWND = (
    1, 2, 4, 8, 16, 32, 33, 34, 35,
    36, 37, 38, 39, 40, 41, 42, 21, 22,
    23, 24, 25, 26, 1, 2, 4, 8,
)

# 第 5 题按轮次推导的窗口大小，单位为 MSS。
Q5_CWND = (
    1, 2, 4, 8,       # 第 0～3 轮，慢启动至初始门限 8
    9, 10, 11, 12,    # 第 4～7 轮，拥塞避免，随后超时
    1, 2, 4, 6,       # 第 8～11 轮，重新慢启动至新门限 6
    7, 8, 9, 10,      # 第 12～15 轮，拥塞避免，随后收到 3 个重复 ACK
    5, 6, 7, 8, 9,    # 第 16～20 轮，简化快速恢复至门限 5 后继续拥塞避免
)

DARK_THEME = {
    "figure.facecolor": "#10141b",
    "axes.facecolor": "#151b24",
    "axes.edgecolor": "#788597",
    "axes.labelcolor": "#e6edf5",
    "text.color": "#e6edf5",
    "xtick.color": "#ced7e4",
    "ytick.color": "#ced7e4",
    "grid.color": "#323c4c",
    "font.family": "sans-serif",
    "font.sans-serif": ["Microsoft YaHei", "SimHei", "Noto Sans CJK SC"],
}


def make_chart(title, x_label, y_label, x_ticks, y_ticks):
    figure, ax = plt.subplots(figsize=(9.4, 4.8), layout="constrained")
    ax.set(title=title, xlabel=x_label, ylabel=y_label, xticks=x_ticks, yticks=y_ticks)
    ax.set_ylim(y_ticks[0], y_ticks[-1])
    ax.grid(axis="y", linewidth=0.7)
    ax.set_axisbelow(True)
    return figure, ax


def plot_question_4(output_dir):
    rtt = range(1, len(Q4_CWND) + 1)
    figure, ax = make_chart(
        "第 4 题　TCP 拥塞窗口与 RTT", "传输轮次（RTT）", "拥塞窗口 cwnd（报文段）",
        rtt, range(0, 46, 5),
    )
    ax.plot(rtt, Q4_CWND, color="#6ebaff", marker="o", markersize=3.5, linewidth=1.7)
    figure.savefig(output_dir / "第4题_TCP拥塞窗口与RTT.png", dpi=180)
    plt.close(figure)


def plot_question_5(output_dir):
    figure, ax = make_chart(
        "第 5 题　TCP 拥塞窗口演变", "轮次", "拥塞窗口 cwnd（MSS）",
        range(len(Q5_CWND)), range(0, 16, 2),
    )
    phases = (
        ("--", "慢启动（倍增至门限）", ((0, 3), (8, 11))),
        ("-", "拥塞避免（每轮 +1 MSS）", ((3, 7), (11, 15), (16, 20))),
        (":", "丢包后窗口下降", ((7, 8), (15, 16))),
    )
    for line_style, label, intervals in phases:
        for index, (start, end) in enumerate(intervals):
            ax.plot(
                range(start, end + 1), Q5_CWND[start:end + 1],
                color="#ffad66", linestyle=line_style, linewidth=1.8,
                marker="o", markersize=3.5, label=label if index == 0 else None,
            )
    ax.legend(loc="upper left", frameon=False, fontsize=9)
    events = (
        (7, "第 7 轮超时", (8.5, 8.5), "left", 6),
        (15, "第 15 轮收到 3 个重复 ACK", (20, 10.8), "right", 5),
    )
    for round_index, cause, text_position, align, threshold in events:
        before, after = Q5_CWND[round_index:round_index + 2]
        ax.annotate(
            f"{cause}\n{before} → {after}，ssthresh = {threshold}",
            xy=(round_index + 0.5, (before + after) / 2), xytext=text_position,
            ha=align, va="bottom", fontsize=9,
            arrowprops={"arrowstyle": "->", "color": "#adb9c9"},
        )
    figure.savefig(output_dir / "第5题_TCP拥塞窗口演变.png", dpi=180)
    plt.close(figure)


def main():
    output_dir = Path(__file__).resolve().parents[1] / "figure"
    output_dir.mkdir(parents=True, exist_ok=True)
    with plt.rc_context(DARK_THEME):
        plot_question_4(output_dir)
        plot_question_5(output_dir)
    print(output_dir)


if __name__ == "__main__":
    main()
