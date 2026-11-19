from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt


# 题表中 RTT 1 至 26 的拥塞窗口大小，单位为报文段。
CWND = (
    1, 2, 4, 8, 16, 32, 33, 34, 35,
    36, 37, 38, 39, 40, 41, 42, 21, 22,
    23, 24, 25, 26, 1, 2, 4, 8,
)


def main():
    rtt = range(1, len(CWND) + 1)
    plt.rcParams["font.sans-serif"] = ["Microsoft YaHei", "SimHei", "Noto Sans CJK SC"]

    figure, ax = plt.subplots(figsize=(8.5, 4.4), layout="constrained")
    ax.plot(rtt, CWND, color="#24558a", marker="o", markersize=3.5, linewidth=1.5)
    ax.set_title("TCP 拥塞窗口随 RTT 的变化")
    ax.set_xlabel("传输轮次（RTT）")
    ax.set_ylabel("拥塞窗口 cwnd（报文段）")
    ax.set_xticks(rtt)
    ax.set_yticks(range(0, 46, 5))
    ax.set_ylim(0, 45)
    ax.grid(axis="y", color="0.88", linewidth=0.7)
    ax.set_axisbelow(True)

    output = Path(__file__).resolve().parents[1] / "figure" / "cwnd-rtt.png"
    output.parent.mkdir(parents=True, exist_ok=True)
    figure.savefig(output, dpi=180)
    plt.close(figure)
    print(output)


if __name__ == "__main__":
    main()
