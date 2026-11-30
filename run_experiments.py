import asyncio
import csv
import os
import statistics
import time

import matplotlib
matplotlib.use("Agg")  # Сохранение графиков в файлы без всплывающих окон
import matplotlib.pyplot as plt

from net_emulator import EmulatorConfig
from rtcp_protocol import (
    ReceptionReportBlock,
    ReceiverReport,
    SdesPacket,
    SenderReport,
    build_compound_rr_sdes,
    compute_fraction_lost,
    ntp_to_compact32,
    unix_ns_to_ntp,
)
from rtp_session import (
    RtpReceiver,
    send_rtp_audio_stream,
    simulate_adaptive_jitter_buffer,
    simulate_fixed_jitter_buffer,
)
from tcp_client import TcpLabClient
from tcp_protocol import OP_ECHO
from tcp_server import TcpLabServer
from udp_probe import UdpProbeReceiver, send_probe_stream

RESULTS_DIR = "results"
SEEDS = [101, 202, 303, 404, 505]  # 5 независимых seed по п. 15.1


def ensure_results_dir() -> None:
    os.makedirs(RESULTS_DIR, exist_ok=True)


def save_csv(filename: str, rows: list[dict]) -> None:
    if not rows:
        return
    path = os.path.join(RESULTS_DIR, filename)
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()), delimiter=";")
        writer.writeheader()
        writer.writerows(rows)
    print(f"  [CSV] Сохранено: {path}")


async def run_tcp_experiments() -> list[dict]:
    print("=== Серия 1: Эксперименты TCP (размеры сообщений, pipelining и TCP_NODELAY) ===")
    server = TcpLabServer("127.0.0.1", 5110)
    srv_task = asyncio.create_task(server.serve())
    await asyncio.sleep(0.05)

    rows = []
    sizes = [64, 1024, 16384, 65536]
    # Сравнение одиночного запроса (batch=1) и конвейера (batch=50)
    for batch_size in (1, 50):
        for size in sizes:
            client = TcpLabClient("127.0.0.1", 5110, tcp_nodelay=True)
            await client.connect()
            payload = b"M" * size

            t0 = time.monotonic_ns()
            rtts_ms = []
            if batch_size == 1:
                for i in range(60):
                    _, m = await client.request(i + 1, OP_ECHO, payload)
                    rtts_ms.append(m.rtt_ns / 1e6)
            else:
                futs = [
                    await client.send_request(i + 1, OP_ECHO, payload)
                    for i in range(batch_size)
                ]
                for fut in futs:
                    _, rtt_ns, _ = await fut
                    rtts_ms.append(rtt_ns / 1e6)

            elapsed_s = max((time.monotonic_ns() - t0) / 1e9, 1e-6)
            total_bytes = size * len(rtts_ms) * 2
            goodput_mbps = (total_bytes * 8) / (elapsed_s * 1e6)
            await client.close()

            rows.append(
                {
                    "mode": f"batch_{batch_size}",
                    "payload_bytes": size,
                    "messages": len(rtts_ms),
                    "rtt_p50_ms": round(statistics.median(rtts_ms), 3),
                    "rtt_p95_ms": round(statistics.quantiles(rtts_ms, n=20)[-1], 3),
                    "goodput_mbps": round(goodput_mbps, 2),
                }
            )

    # Серия TCP-3: мелкие куски по 4 байта при TCP_NODELAY=False vs True
    for nodelay in (False, True):
        client = TcpLabClient("127.0.0.1", 5110, tcp_nodelay=nodelay)
        await client.connect()
        rtts_ms = []
        t0 = time.monotonic_ns()
        for i in range(50):
            _, m = await client.request(1000 + i, OP_ECHO, b"A" * 32, chunk_size=4)
            rtts_ms.append(m.rtt_ns / 1e6)
        elapsed_s = (time.monotonic_ns() - t0) / 1e9
        await client.close()
        rows.append(
            {
                "mode": f"chunk4B_nodelay_{nodelay}",
                "payload_bytes": 32,
                "messages": 50,
                "rtt_p50_ms": round(statistics.median(rtts_ms), 3),
                "rtt_p95_ms": round(statistics.quantiles(rtts_ms, n=20)[-1], 3),
                "goodput_mbps": round((32 * 50 * 2 * 8) / (elapsed_s * 1e6), 2),
            }
        )

    await server.shutdown()
    srv_task.cancel()
    save_csv("tcp_metrics.csv", rows)
    return rows


def run_udp_experiments() -> list[dict]:
    print("=== Серия 2: Эксперименты UDP (потери 0..15% и разброс задержек 0..90 мс по 5 seed) ===")
    rows = []
    # Замеры по потерям (UDP-1)
    for p_loss in (0.0, 0.01, 0.05, 0.15):
        loss_vals = []
        for seed in SEEDS:
            rx = UdpProbeReceiver("127.0.0.1", 5210)
            rx.start()
            cfg = EmulatorConfig(seed=seed, p_loss=p_loss, p_dup=0.0, max_delay_ms=0.0)
            send_probe_stream(("127.0.0.1", 5210), count=150, interval_ms=5.0, emu_config=cfg)
            time.sleep(0.03)
            rx.stop()
            s = rx.analyze(150)
            loss_vals.append(s.loss_rate * 100.0)

        rows.append(
            {
                "series": "UDP-1_loss",
                "param_name": "p_loss_pct",
                "param_value": round(p_loss * 100, 1),
                "measured_loss_mean_pct": round(statistics.mean(loss_vals), 2),
                "measured_loss_std_pct": round(statistics.stdev(loss_vals), 2),
                "reorder_mean_pct": 0.0,
                "delay_p95_mean_ms": 0.0,
            }
        )

    # Замеры по задержкам и перестановкам (UDP-2)
    for max_d in (0.0, 10.0, 30.0, 60.0, 90.0):
        reorders = []
        p95s = []
        for seed in SEEDS:
            rx = UdpProbeReceiver("127.0.0.1", 5210)
            rx.start()
            cfg = EmulatorConfig(seed=seed, p_loss=0.0, p_dup=0.0, max_delay_ms=max_d)
            send_probe_stream(("127.0.0.1", 5210), count=150, interval_ms=5.0, emu_config=cfg)
            time.sleep(0.03)
            rx.stop()
            s = rx.analyze(150)
            reorders.append(s.reorder_rate * 100.0)
            p95s.append(s.delay_p95_ms)

        rows.append(
            {
                "series": "UDP-2_delay",
                "param_name": "max_delay_ms",
                "param_value": max_d,
                "measured_loss_mean_pct": 0.0,
                "measured_loss_std_pct": 0.0,
                "reorder_mean_pct": round(statistics.mean(reorders), 2),
                "delay_p95_mean_ms": round(statistics.mean(p95s), 2),
            }
        )

    save_csv("udp_metrics.csv", rows)
    return rows


def run_rtp_and_rtcp_experiments() -> tuple[list[dict], list[dict]]:
    print("=== Серия 3: Эксперименты RTP и Jitter Buffer (150 кадров x 5 seed) ===")
    rtp_rows = []
    rtcp_rows = []
    frames = 150
    init_seq = 1000
    init_ts = 16000
    ssrc = 0x11223344

    # Сценарии для RTP: разброс задержек при p_loss=2%
    for max_d in (0.0, 20.0, 40.0, 80.0):
        for seed in SEEDS:
            rx = RtpReceiver("127.0.0.1", 5310, expected_ssrc=ssrc, initial_seq=init_seq)
            rx.start()
            cfg = EmulatorConfig(seed=seed, p_loss=0.02, p_dup=0.01, max_delay_ms=max_d)
            send_rtp_audio_stream(
                ("127.0.0.1", 5310),
                total_frames=frames,
                initial_seq=init_seq,
                initial_ts=init_ts,
                ssrc=ssrc,
                emu_config=cfg,
            )
            time.sleep(0.03)
            rx.stop()

            st = rx.get_stats(frames)
            first_ev = next(e for e in rx.events if not e.is_duplicate)
            anchor_ns = first_ev.arrival_ns - (first_ev.extended_seq - init_seq) * 20_000_000

            for buf_ms in (20, 60, 120, 240):
                res = simulate_fixed_jitter_buffer(rx.events, init_seq, frames, buf_ms, anchor_ns)
                rtp_rows.append(
                    {
                        "max_delay_ms": max_d,
                        "seed": seed,
                        "buffer_mode": f"Fixed_{buf_ms}ms",
                        "buffer_param_ms": buf_ms,
                        "concealed_pct": round(res.concealed_ratio * 100.0, 2),
                        "late_frames": res.late_frames,
                        "mean_playout_delay_ms": round(res.mean_playout_delay_ms, 2),
                        "rfc3550_jitter_ms": round(st.jitter_ms, 2),
                    }
                )

            adap = simulate_adaptive_jitter_buffer(rx.events, init_seq, frames, anchor_ns)
            rtp_rows.append(
                {
                    "max_delay_ms": max_d,
                    "seed": seed,
                    "buffer_mode": "Adaptive",
                    "buffer_param_ms": -1,
                    "concealed_pct": round(adap.concealed_ratio * 100.0, 2),
                    "late_frames": adap.late_frames,
                    "mean_playout_delay_ms": round(adap.mean_playout_delay_ms, 2),
                    "rfc3550_jitter_ms": round(st.jitter_ms, 2),
                }
            )

            # Формируем RTCP-отчёт для одного из прогонов (RTCP-1)
            if seed == SEEDS[0]:
                sec, frac = unix_ns_to_ntp(time.time_ns())
                lsr = ntp_to_compact32(sec, frac)
                frac_lost = compute_fraction_lost(st.rtcp_expected_packets, 0, st.total_packets_received, 0)
                rb = ReceptionReportBlock(
                    source_ssrc=ssrc,
                    fraction_lost=frac_lost,
                    cumulative_lost=st.rtcp_cumulative_lost,
                    extended_highest_seq=st.highest_extended_seq,
                    interarrival_jitter=int(st.jitter_ticks),
                    lsr=lsr,
                    dlsr=655,
                )
                raw_rtcp = build_compound_rr_sdes(
                    ReceiverReport(ssrc=0x99887766, report_blocks=[rb]),
                    SdesPacket(ssrc=0x99887766, cname="egor@lab4.local"),
                )
                rtcp_rows.append(
                    {
                        "scenario_max_delay_ms": max_d,
                        "expected_packets": st.rtcp_expected_packets,
                        "received_packets": st.total_packets_received,
                        "fraction_lost_256": frac_lost,
                        "cumulative_lost": st.rtcp_cumulative_lost,
                        "jitter_ticks": int(st.jitter_ticks),
                        "compound_rtcp_bytes": len(raw_rtcp),
                    }
                )

    save_csv("rtp_jitter_metrics.csv", rtp_rows)
    save_csv("rtcp_reports.csv", rtcp_rows)
    return rtp_rows, rtcp_rows


def build_all_plots(tcp_rows: list[dict], udp_rows: list[dict], rtp_rows: list[dict]) -> None:
    print("=== Построение 4 обязательных графиков (раздел 16) ===")

    # График 1: TCP RTT p95 и Goodput от размера сообщения (batch=1 vs batch=50)
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11, 4.5))
    for mode, label in [("batch_1", "Одиночные запросы (batch=1)"), ("batch_50", "Pipelining (batch=50)")]:
        sub = [r for r in tcp_rows if r["mode"] == mode]
        xs = [r["payload_bytes"] for r in sub]
        ax1.plot(xs, [r["rtt_p95_ms"] for r in sub], marker="o", label=f"{label} — RTT p95")
        ax2.plot(xs, [r["goodput_mbps"] for r in sub], marker="s", label=label)

    ax1.set_xscale("log")
    ax1.set_title("TCP: Задержка RTT (p95) от размера payload")
    ax1.set_xlabel("Размер payload, байт (лог. шкала)")
    ax1.set_ylabel("RTT p95, мс")
    ax1.grid(True, alpha=0.3)
    ax1.legend()

    ax2.set_xscale("log")
    ax2.set_title("TCP: Полезная скорость (Goodput)")
    ax2.set_xlabel("Размер payload, байт (лог. шкала)")
    ax2.set_ylabel("Goodput, Мбит/с")
    ax2.grid(True, alpha=0.3)
    ax2.legend()
    plt.tight_layout()
    plt.savefig(os.path.join(RESULTS_DIR, "plot1_tcp_performance.png"), dpi=150)
    plt.close()

    # График 2: UDP — измеренные потери vs заданные + перестановки от разброса задержки
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11, 4.5))
    u_loss = [r for r in udp_rows if r["series"] == "UDP-1_loss"]
    x_l = [r["param_value"] for r in u_loss]
    y_l = [r["measured_loss_mean_pct"] for r in u_loss]
    err_l = [r["measured_loss_std_pct"] for r in u_loss]
    ax1.errorbar(x_l, y_l, yerr=err_l, fmt="-o", capsize=4, label="Измеренные потери (mean ± std)")
    ax1.plot(x_l, x_l, "--", color="gray", label="Теоретическая линия y = x")
    ax1.set_title("UDP: Фактические потери от заданных (5 seed)")
    ax1.set_xlabel("Заданная вероятность потерь p_loss, %")
    ax1.set_ylabel("Измеренные потери, %")
    ax1.grid(True, alpha=0.3)
    ax1.legend()

    u_del = [r for r in udp_rows if r["series"] == "UDP-2_delay"]
    x_d = [r["param_value"] for r in u_del]
    ax2.plot(x_d, [r["reorder_mean_pct"] for r in u_del], marker="o", color="tab:orange", label="Доля перестановок, %")
    ax2.set_title("UDP: Перестановки пакетов от разброса задержки")
    ax2.set_xlabel("Максимальная задержка эмулятора, мс")
    ax2.set_ylabel("Перестановки, %")
    ax2.grid(True, alpha=0.3)
    ax2.legend()
    plt.tight_layout()
    plt.savefig(os.path.join(RESULTS_DIR, "plot2_udp_loss_and_reorder.png"), dpi=150)
    plt.close()

    # График 3: RTP — компромисс «Доля замещённых кадров vs Задержка буфера»
    plt.figure(figsize=(8, 4.8))
    for max_d, marker in [(40.0, "o"), (80.0, "s")]:
        pts_delay = []
        pts_conc = []
        labels = []
        for mode in ["Fixed_20ms", "Fixed_60ms", "Fixed_120ms", "Fixed_240ms", "Adaptive"]:
            sub = [r for r in rtp_rows if r["max_delay_ms"] == max_d and r["buffer_mode"] == mode]
            pts_delay.append(statistics.mean(r["mean_playout_delay_ms"] for r in sub))
            pts_conc.append(statistics.mean(r["concealed_pct"] for r in sub))
            labels.append(mode)

        plt.plot(pts_delay[:4], pts_conc[:4], marker=marker, label=f"Fixed буферы (разброс сети {max_d:.0f} мс)")
        plt.scatter([pts_delay[4]], [pts_conc[4]], marker="*", s=180, zorder=5, label=f"Adaptive (разброс сети {max_d:.0f} мс)")
        for x, y, txt in zip(pts_delay, pts_conc, labels):
            plt.annotate(txt, (x, y), textcoords="offset points", xytext=(5, 4), fontsize=8)

    plt.title("RTP: Компромисс «Потери/опоздания звука vs Задержка буфера»")
    plt.xlabel("Средняя задержка воспроизведения в буфере, мс")
    plt.ylabel("Доля замещённых тишиной кадров (concealed), %")
    plt.grid(True, alpha=0.3)
    plt.legend()
    plt.tight_layout()
    plt.savefig(os.path.join(RESULTS_DIR, "plot3_rtp_buffer_tradeoff.png"), dpi=150)
    plt.close()

    # График 4: Сравнение Fixed(60ms) и Adaptive при росте джиттера сети
    plt.figure(figsize=(8, 4.8))
    delays_x = [0.0, 20.0, 40.0, 80.0]
    for mode, style in [("Fixed_60ms", "-o"), ("Adaptive", "-s")]:
        conc_means = [
            statistics.mean(
                r["concealed_pct"] for r in rtp_rows if r["max_delay_ms"] == d and r["buffer_mode"] == mode
            )
            for d in delays_x
        ]
        plt.plot(delays_x, conc_means, style, linewidth=2, label=f"{mode}: доля concealed (%)")

    plt.title("RTP: Устойчивость Fixed(60ms) и Adaptive при росте джиттера сети")
    plt.xlabel("Максимальный разброс задержки сети, мс")
    plt.ylabel("Доля замещённых кадров, %")
    plt.grid(True, alpha=0.3)
    plt.legend()
    plt.tight_layout()
    plt.savefig(os.path.join(RESULTS_DIR, "plot4_rtp_fixed_vs_adaptive.png"), dpi=150)
    plt.close()
    print("  [PNG] Все 4 графика сохранены в папку results/")


def main() -> None:
    ensure_results_dir()
    tcp_rows = asyncio.run(run_tcp_experiments())
    udp_rows = run_udp_experiments()
    rtp_rows, _ = run_rtp_and_rtcp_experiments()
    build_all_plots(tcp_rows, udp_rows, rtp_rows)
    print(" Готово! Все CSV-таблицы и графики находятся в папке results")


if __name__ == "__main__":
    main()
