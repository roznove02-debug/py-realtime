import argparse
import collections
import socket
import statistics
import threading
import time
from dataclasses import dataclass

from net_emulator import EmulatorConfig, NetworkEmulator
from rtp_protocol import (
    DEFAULT_PT,
    RtpPacket,
    RtpParseError,
    SAMPLE_RATE,
    SAMPLES_PER_FRAME,
    SequenceUnwrapper,
    decode_rtp_packet,
    generate_sine_pcm16_frame,
    signed_ts_diff,
)


@dataclass
class RtpArrivalEvent:
    arrival_ns: int
    sequence: int
    extended_seq: int
    timestamp: int
    ssrc: int
    payload: bytes
    is_duplicate: bool


@dataclass
class RtpStreamStats:
    ssrc: int
    total_packets_received: int
    unique_frames: int
    duplicate_packets: int
    reordered_packets: int
    rtcp_expected_packets: int
    rtcp_cumulative_lost: int
    experimental_missing: int
    jitter_ticks: float
    jitter_ms: float
    highest_extended_seq: int


class RtpReceiver:
    """Приёмник RTP с раздельным учётом SSRC, переполнением seq и расчётом джиттера RFC 3550."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 5300,
        expected_pt: int = DEFAULT_PT,
        expected_ssrc: int | None = None,
        initial_seq: int | None = None,
    ):
        self.host = host
        self.port = port
        self.expected_pt = expected_pt
        self.expected_ssrc = expected_ssrc
        self.initial_seq = initial_seq

        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((self.host, self.port))
        self.sock.settimeout(0.05)

        self.events: list[RtpArrivalEvent] = []
        self.rejected_packets: int = 0
        self.foreign_ssrc_packets: dict[int, int] = collections.Counter()

        self._unwrapper: SequenceUnwrapper | None = None
        self._base_ext_seq: int | None = None
        self._seen_ext_seqs: set[int] = set()
        self._max_ext_seq: int = -1

        self._jitter_ticks: float = 0.0
        self._prev_transit_ticks: float | None = None
        self._t0_arrival_ns: int | None = None

        self._stop_event = threading.Event()
        self._thread = threading.Thread(target=self._recv_loop, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def _recv_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                data, _ = self.sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break

            arrival_ns = time.monotonic_ns()
            try:
                pkt = decode_rtp_packet(data)
            except RtpParseError:
                self.rejected_packets += 1
                continue

            if pkt.payload_type != self.expected_pt:
                self.rejected_packets += 1
                continue

            if self.expected_ssrc is None:
                self.expected_ssrc = pkt.ssrc
            elif pkt.ssrc != self.expected_ssrc:
                self.foreign_ssrc_packets[pkt.ssrc] += 1
                continue

            if self._unwrapper is None:
                base_seq = self.initial_seq if self.initial_seq is not None else pkt.sequence
                self._unwrapper = SequenceUnwrapper(base_seq)
                self._base_ext_seq = self._unwrapper.unwrap(base_seq)

            ext_seq = self._unwrapper.unwrap(pkt.sequence)
            is_dup = ext_seq in self._seen_ext_seqs

            if not is_dup:
                self._seen_ext_seqs.add(ext_seq)
                if ext_seq > self._max_ext_seq:
                    self._max_ext_seq = ext_seq

                if self._t0_arrival_ns is None:
                    self._t0_arrival_ns = arrival_ns
                r_ticks = ((arrival_ns - self._t0_arrival_ns) / 1_000_000_000.0) * SAMPLE_RATE
                transit = r_ticks - float(pkt.timestamp)

                if self._prev_transit_ticks is not None:
                    d = abs(transit - self._prev_transit_ticks)
                    self._jitter_ticks += (d - self._jitter_ticks) / 16.0
                self._prev_transit_ticks = transit

            self.events.append(
                RtpArrivalEvent(
                    arrival_ns=arrival_ns,
                    sequence=pkt.sequence,
                    extended_seq=ext_seq,
                    timestamp=pkt.timestamp,
                    ssrc=pkt.ssrc,
                    payload=pkt.payload,
                    is_duplicate=is_dup,
                )
            )

    def stop(self) -> None:
        self._stop_event.set()
        self._thread.join(timeout=1.0)
        self.sock.close()

    def get_stats(self, total_sent_frames: int) -> RtpStreamStats:
        total_rx = len(self.events)
        unique_cnt = len(self._seen_ext_seqs)
        dup_cnt = total_rx - unique_cnt

        reordered = 0
        running_max = -1
        for ev in self.events:
            if ev.is_duplicate:
                continue
            if running_max != -1 and ev.extended_seq < running_max:
                reordered += 1
            if ev.extended_seq > running_max:
                running_max = ev.extended_seq

        if self._base_ext_seq is not None and self._max_ext_seq >= self._base_ext_seq:
            rtcp_expected = self._max_ext_seq - self._base_ext_seq + 1
            rtcp_cum_lost = rtcp_expected - total_rx
        else:
            rtcp_expected = 0
            rtcp_cum_lost = 0

        exp_missing = max(0, total_sent_frames - unique_cnt)

        return RtpStreamStats(
            ssrc=self.expected_ssrc or 0,
            total_packets_received=total_rx,
            unique_frames=unique_cnt,
            duplicate_packets=dup_cnt,
            reordered_packets=reordered,
            rtcp_expected_packets=rtcp_expected,
            rtcp_cumulative_lost=rtcp_cum_lost,
            experimental_missing=exp_missing,
            jitter_ticks=self._jitter_ticks,
            jitter_ms=1000.0 * self._jitter_ticks / SAMPLE_RATE,
            highest_extended_seq=max(0, self._max_ext_seq),
        )


@dataclass
class PlayoutResult:
    mode_name: str
    total_frames: int
    played_frames: int
    late_frames: int
    concealed_frames: int
    concealed_ratio: float
    mean_playout_delay_ms: float
    rendered_pcm: bytes


def simulate_fixed_jitter_buffer(
    events: list[RtpArrivalEvent],
    base_ext_seq: int,
    total_frames: int,
    buffer_ms: float,
    anchor_arrival_ns: int,
) -> PlayoutResult:
    first_arrival_by_frame: dict[int, tuple[int, bytes]] = {}
    for ev in events:
        idx = ev.extended_seq - base_ext_seq
        if 0 <= idx < total_frames and idx not in first_arrival_by_frame:
            first_arrival_by_frame[idx] = (ev.arrival_ns, ev.payload)

    buffer_ns = int(buffer_ms * 1_000_000)
    frame_step_ns = 20_000_000
    silence_frame = b"\x00" * (SAMPLES_PER_FRAME * 2)

    played = 0
    late = 0
    concealed = 0
    playout_delays_ms: list[float] = []
    pcm_chunks: list[bytes] = []

    for i in range(total_frames):
        deadline_ns = anchor_arrival_ns + buffer_ns + i * frame_step_ns
        entry = first_arrival_by_frame.get(i)

        if entry is None:
            concealed += 1
            pcm_chunks.append(silence_frame)
        else:
            arr_ns, payload = entry
            if arr_ns <= deadline_ns:
                played += 1
                playout_delays_ms.append((deadline_ns - arr_ns) / 1_000_000.0)
                pcm_chunks.append(payload)
            else:
                late += 1
                concealed += 1
                pcm_chunks.append(silence_frame)

    mean_delay = statistics.mean(playout_delays_ms) if playout_delays_ms else buffer_ms
    return PlayoutResult(
        mode_name=f"Fixed({buffer_ms:.0f}ms)",
        total_frames=total_frames,
        played_frames=played,
        late_frames=late,
        concealed_frames=concealed,
        concealed_ratio=concealed / total_frames if total_frames > 0 else 0.0,
        mean_playout_delay_ms=mean_delay,
        rendered_pcm=b"".join(pcm_chunks),
    )


def simulate_adaptive_jitter_buffer(
    events: list[RtpArrivalEvent],
    base_ext_seq: int,
    total_frames: int,
    anchor_arrival_ns: int,
    min_buf_ms: float = 20.0,
    max_buf_ms: float = 240.0,
) -> PlayoutResult:
    sorted_events = sorted(events, key=lambda e: e.arrival_ns)
    first_arrival_by_frame: dict[int, tuple[int, bytes]] = {}
    for ev in sorted_events:
        idx = ev.extended_seq - base_ext_seq
        if 0 <= idx < total_frames and idx not in first_arrival_by_frame:
            first_arrival_by_frame[idx] = (ev.arrival_ns, ev.payload)

    frame_step_ns = 20_000_000
    silence_frame = b"\x00" * (SAMPLES_PER_FRAME * 2)

    current_buf_ms = 40.0
    last_adjust_frame = -50
    ev_cursor = 0
    recent_skews_ms: collections.deque[float] = collections.deque(maxlen=50)

    played = 0
    late = 0
    concealed = 0
    playout_delays_ms: list[float] = []
    pcm_chunks: list[bytes] = []

    for i in range(total_frames):
        tentative_deadline_ns = anchor_arrival_ns + int(current_buf_ms * 1_000_000) + i * frame_step_ns

        while ev_cursor < len(sorted_events) and sorted_events[ev_cursor].arrival_ns <= tentative_deadline_ns:
            ev = sorted_events[ev_cursor]
            ev_cursor += 1
            f_idx = ev.extended_seq - base_ext_seq
            if f_idx >= 0:
                expected_arr_ns = anchor_arrival_ns + f_idx * frame_step_ns
                skew_ms = max(0.0, (ev.arrival_ns - expected_arr_ns) / 1_000_000.0)
                recent_skews_ms.append(skew_ms)

        if i - last_adjust_frame >= 50 and len(recent_skews_ms) >= 5:
            sorted_skews = sorted(recent_skews_ms)
            q95_idx = min(len(sorted_skews) - 1, int(0.95 * len(sorted_skews)))
            target_ms = sorted_skews[q95_idx] + 15.0
            target_ms = max(min_buf_ms, min(max_buf_ms, target_ms))

            diff = target_ms - current_buf_ms
            if diff > 8.0:
                current_buf_ms = min(max_buf_ms, current_buf_ms + min(diff, 60.0))
                last_adjust_frame = i
            elif diff < -8.0:
                current_buf_ms = max(min_buf_ms, current_buf_ms - min(abs(diff), 20.0))
                last_adjust_frame = i

        deadline_ns = anchor_arrival_ns + int(current_buf_ms * 1_000_000) + i * frame_step_ns
        entry = first_arrival_by_frame.get(i)

        if entry is None:
            concealed += 1
            pcm_chunks.append(silence_frame)
        else:
            arr_ns, payload = entry
            if arr_ns <= deadline_ns:
                played += 1
                playout_delays_ms.append((deadline_ns - arr_ns) / 1_000_000.0)
                pcm_chunks.append(payload)
            else:
                late += 1
                concealed += 1
                pcm_chunks.append(silence_frame)

    mean_delay = statistics.mean(playout_delays_ms) if playout_delays_ms else current_buf_ms
    return PlayoutResult(
        mode_name="Adaptive(20..240ms)",
        total_frames=total_frames,
        played_frames=played,
        late_frames=late,
        concealed_frames=concealed,
        concealed_ratio=concealed / total_frames if total_frames > 0 else 0.0,
        mean_playout_delay_ms=mean_delay,
        rendered_pcm=b"".join(pcm_chunks),
    )


def send_rtp_audio_stream(
    dst_addr: tuple[str, int],
    total_frames: int = 500,
    initial_seq: int = 65530,
    initial_ts: int = 0xFFFFFF80,
    ssrc: int = 0x13572468,
    emu_config: EmulatorConfig | None = None,
) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    cfg = emu_config or EmulatorConfig()
    emulator = NetworkEmulator(sock, cfg)

    interval_ns = 20_000_000
    t0_ns = time.monotonic_ns()

    for i in range(total_frames):
        target_ns = t0_ns + i * interval_ns
        now_ns = time.monotonic_ns()
        if target_ns > now_ns:
            time.sleep((target_ns - now_ns) / 1_000_000_000.0)

        pcm = generate_sine_pcm16_frame(i)
        pkt = RtpPacket(
            payload_type=DEFAULT_PT,
            sequence=(initial_seq + i) & 0xFFFF,
            timestamp=(initial_ts + i * SAMPLES_PER_FRAME) & 0xFFFFFFFF,
            ssrc=ssrc,
            payload=pcm,
            marker=(i == 0),
        )
        emulator.send(pkt.encode(), dst_addr)

    emulator.close(drain=True, max_wait_s=(cfg.max_delay_ms / 1000.0) + 0.15)
    sock.close()


def run_verification_suite(host: str, port: int) -> None:
    print("=== 1. Демонстрация переполнения seq (65535 -> 0) и timestamp (п. 11.3) ===")
    unwrapper = SequenceUnwrapper(initial_seq=65534)
    seq_samples = [65534, 65535, 0, 1]
    unwrapped = [unwrapper.unwrap(s) for s in seq_samples]
    print(f"  Сырые seq: {seq_samples} -> развёрнутые extended_seq: {unwrapped}")
    assert unwrapped == [65534, 65535, 65536, 65537]

    ts1 = 0xFFFFFF80
    ts2 = (ts1 + 160) & 0xFFFFFFFF
    naive_diff = ts2 - ts1
    modular_diff = signed_ts_diff(ts2, ts1)
    print(
        f"  Timestamp {ts1:#010x} -> {ts2:#010x}: "
        f"наивная разность = {naive_diff}, модульная разность = {modular_diff} тиков"
    )
    assert modular_diff == 160

    print("=== 2. Передача 150 кадров RTP с переполнением счётчиков и вариацией задержки 30 мс ===")
    init_seq = 65530
    init_ts = 0xFFFFFF80
    ssrc = 0x13572468
    frames_count = 150

    receiver = RtpReceiver(host, port, expected_ssrc=ssrc, initial_seq=init_seq)
    receiver.start()
    cfg = EmulatorConfig(seed=42, p_loss=0.05, p_dup=0.02, max_delay_ms=30.0)
    send_rtp_audio_stream(
        (host, port),
        total_frames=frames_count,
        initial_seq=init_seq,
        initial_ts=init_ts,
        ssrc=ssrc,
        emu_config=cfg,
    )
    time.sleep(0.05)
    receiver.stop()

    stats = receiver.get_stats(total_sent_frames=frames_count)
    print(
        f"  [RTP Stats] принято={stats.total_packets_received} | уник={stats.unique_frames} | "
        f"дубли={stats.duplicate_packets} | перестановки={stats.reordered_packets} | "
        f"потери(exp/rtcp)={stats.experimental_missing}/{stats.rtcp_cumulative_lost} | "
        f"Jitter RFC3550={stats.jitter_ms:.2f} мс ({stats.jitter_ticks:.1f} тиков)"
    )

    print("=== 3. Сравнение фиксированных и адаптивного Jitter Buffer на одном наборе событий ===")
    first_ev = next(e for e in receiver.events if not e.is_duplicate)
    anchor_ns = first_ev.arrival_ns - (first_ev.extended_seq - init_seq) * 20_000_000

    for buf_ms in (20, 60, 120, 240):
        res = simulate_fixed_jitter_buffer(receiver.events, init_seq, frames_count, buf_ms, anchor_ns)
        print(
            f"  {res.mode_name:<18} -> воспроизведено={res.played_frames}/{res.total_frames} | "
            f"late={res.late_frames:2d} | concealed={res.concealed_frames:2d} ({res.concealed_ratio*100:4.1f}%) | "
            f"ср. задержка буфера={res.mean_playout_delay_ms:5.1f} мс"
        )

    adap_res = simulate_adaptive_jitter_buffer(receiver.events, init_seq, frames_count, anchor_ns)
    print(
        f"  {adap_res.mode_name:<18} -> воспроизведено={adap_res.played_frames}/{adap_res.total_frames} | "
        f"late={adap_res.late_frames:2d} | concealed={adap_res.concealed_frames:2d} ({adap_res.concealed_ratio*100:4.1f}%) | "
        f"ср. задержка буфера={adap_res.mean_playout_delay_ms:5.1f} мс"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="RTP-сеанс и Jitter Buffer (Задания C и D)")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5300)
    args = parser.parse_args()
    run_verification_suite(args.host, args.port)


if __name__ == "__main__":
    main()
