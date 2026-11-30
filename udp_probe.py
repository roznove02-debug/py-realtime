import argparse
import socket
import statistics
import threading
import time
from dataclasses import dataclass

from net_emulator import EmulatorConfig, NetworkEmulator
from udp_protocol import (
    HEADER_LEN,
    MAGIC,
    MAX_UDP_PAYLOAD,
    PROBE_HEADER_FMT,
    UdpProbeError,
    UdpProbePacket,
    decode_udp_probe,
    parse_raw_udp_header,
)
import struct


@dataclass
class ReceivedProbeEvent:
    arrival_index: int
    sequence: int
    sent_ns: int
    recv_ns: int
    size: int
    crc_valid: bool


@dataclass
class UdpExperimentSummary:
    expected_count: int
    total_received: int
    unique_count: int
    missing_count: int
    duplicate_count: int
    reorder_count: int
    crc_error_count: int
    loss_rate: float
    reorder_rate: float
    delay_p50_ms: float
    delay_p95_ms: float


class UdpProbeReceiver:
    def __init__(self, host: str = "127.0.0.1", port: int = 5200):
        self.host = host
        self.port = port
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((self.host, self.port))
        self.sock.settimeout(0.05)
        self.events: list[ReceivedProbeEvent] = []
        self.parse_errors: list[str] = []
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

            recv_ns = time.monotonic_ns()
            try:
                pkt, crc_valid = decode_udp_probe(data)
                self.events.append(
                    ReceivedProbeEvent(
                        arrival_index=len(self.events),
                        sequence=pkt.sequence,
                        sent_ns=pkt.sent_ns,
                        recv_ns=recv_ns,
                        size=len(data),
                        crc_valid=crc_valid,
                    )
                )
            except UdpProbeError as exc:
                self.parse_errors.append(str(exc))

    def stop(self) -> None:
        self._stop_event.set()
        self._thread.join(timeout=1.0)
        self.sock.close()

    def analyze(self, expected_count: int) -> UdpExperimentSummary:
        seen_seqs: set[int] = set()
        max_seq_seen = -1
        duplicate_count = 0
        reorder_count = 0
        crc_error_count = 0
        delays_ms: list[float] = []

        for ev in self.events:
            if not ev.crc_valid:
                crc_error_count += 1
                continue

            if ev.sequence in seen_seqs:
                duplicate_count += 1
            else:
                if max_seq_seen != -1 and ev.sequence < max_seq_seen:
                    reorder_count += 1
                if ev.sequence > max_seq_seen:
                    max_seq_seen = ev.sequence
                seen_seqs.add(ev.sequence)
                delays_ms.append((ev.recv_ns - ev.sent_ns) / 1_000_000)

        unique_count = len(seen_seqs)
        missing_count = max(0, expected_count - unique_count)
        loss_rate = missing_count / expected_count if expected_count > 0 else 0.0
        reorder_rate = reorder_count / unique_count if unique_count > 0 else 0.0

        p50 = statistics.median(delays_ms) if delays_ms else 0.0
        p95 = (
            statistics.quantiles(delays_ms, n=20)[-1]
            if len(delays_ms) >= 2
            else (delays_ms[0] if delays_ms else 0.0)
        )

        return UdpExperimentSummary(
            expected_count=expected_count,
            total_received=len(self.events),
            unique_count=unique_count,
            missing_count=missing_count,
            duplicate_count=duplicate_count,
            reorder_count=reorder_count,
            crc_error_count=crc_error_count,
            loss_rate=loss_rate,
            reorder_rate=reorder_rate,
            delay_p50_ms=p50,
            delay_p95_ms=p95,
        )


def send_probe_stream(
    dst_addr: tuple[str, int],
    count: int = 500,
    interval_ms: float = 20.0,
    payload_size: int = 64,
    emu_config: EmulatorConfig | None = None,
) -> EmulatorConfig:
    """Отправка count проб строго по абсолютному расписанию t_n = t_0 + n * dt."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    cfg = emu_config or EmulatorConfig()
    emulator = NetworkEmulator(sock, cfg)

    payload = b"P" * payload_size
    interval_ns = int(interval_ms * 1_000_000)
    t0_ns = time.monotonic_ns()

    for n in range(count):
        target_ns = t0_ns + n * interval_ns
        now_ns = time.monotonic_ns()
        if target_ns > now_ns:
            time.sleep((target_ns - now_ns) / 1_000_000_000)

        pkt = UdpProbePacket(sequence=n, sent_ns=time.monotonic_ns(), payload=payload)
        emulator.send(pkt.encode(), dst_addr)

    # Ждём выпуска задержанных в эмуляторе пакетов
    wait_drain_s = (cfg.max_delay_ms / 1000.0) + 0.15
    emulator.close(drain=True, max_wait_s=wait_drain_s)
    sock.close()
    return cfg


def run_verification_suite(host: str, port: int) -> None:
    print("=== 1. Проверка парсера настоящего 8-байтового заголовка UDP ===")
    raw_udp = struct.pack("!HHHH", 54321, port, 13, 0x1234) + b"HELLO"
    parsed_udp = parse_raw_udp_header(raw_udp)
    assert parsed_udp.src_port == 54321 and parsed_udp.dst_port == port and parsed_udp.payload == b"HELLO"
    print(f"  [OK] UDP-заголовок разобран: {parsed_udp}")

    print("=== 2. Проверка повреждённых и граничных пакетов TL4U (п. 10.4) ===")
    valid_raw = UdpProbePacket(sequence=1, sent_ns=123456789, payload=b"A" * MAX_UDP_PAYLOAD).encode()
    pkt_ok, crc_ok = decode_udp_probe(valid_raw)
    assert crc_ok and len(pkt_ok.payload) == MAX_UDP_PAYLOAD
    print(f"  [OK] Максимальный payload ({MAX_UDP_PAYLOAD} Б) и CRC32 валидны")

    # Повреждение одного байта полезной нагрузки -> crc_valid == False
    corrupted_payload = bytearray(valid_raw)
    corrupted_payload[-1] ^= 0xFF
    _, crc_bad = decode_udp_probe(bytes(corrupted_payload))
    assert not crc_bad
    print("  [OK] Повреждение байта payload обнаружено через CRC32")

    # Повреждение байта magic, неизвестная версия, укороченная датаграмма, несовпадение длины
    bad_cases = [
        ("Повреждён magic", b"XXXX" + valid_raw[4:]),
        ("Неизвестная версия", valid_raw[:4] + b"\x02" + valid_raw[5:]),
        ("Укороченная датаграмма", valid_raw[:20]),
        ("Несовпадение длины", valid_raw + b"\x00"),
    ]
    for label, sample in bad_cases:
        try:
            decode_udp_probe(sample)
            raise AssertionError(f"Ожидалась ошибка для случая: {label}")
        except UdpProbeError:
            print(f"  [OK] Отклонено: {label}")

    print("=== 3. Серия опытов с эмулятором сети (100 проб x 10 мс для быстрой проверки) ===")
    scenarios = [
        ("Без нарушений", EmulatorConfig(seed=10, p_loss=0.0, p_dup=0.0, max_delay_ms=0.0)),
        ("Потери 5%", EmulatorConfig(seed=10, p_loss=0.05, p_dup=0.0, max_delay_ms=0.0)),
        ("Потери 15%", EmulatorConfig(seed=10, p_loss=0.15, p_dup=0.0, max_delay_ms=0.0)),
        ("Дубли 5% + задержка 30 мс", EmulatorConfig(seed=10, p_loss=0.0, p_dup=0.05, max_delay_ms=30.0)),
        ("Потери 5% + задержка 90 мс", EmulatorConfig(seed=10, p_loss=0.05, p_dup=0.0, max_delay_ms=90.0)),
    ]

    for title, cfg in scenarios:
        receiver = UdpProbeReceiver(host, port)
        receiver.start()
        send_probe_stream((host, port), count=100, interval_ms=10.0, payload_size=64, emu_config=cfg)
        time.sleep(0.05)  # Даём приёмнику дочитать последние пакеты
        receiver.stop()

        summary = receiver.analyze(expected_count=100)
        print(
            f"  [{title:<26}] получено={summary.total_received:3d} | "
            f"уник={summary.unique_count:3d} | потери={summary.missing_count:2d} ({summary.loss_rate*100:4.1f}%) | "
            f"дубли={summary.duplicate_count:2d} | перестановки={summary.reorder_count:2d} ({summary.reorder_rate*100:4.1f}%) | "
            f"задержка p95={summary.delay_p95_ms:5.1f} мс"
        )


def main() -> None:
    parser = argparse.ArgumentParser(description="UDP-пробы и проверка эмулятора (Задание B)")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5200)
    args = parser.parse_args()
    run_verification_suite(args.host, args.port)


if __name__ == "__main__":
    main()