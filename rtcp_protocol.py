import argparse
import socket
import struct
import time
from dataclasses import dataclass, field

RTCP_VERSION = 2
PT_SR = 200
PT_RR = 201
PT_SDES = 202
SDES_CNAME = 1
SDES_END = 0

NTP_EPOCH_OFFSET = 2_208_988_800  # Разница между 1900-01-01 и 1970-01-01 в секундах


class RtcpParseError(Exception):
    """Ошибка формата или длины составного пакета RTCP."""


def unix_ns_to_ntp(unix_ns: int) -> tuple[int, int]:
    """Переводит Unix-время (нс) в 64-битную метку NTP (ntp_sec, ntp_frac)."""
    secs = (unix_ns // 1_000_000_000) + NTP_EPOCH_OFFSET
    rem_ns = unix_ns % 1_000_000_000
    frac = int((rem_ns * (1 << 32)) // 1_000_000_000)
    return secs & 0xFFFFFFFF, frac & 0xFFFFFFFF


def ntp_to_compact32(ntp_sec: int, ntp_frac: int) -> int:
    """Извлекает средние 32 бита NTP-времени (16 бит секунд + 16 бит долей секунды)."""
    return ((ntp_sec & 0xFFFF) << 16) | ((ntp_frac >> 16) & 0xFFFF)


@dataclass
class ReceptionReportBlock:
    source_ssrc: int
    fraction_lost: int        # 0..255 (доля потерь в единицах 1/256)
    cumulative_lost: int      # 24-битное знаковое целое (-8388608 .. 8388607)
    extended_highest_seq: int
    interarrival_jitter: int  # в тиках RTP-часов
    lsr: int                  # средние 32 бита NTP последнего принятого SR
    dlsr: int                 # задержка между приёмом SR и отправкой RR в единицах 1/65536 с

    def encode(self) -> bytes:
        if not (0 <= self.fraction_lost <= 255):
            raise RtcpParseError(f"fraction_lost вне 0..255: {self.fraction_lost}")
        if not (-0x800000 <= self.cumulative_lost <= 0x7FFFFF):
            raise RtcpParseError(f"cumulative_lost вне signed 24-bit: {self.cumulative_lost}")

        cum_u24 = self.cumulative_lost & 0xFFFFFF
        word1 = ((self.fraction_lost & 0xFF) << 24) | cum_u24
        return struct.pack(
            "!IIIIII",
            self.source_ssrc & 0xFFFFFFFF,
            word1,
            self.extended_highest_seq & 0xFFFFFFFF,
            self.interarrival_jitter & 0xFFFFFFFF,
            self.lsr & 0xFFFFFFFF,
            self.dlsr & 0xFFFFFFFF,
        )

    @classmethod
    def decode(cls, raw: bytes) -> "ReceptionReportBlock":
        if len(raw) != 24:
            raise RtcpParseError(f"Report block должен быть 24 байта, получено {len(raw)}")
        src_ssrc, word1, ext_seq, jitter, lsr, dlsr = struct.unpack("!IIIIII", raw)
        fraction_lost = (word1 >> 24) & 0xFF
        cum_raw = word1 & 0xFFFFFF
        # Знаковое расширение 24-битного числа в int Python
        cumulative_lost = cum_raw - 0x1000000 if (cum_raw & 0x800000) else cum_raw
        return cls(
            source_ssrc=src_ssrc,
            fraction_lost=fraction_lost,
            cumulative_lost=cumulative_lost,
            extended_highest_seq=ext_seq,
            interarrival_jitter=jitter,
            lsr=lsr,
            dlsr=dlsr,
        )


@dataclass
class SenderReport:
    ssrc: int
    ntp_sec: int
    ntp_frac: int
    rtp_timestamp: int
    packet_count: int
    octet_count: int
    report_blocks: list[ReceptionReportBlock] = field(default_factory=list)

    def encode(self) -> bytes:
        rc = len(self.report_blocks)
        if rc > 31:
            raise RtcpParseError("Число report blocks не может превышать 31")
        body = struct.pack(
            "!IIIIII",
            self.ssrc & 0xFFFFFFFF,
            self.ntp_sec & 0xFFFFFFFF,
            self.ntp_frac & 0xFFFFFFFF,
            self.rtp_timestamp & 0xFFFFFFFF,
            self.packet_count & 0xFFFFFFFF,
            self.octet_count & 0xFFFFFFFF,
        ) + b"".join(b.encode() for b in self.report_blocks)

        # Поле length = (общая длина пакета в 32-битных словах) - 1
        length_words = (4 + len(body)) // 4 - 1
        byte0 = (RTCP_VERSION << 6) | rc
        header = struct.pack("!BBH", byte0, PT_SR, length_words)
        return header + body


@dataclass
class ReceiverReport:
    ssrc: int
    report_blocks: list[ReceptionReportBlock] = field(default_factory=list)

    def encode(self) -> bytes:
        rc = len(self.report_blocks)
        if rc > 31:
            raise RtcpParseError("Число report blocks не может превышать 31")
        body = struct.pack("!I", self.ssrc & 0xFFFFFFFF) + b"".join(
            b.encode() for b in self.report_blocks
        )
        length_words = (4 + len(body)) // 4 - 1
        byte0 = (RTCP_VERSION << 6) | rc
        header = struct.pack("!BBH", byte0, PT_RR, length_words)
        return header + body


@dataclass
class SdesPacket:
    ssrc: int
    cname: str

    def encode(self) -> bytes:
        cname_bytes = self.cname.encode("utf-8")
        if len(cname_bytes) > 255:
            raise RtcpParseError("Длина CNAME не должна превышать 255 байт")
        # Chunk: SSRC (4B) + item_type(1B=1) + len(1B) + cname + END(1B=0) + zero padding до кратности 4 байтам
        chunk = bytearray(struct.pack("!IBB", self.ssrc & 0xFFFFFFFF, SDES_CNAME, len(cname_bytes)))
        chunk.extend(cname_bytes)
        chunk.append(SDES_END)
        while len(chunk) % 4 != 0:
            chunk.append(0)

        length_words = (4 + len(chunk)) // 4 - 1
        byte0 = (RTCP_VERSION << 6) | 1  # SC = 1 source chunk
        header = struct.pack("!BBH", byte0, PT_SDES, length_words)
        return header + bytes(chunk)


def build_compound_rr_sdes(rr: ReceiverReport, sdes: SdesPacket) -> bytes:
    """Формирует классический составной RTCP-пакет RR + SDES CNAME (п. 6.1, 13)."""
    return rr.encode() + sdes.encode()


def parse_compound_rtcp(raw: bytes) -> list[SenderReport | ReceiverReport | SdesPacket]:
    """Разбирает составной RTCP-пакет с валидацией версии, длины каждого блока и границ."""
    if len(raw) < 4:
        raise RtcpParseError("Слишком короткий RTCP-пакет (< 4 байт)")

    packets: list[SenderReport | ReceiverReport | SdesPacket] = []
    offset = 0

    while offset < len(raw):
        if offset + 4 > len(raw):
            raise RtcpParseError(f"Усечённый заголовок вложенного RTCP на смещении {offset}")

        byte0, pt, length_words = struct.unpack("!BBH", raw[offset : offset + 4])
        version = (byte0 >> 6) & 0x03
        padding = bool((byte0 >> 5) & 0x01)
        count = byte0 & 0x1F

        if version != RTCP_VERSION:
            raise RtcpParseError(f"Неверная версия RTCP={version}, ожидалась 2")
        if padding:
            raise RtcpParseError("Неожиданный бит padding в учебном RTCP-пакете")

        pkt_total_bytes = (length_words + 1) * 4
        if offset + pkt_total_bytes > len(raw):
            raise RtcpParseError(
                f"Длина RTCP-блока ({pkt_total_bytes} Б) выходит за границы дейтаграммы ({len(raw)} Б)"
            )

        payload = raw[offset + 4 : offset + pkt_total_bytes]

        if pt == PT_SR:
            expected_min = 24 + count * 24
            if len(payload) != expected_min:
                raise RtcpParseError(
                    f"Некорректная длина SR: получено {len(payload)} Б, ожидалось {expected_min} Б"
                )
            ssrc, ntp_sec, ntp_frac, rtp_ts, pkt_cnt, oct_cnt = struct.unpack(
                "!IIIIII", payload[:24]
            )
            blocks = [
                ReceptionReportBlock.decode(payload[24 + i * 24 : 24 + (i + 1) * 24])
                for i in range(count)
            ]
            packets.append(
                SenderReport(ssrc, ntp_sec, ntp_frac, rtp_ts, pkt_cnt, oct_cnt, blocks)
            )

        elif pt == PT_RR:
            expected_len = 4 + count * 24
            if len(payload) != expected_len:
                raise RtcpParseError(
                    f"Некорректная длина RR: получено {len(payload)} Б, ожидалось {expected_len} Б"
                )
            (ssrc,) = struct.unpack("!I", payload[:4])
            blocks = [
                ReceptionReportBlock.decode(payload[4 + i * 24 : 4 + (i + 1) * 24])
                for i in range(count)
            ]
            packets.append(ReceiverReport(ssrc, blocks))

        elif pt == PT_SDES:
            if count < 1 or len(payload) < 8:
                raise RtcpParseError("Некорректный или пустой пакет SDES")
            (ssrc,) = struct.unpack("!I", payload[:4])
            idx = 4
            cname_val: str | None = None
            while idx < len(payload):
                item_type = payload[idx]
                if item_type == SDES_END:
                    break
                if idx + 1 >= len(payload):
                    raise RtcpParseError("Усечённый элемент SDES")
                item_len = payload[idx + 1]
                if idx + 2 + item_len > len(payload):
                    raise RtcpParseError("Длина элемента SDES выходит за границы блока")
                if item_type == SDES_CNAME:
                    cname_val = payload[idx + 2 : idx + 2 + item_len].decode("utf-8")
                idx += 2 + item_len
            if cname_val is None:
                raise RtcpParseError("В пакете SDES отсутствует обязательный элемент CNAME")
            packets.append(SdesPacket(ssrc=ssrc, cname=cname_val))

        else:
            raise RtcpParseError(f"Неизвестный тип RTCP PT={pt}")

        offset += pkt_total_bytes

    return packets


def compute_fraction_lost(
    expected_now: int, expected_prev: int, received_now: int, received_prev: int
) -> int:
    """Вычисляет fraction_lost в единицах 1/256 (0..255) по п. 6.2."""
    expected_interval = expected_now - expected_prev
    received_interval = received_now - received_prev
    lost_interval = expected_interval - received_interval
    if expected_interval <= 0 or lost_interval <= 0:
        return 0
    frac = int((256 * lost_interval) // expected_interval)
    return min(255, max(0, frac))


def compute_rtcp_rtt_sec(now_unix_ns: int, lsr: int, dlsr: int) -> float | None:
    """
    Оценка RTT по формуле п. 6.3: RTT_sec = (A - LSR - DLSR) / 65536
    в 32-битном модульном пространстве. Возвращает None, если SR ещё не принимался.
    """
    if lsr == 0 and dlsr == 0:
        return None
    ntp_sec, ntp_frac = unix_ns_to_ntp(now_unix_ns)
    a_compact = ntp_to_compact32(ntp_sec, ntp_frac)
    rtt_units = (a_compact - lsr - dlsr) & 0xFFFFFFFF
    if rtt_units >= 0x80000000:
        return None
    return rtt_units / 65536.0


def run_rtcp_feedback_demo(host: str, port: int) -> None:
    """Демонстрация двустороннего обмена SR -> RR+SDES через UDP-сокеты на 127.0.0.1."""
    print("=== Демонстрация обратного обмена RTCP: SR -> RR+SDES и расчёт RTT ===")
    sender_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    receiver_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    receiver_sock.bind((host, port))
    receiver_sock.settimeout(2.0)

    sender_ssrc = 0x13572468
    receiver_ssrc = 0x87654321

    # 1. Отправитель формирует и шлёт Sender Report (SR)
    sr_send_unix_ns = time.time_ns()
    ntp_sec, ntp_frac = unix_ns_to_ntp(sr_send_unix_ns)
    sr = SenderReport(
        ssrc=sender_ssrc,
        ntp_sec=ntp_sec,
        ntp_frac=ntp_frac,
        rtp_timestamp=80000,
        packet_count=500,
        octet_count=500 * 320,
    )
    sender_sock.sendto(sr.encode(), (host, port))

    # 2. Получатель принимает SR, фиксирует LSR и имитирует задержку обработки 25 мс
    raw_sr, sender_addr = receiver_sock.recvfrom(2048)
    sr_recv_mono_ns = time.monotonic_ns()
    parsed_sr_list = parse_compound_rtcp(raw_sr)
    rx_sr = parsed_sr_list[0]
    assert isinstance(rx_sr, SenderReport)

    lsr = ntp_to_compact32(rx_sr.ntp_sec, rx_sr.ntp_frac)
    time.sleep(0.025)
    dlsr_sec = (time.monotonic_ns() - sr_recv_mono_ns) / 1_000_000_000.0
    dlsr_units = int(dlsr_sec * 65536)

    # 3. Получатель отправляет составной пакет RR + SDES CNAME обратно отправителю
    frac_lost = compute_fraction_lost(
        expected_now=500, expected_prev=0, received_now=475, received_prev=0
    )
    rb = ReceptionReportBlock(
        source_ssrc=sender_ssrc,
        fraction_lost=frac_lost,
        cumulative_lost=25,
        extended_highest_seq=65530 + 499,
        interarrival_jitter=64,
        lsr=lsr,
        dlsr=dlsr_units,
    )
    compound_feedback = build_compound_rr_sdes(
        ReceiverReport(ssrc=receiver_ssrc, report_blocks=[rb]),
        SdesPacket(ssrc=receiver_ssrc, cname="student@lab4.local"),
    )
    receiver_sock.sendto(compound_feedback, sender_addr)

    # 4. Отправитель разбирает RR + SDES и выводит метрики качества
    sender_sock.settimeout(2.0)
    raw_fb, _ = sender_sock.recvfrom(2048)
    fb_recv_unix_ns = time.time_ns()
    parsed_fb = parse_compound_rtcp(raw_fb)

    rr_back = parsed_fb[0]
    sdes_back = parsed_fb[1]
    assert isinstance(rr_back, ReceiverReport) and isinstance(sdes_back, SdesPacket)
    block = rr_back.report_blocks[0]
    rtt_sec = compute_rtcp_rtt_sec(fb_recv_unix_ns, block.lsr, block.dlsr)

    print(f"  Источник отчёта: SSRC={rr_back.ssrc:#010x}, CNAME={sdes_back.cname!r}")
    print(f"  Fraction lost: {block.fraction_lost}/256 ({block.fraction_lost / 256 * 100:.2f}%)")
    print(f"  Cumulative lost: {block.cumulative_lost} пакетов")
    print(f"  Extended highest seq: {block.extended_highest_seq}")
    print(f"  Interarrival jitter: {block.interarrival_jitter} тиков ({block.interarrival_jitter / 8000 * 1000:.2f} мс)")
    rtt_str = f"{rtt_sec * 1000:.2f} мс" if rtt_sec is not None else "0.00 мс (локально)"
    print(f"  LSR={block.lsr:#010x}, DLSR={block.dlsr} ед. (1/65536 с) -> Оценка RTT = {rtt_str}")
    sender_sock.close()
    receiver_sock.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="RTCP SR/RR/SDES обратная связь (Задание E)")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5301)
    args = parser.parse_args()
    run_rtcp_feedback_demo(args.host, args.port)