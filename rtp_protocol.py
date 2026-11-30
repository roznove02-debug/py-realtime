import math
import struct
from dataclasses import dataclass, field

RTP_VERSION = 2
RTP_MIN_HEADER = 12
RTP_HEADER_FMT = "!BBHII"
DEFAULT_PT = 96
SAMPLE_RATE = 8000
SAMPLES_PER_FRAME = 160  # 20 мс при 8000 Гц -> 320 байт PCM16


class RtpParseError(Exception):
    """Ошибка формата или границ пакета RTP v2."""


@dataclass
class RtpPacket:
    payload_type: int
    sequence: int
    timestamp: int
    ssrc: int
    payload: bytes
    marker: bool = False
    csrc: list[int] = field(default_factory=list)
    extension: tuple[int, bytes] | None = None  # (profile_id, ext_data)
    padding_len: int = 0
    version: int = RTP_VERSION

    def encode(self) -> bytes:
        if self.version != RTP_VERSION:
            raise RtpParseError(f"Неверная версия RTP: {self.version}")
        if not (0 <= self.payload_type <= 127):
            raise RtpParseError(f"PT должен быть 0..127, получено {self.payload_type}")
        if len(self.csrc) > 15:
            raise RtpParseError(f"Число CSRC не может превышать 15 (получено {len(self.csrc)})")
        if self.padding_len < 0 or self.padding_len > 255:
            raise RtpParseError(f"Недопустимая длина padding: {self.padding_len}")

        p_bit = 1 if self.padding_len > 0 else 0
        x_bit = 1 if self.extension is not None else 0
        cc = len(self.csrc)
        m_bit = 1 if self.marker else 0

        byte0 = (self.version << 6) | (p_bit << 5) | (x_bit << 4) | cc
        byte1 = (m_bit << 7) | (self.payload_type & 0x7F)

        parts = [
            struct.pack(
                RTP_HEADER_FMT,
                byte0,
                byte1,
                self.sequence & 0xFFFF,
                self.timestamp & 0xFFFFFFFF,
                self.ssrc & 0xFFFFFFFF,
            )
        ]

        if self.csrc:
            parts.append(struct.pack(f"!{cc}I", *(c & 0xFFFFFFFF for c in self.csrc)))

        if self.extension is not None:
            prof_id, ext_data = self.extension
            if len(ext_data) % 4 != 0:
                raise RtpParseError("Данные расширения RTP должны быть кратны 4 байтам (32-битным словам)")
            ext_words = len(ext_data) // 4
            parts.append(struct.pack("!HH", prof_id & 0xFFFF, ext_words))
            parts.append(ext_data)

        parts.append(self.payload)

        if self.padding_len > 0:
            # Последний байт заполнения хранит общую длину padding (включая себя)
            parts.append(b"\x00" * (self.padding_len - 1) + bytes([self.padding_len]))

        return b"".join(parts)


def decode_rtp_packet(raw: bytes) -> RtpPacket:
    """Разбирает сырой пакет RTP v2 с проверкой CSRC, extension и padding."""
    if len(raw) < RTP_MIN_HEADER:
        raise RtpParseError(f"Длина RTP-пакета {len(raw)} меньше минимальных 12 байт")

    byte0, byte1, sequence, timestamp, ssrc = struct.unpack(RTP_HEADER_FMT, raw[:12])
    version = (byte0 >> 6) & 0x03
    has_padding = bool((byte0 >> 5) & 0x01)
    has_extension = bool((byte0 >> 4) & 0x01)
    cc = byte0 & 0x0F

    marker = bool((byte1 >> 7) & 0x01)
    payload_type = byte1 & 0x7F

    if version != RTP_VERSION:
        raise RtpParseError(f"Ожидалась версия RTP=2, получена {version}")

    offset = 12
    csrc_end = offset + cc * 4
    if len(raw) < csrc_end:
        raise RtpParseError(f"Пакет обрезан внутри списка CSRC (нужно {csrc_end} Б, есть {len(raw)} Б)")

    csrc = list(struct.unpack(f"!{cc}I", raw[offset:csrc_end])) if cc > 0 else []
    offset = csrc_end

    extension: tuple[int, bytes] | None = None
    if has_extension:
        if len(raw) < offset + 4:
            raise RtpParseError("Пакет обрезан внутри 4-байтового заголовка расширения")
        prof_id, ext_words = struct.unpack("!HH", raw[offset : offset + 4])
        offset += 4
        ext_bytes_len = ext_words * 4
        if len(raw) < offset + ext_bytes_len:
            raise RtpParseError(
                f"Данные расширения ({ext_bytes_len} Б) выходят за границы пакета"
            )
        extension = (prof_id, raw[offset : offset + ext_bytes_len])
        offset += ext_bytes_len

    end_offset = len(raw)
    padding_len = 0
    if has_padding:
        if end_offset <= offset:
            raise RtpParseError("Установлен бит P=1, но после заголовка нет байтов для padding")
        padding_len = raw[-1]
        if padding_len == 0 or padding_len > (end_offset - offset):
            raise RtpParseError(
                f"Некорректная длина padding={padding_len} при доступных {end_offset - offset} байтах"
            )
        end_offset -= padding_len

    payload = raw[offset:end_offset]
    return RtpPacket(
        payload_type=payload_type,
        sequence=sequence,
        timestamp=timestamp,
        ssrc=ssrc,
        payload=payload,
        marker=marker,
        csrc=csrc,
        extension=extension,
        padding_len=padding_len,
        version=version,
    )


#Разворачивание переполнения 16-бит seq и 32-бит timestamp 

class SequenceUnwrapper:
    """Разворачивает 16-битный циклический sequence в монотонный extended sequence."""

    def __init__(self, initial_seq: int):
        self.cycles = 0
        self.last_seq = initial_seq & 0xFFFF
        self.max_extended = self.last_seq

    def unwrap(self, seq: int) -> int:
        seq &= 0xFFFF
        diff = seq - self.last_seq

        if diff < -32768:
            # Переход вперёд через границу 65535 -> 0
            cycles = self.cycles + 1
        elif diff > 32768:
            # Опоздавший пакет из предыдущего цикла (0 -> 65535)
            cycles = max(0, self.cycles - 1)
        else:
            cycles = self.cycles

        extended = (cycles << 16) | seq
        if extended > self.max_extended:
            self.max_extended = extended
            self.cycles = cycles
            self.last_seq = seq
        return extended


def signed_ts_diff(ts_new: int, ts_old: int) -> int:
    """Знаковая разность двух 32-битных RTP timestamp с учётом циклического переполнения."""
    diff = (ts_new - ts_old) & 0xFFFFFFFF
    if diff >= 0x80000000:
        diff -= 0x100000000
    return diff


#  Генератор синтетического аудио PCM16 440 Гц 

def generate_sine_pcm16_frame(
    frame_index: int,
    freq_hz: float = 440.0,
    sample_rate: int = SAMPLE_RATE,
    samples_per_frame: int = SAMPLES_PER_FRAME,
    amplitude_ratio: float = 0.25,
) -> bytes:
    """Генерирует 160 отсчётов signed PCM16 big-endian (320 байт) для кадра frame_index."""
    max_amp = int(32767 * amplitude_ratio)
    start_sample = frame_index * samples_per_frame
    samples = [
        int(max_amp * math.sin(2.0 * math.pi * freq_hz * (start_sample + n) / sample_rate))
        for n in range(samples_per_frame)
    ]
    return struct.pack(f"!{samples_per_frame}h", *samples)
