import struct
import zlib
from dataclasses import dataclass

MAGIC = b"TL4U"
VERSION = 1
HEADER_LEN = 28
MAX_UDP_PAYLOAD = 1100
PROBE_HEADER_FMT = "!4sBBHIQHHI"


class UdpProbeError(Exception):
    """Ошибка формата или целостности пакета UDP-probe."""


@dataclass(frozen=True)
class UdpProbePacket:
    sequence: int
    sent_ns: int
    payload: bytes = b""
    flags: int = 0
    reserved: int = 0
    version: int = VERSION

    def encode(self) -> bytes:
        if len(self.payload) > MAX_UDP_PAYLOAD:
            raise UdpProbeError(
                f"Длина payload {len(self.payload)} превышает лимит {MAX_UDP_PAYLOAD}"
            )
        # Собираем пакет с нулевым CRC32 (4 нулевых байта на позициях 24..27)
        draft_header = struct.pack(
            PROBE_HEADER_FMT,
            MAGIC,
            self.version,
            self.flags,
            HEADER_LEN,
            self.sequence,
            self.sent_ns,
            len(self.payload),
            self.reserved,
            0,
        )
        crc = zlib.crc32(draft_header + self.payload) & 0xFFFFFFFF

        # Подставляем вычисленный CRC32 в заголовок
        final_header = struct.pack(
            PROBE_HEADER_FMT,
            MAGIC,
            self.version,
            self.flags,
            HEADER_LEN,
            self.sequence,
            self.sent_ns,
            len(self.payload),
            self.reserved,
            crc,
        )
        return final_header + self.payload


def decode_udp_probe(datagram: bytes) -> tuple[UdpProbePacket, bool]:
    """Разбирает датаграмму UDP-probe и проверяет CRC32."""
    if len(datagram) < HEADER_LEN:
        raise UdpProbeError(f"Укороченная датаграмма: {len(datagram)} < {HEADER_LEN} байт")

    (
        magic,
        version,
        flags,
        header_length,
        sequence,
        sent_ns,
        payload_length,
        reserved,
        received_crc,
    ) = struct.unpack(PROBE_HEADER_FMT, datagram[:HEADER_LEN])

    if magic != MAGIC:
        raise UdpProbeError(f"Неверная сигнатура magic={magic!r}, ожидалось {MAGIC!r}")
    if version != VERSION:
        raise UdpProbeError(f"Неизвестная версия version={version}, ожидалась {VERSION}")
    if header_length != HEADER_LEN:
        raise UdpProbeError(f"Некорректный header_length={header_length} != {HEADER_LEN}")
    if flags != 0 or reserved != 0:
        raise UdpProbeError(f"Ненулевые служебные поля: flags={flags}, reserved={reserved}")
    if payload_length > MAX_UDP_PAYLOAD:
        raise UdpProbeError(f"payload_length={payload_length} превышает {MAX_UDP_PAYLOAD}")

    expected_total = HEADER_LEN + payload_length
    if len(datagram) != expected_total:
        raise UdpProbeError(
            f"Несовпадение длины датаграммы: получено {len(datagram)}, ожидалось {expected_total}"
        )

    # Проверяем CRC32, временно занулив байты 24..27
    zeroed_datagram = datagram[:24] + b"\x00\x00\x00\x00" + datagram[28:]
    computed_crc = zlib.crc32(zeroed_datagram) & 0xFFFFFFFF
    crc_valid = (computed_crc == received_crc)

    packet = UdpProbePacket(
        sequence=sequence,
        sent_ns=sent_ns,
        payload=datagram[HEADER_LEN:],
        flags=flags,
        reserved=reserved,
        version=version,
    )
    return packet, crc_valid


@dataclass
class RawUdpHeader:
    src_port: int
    dst_port: int
    length: int
    checksum: int
    payload: bytes
    checksum_note: str


def parse_raw_udp_header(raw_segment: bytes) -> RawUdpHeader:
    """Разбор сырого 8-байтового заголовка UDP по RFC 768."""
    if len(raw_segment) < 8:
        raise UdpProbeError(f"Длина UDP-сегмента {len(raw_segment)} меньше 8 байт")

    src_port, dst_port, length, checksum = struct.unpack("!HHHH", raw_segment[:8])
    if length < 8:
        raise UdpProbeError(f"Поле UDP Length={length} меньше минимальных 8 байт")
    if len(raw_segment) != length:
        raise UdpProbeError(
            f"Фактический размер буфера ({len(raw_segment)}) не совпадает с UDP Length ({length})"
        )

    if checksum == 0:
        note = "Checksum = 0x0000 (в IPv4 означает, что контрольная сумма не вычислялась)."
    else:
        note = (
            f"Checksum = {checksum:#06x} (полная верификация требует IPv4/IPv6 псевдозаголовка)."
        )

    return RawUdpHeader(
        src_port=src_port,
        dst_port=dst_port,
        length=length,
        checksum=checksum,
        payload=raw_segment[8:],
        checksum_note=note,
    )
