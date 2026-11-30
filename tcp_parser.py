import struct
from dataclasses import dataclass, field


class TcpParseError(Exception):
    """Ошибка разбора сырого TCP-заголовка или его опций."""


@dataclass
class TcpOption:
    kind: int
    name: str
    length: int
    value: dict | bytes | None = None


@dataclass
class ParsedTcpHeader:
    src_port: int
    dst_port: int
    seq_num: int
    ack_num: int
    data_offset: int
    header_length: int
    reserved: int
    flags: dict[str, bool]
    window: int
    checksum: int
    urgent_pointer: int
    options: list[TcpOption] = field(default_factory=list)
    payload: bytes = b""
    checksum_note: str = (
        "Проверка контрольной суммы не выполнена: отсутствует IP-псевдозаголовок "
        "(IP-адреса источника и назначения не входят в сырой TCP-сегмент)."
    )


def parse_tcp_options(raw_options: bytes) -> list[TcpOption]:
    """Разбор списка TCP-опций с проверкой длин и защитой от зацикливания."""
    options: list[TcpOption] = []
    idx = 0
    total = len(raw_options)

    while idx < total:
        kind = raw_options[idx]

        # 0: End of Option List (EOL) — 1 байт, остаток заголовка является padding
        if kind == 0:
            options.append(TcpOption(kind=0, name="EOL", length=1))
            break

        # 1: No-Operation (NOP) — 1 байт выравнивания
        if kind == 1:
            options.append(TcpOption(kind=1, name="NOP", length=1))
            idx += 1
            continue

        # Остальные опции: kind (1B) + length (1B) + data (length - 2 B)
        if idx + 1 >= total:
            raise TcpParseError(f"Усечённая опция kind={kind} на смещении {idx}: нет байта длины")

        opt_len = raw_options[idx + 1]
        if opt_len < 2:
            raise TcpParseError(f"Некорректная длина опции kind={kind}: length={opt_len} < 2")
        if idx + opt_len > total:
            raise TcpParseError(
                f"Опция kind={kind} с length={opt_len} выходит за пределы заголовка ({total} байт)"
            )

        opt_data = raw_options[idx + 2 : idx + opt_len]

        if kind == 2:  # Maximum Segment Size (MSS)
            if opt_len != 4:
                raise TcpParseError(f"Опция MSS должна иметь длину 4, получено {opt_len}")
            (mss,) = struct.unpack("!H", opt_data)
            options.append(TcpOption(kind=2, name="MSS", length=4, value={"mss": mss}))

        elif kind == 3:  # Window Scale
            if opt_len != 3:
                raise TcpParseError(f"Опция Window Scale должна иметь длину 3, получено {opt_len}")
            options.append(
                TcpOption(kind=3, name="Window Scale", length=3, value={"shift_count": opt_data[0]})
            )

        elif kind == 4:  # SACK Permitted
            if opt_len != 2:
                raise TcpParseError(f"Опция SACK Permitted должна иметь длину 2, получено {opt_len}")
            options.append(TcpOption(kind=4, name="SACK Permitted", length=2, value=True))

        elif kind == 8:  # Timestamps
            if opt_len != 10:
                raise TcpParseError(f"Опция Timestamps должна иметь длину 10, получено {opt_len}")
            ts_val, ts_ecr = struct.unpack("!II", opt_data)
            options.append(
                TcpOption(
                    kind=8,
                    name="Timestamps",
                    length=10,
                    value={"TSval": ts_val, "TSecr": ts_ecr},
                )
            )

        else:
            # Корректный пропуск/фиксация неизвестной опции с допустимой длиной
            options.append(
                TcpOption(kind=kind, name=f"Unknown({kind})", length=opt_len, value=opt_data)
            )

        idx += opt_len

    return options


def parse_tcp_segment(segment: bytes | bytearray) -> ParsedTcpHeader:
    """Разбор сырого TCP-сегмента по схеме RFC 9293."""
    if len(segment) < 20:
        raise TcpParseError(f"Длина сегмента {len(segment)} меньше минимального заголовка 20 байт")

    (
        src_port,
        dst_port,
        seq_num,
        ack_num,
        offset_and_reserved,
        flags_byte,
        window,
        checksum,
        urgent_pointer,
    ) = struct.unpack("!HHIIBBHHH", segment[:20])

    # Старшие 4 бита байта 12 — Data Offset, младшие 4 бита — Reserved
    data_offset = (offset_and_reserved >> 4) & 0x0F
    reserved = offset_and_reserved & 0x0F

    if data_offset < 5:
        raise TcpParseError(f"Некорректный Data Offset={data_offset} (< 5)")

    header_length = data_offset * 4
    if len(segment) < header_length:
        raise TcpParseError(
            f"Длина сегмента {len(segment)} меньше заявленной длины заголовка {header_length}"
        )

    # 8 управляющих флагов в байте 13 (RFC 9293)
    flags = {
        "CWR": bool(flags_byte & 0x80),
        "ECE": bool(flags_byte & 0x40),
        "URG": bool(flags_byte & 0x20),
        "ACK": bool(flags_byte & 0x10),
        "PSH": bool(flags_byte & 0x08),
        "RST": bool(flags_byte & 0x04),
        "SYN": bool(flags_byte & 0x02),
        "FIN": bool(flags_byte & 0x01),
    }

    raw_options = bytes(segment[20:header_length])
    options = parse_tcp_options(raw_options)
    payload = bytes(segment[header_length:])

    return ParsedTcpHeader(
        src_port=src_port,
        dst_port=dst_port,
        seq_num=seq_num,
        ack_num=ack_num,
        data_offset=data_offset,
        header_length=header_length,
        reserved=reserved,
        flags=flags,
        window=window,
        checksum=checksum,
        urgent_pointer=urgent_pointer,
        options=options,
        payload=payload,
    )


if __name__ == "__main__":
    # Демонстрационный SYN-сегмент с опциями: MSS(1460), SACK Permitted, Timestamps, NOP, Window Scale(7)
    opts = (
        b"\x02\x04\x05\xb4"                          # MSS = 1460 (4 байта)
        b"\x04\x02"                                  # SACK Permitted (2 байта)
        b"\x08\x0a\x00\x01\xe2\x40\x00\x00\x00\x00"  # Timestamps (10 байт)
        b"\x01"                                      # NOP (1 байт)
        b"\x03\x03\x07"                              # Window Scale = 7 (3 байта)
    )  # Итого 20 байт опций -> Data Offset = 5 + 5 = 10 (40 байт)
    header = struct.pack(
        "!HHIIBBHHH",
        54321, 5100, 1000, 0, (10 << 4), 0x02, 65535, 0xABCD, 0
    )
    parsed = parse_tcp_segment(header + opts + b"HELLO")
    print("Разобранный заголовок:", parsed)