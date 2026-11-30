import asyncio
import struct
from dataclasses import dataclass

MIN_BODY_LENGTH = 6
MAX_BODY_LENGTH = 1_048_576  
HEADER_PREFIX_FMT = "!I"     # body_length (uint32 BE)
META_HEADER_FMT = "!IBB"     # request_id (uint32 BE), op/status (uint8), flags (uint8)

OP_ECHO = 1
OP_SHA256 = 2
OP_STATS = 3

STATUS_OK = 0
STATUS_BAD_OP = 1
STATUS_FORMAT_ERROR = 2


class ProtocolError(Exception):
    """Базовая ошибка прикладного протокола поверх TCP."""


class FrameSizeError(ProtocolError):
    """Недопустимая длина кадра (< 6 или > 1 048 576 байт)."""


class UnexpectedEOFError(ProtocolError):
    """Обрыв соединения посередине заголовка или тела кадра."""


class InvalidFlagsError(ProtocolError):
    """Ненулевое поле flags при валидном заголовке."""

    def __init__(self, request_id: int, flags: int):
        super().__init__(f"Некорректные flags={flags:#04x} для request_id={request_id}")
        self.request_id = request_id
        self.flags = flags


@dataclass(frozen=True)
class Frame:
    request_id: int
    code: int       # operation в запросе или status в ответе
    flags: int = 0
    payload: bytes = b""

    def encode(self) -> bytes:
        if not isinstance(self.payload, (bytes, bytearray, memoryview)):
            raise TypeError("payload должен быть байтовой последовательностью")
        body_length = MIN_BODY_LENGTH + len(self.payload)
        if body_length > MAX_BODY_LENGTH:
            raise FrameSizeError(
                f"Размер тела {body_length} превышает лимит {MAX_BODY_LENGTH}"
            )
        header = struct.pack(
            "!IIBB", body_length, self.request_id, self.code, self.flags
        )
        return header + bytes(self.payload)


async def read_frame(
    reader: asyncio.StreamReader,
    max_body_length: int = MAX_BODY_LENGTH,
) -> Frame | None:
    """
    Потоковое чтение одного кадра из StreamReader.
    Возвращает:
      - Frame при успешном чтении;
      - None при чистом EOF строго на границе между кадрами.
    """
    try:
        len_bytes = await reader.readexactly(4)
    except asyncio.IncompleteReadError as exc:
        if len(exc.partial) == 0:
            return None  # Чистое закрытие соединения после завершённого кадра
        raise UnexpectedEOFError(
            f"EOF посередине 4-байтовой длины (получено {len(exc.partial)} из 4 байт)"
        ) from exc

    (body_length,) = struct.unpack(HEADER_PREFIX_FMT, len_bytes)

    # Проверка длины ДО выделения буфера под тело кадра
    if body_length < MIN_BODY_LENGTH or body_length > max_body_length:
        raise FrameSizeError(
            f"Некорректный body_length={body_length} (допустимо {MIN_BODY_LENGTH}..{max_body_length})"
        )

    try:
        body = await reader.readexactly(body_length)
    except asyncio.IncompleteReadError as exc:
        raise UnexpectedEOFError(
            f"EOF посередине тела кадра (получено {len(exc.partial)} из {body_length} байт)"
        ) from exc

    request_id, code, flags = struct.unpack(META_HEADER_FMT, body[:6])
    payload = body[6:]

    if flags != 0:
        raise InvalidFlagsError(request_id=request_id, flags=flags)

    return Frame(request_id=request_id, code=code, flags=flags, payload=payload)
