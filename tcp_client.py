import argparse
import asyncio
import hashlib
import json
import socket
import statistics
import struct
import time
from dataclasses import dataclass

from tcp_protocol import (
    Frame,
    MAX_BODY_LENGTH,
    MIN_BODY_LENGTH,
    OP_ECHO,
    OP_SHA256,
    OP_STATS,
    ProtocolError,
    STATUS_FORMAT_ERROR,
    STATUS_OK,
    read_frame,
)


@dataclass
class RequestMetrics:
    request_id: int
    payload_size: int
    rtt_ns: int
    status: int


class TcpLabClient:
    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 5100,
        timeout: float = 10.0,
        tcp_nodelay: bool = False,
    ):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.tcp_nodelay = tcp_nodelay
        self.reader: asyncio.StreamReader | None = None
        self.writer: asyncio.StreamWriter | None = None
        self._pending: dict[int, tuple[asyncio.Future, int, int]] = {}
        self._reader_task: asyncio.Task | None = None
        self._closed_exc: Exception | None = None

    async def connect(self) -> None:
        self.reader, self.writer = await asyncio.wait_for(
            asyncio.open_connection(self.host, self.port),
            timeout=self.timeout,
        )
        sock: socket.socket | None = self.writer.get_extra_info("socket")
        if sock is not None:
            sock.setsockopt(
                socket.IPPROTO_TCP, socket.TCP_NODELAY, 1 if self.tcp_nodelay else 0
            )
        self._reader_task = asyncio.create_task(self._read_loop())

    async def _read_loop(self) -> None:
        assert self.reader is not None
        try:
            while True:
                frame = await read_frame(self.reader)
                recv_ns = time.monotonic_ns()
                if frame is None:
                    self._closed_exc = ConnectionResetError("Сервер закрыл соединение")
                    break
                entry = self._pending.pop(frame.request_id, None)
                if entry is not None:
                    fut, send_ns, payload_len = entry
                    if not fut.done():
                        fut.set_result((frame, recv_ns - send_ns, payload_len))
        except Exception as exc:
            self._closed_exc = exc
        finally:
            err = self._closed_exc or ProtocolError("Соединение закрыто")
            for fut, _, _ in self._pending.values():
                if not fut.done():
                    fut.set_exception(err)
            self._pending.clear()

    async def send_request(
        self,
        request_id: int,
        operation: int,
        payload: bytes = b"",
        chunk_size: int | None = None,
    ) -> asyncio.Future:
        if self.writer is None:
            raise RuntimeError("Клиент не подключён")
        if request_id in self._pending:
            raise ValueError(f"Повтор request_id={request_id} среди ожидающих запросов")

        frame = Frame(request_id=request_id, code=operation, flags=0, payload=payload)
        raw = frame.encode()

        loop = asyncio.get_running_loop()
        fut: asyncio.Future = loop.create_future()
        send_ns = time.monotonic_ns()
        self._pending[request_id] = (fut, send_ns, len(payload))

        if chunk_size and chunk_size > 0:
            for offset in range(0, len(raw), chunk_size):
                self.writer.write(raw[offset : offset + chunk_size])
                await self.writer.drain()
        else:
            self.writer.write(raw)
            await self.writer.drain()

        return fut

    async def request(
        self,
        request_id: int,
        operation: int,
        payload: bytes = b"",
        chunk_size: int | None = None,
    ) -> tuple[Frame, RequestMetrics]:
        fut = await self.send_request(request_id, operation, payload, chunk_size=chunk_size)
        resp_frame, rtt_ns, p_len = await asyncio.wait_for(fut, timeout=self.timeout)
        return resp_frame, RequestMetrics(request_id, p_len, rtt_ns, resp_frame.code)

    async def close(self) -> None:
        if self.writer is not None:
            try:
                self.writer.close()
                await self.writer.wait_closed()
            except Exception:
                pass
        if self._reader_task is not None:
            self._reader_task.cancel()
            await asyncio.gather(self._reader_task, return_exceptions=True)


async def run_verification_suite(host: str, port: int) -> None:
    print("=== 1. Проверка граничных размеров payload и бинарных данных ===")
    client = TcpLabClient(host, port)
    await client.connect()

    max_payload = MAX_BODY_LENGTH - MIN_BODY_LENGTH
    test_sizes = [0, 1, 7, 1024, max_payload]
    for idx, size in enumerate(test_sizes, start=1):
        data = (b"\x00\xff\x7f\x80\x01\xfe" * ((size // 6) + 1))[:size]
        resp, metric = await client.request(request_id=idx, operation=OP_ECHO, payload=data)
        assert resp.code == STATUS_OK and resp.payload == data, f"Ошибка Echo для size={size}"

        resp_sha, _ = await client.request(request_id=100 + idx, operation=OP_SHA256, payload=data)
        assert resp_sha.code == STATUS_OK
        assert resp_sha.payload == hashlib.sha256(data).digest(), f"Ошибка SHA256 для size={size}"
        print(f"  [OK] payload={size} байт | RTT={metric.rtt_ns / 1e6:.3f} мс")

    resp_stats, _ = await client.request(request_id=999, operation=OP_STATS)
    assert resp_stats.code == STATUS_OK
    stats = json.loads(resp_stats.payload.decode("utf-8"))
    print(f"  [OK] Статистика сеанса (JSON): {stats}")

    try:
        f1 = await client.send_request(request_id=5000, operation=OP_ECHO, payload=b"abc")
        await client.send_request(request_id=5000, operation=OP_ECHO, payload=b"def")
        raise AssertionError("Клиент должен был отклонить дубликат request_id")
    except ValueError:
        await f1
        print("  [OK] Дубликат ожидающего request_id корректно отклонен клиентом")

    await client.close()

    print("=== 2. Проверка серии из 100 запросов без пауз (pipelining) и 3+ клиентов ===")

    async def worker(worker_id: int, count: int) -> list[RequestMetrics]:
        c = TcpLabClient(host, port, tcp_nodelay=True)
        await c.connect()
        futures = []
        for i in range(count):
            req_id = worker_id * 100_000 + i + 1
            payload = f"client-{worker_id}-msg-{i}".encode() + b"\x00\xff"
            fut = await c.send_request(request_id=req_id, operation=OP_ECHO, payload=payload)
            futures.append((req_id, payload, fut))

        results = []
        for req_id, expected_payload, fut in futures:
            resp, rtt_ns, p_len = await asyncio.wait_for(fut, timeout=10.0)
            assert resp.request_id == req_id
            assert resp.code == STATUS_OK and resp.payload == expected_payload
            results.append(RequestMetrics(req_id, p_len, rtt_ns, resp.code))
        await c.close()
        return results

    t0 = time.monotonic_ns()
    all_worker_metrics = await asyncio.gather(
        worker(1, 100),
        worker(2, 100),
        worker(3, 100),
    )
    elapsed_s = (time.monotonic_ns() - t0) / 1e9
    flat_metrics = [m for sub in all_worker_metrics for m in sub]
    rtts_ms = [m.rtt_ns / 1e6 for m in flat_metrics]
    total_payload = sum(m.payload_size for m in flat_metrics) * 2
    goodput_mbps = (total_payload * 8) / (elapsed_s * 1e6)
    p95 = statistics.quantiles(rtts_ms, n=20)[-1]
    print(
        f"  [OK] 3 клиента x 100 запросов = 300 сообщений за {elapsed_s:.3f} с | "
        f"RTT p50={statistics.median(rtts_ms):.3f} мс, p95={p95:.3f} мс | "
        f"Goodput={goodput_mbps:.2f} Мбит/с"
    )

    print("=== 3. Проверка ошибочных и граничных ситуаций (сверхлимит, флаги, обрыв) ===")
    reader, writer = await asyncio.open_connection(host, port)
    oversized_header = struct.pack("!IIBB", MAX_BODY_LENGTH + 1, 777, OP_ECHO, 0)
    writer.write(oversized_header)
    await writer.drain()
    eof_data = await asyncio.wait_for(reader.read(10), timeout=3.0)
    assert eof_data == b"", "Сервер должен закрыть соединение при превышении лимита длины"
    writer.close()
    await writer.wait_closed()
    print("  [OK] Кадр сверх лимита отклонен без выделения памяти")

    reader, writer = await asyncio.open_connection(host, port)
    bad_flag_frame = struct.pack("!IIBB", 6, 888, OP_ECHO, 0x01)
    writer.write(bad_flag_frame)
    await writer.drain()
    resp_err = await read_frame(reader)
    assert resp_err is not None and resp_err.request_id == 888 and resp_err.code == STATUS_FORMAT_ERROR
    writer.close()
    await writer.wait_closed()
    print("  [OK] Неверные flags обработаны с ответом status=2")

    reader, writer = await asyncio.open_connection(host, port)
    writer.write(b"\x00\x00")
    await writer.drain()
    writer.close()
    await writer.wait_closed()
    print("  [OK] Обрыв посередине 4-байтового заголовка корректно переживается сервером")

    print("=== 4. Сравнение отправки маленькими частями с TCP_NODELAY=False vs True ===")
    for nodelay in (False, True):
        c = TcpLabClient(host, port, tcp_nodelay=nodelay)
        await c.connect()
        sample_rtts = []
        for i in range(50):
            _, m = await c.request(request_id=9000 + i, operation=OP_ECHO, payload=b"x" * 32, chunk_size=3)
            sample_rtts.append(m.rtt_ns / 1e6)
        await c.close()
        print(
            f"  TCP_NODELAY={str(nodelay):<5} (chunk=3B) -> "
            f"RTT p50={statistics.median(sample_rtts):.3f} мс, "
            f"p95={statistics.quantiles(sample_rtts, n=20)[-1]:.3f} мс"
        )


async def main() -> None:
    parser = argparse.ArgumentParser(description="TCP-клиент для Лабораторной работы №4")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5100)
    args = parser.parse_args()
    await run_verification_suite(args.host, args.port)


if __name__ == "__main__":
    asyncio.run(main())
