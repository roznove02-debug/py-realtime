import argparse
import asyncio
import hashlib
import json
import logging
import signal

from tcp_protocol import (
    Frame,
    FrameSizeError,
    InvalidFlagsError,
    OP_ECHO,
    OP_SHA256,
    OP_STATS,
    ProtocolError,
    STATUS_BAD_OP,
    STATUS_FORMAT_ERROR,
    STATUS_OK,
    read_frame,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
logger = logging.getLogger("tcp_server")


class TcpLabServer:
    def __init__(self, host: str = "127.0.0.1", port: int = 5100, timeout: float = 30.0):
        self.host = host
        self.port = port
        self.timeout = timeout
        self._server: asyncio.AbstractServer | None = None
        self._active_tasks: set[asyncio.Task] = set()

    async def handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        peer = writer.get_extra_info("peername")
        logger.info("Клиент подключён: %s", peer)

        processed_requests = 0
        received_payload_bytes = 0

        try:
            while True:
                try:
                    frame = await asyncio.wait_for(read_frame(reader), timeout=self.timeout)
                except asyncio.TimeoutError:
                    logger.warning("Таймаут ожидания данных от %s", peer)
                    break
                except InvalidFlagsError as exc:
                    logger.warning("Ошибка флагов от %s: %s", peer, exc)
                    err_resp = Frame(
                        request_id=exc.request_id, code=STATUS_FORMAT_ERROR, flags=0, payload=b""
                    )
                    writer.write(err_resp.encode())
                    await writer.drain()
                    continue
                except (FrameSizeError, ProtocolError) as exc:
                    logger.warning("Ошибка протокола от %s: %s", peer, exc)
                    break

                if frame is None:
                    logger.info("Клиент %s штатно закрыл соединение (EOF)", peer)
                    break

                if frame.code == OP_ECHO:
                    resp = Frame(
                        request_id=frame.request_id,
                        code=STATUS_OK,
                        flags=0,
                        payload=frame.payload,
                    )
                    processed_requests += 1
                    received_payload_bytes += len(frame.payload)

                elif frame.code == OP_SHA256:
                    digest = hashlib.sha256(frame.payload).digest()
                    resp = Frame(
                        request_id=frame.request_id,
                        code=STATUS_OK,
                        flags=0,
                        payload=digest,
                    )
                    processed_requests += 1
                    received_payload_bytes += len(frame.payload)

                elif frame.code == OP_STATS:
                    stats_obj = {
                        "processed_requests": processed_requests,
                        "received_payload_bytes": received_payload_bytes,
                    }
                    stats_bytes = json.dumps(stats_obj, ensure_ascii=False).encode("utf-8")
                    resp = Frame(
                        request_id=frame.request_id,
                        code=STATUS_OK,
                        flags=0,
                        payload=stats_bytes,
                    )
                    processed_requests += 1
                    received_payload_bytes += len(frame.payload)

                else:
                    resp = Frame(
                        request_id=frame.request_id,
                        code=STATUS_BAD_OP,
                        flags=0,
                        payload=b"",
                    )

                writer.write(resp.encode())
                await writer.drain()

        except (ConnectionResetError, BrokenPipeError) as exc:
            logger.warning("Сброс соединения с %s: %s", peer, exc)
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
            logger.info(
                "Сеанс %s завершён (успешных запросов: %d, байт payload: %d)",
                peer,
                processed_requests,
                received_payload_bytes,
            )

    def _on_client_connected(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        task = asyncio.create_task(self.handle_client(reader, writer))
        self._active_tasks.add(task)
        task.add_done_callback(self._active_tasks.discard)

    async def serve(self) -> None:
        self._server = await asyncio.start_server(
            self._on_client_connected, self.host, self.port
        )
        addrs = ", ".join(str(sock.getsockname()) for sock in self._server.sockets)
        logger.info("TCP-сервер запущен на %s", addrs)
        async with self._server:
            await self._server.serve_forever()

    async def shutdown(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
        for task in list(self._active_tasks):
            task.cancel()
        if self._active_tasks:
            await asyncio.gather(*self._active_tasks, return_exceptions=True)


async def main() -> None:
    parser = argparse.ArgumentParser(description="TCP-сервер для Лабораторной работы №4")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5100)
    parser.add_argument("--timeout", type=float, default=30.0)
    args = parser.parse_args()

    srv = TcpLabServer(host=args.host, port=args.port, timeout=args.timeout)
    loop = asyncio.get_running_loop()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, lambda: asyncio.create_task(srv.shutdown()))
        except NotImplementedError:
            pass

    try:
        await srv.serve()
    except asyncio.CancelledError:
        pass


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
