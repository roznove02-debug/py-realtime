import heapq
import random
import socket
import threading
import time
from dataclasses import dataclass


@dataclass
class EmulatorConfig:
    seed: int = 42
    p_loss: float = 0.0
    p_dup: float = 0.0
    min_delay_ms: float = 0.0
    max_delay_ms: float = 0.0
    enable_loss: bool = True
    enable_dup: bool = True
    enable_delay: bool = True
    max_pending: int = 10_000


@dataclass
class EmulatorStats:
    original: int = 0
    dropped: int = 0
    copies_scheduled: int = 0
    emitted: int = 0
    queue_overflow_dropped: int = 0


class NetworkEmulator:
    """
    Эмулятор сетевых нарушений перед UDP-сокетом (п. 10.3).
    Использует приоритетную очередь событий по времени и фиксированный seed.
    """

    def __init__(self, sock: socket.socket, config: EmulatorConfig):
        self.sock = sock
        self.config = config
        self.rng = random.Random(config.seed)
        self.stats = EmulatorStats()

        self._queue: list[tuple[int, int, bytes, tuple[str, int]]] = []
        self._counter = 0
        self._cond = threading.Condition()
        self._closed = False
        self._worker = threading.Thread(target=self._run_loop, daemon=True)
        self._worker.start()

    def _compute_delay_ns(self) -> int:
        if not self.config.enable_delay or self.config.max_delay_ms <= 0:
            return 0
        low = max(0.0, self.config.min_delay_ms)
        high = max(low, self.config.max_delay_ms)
        delay_ms = self.rng.uniform(low, high)
        return int(delay_ms * 1_000_000)

    def _schedule(self, emit_ns: int, datagram: bytes, addr: tuple[str, int]) -> bool:
        if len(self._queue) >= self.config.max_pending:
            self.stats.queue_overflow_dropped += 1
            return False
        self._counter += 1
        heapq.heappush(self._queue, (emit_ns, self._counter, datagram, addr))
        self._cond.notify()
        return True

    def send(self, datagram: bytes, addr: tuple[str, int]) -> None:
        """Принимает датаграмму от приложения, применяет модель нарушений и ставит в очередь."""
        now_ns = time.monotonic_ns()
        with self._cond:
            if self._closed:
                return

            self.stats.original += 1

            # 1. Проверка независимого отбрасывания
            if self.config.enable_loss and self.config.p_loss > 0.0:
                if self.rng.random() < self.config.p_loss:
                    self.stats.dropped += 1
                    return

            # 2. Планирование основного пакета с добавочной задержкой
            delay_ns = self._compute_delay_ns()
            self._schedule(now_ns + delay_ns, datagram, addr)

            # 3. Проверка создания дубликата (исходные sequence и sent_ns не меняются)
            if self.config.enable_dup and self.config.p_dup > 0.0:
                if self.rng.random() < self.config.p_dup:
                    dup_delay_ns = self._compute_delay_ns()
                    if self._schedule(now_ns + dup_delay_ns, datagram, addr):
                        self.stats.copies_scheduled += 1

    def _run_loop(self) -> None:
        while True:
            with self._cond:
                while not self._queue and not self._closed:
                    self._cond.wait()

                if not self._queue and self._closed:
                    break

                emit_ns, _, datagram, addr = self._queue[0]
                now_ns = time.monotonic_ns()
                wait_ns = emit_ns - now_ns

                if wait_ns > 0:
                    # Ждём до наступления времени выпуска или до прихода более раннего пакета
                    self._cond.wait(timeout=wait_ns / 1_000_000_000)
                    continue

                heapq.heappop(self._queue)

            try:
                self.sock.sendto(datagram, addr)
                with self._cond:
                    self.stats.emitted += 1
            except OSError:
                # Сокет уже закрыт при завершении работы
                break

    def close(self, drain: bool = True, max_wait_s: float = 1.5) -> EmulatorStats:
        """Штатное завершение эмулятора без бесконечной блокировки."""
        deadline = time.monotonic() + max_wait_s
        if drain:
            while time.monotonic() < deadline:
                with self._cond:
                    if not self._queue:
                        break
                time.sleep(0.005)

        with self._cond:
            self._closed = True
            self._queue.clear()
            self._cond.notify_all()

        self._worker.join(timeout=1.0)
        return self.stats
