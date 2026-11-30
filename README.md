# Python Network Transport & Real-Time Media Suite

Реализация бинарных транспортных протоколов, эмулятора сетевых нарушений и стека потоковой передачи аудио в реальном времени (**TCP Framing, UDP Probes, RTP v2, Adaptive Jitter Buffer, RTCP**) на стандартной библиотеке Python (`asyncio`, `socket`, `struct`, `zlib`, `hashlib`, `unittest`).

## Архитектура проекта

* **TCP Stack (`tcp_protocol.py`, `tcp_server.py`, `tcp_client.py`, `tcp_parser.py`):** бинарный length-prefixed framing, асинхронный сервер (`asyncio`), клиент с поддержкой конвейерной передачи (*pipelining*) и побитовый инспектор сырых заголовков TCP (RFC 9293).
* **UDP & Network Emulator (`udp_protocol.py`, `net_emulator.py`, `udp_probe.py`):** измерительные пробы `TL4U` с контрольной суммой `CRC32`, парсер 8-байтового заголовка UDP и детерминированный эмулятор потерь, дубликатов и задержек на базе очереди событий (`heapq`).
* **RTP / RTCP & Jitter Buffer (`rtp_protocol.py`, `rtp_session.py`, `rtcp_protocol.py`):** пакеты RTP v2 (`CSRC`, `extension`, `padding`), синтез аудио PCM16 440 Гц, расчёт джиттера RFC 3550, сравнение фиксированного и причинного адаптивного буфера воспроизведения, составные отчёты `RTCP SR / RR + SDES CNAME` и оценка `RTT`.
* **Tests & Benchmarks (`test_all.py`, `run_experiments.py`):** модульные тесты (`unittest`) и автоматический сбор метрик с визуализацией.

# Запуск юнит-тестов
python test_all.py

# Демонстрация TCP (в двух терминалах)
python tcp_server.py --port 5100
python tcp_client.py --port 5100

# Симуляция UDP, RTP + Jitter Buffer и RTCP
python udp_probe.py --port 5200
python rtp_session.py --port 5300
python rtcp_protocol.py --port 5301

# Запуск экспериментов и генерация графиков
pip install matplotlib
python run_experiments.py
```

## Результаты экспериментов

### 1. Пропускная способность и задержка TCP (Single vs Pipelining)
![TCP Performance](results/plot1_tcp_performance.png)

### 2. Потери и перестановки пакетов в UDP
![UDP Loss and Reorder](results/plot2_udp_loss_and_reorder.png)

### 3. Сравнение фиксированного и адаптивного Jitter Buffer в RTP
![RTP Buffer Tradeoff](results/plot3_rtp_buffer_tradeoff.png)
![RTP Fixed vs Adaptive](results/plot4_rtp_fixed_vs_adaptive.png)