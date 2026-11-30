# Python Network Transport & Real-Time Media Suite

Реализация бинарных транспортных протоколов, эмулятора сетевых нарушений и стека потоковой передачи аудио в реальном времени.

## Быстрый запуск

```bash
git clone https://github.com/roznove02-debug/py-realtime.git
cd py-realtime
python test_all.py
python run_experiments.py
```

## Результаты экспериментов

### 1. Пропускная способность и задержка TCP
![TCP Performance](results/plot1_tcp_performance.png)

### 2. Потери и перестановки пакетов в UDP
![UDP Loss and Reorder](results/plot2_udp_loss_and_reorder.png)

### 3. Сравнение фиксированного и адаптивного Jitter Buffer в RTP
![RTP Buffer Tradeoff](results/plot3_rtp_buffer_tradeoff.png)