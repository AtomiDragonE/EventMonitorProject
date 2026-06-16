"""Генерация тестовых SOC-событий."""

from __future__ import annotations

import json
import random
from datetime import datetime, timedelta
from pathlib import Path
from typing import Iterable

from faker import Faker


EVENT_TYPES = [
    "scan",
    "login",
    "error",
    "malware",
    "ddos",
    "access",
    "logout",
    "blocked",
]

BURST_IPS = [
    "192.168.1.100",
    "10.0.0.5",
    "172.16.10.7",
]


def generate_events(path: str | Path, n: int = 2000, seed: int = 42) -> int:
    """Сгенерировать SOC-события и сразу сохранить их в JSONL-файл.

    Функция не хранит все события в списке. Каждое событие создаётся
    и сразу записывается в файл.

    Args:
        path: Путь к выходному файлу.
        n: Количество событий.
        seed: Зерно генератора случайных чисел.

    Returns:
        Количество записанных событий.
    """
    if n < 1000:
        raise ValueError("Необходимо сгенерировать не менее 1000 записей")

    fake = Faker()
    random.seed(seed)
    Faker.seed(seed)

    output_path = Path(path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    base_time = datetime(2026, 1, 1, 12, 0, 0)
    current_time = base_time

    ip_pool = [fake.ipv4_private() for _ in range(60)]

    burst_size = 70
    total_burst_events = burst_size * len(BURST_IPS)
    background_events = n - total_burst_events

    if background_events < 0:
        background_events = 0

    written = 0

    def write_event(file, timestamp: datetime, ip: str, event_type: str) -> None:
        """Записать одно событие в JSONL-файл."""
        event = {
            "timestamp": timestamp.isoformat(timespec="milliseconds"),
            "ip": ip,
            "event_type": event_type,
        }

        file.write(json.dumps(event, ensure_ascii=False) + "\n")

    def write_background_events(file, count: int) -> None:
        """Записать фоновые события с возрастающим временем."""
        nonlocal current_time, written

        for _ in range(count):
            if written >= n:
                return

            current_time += timedelta(seconds=random.uniform(0.2, 0.8))

            write_event(
                file=file,
                timestamp=current_time,
                ip=random.choice(ip_pool),
                event_type=random.choice(EVENT_TYPES),
            )

            written += 1

    def write_burst_events(file, ip: str) -> None:
        """Записать всплеск активности для одного IP.

        Все события всплеска попадают в интервал меньше 5 секунд.
        Это нужно, чтобы монитор смог зафиксировать тревогу.
        """
        nonlocal current_time, written

        current_time += timedelta(seconds=10)
        burst_start = current_time

        for index in range(burst_size):
            if written >= n:
                return

            timestamp = burst_start + timedelta(seconds=index * (4.8 / burst_size))

            event_type = random.choices(
                ["scan", "login", "ddos", "error"],
                weights=[0.6, 0.15, 0.2, 0.05],
                k=1,
            )[0]

            write_event(
                file=file,
                timestamp=timestamp,
                ip=ip,
                event_type=event_type,
            )

            written += 1

        current_time = burst_start + timedelta(seconds=6)

    with output_path.open("w", encoding="utf-8") as file:
        remaining_background = background_events

        for burst_index, ip in enumerate(BURST_IPS):
            remaining_segments = len(BURST_IPS) - burst_index + 1
            background_count = remaining_background // remaining_segments

            write_background_events(file, background_count)
            remaining_background -= background_count

            write_burst_events(file, ip)

        write_background_events(file, remaining_background)

        while written < n:
            write_background_events(file, 1)

    return written


def iter_events(path: str | Path) -> Iterable[dict[str, str]]:
    """Прочитать JSONL-файл построчно через генератор.

    Args:
        path: Путь к файлу событий.

    Yields:
        Одно событие за раз.
    """
    input_path = Path(path)

    if not input_path.exists():
        raise FileNotFoundError(f"Файл не найден: {input_path}")

    with input_path.open("r", encoding="utf-8") as file:
        for line_number, line in enumerate(file, start=1):
            line = line.strip()

            if not line:
                continue

            try:
                event = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Повреждённый JSON в строке {line_number}") from exc

            yield event