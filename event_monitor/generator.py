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


def generate_events(path: str | Path, n: int = 2000, seed: int = 42) -> list[dict[str, str]]:
    """Сгенерировать SOC-события и сохранить их в JSONL-файл.

    Args:
        path: Путь к выходному файлу.
        n: Количество событий.
        seed: Зерно генератора случайных чисел.

    Returns:
        Список сгенерированных событий.
    """
    if n < 1000:
        raise ValueError("Необходимо сгенерировать не менее 1000 записей")

    fake = Faker()
    random.seed(seed)
    Faker.seed(seed)

    base_time = datetime(2026, 1, 1, 12, 0, 0)
    events: list[dict[str, str]] = []

    ip_pool = [fake.ipv4_private() for _ in range(60)]

    # Специально создаём несколько всплесков активности.
    # Это нужно, чтобы программа точно смогла найти тревоги.
    for ip, start_second in zip(BURST_IPS, [100, 260, 420]):
        for _ in range(70):
            timestamp = base_time + timedelta(
                seconds=start_second + random.uniform(0, 4.8)
            )

            event_type = random.choices(
                ["scan", "login", "ddos", "error"],
                weights=[0.6, 0.15, 0.2, 0.05],
                k=1,
            )[0]

            events.append(
                {
                    "timestamp": timestamp.isoformat(timespec="milliseconds"),
                    "ip": ip,
                    "event_type": event_type,
                }
            )

    # Остальные события - обычный фоновый поток.
    while len(events) < n:
        timestamp = base_time + timedelta(seconds=random.uniform(0, 600))
        ip = random.choice(ip_pool)
        event_type = random.choice(EVENT_TYPES)

        events.append(
            {
                "timestamp": timestamp.isoformat(timespec="milliseconds"),
                "ip": ip,
                "event_type": event_type,
            }
        )

    events.sort(key=lambda event: event["timestamp"])

    output_path = Path(path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with output_path.open("w", encoding="utf-8") as file:
        for event in events:
            file.write(json.dumps(event, ensure_ascii=False) + "\n")

    return events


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