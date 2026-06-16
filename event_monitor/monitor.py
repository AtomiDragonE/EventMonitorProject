"""Класс EventMonitor для анализа потока SOC-событий."""

from __future__ import annotations

import json
import logging
import matplotlib.pyplot as plt
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Iterable

from .generator import iter_events


logger = logging.getLogger(__name__)


class EventMonitor:
    """Монитор потока событий безопасности.

    Класс использует:
    - deque для хранения событий в скользящем окне;
    - Counter для подсчёта типов событий.
    """

    def __init__(self, window_seconds: int = 5, threshold: int = 50, history_step: int = 10) -> None:
        """Создать объект EventMonitor.

        Args:
            window_seconds: Размер временного окна в секундах.
            threshold: Порог количества событий от одного IP.
        """
        if window_seconds <= 0:
            raise ValueError("window_seconds должен быть положительным")

        if threshold <= 0:
            raise ValueError("threshold должен быть положительным")

        if history_step <= 0:
            raise ValueError("history_step должен быть положительным")

        self.window_seconds = window_seconds
        self.threshold = threshold
        self.history_step = history_step
        self.window = timedelta(seconds=window_seconds)

        self.ip_deques: dict[str, deque[datetime]] = defaultdict(deque)

        self.global_events: deque[tuple[datetime, str]] = deque()
        self.event_counter: Counter[str] = Counter()

        self.total_by_ip: Counter[str] = Counter()
        self.event_types_by_ip: dict[str, Counter[str]] = defaultdict(Counter)

        self.alerts: list[dict[str, Any]] = []
        self.active_alert_ips: set[str] = set()
        self.counter_history: list[dict[str, Any]] = []

        self.processed_count = 0
        self.first_timestamp: datetime | None = None
        self.last_timestamp: datetime | None = None

    def process_event(
        self,
        ip: str,
        event_type: str,
        timestamp: str | datetime,
    ) -> dict[str, Any] | None:
        """Обработать одно событие.

        Args:
            ip: IP-адрес источника события.
            event_type: Тип события.
            timestamp: Временная метка события.

        Returns:
            Словарь с тревогой или None.
        """
        if not ip:
            raise ValueError("IP не должен быть пустым")

        if not event_type:
            raise ValueError("event_type не должен быть пустым")

        current_time = self._parse_timestamp(timestamp)

        logger.debug(
            "Обработка события: ip=%s, event_type=%s, timestamp=%s",
            ip,
            event_type,
            current_time,
        )

        if self.first_timestamp is None:
            self.first_timestamp = current_time

        self.last_timestamp = current_time

        self._remove_old_global_events(current_time)
        self._remove_old_ip_events(ip, current_time)

        self.ip_deques[ip].append(current_time)
        self.global_events.append((current_time, event_type))
        self.event_counter[event_type] += 1

        self.total_by_ip[ip] += 1
        self.event_types_by_ip[ip][event_type] += 1
        self.processed_count += 1

        self._save_counter_snapshot(current_time)

        events_count_for_ip = len(self.ip_deques[ip])

        if events_count_for_ip <= self.threshold:
            self.active_alert_ips.discard(ip)
            return None

        if ip in self.active_alert_ips:
            return None

        self.active_alert_ips.add(ip)

        alert = {
            "timestamp": current_time.isoformat(timespec="milliseconds"),
            "ip": ip,
            "events_in_window": events_count_for_ip,
            "window_seconds": self.window_seconds,
            "top3_event_types": self.event_counter.most_common(3),
        }

        self.alerts.append(alert)

        logger.info(
            "Тревога: ip=%s, events=%s, top3=%s",
            ip,
            events_count_for_ip,
            alert["top3_event_types"],
        )

        return alert

    def process_stream(self, events: Iterable[dict[str, Any]]) -> None:
        """Обработать поток событий.

        Args:
            events: Итерируемый объект с событиями.
        """
        for event in events:
            self.process_event(
                ip=event["ip"],
                event_type=event["event_type"],
                timestamp=event["timestamp"],
            )

        if self.last_timestamp is not None:
            self._save_counter_snapshot(self.last_timestamp, force=True)

    def process_file(self, path: str | Path) -> None:
        """Прочитать файл событий генератором и обработать его.

        Args:
            path: Путь к JSONL-файлу.
        """
        logger.info("Начало обработки файла: %s", path)
        self.process_stream(iter_events(path))
        logger.info("Обработка завершена. Всего событий: %s", self.processed_count)

    def average_frequency(self) -> dict[str, float | int]:
        """Вычислить среднюю частоту событий.

        Returns:
            Словарь с количеством событий, длительностью и частотой.
        """
        if self.processed_count == 0:
            return {
                "events": 0,
                "duration_seconds": 0,
                "events_per_second": 0.0,
            }

        assert self.first_timestamp is not None
        assert self.last_timestamp is not None

        duration = (self.last_timestamp - self.first_timestamp).total_seconds()

        if duration <= 0:
            duration = 0.001

        return {
            "events": self.processed_count,
            "duration_seconds": round(duration, 3),
            "events_per_second": round(self.processed_count / duration, 6),
        }

    def event_type_distribution_by_ip(self) -> dict[str, dict[str, int]]:
        """Получить распределение типов событий по IP.

        Returns:
            Словарь вида {"192.168.1.1": {"scan": 45, "login": 12}}.
        """
        return {
            ip: dict(counter)
            for ip, counter in self.event_types_by_ip.items()
        }

    def quiet_and_noisy_ips(self, top_n: int = 5) -> dict[str, list[dict[str, int | str]]]:
        """Найти самые тихие и самые шумные IP.

        Args:
            top_n: Количество IP-адресов в каждой группе.

        Returns:
            Словарь с quiet_ips и noisy_ips.
        """
        if top_n <= 0:
            raise ValueError("top_n должен быть положительным")

        sorted_ips = sorted(
            self.total_by_ip.items(),
            key=lambda item: (item[1], item[0]),
        )

        quiet_ips = [
            {"ip": ip, "events": count}
            for ip, count in sorted_ips[:top_n]
        ]

        noisy_ips = [
            {"ip": ip, "events": count}
            for ip, count in sorted_ips[-top_n:][::-1]
        ]

        return {
            "quiet_ips": quiet_ips,
            "noisy_ips": noisy_ips,
        }

    def create_report(self, output_path: str | Path) -> dict[str, Any]:
        """Создать аналитический JSON-отчёт.

        Args:
            output_path: Путь к файлу отчёта.

        Returns:
            Словарь отчёта.
        """
        report = {
            "variant": 16,
            "completed_tasks": [1, 2, 3, 5, 7],
            "settings": {
                "window_seconds": self.window_seconds,
                "threshold": self.threshold,
            },
            "summary": {
                "processed_events": self.processed_count,
                "first_timestamp": (
                    self.first_timestamp.isoformat(timespec="milliseconds")
                    if self.first_timestamp
                    else None
                ),
                "last_timestamp": (
                    self.last_timestamp.isoformat(timespec="milliseconds")
                    if self.last_timestamp
                    else None
                ),
            },
            "task_1_alerts": self.alerts,
            "task_2_event_counter_history": {
                "description": (
                    "История event_counter хранится не полностью, а с шагом history_step. "
                    "Подробная визуализация представлена на общем графике и отдельных "
                    "графиках по типам событий."
                ),
                "history_step": self.history_step,
                "stored_snapshots": len(self.counter_history),
            },
            "task_3_average_frequency": self.average_frequency(),
            "task_5_event_type_distribution_by_ip": self.event_type_distribution_by_ip(),
            "task_7_quiet_and_noisy_ips": self.quiet_and_noisy_ips(),
        }

        output_path = Path(output_path)
        output_path.parent.mkdir(parents=True, exist_ok=True)

        with output_path.open("w", encoding="utf-8") as file:
            json.dump(report, file, ensure_ascii=False, indent=2)

        logger.info("Отчёт сохранён: %s", output_path)

        return report

    def plot_event_counter_history(self, output_path: str | Path) -> None:
        """Построить график изменения event_counter.

        Args:
            output_path: Путь к PNG-файлу.
        """
        if not self.counter_history:
            raise ValueError("Нет данных для построения графика")

        import matplotlib.pyplot as plt

        timestamps = [
            self._parse_timestamp(item["timestamp"])
            for item in self.counter_history
        ]

        event_types = sorted(
            {
                event_type
                for item in self.counter_history
                for event_type in item["counts"]
            }
        )

        plt.figure(figsize=(12, 6))

        for event_type in event_types:
            values = [
                item["counts"].get(event_type, 0)
                for item in self.counter_history
            ]

            plt.plot(timestamps, values, label=event_type)

        plt.title("Изменение event_counter во времени")
        plt.xlabel("Время")
        plt.ylabel("Количество событий в 5-секундном окне")
        plt.legend()
        plt.xticks(rotation=30)
        plt.tight_layout()

        output_path = Path(output_path)
        output_path.parent.mkdir(parents=True, exist_ok=True)

        plt.savefig(output_path)
        plt.close()

        logger.info("График сохранён: %s", output_path)

    def plot_separate_event_type_charts(self, output_dir: str | Path) -> dict[str, str]:
        """Построить отдельный график для каждого типа события.

        Такие графики понятнее общего графика, потому что на каждом изображении
        показана только одна линия: сколько событий конкретного типа было
        в текущем 5-секундном окне.

        Args:
            output_dir: Папка для сохранения PNG-файлов.

        Returns:
            Словарь вида {"scan": "output/event_type_charts/event_counter_scan.png"}.
        """
        if not self.counter_history:
            raise ValueError("Нет данных для построения графиков")

        output_dir = Path(output_dir)
        output_dir.mkdir(parents=True, exist_ok=True)

        timestamps = [
            self._parse_timestamp(item["timestamp"])
            for item in self.counter_history
        ]

        event_types = sorted(
            {
                event_type
                for item in self.counter_history
                for event_type in item["counts"]
            }
        )

        result: dict[str, str] = {}

        for event_type in event_types:
            values = [
                item["counts"].get(event_type, 0)
                for item in self.counter_history
            ]

            safe_event_type = "".join(
                symbol if symbol.isalnum() or symbol in {"-", "_"} else "_"
                for symbol in event_type
            )

            output_path = output_dir / f"event_counter_{safe_event_type}.png"

            plt.figure(figsize=(12, 5))
            plt.plot(timestamps, values, marker=".", markersize=2)
            plt.title(f"Изменение event_counter для типа события: {event_type}")
            plt.xlabel("Время")
            plt.ylabel(f"Количество событий '{event_type}' в 5-секундном окне")
            plt.grid(True, alpha=0.3)
            plt.xticks(rotation=30)
            plt.tight_layout()
            plt.savefig(output_path)
            plt.close()

            result[event_type] = str(output_path)

        logger.info("Отдельные графики сохранены в папку: %s", output_dir)

        return result

    def plot_quiet_and_noisy_ips(self, output_path: str | Path, top_n: int = 5) -> None:
        """Построить график самых тихих и самых шумных IP.

        Args:
            output_path: Путь к PNG-файлу.
            top_n: Количество IP в каждой группе.
        """
        if not self.total_by_ip:
            raise ValueError("Нет данных для построения графика по IP")

        stats = self.quiet_and_noisy_ips(top_n=top_n)
        rows = stats["quiet_ips"] + stats["noisy_ips"]

        labels = [
            f"{item['ip']} ({'тихий' if index < len(stats['quiet_ips']) else 'шумный'})"
            for index, item in enumerate(rows)
        ]

        values = [int(item["events"]) for item in rows]

        plt.figure(figsize=(12, 6))
        plt.barh(labels, values)
        plt.title("Самые тихие и самые шумные IP")
        plt.xlabel("Количество событий за весь период наблюдения")
        plt.ylabel("IP-адрес")
        plt.tight_layout()

        output_path = Path(output_path)
        output_path.parent.mkdir(parents=True, exist_ok=True)

        plt.savefig(output_path)
        plt.close()

        logger.info("График тихих и шумных IP сохранён: %s", output_path)

    def to_dict(self) -> dict[str, Any]:
        """Преобразовать состояние объекта в словарь."""
        return {
            "window_seconds": self.window_seconds,
            "threshold": self.threshold,
            "history_step": self.history_step,
            "ip_deques": {
                ip: [
                    timestamp.isoformat(timespec="milliseconds")
                    for timestamp in queue
                ]
                for ip, queue in self.ip_deques.items()
            },
            "event_counter": dict(self.event_counter),
            "global_events": [
                {
                    "timestamp": timestamp.isoformat(timespec="milliseconds"),
                    "event_type": event_type,
                }
                for timestamp, event_type in self.global_events
            ],
            "total_by_ip": dict(self.total_by_ip),
            "event_types_by_ip": {
                ip: dict(counter)
                for ip, counter in self.event_types_by_ip.items()
            },
            "alerts": self.alerts,
            "active_alert_ips": sorted(self.active_alert_ips),
            "counter_history": self.counter_history,
            "processed_count": self.processed_count,
            "first_timestamp": (
                self.first_timestamp.isoformat(timespec="milliseconds")
                if self.first_timestamp
                else None
            ),
            "last_timestamp": (
                self.last_timestamp.isoformat(timespec="milliseconds")
                if self.last_timestamp
                else None
            ),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "EventMonitor":
        """Восстановить объект EventMonitor из словаря."""
        monitor = cls(
            window_seconds=data["window_seconds"],
            threshold=data["threshold"],
            history_step=data.get("history_step", 10),
        )

        monitor.ip_deques = defaultdict(
            deque,
            {
                ip: deque(
                    monitor._parse_timestamp(timestamp)
                    for timestamp in timestamps
                )
                for ip, timestamps in data.get("ip_deques", {}).items()
            },
        )

        monitor.event_counter = Counter(data.get("event_counter", {}))
        monitor.global_events = deque(
            (
                monitor._parse_timestamp(item["timestamp"]),
                item["event_type"],
            )
            for item in data.get("global_events", [])
        )
        monitor.total_by_ip = Counter(data.get("total_by_ip", {}))

        monitor.event_types_by_ip = defaultdict(
            Counter,
            {
                ip: Counter(counter)
                for ip, counter in data.get("event_types_by_ip", {}).items()
            },
        )

        monitor.alerts = data.get("alerts", [])
        monitor.active_alert_ips = set(data.get("active_alert_ips", []))
        monitor.counter_history = data.get("counter_history", [])
        monitor.processed_count = data.get("processed_count", 0)

        first_timestamp = data.get("first_timestamp")
        last_timestamp = data.get("last_timestamp")

        monitor.first_timestamp = (
            monitor._parse_timestamp(first_timestamp)
            if first_timestamp
            else None
        )

        monitor.last_timestamp = (
            monitor._parse_timestamp(last_timestamp)
            if last_timestamp
            else None
        )

        return monitor

    def save_state(self, path: str | Path) -> None:
        """Сохранить полное состояние объекта в JSON-файл."""
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)

        with path.open("w", encoding="utf-8") as file:
            json.dump(self.to_dict(), file, ensure_ascii=False, indent=2)

    @classmethod
    def load_state(cls, path: str | Path) -> "EventMonitor":
        """Загрузить состояние объекта из JSON-файла."""
        path = Path(path)

        with path.open("r", encoding="utf-8") as file:
            data = json.load(file)

        return cls.from_dict(data)

    def _remove_old_global_events(self, current_time: datetime) -> None:
        """Удалить старые события из общего счётчика event_counter."""
        while self.global_events and current_time - self.global_events[0][0] > self.window:
            _, event_type = self.global_events.popleft()
            self.event_counter[event_type] -= 1

            if self.event_counter[event_type] <= 0:
                del self.event_counter[event_type]

    def _remove_old_ip_events(self, ip: str, current_time: datetime) -> None:
        """Удалить старые события конкретного IP из deque."""
        queue = self.ip_deques[ip]

        while queue and current_time - queue[0] > self.window:
            queue.popleft()

    def _save_counter_snapshot(self, current_time: datetime, force: bool = False) -> None:
        """Сохранить снимок event_counter для будущего графика.

        Снимок сохраняется не после каждого события, а с шагом history_step.
        Это уменьшает расход памяти и размер JSON-файлов.
        """
        if not force and self.processed_count % self.history_step != 0:
            return

        snapshot = {
            "timestamp": current_time.isoformat(timespec="milliseconds"),
            "counts": dict(self.event_counter),
        }

        self.counter_history.append(snapshot)

    @staticmethod
    def _parse_timestamp(timestamp: str | datetime) -> datetime:
        """Преобразовать timestamp в datetime."""
        if isinstance(timestamp, datetime):
            return timestamp

        return datetime.fromisoformat(timestamp)