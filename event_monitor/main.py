"""Точка входа приложения."""

from __future__ import annotations

import argparse
import logging
from pathlib import Path

from .generator import generate_events
from .monitor import EventMonitor


def configure_logging(log_path: str | Path = "app.log", debug: bool = False) -> None:
    """Настроить логирование в файл."""
    logging.basicConfig(
        filename=log_path,
        filemode="w",
        level=logging.DEBUG if debug else logging.INFO,
        format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
        encoding="utf-8",
    )

    logging.getLogger("matplotlib").setLevel(logging.WARNING)


def main() -> None:
    """Запустить генерацию, анализ и сохранение результатов."""
    parser = argparse.ArgumentParser(
        description="Вариант 16: мониторинг потока SOC-событий"
    )

    parser.add_argument("--generate", action="store_true")
    parser.add_argument("--n", type=int, default=2000)
    parser.add_argument("--input", default="data/events.jsonl")
    parser.add_argument("--threshold", type=int, default=50)
    parser.add_argument("--window", type=int, default=5)
    parser.add_argument("--history-step", type=int, default=10)
    parser.add_argument("--report", default="output/analytical_report.json")
    parser.add_argument("--plot", default="output/event_counter_history.png")
    parser.add_argument("--plot-dir", default="output/event_type_charts")
    parser.add_argument("--quiet-noisy-plot", default="output/quiet_noisy_ips.png")
    parser.add_argument("--state", default="output/monitor_state.json")
    parser.add_argument("--log", default="app.log")
    parser.add_argument("--debug", action="store_true")

    args = parser.parse_args()

    configure_logging(args.log, debug=args.debug)

    input_path = Path(args.input)

    if args.generate or not input_path.exists():
        generate_events(input_path, n=args.n)
        logging.info("Сгенерирован файл событий: %s", input_path)

    monitor = EventMonitor(
        window_seconds=args.window,
        threshold=args.threshold,
        history_step=args.history_step,
    )

    monitor.process_file(input_path)
    report = monitor.create_report(args.report)
    monitor.plot_event_counter_history(args.plot)
    separate_charts = monitor.plot_separate_event_type_charts(args.plot_dir)
    monitor.plot_quiet_and_noisy_ips(args.quiet_noisy_plot)
    monitor.save_state(args.state)

    print("Готово!!!")
    print(f"Обработано событий: {report['summary']['processed_events']}")
    print(f"Количество тревог: {len(report['task_1_alerts'])}")
    print(
        "Средняя частота:",
        report["task_3_average_frequency"]["events_per_second"],
        "событий/сек",
    )
    print(f"Отчёт: {args.report}")
    print(f"Общий график: {args.plot}")
    print(f"Отдельные графики по типам событий: {args.plot_dir}")
    print(f"Количество отдельных графиков: {len(separate_charts)}")
    print(f"График тихих и шумных IP: {args.quiet_noisy_plot}")
    print(f"Состояние: {args.state}")
    print(f"Лог: {args.log}")


if __name__ == "__main__":
    main()