"""Command-line entry point for size-bounded Nessus splitting."""

import argparse
from decimal import Decimal, InvalidOperation
from pathlib import Path

from rich.console import Console
from rich.progress import (
    BarColumn, DownloadColumn, MofNCompleteColumn, Progress, ProgressColumn,
    SpinnerColumn, Task, TaskProgressColumn, TextColumn, TimeRemainingColumn,
)
from rich.text import Text

from nessus_organiser.parsing.split import split_nessus


class SplitProgressColumn(ProgressColumn):
    def __init__(self) -> None:
        super().__init__()
        self.bytes = DownloadColumn()
        self.hosts = MofNCompleteColumn()

    def render(self, task: Task) -> Text:
        if task.fields["counting"]:
            return self.bytes.render(task)
        return self.hosts.render(task)


def size_limit(value: str) -> int:
    """Convert decimal MB to bytes, reserving 1% up to one MB."""
    try:
        size = Decimal(value)
    except InvalidOperation as error:
        raise argparse.ArgumentTypeError("size must be a positive finite number") from error
    if not size.is_finite() or size <= 0:
        raise argparse.ArgumentTypeError("size must be a positive finite number")
    requested = int(size * 1_000_000)
    limit = requested - max(1, min(1_000_000, requested // 100))
    if limit <= 0:
        raise argparse.ArgumentTypeError("size is too small to hold XML")
    return limit


def run(source: Path, output_dir: Path | None, max_bytes: int) -> None:
    destination = output_dir or source.with_name(f"{source.stem}_split")
    console = Console()
    if console.is_terminal:
        console.print(f"Splitting {source}...", markup=False, highlight=False)
        console.print()
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TaskProgressColumn(),
        SplitProgressColumn(),
        TextColumn("ETA"),
        TimeRemainingColumn(),
        console=console,
        transient=True,
        disable=not console.is_terminal,
    ) as progress:
        task = progress.add_task("Counting hosts...", total=None, counting=True)
        progress.refresh()

        def update_count(completed: int, total: int, hosts: int) -> None:
            progress.update(
                task, completed=completed, total=total,
                description=f"Counting hosts: {hosts:,} found",
                refresh=completed == 0,
            )

        def set_total(hosts: int) -> None:
            progress.reset(
                task, total=hosts, description="Splitting hosts", counting=False
            )
            progress.refresh()

        def update(hosts: int) -> None:
            progress.update(task, completed=hosts)

        paths = split_nessus(
            source, destination, max_bytes, on_host=update,
            on_count_progress=update_count, on_host_total=set_total,
        )
    console.print(f"Created {len(paths)} chunk(s) in {destination.resolve()}", markup=False)
    console.print(f"Maximum chunk size: {max_bytes:,} bytes (safety margin included).")
