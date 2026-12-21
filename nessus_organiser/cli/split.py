"""Command-line entry point for size-bounded Nessus splitting."""

import argparse
from decimal import Decimal, InvalidOperation
from pathlib import Path

from rich.console import Console

from nessus_organiser.common.progress import report_progress
from nessus_organiser.parsing.split import split_nessus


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
    with report_progress() as progress:
        task = progress.add_task("Splitting Nessus scan...", total=None)

        def update(hosts: int) -> None:
            progress.update(task, description=f"Splitting Nessus scan: {hosts} hosts")

        paths = split_nessus(source, destination, max_bytes, on_host=update)
    console = Console()
    console.print(f"Created {len(paths)} chunk(s) in {destination.resolve()}", markup=False)
    console.print(f"Maximum chunk size: {max_bytes:,} bytes (safety margin included).")
