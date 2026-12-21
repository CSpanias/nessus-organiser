"""Interactive progress for loading Nessus scans."""

from collections.abc import Collection, Sequence
from pathlib import Path
import xml.etree.ElementTree as ET

from rich.console import Console
from rich.progress import (
    BarColumn, DownloadColumn, MofNCompleteColumn, Progress, SpinnerColumn,
    TaskProgressColumn, TextColumn, TimeElapsedColumn, TimeRemainingColumn,
)

from nessus_organiser.models.plugin import PluginFinding
from nessus_organiser.parsing.nessus import load_nessus


def report_progress(*, transient: bool = True, spinner: bool = True) -> Progress:
    console = Console()
    return Progress(
        *((SpinnerColumn(),) if spinner else ()),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TaskProgressColumn(),
        MofNCompleteColumn(),
        console=console,
        transient=transient,
        disable=not console.is_terminal,
    )


def load_scan(
    path: Path | Sequence[Path],
    exclude_ips: Collection[str] | None = None,
) -> list[PluginFinding]:
    paths = [path] if isinstance(path, Path) else path
    findings: list[PluginFinding] = []
    seen: set[tuple[str, str, int | None, str | None]] = set()
    console = Console()
    for index, scan_path in enumerate(paths, 1):
        label = f"({index}/{len(paths)}) {scan_path}"
        if console.is_terminal:
            console.print()
            console.print(label, markup=False)
        with Progress(
            SpinnerColumn(finished_text=" "),
            TextColumn("{task.fields[status]}"),
            BarColumn(),
            TaskProgressColumn(),
            DownloadColumn(binary_units=False),
            TextColumn("ETA"),
            TimeRemainingColumn(),
            TextColumn("elapsed"),
            TimeElapsedColumn(),
            TextColumn("{task.fields[hosts]} hosts"),
            console=console,
            transient=False,
            disable=not console.is_terminal,
        ) as progress:
            task = progress.add_task(
                label, total=None, status="Parsing", hosts=0
            )
            progress.refresh()

            def update(completed: int, total: int) -> None:
                progress.update(task, total=total, completed=completed)

            def update_hosts(completed: int) -> None:
                progress.update(task, hosts=completed)

            try:
                scan_findings = load_nessus(
                    scan_path, on_progress=update, exclude_ips=exclude_ips,
                    on_host=update_hosts,
                )
                progress.update(task, status="Merging", refresh=True)
                keys = {
                    (finding.host, finding.plugin_id, finding.port, finding.protocol)
                    for finding in scan_findings
                    if finding.host and finding.plugin_id
                }
                findings.extend(
                    finding for finding in scan_findings
                    if not finding.host or not finding.plugin_id
                    or (finding.host, finding.plugin_id, finding.port, finding.protocol) not in seen
                )
                seen.update(keys)
            except (OSError, ET.ParseError, ValueError):
                progress.update(task, status="[red]Failed[/red]", refresh=True)
                raise
            progress.update(task, status="[green]\u2713 Done[/green]", refresh=True)
            del scan_findings, keys
    return findings
