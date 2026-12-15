"""Interactive progress for loading Nessus scans."""

from collections.abc import Collection, Sequence
from pathlib import Path

from rich.console import Console
from rich.progress import (
    BarColumn, MofNCompleteColumn, Progress, SpinnerColumn, TaskProgressColumn,
    TextColumn,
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
    with report_progress() as progress:
        task = progress.add_task("Reading Nessus scan...", total=None)

        def update(completed: int, total: int) -> None:
            progress.update(
                task, description=description, total=total, completed=completed
            )

        for index, scan_path in enumerate(paths, 1):
            description = (
                f"Processing hosts (scan {index}/{len(paths)})..."
                if len(paths) > 1 else "Processing hosts..."
            )
            if exclude_ips:
                scan_findings = load_nessus(
                    scan_path, on_progress=update, exclude_ips=exclude_ips
                )
            else:
                scan_findings = load_nessus(scan_path, on_progress=update)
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
    return findings
