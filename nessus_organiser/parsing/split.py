"""Split Nessus XML without loading the complete scan into memory."""

from collections.abc import Callable, Iterable
from contextlib import ExitStack
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import BinaryIO
import xml.etree.ElementTree as ET
from xml.parsers import expat


def _tags(element: ET.Element) -> tuple[bytes, bytes]:
    shell = ET.Element(element.tag, element.attrib)
    data = ET.tostring(shell, encoding="utf-8", short_empty_elements=False)
    opening, _, closing = data.partition(b">")
    return opening + b">", closing


def _count_hosts(
    source: Path,
    on_progress: Callable[[int, int, int], None] | None = None,
) -> int:
    parser = expat.ParserCreate(namespace_separator="}")
    stack: list[str] = []
    count = 0
    completed = 0

    def start(name: str, attributes: dict[str, str]) -> None:
        stack.append(name)

    def end(name: str) -> None:
        nonlocal count
        if stack == ["NessusClientData_v2", "Report", "ReportHost"]:
            count += 1
        stack.pop()

    parser.StartElementHandler = start
    parser.EndElementHandler = end
    with source.open("rb") as input_file:
        total = os.fstat(input_file.fileno()).st_size
        if on_progress:
            on_progress(0, total, 0)
        try:
            while chunk := input_file.read(64 * 1024):
                parser.Parse(chunk, False)
                completed += len(chunk)
                if on_progress:
                    on_progress(completed, total, count)
            parser.Parse(b"", True)
        except expat.ExpatError as error:
            raise ET.ParseError(str(error)) from error
    return count


def split_nessus(
    source: Path,
    output_dir: Path,
    max_bytes: int,
    on_host: Callable[[int], None] | None = None,
    on_count_progress: Callable[[int, int, int], None] | None = None,
    on_host_total: Callable[[int], None] | None = None,
) -> list[Path]:
    """Write size-bounded chunks, preserving findings and host metadata.

    Memory is bounded by the policy/header, largest host and its serialization,
    rather than the entire scan. Complete hosts stay together when they fit.
    Oversized hosts are split only between ReportItems, repeating their metadata.
    Outputs are staged beside output_dir and published only after successful
    parsing and validation. An existing output directory is never overwritten.
    If count callbacks are supplied, a preliminary streaming pass counts hosts.
    """
    if max_bytes <= 0:
        raise ValueError("The size limit must be positive.")
    if output_dir.exists():
        raise FileExistsError(f"Output directory already exists: {output_dir}")
    if not output_dir.parent.is_dir():
        raise FileNotFoundError(f"Output parent directory not found: {output_dir.parent}")

    expected_hosts = None
    if on_count_progress or on_host_total:
        expected_hosts = _count_hosts(source, on_count_progress)
        if expected_hosts and on_host_total:
            on_host_total(expected_hosts)

    header_parts = [b'<?xml version="1.0" encoding="utf-8"?>\n']
    header = b""
    footer = b""
    stack: list[ET.Element] = []
    report_seen = False
    host_count = 0
    names: list[str] = []

    with TemporaryDirectory(prefix=".nessus-split-", dir=output_dir.parent) as temp:
        staging = Path(temp) / "chunks"
        staging.mkdir()
        with ExitStack() as streams:
            output: BinaryIO | None = None
            current_size = 0

            def flush() -> None:
                nonlocal current_size, output
                if output is None:
                    return
                output.write(footer)
                output.close()
                output = None
                current_size = 0

            def emit(parts: Iterable[bytes], size: int) -> None:
                nonlocal current_size, output
                if len(header) + size + len(footer) > max_bytes:
                    raise ValueError("An XML fragment cannot fit within the size limit.")
                if output is not None and current_size + size + len(footer) > max_bytes:
                    flush()
                if output is None:
                    name = f"{source.stem}_part_{len(names) + 1:04d}.nessus"
                    output = streams.enter_context((staging / name).open("xb"))
                    names.append(name)
                    output.write(header)
                    current_size = len(header)
                for part in parts:
                    output.write(part)
                current_size += size

            def emit_host(host: ET.Element) -> None:
                data = ET.tostring(host, encoding="utf-8")
                if len(header) + len(data) + len(footer) <= max_bytes:
                    emit((data,), len(data))
                    return
                del data
                host_open, host_close = _tags(host)
                metadata = b"".join(
                    ET.tostring(child, encoding="utf-8")
                    for child in host if child.tag != "ReportItem"
                )
                prefix = host_open + metadata
                overhead = len(header) + len(prefix) + len(host_close) + len(footer)
                label = host.get("name", "(unnamed)")
                if overhead > max_bytes:
                    raise ValueError(
                        f"Host {label}: policy and host metadata exceed the size limit."
                    )
                if not any(child.tag == "ReportItem" for child in host):
                    emit((prefix, host_close), len(prefix) + len(host_close))
                    return
                # Spool findings so even a split host does not need a byte-list copy.
                with (staging / "host").open("w+b") as batch:
                    batch_size = 0

                    def flush_host() -> None:
                        nonlocal batch_size
                        if not batch_size:
                            return
                        batch.seek(0)
                        parts = iter(lambda: batch.read(1024 * 1024), b"")
                        emit(
                            _host_parts(prefix, parts, host_close),
                            len(prefix) + batch_size + len(host_close),
                        )
                        batch.seek(0)
                        batch.truncate()
                        batch_size = 0

                    for child in host:
                        if child.tag != "ReportItem":
                            continue
                        item = ET.tostring(child, encoding="utf-8")
                        if overhead + len(item) > max_bytes:
                            raise ValueError(
                                f"Host {label}, plugin {child.get('pluginID', '(unknown)')}: "
                                "one finding with its metadata exceeds the size limit."
                            )
                        if overhead + batch_size + len(item) > max_bytes:
                            flush_host()
                        batch.write(item)
                        batch_size += len(item)
                    flush_host()
                (staging / "host").unlink()

            with source.open("rb") as input_file:
                for event, element in ET.iterparse(input_file, events=("start", "end")):
                    if event == "start":
                        stack.append(element)
                        if len(stack) == 1:
                            if element.tag != "NessusClientData_v2":
                                raise ValueError("Expected a NessusClientData_v2 document.")
                            opening, closing = _tags(element)
                            header_parts.append(opening)
                            footer = closing
                        elif len(stack) == 2:
                            if report_seen:
                                raise ValueError("Only one Report, last in the document, is supported.")
                            if element.tag == "Report":
                                report_seen = True
                                opening, closing = _tags(element)
                                header = b"".join(header_parts) + opening
                                header_parts.clear()
                                footer = closing + footer
                                if len(header) + len(footer) > max_bytes:
                                    raise ValueError("The scan policy/header exceeds the size limit.")
                        continue

                    if len(stack) == 3 and stack[-2].tag == "Report":
                        if element.tag != "ReportHost":
                            raise ValueError(f"Unexpected Report child: {element.tag}")
                        emit_host(element)
                        host_count += 1
                        stack[-2].remove(element)
                        if on_host:
                            on_host(host_count)
                    elif len(stack) == 2:
                        if element.tag != "Report":
                            header_parts.append(ET.tostring(element, encoding="utf-8"))
                        stack[-2].remove(element)
                    stack.pop()
            if not report_seen:
                raise ValueError("The Nessus document contains no Report.")
            if not host_count:
                raise ValueError("The Nessus report contains no hosts.")
            if expected_hosts is not None and host_count != expected_hosts:
                raise ValueError("The host count changed during splitting; retry with a stable input file.")
            flush()
        staging.rename(output_dir)
    return [output_dir / name for name in names]


def _host_parts(prefix: bytes, items: Iterable[bytes], closing: bytes) -> Iterable[bytes]:
    yield prefix
    yield from items
    yield closing
