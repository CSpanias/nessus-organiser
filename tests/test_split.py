import io
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

from nessus_organiser.cli.main import main
from nessus_organiser.cli import split as split_cli
from nessus_organiser.parsing.split import split_nessus
from rich.console import Console
from rich.progress import Progress


ROOT = Path(__file__).resolve().parents[1]


def host(name: str, items: int = 3) -> str:
    evidence = "evidence &amp; caf\u00e9 " * 12
    return (
        f'<ReportHost name="{name}"><HostProperties>'
        f'<tag name="host-ip">{name}</tag><tag name="os">Example OS</tag>'
        '</HostProperties>'
        + "".join(
            f'<ReportItem pluginID="{i}" port="443" protocol="tcp">'
            f'<plugin_output>{evidence}</plugin_output>'
            '</ReportItem>'
            for i in range(items)
        )
        + '</ReportHost>'
    )


def scan(hosts: str) -> str:
    return (
        '<NessusClientData_v2 version="2" xmlns:cm="http://www.nessus.org/cm">'
        '<Policy><policyName>Example</policyName><cm:setting value="yes"/></Policy>'
        '<Report name="Original scan" custom="retained">'
        + hosts
        + '</Report></NessusClientData_v2>'
    )


class SplitTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(dir=ROOT)
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.source = self.base / "scan.nessus"
        self.destination = self.base / "chunks"

    def write(self, text: str) -> None:
        self.source.write_text(text, encoding="utf-8")

    def test_splits_hosts_preserving_metadata_policy_attributes_and_findings(self) -> None:
        self.write(scan(host("host-a") + host("host-b", 0) + host("host-c")))
        original_bytes = self.source.read_bytes()
        original = ET.fromstring(original_bytes)
        expected = [
            (h.get("name"), ET.tostring(item))
            for h in original.findall(".//ReportHost")
            for item in h.findall("ReportItem")
        ]
        progress = []
        paths = split_nessus(self.source, self.destination, 1100, progress.append)
        self.assertGreater(len(paths), 2)
        self.assertEqual(progress, [1, 2, 3])
        actual = []
        seen_hosts = set()
        for path in paths:
            self.assertLessEqual(path.stat().st_size, 1100)
            root = ET.parse(path).getroot()
            self.assertEqual(root.attrib, original.attrib)
            self.assertEqual(
                ET.tostring(root.find("Policy")), ET.tostring(original.find("Policy"))
            )
            self.assertEqual(root.find("Report").attrib, original.find("Report").attrib)
            for h in root.findall(".//ReportHost"):
                name = h.get("name")
                seen_hosts.add(name)
                self.assertEqual(h.findtext("./HostProperties/tag"), name)
                self.assertEqual(len(h.findall("./HostProperties/tag")), 2)
                actual.extend((name, ET.tostring(item)) for item in h.findall("ReportItem"))
        self.assertEqual(actual, expected)
        self.assertEqual(seen_hosts, {"host-a", "host-b", "host-c"})
        self.assertEqual(self.source.read_bytes(), original_bytes)
        self.assertFalse(list(self.base.glob(".nessus-split-*")))

    def test_keeps_whole_hosts_and_honours_exact_byte_boundary(self) -> None:
        self.write(scan(host("host-a") + host("host-b")))
        paths = split_nessus(self.source, self.destination, 10000)
        self.assertEqual(len(paths), 1)
        exact = paths[0].stat().st_size
        for limit, expected_count in ((exact, 1), (exact - 1, 2)):
            destination = self.base / str(limit)
            chunks = split_nessus(self.source, destination, limit)
            self.assertEqual(len(chunks), expected_count)
            self.assertTrue(all(p.stat().st_size <= limit for p in chunks))
            for p in chunks:
                self.assertTrue(all(
                    len(h.findall("ReportItem")) == 3
                    for h in ET.parse(p).findall(".//ReportHost")
                ))

    def test_failure_does_not_publish_partial_outputs(self) -> None:
        cases = [
            (scan(host("a")), 100, ValueError, "policy/header"),
            (scan(host("a")), 600, ValueError, "one finding"),
            (scan(host("a"))[:-10], 1100, ET.ParseError, None),
            ("<other/>", 1100, ValueError, "NessusClientData"),
            ("<NessusClientData_v2/>", 1100, ValueError, "no Report"),
            (scan(""), 1100, ValueError, "no hosts"),
            (scan(host("a")).replace("</Report>", "</Report><Report/>"),
             1100, ValueError, "Only one Report"),
            (scan(host("a")).replace("</Report>", "</Report><extra/>"),
             1100, ValueError, "Only one Report"),
            (scan("<unexpected/>"), 1100, ValueError, "Unexpected Report child"),
        ]
        for text, limit, error, message in cases:
            with self.subTest(limit=limit, message=message):
                self.write(text)
                with self.assertRaises(error) as caught:
                    split_nessus(self.source, self.destination, limit)
                if message:
                    self.assertIn(message, str(caught.exception))
                self.assertFalse(self.destination.exists())
                self.assertFalse(list(self.base.glob(".nessus-split-*")))

    def test_existing_destination_is_untouched(self) -> None:
        self.write(scan(host("a")))
        self.destination.mkdir()
        sentinel = self.destination / "keep"
        sentinel.write_text("unchanged", encoding="utf-8")
        with self.assertRaises(FileExistsError):
            split_nessus(self.source, self.destination, 10000)
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "unchanged")

    def test_cli_size_margin_default_directory_and_failure_exit(self) -> None:
        self.write(scan(host("a")))
        output = io.StringIO()
        with patch.object(sys, "argv", ["nessus-organiser", "split", str(self.source)]), \
                redirect_stdout(output):
            main()
        self.assertTrue((self.base / "scan_split").is_dir())
        self.assertIn("149,000,000 bytes", output.getvalue())
        for size in ("0", "-1", "nan", "inf", "abc", "0.000001", "0.0006"):
            with self.subTest(size=size), \
                    patch.object(sys, "argv", [
                        "nessus-organiser", "split", str(self.source),
                        "--size", size, "--output-dir", str(self.destination),
                    ]), redirect_stderr(io.StringIO()), redirect_stdout(io.StringIO()):
                with self.assertRaises(SystemExit) as caught:
                    main()
                self.assertEqual(caught.exception.code, 2)
                self.assertFalse(self.destination.exists())

    def test_cli_custom_size_and_output(self) -> None:
        self.write(scan(host("a")))
        with patch.object(sys, "argv", [
            "nessus-organiser", "split", str(self.source),
            "--size", "0.0012", "-o", str(self.destination),
        ]), redirect_stdout(io.StringIO()):
            main()
        paths = list(self.destination.glob("*.nessus"))
        self.assertGreater(len(paths), 1)
        self.assertTrue(all(path.stat().st_size <= 1188 for path in paths))

    def test_counting_pass_and_splitting_report_real_progress(self) -> None:
        self.write(scan(host("a") + host("b")).replace(
            "<Policy>", '<Policy><ReportHost name="not-a-host"/><!-- <ReportHost/> -->'
        ).replace(
            '<plugin_output>', '<plugin_output>&lt;ReportHost&gt;'
        ))
        events = []
        size = self.source.stat().st_size
        paths = split_nessus(
            self.source, self.destination, 1100,
            on_count_progress=lambda done, total, found: events.append(
                ("count", done, total, found)
            ),
            on_host_total=lambda total: events.append(("total", total)),
            on_host=lambda done: events.append(("split", done)),
        )
        self.assertEqual(events[0], ("count", 0, size, 0))
        self.assertEqual(events[-4:], [
            ("count", size, size, 2), ("total", 2), ("split", 1), ("split", 2)
        ])
        self.assertTrue(paths)
        self.assertTrue(all(path.stat().st_size <= 1100 for path in paths))

    def test_cli_progress_switches_from_bytes_to_host_total(self) -> None:
        self.write(scan(host("a") + host("b")))
        output = io.StringIO()
        console = Console(file=output, force_terminal=True, width=160)
        instances = []

        def make_progress(*args, **kwargs):
            progress = Progress(*args, **kwargs)
            instances.append(progress)
            return progress

        with patch.object(split_cli, "Console", return_value=console), \
                patch.object(split_cli, "Progress", side_effect=make_progress):
            split_cli.run(self.source, self.destination, 1100)

        text = output.getvalue()
        self.assertIn(f"Splitting {self.source}...\n\n", text)
        self.assertIn("Counting hosts:", text)
        self.assertIn("Splitting hosts", text)
        self.assertIn("2/2", text)
        self.assertIn("100%", text)
        task = instances[0].tasks[0]
        self.assertEqual((task.total, task.completed), (2, 2))
        self.assertFalse(task.fields["counting"])

    def test_counting_progress_uses_file_size_units(self) -> None:
        column = split_cli.SplitProgressColumn()
        progress = Progress(column, disable=True)
        task_id = progress.add_task("Counting", total=500_000_000, counting=True)
        progress.update(task_id, completed=250_000_000)
        self.assertEqual(column.render(progress.tasks[0]).plain, "250.0/500.0 MB")
        progress.reset(task_id, total=7_400_000_000, completed=2_900_000_000, counting=True)
        self.assertEqual(column.render(progress.tasks[0]).plain, "2.9/7.4 GB")
        progress.reset(task_id, total=3000, completed=1500, counting=False)
        self.assertEqual(column.render(progress.tasks[0]).plain, "1500/3000")

    def test_counting_failure_and_changed_count_do_not_publish(self) -> None:
        self.write(scan(host("a"))[:-10])
        with self.assertRaises(ET.ParseError):
            split_nessus(self.source, self.destination, 1100, on_host_total=lambda _: None)
        self.assertFalse(self.destination.exists())
        self.assertFalse(list(self.base.glob(".nessus-split-*")))

        self.write(scan(host("a")))
        with patch("nessus_organiser.parsing.split._count_hosts", return_value=2):
            with self.assertRaisesRegex(ValueError, "host count changed"):
                split_nessus(
                    self.source, self.destination, 1100, on_host_total=lambda _: None
                )
        self.assertFalse(self.destination.exists())
        self.assertFalse(list(self.base.glob(".nessus-split-*")))

    def test_counting_handles_utf16_xml(self) -> None:
        self.source.write_bytes(scan(host("a") + host("b")).encode("utf-16"))
        totals = []
        paths = split_nessus(
            self.source, self.destination, 1100, on_host_total=totals.append
        )
        self.assertEqual(totals, [2])
        self.assertEqual(
            sum(len(ET.parse(path).findall(".//ReportItem")) for path in paths), 6
        )

    def test_existing_destination_rejected_before_counting(self) -> None:
        self.write(scan(host("a")))
        self.destination.mkdir()
        with patch("nessus_organiser.parsing.split._count_hosts") as count:
            with self.assertRaises(FileExistsError):
                split_nessus(
                    self.source, self.destination, 1100, on_host_total=lambda _: None
                )
        count.assert_not_called()


if __name__ == "__main__":
    unittest.main()
