import os
import io
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch
from xml.sax.saxutils import escape
import xml.etree.ElementTree as ET

from nessus_organiser.cli import all_reports
from nessus_organiser.common.progress import load_scan
from nessus_organiser.parsing.nessus import load_nessus, parse_report_host
from rich.console import Console
from rich.progress import Progress


ROOT = Path(__file__).resolve().parents[1]


def tab_content(html: str, label: str) -> str:
    button = re.search(
        r'<button type="button" role="tab" id="[^"]+" aria-controls="([^"]+)" '
        r'aria-selected="false">' + re.escape(label) + r"</button>",
        html,
    )
    if button is None:
        raise AssertionError(f"Missing report tab: {label}")
    panel = html.split(
        f'<section class="report-content" role="tabpanel" id="{button.group(1)}"', 1
    )[1]
    return panel.split('<section class="report-content" role="tabpanel"', 1)[0].split("<footer>", 1)[0]


def scan_xml(
    include_icmp: bool = True, include_dns: bool = True, include_ntp: bool = False
) -> str:
    items = [
        '<ReportItem pluginID="104743" pluginName="TLS" severity="2" port="443" protocol="tcp"/>',
        '<ReportItem pluginID="71049" pluginName="SSH" severity="2" port="22" protocol="tcp"/>',
        '<ReportItem pluginID="156103" pluginName="Legacy" severity="3" port="0" protocol="tcp"/>',
        '<ReportItem pluginID="1234" pluginName="Patch" severity="3" port="0" protocol="tcp">'
        '<solution>Apply security update</solution><cvss3_base_score>9.0</cvss3_base_score></ReportItem>',
    ]
    if include_icmp:
        items.append(
            '<ReportItem pluginID="10114" pluginName="ICMP timestamp" '
            'severity="2" port="0" protocol="icmp"/>'
        )
    if include_dns:
        items.append(
            '<ReportItem pluginID="35371" pluginName="DNS hostname disclosure" '
            'severity="0" port="53" protocol="udp"/>'
        )
    if include_ntp:
        items.append(
            '<ReportItem pluginID="10884" pluginName="NTP Server Detection" '
            'severity="0" port="123" protocol="udp"/>'
        )
    host = escape("host-a")
    return (
        f'<NessusClientData_v2><Report><ReportHost name="{host}">'
        + "".join(items) + "</ReportHost></Report></NessusClientData_v2>"
    )


class CliReportTests(unittest.TestCase):
    def test_interactive_all_clears_progress_before_summaries_and_finishes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            scan = base / "scan.nessus"
            scan.write_text(
                scan_xml().replace(
                    '<ReportItem pluginID="71049" pluginName="SSH" severity="2" port="22" protocol="tcp"/>',
                    "",
                ),
                encoding="utf-8",
            )
            output = io.StringIO()
            console = Console(
                file=output, force_terminal=True, force_interactive=True,
                legacy_windows=False, width=80,
            )
            with redirect_stdout(output), redirect_stderr(output), \
                 patch("nessus_organiser.common.progress.Console", return_value=console), \
                 patch.object(
                     all_reports, "report_path",
                     side_effect=lambda name, timestamp: base / f"{name}.html",
                 ):
                all_reports.run(scan, "internal")

            rendered = output.getvalue()
            self.assertIn("Analysis Summary", rendered)
            self.assertNotIn("No findings for Insecure SSH", rendered)
            self.assertRegex(
                rendered, r"\r\x1b\[2K\n[^\r\n]*\r\x1b\[2KReports complete"
            )
            plain = re.sub(r"\x1b\[[0-9;?]*[a-zA-Z]", "", rendered)
            self.assertRegex(
                plain, r"✓ Done[^\r\n]*\n[ \t]*\n\r?Analysing TLS findings"
            )
            self.assertIn("Analysing Exposed Services, Web and Windows findings...", plain)
            self.assertNotIn("Analysing common findings...", plain)
            self.assertRegex(plain, r"Reports complete[^\r\n]*100% 5/5")
            self.assertEqual(plain.count("HTML Output"), 1)
            self.assertLess(plain.rindex("Reports complete"), plain.index("Assessment Complete"))

    def test_interactive_scan_progress_identifies_files_and_resets_each_row(self) -> None:
        output = io.StringIO()
        console = Console(file=output, force_terminal=True, width=180)
        progress_instances = []

        def make_progress(*args, **kwargs):
            progress = Progress(*args, **kwargs)
            progress_instances.append(progress)
            return progress

        def fake_load(path, on_progress, exclude_ips, on_host):
            progress = progress_instances[-1]
            row = progress.tasks[-1]
            self.assertIn(str(path), row.description)
            self.assertEqual(row.fields["status"], "Parsing")
            self.assertEqual(row.completed, 0)
            self.assertIsNone(row.total)
            if len(progress_instances) > 1:
                self.assertIn("Done", progress_instances[-2].tasks[0].fields["status"])
            on_progress(0, 2000)
            on_host(1)
            on_progress(1000, 2000)
            progress.refresh()
            on_host(2)
            on_progress(2000, 2000)
            return []

        with patch("nessus_organiser.common.progress.Console", return_value=console), \
             patch("nessus_organiser.common.progress.Progress", side_effect=make_progress), \
             patch("nessus_organiser.common.progress.load_nessus", side_effect=fake_load):
            self.assertEqual(load_scan([Path("first.nessus"), Path("second.nessus")]), [])
        rendered = re.sub(r"\x1b\[[0-9;?]*[a-zA-Z]", "", output.getvalue())
        for label in ("(1/2) first.nessus", "(2/2) second.nessus", "ETA", "50%", "2 hosts"):
            self.assertIn(label, rendered)
        for label in ("(1/2) first.nessus", "(2/2) second.nessus"):
            self.assertRegex(rendered, rf"(?:^|\n)\s*\n{re.escape(label)}")
        self.assertEqual(len(progress_instances), 2)
        self.assertTrue(all(
            "Done" in progress.tasks[0].fields["status"] for progress in progress_instances
        ))

    def test_parser_reports_bytes_and_completed_hosts(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            scan = Path(directory) / "scan.nessus"
            scan.write_text(
                '<NessusClientData_v2><Report><ReportHost name="one"/>'
                '<ReportHost name="two"/></Report></NessusClientData_v2>',
                encoding="utf-8",
            )
            updates = []
            hosts = []
            self.assertEqual(load_nessus(
                scan, on_progress=lambda done, total: updates.append((done, total)),
                on_host=hosts.append,
            ), [])
            size = scan.stat().st_size
            self.assertEqual(updates, [(0, size), (size, size)])
            self.assertEqual(hosts, [1, 2])

    def test_streaming_parser_matches_full_tree_and_starts_before_eof(self) -> None:
        root = ET.fromstring(scan_xml(include_ntp=True))
        template = root.find("./Report/ReportHost")
        # Include rich fields, multibyte text and metadata after the findings.
        item = template.find("ReportItem")
        for tag, text in (
            ("plugin_output", "Evidence & caf\u00e9 " * 200),
            ("description", "A description"), ("synopsis", "A synopsis"),
            ("solution", "A solution"), ("cve", "CVE-2026-1234"),
            ("cvss_base_score", "5.0"), ("cvss3_base_score", "invalid"),
            ("mskb", "123"), ("msft", "MS00-001"),
            ("patch_publication_date", "2026/01/01"),
            ("unsupported_by_vendor", "true"),
        ):
            ET.SubElement(item, tag).text = text
        properties = ET.SubElement(template, "HostProperties")
        ET.SubElement(properties, "tag", name="host-ip").text = "192.0.2.10"
        report = root.find("Report")
        for index in range(50):
            duplicate = ET.fromstring(ET.tostring(template))
            duplicate.set("name", f"host-{index}")
            duplicate.find("./HostProperties/tag").text = "192.0.2.20"
            report.append(duplicate)
        excluded = ["192.0.2.10"]
        expected = [
            finding for host in report.findall("ReportHost")[1:]
            for finding in parse_report_host(host, host.get("name", ""))
        ]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "stream.nessus"
            path.write_bytes(ET.tostring(root, encoding="utf-16"))
            updates = []
            when_parsed = []

            def parse_host(report_host, host):
                when_parsed.append(updates[-1][0])
                return parse_report_host(report_host, host)

            with patch(
                "nessus_organiser.parsing.nessus.parse_report_host", side_effect=parse_host
            ):
                actual = load_nessus(
                    path, exclude_ips=excluded,
                    on_progress=lambda done, total: updates.append((done, total)),
                )
            size = path.stat().st_size
        self.assertEqual(actual, expected)
        self.assertLess(when_parsed[0], size - 64 * 1024)
        self.assertEqual(updates[0], (0, size))
        self.assertEqual(updates[-1], (size, size))
        self.assertGreater(len(updates), 2)
        self.assertEqual(
            [done for done, _ in updates], sorted(done for done, _ in updates)
        )

    def test_malformed_scan_is_failed_not_done_after_previous_file_succeeds(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            first = Path(directory) / "first.nessus"
            second = Path(directory) / "second.nessus"
            first.write_text(scan_xml(), encoding="utf-8")
            second.write_text(scan_xml()[:-10], encoding="utf-8")
            output = io.StringIO()
            console = Console(file=output, force_terminal=True, width=180)
            progress_instances = []

            def make_progress(*args, **kwargs):
                progress = Progress(*args, **kwargs)
                progress_instances.append(progress)
                return progress

            with patch("nessus_organiser.common.progress.Console", return_value=console), \
                    patch("nessus_organiser.common.progress.Progress", side_effect=make_progress):
                with self.assertRaises(ET.ParseError):
                    load_scan([first, second])
            self.assertIn("Done", progress_instances[0].tasks[0].fields["status"])
            self.assertIn("Failed", progress_instances[1].tasks[0].fields["status"])
            self.assertNotIn("Done", progress_instances[1].tasks[0].fields["status"])

    def test_parser_excludes_hosts_by_report_host_name_or_host_ip(self) -> None:
        xml = (
            '<NessusClientData_v2><Report>'
            '<ReportHost name="scanner-vm">'
            '<HostProperties><tag name="host-ip">192.0.2.10</tag></HostProperties>'
            '<ReportItem pluginID="1" pluginName="Excluded by property" '
            'severity="1" port="0" protocol="tcp"/>'
            '</ReportHost>'
            '<ReportHost name="192.0.2.20">'
            '<ReportItem pluginID="2" pluginName="Excluded by name" '
            'severity="1" port="0" protocol="tcp"/>'
            '</ReportHost>'
            '<ReportHost name="192.0.2.30">'
            '<ReportItem pluginID="3" pluginName="Included" '
            'severity="1" port="0" protocol="tcp"/>'
            '</ReportHost>'
            '</Report></NessusClientData_v2>'
        )
        with tempfile.TemporaryDirectory() as directory:
            scan = Path(directory) / "scan.nessus"
            scan.write_text(xml, encoding="utf-8")

            findings = load_nessus(
                scan,
                exclude_ips={"192.0.2.10", "192.0.2.20"},
            )

        self.assertEqual(
            [(finding.plugin_id, finding.host) for finding in findings],
            [("3", "192.0.2.30")],
        )

    def test_all_loads_scan_once_and_shares_findings(self) -> None:
        findings = []
        with patch.object(all_reports, "load_scan", return_value=findings) as load, \
             patch.object(all_reports.tls, "analyse", return_value=None) as tls, \
             patch.object(all_reports.patching, "analyse", return_value=None) as patching, \
             patch.object(all_reports.ssh, "analyse", return_value=None) as ssh, \
             patch.object(all_reports.common, "analyse", return_value=None) as common, \
             patch.object(all_reports.closure, "analyse", return_value=None) as closure:
            all_reports.run(Path("scan.nessus"), "internal")
        load.assert_called_once_with(Path("scan.nessus"), exclude_ips=None)
        for command in (tls, patching, ssh, common, closure):
            self.assertIs(command.call_args.args[0], findings)

    def test_multiple_scans_deduplicate_services_and_keep_distinct_ports(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            first = base / "first.nessus"
            second = base / "second.nessus"
            first.write_text(scan_xml(), encoding="utf-8")
            second.write_text(
                scan_xml().replace(
                    '<ReportItem pluginID="104743" pluginName="TLS" severity="2" port="443" protocol="tcp"/>',
                    '<ReportItem pluginID="104743" pluginName="TLS duplicate" severity="2" port="443" protocol="tcp"/>'
                    '<ReportItem pluginID="104743" pluginName="TLS other port" severity="2" port="8443" protocol="tcp"/>'
                    '<ReportItem pluginID="104743" pluginName="TLS UDP" severity="2" port="443" protocol="udp"/>',
                ),
                encoding="utf-8",
            )
            findings = load_scan([first, second])
            tls = [finding for finding in findings if finding.plugin_id == "104743"]
            self.assertEqual(len(findings), 8)
            self.assertEqual(
                [(finding.plugin_name, finding.port, finding.protocol) for finding in tls],
                [("TLS", 443, "tcp"), ("TLS other port", 8443, "tcp"), ("TLS UDP", 443, "udp")],
            )

    def test_multiple_scans_apply_host_exclusions_to_each_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            first = base / "first.nessus"
            second = base / "second.nessus"
            first.write_text(scan_xml().replace("host-a", "192.0.2.10"), encoding="utf-8")
            second.write_text(scan_xml().replace("host-a", "192.0.2.20"), encoding="utf-8")

            findings = load_scan([first, second], exclude_ips=["192.0.2.10"])

            self.assertEqual(len(findings), 6)
            self.assertEqual({finding.host for finding in findings}, {"192.0.2.20"})

    def test_all_commands_combine_multiple_scans_into_one_report(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            (base / "first.nessus").write_text(scan_xml(), encoding="utf-8")
            (base / "second.nessus").write_text(
                scan_xml().replace("host-a", "host-b"), encoding="utf-8"
            )
            for command, name in (
                ("all", "nessus-review"),
                ("tls", "tls-review"),
                ("ssh", "ssh-review"),
                ("patching", "patch-management-review"),
                ("closure", "closure-review"),
            ):
                with self.subTest(command=command):
                    result = self.run_cli(
                        directory, command, "-S", "internal", "first.nessus", "second.nessus"
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertTrue(self.only_report(base, name).is_file())
                    if command == "all":
                        self.assertIn("Parsed Plugins: 12", result.stdout)
                        self.assertIn("Affected Hosts: 2", result.stdout)
                    elif command == "closure":
                        self.assertRegex(result.stdout, r"Affected Hosts\s+2")
                    else:
                        self.assertRegex(result.stdout, r"Parsed Plugins\s+12")

    def test_missing_additional_scan_does_not_create_report(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            (base / "first.nessus").write_text(scan_xml(), encoding="utf-8")
            result = self.run_cli(
                directory, "all", "-S", "internal", "first.nessus", "missing.nessus"
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("missing.nessus", result.stderr)
            self.assertFalse((base / "nessus-organiser").exists())

    def reports(self, base: Path, name: str) -> list[Path]:
        return sorted((base / "nessus-organiser").glob(f"{name}-*.html"))

    def only_report(self, base: Path, name: str) -> Path:
        paths = self.reports(base, name)
        self.assertEqual(len(paths), 1, paths)
        return paths[0]

    def run_cli(self, directory: str, *args: str) -> subprocess.CompletedProcess:
        environment = os.environ.copy()
        environment["PYTHONPATH"] = str(ROOT)
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        return subprocess.run(
            [sys.executable, "-m", "nessus_organiser.cli.main", *args],
            cwd=directory, env=environment, text=True, capture_output=True,
        )

    def test_internal_all_generates_reports_and_scoped_closure(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            (base / "scan.nessus").write_text(scan_xml(), encoding="utf-8")
            result = self.run_cli(directory, "all", "-S", "internal", "--ithc", "scan.nessus")
            self.assertEqual(result.returncode, 0, result.stderr)
            output = self.only_report(base, "nessus-review")
            self.assertEqual(list((base / "nessus-organiser").glob("*.html")), [output])
            combined = output.read_text(encoding="utf-8")
            for label in ("TLS/SSL", "Patch Management", "SSH", "Closure"):
                self.assertIn(f">{label}</button>", combined)
            ids = re.findall(r'(?<![\w-])id="([^"]+)"', combined)
            self.assertEqual(len(ids), len(set(ids)))
            self.assertIn('role="tablist" aria-label="Reports" hidden', combined)
            for index in range(4):
                self.assertIn(
                    f'role="tabpanel" id="report-{index}-panel" '
                    f'aria-labelledby="report-{index}-tab">', combined
                )
            self.assertNotIn("Search findings", combined)
            self.assertNotIn('type="search"', combined)
            self.assertIn(output.name, result.stdout)
            panels = re.split(r'(?=<section class="report-content" role="tabpanel")', combined)
            self.assertEqual(len(panels), 5)
            tls, patching, ssh, report = panels[1:]
            self.assertIn("<h2>TLS Configuration and Certificate Weaknesses</h2>", tls)
            self.assertIn("<h2>Secure Shell (SSH) Weaknesses</h2>", ssh)
            self.assertIn('<section class="panel"><h2>Severity</h2>', ssh)
            tls_remediation = tls.split('<section class="panel"><h2>Remediation</h2>', 1)[1].split("</section>", 1)[0]
            self.assertIn("Strengthen TLS configurations across affected services", tls_remediation)
            self.assertIn("<h3>References</h3>", tls_remediation)
            self.assertIn('href="https://learn.microsoft.com/en-us/dotnet/core/extensions/sslstream-best-practices"', tls_remediation)
            self.assertNotIn('<section class="panel"><h2>References</h2>', tls)
            for expected in ("10114", "35371", "hostname.bind",
                             "Assessment scope: internal.",
                             "www.tenable.com/plugins/nessus/10114",
                             "www.tenable.com/plugins/nessus/35371"):
                self.assertIn(expected, report)
            self.assertNotIn("host-a", report)
            self.assertIn("The following findings are closed in the internal assessment context.", report)
            cards = re.findall(r'<article class="finding">(.*?)</article>', report, re.S)
            self.assertEqual(len(cards), 2)
            for plugin_id in ("10114", "35371"):
                card = next(card for card in cards if f"Nessus {plugin_id}</span>" in card)
                self.assertIn("<summary>Closure Justification</summary>", card)
                self.assertIn(f'href="https://www.tenable.com/plugins/nessus/{plugin_id}"', card)
                self.assertIn("<h4>References</h4>", card)
                self.assertNotIn("<summary>Remediation</summary>", card)
                if plugin_id == "10114":
                    self.assertNotIn("finding is therefore closed.", " ".join(card.split()))
                else:
                    self.assertIn("finding is therefore closed.", " ".join(card.split()))
                self.assertNotIn("Closure may be appropriate", " ".join(card.split()))
            self.assertNotIn('<section class="panel"><h2>References</h2>', report)
            self.assertNotIn("# Remediation", report)
            self.assertIn("ITHC", patching)
            self.assertIn("csrc.nist.gov/pubs/sp/800/40/r4/final", patching)
            remediation = patching.split('<section class="panel"><h2>Remediation</h2>', 1)[1].split("</section>", 1)[0]
            self.assertIn("Address the identified issues through a risk-based patch", remediation)
            self.assertIn("<h3>References</h3>", remediation)
            self.assertIn('href="https://csrc.nist.gov/pubs/sp/800/40/r4/final"', remediation)
            self.assertNotIn('<section class="panel"><h2>References</h2>', patching)

    def test_external_and_unmatched_scans_do_not_create_or_modify_closure(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            scan = base / "scan.nessus"
            scan.write_text(scan_xml(), encoding="utf-8")
            output_dir = base / "nessus-organiser"
            output_dir.mkdir()
            old_report = output_dir / "closure-review-20261123-123456-000000.html"
            old_report.write_text("existing", encoding="utf-8")
            result = self.run_cli(directory, "closure", "-S", "external", "scan.nessus")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn("Closure Review Summary", result.stdout)
            self.assertEqual(old_report.read_text(encoding="utf-8"), "existing")
            self.assertEqual(self.reports(base, "closure-review"), [old_report])
            scan.write_text(scan_xml(include_icmp=False, include_dns=False), encoding="utf-8")
            result = self.run_cli(directory, "closure", "-S", "internal", "scan.nessus")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(old_report.read_text(encoding="utf-8"), "existing")
            self.assertEqual(self.reports(base, "closure-review"), [old_report])
            self.assertEqual(result.stdout, "")
            self.assertEqual(result.stderr, "")

    def test_dns_only_is_reported_for_internal_scope(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            (base / "scan.nessus").write_text(
                scan_xml(include_icmp=False), encoding="utf-8"
            )
            result = self.run_cli(directory, "closure", "-S", "internal", "scan.nessus")
            self.assertEqual(result.returncode, 0, result.stderr)
            report = self.only_report(base, "closure-review").read_text(encoding="utf-8")
            self.assertIn("35371", report)
            self.assertIn("hostname.bind", report)
            self.assertNotIn("10114", report)
            self.assertIn("Assessment scope: internal.", report)

    def test_external_all_does_not_generate_closure_report(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            (base / "scan.nessus").write_text(scan_xml(), encoding="utf-8")
            result = self.run_cli(directory, "all", "-S", "external", "scan.nessus")
            self.assertEqual(result.returncode, 0, result.stderr)
            report = self.only_report(base, "nessus-review").read_text(encoding="utf-8")
            self.assertIn(">TLS/SSL</button>", report)
            self.assertNotIn(">Closure</button>", report)
            self.assertEqual(self.reports(base, "closure-review"), [])
            self.assertIn("No closure rules are defined for external scope", result.stderr)

    def test_internal_ntp_and_optional_platform_id(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            (base / "scan.nessus").write_text(
                scan_xml(include_icmp=False, include_ntp=True), encoding="utf-8"
            )
            for command in ("closure", "all"):
                with self.subTest(command=command):
                    report_name = "closure-review" if command == "closure" else "nessus-review"
                    previous = set(self.reports(base, report_name))
                    result = self.run_cli(directory, command, "-S", "internal", "scan.nessus")
                    self.assertEqual(result.returncode, 0, result.stderr)
                    created = set(self.reports(base, report_name)) - previous
                    self.assertEqual(len(created), 1)
                    report = created.pop().read_text(encoding="utf-8")
                    self.assertIn('<span class="badge">Nessus 10884</span>', report)
                    self.assertNotIn("SC-2101", report)
                    self.assertIn("limited additional attack value", report)
                    self.assertIn("www.tenable.com/plugins/nessus/10884", report)
                    self.assertNotIn("The finding is therefore closed.", " ".join(report.split()))
                    self.assertNotIn("Closure may be appropriate", " ".join(report.split()))
                    self.assertNotIn("host-a", report)

                    previous = set(self.reports(base, report_name))
                    result = self.run_cli(
                        directory, command, "-S", "internal", "--csacyber", "scan.nessus"
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)
                    created = set(self.reports(base, report_name)) - previous
                    self.assertEqual(len(created), 1)
                    report = created.pop().read_text(encoding="utf-8")
                    self.assertIn(
                        '<span class="badge">Nessus 10884</span>'
                        '<span class="badge">SureCloud SC-2101</span>', report
                    )
                    self.assertIn('<span class="badge">Nessus 35371</span>', report)
                    self.assertEqual(report.count("SC-2101"), 1)

                    help_result = self.run_cli(directory, command, "--help")
                    self.assertEqual(help_result.returncode, 0)
                    self.assertNotIn("--csacyber", help_result.stdout)

            (base / "scan.nessus").write_text(
                scan_xml(include_icmp=True, include_ntp=True, include_dns=False),
                encoding="utf-8",
            )
            previous = set(self.reports(base, "closure-review"))
            result = self.run_cli(directory, "closure", "-S", "internal", "scan.nessus")
            self.assertEqual(result.returncode, 0, result.stderr)
            created = set(self.reports(base, "closure-review")) - previous
            self.assertEqual(len(created), 1)
            report = created.pop().read_text(encoding="utf-8")
            for plugin_id in ("10114", "10884"):
                card = next(
                    card for card in re.findall(
                        r'<article class="finding">(.*?)</article>', report, re.S
                    )
                    if f"Nessus {plugin_id}</span>" in card
                )
                self.assertNotIn("The finding is therefore closed.", " ".join(card.split()))

            previous = set(self.reports(base, "closure-review"))
            result = self.run_cli(
                directory, "closure", "-S", "external", "--csacyber", "scan.nessus"
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(set(self.reports(base, "closure-review")), previous)

    def test_scope_is_required_and_output_option_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            (base / "scan.nessus").write_text(scan_xml(), encoding="utf-8")
            for command in ("all", "tls", "ssh", "patching", "closure"):
                with self.subTest(command=command):
                    result = self.run_cli(directory, command, "scan.nessus")
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("required", result.stderr)
                    self.assertIn("--scope", result.stderr)
            for command in ("tls", "ssh", "patching", "closure"):
                with self.subTest(command=command):
                    result = self.run_cli(
                        directory, command, "-S", "internal", "-o", "custom.md", "scan.nessus"
                    )
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("unrecognized arguments", result.stderr)
            self.assertFalse((base / "custom.md").exists())
            result = self.run_cli(
                directory, "all", "-S", "internal", "--format", "markdown", "scan.nessus"
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse((base / "tls-review.md").exists())
            missing = self.run_cli(directory, "tls", "-S", "internal", "missing.nessus")
            self.assertNotEqual(missing.returncode, 0)
            self.assertIn("Nessus input file not found", missing.stderr)
            self.assertNotIn("Traceback", missing.stderr)

    def test_scan_commands_accept_repeatable_exclude_ip_option(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            for command in ("all", "tls", "patching", "ssh", "closure"):
                with self.subTest(command=command):
                    result = self.run_cli(directory, command, "--help")
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn("--exclude IP", result.stdout)
                    self.assertIn(
                        "repeat for additional hosts",
                        " ".join(result.stdout.split()),
                    )

            invalid_ip = self.run_cli(
                directory, "all", "-S", "internal", "--exclude", "not-an-ip", "scan.nessus"
            )
            self.assertNotEqual(invalid_ip.returncode, 0)
            self.assertIn("invalid IP address", invalid_ip.stderr)

    def test_all_excludes_report_host_by_ip(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            scan = base / "scan.nessus"
            scan.write_text(
                scan_xml().replace(
                    '<ReportHost name="host-a">',
                    '<ReportHost name="host-a"><HostProperties>'
                    '<tag name="host-ip">192.0.2.10</tag></HostProperties>',
                ),
                encoding="utf-8",
            )

            result = self.run_cli(
                directory,
                "all", "-S", "internal",
                "--exclude", "192.0.2.10",
                "--exclude", "192.0.2.10",
                "scan.nessus",
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(
                list((base / "nessus-organiser").glob("*.html")),
                [],
            )

    def test_all_skips_ssh_when_only_tls_and_patching_match(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            (base / "scan.nessus").write_text(
                '<NessusClientData_v2><Report><ReportHost name="host-a">'
                '<ReportItem pluginID="104743" pluginName="TLS" severity="2" port="443" protocol="tcp"/>'
                '<ReportItem pluginID="1234" pluginName="Patch" severity="3" port="0" protocol="tcp">'
                '<solution>Apply security update</solution></ReportItem>'
                '</ReportHost></Report></NessusClientData_v2>',
                encoding="utf-8",
            )
            output_dir = base / "nessus-organiser"
            output_dir.mkdir()
            old_report = output_dir / "ssh-review-20261123-123456-000000.html"
            old_report.write_text("existing", encoding="utf-8")
            result = self.run_cli(directory, "all", "-S", "internal", "scan.nessus")
            self.assertEqual(result.returncode, 0, result.stderr)
            report = self.only_report(base, "nessus-review").read_text(encoding="utf-8")
            self.assertIn(">TLS/SSL</button>", report)
            self.assertIn(">Patch Management</button>", report)
            self.assertNotIn(">SSH</button>", report)
            self.assertNotIn(">Closure</button>", report)
            self.assertEqual(old_report.read_text(encoding="utf-8"), "existing")
            self.assertEqual(self.reports(base, "ssh-review"), [old_report])
            self.assertNotIn("SSH Analysis Summary", result.stdout)
            self.assertNotIn("no report was generated", " ".join(result.stderr.split()))
            self.assertNotIn("No findings for", result.stdout)
            self.assertEqual(self.reports(base, "closure-review"), [])

    def test_unmatched_individual_reports_are_not_written(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            (base / "scan.nessus").write_text(
                '<NessusClientData_v2><Report><ReportHost name="host-a">'
                '<ReportItem pluginID="999" pluginName="Unrelated" severity="0" port="0"/>'
                '</ReportHost></Report></NessusClientData_v2>',
                encoding="utf-8",
            )
            for command in ("tls", "ssh", "patching", "all"):
                with self.subTest(command=command):
                    result = self.run_cli(
                        directory, command, "-S", "internal", "scan.nessus"
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertFalse((base / "nessus-organiser").exists())
                    self.assertNotIn("Analysis Summary", result.stdout)
                    self.assertEqual(result.stdout, "")
                    self.assertEqual(result.stderr, "")

    def test_all_with_only_closure_findings_has_one_tab(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            (base / "scan.nessus").write_text(
                '<NessusClientData_v2><Report><ReportHost name="host-a">'
                '<ReportItem pluginID="10884" pluginName="NTP" severity="0" '
                'port="123" protocol="udp"/>'
                '</ReportHost></Report></NessusClientData_v2>',
                encoding="utf-8",
            )
            result = self.run_cli(directory, "all", "-S", "internal", "scan.nessus")
            self.assertEqual(result.returncode, 0, result.stderr)
            report = self.only_report(base, "nessus-review").read_text(encoding="utf-8")
            self.assertEqual(len(re.findall(r'<button type="button" role="tab"', report)), 1)
            self.assertIn(">Closure</button>", report)
            self.assertIn("Analysis Summary", result.stdout)
            self.assertIn("Parsed Plugins: 1", result.stdout)
            self.assertIn("Matched Plugins: 1", result.stdout)

    def test_common_findings_appear_in_separate_tabs_with_scope_severity(self) -> None:
        items = "".join(
            f'<ReportItem pluginID="{plugin_id}" pluginName="Test" severity="{severity}" '
            'port="443" protocol="tcp">'
            '<solution>Review the configuration.</solution></ReportItem>'
            for plugin_id, severity in (
                ("132101", "2"), ("302873", "2"), ("63155", "3"), ("35453", "3")
            )
        )
        items += '<ReportItem pluginID="84502" pluginName="HSTS" severity="1" port="443" protocol="tcp"/>'
        items += '<ReportItem pluginID="10281" pluginName="Telnet" severity="0" port="23" protocol="tcp"/>'
        items += '<ReportItem pluginID="11819" pluginName="TFTP" severity="0" port="69" protocol="udp"/>'
        items += '<ReportItem pluginID="41028" pluginName="SNMP" severity="2" port="161" protocol="udp"/>'
        items += (
            '<ReportItem pluginID="65792" pluginName="Unencrypted VNC" severity="3" '
            'port="5900" protocol="tcp"><plugin_output>'
            'The remote VNC server supports the following security type\n'
            'which does not perform full data communication encryption :\n\n'
            '2 (VNC authentication)</plugin_output></ReportItem>'
        )
        items += '<ReportItem pluginID="76474" pluginName="SNMP reflection" severity="2" port="161" protocol="udp"/>'
        items += '<ReportItem pluginID="10969" pluginName="SNMP Cisco" severity="1" port="161" protocol="udp"/>'
        xml = (
            '<NessusClientData_v2><Report><ReportHost name="example.test">'
            + items + '</ReportHost></Report></NessusClientData_v2>'
        )
        for scope, hsts_severity in (("internal", "Informational"), ("external", "Low")):
            with self.subTest(scope=scope), tempfile.TemporaryDirectory() as directory:
                base = Path(directory)
                (base / "scan.nessus").write_text(xml, encoding="utf-8")
                result = self.run_cli(directory, "all", "-S", scope, "scan.nessus")
                self.assertEqual(result.returncode, 0, result.stderr)
                html = self.only_report(base, "nessus-review").read_text(encoding="utf-8")
                self.assertNotIn(">Common Findings</button>", html)
                self.assertNotIn(">Patch Management</button>", html)
                self.assertLess(html.index(">Exposed Services</button>"), html.index(">Web</button>"))
                self.assertLess(html.index(">Web</button>"), html.index(">Windows</button>"))
                groups = {
                    "Exposed Services": {
                        "Exposed Telnet Service", "TFTP Service Detected",
                        "SNMP Information Exposure and Configuration Weaknesses",
                        "VNC Services Supporting Unencrypted Sessions",
                    },
                    "Web": {"HTTP Strict Transport Security Not Configured"},
                    "Windows": {
                        "Incomplete Speculative Execution Mitigations",
                        "Unquoted Windows Service Paths", "Windows Update Reboot Required",
                    },
                }
                cards = []
                finding_cards = []
                for label, titles in groups.items():
                    panel = tab_content(html, label)
                    findings = panel.split('<section class="panel"><h2>Findings</h2>', 1)[1].split("</section>", 1)[0]
                    group_cards = re.findall(r'<article class="finding".*?</article>', findings, re.S)
                    self.assertEqual(
                        {title for title in titles if any(f"<h3>{title}</h3>" in card for card in group_cards)},
                        titles,
                    )
                    self.assertEqual(len(group_cards), len(titles))
                    for card in group_cards:
                        self.assertIn("<summary>Commentary</summary>", card)
                        self.assertIn("<summary>Remediation</summary>", card)
                        self.assertIn('aria-label="Copy commentary for ', card)
                        self.assertIn('aria-label="Copy remediation for ', card)
                        self.assertIn("<h3>References</h3>", card)
                    severity = panel.split('<section class="panel"><h2>Severity</h2>', 1)[1].split("</section>", 1)[0]
                    severity_cards = re.findall(r'<article class="finding".*?</article>', severity, re.S)
                    self.assertEqual(len(severity_cards), len(titles))
                    self.assertEqual(
                        {title for title in titles if any(f"<h3>{title}</h3>" in card for card in severity_cards)},
                        titles,
                    )
                    finding_cards.extend(group_cards)
                    cards.extend(severity_cards)
                spec = next(card for card in cards if "Incomplete Speculative Execution Mitigations" in card)
                self.assertIn("132101 302873", spec)
                self.assertIn("<strong>Severity:</strong> Informational", spec)
                hsts = next(card for card in cards if "HTTP Strict Transport Security Not Configured" in card)
                self.assertIn(f"<strong>Severity:</strong> {hsts_severity}", hsts)
                self.assertEqual(
                    "primarily relevant to externally exposed services" in hsts,
                    scope == "internal",
                )
                for title in ("Unquoted Windows Service Paths", "Windows Update Reboot Required"):
                    card = next(card for card in cards if title in card)
                    self.assertIn("<strong>Severity:</strong> High", card)
                telnet = next(card for card in cards if "Exposed Telnet Service" in card)
                self.assertIn("10281", telnet)
                self.assertIn("<strong>Severity:</strong> Low", telnet)
                tftp = next(card for card in cards if "TFTP Service Detected" in card)
                self.assertIn("11819", tftp)
                self.assertIn("<strong>Severity:</strong> Low", tftp)
                snmp = next(card for card in cards if "SNMP Information Exposure and Configuration Weaknesses" in card)
                self.assertIn("41028", snmp)
                self.assertNotIn("76474", snmp)
                self.assertIn("<strong>Severity:</strong> Low", snmp)
                vnc = next(card for card in cards if "VNC Services Supporting Unencrypted Sessions" in card)
                self.assertIn("65792", vnc)
                self.assertIn("<strong>Severity:</strong> Informational", vnc)
                vnc_finding = next(card for card in finding_cards if "VNC Services Supporting Unencrypted Sessions" in card)
                self.assertIn("VNC Authentication (Security Type 2)", vnc_finding)
                self.assertNotIn("Tight (Security Type 16)", vnc_finding)
                self.assertIn("$ nmap -Pn -p5900 -sC -sV &lt;target&gt;", vnc_finding)
                self.assertEqual(">Closure</button>" in html, scope == "internal")
                if scope == "internal":
                    for plugin_id, expected in (
                        ("76474", "reflection/amplification source in DDoS attacks"),
                        ("10969", "No sensitive information, credentials, configuration data"),
                    ):
                        card = next(
                            card for card in re.findall(r'<article class="finding">.*?</article>', html, re.S)
                            if f"Nessus {plugin_id}</span>" in card
                        )
                        self.assertIn(expected, " ".join(card.split()))
                        self.assertIn(f"https://www.tenable.com/plugins/nessus/{plugin_id}", card)
                self.assertNotIn("example.test", html)

    def test_common_tabs_without_findings_are_omitted(self) -> None:
        xml = (
            '<NessusClientData_v2><Report><ReportHost name="example.test">'
            '<ReportItem pluginID="84502" pluginName="HSTS" severity="1" port="443" protocol="tcp"/>'
            '</ReportHost></Report></NessusClientData_v2>'
        )
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            (base / "scan.nessus").write_text(xml, encoding="utf-8")
            result = self.run_cli(directory, "all", "-S", "external", "scan.nessus")
            self.assertEqual(result.returncode, 0, result.stderr)
            html = self.only_report(base, "nessus-review").read_text(encoding="utf-8")
            self.assertIn("HTTP Strict Transport Security Not Configured", tab_content(html, "Web"))
            self.assertNotIn(">Exposed Services</button>", html)
            self.assertNotIn(">Windows</button>", html)
            self.assertNotIn(">Common Findings</button>", html)

    def test_global_plugin_list_includes_common_findings(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            result = self.run_cli(directory, "--list-plugin-ids")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Common Findings Plugin IDs", result.stdout)
        for plugin_id in (
            "132101", "302873", "63155", "35453", "84502", "10281", "11819", "65792",
            "10546", "10547", "10548", "10550", "34022", "41028", "76474", "10969",
        ):
            self.assertIn(plugin_id, result.stdout)

    def test_snmp_reflection_is_only_in_internal_closure_tab(self) -> None:
        xml = (
            '<NessusClientData_v2><Report><ReportHost name="example.test">'
            '<ReportItem pluginID="76474" pluginName="SNMP reflection" '
            'severity="2" port="161" protocol="udp"/>'
            '</ReportHost></Report></NessusClientData_v2>'
        )
        for scope in ("internal", "external"):
            with self.subTest(scope=scope), tempfile.TemporaryDirectory() as directory:
                base = Path(directory)
                (base / "scan.nessus").write_text(xml, encoding="utf-8")
                result = self.run_cli(directory, "all", "-S", scope, "scan.nessus")
                self.assertEqual(result.returncode, 0, result.stderr)
                if scope == "internal":
                    report = self.only_report(base, "nessus-review").read_text(encoding="utf-8")
                    self.assertIn(">Closure</button>", report)
                    self.assertNotIn(">Common Findings</button>", report)
                    self.assertIn("Nessus 76474", report)
                else:
                    self.assertEqual(self.reports(base, "nessus-review"), [])

    def test_combined_summary_uses_collision_resolved_filename(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            scan = base / "scan.nessus"
            scan.write_text(scan_xml(), encoding="utf-8")
            output = base / "nessus-review.html"
            output.write_text("existing", encoding="utf-8")
            stdout = io.StringIO()
            with redirect_stdout(stdout), patch.object(all_reports, "report_path", return_value=output):
                all_reports.run(scan, "internal")
            self.assertEqual(output.read_text(encoding="utf-8"), "existing")
            self.assertTrue((base / "nessus-review-1.html").is_file())
            rendered = stdout.getvalue()
            self.assertEqual(rendered.count("nessus-review-1.html"), 1)
            self.assertIn(f"HTML Output       : {base / 'nessus-review-1.html'}", rendered)
            self.assertEqual(rendered.count("Assessment Complete"), 1)
            self.assertNotIn("Output Directory", rendered)
            self.assertNotIn("Output File", rendered)
            self.assertEqual(rendered.count("Parsed Plugins:"), 1)
            self.assertIn("Parsed Plugins: 6", rendered)
            for label in ("TLS/SSL", "Patch Management", "SSH"):
                with self.subTest(label=label):
                    section = rendered.split(f"  {label}\n", 1)[1].split("\n\n", 1)[0]
                    self.assertRegex(section, r"Processed Plugins: \d+ \| Excluded Plugins: \d+")
                    self.assertRegex(section, r"Identified Categories: \d+ \| Generated Findings: \d+")
            self.assertIn("Patch Vulnerabilities: 1 | Legacy Vulnerabilities: 1", rendered)
            self.assertIn("Matched Plugins: 2", rendered)
            self.assertIn("Affected Hosts: 1", rendered)

    def test_runs_create_timestamped_reports_without_overwriting(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            (base / "scan.nessus").write_text(scan_xml(), encoding="utf-8")
            first = self.run_cli(directory, "all", "-S", "internal", "scan.nessus")
            self.assertEqual(first.returncode, 0, first.stderr)
            output_dir = base / "nessus-organiser"
            initial = {path: path.read_bytes() for path in output_dir.glob("*.html")}
            self.assertEqual(len(initial), 1)
            timestamps = set()
            for path in initial:
                match = re.search(r"-(\d{8}-\d{6})\.html$", path.name)
                if match is None:
                    self.fail(f"Missing timestamp: {path.name}")
                timestamps.add(match.group(1))
            self.assertEqual(len(timestamps), 1)

            second = self.run_cli(directory, "all", "-S", "internal", "scan.nessus")
            self.assertEqual(second.returncode, 0, second.stderr)
            self.assertEqual(len(list(output_dir.glob("*.html"))), 2)
            for path, contents in initial.items():
                self.assertEqual(path.read_bytes(), contents)

    def test_individual_commands_generate_timestamped_reports(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            (base / "scan.nessus").write_text(scan_xml(), encoding="utf-8")
            for command, name, summary in (
                ("tls", "tls-review", "TLS Analysis Summary"),
                ("ssh", "ssh-review", "SSH Analysis Summary"),
                ("patching", "patch-management-review", "Patch Management Analysis Summary"),
                ("closure", "closure-review", "Closure Review Summary"),
            ):
                with self.subTest(command=command):
                    result = self.run_cli(directory, command, "-S", "internal", "scan.nessus")
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn(summary, result.stdout)
                    report = self.only_report(base, name)
                    self.assertTrue(report.is_file())
                    self.assertEqual(result.stdout.count(report.name), 1)
                    self.assertIn("Assessment Complete", result.stdout)
                    self.assertIn("HTML Output", result.stdout)
                    self.assertNotIn("Output Directory", result.stdout)
                    self.assertNotIn("Output File", result.stdout)

    def test_sslv2_only_plugin_in_standalone_and_combined_tls_reports(self) -> None:
        for command, name, scope, severity in (
            ("tls", "tls-review", "internal", "Informational"),
            ("all", "nessus-review", "external", "Low"),
        ):
            with self.subTest(command=command), tempfile.TemporaryDirectory() as directory:
                base = Path(directory)
                scan = scan_xml().replace(
                    "</ReportHost>",
                    '<ReportItem pluginID="132676" pluginName="SSLv2-only ports" '
                    'severity="0" port="443" protocol="tcp">'
                    '<solution>Upgrade encryption protocol used for SSL/TLS traffic '
                    'to SSLv3, TLS1.0, TLS1.1, TLS1.2, or TLS1.3</solution>'
                    '<unsupported_by_vendor>true</unsupported_by_vendor>'
                    '</ReportItem></ReportHost>',
                )
                (base / "scan.nessus").write_text(scan, encoding="utf-8")
                result = self.run_cli(directory, command, "-S", scope, "scan.nessus")
                self.assertEqual(result.returncode, 0, result.stderr)
                report = self.only_report(base, name).read_text(encoding="utf-8")
                if command == "all":
                    patching = tab_content(report, "Patch Management")
                    self.assertNotIn("SSLv2-only ports", patching)
                    self.assertNotIn("132676", patching)
                for heading in ("Finding", "Remediation", "Severity"):
                    section = report.split(f'<section class="panel"><h2>{heading}</h2>', 1)[1].split("</section>", 1)[0]
                    self.assertLess(
                        section.index("<h3>Deprecated SSL Version 2 Support</h3>"),
                        section.index("<h3>Deprecated TLS 1.0 Protocol Support</h3>"),
                    )
                    if heading == "Finding":
                        self.assertNotIn("Testing identified support for SSL 2.0.", section)
                    elif heading == "Remediation":
                        self.assertIn("enable modern TLS before disabling legacy protocols", " ".join(section.split()))
                    else:
                        self.assertIn("132676", section)
                        self.assertIn(f"<strong>Severity:</strong> {severity}", section)

    def test_ssh_report_shows_internal_severity_downgrades(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            items = "".join(
                f'<ReportItem pluginID="{plugin_id}" pluginName="SSH test" '
                'severity="0" port="22" protocol="tcp"/>'
                for plugin_id in ("187315", "71049", "153953", "70658", "90317", "10882")
            )
            (base / "scan.nessus").write_text(
                '<NessusClientData_v2><Report><ReportHost name="host-a">'
                + items
                + "</ReportHost></Report></NessusClientData_v2>",
                encoding="utf-8",
            )

            result = self.run_cli(directory, "ssh", "-S", "internal", "scan.nessus")

            self.assertEqual(result.returncode, 0, result.stderr)
            report = self.only_report(base, "ssh-review").read_text(encoding="utf-8")
            self.assertIn("<h1>Secure Shell (SSH) Weaknesses</h1>", report)
            for section in ("report", "finding", "remediation"):
                self.assertIn(f'aria-label="Copy {section} Markdown"', report)
            self.assertIn("<h3>References</h3>", report)
            self.assertNotIn('<section class="panel"><h2>References</h2>', report)
            self.assertIn(
                "[OpenSSH - OpenSSH](http://www.openssh.com)",
                report,
            )
            self.assertIn(
                "[Terrapin Attack](https://terrapin-attack.com/)",
                report,
            )
            self.assertNotIn("Terrapin Attack - Terrapin Attack", report)
            severity = report.split(
                '<section class="panel"><h2>Severity</h2>', 1
            )[1].split("</section>", 1)[0]
            self.assertEqual(severity.count("<strong>Severity:</strong> Informational"), 6)
            self.assertIn(
                "Practical exploitation is unlikely in most environments due to "
                "required client compatibility and secure modern configurations.",
                severity,
            )
            self.assertIn(
                "The practical impact depends on the negotiated key exchange "
                "algorithms",
                " ".join(severity.split()),
            )
            self.assertIn(
                "The issue primarily represents a cryptographic hardening "
                "opportunity rather than a practical compromise scenario.",
                severity,
            )
            self.assertIn(
                "The practical impact depends on whether SSHv1 is used",
                " ".join(severity.split()),
            )


if __name__ == "__main__":
    unittest.main()
