import re
import tempfile
import unittest
from copy import deepcopy
from html import unescape
from pathlib import Path
from unittest.mock import patch

from nessus_organiser.analysis.tls import analyse_tls_finding
from nessus_organiser.cli.common import analyse as analyse_common_report
from nessus_organiser.cli.common import split_report as split_common_report
from nessus_organiser.cli.patching import analyse as analyse_patching_report
from nessus_organiser.cli.ssh import analyse as analyse_ssh_report
from nessus_organiser.cli.tls import analyse as analyse_tls_report
from nessus_organiser.content.loader import load_closure_content, load_common_content, load_patch_management_content, load_tls_content
from nessus_organiser.findings.factory import build_finding, build_findings
from nessus_organiser.models.plugin import PluginFinding
from nessus_organiser.organising.tls import build_evidence, organise_tls
from nessus_organiser.reporting import generate_report
from nessus_organiser.reporting.html import generate_html, render_html
from nessus_organiser.reporting.markdown import build_report_sections


def plugin(plugin_id: str, name: str) -> PluginFinding:
    return PluginFinding(
        plugin_id=plugin_id, plugin_name=name, host="host.test", port=0,
        protocol="tcp", service="", severity="High", plugin_output="",
    )


def copy_payloads(report: str) -> dict[str, str]:
    return {
        label: unescape(text)
        for label, text in re.findall(
            r'aria-label="Copy (.*?) Markdown".*?<textarea class="copy-text" hidden>(.*?)</textarea>',
            report, re.S,
        )
    }


class HtmlReportTests(unittest.TestCase):
    def test_common_speculative_plugins_group_with_informational_rating(self) -> None:
        for plugin_ids in (("132101",), ("302873",), ("132101", "302873")):
            for scope in ("internal", "external"):
                with self.subTest(plugin_ids=plugin_ids, scope=scope):
                    plugins = [plugin(plugin_id, "Speculative execution") for plugin_id in plugin_ids]
                    report = analyse_common_report(plugins, scope)
                    self.assertIsNotNone(report)
                    self.assertEqual(len(report.findings), 1)
                    finding = report.findings[0]
                    self.assertEqual(finding.severity, "Informational")
                    self.assertEqual({p.plugin_id for p in finding.affected_plugins}, set(plugin_ids))
                    self.assertIn("local code execution", finding.severity_justification)
                    self.assertIn("varied by system", " ".join(finding.commentary.split()))
                    self.assertEqual(len(finding.references), 4)

    def test_common_findings_preserve_scanner_severity_and_review_guidance(self) -> None:
        service_low = plugin("63155", "Unquoted paths")
        service_low.severity = "Low"
        service_high = plugin("63155", "Unquoted paths")
        reboot = plugin("35453", "Pending reboot")
        reboot.severity = "Medium"
        report = analyse_common_report([service_low, service_high, reboot], "internal")
        self.assertIsNotNone(report)
        by_category = {finding.category: finding for finding in report.findings}
        service = by_category["unquoted_service_paths"]
        pending = by_category["windows_update_reboot"]
        self.assertEqual(service.severity, "High")
        self.assertEqual(pending.severity, "Medium")
        self.assertIsNone(service.severity_justification)
        self.assertIsNone(pending.severity_justification)
        self.assertIn("While the configuration deviates", " ".join(service.severity_sections["Medium"].split()))
        self.assertIn("**<date>**", " ".join(pending.severity_sections["Low"].split()))
        self.assertNotIn("December 2026", pending.severity_sections["Low"])
        self.assertNotIn("host.test", service.commentary + pending.commentary)
        html = render_html(
            build_report_sections(report.findings, report.title),
            grouped=True, show_severity=True, references_in_remediation=True,
        )
        self.assertIn("<strong>Severity:</strong> High", html)
        self.assertIn("<strong>Severity:</strong> Medium", html)
        self.assertIn("63155", html)
        self.assertIn("35453", html)
        self.assertIn("https://docs.specterops.io/ghostpack-docs/SharpUp-mdx/checks/unquotedservicepath", html)
        self.assertIn("https://docs.microsoft.com/en-us/windows/deployment/update/waas-restart", html)
        self.assertIn("quotation marks", copy_payloads(html)["remediation"])
        self.assertIn("Medium severity justification for Windows Update Reboot Required", copy_payloads(html))
        self.assertIn("Low severity justification for Windows Update Reboot Required", copy_payloads(html))

    def test_windows_findings_use_host_count_grammar(self) -> None:
        cases = (
            (
                "132101",
                "One Windows system was identified as lacking",
                "Multiple Windows systems were identified as lacking",
            ),
            (
                "63155",
                "One Windows host was identified with services",
                "Multiple Windows hosts were identified with services",
            ),
            (
                "35453",
                "One Windows system was identified as requiring",
                "Multiple Windows systems were identified as requiring",
            ),
            (
                "11819",
                "One host was identified running Trivial File Transfer Protocol",
                "Multiple hosts were identified running Trivial File Transfer Protocol",
            ),
            (
                "10546",
                "One host was identified running Simple Network Management",
                "Multiple hosts were identified running Simple Network Management",
            ),
        )
        for plugin_id, singular, plural in cases:
            with self.subTest(plugin_id=plugin_id):
                first = plugin(plugin_id, "Finding")
                report = analyse_common_report([first], "internal")
                self.assertIsNotNone(report)
                finding = next(
                    item for item in report.findings
                    if any(plugin.plugin_id == plugin_id for plugin in item.affected_plugins)
                )
                self.assertEqual(finding.hosts, 1)
                self.assertIn(singular, finding.commentary)

                second = plugin(plugin_id, "Finding")
                second.host = "other.test"
                report = analyse_common_report([first, second], "internal")
                self.assertIsNotNone(report)
                finding = next(
                    item for item in report.findings
                    if any(plugin.plugin_id == plugin_id for plugin in item.affected_plugins)
                )
                self.assertEqual(finding.hosts, 2)
                self.assertIn(plural, finding.commentary)

    def test_patching_findings_use_singular_and_plural_host_grammar(self) -> None:
        first = plugin("1234", "Missing update")
        first.solution = "Apply security update"
        report = analyse_patching_report([first], "internal")
        self.assertIsNotNone(report)
        patch_finding = report.findings[0]
        self.assertIn(
            "the affected system remained vulnerable",
            " ".join(patch_finding.commentary.split()),
        )

        second = plugin("1234", "Missing update")
        second.host = "other.test"
        second.solution = "Apply security update"
        report = analyse_patching_report([first, second], "internal")
        self.assertIsNotNone(report)
        patch_finding = report.findings[0]
        self.assertIn(
            "the affected systems remained vulnerable",
            " ".join(patch_finding.commentary.split()),
        )

    def test_common_report_skips_unmatched_plugins_and_rejects_invalid_scope(self) -> None:
        self.assertIsNone(analyse_common_report([plugin("999", "Unrelated")], "internal"))
        with self.assertRaisesRegex(ValueError, "Unknown assessment scope"):
            analyse_common_report([], "unknown")

    def test_common_tabs_reject_unassigned_duplicate_and_unknown_categories(self) -> None:
        report = analyse_common_report([plugin("84502", "HSTS")], "internal")
        self.assertIsNotNone(report)
        content = load_common_content()
        for error, modify in (
            ("missing from report tabs", lambda tabs: tabs["Web"].clear()),
            ("assigned more than once", lambda tabs: tabs["Windows"].append("hsts_missing")),
            ("Unknown common finding category", lambda tabs: tabs["Web"].append("unknown")),
        ):
            with self.subTest(error=error):
                invalid = deepcopy(content)
                modify(invalid["report_tabs"])
                with patch("nessus_organiser.cli.common.load_common_content", return_value=invalid):
                    with self.assertRaisesRegex(ValueError, error):
                        split_common_report(report, 1)

    def test_common_finding_cards_have_separate_copies_and_associated_references(self) -> None:
        report = analyse_common_report([
            plugin("63155", "Unquoted paths"),
            plugin("35453", "Pending reboot"),
        ], "internal")
        self.assertIsNotNone(report)
        sections = build_report_sections(report.findings, report.title)
        options = dict(grouped=True, show_severity=True, references_in_remediation=True)
        html = render_html(sections, **options, individual_findings=report.individual_findings)
        previous = render_html(sections, **options)
        severity_heading = '<section class="panel"><h2>Severity</h2>'
        self.assertEqual(
            html.split(severity_heading, 1)[1].split("</section>", 1)[0],
            previous.split(severity_heading, 1)[1].split("</section>", 1)[0],
        )
        findings = html.split('<section class="panel"><h2>Findings</h2>', 1)[1].split("</section>", 1)[0]
        cards = re.findall(r'<article class="finding".*?</article>', findings, re.S)
        self.assertEqual(len(cards), 2)
        for finding, card in zip(report.findings, cards):
            with self.subTest(finding=finding.title):
                self.assertLess(card.index(f"<h3>{finding.title}</h3>"), card.index("<summary>Commentary</summary>"))
                self.assertLess(card.index("<summary>Commentary</summary>"), card.index("<summary>Remediation</summary>"))
                self.assertIn("<h3>References</h3>", card.split("<summary>Remediation</summary>", 1)[1])
                copies = copy_payloads(card)
                commentary = copies[f"commentary for {finding.title}"]
                remediation = copies[f"remediation for {finding.title}"]
                self.assertFalse(commentary.startswith("#"))
                self.assertFalse(remediation.startswith("#"))
                self.assertIn("### References\n\n", remediation)
                for reference in finding.references:
                    self.assertIn(reference, remediation)
                for other in report.findings:
                    if other is not finding:
                        for reference in set(other.references) - set(finding.references):
                            self.assertNotIn(reference, remediation)
                self.assertNotIn("### References", commentary)
        report_copy = copy_payloads(html)["report"]
        self.assertEqual(report_copy.count("### References\n\n"), 2)
        self.assertIn("## Severity\n\n", report_copy)

    def test_common_severity_sections_have_separate_copy_controls(self) -> None:
        cases = (
            ("63155", ("Medium", "Low", "Closed")),
            ("35453", ("Medium", "Low")),
        )
        for plugin_id, labels in cases:
            with self.subTest(plugin_id=plugin_id):
                report = analyse_common_report([plugin(plugin_id, "Common finding")], "internal")
                self.assertIsNotNone(report)
                finding = report.findings[0]
                self.assertEqual(set(finding.severity_sections), set(labels))
                html = render_html(
                    build_report_sections(report.findings, report.title),
                    grouped=True, show_severity=True,
                    individual_findings=True,
                )
                severity = html.split('<section class="panel"><h2>Severity</h2>', 1)[1].split("</section>", 1)[0]
                copies = copy_payloads(severity)
                for label in labels:
                    copy_label = f"{label} severity justification for {finding.title}"
                    self.assertIn(copy_label, copies)
                    self.assertTrue(copies[copy_label])
                    self.assertIn(f"<strong>{label}:</strong>", severity)

    def test_common_finding_without_references_has_no_empty_references_heading(self) -> None:
        report = analyse_common_report([plugin("35453", "Pending reboot")], "internal")
        self.assertIsNotNone(report)
        report.findings[0].references.clear()
        sections = build_report_sections(report.findings, report.title)
        html = render_html(
            sections, grouped=True, show_severity=True, references_in_remediation=True,
            individual_findings=True,
        )
        self.assertNotIn("<h3>References</h3>", html)
        self.assertNotIn("### References", copy_payloads(html)["remediation for Windows Update Reboot Required"])

    def test_hsts_internal_downgrade_and_external_scanner_rating(self) -> None:
        hsts = plugin("84502", "HSTS missing")
        hsts.severity = "Low"
        for scope, severity in (("internal", "Informational"), ("external", "Low")):
            with self.subTest(scope=scope):
                report = analyse_common_report([hsts], scope)
                self.assertIsNotNone(report)
                finding = report.findings[0]
                self.assertEqual(finding.severity, severity)
                self.assertEqual(bool(finding.severity_justification), scope == "internal")
                html = render_html(
                    build_report_sections(report.findings, report.title),
                    grouped=True, show_severity=True, references_in_remediation=True,
                )
                self.assertIn(f"<strong>Severity:</strong> {severity}", html)
                self.assertIn("84502", html)
                self.assertIn("includeSubDomains", html)
                self.assertIn(
                    "One web-related service was identified as not implementing",
                    finding.commentary,
                )
                self.assertIn(
                    "Configure the HTTP Strict Transport Security (HSTS) response header",
                    finding.solution,
                )
                self.assertIn(
                    "Multiple web-related services were identified",
                    analyse_common_report(
                        [
                            hsts,
                            PluginFinding(
                                plugin_id="84502", plugin_name="HSTS missing",
                                host="other.test", port=443, protocol="tcp",
                                service="https", severity="Low", plugin_output="",
                            ),
                        ],
                        scope,
                    ).findings[0].commentary,
                )
                self.assertIn("https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html", html)
                if scope == "internal":
                    self.assertIn("primarily relevant to externally exposed services", html)
                    self.assertIn("primarily relevant to externally exposed services", " ".join(html.split()))
                    self.assertIn(
                        "severity justification for HTTP Strict Transport Security Not Configured",
                        copy_payloads(html),
                    )

    def test_ssh_scope_neutral_introduction_and_protocol_title(self) -> None:
        for scope in ("internal", "external"):
            with self.subTest(scope=scope):
                report = analyse_ssh_report([
                    plugin("153953", "Weak key exchange"),
                    plugin("10882", "SSH version 1"),
                ], scope)
                self.assertIsNotNone(report)
                self.assertNotIn("affected systems support modern", report.introduction)
                by_category = {finding.category: finding for finding in report.findings}
                key_exchange = by_category["weak_key_exchange_algorithms"]
                self.assertNotIn("MAC", key_exchange.commentary + key_exchange.solution)
                self.assertEqual(key_exchange.severity, "Informational")
                protocol = by_category["ssh_protocol_v1"]
                self.assertEqual(protocol.title, "Obsolete SSH Protocol Version 1 Supported")
                self.assertEqual(protocol.severity, "Informational")
                html = render_html(
                    build_report_sections(report.findings, report.title),
                    grouped=True, show_severity=True,
                )
                self.assertIn(protocol.title, html)

    def test_telnet_report_rates_low_and_contains_guidance(self) -> None:
        telnet = plugin("10281", "Telnet")
        telnet.severity = "Informational"
        report = analyse_common_report([telnet], "internal")
        self.assertIsNotNone(report)
        finding = report.findings[0]
        self.assertEqual(finding.title, "Exposed Telnet Service")
        self.assertEqual(finding.severity, "Low")
        self.assertIn("plaintext", finding.commentary)
        self.assertIn("Secure Shell (SSH)", finding.solution)
        self.assertIn(
            "A host was identified running a Telnet service, which provides "
            "remote command-line access",
            finding.commentary,
        )
        self.assertIn("No credential interception", " ".join(finding.severity_justification.split()))
        self.assertEqual(len(finding.references), 5)

    def test_telnet_commentary_uses_plural_for_multiple_hosts(self) -> None:
        first = plugin("10281", "Telnet")
        second = plugin("10281", "Telnet")
        second.host = "other.test"
        report = analyse_common_report([first, second], "internal")
        self.assertIsNotNone(report)
        finding = report.findings[0]
        self.assertEqual(finding.hosts, 2)
        self.assertIn(
            "Multiple hosts were identified running Telnet services, which "
            "provide remote command-line access",
            finding.commentary,
        )

    def test_tftp_report_contains_both_operator_selectable_scenarios(self) -> None:
        tftp = plugin("11819", "TFTP")
        tftp.severity = "Informational"
        report = analyse_common_report([tftp], "internal")
        self.assertIsNotNone(report)
        finding = report.findings[0]
        self.assertEqual(finding.severity, "Low")
        self.assertIn("If No File Access Was Demonstrated", finding.commentary)
        self.assertIn("If Information Disclosure Was Demonstrated", finding.commentary)
        self.assertIn(
            "no files could be enumerated or downloaded",
            " ".join(finding.commentary.split()),
        )
        self.assertIn(
            "successfully demonstrated against two TFTP services",
            " ".join(finding.commentary.split()),
        )
        self.assertIn("**<X>** and **<Y>**", finding.commentary)
        self.assertIn("**<Z>** infrastructure", finding.commentary)
        self.assertIn("If No File Access Was Demonstrated", finding.solution)
        self.assertIn("If Information Disclosure Was Demonstrated", finding.solution)
        self.assertIn(
            "remove unnecessary or sensitive information",
            " ".join(finding.solution.split()),
        )
        self.assertIn("Restrict file uploads", finding.solution)
        self.assertEqual(finding.references, ["https://www.ibm.com/docs/en/i/7.4.0?topic=server-securing-tftp"])
        html = render_html(
            build_report_sections(report.findings, report.title),
            grouped=report.grouped, show_severity=report.show_severity,
            references_in_remediation=report.references_in_remediation,
            individual_findings=report.individual_findings,
        )
        copies = copy_payloads(html)
        no_access_commentary = copies[
            "commentary for TFTP Service Detected (If No File Access Was Demonstrated)"
        ]
        disclosure_commentary = copies[
            "commentary for TFTP Service Detected (If Information Disclosure Was Demonstrated)"
        ]
        self.assertIn("no files could be enumerated or downloaded", no_access_commentary)
        self.assertNotIn("successfully demonstrated", no_access_commentary)
        self.assertIn("successfully demonstrated against two TFTP services", disclosure_commentary)
        self.assertNotIn("no files could be enumerated or downloaded", disclosure_commentary)
        no_access_remediation = copies[
            "remediation for TFTP Service Detected (If No File Access Was Demonstrated)"
        ]
        disclosure_remediation = copies[
            "remediation for TFTP Service Detected (If Information Disclosure Was Demonstrated)"
        ]
        self.assertIn("### References\n\n", no_access_remediation)
        self.assertIn("### References\n\n", disclosure_remediation)
        self.assertIn("remove unnecessary or", disclosure_remediation)
        self.assertNotIn("remove unnecessary or", no_access_remediation)

    def test_snmp_report_has_evidence_placeholder_and_specific_remediation(self) -> None:
        report = analyse_common_report([plugin("41028", "SNMP")], "internal")
        self.assertIsNotNone(report)
        finding = report.findings[0]
        self.assertIn("UDP port `161`", finding.commentary)
        self.assertIn("community string `public`", finding.commentary)
        self.assertIn("$ nmap <target> -Pn -sU -sV -sC -p161", finding.commentary)
        self.assertIn("<Paste representative command output here>", finding.commentary)
        self.assertIn("SNMPv1", finding.commentary)
        self.assertIn("SNMPv3", finding.commentary)
        self.assertIn("Restrict SNMP access to authorised management systems", finding.solution)
        self.assertIn(
            "https://www.cisa.gov/news-events/alerts/2017/06/05/reducing-risk-snmp-abuse",
            finding.references,
        )

    def test_vnc_title_and_severity_text(self) -> None:
        report = analyse_common_report([plugin("65792", "VNC")], "internal")
        self.assertIsNotNone(report)
        finding = report.findings[0]
        self.assertEqual(finding.title, "VNC Services Supporting Unencrypted Sessions")
        self.assertEqual(
            " ".join(finding.severity_justification.split()),
            "Testing did not demonstrate access to a desktop session, credential "
            "disclosure, session interception, or any practical attack path.",
        )

    def test_vnc_commentary_tracks_reported_security_types(self) -> None:
        cases = (
            ("2 (VNC authentication)", ("VNC Authentication (Security Type 2)",),
             ("Tight (Security Type 16)",)),
            ("16 (Tight)", ("Tight (Security Type 16)",),
             ("VNC Authentication (Security Type 2)",)),
            ("2 (VNC authentication)\n16 (Tight)",
             ("VNC Authentication (Security Type 2)", "Tight (Security Type 16)"), ()),
            ("99 (Other method)", ("Security Type 99 (reported as Other method)",),
             ("VNC Authentication (Security Type 2)", "Tight (Security Type 16)")),
            ("", ("Security types could not be determined", "Review the plugin output"),
             ("VNC Authentication (Security Type 2)", "Tight (Security Type 16)")),
            ("5900 (tcp)", ("Security types could not be determined",), ("Security Type 5900",)),
            ("256 (invalid)", ("Security types could not be determined",), ("Security Type 256",)),
        )
        for scope in ("internal", "external"):
            for output, present, absent in cases:
                with self.subTest(scope=scope, output=output):
                    vnc = plugin("65792", "Unencrypted VNC")
                    vnc.plugin_output = output
                    report = analyse_common_report([vnc], scope)
                    self.assertIsNotNone(report)
                    finding = report.findings[0]
                    self.assertEqual(finding.severity, "Informational")
                    self.assertEqual(
                        " ".join(finding.severity_justification.split()),
                        "Testing did not demonstrate access to a desktop session, "
                        "credential disclosure, session interception, or any "
                        "practical attack path.",
                    )
                    for text in present:
                        self.assertIn(text, finding.commentary)
                    for text in absent:
                        self.assertNotIn(text, finding.commentary)
                    self.assertNotIn("{security_type_", finding.commentary)
                    self.assertIn("$ nmap -Pn -p5900 -sC -sV <target>", finding.commentary)
                    self.assertNotIn("10.27.0.130", finding.commentary)

    def test_vnc_aggregates_hosts_and_preserves_manual_evidence_placeholder(self) -> None:
        first = plugin("65792", "VNC")
        first.plugin_output = "2 (VNC authentication)"
        second = plugin("65792", "VNC")
        second.host = "other.test"
        second.plugin_output = "16 (Tight)"
        missing = plugin("65792", "VNC")
        missing.host = "missing.test"
        report = analyse_common_report([first, second, missing], "internal")
        self.assertIsNotNone(report)
        finding = report.findings[0]
        self.assertIn("VNC Authentication (Security Type 2)", finding.commentary)
        self.assertIn("Tight (Security Type 16)", finding.commentary)
        self.assertIn("could not be determined from the plugin output", finding.commentary)
        self.assertIn("Review the plugin output for each affected service", finding.commentary)
        self.assertIn("rather than assuming that all services support the same types", " ".join(finding.commentary.split()))
        html = render_html(
            build_report_sections(report.findings, report.title),
            grouped=report.grouped, show_severity=report.show_severity,
            references_in_remediation=report.references_in_remediation,
            individual_findings=report.individual_findings,
        )
        copies = copy_payloads(html)
        self.assertIn("$ nmap -Pn -p5900 -sC -sV <target>",
                      copies["commentary for VNC Services Supporting Unencrypted Sessions"])
        self.assertIn("&lt;target&gt;", html)
        remediation = copies["remediation for VNC Services Supporting Unencrypted Sessions"]
        self.assertIn("### References\n\n", remediation)
        self.assertIn("https://discover.realvnc.com/what-is-vnc-remote-access-technology", remediation)
        self.assertIn("https://vnc.com/vnc-authentication-methods", remediation)
        self.assertIn(
            "severity justification for VNC Services Supporting Unencrypted Sessions",
            copies,
        )

    def test_vnc_unknown_security_type_name_is_safe_in_html(self) -> None:
        vnc = plugin("65792", "VNC")
        vnc.plugin_output = "99 (<img src=x onerror=alert>)"
        report = analyse_common_report([vnc], "internal")
        self.assertIsNotNone(report)
        html = render_html(
            build_report_sections(report.findings, report.title),
            grouped=True, show_severity=True, references_in_remediation=True,
            individual_findings=True,
        )
        self.assertIn("Security Type 99", html)
        self.assertNotIn("<img src=x onerror=alert>", html)

    def test_snmp_commentary_only_claims_observed_plugin_behaviour(self) -> None:
        cases = {
            "10546": "disclosed user account names",
            "10547": "disclosed running service names",
            "10548": "disclosed shared resource names",
            "10550": "disclosed running processes",
            "34022": "disclosed routing information",
            "41028": "accepted a default community string",
        }
        for plugin_id, expected in cases.items():
            with self.subTest(plugin_id=plugin_id):
                report = analyse_common_report([plugin(plugin_id, "SNMP")], "internal")
                self.assertIsNotNone(report)
                finding = report.findings[0]
                self.assertEqual(finding.severity, "Low")
                self.assertIn(expected, " ".join(finding.commentary.split()))
                self.assertNotIn("{observations}", finding.commentary)
                if plugin_id != "41028":
                    self.assertNotIn("accepted a default community string", finding.commentary)
                self.assertNotIn("reflected denial-of-service attacks", finding.commentary)
        report = analyse_common_report([plugin(plugin_id, "SNMP") for plugin_id in cases], "external")
        self.assertIsNotNone(report)
        self.assertEqual(len(report.findings), 1)
        for expected in cases.values():
            self.assertIn(expected, " ".join(report.findings[0].commentary.split()))
        self.assertIsNone(analyse_common_report([plugin("76474", "SNMP reflection")], "internal"))

    def test_patch_report_preserves_remediation_statistics_and_references(self) -> None:
        content = load_patch_management_content()
        findings = build_findings(
            {
                "unsupported_software": [plugin("1", "Legacy")],
                "missing_security_patches": [plugin("2", "Patch")],
            },
            content,
        )
        for finding in findings:
            finding.severity = "High"
        statistics = {
            "summary": {
                "legacy_vulnerabilities": 1, "patch_vulnerabilities": 1,
                "total_vulnerabilities": 2,
                "legacy_finding_instances": 1, "patch_finding_instances": 1,
                "total_finding_instances": 2,
            },
            "severity_distribution": [
                ("Critical", 1, 50.0),
                ("High", 1, 50.0),
                ("Medium", 0, 0),
                ("Low", 0, 0),
            ],
            "legacy_severity_distribution": [
                ("Critical", 0, 0),
                ("High", 1, 100.0),
                ("Medium", 0, 0),
                ("Low", 0, 0),
            ],
            "patch_severity_distribution": [
                ("Critical", 1, 100.0),
                ("High", 0, 0),
                ("Medium", 0, 0),
                ("Low", 0, 0),
            ],
            "high_risk": {"legacy_vulnerabilities": 1, "patch_vulnerabilities": 1},
            "top_legacy_findings": [("<script>alert(1)</script> | test", 7.0, 1, 100)],
            "top_patch_findings": [("Update", 9.0, 1, 100)],
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.html"
            generate_report(
                findings, path, content["title"], content["introduction"],
                statistics=statistics, ithc=True,
            )
            report = path.read_text(encoding="utf-8")

        self.assertIn("Upgrade, replace, or migrate affected software", report)
        self.assertIn("Apply the vendor-recommended security updates", report)
        self.assertRegex(
            report,
            r"<th[^>]*>Percentage of Patch Vulnerabilities</th>",
        )
        self.assertRegex(
            report,
            r"<th[^>]*>Percentage of Total Vulnerabilities</th>",
        )
        self.assertRegex(
            report,
            r"<th[^>]*>Percentage of Legacy Vulnerabilities</th>",
        )
        self.assertRegex(
            report,
            r"<td[^>]*>Critical</td>\s*<td[^>]*>1</td>\s*<td[^>]*>100\.0%</td>",
        )
        self.assertRegex(
            report,
            r"<td[^>]*>High</td>\s*<td[^>]*>1</td>\s*<td[^>]*>100\.0%</td>",
        )
        self.assertIn("<strong>Note:</strong>", report)
        self.assertIn(
            "Unique host/plugin pairs count each vulnerability once per host, "
            "regardless of the number of affected ports.",
            report,
        )
        self.assertIn("CVSSv3 base score of 7.0 or greater", report)
        self.assertIn("https://csrc.nist.gov/pubs/sp/800/40/r4/final", report)
        self.assertIn("<table>", report)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt; | test", report)
        self.assertNotIn("<script>alert(1)</script>", report)
        self.assertIn("Copy Markdown", report)
        self.assertNotIn("Search findings", report)
        self.assertNotIn('type="search"', report)

    def test_grouped_reports_have_matching_sections_and_copy_content(self) -> None:
        content = load_tls_content()
        plugins = [plugin("104743", "TLS 1.0"), plugin("53360", "DH key validation")]
        findings = build_findings(organise_tls(plugins), content, build_evidence)
        findings = [analyse_tls_finding(f, "internal", content) for f in findings]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "tls.html"
            generate_report(findings, path, content["title"], grouped=True, show_severity=True)
            report = path.read_text(encoding="utf-8")
        self.assertIn("<h1>TLS Configuration and Certificate Weaknesses</h1>", report)
        for heading in ("Finding", "Remediation", "Severity", "References"):
            self.assertIn(f"<h2>{heading}</h2>", report)
        for finding in findings:
            self.assertEqual(report.count(f"<h3>{finding.title}</h3>"), 3)
        self.assertNotIn("Severity justifications are review templates", report)
        self.assertIn("### Weak Diffie\\-Hellman Key Validation", report)
        self.assertIn('data-group="weak_dh_key_validation"', report)

    def test_tls_severity_justifications_are_internal_only(self) -> None:
        content = load_tls_content()
        plugins = [plugin("104743", "TLS 1.0")]
        for scope, severity in (("internal", "Informational"), ("external", "Low")):
            with self.subTest(scope=scope), tempfile.TemporaryDirectory() as directory:
                findings = build_findings(organise_tls(plugins), content, build_evidence)
                finding = analyse_tls_finding(findings[0], scope, content)
                self.assertEqual(finding.severity, severity)
                path = Path(directory) / "tls.html"
                generate_report([finding], path, content["title"], grouped=True, show_severity=True)
                report = path.read_text(encoding="utf-8")
                self.assertIn(f"<strong>Severity:</strong> {severity}", report)
                self.assertNotIn("Severity justifications are review templates", report)
                self.assertEqual(
                    "does not necessarily imply immediate exploitability" in " ".join(report.split()),
                    scope == "internal",
                )
                copies = copy_payloads(report)
                self.assertEqual(
                    f"severity justification for {finding.title}" in copies,
                    scope == "internal",
                )

    def test_tls_remediation_copy_includes_nested_references(self) -> None:
        content = load_tls_content()
        findings = build_findings(
            organise_tls([plugin("104743", "TLS")]), content, build_evidence
        )
        finding = analyse_tls_finding(findings[0], "internal", content)
        sections = build_report_sections(
            [finding], content["title"],
            remediation_introduction=content["remediation_introduction"],
        )
        report = render_html(
            sections, grouped=True, show_severity=True, references_in_remediation=True
        )
        remediation = report.split('<section class="panel"><h2>Remediation</h2>', 1)[1].split("</section>", 1)[0]
        self.assertIn("Strengthen TLS configurations across affected services", remediation)
        self.assertIn("<h3>References</h3>", remediation)
        self.assertNotIn('<section class="panel"><h2>References</h2>', report)
        self.assertIn("<h2>Severity</h2>", report)
        copies = copy_payloads(report)
        self.assertTrue(copies["remediation"].startswith("Strengthen TLS configurations"))
        self.assertIn("### References\n\n", copies["remediation"])
        self.assertIn("https://learn.microsoft.com/en-us/dotnet/core/extensions/sslstream-best-practices", copies["remediation"])
        self.assertIn(
            "[Microsoft - TLS/SSL best practices]"
            "(https://learn.microsoft.com/en-us/dotnet/core/extensions/sslstream-best-practices)",
            copies["remediation"],
        )
        self.assertIn(
            '>Microsoft - TLS/SSL best practices</a>', remediation
        )
        self.assertIn("### References\n\n", copies["report"])
        self.assertNotRegex(copies["report"], r"(?m)^## References$")
        without_references = render_html(
            sections._replace(references=""), grouped=True, show_severity=True,
            references_in_remediation=True,
        )
        self.assertNotIn("<h3>References</h3>", without_references)

    def test_tls_severity_lists_unique_plugin_ids_below_each_title(self) -> None:
        content = load_tls_content()
        plugins = [
            plugin("157288", "TLS 1.1"), plugin("104743", "TLS 1.0"),
            plugin("104743", "TLS 1.0"), plugin("53360", "DH key validation"),
        ]
        findings = build_findings(organise_tls(plugins), content, build_evidence)
        findings = [analyse_tls_finding(f, "internal", content) for f in findings]
        report = render_html(
            build_report_sections(findings, content["title"]),
            grouped=True, show_severity=True, references_in_remediation=True,
        )
        severity = report.split('<section class="panel"><h2>Severity</h2>', 1)[1].split("</section>", 1)[0]
        self.assertIn("<p>104743 157288</p>", severity)
        self.assertIn("<p>53360</p>", severity)
        cards = re.findall(r'<article class="finding".*?</article>', severity, re.S)
        self.assertEqual(len(cards), 2)
        tls_copies = copy_payloads(cards[0])
        self.assertEqual(
            tls_copies["plugin IDs for Deprecated TLS 1.0 and TLS 1.1 Protocol Support"],
            "104743 157288",
        )
        self.assertEqual(
            tls_copies["severity justification for Deprecated TLS 1.0 and TLS 1.1 Protocol Support"],
            "Support for TLS 1.0 or TLS 1.1 does not necessarily imply immediate "
            "exploitability, as modern clients typically negotiate TLS 1.2 or "
            "TLS 1.3 where available. No practical impact was demonstrated during "
            "the assessment.",
        )
        dh_copies = copy_payloads(cards[1])
        self.assertEqual(dh_copies["plugin IDs for Weak Diffie-Hellman Key Validation"], "53360")
        self.assertNotIn("**Severity:**", dh_copies["severity justification for Weak Diffie-Hellman Key Validation"])
        self.assertNotIn('aria-label="Copy severity Markdown"', severity)
        self.assertIn("\n\n104743 157288\n\n**Severity:**", copy_payloads(report)["report"])

    def test_section_copies_omit_section_headings_but_keep_nested_titles(self) -> None:
        content = load_tls_content()
        findings = build_findings(
            organise_tls([plugin("104743", "TLS")]), content, build_evidence
        )
        finding = analyse_tls_finding(findings[0], "internal", content)
        sections = build_report_sections([finding], content["title"], "Introduction.")
        copies = copy_payloads(render_html(sections, grouped=True, show_severity=True))
        for label in ("finding", "remediation", "references"):
            self.assertFalse(copies[label].startswith(("# Finding", "## Finding", "# Remediation", "## Remediation", "# Severity", "## Severity", "# References", "## References")))
        for label in ("finding", "remediation"):
            self.assertIn("### Deprecated TLS 1.0 Protocol Support", copies[label])
        self.assertNotIn("severity", copies)
        self.assertIn("## Finding", copies["report"])
        self.assertIn("## Remediation", copies["report"])
        self.assertIn("## Severity", copies["report"])

    def test_card_copies_omit_finding_title_and_keep_closure_references(self) -> None:
        content = load_tls_content()
        findings = build_findings(
            organise_tls([plugin("104743", "TLS")]), content, build_evidence
        )
        finding = analyse_tls_finding(findings[0], "internal", content)
        sections = build_report_sections([finding], content["title"])
        copies = copy_payloads(render_html(sections))
        for label in ("technical commentary", "remediation", "references"):
            self.assertFalse(copies[label].startswith("#"), label)
        closure = copy_payloads(render_html(sections, closure_review=True))
        self.assertNotIn("report", closure)
        self.assertFalse(closure["closure justification"].startswith("#"))
        self.assertNotIn("#### References", closure["closure justification"])

    def test_closure_copy_contains_only_justification_text(self) -> None:
        definition = load_closure_content()["plugins"]["10884"]
        finding = build_finding(
            "10884", [plugin("10884", "NTP")],
            {"id": "Nessus 10884", "title": definition["title"], "severity": "Review",
             **definition["internal"]},
        )
        finding.commentary_evidence = "Nessus plugin 10884 was identified on 1 unique host."
        report = render_html(
            build_report_sections([finding], "Closure"), closure_review=True
        )
        copied = copy_payloads(report)["closure justification"]
        self.assertEqual(
            copied,
            "An NTP service on the internal network offers limited additional "
            "attack value and, by itself, does not demonstrate a path to "
            "compromise.",
        )
        self.assertNotIn("Nessus plugin 10884 was identified", copied)
        self.assertNotIn("References", copied)
        self.assertNotIn("<h2>Report Overview</h2>", report)
        self.assertIn("<h4>References</h4>", report)
        self.assertIn('href="https://www.tenable.com/plugins/nessus/10884"', report)
        self.assertIn(">Tenable - Network Time Protocol (NTP) Server Detection</a>", report)

    def test_snmp_closure_copy_uses_supplied_closed_text_exactly(self) -> None:
        cases = {
            "76474": (
                "This finding relates solely to the potential use of the SNMP service as "
                "a reflection/amplification source in DDoS attacks against third-party "
                "systems. No impact to the assessed internal environment was identified, "
                "and no information disclosure or compromise of the affected hosts was demonstrated."
            ),
            "10969": (
                "No sensitive information, credentials, configuration data, or management "
                "access were disclosed, and the behaviour is consistent with the normal "
                "operation of SNMP services."
            ),
        }
        for plugin_id, text in cases.items():
            with self.subTest(plugin_id=plugin_id):
                definition = load_closure_content()["plugins"][plugin_id]
                finding = build_finding(
                    plugin_id, [plugin(plugin_id, "SNMP")],
                    {"id": f"Nessus {plugin_id}", "title": definition["title"],
                     "severity": "Review", **definition["internal"]},
                )
                report = render_html(build_report_sections([finding], "Closure"), closure_review=True)
                copied = copy_payloads(report)["closure justification"]
                self.assertEqual(copied, text)
                self.assertNotIn("Use the following only", copied)

    def test_patching_grouped_layout_has_no_severity_section(self) -> None:
        content = load_patch_management_content()
        findings = build_findings(
            {"missing_security_patches": [plugin("2", "Patch")]}, content
        )
        statistics = {
            "summary": {
                "legacy_vulnerabilities": 0, "patch_vulnerabilities": 1,
                "total_vulnerabilities": 1, "legacy_finding_instances": 0,
                "patch_finding_instances": 1, "total_finding_instances": 1,
            },
            "high_risk": {"legacy_vulnerabilities": 0, "patch_vulnerabilities": 1},
            "top_legacy_findings": [], "top_patch_findings": [("Patch", 9.0, 1, 100)],
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "patch.html"
            generate_report(
                findings, path, content["title"], statistics=statistics, grouped=True,
                remediation_introduction=content["remediation_introduction"],
                references_in_remediation=True,
            )
            report = path.read_text(encoding="utf-8")
        self.assertIn("<h2>Finding</h2>", report)
        self.assertIn("<h2>Remediation</h2>", report)
        self.assertNotIn("<h2>Severity</h2>", report)
        self.assertEqual(report.count(f"<h3>{findings[0].title}</h3>"), 2)
        remediation = report.split('<section class="panel"><h2>Remediation</h2>', 1)[1].split("</section>", 1)[0]
        self.assertIn("Address the identified issues through a risk-based patch", remediation)
        self.assertIn("<h3>References</h3>", remediation)
        self.assertIn('href="https://csrc.nist.gov/pubs/sp/800/40/r4/final"', remediation)
        self.assertNotIn('<section class="panel"><h2>References</h2>', report)
        copies = copy_payloads(report)
        self.assertTrue(copies["remediation"].startswith("Address the identified issues"))
        self.assertIn("### References\n\n", copies["remediation"])
        self.assertIn("https://csrc.nist.gov/pubs/sp/800/40/r4/final", copies["remediation"])
        self.assertIn("### References\n\n", copies["report"])
        self.assertNotRegex(copies["report"], r"(?m)^## References$")

    def test_tls_plugin_specific_content_does_not_claim_unrelated_issues(self) -> None:
        content = load_tls_content()
        cases = (
            ("53360", "weak_dh_key_validation", "Weak Diffie-Hellman Key Validation", "Logjam"),
            ("83875", "weak_dh_parameters", "Weak Diffie-Hellman Parameters Supported (Logjam)", "public value"),
            ("51893", "weak_cipher_suites", "Weak Cipher Suite Enforcement During Session Resumption", "supported one or more weak or deprecated"),
            ("42880", "deprecated_tls_support", "Insecure TLS Renegotiation Supported", "one or more deprecated TLS protocol versions"),
            ("20007", "deprecated_ssl_support", "Deprecated SSL Version Support", "Testing identified support for SSL 2.0 and SSL 3.0."),
        )
        for plugin_id, category, title, absent in cases:
            with self.subTest(plugin_id=plugin_id):
                findings = build_findings(
                    organise_tls([plugin(plugin_id, "Example")]), content, build_evidence
                )
                self.assertEqual(len(findings), 1)
                finding = analyse_tls_finding(findings[0], "internal", content)
                self.assertEqual(finding.category, category)
                self.assertEqual(finding.title, title)
                text = build_report_sections([finding], "TLS").commentary[0][1]
                self.assertNotIn(absent, text)
                self.assertTrue(finding.severity_justification)

    def test_deprecated_tls_versions_customise_title_without_evidence_summary(self) -> None:
        content = load_tls_content()
        cases = (
            ("104743", "Deprecated TLS 1.0 Protocol Support"),
            ("157288", "Deprecated TLS 1.1 Protocol Support"),
            (None, "Deprecated TLS 1.0 and TLS 1.1 Protocol Support"),
        )
        for plugin_id, title in cases:
            with self.subTest(title=title):
                plugins = [
                    plugin(plugin_id, "TLS"),
                ] if plugin_id else [
                    plugin("104743", "TLS 1.0"),
                    plugin("157288", "TLS 1.1"),
                ]
                findings = build_findings(organise_tls(plugins), content, build_evidence)
                finding = analyse_tls_finding(findings[0], "internal", content)
                self.assertEqual(finding.title, title)
                self.assertIsNone(finding.commentary_evidence)
                sections = build_report_sections([finding], "TLS")
                html = render_html(sections, grouped=True, show_severity=True)
                remediation = html.split('<section class="panel"><h2>Remediation</h2>', 1)[1].split("</section>", 1)[0]
                self.assertIn("<li>Disable identified deprecated TLS versions", remediation)
                self.assertIn("<li>Use TLS 1.2 or later with secure cipher suites.</li>", remediation)
                self.assertNotIn("<li>\n<p>", remediation)

    def test_sslv2_only_plugin_is_in_all_report_sections(self) -> None:
        for scope, severity in (("internal", "Informational"), ("external", "Low")):
            for include_ssl3 in (False, True):
                with self.subTest(scope=scope, include_ssl3=include_ssl3):
                    ssl2 = plugin("132676", "SSLv2-only ports")
                    ssl2.severity = "Informational"
                    plugins = [ssl2]
                    if include_ssl3:
                        plugins.append(plugin("78447", "SSL 3.0"))
                    report = analyse_tls_report(plugins, scope)
                    self.assertIsNotNone(report)
                    finding = report.findings[0]
                    title = (
                        "Deprecated SSL Version 2 and SSL Version 3 Support"
                        if include_ssl3 else "Deprecated SSL Version 2 Support"
                    )
                    self.assertEqual(finding.title, title)
                    self.assertIsNone(finding.commentary_evidence)
                    self.assertEqual(finding.severity, severity)
                    self.assertEqual(bool(finding.severity_justification), scope == "internal")
                    sections = build_report_sections(report.findings, report.title)
                    html = render_html(
                        sections, grouped=True, show_severity=True,
                        references_in_remediation=True,
                    )
                    commentary = html.split('<section class="panel"><h2>Finding</h2>', 1)[1].split("</section>", 1)[0]
                    remediation = html.split('<section class="panel"><h2>Remediation</h2>', 1)[1].split("</section>", 1)[0]
                    severity_section = html.split('<section class="panel"><h2>Severity</h2>', 1)[1].split("</section>", 1)[0]
                    self.assertNotIn("Testing identified", commentary)
                    self.assertIn("enable modern TLS before disabling legacy protocols", " ".join(remediation.split()))
                    self.assertNotIn("<li>\n<p>", remediation)
                    self.assertIn("<li>For services that only support legacy protocols", remediation)
                    self.assertIn(f"<strong>Severity:</strong> {severity}", severity_section)
                    self.assertIn("132676", severity_section)
                    if scope == "internal":
                        self.assertIn("Legacy SSL protocols", severity_section)

    def test_tls_report_orders_by_severity_then_category(self) -> None:
        plugins = [
            plugin("104743", "TLS 1.0"),
            plugin("51893", "Session resumption"),
            plugin("132676", "SSLv2-only ports"),
        ]
        for scope, expected in (
            ("internal", ["deprecated_ssl_support", "deprecated_tls_support", "weak_cipher_suites"]),
            ("external", ["weak_cipher_suites", "deprecated_ssl_support", "deprecated_tls_support"]),
        ):
            with self.subTest(scope=scope):
                report = analyse_tls_report(plugins, scope)
                self.assertIsNotNone(report)
                self.assertEqual([finding.category for finding in report.findings], expected)
                html = render_html(
                    build_report_sections(report.findings, report.title),
                    grouped=True, show_severity=True,
                )
                titles = [finding.title for finding in report.findings]
                for heading in ("Finding", "Remediation", "Severity"):
                    section = html.split(f'<section class="panel"><h2>{heading}</h2>', 1)[1].split("</section>", 1)[0]
                    positions = [section.index(f"<h3>{title}</h3>") for title in titles]
                    self.assertEqual(positions, sorted(positions))

    def test_tls_report_omits_evidence_summary_sentences(self) -> None:
        plugins = [
            plugin(plugin_id, plugin_id)
            for plugin_id in ("132676", "104743", "42880", "65821", "42873", "86067")
        ]
        report = analyse_tls_report(plugins, "internal")
        self.assertIsNotNone(report)
        html = render_html(
            build_report_sections(report.findings, report.title),
            grouped=True, show_severity=True,
        )
        commentary = html.split('<section class="panel"><h2>Finding</h2>', 1)[1].split("</section>", 1)[0]
        self.assertNotRegex(commentary, r"Testing (?:also )?identified")
        self.assertNotRegex(copy_payloads(html)["finding"], r"Testing (?:also )?identified")
        self.assertNotIn("{cipher_suites}", commentary)
        self.assertIn("The service supported RC4-based and 3DES-based SSL/TLS cipher suites", commentary)

    def test_weak_cipher_types_are_integrated_into_commentary(self) -> None:
        content = load_tls_content()
        cases = (
            (("42873",), "3DES-based Cipher Suites Supported", "3DES-based"),
            (("65821",), "RC4-based Cipher Suites Supported", "RC4-based"),
            (("81606",), "Export-grade RSA Cipher Suites Supported", "export-grade RSA"),
            (("65821", "42873"), "RC4-based and 3DES-based Cipher Suites Supported",
             "RC4-based and 3DES-based"),
            (("65821", "42873", "81606"), "Weak and Deprecated Cipher Suites Supported",
             "RC4-based, 3DES-based, and export-grade RSA"),
            (("26928",), "Weak and Deprecated Cipher Suites Supported",
             "one or more weak or deprecated"),
        )
        for plugin_ids, title, cipher_names in cases:
            with self.subTest(title=title):
                findings = build_findings(
                    organise_tls([plugin(plugin_id, "Cipher") for plugin_id in plugin_ids]),
                    content, build_evidence,
                )
                finding = analyse_tls_finding(findings[0], "internal", content)
                self.assertEqual(finding.title, title)
                self.assertIsNone(finding.commentary_evidence)
                sections = build_report_sections([finding], "TLS")
                commentary = sections.commentary[0][1]
                self.assertIn(f"The service supported {cipher_names} SSL/TLS cipher suites", commentary)
                self.assertNotIn("Testing identified", commentary)
                html = render_html(sections, grouped=True, show_severity=True)
                self.assertIn(f"The service supported {cipher_names} SSL/TLS cipher suites", html)
                self.assertIn(f"The service supported {cipher_names} SSL/TLS cipher suites",
                              copy_payloads(html)["finding"])

    def test_weak_certificate_types_customise_title_without_evidence_summary(self) -> None:
        content = load_tls_content()
        cases = (
            ("86067", "SHA-1 Certificate Signatures"),
            ("60108", "RSA Keys Smaller Than 1024 Bits"),
            ("69551", "RSA Keys Smaller Than 2048 Bits"),
        )
        for plugin_id, title in cases:
            with self.subTest(title=title):
                findings = build_findings(
                    organise_tls([plugin(plugin_id, "Certificate")]),
                    content,
                    build_evidence,
                )
                finding = analyse_tls_finding(findings[0], "internal", content)
                self.assertEqual(finding.title, title)
                self.assertIsNone(finding.commentary_evidence)

    def test_certificate_configuration_starts_with_subheadings(self) -> None:
        content = load_tls_content()
        findings = build_findings(
            organise_tls([
                plugin("51192", "Invalid chain"),
                plugin("15901", "Expired certificate"),
            ]),
            content,
            build_evidence,
        )
        finding = analyse_tls_finding(findings[0], "internal", content)
        text = build_report_sections([finding], "TLS").commentary[0][1]

        self.assertNotIn(
            "Testing identified the following TLS certificate configuration issues:",
            text,
        )
        self.assertNotIn("- Certificate Expiry", text)
        self.assertIn("#### Invalid or Untrusted Certificate Chain", text)
        self.assertIn("#### Certificate Expiry", text)
        self.assertRegex(
            text,
            r"^### Invalid TLS Certificate Configuration\n\n#### ",
        )

    def test_certificate_plugins_render_their_commentary_in_both_scopes(self) -> None:
        content = load_tls_content()
        for plugin_id in ("51192", "15901", "57582", "45410", "45411", "56284"):
            for scope in ("internal", "external"):
                with self.subTest(plugin_id=plugin_id, scope=scope):
                    report = analyse_tls_report([plugin(plugin_id, "Certificate")], scope)
                    self.assertIsNotNone(report)
                    html = render_html(
                        build_report_sections(report.findings, report.title),
                        grouped=True, show_severity=True,
                    )
                    issue = content["certificate_issues"][plugin_id]
                    self.assertIn(issue["title"], html)
                    self.assertIn(
                        " ".join(issue["commentary"].split("\n\n")[0].split()),
                        " ".join(html.split()),
                    )
                    if plugin_id == "57582":
                        self.assertIn("Unless the certificate is explicitly trusted", " ".join(html.split()))
                        self.assertIn("explicitly trusted by clients", " ".join(html.split()))
                        self.assertNotIn("In external environments", html)
                        self.assertNotIn("In internal environments", html)

    def test_duplicate_certificate_hostname_mismatch_is_rendered_once(self) -> None:
        report = analyse_tls_report([
            plugin("45410", "Hostname mismatch"),
            plugin("45411", "Hostname mismatch"),
        ], "internal")
        self.assertIsNotNone(report)
        self.assertEqual(report.findings[0].commentary.count("#### Certificate Hostname Mismatch"), 1)

    def test_missing_certificate_definition_raises_error(self) -> None:
        content = load_tls_content()
        findings = build_findings(
            organise_tls([plugin("57582", "Self-signed certificate")]),
            content,
            build_evidence,
        )
        del content["certificate_issues"]["57582"]
        with self.assertRaisesRegex(ValueError, "No certificate issue definition for plugin 57582"):
            analyse_tls_finding(findings[0], "internal", content)

    def test_requested_tls_plugins_have_scope_specific_ratings(self) -> None:
        groups = {
            "deprecated_ssl_support": ("20007", "78447", "78479", "89058", "132676"),
            "deprecated_tls_support": ("104743", "157288"),
            "weak_cipher_suites": ("42873", "51893", "65821", "81606"),
            "invalid_certificate_configuration": ("51192", "15901", "57582", "45410", "45411", "56284"),
            "weak_certificate_cryptography": ("35291", "69551", "60108", "86067"),
            "weak_dh_parameters": ("83875",),
            "weak_dh_key_validation": ("53360",),
            "anonymous_cipher_suites": ("31705",),
        }
        for category, plugin_ids in groups.items():
            for plugin_id in plugin_ids:
                for scope, severity in (("internal", "Informational"), ("external", "Low")):
                    with self.subTest(plugin_id=plugin_id, scope=scope):
                        content = load_tls_content()
                        findings = build_findings(
                            organise_tls([plugin(plugin_id, "Example")]), content, build_evidence
                        )
                        self.assertEqual(len(findings), 1)
                        finding = analyse_tls_finding(findings[0], scope, content)
                        self.assertEqual(finding.category, category)
                        expected = "High" if scope == "external" and plugin_id == "51893" else severity
                        self.assertEqual(finding.severity, expected)
                        self.assertEqual(bool(finding.severity_justification), scope == "internal")
                        if scope == "internal":
                            self.assertTrue(finding.severity_justification.endswith(
                                "No practical impact was demonstrated during the assessment."
                            ))

    def test_tls_combined_cipher_and_renegotiation_content(self) -> None:
        content = load_tls_content()
        plugins = [plugin(id_, id_) for id_ in ("42873", "51893", "104743", "42880")]
        findings = build_findings(organise_tls(plugins), content, build_evidence)
        by_category = {
            f.category: analyse_tls_finding(f, "internal", content) for f in findings
        }
        ciphers = by_category["weak_cipher_suites"]
        self.assertIn("disabled cipher", ciphers.commentary)
        self.assertIn("3DES-based SSL/TLS cipher suites", ciphers.commentary)
        self.assertIn("session resumption", ciphers.severity_justification)
        self.assertIn("Modern clients", ciphers.severity_justification)
        self.assertEqual(ciphers.severity_justification.count(
            "No practical impact was demonstrated during the assessment."
        ), 1)
        tls = by_category["deprecated_tls_support"]
        self.assertIn("renegotiation", tls.commentary)
        self.assertIn("TLS 1.0", tls.severity_justification)
        self.assertIn("renegotiation", tls.severity_justification)
        self.assertNotIn("Testing", tls.commentary)
        self.assertIsNone(tls.commentary_evidence)
        self.assertEqual(tls.severity_justification.count(
            "No practical impact was demonstrated during the assessment."
        ), 1)

    def test_external_cipher_group_keeps_resumption_plugin_severity(self) -> None:
        content = load_tls_content()
        resumed = plugin("51893", "Session resumption")
        resumed.severity = "Medium"
        findings = build_findings(
            organise_tls([plugin("42873", "3DES"), resumed]), content, build_evidence
        )
        finding = analyse_tls_finding(findings[0], "external", content)
        self.assertEqual(finding.severity, "Medium")
        self.assertIsNone(finding.severity_justification)

    def test_non_html_output_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.md"
            with self.assertRaisesRegex(ValueError, "html"):
                generate_report([], path, "Example", introduction="Introduction.")
            self.assertFalse(path.exists())

    def test_existing_timestamped_report_is_never_overwritten(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "reports" / "report-20261123-123456-000000.html"
            path.parent.mkdir()
            path.write_text("existing", encoding="utf-8")
            first = generate_html([], path, "Example")
            second = generate_html([], path, "Example")
            self.assertEqual(path.read_text(encoding="utf-8"), "existing")
            self.assertEqual(first.name, "report-20261123-123456-000000-1.html")
            self.assertEqual(second.name, "report-20261123-123456-000000-2.html")
            self.assertIn("Example", first.read_text(encoding="utf-8"))
            self.assertIn("Example", second.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
