import unittest

from nessus_organiser.content.loader import (
    load_closure_content,
    load_common_content,
    load_patch_management_content,
    load_ssh_content,
    load_tls_content,
)
from nessus_organiser.models.finding import Finding
from nessus_organiser.reporting.markdown import (
    _REFERENCE_LABELS,
    _reflow_markdown,
    build_report_sections,
    format_markdown,
)


class MarkdownReportTests(unittest.TestCase):
    def test_all_bundled_references_have_curated_titles(self) -> None:
        def references(content):
            if isinstance(content, dict):
                for key, value in content.items():
                    if key == "references":
                        yield from value
                    else:
                        yield from references(value)
            elif isinstance(content, list):
                for value in content:
                    yield from references(value)

        for loader in (
            load_tls_content, load_patch_management_content, load_ssh_content,
            load_closure_content, load_common_content,
        ):
            with self.subTest(content=loader.__name__):
                self.assertEqual(set(references(loader())) - _REFERENCE_LABELS.keys(), set())

    def test_references_use_publisher_and_title_labels(self) -> None:
        examples = {
            "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html":
                "OWASP - HTTP Strict Transport Security Cheat Sheet",
            "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html":
                "OWASP - HTTP Security Response Headers Cheat Sheet",
            "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/":
                "MDN - HTTP headers",
            "https://learn.microsoft.com/en-us/azure/virtual-machines/mitigate-se":
                "Microsoft - Guidance for mitigating silicon based micro-architectural and speculative execution side-channel vulnerabilities",
            "https://github.com/microsoft/SpeculationControl":
                "Microsoft - SpeculationControl",
            "https://eitca.org/cybersecurity/eitc-is-acss-advanced-computer-systems-security/timing-attacks/cpu-timing-attacks/examination-review-cpu-timing-attacks/what-is-speculative-execution-and-how-does-it-contribute-to-the-vulnerability-of-modern-processors-to-timing-attacks-like-spectre/":
                "EITCA - What is speculative execution, and how does it contribute to the vulnerability of modern processors to timing attacks like Spectre?",
            "https://nvd.nist.gov/vuln/detail/cve-2022-0001":
                "NIST - CVE-2022-0001",
            "https://httpd.apache.org/docs/2.4/mod/mod_ssl.html":
                "Apache - Module mod_ssl",
            "https://learn.microsoft.com/en-us/dotnet/core/extensions/sslstream-best-practices":
                "Microsoft - TLS/SSL best practices",
            "https://nginx.org/en/docs/http/ngx_http_ssl_module.html":
                "NGINX - Module ngx_http_ssl_module",
            "https://oneuptime.com/blog/post/2026-03-20-disable-weak-tls-cipher-suites/view#step-4-ciphers-to-explicitly-disable":
                "OneUptime - How to Disable Weak TLS Cipher Suites on a Web Server",
            "https://techcommunity.microsoft.com/blog/iis-support-blog/how-to-disable-ssl-2-0-or-ssl-3-0-from-iis-server/287812":
                "Microsoft - How to disable SSL 2.0 or SSL 3.0 from IIS Server",
            "https://www.gov.uk/government/publications/email-security-standards/transport-layer-security-tls":
                "UK Government - Using Transport Layer Security (TLS) in your organisation",
            "https://www.nartac.com/Products/IISCrypto":
                "Nartac - IIS Crypto",
            "https://datatracker.ietf.org/doc/html/rfc9142":
                "IETF - RFC 9142: Key Exchange (KEX) Method Updates and Recommendations for Secure Shell (SSH)",
            "https://terrapin-attack.com/":
                "Terrapin Attack",
            "https://csrc.nist.gov/pubs/sp/800/40/r4/final":
                "NIST - Guide to Enterprise Patch Management Planning: Preventive Maintenance for Technology",
            "https://www.cisa.gov/news-events/news/understanding-patches-and-software-updates":
                "CISA - Understanding Patches and Software Updates",
        }
        finding = Finding(
            id="REF", title="References", category="test", severity="Low",
            instances=1, hosts=1, services=1, references=list(examples),
        )

        rendered = build_report_sections([finding], "Report").references

        for url, label in examples.items():
            with self.subTest(url=url):
                self.assertIn(f"- [{label}]({url})", rendered)
                self.assertNotIn(f"- [{url}]({url})", rendered)

    def test_reference_fallback_uses_company_and_readable_url_title(self) -> None:
        finding = Finding(
            id="REF", title="Reference", category="test", severity="Low",
            instances=1, hosts=1, services=1,
            references=[
                "https://example.com/security/ssh-guide",
            ],
        )

        self.assertEqual(
            build_report_sections([finding], "Report").references,
            "- [Example - SSH Guide](https://example.com/security/ssh-guide)",
        )

    def test_summary_explains_host_plugin_deduplication(self) -> None:
        statistics = {
            "summary": {
                "legacy_vulnerabilities": 1,
                "patch_vulnerabilities": 2,
                "total_vulnerabilities": 3,
                "legacy_finding_instances": 1,
                "patch_finding_instances": 3,
                "total_finding_instances": 4,
            },
            "severity_distribution": [
                ("Critical", 1, 33.33),
                ("High", 1, 33.33),
                ("Medium", 1, 33.33),
                ("Low", 0, 0),
            ],
        }

        report = format_markdown(build_report_sections(
            findings=[],
            title="Patch Management Review",
            statistics=statistics,
        ))

        severity_table = report.index(
            "| Severity | Count | Percentage of Total Vulnerabilities |"
        )
        summary_table = report.index(
            "| Metric | Unique host/plugin pairs | Unique service instances |"
        )
        self.assertLess(severity_table, summary_table)
        self.assertIn("| Critical | 1 | 33.33% |", report)
        self.assertIn("| High | 1 | 33.33% |", report)
        self.assertIn("| Medium | 1 | 33.33% |", report)
        self.assertIn("| Patch Vulnerabilities | 2 | 3 |", report)
        self.assertIn("| Total Vulnerabilities | 3 | 4 |", report)
        self.assertNotIn("| Low |", report)
        self.assertIn("**Note**:", report)
        self.assertIn(
            "Unique host/plugin pairs are deduplicated by host and Nessus plugin ID.",
            report,
        )
        self.assertIn(
            "A finding detected on multiple ports of the same host is counted once in that column",
            report,
        )
        self.assertIn(
            "count each host, plugin ID, port and protocol combination once,",
            report,
        )

    def test_category_sections_use_their_own_severity_distributions(self) -> None:
        legacy = Finding(
            id="LEG", title="Unsupported Software",
            category="unsupported_software", severity="High",
            instances=1, hosts=1, services=1,
        )
        patch = Finding(
            id="PATCH", title="Missing Security Patches",
            category="missing_security_patches", severity="High",
            instances=1, hosts=1, services=1,
        )
        statistics = {
            "summary": {
                "legacy_vulnerabilities": 1,
                "patch_vulnerabilities": 1,
                "total_vulnerabilities": 2,
                "legacy_finding_instances": 1,
                "patch_finding_instances": 1,
                "total_finding_instances": 2,
            },
            "severity_distribution": [
                ("Critical", 0, 0),
                ("High", 2, 100.0),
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
                ("Critical", 0, 0),
                ("High", 0, 0),
                ("Medium", 0, 0),
                ("Low", 1, 100.0),
            ],
            "top_legacy_findings": [],
            "top_patch_findings": [],
        }

        sections = build_report_sections(
            findings=[legacy, patch],
            title="Patch Management Review",
            statistics=statistics,
        )
        by_category = {
            finding.category: commentary
            for finding, commentary in sections.commentary
        }

        self.assertIn(
            "| Severity | Count | Percentage of Legacy Vulnerabilities |",
            by_category["unsupported_software"],
        )
        self.assertIn("| High | 1 | 100.0% |", by_category["unsupported_software"])
        self.assertNotIn("| Low |", by_category["unsupported_software"])
        self.assertIn(
            "| Severity | Count | Percentage of Patch Vulnerabilities |",
            by_category["missing_security_patches"],
        )
        self.assertIn("| Low | 1 | 100.0% |", by_category["missing_security_patches"])
        self.assertNotIn("| High |", by_category["missing_security_patches"])


class ReflowMarkdownTests(unittest.TestCase):
    def test_joins_wrapped_prose_into_single_paragraph(self) -> None:
        text = (
            "The assessment identified a number of weaknesses affecting the "
            "transport\nlayer security (TLS) configuration of exposed services."
        )

        self.assertEqual(
            _reflow_markdown(text),
            "The assessment identified a number of weaknesses affecting the "
            "transport layer security (TLS) configuration of exposed services.",
        )

    def test_preserves_paragraph_separation(self) -> None:
        text = "First paragraph.\n\nSecond paragraph."

        self.assertEqual(
            _reflow_markdown(text),
            "First paragraph.\n\nSecond paragraph.",
        )

    def test_preserves_bullet_lists_and_continuations(self) -> None:
        text = (
            "Apply updates. In addition:\n\n"
            "- Implement a formal patch management process covering operating\n"
            "  systems, applications, and third-party software.\n"
            "- Monitor vendor security advisories for newly released updates."
        )

        self.assertEqual(
            _reflow_markdown(text),
            "Apply updates. In addition:\n\n"
            "- Implement a formal patch management process covering operating "
            "systems, applications, and third-party software.\n"
            "- Monitor vendor security advisories for newly released updates.",
        )

    def test_preserves_indented_bullet_lists(self) -> None:
        text = (
            "In addition:\n\n"
            "  - Review all externally and internally exposed services for "
            "legacy\n"
            "    protocol support.\n"
            "  - Ensure that only secure TLS versions are permitted."
        )

        self.assertEqual(
            _reflow_markdown(text),
            "In addition:\n\n"
            "  - Review all externally and internally exposed services for "
            "legacy protocol support.\n"
            "  - Ensure that only secure TLS versions are permitted.",
        )

    def test_preserves_headings(self) -> None:
        text = "#### Certificate Expiry\n\nThe certificate had expired."

        self.assertEqual(
            _reflow_markdown(text),
            "#### Certificate Expiry\n\nThe certificate had expired.",
        )


if __name__ == "__main__":
    unittest.main()
