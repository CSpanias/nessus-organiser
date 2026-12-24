import unittest

from nessus_organiser.analysis.patching import build_patch_management_statistics
from nessus_organiser.classifiers.patching import is_patch_management
from nessus_organiser.organising.patching import organise_patch_management
from nessus_organiser.organising.tls import organise_tls
from nessus_organiser.models.plugin import PluginFinding
from nessus_organiser.rules.tls import TLS_CATEGORIES


def make_finding(solution: str, plugin_id: str = "1") -> PluginFinding:
    return PluginFinding(
        plugin_id=plugin_id,
        plugin_name="Test finding",
        host="example.test",
        port=None,
        protocol=None,
        service=None,
        severity="High",
        plugin_output="",
        solution=solution,
    )


class PatchManagementClassifierTests(unittest.TestCase):
    def test_recognises_firmware_and_runtime_update_recommendations(self) -> None:
        solutions = (
            "Upgrade firmware of HP Integrated Lights-Out to 2.53 or later.",
            "Upgrade firmware to 2.80 or later.",
            "Update .NET Core, remove vulnerable packages and refer to vendor advisory.",
            "Update ASP.NET Core, remove vulnerable packages and refer to vendor advisory.",
            "Update to .NET Core 8.0.26 or later.",
        )

        for solution in solutions:
            with self.subTest(solution=solution):
                self.assertTrue(is_patch_management(make_finding(solution)))

    def test_does_not_classify_unrelated_solution_wording(self) -> None:
        self.assertFalse(
            is_patch_management(make_finding("Review the vendor advisory."))
        )

    def test_jms_appender_finding_is_organised_as_legacy(self) -> None:
        finding = make_finding(
            "Upgrade to Apache Log4j version 2.16.0 or later since 1.x is end of life.",
            plugin_id="156103",
        )

        grouped = organise_patch_management([finding]).grouped_findings

        self.assertEqual(grouped["unsupported_software"], [finding])
        self.assertEqual(grouped["missing_security_patches"], [])

    def test_esu_status_check_is_excluded_without_removing_patch_indicator(self) -> None:
        status = make_finding("n/a", plugin_id="278073")
        status.plugin_name = "Microsoft Windows 10 22H2 ESU Status Check"
        status.severity = "Informational"
        status.description = "The remote operating system is receiving extended security updates."

        patch = make_finding("n/a", plugin_id="2")
        patch.description = "The remote host is missing security updates."

        self.assertTrue(is_patch_management(status))
        self.assertTrue(is_patch_management(patch))
        result = organise_patch_management([status, patch])
        self.assertEqual(result.grouped_findings["missing_security_patches"], [patch])
        self.assertEqual(result.grouped_findings["unsupported_software"], [])
        self.assertEqual(result.excluded_findings, 1)
        summary = build_patch_management_statistics(result.grouped_findings)["summary"]
        self.assertEqual(summary["patch_vulnerabilities"], 1)
        self.assertEqual(summary["total_vulnerabilities"], 1)
        self.assertEqual(summary["patch_finding_instances"], 1)
        self.assertEqual(summary["legacy_finding_instances"], 0)
        self.assertEqual(summary["total_finding_instances"], 1)

    def test_sslv2_only_finding_is_reported_as_tls_not_patching(self) -> None:
        finding = make_finding(
            "Upgrade encryption protocol used for SSL/TLS traffic to SSLv3, "
            "TLS1.0, TLS1.1, TLS1.2, or TLS1.3",
            plugin_id="132676",
        )
        finding.plugin_name = "SSLv2-Only Open Ports Unsupported"
        finding.unsupported_by_vendor = True

        self.assertEqual(organise_tls([finding])["deprecated_ssl_support"], [finding])
        result = organise_patch_management([finding])
        self.assertEqual(result.grouped_findings["missing_security_patches"], [])
        self.assertEqual(result.grouped_findings["unsupported_software"], [])
        self.assertEqual(result.excluded_findings, 1)

    def test_excluded_plugins_do_not_contribute_to_instance_counts(self) -> None:
        excluded = [
            make_finding("Upgrade to the latest version.", plugin_id)
            for plugin_id in ("278073", "38153", "136946", "132676")
        ]
        patch = make_finding("Upgrade to the latest version.", "2")
        result = organise_patch_management(excluded + [patch])
        summary = build_patch_management_statistics(result.grouped_findings)["summary"]

        self.assertEqual(result.excluded_findings, 4)
        self.assertEqual(summary["patch_finding_instances"], 1)
        self.assertEqual(summary["total_finding_instances"], 1)

    def test_all_tls_categories_are_excluded_before_patching_classification(self) -> None:
        findings = [
            make_finding("Upgrade to the latest version.", plugin_id)
            for rule in TLS_CATEGORIES.values()
            for plugin_id in rule["plugin_ids"]
        ]
        result = organise_patch_management(findings)
        self.assertEqual(result.grouped_findings["missing_security_patches"], [])
        self.assertEqual(result.grouped_findings["unsupported_software"], [])
        self.assertEqual(result.excluded_findings, len(findings))

        patch = make_finding("Upgrade to the latest version.")
        self.assertEqual(
            organise_patch_management([patch]).grouped_findings["missing_security_patches"],
            [patch],
        )


if __name__ == "__main__":
    unittest.main()
