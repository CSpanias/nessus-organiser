import unittest

from nessus_organiser.analysis.patching import build_patch_management_statistics
from nessus_organiser.models.plugin import PluginFinding


def plugin(plugin_id: str, host: str, score: float, port: int) -> PluginFinding:
    return PluginFinding(
        plugin_id=plugin_id,
        plugin_name=f"Plugin {plugin_id}",
        host=host,
        port=port,
        protocol="tcp",
        service="https",
        severity="High",
        plugin_output="",
        cvss3_base_score=score,
    )


class PatchManagementStatisticsTests(unittest.TestCase):
    def test_counts_unique_host_plugin_port_protocol_instances(self) -> None:
        duplicate = plugin("100", "host-a", 8.0, 443)
        duplicate.plugin_output = "Different scan output"
        udp = plugin("100", "host-a", 8.0, 443)
        udp.protocol = "udp"
        statistics = build_patch_management_statistics({
            "unsupported_software": [
                plugin("300", "host-b", 8.0, 0),
                plugin("300", "host-b", 8.0, 0),
            ],
            "missing_security_patches": [
                plugin("100", "host-a", 8.0, 443),
                duplicate,
                plugin("100", "host-a", 8.0, 8443),
                udp,
                plugin("100", "host-b", 8.0, 443),
                plugin("200", "host-a", 8.0, 443),
            ],
        })

        self.assertEqual(statistics["summary"]["legacy_finding_instances"], 1)
        self.assertEqual(statistics["summary"]["patch_finding_instances"], 5)
        self.assertEqual(statistics["summary"]["total_finding_instances"], 6)
        self.assertEqual(statistics["summary"]["patch_vulnerabilities"], 3)

    def test_builds_overall_and_category_severity_distributions(self) -> None:
        statistics = build_patch_management_statistics({
            "unsupported_software": [
                plugin("300", "legacy-high", 8.0, 0),
                plugin("301", "legacy-low", 2.0, 0),
            ],
            "missing_security_patches": [
                plugin("100", "patch-critical", 9.5, 443),
                plugin("100", "patch-critical", 9.5, 8443),
                plugin("200", "patch-medium", 5.0, 0),
            ],
        })

        self.assertEqual(
            statistics["severity_distribution"],
            [
                ("Critical", 1, 25.0),
                ("High", 1, 25.0),
                ("Medium", 1, 25.0),
                ("Low", 1, 25.0),
            ],
        )
        self.assertEqual(
            statistics["legacy_severity_distribution"],
            [
                ("Critical", 0, 0.0),
                ("High", 1, 50.0),
                ("Medium", 0, 0.0),
                ("Low", 1, 50.0),
            ],
        )
        self.assertEqual(
            statistics["patch_severity_distribution"],
            [
                ("Critical", 1, 50.0),
                ("High", 0, 0.0),
                ("Medium", 1, 50.0),
                ("Low", 0, 0.0),
            ],
        )
        self.assertEqual(
            statistics["summary"],
            {
                "patch_vulnerabilities": 2,
                "legacy_vulnerabilities": 2,
                "total_vulnerabilities": 4,
                "patch_finding_instances": 3,
                "legacy_finding_instances": 2,
                "total_finding_instances": 5,
            },
        )


if __name__ == "__main__":
    unittest.main()
