"""Group common Nessus findings for the combined report."""

from nessus_organiser.common.severity import SEVERITY_ORDER
from nessus_organiser.content.loader import load_common_content
from nessus_organiser.findings.factory import build_findings
from nessus_organiser.models.plugin import PluginFinding
from nessus_organiser.reporting import AnalysisReport


def analyse(plugin_findings: list[PluginFinding], scope: str) -> AnalysisReport | None:
    if scope not in ("internal", "external"):
        raise ValueError(f"Unknown assessment scope: {scope}")

    content = load_common_content()
    definitions = content["findings"]
    grouped = {category: [] for category in definitions}
    for plugin in plugin_findings:
        for category, definition in definitions.items():
            if plugin.plugin_id in definition["plugin_ids"]:
                grouped[category].append(plugin)
                break

    findings = build_findings(grouped, definitions)
    if not findings:
        return None

    for finding in findings:
        definition = definitions[finding.category]
        if isinstance(finding.severity, dict):
            finding.severity = finding.severity[scope]
        if finding.severity == "scanner":
            finding.severity = max(
                (plugin.severity for plugin in finding.affected_plugins),
                key=SEVERITY_ORDER.index,
            )
        justification = definition["severity_justification"]
        finding.severity_justification = (
            justification.get(scope) if isinstance(justification, dict) else justification
        )
        if "plugin_commentary" in definition:
            plugin_ids = {plugin.plugin_id for plugin in finding.affected_plugins}
            observations = [
                text for plugin_id, text in definition["plugin_commentary"].items()
                if plugin_id in plugin_ids
            ]
            if not observations:
                raise ValueError(f"No plugin commentary for {finding.category}")
            if not finding.commentary or "{observations}" not in finding.commentary:
                raise ValueError(f"Missing observation placeholder for {finding.category}")
            finding.commentary = finding.commentary.replace(
                "{observations}", " ".join(observations)
            )

    return AnalysisReport(
        label="Common Findings",
        title=content["title"],
        findings=findings,
        grouped=True,
        show_severity=True,
        references_in_remediation=True,
        individual_findings=True,
        summary_title="Common Findings Analysis Summary",
        summary_rows=[
            ("Parsed Plugins", f"{len(plugin_findings):,}"),
            ("Matched Plugins", f"{sum(len(group) for group in grouped.values()):,}"),
            ("Generated Findings", str(len(findings))),
        ],
    )
