"""Group common Nessus findings for the combined report."""

import re
from dataclasses import replace

from nessus_organiser.common.severity import SEVERITY_ORDER
from nessus_organiser.content.loader import load_common_content
from nessus_organiser.findings.factory import build_findings, render_finding_counts
from nessus_organiser.models.plugin import PluginFinding
from nessus_organiser.reporting import AnalysisReport
from nessus_organiser.reporting.markdown import escape_markdown_text


_VNC_SECURITY_TYPE = re.compile(
    r"^[ \t]*(?:[-*][ \t]*)?([0-9]{1,3})[ \t]*\(([^()\r\n]+)\)[ \t]*$",
    re.MULTILINE,
)


def _vnc_commentary(findings: list[PluginFinding], definition: dict) -> str:
    detected: dict[int, set[str]] = {}
    missing_output = False
    for finding in findings:
        matches = [
            (int(type_id), " ".join(name.split()))
            for type_id, name in _VNC_SECURITY_TYPE.findall(finding.plugin_output)
            if int(type_id) <= 255 and name.strip()
        ]
        if not matches:
            missing_output = True
        for type_id, name in matches:
            detected.setdefault(type_id, set()).add(name)

    definitions = definition["security_types"]
    labels = []
    details = []
    for type_id, names in sorted(detected.items()):
        security_type = definitions.get(str(type_id))
        if security_type:
            labels.append(security_type["name"])
            details.append(security_type["commentary"].strip())
        else:
            names_text = ", ".join(escape_markdown_text(name) for name in sorted(names))
            labels.append(f"Security Type {type_id} (reported as {names_text})")

    if labels:
        observations = (
            "Nessus reported the following security types on one or more "
            "affected services: " + "; ".join(labels) + "."
        )
    else:
        observations = (
            "Security types could not be determined from the Nessus plugin output."
        )
    if missing_output:
        if labels:
            observations += (
                " The security type could not be determined from the plugin "
                "output for one or more affected services."
            )
        observations += " Review the plugin output for each affected service."
    if any(str(type_id) not in definitions for type_id in detected):
        details.append(
            "Review the plugin output and validate the authentication and "
            "encryption properties of other reported security types."
        )
    if not details:
        details.append(
            "Validate the supported security types and their authentication "
            "and encryption properties."
        )

    commentary = definition["commentary"]
    for placeholder, text in (
        ("{security_type_observations}", observations),
        ("{security_type_details}", "\n\n".join(details)),
    ):
        if placeholder not in commentary:
            raise ValueError(f"Missing VNC commentary placeholder: {placeholder}")
        commentary = commentary.replace(placeholder, text)
    return commentary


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
        justification = definition.get("severity_justification")
        finding.severity_justification = (
            justification.get(scope) if isinstance(justification, dict) else justification
        )
        finding.severity_justification = render_finding_counts(
            finding.severity_justification, finding.hosts, finding.services
        )
        finding.severity_sections = {}
        for label, text in definition.get("severity_sections", {}).items():
            if isinstance(text, dict):
                text = text.get(scope, "")
            if text:
                finding.severity_sections[label] = render_finding_counts(
                    text, finding.hosts, finding.services
                )
        if finding.severity_sections:
            finding.severity_justification = None
        if finding.category == "vnc_unencrypted":
            finding.commentary = _vnc_commentary(finding.affected_plugins, definition)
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


def split_report(report: AnalysisReport, parsed_plugins: int) -> list[AnalysisReport]:
    content = load_common_content()
    tabs = content["report_tabs"]
    definitions = content["findings"]
    assigned: set[str] = set()
    reports = []
    for label, categories in tabs.items():
        for category in categories:
            if category not in definitions:
                raise ValueError(f"Unknown common finding category in report tabs: {category}")
            if category in assigned:
                raise ValueError(f"Common finding category assigned more than once: {category}")
            assigned.add(category)
        findings = [finding for finding in report.findings if finding.category in categories]
        if findings:
            reports.append(replace(
                report,
                label=label,
                title=label,
                findings=findings,
                summary_title=f"{label} Analysis Summary",
                summary_rows=[
                    ("Parsed Plugins", f"{parsed_plugins:,}"),
                    ("Matched Plugins", f"{sum(finding.instances for finding in findings):,}"),
                    ("Generated Findings", str(len(findings))),
                ],
            ))
    missing = set(definitions) - assigned
    if missing:
        raise ValueError(f"Common finding categories missing from report tabs: {', '.join(sorted(missing))}")
    unknown = {finding.category for finding in report.findings} - assigned
    if unknown:
        raise ValueError(f"Reported common finding categories missing from tabs: {', '.join(sorted(unknown))}")
    return reports
