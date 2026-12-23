"""
nessus_organiser.findings.factory

Build consultant-facing Finding objects from
organised Nessus findings.
"""

from typing import overload

from nessus_organiser.models.finding import Finding
from nessus_organiser.models.plugin import PluginFinding
from nessus_organiser.common.counting import count_hosts, count_services


@overload
def render_finding_counts(
    text: None,
    hosts: int,
    services: int,
) -> None: ...


@overload
def render_finding_counts(
    text: str,
    hosts: int,
    services: int,
) -> str: ...


def render_finding_counts(
    text: str | None,
    hosts: int,
    services: int,
) -> str | None:
    """Render count-sensitive phrases using the finding's affected hosts and services."""

    if text is None:
        return None

    singular = hosts == 1
    replacements = {
        "{identified_hosts}": (
            "One host was identified"
            if singular else "Multiple hosts were identified"
        ),
        "{identified_windows_hosts}": (
            "One Windows host was identified"
            if singular else "Multiple Windows hosts were identified"
        ),
        "{identified_windows_systems}": (
            "One Windows system was identified"
            if singular else "Multiple Windows systems were identified"
        ),
        "{identified_web_services}": (
            "One web-related service was identified"
            if services == 1 else "Multiple web-related services were identified"
        ),
        "{restart_target_clause}": (
            "the affected system is restarted"
            if singular else "the affected systems are restarted"
        ),
        "{affected_hosts}": "affected host" if singular else "affected hosts",
        "{affected_systems}": (
            "the affected system" if singular else "the affected systems"
        ),
        "{affected_hosts_were}": (
            "The affected host was"
            if singular else "The affected hosts were"
        ),
        "{host_sentence}": (
            "A host was identified running a Telnet service, which provides "
            "remote command-line access to network-connected systems and devices."
            if singular else
            "Multiple hosts were identified running Telnet services, which "
            "provide remote command-line access to network-connected systems "
            "and devices."
        ),
    }
    for placeholder, value in replacements.items():
        text = text.replace(placeholder, value)
    return text


def build_finding(
    category: str,
    findings: list[PluginFinding],
    definition: dict,
    evidence_builder=None,
) -> Finding:
    """
    Build a consultant-facing Finding object from a TLS category and its 
    associated Nessus findings.

    Args:
        category:
            TLS category identifier.

        findings:
            Nessus findings contained within the
            category.

        definition:
            YAML finding definition.

        evidence_builder:
            Optional callable used to generate evidence statements from the 
            supplied findings.

    Returns:
        Populated Finding object.
    """

    evidence = []

    if evidence_builder:
        evidence = evidence_builder(findings)

    host_count = count_hosts(findings)
    service_count = count_services(findings)
    return Finding(
        id=definition["id"],
        title=definition["title"],
        category=category,
        severity=definition["severity"],
        cvss_score=None,
        instances=len(findings),
        hosts=host_count,
        services=service_count,
        evidence=evidence,
        references=definition.get("references", []),
        commentary=render_finding_counts(
            definition.get("commentary"), host_count, service_count
        ),
        solution=render_finding_counts(
            definition.get("solution"), host_count, service_count
        ),
        affected_plugins=findings,
    )


def build_findings(
    grouped_findings: dict[str, list[PluginFinding]],
    content: dict,
    evidence_builder=None,
) -> list:
    """
    Build Finding objects for all organised categories.

    Args:
        grouped_findings:
            Findings organised by category.

        content:
            Loaded finding definitions.

        evidence_builder:
            Optional callable used to generate evidence statements for findings.

    Returns:
        Generated Finding objects.
    """

    findings: list[Finding] = []

    for category, category_findings in grouped_findings.items():

        if not category_findings:
            continue

        definition = content.get(category)

        if definition is None:
            continue

        findings.append(
            build_finding(
                category=category,
                findings=category_findings,
                definition=definition,
                evidence_builder=evidence_builder,
            )
        )

    return findings