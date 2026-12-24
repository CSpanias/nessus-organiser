"""
nessus_organiser.reporting.markdown

Build Markdown for report content and clipboard copying.
"""

import re

from typing import NamedTuple
from urllib.parse import unquote, urlsplit

from nessus_organiser.models.finding import Finding

_LIST_ITEM_PATTERN = re.compile(r"^(\s*)([-*+]|\d+[.)])\s+(.*)$")
_HEADING_PATTERN = re.compile(r"^#{1,6}\s+")
_CODE_FENCE_PATTERN = re.compile(r"^\s*(`{3}|~{3})")
_REFERENCE_LABELS = {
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
    "https://support.microsoft.com/en-gb/topic/microsoft-security-advisory-update-for-disabling-rc4-479fd6f0-c7b5-0671-975b-c45c3f2c0540#ID0EFR":
        "Microsoft - Microsoft security advisory: Update for disabling RC4",
    "https://freakattack.com/":
        "FREAK Attack - Tracking the FREAK Attack",
    "https://docs.microsoft.com/en-us/security-updates/securitybulletins/2015/ms15-055":
        "Microsoft - Microsoft Security Bulletin MS15-055 - Important",
    "https://weakdh.org/sysadmin.html":
        "WeakDH - Guide to Deploying Diffie-Hellman for TLS",
    "https://www.tenable.com/plugins/nessus/53360":
        "Tenable - SSL Server Accepts Weak Diffie-Hellman Keys",
    "https://www.zenarmor.com/docs/network-security-tutorials/best-practices-for-ssl-tls-implementation#discovering-phase-for-ssltls-certificate":
        "Zenarmor - SSL/TLS Implementation Best Practices: Core Phases",
    "https://owasp.org/www-project-web-security-testing-guide/v41/4-Web_Application_Security_Testing/09-Testing_for_Weak_Cryptography/01-Testing_for_Weak_SSL_TLS_Ciphers_Insufficient_Transport_Layer_Protection":
        "OWASP - Testing for Weak SSL TLS Ciphers Insufficient Transport Layer Protection",
    "https://wiki.openssl.org/index.php/SSL_and_TLS_Protocols#:~:text=aNULL":
        "OpenSSL - SSL and TLS Protocols",
    "https://nvd.nist.gov/vuln/detail/CVE-2009-3555":
        "NIST - CVE-2009-3555",
    "https://www.tenable.com/plugins/nessus/51893":
        "Tenable - OpenSSL SSL_OP_NETSCAPE_REUSE_CIPHER_CHANGE_BUG Ciphersuite Disabled Cipher Issue",
    "https://terrapin-attack.com/":
        "Terrapin Attack",
    "https://datatracker.ietf.org/doc/html/rfc9142":
        "IETF - RFC 9142: Key Exchange (KEX) Method Updates and Recommendations for Secure Shell (SSH)",
    "https://www.virtuesecurity.com/kb/ssh-weak-key-exchange-algorithms-enabled/":
        "Virtue Security - SSH Weak Key Exchange Algorithms Enabled",
    "https://www.rfc-editor.org/rfc/rfc8732.html#name-deprecated-algorithms":
        "RFC Editor - RFC 8732: Generic Security Service Application Program Interface (GSS-API) Key Exchange with SHA-2",
    "https://wiki.mozilla.org/Security/Guidelines/OpenSSH#OpenSSH_server":
        "Mozilla - Security/Guidelines/OpenSSH",
    "http://www.openssh.com":
        "OpenSSH - OpenSSH",
    "https://csrc.nist.gov/pubs/sp/800/40/r4/final":
        "NIST - Guide to Enterprise Patch Management Planning: Preventive Maintenance for Technology",
    "https://www.ncsc.gov.uk/collection/vulnerability-management":
        "NCSC - Vulnerability management",
    "https://www.cisa.gov/news-events/news/understanding-patches-and-software-updates":
        "CISA - Understanding Patches and Software Updates",
    "https://www.tenable.com/plugins/nessus/10884":
        "Tenable - Network Time Protocol (NTP) Server Detection",
    "https://www.tenable.com/plugins/nessus/10114":
        "Tenable - ICMP Timestamp Request Remote Date Disclosure",
    "https://www.rfc-editor.org/rfc/rfc792":
        "RFC Editor - RFC 792: Internet Control Message Protocol",
    "https://www.tenable.com/plugins/nessus/35371":
        "Tenable - DNS Server hostname.bind Map Hostname Disclosure",
    "https://www.tenable.com/plugins/nessus/76474":
        "Tenable - SNMP GETBULK Reflection Denial of Service",
    "https://www.tenable.com/plugins/nessus/10969":
        "Tenable - SNMP Cisco Device Model Disclosure",
    "https://www.rfc-editor.org/rfc/rfc4892":
        "RFC Editor - RFC 4892: Requirements for a Mechanism Identifying a Name Server Instance",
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
    "https://docs.specterops.io/ghostpack-docs/SharpUp-mdx/checks/unquotedservicepath":
        "SpecterOps - Unquoted Service Path",
    "https://github.com/VectorBCO/windows-path-enumerate/":
        "VectorBCO - Windows-Path-Enumerate",
    "https://docs.microsoft.com/en-us/windows/deployment/update/waas-restart":
        "Microsoft - Manage device restarts after updates",
    "https://www.ncsc.gov.uk/collection/secure-system-administration/protect-your-administration-interfaces":
        "NCSC - Secure system administration",
    "https://www.ncsc.gov.uk/blog-post/protect-your-management-interfaces":
        "NCSC - Protect your management interfaces",
    "https://datatracker.ietf.org/doc/html/rfc854":
        "IETF - Telnet Protocol Specification",
    "https://datatracker.ietf.org/doc/html/rfc4251":
        "IETF - The Secure Shell (SSH) Protocol Architecture",
    "https://www.geeksforgeeks.org/computer-networks/difference-ssh-telnet/":
        "GG - Difference between SSH and Telnet",
    "https://www.ibm.com/docs/en/i/7.4.0?topic=server-securing-tftp":
        "IBM - Securing the TFTP server",
    "https://www.cisa.gov/news-events/alerts/2017/06/05/reducing-risk-snmp-abuse":
        "CISA - Reducing the Risk of SNMP Abuse",
    "https://www.cisco.com/c/en/us/support/docs/ip/simple-network-management-protocol-snmp/20370-snmpsecurity-20370.html":
        "Cisco - Secure Simple Network Management Protocol",
    "https://discover.realvnc.com/what-is-vnc-remote-access-technology":
        "RealVNC - All you need to know about VNC remote access technology",
    "https://vnc.com/vnc-authentication-methods":
        "VNC - VNC Authentication Methods: Which Servers and Viewers Support Which",
}
_REFERENCE_COMPANIES = {
    "apache.org": "Apache",
    "cisa.gov": "CISA",
    "eitca.org": "EITCA",
    "gov.uk": "UK Government",
    "ietf.org": "IETF",
    "mozilla.org": "Mozilla",
    "nist.gov": "NIST",
    "owasp.org": "OWASP",
    "rfc-editor.org": "RFC Editor",
    "tenable.com": "Tenable",
    "microsoft.com": "Microsoft",
    "ncsc.gov.uk": "NCSC",
    "nginx.org": "NGINX",
    "nartac.com": "Nartac",
    "oneuptime.com": "OneUptime",
    "openssh.com": "OpenSSH",
    "openssl.org": "OpenSSL",
    "virtuesecurity.com": "Virtue Security",
    "zenarmor.com": "Zenarmor",
}
_REFERENCE_ACRONYMS = {
    "api": "API",
    "cve": "CVE",
    "dh": "DH",
    "http": "HTTP",
    "iis": "IIS",
    "rc4": "RC4",
    "ssl": "SSL",
    "sslstream": "SSLStream",
    "ssh": "SSH",
    "tls": "TLS",
}


class ReportSections(NamedTuple):
    title: str
    overview: str
    commentary: list[tuple[Finding, str]]
    remediation_introduction: str
    remediation: list[tuple[Finding, str]]
    references: str


def escape_markdown_text(value: str) -> str:
    """Keep scanner-provided text literal in Markdown output."""
    value = " ".join(value.splitlines())
    return re.sub(r"([\\`*_{}\[\]()#+.!|<>-])", r"\\\1", value)


def format_reference(reference: str) -> str:
    """Render a reference with a publisher and readable title."""
    label = _REFERENCE_LABELS.get(reference)
    if label is None:
        parsed = urlsplit(reference)
        hostname = (parsed.hostname or "").lower().removeprefix("www.")
        if hostname == "github.com":
            owner = parsed.path.strip("/").split("/", 1)[0].lower()
            company = "Microsoft" if owner == "microsoft" else owner.title()
        else:
            matches = [
                (domain, name) for domain, name in _REFERENCE_COMPANIES.items()
                if hostname == domain or hostname.endswith(f".{domain}")
            ]
            company = max(matches, key=lambda match: len(match[0]))[1] if matches else (
                hostname.rsplit(".", 2)[-2].replace("-", " ").title()
                if "." in hostname else hostname.title()
            )

        slug = unquote(parsed.path.rstrip("/").rsplit("/", 1)[-1])
        slug = re.sub(r"\.(?:html?|php)$", "", slug, flags=re.IGNORECASE)
        title = " ".join(
            _REFERENCE_ACRONYMS.get(word.lower(), word.capitalize())
            for word in re.split(r"[_-]+", slug)
            if word
        ) or "Home"
        label = f"{company} - {title}"

    return f"[{label}]({reference})"


def _reflow_markdown(text: str | None) -> str:
    """Normalise hard-wrapped prose into flowing paragraphs."""

    if not text:
        return ""

    lines = text.splitlines()

    output: list[str] = []
    paragraph: list[str] = []
    list_item: dict | None = None
    in_fence = False

    def flush_paragraph() -> None:
        if paragraph:
            output.append(" ".join(paragraph))
            paragraph.clear()

    def flush_list_item() -> None:
        nonlocal list_item
        if list_item is not None:
            output.append(list_item["text"])
            list_item = None

    for line in lines:

        if _CODE_FENCE_PATTERN.match(line):
            flush_paragraph()
            flush_list_item()
            in_fence = not in_fence
            output.append(line.rstrip())
            continue

        if in_fence:
            output.append(line.rstrip())
            continue

        stripped = line.strip()

        if not stripped:
            flush_paragraph()
            flush_list_item()
            output.append("")
            continue

        if _HEADING_PATTERN.match(stripped):
            flush_paragraph()
            flush_list_item()
            output.append(stripped)
            continue

        list_match = _LIST_ITEM_PATTERN.match(line)
        if list_match:

            indent = len(list_match.group(1))
            marker = list_match.group(2)
            content = list_match.group(3)

            flush_paragraph()
            flush_list_item()

            list_item = {
                "indent": indent,
                "text": f"{' ' * indent}{marker} {content.strip()}",
            }
            continue

        if list_item is not None:

            line_indent = len(line) - len(line.lstrip(" "))

            if line_indent > list_item["indent"]:
                list_item["text"] += " " + stripped
            else:
                flush_list_item()
                paragraph.append(stripped)

            continue

        paragraph.append(stripped)

    flush_paragraph()
    flush_list_item()

    return "\n".join(output)


def _append_severity_table(
    output: list[str],
    distribution: list[tuple[str, int, float]],
    percentage_scope: str,
) -> None:
    if not any(count for _, count, _ in distribution):
        return

    output.append(
        f"| Severity | Count | Percentage of {percentage_scope} |"
    )
    output.append("|----------|------:|-----------------------------:|")

    for severity, count, percentage in distribution:
        if count:
            output.append(f"| {severity} | {count:,} | {percentage}% |")

    output.append("")


def build_report_sections(
    findings: list[Finding],
    title: str,
    introduction: str | None = None,
    remediation_introduction: str | None = None,
    statistics: dict | None = None,
    ithc: bool = False,
) -> ReportSections:
    """
    Build the shared Markdown sections used by report renderers.

    Args:
        findings:
            Consultant-facing findings to include in
            the report.

        title:
            Report title.

        introduction:
            Optional introductory text displayed before
            the finding sections.

        remediation_introduction:
            Optional introductory text displayed before
            the remediation sections.

        statistics:
            Optional assessment statistics displayed within the report. These 
            may include patching and legacy vulnerability counts, severity 
            distributions, and other summary information generated from the 
            identified findings.
    """

    overview: list[str] = []
    commentary_sections: list[tuple[Finding, str]] = []
    remediation_sections: list[tuple[Finding, str]] = []

    references = set()

    #---------------------------------------------------------------------------
    # Finding Introduction Section
    #---------------------------------------------------------------------------
    if introduction:
        overview.append(_reflow_markdown(introduction))
        overview.append("")

    #---------------------------------------------------------------------------
    # Overview Table
    #---------------------------------------------------------------------------
    if statistics:

        severity_distribution = statistics.get("severity_distribution", [])
        if any(count for _, count, _ in severity_distribution):
            overview.append(
                "The table below summarises the CVSSv3 severity "
                "distribution across all identified vulnerabilities:"
            )
            overview.append("")
            _append_severity_table(
                overview,
                severity_distribution,
                "Total Vulnerabilities",
            )

        # Assessment Summary Table
        overview.append(
            "The assessment summary below shows the identified "
            "patch-management-related vulnerabilities across the assessed "
            "environment:"
        )
        overview.append("")

        overview.append(
            "| Metric | Unique host/plugin pairs | Unique service instances |"
        )
        overview.append("|--------|-------------------------:|------------------------:|")

        overview.append(
            f"| Legacy Vulnerabilities | "
            f"{statistics['summary']['legacy_vulnerabilities']:,} | "
            f"{statistics['summary']['legacy_finding_instances']:,} |"
        )

        overview.append(
            f"| Patch Vulnerabilities | "
            f"{statistics['summary']['patch_vulnerabilities']:,} | "
            f"{statistics['summary']['patch_finding_instances']:,} |"
        )

        overview.append(
            f"| Total Vulnerabilities | "
            f"{statistics['summary']['total_vulnerabilities']:,} | "
            f"{statistics['summary']['total_finding_instances']:,} |"
        )

        overview.append("")
        overview.append(
            "**Note**: Unique host/plugin pairs are deduplicated by host and "
            "Nessus plugin ID. A finding detected on multiple ports of the "
            "same host is counted once in that column. Unique service instances "
            "count each host, plugin ID, port and protocol combination once, "
            "even if it appears multiple times in the scan."
        )
        overview.append("")
    

    for finding in findings:
        commentary_output: list[str] = []

        #-----------------------------------------------------------------------
        # Vulnerability Title Section
        #-----------------------------------------------------------------------
        commentary_output.append(f"### {finding.title}")
        commentary_output.append("")

        #-----------------------------------------------------------------------
        # Vulnerability Evidence Section
        #-----------------------------------------------------------------------
        if finding.commentary_evidence:

            commentary_output.append(_reflow_markdown(finding.commentary_evidence))
            commentary_output.append("")

        if finding.commentary:

            commentary_output.append(_reflow_markdown(finding.commentary))
            commentary_output.append("")

        #-----------------------------------------------------------------------
        # ITHC STATISTICS
        #-----------------------------------------------------------------------

        if ithc and finding.category == "unsupported_software":
            legacy_count = statistics["summary"]["legacy_vulnerabilities"]
            instance_label = "instance" if legacy_count == 1 else "instances"

            commentary_output.append(
                "For ITHC reporting purposes, unsupported software findings "
                "associated with High and Critical severity vulnerabilities "
                "require particular consideration, as unresolved issues may "
                "need to be addressed through the organisation's remediation "
                "activities or documented within a Remediation Action Plan. "
                f"Of the {legacy_count:,} unsupported software {instance_label} "
                "identified during testing, "
                f"{statistics['high_risk']['legacy_vulnerabilities']:,} "
                "had a CVSSv3 base score of 7.0 or greater. These findings "
                "relate to software that no longer receives vendor security "
                "updates, increasing the risk that affected systems remain "
                "exposed to known and future vulnerabilities."
            )

            commentary_output.append("")

        if ithc and finding.category == "missing_security_patches":
            high_risk_count = statistics["high_risk"]["patch_vulnerabilities"]
            instance_label = "instance" if high_risk_count == 1 else "instances"

            commentary_output.append(
                "ITHC guidance requires organisations to demonstrate how "
                "identified High and Critical severity vulnerabilities have "
                "been remediated or are being managed through a documented "
                "remediation plan. Analysis of the identified missing security "
                "updates found that "
                f"{high_risk_count:,} vulnerability {instance_label} "
                "had a CVSSv3 base score of 7.0 or "
                "greater. These vulnerabilities represent the highest-risk "
                "subset of the identified patching issues and should be "
                "prioritised for remediation to reduce exposure to publicly "
                "known attack techniques and vendor-addressed security "
                "weaknesses."
            )

            commentary_output.append("")

        if statistics and finding.category == "unsupported_software":
            _append_severity_table(
                commentary_output,
                statistics.get("legacy_severity_distribution", []),
                "Legacy Vulnerabilities",
            )

        if statistics and finding.category == "missing_security_patches":
            _append_severity_table(
                commentary_output,
                statistics.get("patch_severity_distribution", []),
                "Patch Vulnerabilities",
            )

        #-----------------------------------------------------------------------
        # Legacy Frequency Table
        #-----------------------------------------------------------------------
        if finding.category == "unsupported_software":

            commentary_output.append(
                "The following table shows the most frequently identified "
                "unsupported software components, alongside their associated "
                "CVSSv3 base scores and the percentage each represents of the "
                "total unsupported software findings identified during testing:"
            )
            commentary_output.append("")

            commentary_output.append("| Vulnerability | CVSSv3 | Count | Percentage |")
            commentary_output.append("|---------------|-------:|-------|-----------:|")

            for name, cvss, count, percentage in (statistics["top_legacy_findings"]):

                safe_name = escape_markdown_text(str(name))
                score = cvss if cvss is not None else "N/A"
                commentary_output.append(f"| {safe_name} | {score} | {count:,} | {percentage}% |")

            commentary_output.append("")

        #-----------------------------------------------------------------------
        # Patching Frequency Table
        #-----------------------------------------------------------------------
        if finding.category == "missing_security_patches":

            commentary_output.append(
                "The following table shows the most frequently identified "
                "missing security updates, alongside their associated CVSSv3 "
                "base scores and the percentage each represents of the total "
                "patching vulnerabilities identified during testing:"
            )
            commentary_output.append("")
    
            commentary_output.append("| Vulnerability | CVSSv3 | Count | Percentage |")
            commentary_output.append("|---------------|-------:|-------|-----------:|")
    
            for name, cvss, count, percentage in (statistics["top_patch_findings"]):
    
                safe_name = escape_markdown_text(str(name))
                score = cvss if cvss is not None else "N/A"
                commentary_output.append(f"| {safe_name} | {score} | {count:,} | {percentage}% |")
    
            commentary_output.append("")

        references.update(finding.references)
        commentary_sections.append((finding, "\n".join(commentary_output).strip()))

    #---------------------------------------------------------------------------
    # Remediation Section
    #---------------------------------------------------------------------------
    for finding in findings:

        if not finding.solution:
            continue

        remediation_sections.append((
            finding,
            f"### {finding.title}\n\n{_reflow_markdown(finding.solution)}",
        ))

    reference_output: list[str] = []
    if references:
        for reference in sorted(references):
            reference_output.append(f"- {format_reference(reference)}")

    return ReportSections(
        title=title,
        overview="\n".join(overview).strip(),
        commentary=commentary_sections,
        remediation_introduction=_reflow_markdown(remediation_introduction),
        remediation=remediation_sections,
        references="\n".join(reference_output),
    )


def format_markdown(sections: ReportSections) -> str:
    output = [f"# {sections.title}"]
    if sections.overview:
        output.append(sections.overview)
    output.extend(text for _, text in sections.commentary)
    if sections.remediation or sections.remediation_introduction:
        output.append("# Remediation")
        if sections.remediation_introduction:
            output.append(sections.remediation_introduction)
        output.extend(text for _, text in sections.remediation)
    if sections.references:
        output.extend(["# References", sections.references])
    return "\n\n".join(output) + "\n"
