# nessus-organiser

A Python-based framework for transforming raw Nessus vulnerability
data into consultant-facing assessment reports.

Nessus Organiser automates the analysis, categorisation, and report
generation of common vulnerability assessment workstreams, enabling
consultants to convert large volumes of Nessus findings into concise,
review-ready reporting outputs.

Currently supported report types include:

- TLS Reviews
- Patch Management Reviews
- SSH Reviews
- Common findings split across Exposed Services, Web and Windows report tabs
- Internal finding closure reviews

## Installation

Install [uv](https://docs.astral.sh/uv/getting-started/installation/) for your
platform:

**Windows (PowerShell)**

```powershell
powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"
```

**Linux and macOS**

```sh
curl -LsSf https://astral.sh/uv/install.sh | sh
```

If `uv` is not recognised after installation, restart your terminal.

Then install, verify, and update the tool:

```sh
# Install nessus-organiser via uv
uv tool install git+https://github.com/CSpanias/nessus-organiser

# Verify installation
nessus-organiser -h

# Update
uv tool upgrade nessus-organiser
```

## Features

### Nessus Processing

- Combine one or more Nessus (`.nessus`) files in a single report
- Show scan parsing and report-generation progress in interactive terminals
- Extract host, service, plugin, CVSS, and reference information
- Deduplicate findings where appropriate
- Generate reporting statistics automatically
- Generate technical commentary and remediation guidance
- Produce consultant-ready HTML reports with copyable Markdown

Report commands parse XML incrementally, releasing completed hosts and policy
elements instead of retaining the entire XML document. Parsed findings are still
kept in memory for analysis, so very large scans can still require substantial
RAM, especially when an individual host is unusually large.

Each input gets its own progress row showing the file number/path, bytes parsed,
percentage, estimated remaining time, elapsed time, and completed host count.
The byte-based ETA is approximate and appears once enough samples are available;
it estimates parsing, not the subsequent analysis/report-generation work.
After parsing, a `Merging` stage applies cross-file deduplication before the row
receives a completion checkmark. Completed rows remain visible as the next file
starts. As before, progress displays are suppressed in non-interactive output.
The combined report's analysis progress identifies Exposed Services, Web and
Windows findings together because they are analysed in one step.

### Splitting Large Scans

```powershell
nessus-organiser split scan.nessus --size 150
nessus-organiser split scan.nessus --size 100 --output-dir .\upload-chunks
```

`split` creates standalone `.nessus` chunks for upload-limited reporting platforms.
The default size is 150 decimal MB. A safety margin of one percent, capped at one
MB, is reserved, so `--size 150` produces files no larger than 149,000,000 bytes,
including all XML and repeated policy/host metadata.

Complete hosts stay together when possible. Larger hosts are split between
findings, preserving every finding and repeating their full host metadata.
Root/report attributes and scan policy are retained. The input is parsed
incrementally; memory depends on the header and largest host, not the whole scan.
Split-host findings are spooled to disk rather than collected as byte lists.

Outputs are named `<input-stem>_part_0001.nessus`, etc., in a new
`<input-stem>_split` directory beside the input, or in `--output-dir`. Existing
output directories are never overwritten. The destination's parent must exist.
Temporary files are staged beside the destination, requiring space for all chunks
and working buffers. Outputs appear only after the entire scan succeeds.

The command first reads the scan to count hosts, showing byte-based progress.
It then reads the scan again to split it, showing hosts completed, percentage,
and an approximate ETA. Host sizes vary, so the splitting ETA may change.

If the header, host metadata, or a single finding cannot fit, splitting fails
explicitly without publishing partial results. Malformed XML, empty reports,
non-Nessus inputs, and unsupported structures (multiple reports or root elements
after the report) also fail explicitly. The source file is never modified.

### TLS Reviews

- Identify TLS-related vulnerabilities
- Consolidate related findings into root-cause observations
- Include detected cipher types in the weak-cipher commentary
- Group findings, remediation and severity guidance into copyable sections
- Order findings by severity, with SSL before TLS for equally rated findings
- List the associated Nessus plugin IDs under each severity heading
- Copy each severity finding's plugin IDs or justification separately
- Include TLS references in the remediation section
- Include severity justifications for internal assessments
- Preserve plugin 51893's scanner severity for external assessments when it is
  higher than the existing weak-cipher group rating

### Patch Management Reviews

- Identify missing security updates
- Identify unsupported and end-of-life software
- Exclude recognised TLS review plugins from patching and legacy findings
- Calculate vulnerability statistics
- Group findings and remediation into copyable sections
- Include patch management references in the remediation section

### SSH Reviews

- Identify SSH cryptographic hardening weaknesses
- Consolidate related findings into root-cause observations

### Common Findings

- Include recognised common findings in separate Exposed Services, Web and
  Windows tabs in combined reports, omitting tabs without findings
- Copy each finding's commentary and remediation separately, including its
  associated references with the remediation
- Group speculative execution checks into one informational finding
- Preserve Nessus severity for unquoted service paths and pending reboots, with
  guidance for reviewing possible downgrades
- Rate missing HSTS informational internally and retain Nessus severity externally
- Rate detected Telnet services Low with a reviewable severity justification
- Report unencrypted VNC security types from Nessus output and rate them
  Informational with a reviewable downgrade justification

### Finding Closure Reviews

- Suggest internal-scope closure justifications for selected Nessus plugin IDs
- Keep closure decisions subject to manual risk and policy review
- Include each plugin's references alongside its closure justification
- Copy each closure justification without its evidence or references
- Currently recognise plugins 10114 (ICMP Timestamp Request Remote Date
  Disclosure), 10884 (NTP Server Detection), 35371 (DNS hostname.bind
  hostname disclosure), 76474 (SNMP reflection) and 10969 (SNMP Cisco device
  model disclosure) for internal assessments only

### Reporting

- Generate self-contained HTML reports that work offline
- Copy report sections or the complete report as Markdown
- Deduplicate references
- Use curated page titles for bundled references without network access
- Produce reusable reporting outputs
- Generate one tabbed HTML report containing all applicable report types
- Parse each input once when generating all report types

Bundled reference titles are maintained locally. For unrecognised reference
URLs, labels are inferred from the URL rather than fetched from the page.

## Supported Plugin IDs

The tables below list the Nessus plugin IDs recognised by each report module.
TLS, SSH, Exposed Services, Web and Windows findings are driven by explicit
plugin IDs. Patch Management Reviews are primarily keyword-driven, so their
table lists only the IDs that are matched or excluded explicitly rather than
an exhaustive list.

### SSH Reviews

| Plugin IDs | Description |
|------------|-------------|
| 187315 | Terrapin Prefix Truncation Weakness (CVE-2023-48795) |
| 71049 | Weak MAC Algorithms Enabled |
| 153953 | Weak Key Exchange Algorithms Enabled |
| 70658 | CBC Mode Ciphers Enabled |
| 90317 | Weak Algorithms Supported |
| 10882 | Obsolete SSH Protocol Version 1 Supported |

### TLS Reviews

| Plugin IDs | Description |
|------------|-------------|
| 20007, 78447, 78479, 89058, 132676 | Deprecated SSL Support |
| 104743, 157288, 42880 | Deprecated TLS Support |
| 26928, 65821, 42873, 81606, 51893 | Weak Cipher Suites |
| 51192, 57582, 45410, 45411, 15901, 56284 | Invalid Certificate Configuration |
| 35291, 69551, 60108, 86067 | Weak Certificate Cryptography |
| 83875 | Weak Diffie-Hellman Parameters |
| 53360 | Weak Diffie-Hellman Key Validation |
| 31705 | Anonymous Cipher Suites |

### Exposed Services

| Plugin IDs | Description |
|------------|-------------|
| 10281 | Exposed Telnet Service |
| 11819 | TFTP Service Detected |
| 10546, 10547, 10548, 10550, 34022, 41028 | SNMP Information Exposure and Configuration Weaknesses |
| 65792 | VNC Services Supporting Unencrypted Sessions |

### Web

| Plugin IDs | Description |
|------------|-------------|
| 84502 | HTTP Strict Transport Security Not Configured |

### Windows

| Plugin IDs | Description |
|------------|-------------|
| 132101, 302873 | Incomplete Speculative Execution Mitigations |
| 63155 | Unquoted Windows Service Paths |
| 35453 | Windows Update Reboot Required |

### Patch Management Reviews

Patch Management classification matches findings whose synopsis, solution,
plugin output, or description contains the following indicators:

| Field | Indicators |
|-------|------------|
| Synopsis | vendor-supplied security patch; missing security update; missing a security update |
| Solution | apply security update; apply updates; upgrade to; upgrade firmware; apply the appropriate patch; upgrade to the relevant fixed version; update .net core; update to .net core; update asp.net core |
| Plugin Output | fixed version; installed version; the remote host is missing |
| Description | missing security update; missing security updates; missing a security update; security updates |

In addition, the following plugin IDs are matched explicitly:

| Plugin IDs | Description |
|------------|-------------|
| 324932 | 7-Zip <= 26.02 Mark-of-the-Web Bypass (CVE-2026-58052) |
| 134942 | Microsoft Windows Type 1 Font Parsing Remote Code Execution Vulnerability (ADV200006) |
| 128764 | CredSSP Remote Code Execution Vulnerability March 2018 Security Update |
| 134204 | MS15-124: Cumulative Security Update for Internet Explorer (CVE-2015-6161) (3125869) |
| 146272 | SAP BusinessObjects Business Intelligence Platform SSRF Vulnerability (direct check) |
| 90510 | MS16-047: Security Update for SAM and LSAD Remote Protocols (3148527) (Badlock) (uncredentialed check) |

The following IDs are classified as unsupported/end-of-life software:

| Plugin IDs | Description |
|------------|-------------|
| 156103 | Apache Log4j 1.2 JMSAppender Remote Code Execution |
| 156860 | Apache Log4j 1.x Multiple Vulnerabilities |

All IDs listed under TLS Reviews are excluded from Patch Management Reviews,
including plugin 132676. The following IDs are also excluded from patching:

| Plugin IDs | Description |
|------------|-------------|
| 57033 | Microsoft Patch Bulletin Feasibility Check |
| 38153 | Microsoft Windows Summary of Missing Patches |
| 66334 | Patch Report |
| 60119 | Microsoft Windows SMB Share Permissions Enumeration |
| 103569 | Windows Defender Signature Definition Check |
| 278073 | Microsoft Windows 10 22H2 ESU Status Check |
| 136946 | CVE-2017-8529 protection registry key |
| 87252 | MS KB3123040: Improperly Issued Digital Certificates Could Allow Spoofing |
| 87313 | MS KB3119884: Improperly Issued Digital Certificates Could Allow Spoofing |

## Usage

```bash
# Generate a TLS Review
nessus-organiser tls -S internal internal.nessus

# Generate a Patch Management Report
nessus-organiser patching -S internal internal.nessus

# Generate an SSH Report
nessus-organiser ssh -S internal internal.nessus

# Generate one combined report, including common findings and closure review when applicable
nessus-organiser all -S internal internal.nessus

# Combine multiple scans in one report (also supported by individual commands)
nessus-organiser all -S internal scan1.nessus scan2.nessus

# Exclude findings affecting the testing VM (repeat --exclude for more IPs)
nessus-organiser all -S internal --exclude 192.0.2.10 internal.nessus

# Generate only a closure review
nessus-organiser closure -S internal internal.nessus

# List supported plugin IDs for every module
nessus-organiser --list-plugin-ids

# List plugin IDs for a single module
nessus-organiser ssh --list-plugin-ids
nessus-organiser tls --list-plugin-ids
nessus-organiser patching --list-plugin-ids
nessus-organiser closure --list-plugin-ids
```

`-S` / `--scope` is required for every scan command and must be either
`internal` or `external`. The closure report contains suggestions for
manual review, not automatic changes to findings. Plugins 10114, 10884, 35371,
76474 and 10969 have internal justifications only; no external closure
suggestions are generated for them. A closure report is created only when a rule
applies to the selected scope and at least one matching plugin is found.

Patch Management reports show severity distribution for all vulnerabilities
in the overview, with separate distributions for unsupported software and
missing security patches in their respective finding sections.

Use `--exclude IP` to omit all findings for a host IP from a scan. The option
can be repeated and matches either the Nessus report host name or its
`host-ip` property.

All report commands accept multiple scan files. When a host, plugin, port and
protocol appear in more than one file, entries from the first supplied file
are retained and later duplicates are omitted. Different ports and protocols
are retained, as are entries without a host or plugin ID. Review scan order
when overlapping entries contain different evidence or severity.

Reports are created in a `nessus-organiser` directory under the current
working directory. Filenames include the local date and time, for example
`tls-review-20261123-215356.html`. Runs never overwrite existing
reports, including if filenames collide. A report and its summary are
omitted without a message when there are no applicable findings. A message is
shown when no closure rules are defined for the selected scope.

The `all` command writes one `nessus-review-<timestamp>.html` with separate tabs
for report types that have findings. Individual commands continue to write their
own reports. Tabs and copy controls work offline.

Each input file must be a complete `.nessus` XML export; concatenating files
does not produce valid XML.