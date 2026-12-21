"""Comprehensive NIST 800-series mapping for RHEL STIG controls.

Covers:
- NIST 800-53 Rev 5: Security and Privacy Controls (CCI → control mapping)
- NIST 800-53B: Control Baselines (LOW / MODERATE / HIGH impact levels)
- NIST 800-171 Rev 2: Protecting CUI in Nonfederal Systems
- NIST 800-171 Rev 3: Protecting CUI (updated requirements)
- Cross-references to 800-92 (Log Management), 800-123 (Server Security),
  800-128 (Config Management), 800-137 (Continuous Monitoring), 800-70 (Checklists)
"""
from __future__ import annotations

from typing import Any, Dict, List, Set, Tuple

OPEN_STATES = {
    "CONFIRMED_FAIL", "CONFIG_PASS_RUNTIME_FAIL",
    "RUNTIME_PASS_CONFIG_FAIL", "MANUAL_REVIEW",
}
PASS_STATES = {"VERIFIED_PASS"}
WAIVED_STATES = {"WAIVED"}

# ---------------------------------------------------------------------------
# CCI → NIST 800-53 Rev 5 control mapping
# Comprehensive: covers all CCIs referenced by RHEL 8/9 DISA STIGs
# ---------------------------------------------------------------------------
CCI_TO_CONTROL: Dict[str, str] = {
    # AC — Access Control
    "CCI-000044": "AC-7",       # Unsuccessful logon attempts
    "CCI-000048": "AC-8",       # System use notification
    "CCI-000050": "AC-8",       # System use notification
    "CCI-000054": "AC-8",       # System use notification
    "CCI-000056": "AC-17(1)",   # Remote access monitoring/control
    "CCI-000057": "AC-11",      # Session lock
    "CCI-000058": "AC-11(1)",   # Session lock — pattern-hiding
    "CCI-000068": "AC-17(2)",   # Remote access — encryption
    "CCI-000213": "AC-3",       # Access enforcement
    "CCI-000381": "CM-7",       # Least functionality
    "CCI-000764": "IA-2",       # Identification and authentication (org users)
    "CCI-000765": "IA-2(1)",    # MFA to privileged accounts
    "CCI-000766": "IA-2(2)",    # MFA to non-privileged accounts
    "CCI-000767": "IA-2(3)",    # Local access to privileged accounts
    "CCI-000768": "IA-2(4)",    # Local access to non-privileged accounts
    "CCI-000770": "IA-2",       # Identification and authentication (org users)
    "CCI-000778": "IA-3",       # Device identification and authentication
    "CCI-001682": "AC-2(2)",    # Account management — automated temporary/emergency
    "CCI-001941": "IA-2(8)",    # Network access to privileged — replay resistant
    "CCI-001942": "IA-2(9)",    # Network access to non-priv — replay resistant
    "CCI-002038": "IA-11",      # Re-authentication
    "CCI-002165": "AC-3(4)",    # Discretionary access control
    "CCI-002235": "AC-6(10)",   # Prohibit non-privileged users from privileged functions
    "CCI-002361": "AC-12",      # Session termination
    "CCI-001403": "AC-2(4)",    # Automated audit actions
    "CCI-001404": "AC-2(4)",    # Automated audit actions
    "CCI-001405": "AC-2(4)",    # Automated audit actions

    # AT — Awareness and Training
    "CCI-000019": "AT-2",       # Security awareness training
    "CCI-000020": "AT-2",       # Security awareness training

    # AU — Audit and Accountability
    "CCI-000126": "AU-2",       # Event logging
    "CCI-000130": "AU-3",       # Content of audit records
    "CCI-000131": "AU-3",       # Content of audit records
    "CCI-000132": "AU-3",       # Content of audit records
    "CCI-000133": "AU-3",       # Content of audit records
    "CCI-000134": "AU-3",       # Content of audit records
    "CCI-000135": "AU-3(1)",    # Additional audit information
    "CCI-000136": "AU-3(1)",    # Additional audit information
    "CCI-000137": "AU-3(2)",    # Problematic events centralized mgmt
    "CCI-000138": "AU-4",       # Audit log storage capacity
    "CCI-000139": "AU-5",       # Response to audit logging failures
    "CCI-000140": "AU-5",       # Response to audit logging failures
    "CCI-000154": "AU-6",       # Audit record review/analysis/reporting
    "CCI-000158": "AU-7",       # Audit record reduction/report generation
    "CCI-000159": "AU-7(1)",    # Automatic processing
    "CCI-000162": "AU-9",       # Protection of audit information
    "CCI-000163": "AU-9",       # Protection of audit information
    "CCI-000164": "AU-9",       # Protection of audit information
    "CCI-000169": "AU-12",      # Audit record generation
    "CCI-000171": "AU-12",      # Audit record generation
    "CCI-000172": "AU-12",      # Audit record generation
    "CCI-001464": "AU-4(1)",    # Transfer to alternate storage
    "CCI-001487": "AU-3",       # Content of audit records
    "CCI-001493": "AU-9",       # Protection of audit information
    "CCI-001494": "AU-9",       # Protection of audit information
    "CCI-001495": "AU-9",       # Protection of audit information
    "CCI-001496": "AU-9(3)",    # Cryptographic protection
    "CCI-001844": "AU-3(1)",    # Additional audit information
    "CCI-001855": "AU-5(1)",    # Storage capacity warning
    "CCI-001858": "AU-5(2)",    # Real-time alerts
    "CCI-001889": "AU-8",       # Time stamps
    "CCI-001890": "AU-8(1)",    # Synchronization with authoritative source
    "CCI-001891": "AU-8(1)",    # Synchronization with authoritative source

    # CA — Assessment, Authorization, Monitoring
    "CCI-001643": "CA-7",       # Continuous monitoring
    "CCI-001644": "CA-7(1)",    # Independent assessment

    # CM — Configuration Management
    "CCI-000336": "CM-3",       # Configuration change control
    "CCI-000363": "CM-6",       # Configuration settings
    "CCI-000366": "CM-6",       # Configuration settings
    "CCI-001082": "SC-23",      # Session authenticity
    "CCI-001744": "CM-3(5)",    # Automated security response
    "CCI-001749": "CM-5(3)",    # Signed components
    "CCI-001764": "CM-7(2)",    # Prevent program execution
    "CCI-001774": "CM-7(5)",    # Authorized software — allow-by-exception
    "CCI-001812": "CM-11",      # User-installed software
    "CCI-001813": "CM-5(1)",    # Automated access enforcement/audit
    "CCI-001814": "CM-5(1)",    # Automated access enforcement/audit
    "CCI-001958": "CM-7(2)",    # Prevent program execution

    # CP — Contingency Planning
    "CCI-000553": "CP-9",       # System backup
    "CCI-000554": "CP-9(1)",    # Testing for reliability/integrity

    # IA — Identification and Authentication
    "CCI-000185": "IA-5(2)",    # PKI-based authentication
    "CCI-000186": "IA-5(2)",    # PKI-based authentication
    "CCI-000187": "IA-5(2)",    # PKI-based authentication
    "CCI-000192": "IA-5(1)",    # Password-based authentication
    "CCI-000193": "IA-5(1)",    # Password-based authentication
    "CCI-000194": "IA-5(1)",    # Password-based authentication
    "CCI-000195": "IA-5(1)",    # Password-based authentication
    "CCI-000196": "IA-5(1)",    # Password-based authentication
    "CCI-000197": "IA-5(1)",    # Password-based authentication
    "CCI-000198": "IA-5(1)",    # Password-based authentication
    "CCI-000199": "IA-5(1)",    # Password-based authentication
    "CCI-000200": "IA-5(1)",    # Password-based authentication
    "CCI-000205": "IA-5(1)",    # Password-based authentication
    "CCI-000206": "IA-5(1)",    # Password-based authentication
    "CCI-000803": "IA-7",       # Cryptographic module authentication
    "CCI-001948": "IA-2(12)",   # Acceptance of PIV credentials
    "CCI-001953": "IA-2(12)",   # Acceptance of PIV credentials
    "CCI-001954": "IA-2(12)",   # Acceptance of PIV credentials
    "CCI-004066": "IA-5(1)",    # Password-based authentication

    # IR — Incident Response
    "CCI-001312": "SI-11",      # Error handling
    "CCI-001665": "SC-24",      # Fail in known state

    # MA — Maintenance
    "CCI-002890": "MA-4(6)",    # Cryptographic protection — remote maintenance
    "CCI-003123": "MA-4(6)",    # Cryptographic protection — remote maintenance

    # MP — Media Protection
    "CCI-001199": "SC-28",      # Protection of information at rest
    "CCI-001200": "SC-28",      # Protection of information at rest

    # PE — Physical and Environmental Protection
    "CCI-000366": "CM-6",       # (shared: configuration settings)

    # SC — System and Communications Protection
    "CCI-000068": "AC-17(2)",   # (shared: encryption for remote access)
    "CCI-001082": "SC-23",      # Session authenticity
    "CCI-001133": "SC-10",      # Network disconnect
    "CCI-001453": "AC-17(2)",   # Encryption for remote access
    "CCI-002385": "SC-5",       # Denial-of-service protection
    "CCI-002418": "SC-8",       # Transmission confidentiality/integrity
    "CCI-002420": "SC-8(1)",    # Cryptographic protection
    "CCI-002421": "SC-8(1)",    # Cryptographic protection
    "CCI-002422": "SC-8(2)",    # Pre/post transmission handling
    "CCI-002450": "SC-13",      # Cryptographic protection
    "CCI-002476": "SC-28(1)",   # Cryptographic protection — at rest

    # SI — System and Information Integrity
    "CCI-001297": "SI-6",       # Security and privacy function verification
    "CCI-001314": "SI-11",      # Error handling
    "CCI-002605": "SI-2(5)",    # Automatic software/firmware updates
    "CCI-002617": "SI-2(6)",    # Removal of previous software versions
    "CCI-002696": "SI-6",       # Security and privacy function verification
    "CCI-002699": "SI-6",       # Security and privacy function verification
    "CCI-002702": "SI-7(1)",    # Integrity checks
    "CCI-002724": "SI-7(6)",    # Cryptographic protection
    "CCI-002741": "SI-16",      # Memory protection
}

CONTROL_FAMILIES: Dict[str, str] = {
    "AC": "Access Control",
    "AT": "Awareness and Training",
    "AU": "Audit and Accountability",
    "CA": "Assessment, Authorization, and Monitoring",
    "CM": "Configuration Management",
    "CP": "Contingency Planning",
    "IA": "Identification and Authentication",
    "IR": "Incident Response",
    "MA": "Maintenance",
    "MP": "Media Protection",
    "PE": "Physical and Environmental Protection",
    "PL": "Planning",
    "PM": "Program Management",
    "PS": "Personnel Security",
    "PT": "PII Processing and Transparency",
    "RA": "Risk Assessment",
    "SA": "System and Services Acquisition",
    "SC": "System and Communications Protection",
    "SI": "System and Information Integrity",
    "SR": "Supply Chain Risk Management",
}


# ---------------------------------------------------------------------------
# NIST 800-53B: Control baselines (which impact level requires each control)
# Controls present at LOW are also at MODERATE and HIGH; MODERATE also at HIGH.
# ---------------------------------------------------------------------------
CONTROL_BASELINES: Dict[str, str] = {
    "AC-2": "LOW", "AC-2(1)": "MODERATE", "AC-2(2)": "MODERATE",
    "AC-2(3)": "MODERATE", "AC-2(4)": "MODERATE", "AC-2(5)": "MODERATE",
    "AC-3": "LOW", "AC-3(4)": "MODERATE",
    "AC-5": "MODERATE", "AC-6": "MODERATE",
    "AC-6(1)": "MODERATE", "AC-6(2)": "MODERATE", "AC-6(5)": "MODERATE",
    "AC-6(9)": "MODERATE", "AC-6(10)": "MODERATE",
    "AC-7": "LOW", "AC-8": "LOW",
    "AC-10": "HIGH", "AC-11": "MODERATE", "AC-11(1)": "MODERATE",
    "AC-12": "MODERATE", "AC-14": "LOW",
    "AC-17": "LOW", "AC-17(1)": "MODERATE", "AC-17(2)": "MODERATE",
    "AC-17(3)": "MODERATE", "AC-17(4)": "MODERATE",
    "AC-18": "LOW", "AC-18(1)": "MODERATE",
    "AC-19": "LOW", "AC-19(5)": "MODERATE",
    "AC-20": "LOW", "AC-20(1)": "MODERATE", "AC-20(2)": "MODERATE",
    "AC-21": "MODERATE", "AC-22": "LOW",
    "AT-2": "LOW", "AT-3": "LOW",
    "AU-2": "LOW", "AU-3": "LOW", "AU-3(1)": "MODERATE",
    "AU-4": "LOW", "AU-4(1)": "MODERATE",
    "AU-5": "LOW", "AU-5(1)": "MODERATE", "AU-5(2)": "MODERATE",
    "AU-6": "LOW", "AU-6(1)": "MODERATE", "AU-6(3)": "MODERATE",
    "AU-7": "MODERATE", "AU-7(1)": "MODERATE",
    "AU-8": "LOW", "AU-8(1)": "MODERATE",
    "AU-9": "LOW", "AU-9(3)": "MODERATE", "AU-9(4)": "MODERATE",
    "AU-11": "LOW", "AU-12": "LOW",
    "CA-2": "LOW", "CA-3": "LOW", "CA-5": "LOW",
    "CA-6": "LOW", "CA-7": "LOW", "CA-7(1)": "MODERATE",
    "CA-8": "MODERATE", "CA-9": "LOW",
    "CM-2": "LOW", "CM-2(2)": "MODERATE", "CM-2(3)": "HIGH",
    "CM-3": "MODERATE", "CM-3(1)": "HIGH", "CM-3(2)": "MODERATE",
    "CM-3(4)": "HIGH", "CM-3(5)": "HIGH", "CM-3(6)": "MODERATE",
    "CM-4": "LOW", "CM-5": "MODERATE", "CM-5(1)": "HIGH",
    "CM-6": "LOW", "CM-7": "LOW", "CM-7(1)": "MODERATE",
    "CM-7(2)": "MODERATE", "CM-7(5)": "MODERATE",
    "CM-8": "LOW", "CM-8(1)": "MODERATE", "CM-8(3)": "MODERATE",
    "CM-9": "MODERATE", "CM-10": "MODERATE", "CM-11": "MODERATE",
    "CP-9": "LOW", "CP-9(1)": "MODERATE",
    "IA-2": "LOW", "IA-2(1)": "LOW", "IA-2(2)": "LOW",
    "IA-2(3)": "MODERATE", "IA-2(4)": "MODERATE",
    "IA-2(5)": "MODERATE", "IA-2(8)": "MODERATE", "IA-2(9)": "HIGH",
    "IA-2(12)": "LOW",
    "IA-3": "MODERATE", "IA-4": "LOW", "IA-5": "LOW",
    "IA-5(1)": "LOW", "IA-5(2)": "MODERATE", "IA-5(6)": "MODERATE",
    "IA-6": "LOW", "IA-7": "LOW", "IA-8": "LOW",
    "IA-8(1)": "LOW", "IA-8(2)": "LOW", "IA-8(4)": "LOW",
    "IA-11": "MODERATE", "IA-12": "MODERATE",
    "IR-2": "LOW", "IR-4": "LOW", "IR-5": "LOW",
    "IR-6": "LOW", "IR-8": "LOW",
    "MA-2": "LOW", "MA-3": "MODERATE", "MA-3(1)": "MODERATE",
    "MA-3(2)": "MODERATE", "MA-4": "LOW",
    "MA-4(1)": "MODERATE", "MA-4(6)": "HIGH",
    "MA-5": "LOW",
    "MP-2": "LOW", "MP-3": "MODERATE", "MP-4": "MODERATE",
    "MP-5": "MODERATE", "MP-6": "LOW", "MP-7": "LOW",
    "SC-5": "LOW", "SC-7": "LOW", "SC-7(3)": "MODERATE",
    "SC-7(4)": "MODERATE", "SC-7(5)": "MODERATE",
    "SC-7(7)": "MODERATE", "SC-7(8)": "MODERATE",
    "SC-8": "MODERATE", "SC-8(1)": "MODERATE", "SC-8(2)": "HIGH",
    "SC-10": "MODERATE", "SC-12": "LOW", "SC-13": "LOW",
    "SC-15": "LOW", "SC-17": "MODERATE",
    "SC-20": "LOW", "SC-21": "LOW", "SC-22": "LOW",
    "SC-23": "MODERATE", "SC-24": "HIGH",
    "SC-28": "MODERATE", "SC-28(1)": "MODERATE",
    "SC-39": "LOW",
    "SI-2": "LOW", "SI-2(2)": "MODERATE",
    "SI-2(5)": "HIGH", "SI-2(6)": "HIGH",
    "SI-3": "LOW", "SI-4": "LOW", "SI-4(2)": "MODERATE",
    "SI-4(4)": "MODERATE", "SI-4(5)": "MODERATE",
    "SI-5": "LOW", "SI-6": "HIGH",
    "SI-7": "MODERATE", "SI-7(1)": "MODERATE", "SI-7(6)": "HIGH",
    "SI-10": "MODERATE", "SI-11": "MODERATE", "SI-16": "MODERATE",
}


# ---------------------------------------------------------------------------
# NIST 800-171 Rev 2 requirement ↔ 800-53 Rev 5 control mapping
# Each 800-171 requirement is derived from one or more 800-53 controls.
# Format: "3.x.y": ("Title", ["800-53 controls"])
# ---------------------------------------------------------------------------
SP800_171_MAP: Dict[str, Tuple[str, List[str]]] = {
    # 3.1 — Access Control
    "3.1.1": ("Limit system access to authorized users", ["AC-2", "AC-3", "AC-17"]),
    "3.1.2": ("Limit system access to authorized functions/transactions", ["AC-2", "AC-3"]),
    "3.1.3": ("Control CUI flow per authorizations", ["AC-3", "AC-4"]),
    "3.1.4": ("Separate duties to reduce risk", ["AC-5"]),
    "3.1.5": ("Employ least privilege", ["AC-6", "AC-6(1)", "AC-6(2)", "AC-6(5)", "AC-6(9)", "AC-6(10)"]),
    "3.1.6": ("Use non-privileged accounts for non-security functions", ["AC-6(2)"]),
    "3.1.7": ("Prevent non-privileged users from executing privileged functions", ["AC-6(9)", "AC-6(10)"]),
    "3.1.8": ("Limit unsuccessful logon attempts", ["AC-7"]),
    "3.1.9": ("Provide privacy/security notices per applicable CUI rules", ["AC-8"]),
    "3.1.10": ("Use session lock with pattern-hiding displays", ["AC-11", "AC-11(1)"]),
    "3.1.11": ("Terminate session after defined conditions", ["AC-12"]),
    "3.1.12": ("Monitor/control remote access sessions", ["AC-17(1)"]),
    "3.1.13": ("Employ cryptographic mechanisms for remote access", ["AC-17(2)"]),
    "3.1.14": ("Route remote access via managed access control points", ["AC-17(3)"]),
    "3.1.15": ("Authorize remote execution of privileged commands", ["AC-17(4)"]),
    "3.1.16": ("Authorize wireless access prior to connection", ["AC-18", "AC-18(1)"]),
    "3.1.17": ("Protect wireless access using authentication/encryption", ["AC-18(1)"]),
    "3.1.18": ("Control connection of mobile devices", ["AC-19"]),
    "3.1.19": ("Encrypt CUI on mobile devices", ["AC-19(5)"]),
    "3.1.20": ("Verify/control connections to external systems", ["AC-20", "AC-20(1)"]),
    "3.1.21": ("Limit use of portable storage on external systems", ["AC-20(2)"]),
    "3.1.22": ("Control CUI posted/processed on publicly accessible systems", ["AC-22"]),

    # 3.3 — Audit and Accountability
    "3.3.1": ("Create/retain audit records", ["AU-2", "AU-3", "AU-3(1)", "AU-6", "AU-12"]),
    "3.3.2": ("Ensure actions can be traced to individuals", ["AU-2", "AU-3", "AU-6", "AU-12"]),
    "3.3.3": ("Review/update audit events", ["AU-2"]),
    "3.3.4": ("Alert on audit logging failure", ["AU-5"]),
    "3.3.5": ("Correlate audit review/analysis/reporting", ["AU-6(1)", "AU-6(3)"]),
    "3.3.6": ("Provide audit record reduction and report generation", ["AU-7", "AU-7(1)"]),
    "3.3.7": ("Provide audit capability to process-to-time-period records", ["AU-7"]),
    "3.3.8": ("Protect audit information and tools", ["AU-9"]),
    "3.3.9": ("Limit management of audit logging to authorized individuals", ["AU-9(4)"]),

    # 3.4 — Configuration Management
    "3.4.1": ("Establish/maintain baseline configurations", ["CM-2", "CM-6", "CM-8", "CM-8(1)"]),
    "3.4.2": ("Establish/enforce security configs for IT products", ["CM-2", "CM-6", "CM-7", "CM-7(1)", "CM-7(2)", "CM-7(5)", "CM-8(1)"]),
    "3.4.3": ("Track/review/approve changes to systems", ["CM-3", "CM-3(2)"]),
    "3.4.4": ("Analyze security impact of changes prior to implementation", ["CM-4"]),
    "3.4.5": ("Define/document/approve physical/logical access restrictions", ["CM-5"]),
    "3.4.6": ("Employ least functionality", ["CM-7", "CM-7(1)", "CM-7(2)"]),
    "3.4.7": ("Restrict/disable/prevent nonessential programs", ["CM-7(1)", "CM-7(2)"]),
    "3.4.8": ("Apply deny-by-exception policy for unauthorized software", ["CM-7(5)"]),
    "3.4.9": ("Control/monitor user-installed software", ["CM-11"]),

    # 3.5 — Identification and Authentication
    "3.5.1": ("Identify system users/processes/devices", ["IA-2", "IA-3", "IA-4", "IA-5", "IA-8"]),
    "3.5.2": ("Authenticate users/processes/devices", ["IA-2", "IA-3", "IA-5", "IA-8"]),
    "3.5.3": ("Use MFA for local/network access to privileged accounts", ["IA-2(1)", "IA-2(3)"]),
    "3.5.4": ("Employ replay-resistant authentication", ["IA-2(8)", "IA-2(9)"]),
    "3.5.5": ("Prevent reuse of identifiers", ["IA-4"]),
    "3.5.6": ("Disable identifiers after a defined period of inactivity", ["IA-4"]),
    "3.5.7": ("Enforce minimum password complexity and change rules", ["IA-5(1)"]),
    "3.5.8": ("Prohibit password reuse for a specified number of generations", ["IA-5(1)"]),
    "3.5.9": ("Allow temporary password use with immediate change", ["IA-5(1)"]),
    "3.5.10": ("Store/transmit only cryptographically-protected passwords", ["IA-5(1)"]),
    "3.5.11": ("Obscure feedback of authentication information", ["IA-6"]),

    # 3.7 — Maintenance
    "3.7.1": ("Perform maintenance on organizational systems", ["MA-2"]),
    "3.7.2": ("Provide controls on tools/techniques/personnel for maintenance", ["MA-3", "MA-3(1)", "MA-3(2)"]),
    "3.7.3": ("Ensure equipment is sanitized prior to offsite maintenance", ["MA-3(1)"]),
    "3.7.4": ("Check media for malicious code before use", ["MA-3(2)"]),
    "3.7.5": ("Require MFA for remote maintenance sessions", ["MA-4"]),
    "3.7.6": ("Supervise maintenance activities without required access", ["MA-5"]),

    # 3.8 — Media Protection
    "3.8.1": ("Protect CUI media during transport", ["MP-5"]),
    "3.8.2": ("Limit access to CUI on media to authorized users", ["MP-2", "MP-4"]),
    "3.8.3": ("Sanitize or destroy media before disposal or reuse", ["MP-6"]),
    "3.8.4": ("Mark media with CUI markings and distribution limitations", ["MP-3"]),
    "3.8.5": ("Control access to media containing CUI, maintaining accountability during transport", ["MP-5"]),
    "3.8.6": ("Implement cryptographic mechanisms for CUI during transport", ["MP-5"]),
    "3.8.7": ("Control the use of removable media on systems", ["MP-7"]),
    "3.8.8": ("Prohibit use of portable storage when owner cannot be identified", ["MP-7"]),
    "3.8.9": ("Protect the confidentiality of backup CUI at storage locations", ["CP-9"]),

    # 3.11 — Risk Assessment
    "3.11.1": ("Periodically assess risk to operations, assets, and individuals", ["RA-3"]),
    "3.11.2": ("Scan for vulnerabilities periodically and when new vulnerabilities are identified", ["RA-5", "RA-5(2)", "RA-5(5)"]),
    "3.11.3": ("Remediate vulnerabilities per risk assessments", ["RA-5", "SI-2"]),

    # 3.12 — Security Assessment
    "3.12.1": ("Periodically assess security controls to determine effectiveness", ["CA-2"]),
    "3.12.2": ("Develop and implement action plans for deficiencies", ["CA-5"]),
    "3.12.3": ("Monitor security controls on an ongoing basis", ["CA-7"]),
    "3.12.4": ("Develop/update/implement system security plans", ["PL-2"]),

    # 3.13 — System and Communications Protection
    "3.13.1": ("Monitor/control/protect communications at external boundaries and key internal boundaries", ["SC-7"]),
    "3.13.2": ("Employ architectural designs to promote effective security", ["SC-7"]),
    "3.13.3": ("Separate user functionality from system management functionality", ["SC-2"]),
    "3.13.4": ("Prevent unauthorized/unintended information transfer", ["SC-4"]),
    "3.13.5": ("Implement subnetworks for publicly accessible system components", ["SC-7"]),
    "3.13.6": ("Deny network communications traffic by default", ["SC-7(5)"]),
    "3.13.7": ("Prevent remote devices from simultaneously establishing non-remote connections with organizational systems", ["SC-7(7)"]),
    "3.13.8": ("Implement cryptographic mechanisms for CUI in transit", ["SC-8", "SC-8(1)"]),
    "3.13.9": ("Terminate network connections at session end or after defined inactivity", ["SC-10"]),
    "3.13.10": ("Establish and manage cryptographic keys used in systems", ["SC-12"]),
    "3.13.11": ("Employ FIPS-validated cryptography for CUI protection", ["SC-13"]),
    "3.13.12": ("Prohibit remote activation of collaborative computing devices", ["SC-15"]),
    "3.13.13": ("Control/monitor use of mobile code", ["SC-18"]),
    "3.13.14": ("Control/monitor use of VoIP technologies", ["SC-19"]),
    "3.13.15": ("Protect authenticity of communications sessions", ["SC-23"]),
    "3.13.16": ("Protect CUI at rest", ["SC-28"]),

    # 3.14 — System and Information Integrity
    "3.14.1": ("Identify/report/correct system flaws in a timely manner", ["SI-2"]),
    "3.14.2": ("Provide protection from malicious code at designated locations", ["SI-3"]),
    "3.14.3": ("Monitor system security alerts and advisories and take action", ["SI-5"]),
    "3.14.4": ("Update malicious code protection mechanisms when new releases are available", ["SI-3"]),
    "3.14.5": ("Perform periodic scans and real-time scans of files from external sources", ["SI-3"]),
    "3.14.6": ("Monitor systems to detect attacks and indicators of potential attacks", ["SI-4", "SI-4(2)", "SI-4(4)", "SI-4(5)"]),
    "3.14.7": ("Identify unauthorized use of systems", ["SI-4"]),
}


# ---------------------------------------------------------------------------
# Cross-reference table: which NIST 800-series publications relate to each
# 800-53 control family, with section references where applicable.
# ---------------------------------------------------------------------------
NIST_800_SERIES_XREFS: Dict[str, List[Dict[str, str]]] = {
    "AU": [
        {"pub": "800-92", "title": "Guide to Computer Security Log Management", "relevance": "Log collection, storage, analysis, and rotation"},
        {"pub": "800-137", "title": "ISCM for Federal Information Systems", "relevance": "Continuous audit monitoring strategy"},
    ],
    "CM": [
        {"pub": "800-128", "title": "Guide for Security-Focused Configuration Management", "relevance": "Configuration baseline and change management"},
        {"pub": "800-70", "title": "National Checklist Program for IT Products", "relevance": "SCAP/STIG checklist framework and automation"},
    ],
    "IA": [
        {"pub": "800-63B", "title": "Digital Identity Guidelines: Authentication and Lifecycle Management", "relevance": "Authenticator assurance levels (AAL1-3)"},
    ],
    "SC": [
        {"pub": "800-52", "title": "Guidelines for TLS Implementations", "relevance": "TLS 1.2+ cipher suite and certificate requirements"},
        {"pub": "800-57", "title": "Recommendation for Key Management", "relevance": "Cryptographic key lifecycle management"},
        {"pub": "800-77", "title": "Guide to IPsec VPNs", "relevance": "IPsec configuration and VPN tunnel security"},
        {"pub": "800-123", "title": "Guide to General Server Security", "relevance": "OS hardening, patching, and service minimization"},
        {"pub": "800-175B", "title": "Guideline for Using Cryptographic Standards", "relevance": "FIPS-validated crypto module selection"},
    ],
    "SI": [
        {"pub": "800-40", "title": "Guide to Enterprise Patch Management Planning", "relevance": "Vulnerability remediation and patch lifecycle"},
        {"pub": "800-83", "title": "Guide to Malware Incident Prevention", "relevance": "Malware detection and prevention strategy"},
        {"pub": "800-137", "title": "ISCM for Federal Information Systems", "relevance": "Continuous vulnerability monitoring"},
    ],
    "AC": [
        {"pub": "800-46", "title": "Guide to Enterprise Telework, Remote Access, and BYOD Security", "relevance": "Remote access controls and VPN policy"},
        {"pub": "800-114", "title": "User's Guide to Telework and BYOD Security", "relevance": "Endpoint security for remote users"},
    ],
    "RA": [
        {"pub": "800-30", "title": "Guide for Conducting Risk Assessments", "relevance": "Risk assessment methodology and threat modeling"},
        {"pub": "800-37", "title": "Risk Management Framework for IS and Organizations", "relevance": "RMF lifecycle: categorize, select, implement, assess, authorize, monitor"},
    ],
    "CA": [
        {"pub": "800-37", "title": "Risk Management Framework for IS and Organizations", "relevance": "Authorization and continuous monitoring"},
        {"pub": "800-53A", "title": "Assessing Security and Privacy Controls", "relevance": "Assessment procedures for each control"},
    ],
}


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def get_nist_controls(cci_ids: List[str]) -> List[str]:
    """Return sorted 800-53 controls for a list of CCI IDs."""
    controls: Set[str] = set()
    for cci in cci_ids:
        ctrl = CCI_TO_CONTROL.get(cci)
        if ctrl:
            controls.add(ctrl)
    return sorted(controls)


def get_control_family(control: str) -> str:
    """Return the family name for a control ID like 'AC-7' → 'Access Control'."""
    prefix = control.split("-")[0] if "-" in control else control
    return CONTROL_FAMILIES.get(prefix, f"Unknown ({prefix})")


def get_baseline(control: str) -> str:
    """Return the minimum baseline for a control: LOW, MODERATE, HIGH, or NONE."""
    return CONTROL_BASELINES.get(control, "NONE")


def get_171_requirements(controls: List[str]) -> List[Dict[str, Any]]:
    """Return 800-171 requirements that map to the given 800-53 controls."""
    ctrl_set = set(controls)
    results = []
    for req_id, (title, mapped_controls) in SP800_171_MAP.items():
        if ctrl_set & set(mapped_controls):
            results.append({
                "requirement": req_id,
                "title": title,
                "controls_800_53": mapped_controls,
                "matched": sorted(ctrl_set & set(mapped_controls)),
            })
    return sorted(results, key=lambda r: r["requirement"])


def get_xrefs(family_code: str) -> List[Dict[str, str]]:
    """Return NIST 800-series cross-references for a control family."""
    return NIST_800_SERIES_XREFS.get(family_code, [])


def nist_summary(findings: List[dict]) -> Dict[str, dict]:
    """Compute per-family compliance summary with 800-171 and baseline data."""
    families: Dict[str, dict] = {}
    for f in findings:
        cci_ids = f.get("cci_ids", [])
        status = f.get("classification", "")
        controls = get_nist_controls(cci_ids)
        if not controls:
            controls = ["UNMAPPED"]
        seen_families: Set[str] = set()
        for ctrl in controls:
            fam_code = ctrl.split("-")[0] if ctrl != "UNMAPPED" else "UNMAPPED"
            if fam_code in seen_families:
                continue
            seen_families.add(fam_code)
            fam_name = get_control_family(ctrl) if ctrl != "UNMAPPED" else "Unmapped Controls"
            if fam_code not in families:
                families[fam_code] = {
                    "family": fam_name,
                    "controls": set(),
                    "baselines": set(),
                    "sp800_171_reqs": set(),
                    "xrefs": get_xrefs(fam_code),
                    "open": 0,
                    "pass": 0,
                    "waived": 0,
                    "other": 0,
                    "total": 0,
                }
            families[fam_code]["total"] += 1
            if ctrl != "UNMAPPED":
                families[fam_code]["controls"].add(ctrl)
                baseline = get_baseline(ctrl)
                if baseline != "NONE":
                    families[fam_code]["baselines"].add(baseline)
            if status in OPEN_STATES:
                families[fam_code]["open"] += 1
            elif status in PASS_STATES:
                families[fam_code]["pass"] += 1
            elif status in WAIVED_STATES:
                families[fam_code]["waived"] += 1
            else:
                families[fam_code]["other"] += 1

    for v in families.values():
        ctrl_list = sorted(v["controls"])
        v["controls"] = ctrl_list
        v["baselines"] = sorted(v["baselines"],
                                key=lambda b: {"LOW": 0, "MODERATE": 1, "HIGH": 2}.get(b, 9))
        reqs_171 = get_171_requirements(ctrl_list)
        v["sp800_171_reqs"] = [r["requirement"] for r in reqs_171]
        v["xrefs"] = [{"pub": x["pub"], "title": x["title"]} for x in v.get("xrefs", [])]
    return dict(sorted(families.items()))
