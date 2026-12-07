"""Framework data for SecureGRC.

NIST CSF 2.0 (National Institute of Standards and Technology,
"The NIST Cybersecurity Framework (CSF) 2.0", NIST-CSWP-29, February 2024):
six Functions — Govern, Identify, Protect, Detect, Respond, Recover —
organised into Categories and Subcategories. The category list below is
complete for CSF 2.0; the subcategory list is a representative subset used
in this lab (the full CSF 2.0 has 106 Subcategories).

ISO/IEC 27001:2022 Annex A: 93 controls in four themes — A.5 Organizational
(37), A.6 People (8), A.7 Physical (14), A.8 Technological (34). All 93
control IDs and titles are listed. This application tracks assessment
against them; it does NOT provide certification and no certification is
claimed anywhere.

SOC 2 Trust Services Criteria (AICPA): five categories — Security,
Availability, Processing Integrity, Confidentiality, Privacy. The Security
category is the Common Criteria (CC1-CC9, mandatory for every SOC 2
examination); the other four apply only when in scope. This module is a
READINESS assessment only — it is not an independent SOC 2 examination,
and no SOC 2 report or opinion is claimed.
"""
from __future__ import annotations

# ---------------------------------------------------------------- NIST CSF 2.0
NIST_CSF_VERSION = "NIST CSF 2.0 (NIST-CSWP-29, February 2024)"

NIST_FUNCTIONS = {
    "GV": "Govern",
    "ID": "Identify",
    "PR": "Protect",
    "DE": "Detect",
    "RS": "Respond",
    "RC": "Recover",
}

# category_id -> (function, title)
NIST_CATEGORIES = {
    "GV.OC": ("GV", "Organizational Context"),
    "GV.RM": ("GV", "Risk Management Strategy"),
    "GV.RR": ("GV", "Roles, Responsibilities, and Authorities"),
    "GV.PO": ("GV", "Policy"),
    "GV.OV": ("GV", "Oversight"),
    "GV.SC": ("GV", "Cybersecurity Supply Chain Risk Management"),
    "ID.AM": ("ID", "Asset Management"),
    "ID.RA": ("ID", "Risk Assessment"),
    "ID.IM": ("ID", "Improvement"),
    "PR.AA": ("PR", "Identity Management, Authentication, and Access Control"),
    "PR.AT": ("PR", "Awareness and Training"),
    "PR.DS": ("PR", "Data Security"),
    "PR.PS": ("PR", "Platform Security"),
    "PR.IR": ("PR", "Technology Infrastructure Resilience"),
    "DE.CM": ("DE", "Continuous Monitoring"),
    "DE.AE": ("DE", "Adverse Event Analysis"),
    "RS.MA": ("RS", "Incident Management"),
    "RS.AN": ("RS", "Incident Analysis"),
    "RS.CO": ("RS", "Incident Response Reporting and Communication"),
    "RS.MI": ("RS", "Incident Mitigation"),
    "RC.RP": ("RC", "Incident Recovery Plan Execution"),
    "RC.IM": ("RC", "Incident Recovery Communication"),
}

# Representative Subcategories (id -> short outcome statement)
NIST_SUBCATEGORIES = {
    "GV.OC-01": "The organizational mission is understood and informs cybersecurity risk management",
    "GV.OC-02": "Internal and external stakeholders are understood",
    "GV.OC-03": "Legal, regulatory, and contractual requirements are understood and managed",
    "GV.RM-01": "Risk management objectives are established and agreed with stakeholders",
    "GV.RM-02": "Risk appetite and risk tolerance statements are established and communicated",
    "GV.RM-03": "Cybersecurity risk management activities are integrated into enterprise risk management",
    "GV.RR-01": "Organizational leadership is responsible and accountable for cybersecurity risk",
    "GV.RR-02": "Roles, responsibilities, and authorities related to cybersecurity risk are established",
    "GV.PO-01": "Policy for managing cybersecurity risk is established and communicated",
    "GV.OV-01": "Cybersecurity risk management strategy outcomes are reviewed",
    "GV.SC-01": "A cybersecurity supply chain risk management program is established",
    "GV.SC-03": "Cybersecurity requirements are integrated into contracts with suppliers",
    "ID.AM-01": "Inventories of hardware managed by the organization are maintained",
    "ID.AM-02": "Inventories of software, services, and systems managed by the organization are maintained",
    "ID.AM-03": "Representations of authorized network data flows are maintained",
    "ID.RA-01": "Vulnerabilities in assets are identified, validated, and recorded",
    "ID.RA-02": "Cyber threat intelligence is received from information sharing forums and sources",
    "ID.RA-04": "Potential impacts and likelihoods of threats are identified",
    "ID.IM-01": "Improvements are identified from evaluations",
    "PR.AA-01": "Identities and credentials for authorized users, services, and hardware are managed",
    "PR.AA-02": "Identities are proofed and bound to credentials based on risk",
    "PR.AA-03": "Users, services, and hardware are authenticated",
    "PR.AA-05": "Access permissions are managed, incorporating least privilege and separation of duties",
    "PR.AT-01": "Personnel are provided with cybersecurity awareness and training",
    "PR.DS-01": "Data at rest is protected",
    "PR.DS-02": "Data in transit is protected",
    "PR.DS-10": "Data is backed up and available for restoration",
    "PR.PS-01": "Configuration management practices are established and enforced",
    "PR.PS-03": "Software is maintained, replaced, and removed commensurate with risk",
    "PR.IR-01": "Networks and environments are protected from unauthorized logical access",
    "DE.CM-01": "Networks and network services are monitored to find potentially adverse events",
    "DE.CM-03": "Personnel activity and technology usage are monitored",
    "DE.CM-06": "External service provider activities are monitored",
    "DE.AE-02": "Potentially adverse events are analyzed to understand associated activities",
    "DE.AE-04": "Potential impact of an adverse event is estimated",
    "RS.MA-01": "The incident response plan is executed in coordination with relevant third parties",
    "RS.AN-03": "Analysis is performed to establish what has taken place and the potential impact",
    "RS.CO-02": "Internal and external stakeholders are notified of incidents",
    "RS.MI-01": "Incidents are contained",
    "RS.MI-02": "Incidents are eradicated",
    "RC.RP-01": "The recovery portion of the incident response plan is executed",
    "RC.RP-04": "Critical mission functions and cybersecurity risk management are considered to reestablish",
    "RC.IM-01": "Recovery activities and progress in restoring operational capabilities are communicated",
}

# ---------------------------------------------------------------- ISO 27001:2022
ISO_VERSION = "ISO/IEC 27001:2022"
ISO_THEMES = {"A.5": "Organizational", "A.6": "People", "A.7": "Physical", "A.8": "Technological"}

ISO_ANNEX_A = {
    "A.5.1": "Policies for information security",
    "A.5.2": "Information security roles and responsibilities",
    "A.5.3": "Segregation of duties",
    "A.5.4": "Management responsibilities",
    "A.5.5": "Contact with authorities",
    "A.5.6": "Contact with special interest groups",
    "A.5.7": "Threat intelligence",
    "A.5.8": "Information security in project management",
    "A.5.9": "Inventory of information and other associated assets",
    "A.5.10": "Acceptable use of information and other associated assets",
    "A.5.11": "Return of assets",
    "A.5.12": "Classification of information",
    "A.5.13": "Labelling of information",
    "A.5.14": "Information transfer",
    "A.5.15": "Access control",
    "A.5.16": "Identity management",
    "A.5.17": "Authentication information",
    "A.5.18": "Access rights",
    "A.5.19": "Information security in supplier relationships",
    "A.5.20": "Addressing information security within supplier agreements",
    "A.5.21": "Managing information security in the ICT supply chain",
    "A.5.22": "Monitoring, review and change management of supplier services",
    "A.5.23": "Information security for use of cloud services",
    "A.5.24": "Incident management planning and preparation",
    "A.5.25": "Assessment and decision on information security events",
    "A.5.26": "Response to information security incidents",
    "A.5.27": "Learning from information security incidents",
    "A.5.28": "Collection of evidence",
    "A.5.29": "Information security during disruption",
    "A.5.30": "ICT readiness for business continuity",
    "A.5.31": "Legal, statutory, regulatory and contractual requirements",
    "A.5.32": "Intellectual property rights",
    "A.5.33": "Protection of records",
    "A.5.34": "Privacy and protection of personal information",
    "A.5.35": "Independent review of information security",
    "A.5.36": "Compliance with policies, rules and standards for information security",
    "A.5.37": "Documented operating procedures",
    "A.6.1": "Screening",
    "A.6.2": "Terms and conditions of employment",
    "A.6.3": "Information security awareness, education and training",
    "A.6.4": "Disciplinary process",
    "A.6.5": "Responsibilities after termination or change of employment",
    "A.6.6": "Confidentiality or non-disclosure agreements",
    "A.6.7": "Remote working",
    "A.6.8": "Information security event reporting",
    "A.7.1": "Physical security perimeters",
    "A.7.2": "Physical entry",
    "A.7.3": "Securing offices, rooms and facilities",
    "A.7.4": "Physical security monitoring",
    "A.7.5": "Protecting against physical and environmental threats",
    "A.7.6": "Working in secure areas",
    "A.7.7": "Clear desk and clear screen",
    "A.7.8": "Equipment siting and protection",
    "A.7.9": "Security of assets off-premises",
    "A.7.10": "Storage media",
    "A.7.11": "Supporting utilities",
    "A.7.12": "Cabling security",
    "A.7.13": "Equipment maintenance",
    "A.7.14": "Secure disposal or reuse of equipment",
    "A.8.1": "User endpoint devices",
    "A.8.2": "Privileged access rights",
    "A.8.3": "Information access restriction",
    "A.8.4": "Access to source code",
    "A.8.5": "Secure authentication",
    "A.8.6": "Capacity management",
    "A.8.7": "Protection against malware",
    "A.8.8": "Management of technical vulnerabilities",
    "A.8.9": "Configuration management",
    "A.8.10": "Information deletion",
    "A.8.11": "Data masking",
    "A.8.12": "Data leakage prevention",
    "A.8.13": "Information backup",
    "A.8.14": "Redundancy of information processing facilities",
    "A.8.15": "Logging",
    "A.8.16": "Monitoring activities",
    "A.8.17": "Clock synchronisation",
    "A.8.18": "Use of privileged utility programs",
    "A.8.19": "Installation of software on operational systems",
    "A.8.20": "Networks security",
    "A.8.21": "Security of network services",
    "A.8.22": "Segregation of networks",
    "A.8.23": "Web filtering",
    "A.8.24": "Use of cryptography",
    "A.8.25": "Secure development lifecycle",
    "A.8.26": "Application security requirements",
    "A.8.27": "Secure system architecture and engineering principles",
    "A.8.28": "Secure coding",
    "A.8.29": "Security testing in development and acceptance",
    "A.8.30": "Outsourced development",
    "A.8.31": "Separation of development, test and production environments",
    "A.8.32": "Change management",
    "A.8.33": "Test information",
    "A.8.34": "Protection of information systems during audit testing",
}

# ---------------------------------------------------------------- SOC 2
SOC2_VERSION = "SOC 2 Trust Services Criteria (AICPA, 2017, with 2022/2023 updates)"
SOC2_CATEGORIES = ["Security", "Availability", "Processing Integrity", "Confidentiality", "Privacy"]

# Representative criteria: code -> (category, short title)
SOC2_CRITERIA = {
    "CC1.1": ("Security", "Integrity and ethical values demonstrated through the control environment"),
    "CC1.2": ("Security", "Board oversight of internal control"),
    "CC1.3": ("Security", "Organizational structure, reporting lines, and responsibilities"),
    "CC1.4": ("Security", "Commitment to attract, develop, and retain competent people"),
    "CC1.5": ("Security", "Accountability for internal control responsibilities"),
    "CC2.1": ("Security", "Internal and external information communicated to support internal control"),
    "CC2.2": ("Security", "Internal communication of internal control information"),
    "CC2.3": ("Security", "Communication with external parties about internal control matters"),
    "CC3.1": ("Security", "Suitable objectives specified to identify and assess risks"),
    "CC3.2": ("Security", "Risks analyzed to determine how they should be managed"),
    "CC3.3": ("Security", "Fraud risk considered in risk assessment"),
    "CC3.4": ("Security", "Changes that could impact internal control identified and assessed"),
    "CC4.1": ("Security", "Ongoing and separate evaluations of internal control"),
    "CC4.2": ("Security", "Deficiencies evaluated and communicated for corrective action"),
    "CC5.1": ("Security", "Control activities selected and developed to mitigate risk"),
    "CC5.2": ("Security", "Control activities over technology selected and developed"),
    "CC5.3": ("Security", "Control activities deployed through policies and procedures"),
    "CC6.1": ("Security", "Logical access security over infrastructure, data, and software"),
    "CC6.2": ("Security", "Access provisioning and removal for authorized users"),
    "CC6.3": ("Security", "Access removed when no longer required"),
    "CC6.6": ("Security", "Encryption and other protections for data in transit and at rest"),
    "CC6.7": ("Security", "Controls to restrict and monitor data movement"),
    "CC7.1": ("Security", "Vulnerabilities identified and assessed"),
    "CC7.2": ("Security", "Continuous monitoring of system components for anomalies"),
    "CC7.3": ("Security", "Security incidents evaluated and response actions taken"),
    "CC7.4": ("Security", "Incident response and recovery plans in place"),
    "CC8.1": ("Security", "Change management process for system changes"),
    "CC9.1": ("Security", "Vendor and business partner risk identified and managed"),
    "CC9.2": ("Security", "Vendor and business partner risks assessed and monitored"),
    "A1.1": ("Availability", "Capacity and availability requirements identified and addressed"),
    "A1.2": ("Availability", "System components monitored for availability"),
    "A1.3": ("Availability", "Backup and recovery procedures tested"),
    "PI1.1": ("Processing Integrity", "Processing integrity policies and procedures"),
    "PI1.2": ("Processing Integrity", "System inputs are complete, accurate, and authorized"),
    "PI1.3": ("Processing Integrity", "System processing is complete, accurate, and timely"),
    "PI1.4": ("Processing Integrity", "System outputs are complete, accurate, and distributed appropriately"),
    "C1.1": ("Confidentiality", "Confidential information identified and protected"),
    "C1.2": ("Confidentiality", "Confidential information disposed of appropriately"),
    "P1.1": ("Privacy", "Privacy notice provided to data subjects"),
    "P2.1": ("Privacy", "Personal information collected with consent where required"),
    "P3.1": ("Privacy", "Personal information used only for stated purposes"),
    "P4.1": ("Privacy", "Personal information disclosed only as authorized"),
    "P5.1": ("Privacy", "Personal information protected from unauthorized access"),
    "P6.1": ("Privacy", "Personal information retained only as long as needed"),
    "P7.1": ("Privacy", "Data subjects can access and correct their personal information"),
    "P8.1": ("Privacy", "Privacy complaints handled and resolved"),
}

MATURITY_LABELS = {1: "Initial", 2: "Repeatable", 3: "Defined", 4: "Managed", 5: "Optimized"}


def maturity_label(level: int) -> str:
    return MATURITY_LABELS.get(level, "Unknown")


def framework_progress(controls: list[dict]) -> dict:
    """Progress stats for a list of control dicts with implementation_status."""
    total = len(controls)
    if total == 0:
        return {"total": 0, "implemented": 0, "partial": 0, "not_implemented": 0,
                "planned": 0, "pct_implemented": 0.0, "avg_maturity": 0.0}
    implemented = sum(1 for c in controls if c["implementation_status"] == "Implemented")
    partial = sum(1 for c in controls if c["implementation_status"] == "Partially Implemented")
    not_impl = sum(1 for c in controls if c["implementation_status"] == "Not Implemented")
    planned = sum(1 for c in controls if c["implementation_status"] == "Planned")
    avg_maturity = round(sum(int(c.get("maturity", 1)) for c in controls) / total, 2)
    return {"total": total, "implemented": implemented, "partial": partial,
            "not_implemented": not_impl, "planned": planned,
            "pct_implemented": round(implemented / total * 100, 1),
            "avg_maturity": avg_maturity}


def gap_controls(controls: list[dict]) -> list[dict]:
    """Controls that are not Implemented — the gap list for remediation."""
    return [c for c in controls if c["implementation_status"] != "Implemented"]
