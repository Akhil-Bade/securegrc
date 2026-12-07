"""Data models for SecureGRC.

All models are plain dataclasses. Persistence lives in src/database.py.
Every record in the seeded dataset is synthetic — invented company
"Acme Financial Services (fictional)", invented people, invented vendors.
No real company, person, or audit result is represented.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date


@dataclass
class Risk:
    id: str
    title: str
    description: str
    category: str  # e.g. Cybersecurity, Operational, Compliance, Third-Party, Privacy
    owner: str
    likelihood: int  # 1-5
    impact: int  # 1-5
    control_effectiveness: float = 0.0  # 0.0-1.0, fraction of inherent risk removed
    treatment: str = "Mitigate"  # Mitigate | Accept | Transfer | Avoid
    status: str = "Open"  # Open | In Progress | Mitigated | Accepted | Closed
    due_date: str = ""  # ISO date
    mitigation_plan: str = ""
    acceptance_rationale: str = ""
    created: str = ""


@dataclass
class Control:
    id: str
    title: str
    description: str
    owner: str
    framework: str  # NIST CSF 2.0 | ISO 27001:2022 | SOC 2
    framework_ref: str  # e.g. PR.AA-01, A.5.1, CC6.1
    implementation_status: str = "Not Implemented"  # Implemented | Partially Implemented | Not Implemented | Planned
    effectiveness: str = "Not Assessed"  # Effective | Partially Effective | Ineffective | Not Assessed
    evidence_ref: str = ""
    maturity: int = 1  # 1-5
    last_assessed: str = ""


@dataclass
class Audit:
    id: str
    title: str
    scope: str
    objectives: str
    auditor: str
    start_date: str
    end_date: str
    status: str = "Planned"  # Planned | In Progress | Completed | Closed


@dataclass
class Finding:
    id: str
    audit_id: str
    title: str
    description: str
    severity: str  # Critical | High | Medium | Low
    owner: str
    status: str = "Open"  # Open | In Progress | Remediated | Closed
    due_date: str = ""
    corrective_action: str = ""


@dataclass
class Vendor:
    id: str
    name: str
    service: str
    data_handled: str
    access_level: str  # None | Limited | Privileged
    inherent_risk: str = "Medium"  # Low | Medium | High | Critical
    risk_score: int = 0  # 0-100
    assessment_status: str = "Not Assessed"  # Not Assessed | In Progress | Assessed
    approval_status: str = "Pending"  # Approved | Conditionally Approved | Not Approved | Pending
    compliance_evidence: str = ""
    questionnaire_score: int = 0  # 0-100


@dataclass
class Policy:
    id: str
    title: str
    category: str
    owner: str
    version: str = "1.0"
    status: str = "Draft"  # Draft | Under Review | Approved | Archived
    review_date: str = ""
    approved_by: str = ""
    acknowledgement_rate: float = 0.0  # 0.0-1.0
    content: str = ""  # template text, marked EXAMPLE


@dataclass
class Incident:
    id: str
    title: str
    description: str
    severity: str  # Critical | High | Medium | Low
    status: str = "Open"  # Open | Investigating | Contained | Resolved | Closed
    source: str = "Splunk (simulated)"
    detected_date: str = ""
    risk_id: str = ""  # mapped risk, may be empty
    control_id: str = ""  # mapped control, may be empty
    evidence_ref: str = ""


@dataclass
class SplunkEvent:
    id: int = 0
    timestamp: str = ""
    event_type: str = ""  # failed_login | successful_login | privileged_activity | unusual_access | malware_alert
    user: str = ""
    src_ip: str = ""
    dest: str = ""
    severity: str = "Low"
    message: str = ""
    risk_id: str = ""


@dataclass
class User:
    username: str
    password_hash: str
    role: str  # admin | grc_analyst | auditor | read_only
    full_name: str = ""


@dataclass
class AuditLogEntry:
    id: int = 0
    timestamp: str = ""
    username: str = ""
    action: str = ""
    details: str = ""
