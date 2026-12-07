"""Seed script for SecureGRC — generates the synthetic enterprise dataset.

Fictional company: "Acme Financial Services" (invented). All people,
vendors, risks, findings and events are invented. Run:
    python scripts/seed_data.py [--db path] [--reset]
Idempotent with --reset (drops and recreates tables).
Dataset: 25 risks, 40 controls (NIST CSF 2.0 / ISO 27001:2022 / SOC 2),
3 audits with 9 findings, 8 vendors, 10 policies, 12 incidents,
200 synthetic Splunk events, 4 demo users.
"""
from __future__ import annotations

import argparse
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from src.auth import hash_password
from src.database import connect, init_db, insert_many, log_action
from src.frameworks import ISO_ANNEX_A, NIST_CATEGORIES, NIST_SUBCATEGORIES, SOC2_CRITERIA
from src.splunk import generate_synthetic_events, ingest_events, map_events_to_risks

OWNERS = ["A. Chen (CISO)", "B. Martin (IT Manager)", "C. Nguyen (GRC Lead)",
          "D. Patel (SOC Lead)", "E. Smith (Compliance Officer)", "F. Jones (HR Lead)"]

RISKS = [
    ("R-001", "Brute-force attacks against VPN and remote access", "Repeated credential-guessing attacks against the VPN gateway could lead to unauthorized network access.", "Cybersecurity", "D. Patel (SOC Lead)", 4, 5, 0.5, "Mitigate", "In Progress", "2027-01-15", "Enforce MFA on VPN, lockout after 5 failures, monitor failed logins in Splunk.", ""),
    ("R-002", "Malware infection via phishing email", "A user opening a malicious attachment could infect endpoints and spread ransomware.", "Cybersecurity", "D. Patel (SOC Lead)", 4, 5, 0.6, "Mitigate", "Open", "2027-02-01", "Deploy EDR on all endpoints, run phishing simulations, block malicious attachments at the gateway.", ""),
    ("R-003", "Unpatched critical vulnerability in web application", "A known critical vulnerability in the customer portal remains unpatched past its SLA.", "Cybersecurity", "B. Martin (IT Manager)", 3, 5, 0.4, "Mitigate", "In Progress", "2026-12-20", "Emergency patch window; WAF virtual patch until the fix is deployed.", ""),
    ("R-004", "Excessive privileged access rights", "Standing admin accounts with broad privileges increase the impact of credential theft.", "Cybersecurity", "A. Chen (CISO)", 3, 4, 0.3, "Mitigate", "Open", "2027-03-01", "Implement just-in-time privileged access and quarterly access reviews.", ""),
    ("R-005", "Data breach of customer personal data", "Unauthorized disclosure of customer personal data could trigger regulatory fines and loss of trust.", "Privacy", "E. Smith (Compliance Officer)", 2, 5, 0.5, "Mitigate", "Open", "2027-04-01", "Encrypt data at rest, restrict access by role, test breach response plan.", ""),
    ("R-006", "Cloud storage bucket publicly exposed", "A misconfigured cloud storage bucket could expose internal documents to the internet.", "Cybersecurity", "B. Martin (IT Manager)", 3, 4, 0.6, "Mitigate", "In Progress", "2026-12-31", "Run the cloud misconfiguration scanner weekly; block public access by default.", ""),
    ("R-007", "Third-party vendor data breach", "A vendor with access to customer data suffers a breach, exposing Acme data.", "Third-Party", "C. Nguyen (GRC Lead)", 2, 4, 0.4, "Transfer", "Open", "2027-02-15", "Require vendor cyber insurance, review vendor security assessments annually.", ""),
    ("R-008", "Insider data theft by departing employee", "A departing employee copies customer lists before leaving.", "Operational", "F. Jones (HR Lead)", 2, 4, 0.5, "Mitigate", "Open", "2027-03-15", "Revoke access on last working day, monitor large outbound transfers, DLP rules.", ""),
    ("R-009", "Ransomware disrupts core banking system", "Ransomware encrypts core systems, halting customer transactions.", "Cybersecurity", "A. Chen (CISO)", 2, 5, 0.6, "Mitigate", "Open", "2027-05-01", "Offline backups tested quarterly, network segmentation, incident response tabletop exercise.", ""),
    ("R-010", "Failure to meet regulatory reporting deadline", "Late regulatory filing draws a fine and supervisory attention.", "Compliance", "E. Smith (Compliance Officer)", 2, 3, 0.5, "Mitigate", "Open", "2027-01-31", "Compliance calendar with dual review and escalation.", ""),
    ("R-011", "Weak password policy allows credential stuffing", "Users reuse weak passwords, enabling credential-stuffing attacks.", "Cybersecurity", "B. Martin (IT Manager)", 4, 3, 0.4, "Mitigate", "In Progress", "2027-01-10", "Enforce 12+ character passwords, MFA, breached-password screening.", ""),
    ("R-012", "Lack of security awareness training", "Staff fall for phishing because training is outdated.", "Operational", "F. Jones (HR Lead)", 4, 3, 0.3, "Mitigate", "Open", "2027-02-28", "Annual training plus monthly phishing simulations.", ""),
    ("R-013", "Single point of failure in primary data centre", "A data-centre outage halts all services with no failover.", "Operational", "B. Martin (IT Manager)", 2, 4, 0.5, "Mitigate", "Open", "2027-06-01", "Multi-site redundancy, annual disaster-recovery test.", ""),
    ("R-014", "Insecure API exposes customer data", "An API endpoint returns more data than the caller is authorized to see.", "Cybersecurity", "B. Martin (IT Manager)", 3, 4, 0.4, "Mitigate", "Open", "2027-03-31", "API security testing in CI, authentication and authorization checks per endpoint.", ""),
    ("R-015", "Non-compliance with data retention rules", "Personal data kept longer than permitted by policy and regulation.", "Compliance", "E. Smith (Compliance Officer)", 3, 3, 0.3, "Mitigate", "Open", "2027-04-15", "Automated retention and deletion jobs, quarterly data inventory review.", ""),
    ("R-016", "Supply-chain compromise via software vendor", "A compromised software update introduces a backdoor.", "Third-Party", "C. Nguyen (GRC Lead)", 1, 5, 0.4, "Accept", "Accepted", "2027-06-30", "", "Likelihood rated 1 (rare) and existing vendor vetting is in place; accepted by CISO with annual review."),
    ("R-017", "Physical theft of unencrypted laptop", "A laptop with customer data is stolen from an employee car.", "Operational", "B. Martin (IT Manager)", 3, 3, 0.6, "Mitigate", "Mitigated", "2026-11-30", "Full-disk encryption on all laptops, remote wipe capability.", ""),
    ("R-018", "DDoS attack on customer-facing website", "A volumetric attack makes the website unavailable during peak hours.", "Cybersecurity", "D. Patel (SOC Lead)", 3, 3, 0.5, "Transfer", "Open", "2027-02-28", "DDoS protection service contract, rate limiting, CDN.", ""),
    ("R-019", "Inadequate logging delays incident detection", "Missing logs mean a breach is discovered weeks late.", "Cybersecurity", "D. Patel (SOC Lead)", 3, 4, 0.3, "Mitigate", "In Progress", "2027-01-31", "Centralize logs in Splunk, define logging standards, alert on log gaps.", ""),
    ("R-020", "Misconfigured firewall rule exposes database", "A firewall change accidentally exposes the database to the internet.", "Cybersecurity", "B. Martin (IT Manager)", 2, 5, 0.5, "Mitigate", "Open", "2026-12-22", "Change approval workflow, automated firewall rule review, weekly external scan.", ""),
    ("R-021", "Vendor invoice fraud (business email compromise)", "An attacker impersonates a vendor and redirects payments.", "Financial", "E. Smith (Compliance Officer)", 2, 4, 0.4, "Mitigate", "Open", "2027-03-31", "Out-of-band verification for payment changes, DMARC enforcement.", ""),
    ("R-022", "Shadow IT: unsanctioned cloud apps", "Teams use unapproved SaaS tools, storing company data outside controls.", "Operational", "C. Nguyen (GRC Lead)", 4, 3, 0.2, "Mitigate", "Open", "2027-04-30", "CASB discovery, approved-app catalogue, staff guidance.", ""),
    ("R-023", "Outdated incident response plan", "The IR plan has not been tested in 18 months and contacts are stale.", "Operational", "D. Patel (SOC Lead)", 3, 3, 0.2, "Mitigate", "Open", "2027-01-20", "Annual tabletop exercise, quarterly contact verification.", ""),
    ("R-024", "AI tool leaks confidential data in prompts", "Staff paste confidential data into a public AI assistant.", "Privacy", "E. Smith (Compliance Officer)", 3, 3, 0.2, "Mitigate", "Open", "2027-02-15", "Approved AI tool list, DLP rules, staff guidance.", ""),
    ("R-025", "Key-person dependency in security team", "Only one person knows the SIEM configuration; absence would stall response.", "Operational", "A. Chen (CISO)", 3, 2, 0.3, "Mitigate", "Open", "2027-05-31", "Cross-training, runbooks for all SIEM use cases.", ""),
]

AUDITS = [
    ("AUD-001", "Access Control Review 2026", "Logical access to production systems, privileged accounts, and joiner/mover/leaver process.", "Verify access is granted on least-privilege basis and removed promptly.", "Internal Audit Team", "2026-10-01", "2026-11-15", "Completed"),
    ("AUD-002", "Incident Response Readiness Audit", "Incident response plan, Splunk alerting, tabletop exercise records.", "Assess whether the organization can detect, contain, and recover from a security incident.", "Internal Audit Team", "2026-11-01", "2026-12-15", "In Progress"),
    ("AUD-003", "Vendor Management Audit", "Vendor inventory, due diligence files, contracts, and monitoring.", "Assess third-party risk management coverage and evidence.", "Internal Audit Team", "2027-01-05", "2027-02-28", "Planned"),
]

FINDINGS = [
    ("F-001", "AUD-001", "12 dormant privileged accounts not reviewed in 6 months", "Privileged accounts with no login in 180 days remain enabled.", "High", "B. Martin (IT Manager)", "Open", "2027-01-15", "Disable dormant privileged accounts and run quarterly access reviews."),
    ("F-002", "AUD-001", "3 leavers retained system access for over 30 days", "Access was not revoked on the last working day for 3 of 20 sampled leavers.", "High", "F. Jones (HR Lead)", "In Progress", "2027-01-31", "Automate leaver access revocation via HR system integration."),
    ("F-003", "AUD-001", "Shared admin account in use by 4 engineers", "A shared root credential is used instead of named accounts, so actions cannot be attributed.", "Critical", "B. Martin (IT Manager)", "Open", "2026-12-31", "Remove shared account; issue named privileged accounts with MFA."),
    ("F-004", "AUD-001", "MFA not enforced on 2 legacy applications", "Two legacy apps allow password-only login.", "Medium", "B. Martin (IT Manager)", "Open", "2027-03-31", "Place legacy apps behind SSO with MFA or retire them."),
    ("F-005", "AUD-002", "Incident response plan not tested in 18 months", "No tabletop exercise record exists since June 2025.", "High", "D. Patel (SOC Lead)", "In Progress", "2027-01-20", "Run a ransomware tabletop exercise and record lessons learned."),
    ("F-006", "AUD-002", "Splunk alert for failed logins has no documented owner", "The brute-force alert fires but nobody is assigned to triage it.", "Medium", "D. Patel (SOC Lead)", "Open", "2027-01-15", "Assign alert ownership in the SOC runbook."),
    ("F-007", "AUD-002", "Incident evidence retention is 30 days, below the 90-day policy", "Log retention in the SIEM is shorter than the policy requires.", "Medium", "D. Patel (SOC Lead)", "Open", "2027-02-28", "Increase Splunk index retention to 90 days."),
    ("F-008", "AUD-002", "No after-action review for the March phishing incident", "The incident was contained but no lessons-learned review was held.", "Low", "D. Patel (SOC Lead)", "Open", "2027-02-15", "Hold an after-action review and file the report."),
    ("F-009", "AUD-001", "Password policy allows 8-character passwords", "Policy minimum is 8 characters; current good practice is 12+.", "Low", "B. Martin (IT Manager)", "Remediated", "2026-12-01", "Policy updated to 12 characters minimum; enforced in directory."),
]

VENDORS = [
    ("V-001", "CloudHost Inc. (fictional)", "Cloud hosting (IaaS)", "Customer data, system data", "Privileged", "High", 72, "Assessed", "Conditionally Approved", "SOC 2 Type II report on file (fictional)", 78),
    ("V-002", "PayGate Ltd. (fictional)", "Payment processing", "Cardholder data", "Limited", "High", 68, "Assessed", "Approved", "PCI DSS attestation on file (fictional)", 85),
    ("V-003", "MailFlow SaaS (fictional)", "Email security gateway", "Email content", "Limited", "Medium", 45, "Assessed", "Approved", "ISO 27001 certificate on file (fictional)", 82),
    ("V-004", "DataClean Analytics (fictional)", "Data analytics platform", "Customer data (anonymised)", "Limited", "Medium", 52, "In Progress", "Pending", "Questionnaire returned; evidence pending", 61),
    ("V-005", "OfficeSupplies Co. (fictional)", "Office supplies", "None", "None", "Low", 12, "Assessed", "Approved", "N/A — no data access", 90),
    ("V-006", "RecruitPro (fictional)", "Recruitment platform", "Candidate personal data", "Limited", "Medium", 48, "Assessed", "Conditionally Approved", "DPA signed; security questionnaire 70/100", 70),
    ("V-007", "CyberSec MSSP (fictional)", "Managed SOC services", "Security logs, system data", "Privileged", "Critical", 81, "Assessed", "Conditionally Approved", "SOC 2 Type II report on file (fictional); pen test pending", 74),
    ("V-008", "PrintWorks (fictional)", "Print and mail services", "Customer names and addresses", "None", "Low", 18, "Not Assessed", "Pending", "Questionnaire not yet sent", 0),
]

POLICIES = [
    ("POL-001", "Information Security Policy", "Information Security", "A. Chen (CISO)", "2.1", "Approved", "2027-06-01", "Board of Directors", 0.94, "EXAMPLE TEMPLATE — Sets out the principles, roles, and responsibilities for protecting Acme information assets. [Adapt to your organization; not legal advice.]"),
    ("POL-002", "Access Control Policy", "Access Control", "B. Martin (IT Manager)", "1.4", "Approved", "2027-03-01", "A. Chen (CISO)", 0.91, "EXAMPLE TEMPLATE — Least privilege, named accounts only, MFA for privileged and remote access, quarterly access reviews, prompt leaver revocation."),
    ("POL-003", "Incident Response Policy", "Incident Response", "D. Patel (SOC Lead)", "1.2", "Approved", "2027-02-01", "A. Chen (CISO)", 0.88, "EXAMPLE TEMPLATE — Defines incident severity, response roles, containment, eradication, recovery, and lessons-learned steps."),
    ("POL-004", "Data Protection and Privacy Policy", "Data Protection", "E. Smith (Compliance Officer)", "1.6", "Approved", "2027-05-01", "Board of Directors", 0.92, "EXAMPLE TEMPLATE — How personal data is collected, used, retained, and protected; data subject rights and breach notification."),
    ("POL-005", "Password Policy", "Access Control", "B. Martin (IT Manager)", "1.1", "Approved", "2027-01-15", "A. Chen (CISO)", 0.89, "EXAMPLE TEMPLATE — Minimum 12 characters, MFA required, no password reuse, breached-password screening."),
    ("POL-006", "Acceptable Use Policy", "Information Security", "F. Jones (HR Lead)", "1.3", "Approved", "2027-04-01", "A. Chen (CISO)", 0.95, "EXAMPLE TEMPLATE — Acceptable use of company systems, email, internet, and AI tools; prohibited activities."),
    ("POL-007", "Remote Working Policy", "Information Security", "F. Jones (HR Lead)", "1.0", "Under Review", "2027-01-31", "", 0.76, "EXAMPLE TEMPLATE — Secure home working: VPN, encrypted devices, clear-desk, no public Wi-Fi without VPN."),
    ("POL-008", "Vendor Management Policy", "Third-Party Risk", "C. Nguyen (GRC Lead)", "1.2", "Approved", "2027-03-15", "A. Chen (CISO)", 0.84, "EXAMPLE TEMPLATE — Vendor onboarding, risk assessment, contracts, monitoring, and exit."),
    ("POL-009", "Backup and Recovery Policy", "Operations", "B. Martin (IT Manager)", "1.0", "Draft", "2027-02-28", "", 0.0, "EXAMPLE TEMPLATE — Backup frequency, offline copies, restore testing, RTO/RPO targets. DRAFT — not yet approved."),
    ("POL-010", "AI Usage Policy", "Data Protection", "E. Smith (Compliance Officer)", "1.0", "Under Review", "2027-02-15", "", 0.62, "EXAMPLE TEMPLATE — Approved AI tools only; no confidential data in public AI assistants; output must be reviewed."),
]

INCIDENTS = [
    ("INC-001", "Brute-force attack on VPN gateway", "1,240 failed logins from 203.0.113.45 in 10 minutes.", "Critical", "Resolved", "Splunk (simulated)", "2026-11-03", "R-001", "PR.AA-03", "splunk_events: failed_login x1240 (synthetic)"),
    ("INC-002", "Phishing email delivered to 40 staff", "Phishing email bypassed the gateway; 3 users clicked.", "High", "Resolved", "Splunk (simulated)", "2026-11-07", "R-002", "PR.AT-01", "Email gateway logs (synthetic)"),
    ("INC-003", "Malware detected on endpoint FIN-114", "EDR quarantined a trojan on a finance workstation.", "High", "Contained", "Splunk (simulated)", "2026-11-12", "R-002", "PR.PS-03", "EDR alert (synthetic)"),
    ("INC-004", "Unusual privileged login at 02:14", "Admin login from an unusual IP at night.", "High", "Investigating", "Splunk (simulated)", "2026-11-15", "R-004", "PR.AA-03", "splunk_events: privileged_activity (synthetic)"),
    ("INC-005", "Port scan from external IP", "30 distinct ports probed on the perimeter firewall.", "Medium", "Resolved", "Splunk (simulated)", "2026-11-18", "R-001", "DE.CM-01", "Firewall logs (synthetic)"),
    ("INC-006", "Large outbound transfer to unknown host", "60 MB uploaded to an external host outside business hours.", "High", "Investigating", "Splunk (simulated)", "2026-11-21", "R-008", "PR.DS-02", "splunk_events: unusual_access (synthetic)"),
    ("INC-007", "Failed login spike on web portal", "180 failed logins on the customer portal in 5 minutes.", "Medium", "Resolved", "Splunk (simulated)", "2026-11-24", "R-001", "DE.AE-02", "splunk_events: failed_login (synthetic)"),
    ("INC-008", "Vendor support account used outside hours", "Vendor account active at 03:00 without a ticket.", "Medium", "Open", "Splunk (simulated)", "2026-11-26", "R-007", "GV.SC-03", "splunk_events: privileged_activity (synthetic)"),
    ("INC-009", "DNS tunnelling-style queries detected", "Long, high-entropy DNS labels from one host.", "Critical", "Contained", "Splunk (simulated)", "2026-11-28", "R-002", "DE.CM-01", "DNS logs (synthetic)"),
    ("INC-010", "Shared admin account used by 4 engineers", "Audit finding F-003 raised as an incident for tracking.", "High", "Open", "Splunk (simulated)", "2026-11-29", "R-004", "PR.AA-05", "Audit evidence (synthetic)"),
    ("INC-011", "Suspicious login after password reset", "Account logged in from a new country 10 minutes after reset.", "Medium", "Investigating", "Splunk (simulated)", "2026-12-01", "R-011", "PR.AA-03", "splunk_events: unusual_access (synthetic)"),
    ("INC-012", "Test incident — tabletop exercise", "Simulated ransomware scenario used in the IR tabletop.", "Low", "Closed", "Tabletop exercise", "2026-12-03", "R-009", "RS.MA-01", "Exercise notes (synthetic)"),
]

DEMO_USERS = [
    ("admin", "admin123", "admin", "Ada Admin (demo)"),
    ("analyst", "analyst123", "grc_analyst", "Ana Analyst (demo)"),
    ("auditor", "auditor123", "auditor", "Audrey Auditor (demo)"),
    ("reader", "reader123", "read_only", "Ravi Reader (demo)"),
]


def build_controls() -> list[tuple]:
    controls = []
    # NIST CSF 2.0 — one control per representative subcategory
    for i, (sub, outcome) in enumerate(sorted(NIST_SUBCATEGORIES.items()), 1):
        cat = sub.rsplit("-", 1)[0]
        func, cat_title = NIST_CATEGORIES[cat]
        controls.append((f"CTRL-N{i:02d}", f"NIST {sub}: {cat_title}", outcome,
                         OWNERS[i % len(OWNERS)], "NIST CSF 2.0", sub,
                         ["Implemented", "Partially Implemented", "Not Implemented"][i % 3],
                         ["Effective", "Partially Effective", "Not Assessed"][i % 3],
                         f"Evidence pack N-{i:02d} (synthetic)", 2 + (i % 3), "2026-11-15"))
    # ISO 27001:2022 — representative Annex A controls (16 of 93 tracked in the lab;
    # the full 93-control list is in src/frameworks.py ISO_ANNEX_A)
    iso_sample = ["A.5.1", "A.5.15", "A.5.16", "A.5.17", "A.5.24", "A.5.31", "A.5.34",
                  "A.6.3", "A.6.7", "A.7.2", "A.8.2", "A.8.5", "A.8.7", "A.8.8",
                  "A.8.13", "A.8.15", "A.8.16", "A.8.20", "A.8.24", "A.8.25"]
    for i, ref in enumerate(iso_sample, 1):
        controls.append((f"CTRL-I{i:02d}", f"ISO {ref}: {ISO_ANNEX_A[ref]}", ISO_ANNEX_A[ref],
                         OWNERS[(i + 2) % len(OWNERS)], "ISO 27001:2022", ref,
                         ["Implemented", "Partially Implemented", "Not Implemented", "Planned"][i % 4],
                         ["Effective", "Partially Effective", "Ineffective", "Not Assessed"][i % 4],
                         f"SoA evidence I-{i:02d} (synthetic)", 2 + (i % 3), "2026-11-20"))
    # SOC 2 — representative criteria
    soc_sample = ["CC1.1", "CC1.4", "CC2.1", "CC3.2", "CC4.2", "CC5.1", "CC6.1", "CC6.2",
                  "CC6.6", "CC7.2", "CC7.3", "CC8.1", "CC9.1", "A1.2", "A1.3", "PI1.2",
                  "C1.1", "P1.1", "P5.1", "P6.1"]
    for i, ref in enumerate(soc_sample, 1):
        cat, title = SOC2_CRITERIA[ref]
        controls.append((f"CTRL-S{i:02d}", f"SOC 2 {ref} ({cat}): {title}", title,
                         OWNERS[(i + 1) % len(OWNERS)], "SOC 2", ref,
                         ["Implemented", "Partially Implemented", "Not Implemented"][i % 3],
                         ["Effective", "Partially Effective", "Not Assessed"][i % 3],
                         f"Readiness evidence S-{i:02d} (synthetic)", 2 + (i % 3), "2026-11-25"))
    return controls


def seed(db_path: str | None = None, reset: bool = False) -> dict:
    conn = init_db(db_path)
    if reset:
        for t in ["risks", "controls", "audits", "findings", "vendors", "policies",
                  "incidents", "splunk_events", "users", "audit_log"]:
            conn.execute(f"DELETE FROM {t}")
        conn.commit()
    insert_many(conn, "risks",
                ["id", "title", "description", "category", "owner", "likelihood", "impact",
                 "control_effectiveness", "treatment", "status", "due_date", "mitigation_plan",
                 "acceptance_rationale", "created"],
                [(r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7], r[8], r[9], r[10], r[11], r[12], "2026-11-01")
                 for r in RISKS])
    controls = build_controls()
    insert_many(conn, "controls",
                ["id", "title", "description", "owner", "framework", "framework_ref",
                 "implementation_status", "effectiveness", "evidence_ref", "maturity", "last_assessed"],
                controls)
    insert_many(conn, "audits",
                ["id", "title", "scope", "objectives", "auditor", "start_date", "end_date", "status"], AUDITS)
    insert_many(conn, "findings",
                ["id", "audit_id", "title", "description", "severity", "owner", "status",
                 "due_date", "corrective_action"], FINDINGS)
    insert_many(conn, "vendors",
                ["id", "name", "service", "data_handled", "access_level", "inherent_risk",
                 "risk_score", "assessment_status", "approval_status", "compliance_evidence",
                 "questionnaire_score"], VENDORS)
    insert_many(conn, "policies",
                ["id", "title", "category", "owner", "version", "status", "review_date",
                 "approved_by", "acknowledgement_rate", "content"], POLICIES)
    insert_many(conn, "incidents",
                ["id", "title", "description", "severity", "status", "source", "detected_date",
                 "risk_id", "control_id", "evidence_ref"], INCIDENTS)
    insert_many(conn, "users", ["username", "password_hash", "role", "full_name"],
                [(u, hash_password(p), r, n) for u, p, r, n in DEMO_USERS])
    events = generate_synthetic_events(200, seed=42)
    n_events = ingest_events(conn, events)
    map_events_to_risks(conn)
    log_action(conn, "system", "seed", "Synthetic dataset seeded")
    counts = {"risks": len(RISKS), "controls": len(controls), "audits": len(AUDITS),
              "findings": len(FINDINGS), "vendors": len(VENDORS), "policies": len(POLICIES),
              "incidents": len(INCIDENTS), "splunk_events": n_events, "users": len(DEMO_USERS)}
    conn.close()
    return counts


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default=None)
    ap.add_argument("--reset", action="store_true")
    args = ap.parse_args()
    counts = seed(args.db, reset=args.reset)
    print("Seeded:", counts)
