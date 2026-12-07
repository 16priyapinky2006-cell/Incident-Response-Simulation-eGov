#!/usr/bin/env python3
"""Tabletop incident simulation: phishing leading to unauthorised access to application records.
Fictional organisation, fictional data. Prints the lifecycle timeline and response metrics."""
import csv
from datetime import datetime
from pathlib import Path

D = "2026-12-06 "
EVENTS = [
 ("09:42","Preparation","Phishing email 'Password expiry' delivered to 4 staff","Mail gateway","-"),
 ("09:47","Attack","Clerk enters password on fake login page","Attacker","T1566 / T1078"),
 ("10:05","Attack","Login to staff portal from unknown IP 198.51.100.77 (Medium alert, not triaged)","Attacker","T1078"),
 ("10:15","Attack","Bulk export of 4,200 application records (Critical alert)","Attacker","T1213 / T1030"),
 ("10:21","Detection","SOC analyst acknowledges Critical alert","SOC analyst","-"),
 ("10:24","Analysis","Incident declared, severity Critical, incident commander assigned","Incident commander","-"),
 ("10:31","Containment","Account disabled, sessions killed, IP blocked at firewall","IT operations","-"),
 ("10:38","Containment","CISO and Head of Society informed","Incident commander","-"),
 ("10:50","Analysis","Logs copied and hashed as evidence","SOC analyst","-"),
 ("11:20","Analysis","Scope confirmed: 4,200 records (names, application IDs, phone). No ID images","SOC analyst","-"),
 ("11:45","Reporting","Incident reported to CERT-In","CISO","-"),
 ("12:30","Eradication","Phishing domain blocked, mail removed from 3 mailboxes, password reset","IT operations","-"),
 ("14:00","Recovery","Account restored with MFA, enhanced monitoring for 7 days","IT operations","-"),
 ("16:30","Lessons","Review meeting held, actions assigned","Incident commander","-"),
]
def t(x): return datetime.strptime(D + x, "%Y-%m-%d %H:%M")
def mins(a, b): return int((t(b) - t(a)).total_seconds() // 60)

print("INCIDENT NS-IR-001 SIMULATION (fictional)\n")
for ti, ph, ev, who, m in EVENTS:
    print(f"{ti}  {ph:12} {ev[:84]}")
Path("reports").mkdir(exist_ok=True)
with open("reports/incident_log.csv", "w", newline="") as f:
    w = csv.writer(f); w.writerow(["time","phase","event","actor","mitre"]); w.writerows(EVENTS)

metrics = [
 ("First malicious login to Critical alert", mins("10:05","10:15"), 10),
 ("Critical alert to analyst acknowledgement", mins("10:15","10:21"), 15),
 ("Acknowledgement to containment", mins("10:21","10:31"), 30),
 ("First malicious login to containment", mins("10:05","10:31"), 30),
 ("Noticing to CERT-In report (limit 360)", mins("10:24","11:45"), 360),
]
print(f"\n{'METRIC':46}{'MIN':>5}{'TARGET':>8}  RESULT")
for n, v, tg in metrics:
    print(f"{n:46}{v:>5}{tg:>8}  {'MET' if v <= tg else 'MISSED'}")
print("\nNote: the first Medium alert at 10:05 was not triaged; that is the main detection gap.")
