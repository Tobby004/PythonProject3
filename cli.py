# expert_system_cli.py
import json

# Load the 40-question bank
QUESTIONS = json.load(open("questions.json","r"))

# Friendly prompts (you can tweak wording if you like)
PROMPTS = {
  "attack_type": "What type of incident is suspected?",
  "malware_detected": "Was malware detected on endpoints?",
  "suspicious_email": "Was suspicious email traffic observed?",
  "lateral_movement": "Evidence of lateral movement?",
  "attack_source": "What is the likely source of attack?",
  "hosts_affected": "Approx. number of hosts affected?",
  "critical_server": "Is a business-critical server affected?",
  "cloud_systems": "Were cloud systems disrupted?",
  "downtime_gt_2h": "Has downtime exceeded 2 hours?",
  "customer_services": "Are customer-facing services affected?",
  "data_type": "What type of data is involved?",
  "exfiltration": "Was data exfiltration observed/suspected?",
  "encryption": "Level of encryption/destruction observed?",
  "db_compromised": "Was database access compromised?",
  "backup_affected": "Were backups affected?",
  "user_compromised": "Any user accounts compromised?",
  "admin_compromised": "Any admin accounts compromised?",
  "domain_admin": "Domain admin/root compromise?",
  "priv_escalation_tool": "Privilege escalation tool detected?",
  "mfa_bypass": "Was MFA bypassed?",
  "containment": "Has containment been applied?",
  "time_to_containment": "Time to containment",
  "forensic_logging": "Is forensic logging available?",
  "detection_source": "How was it detected?",
  "law_enforcement": "Was law enforcement notified?",
  "financial_loss": "Estimated financial loss?",
  "regulatory_fine": "Is a regulatory fine likely?",
  "customer_trust": "Has customer trust been affected?",
  "ip_stolen": "Was intellectual property stolen?",
  "dr_plan_triggered": "Was the disaster recovery plan triggered?",
  "attack_targeting": "Was the attack targeted or opportunistic?",
  "larger_campaign": "Part of a larger campaign?",
  "actor_identified": "Threat actor type (if known)?",
  "seen_before": "Have we seen this vector before?",
  "zero_day": "Did it exploit a zero-day?",
  "social_engineering": "Was social engineering involved?",
  "vendor_involved": "Were third-party vendors involved?",
  "supply_chain": "Was the supply chain affected?",
  "logs_tampered": "Were logs tampered with?",
  "detected_by": "Detected internally or externally?"
}

def ask_nominal(key, options):
    # show enumerated MCQ options; force valid choice
    while True:
        print(f"\n{PROMPTS[key]}")
        for i,opt in enumerate(options,1):
            print(f"  {i}. {opt}")
        ans = input("Choose number: ").strip()
        if ans.isdigit() and 1 <= int(ans) <= len(options):
            return options[int(ans)-1]
        print("Invalid choice. Try again.")

def ask_numeric_like(key, options):
    while True:
        print(f"\n{PROMPTS[key]} (options: {options})")
        ans = input("Enter a number (choose closest bucket): ").strip()
        # accept free number; map to nearest bucket
        if ans.isdigit():
            n = int(ans)
            # choose nearest bucket from options
            nearest = min(options, key=lambda x: abs(x-n))
            return nearest
        print("Enter an integer number.")

def evaluate_case(c):
    """
    Heuristic, rule-based reasoning (NOT a formula).
    Returns (severity, rule_label).
    The engine references many answers, but ensures we asked >= 8 before deciding.
    """
    # CRITICAL rules
    if c["attack_type"] == "ransomware" and c["encryption"] in ["some","widespread"] and (c["backup_affected"]=="yes" or c["dr_plan_triggered"]=="yes"):
        return "critical","R1: Ransomware+encryption(+backup/DR) => CRITICAL"
    if c["domain_admin"] == "yes" and (c["lateral_movement"]=="yes" or c["hosts_affected"]>=100):
        return "critical","R2: Domain admin + spread => CRITICAL"
    if c["exfiltration"] == "yes" and c["data_type"] in ["PII","PHI","PCI"] and c["financial_loss"] in ["_100k_1m","gt_1m"]:
        return "critical","R3: Regulated exfil + high loss => CRITICAL"

    # HIGH rules
    if c["admin_compromised"]=="yes" or c["mfa_bypass"]=="yes":
        return "high","R4: Admin/MFA bypass => HIGH"
    if c["encryption"] in ["some","widespread"] and c["hosts_affected"]>=20:
        return "high","R5: Encryption + >=20 hosts => HIGH"
    if c["exfiltration"]=="yes" and c["data_type"] in ["PII","PHI","PCI","trade_secrets"]:
        return "high","R6: Sensitive exfil => HIGH"
    if c["customer_services"]=="yes" and c["downtime_gt_2h"]=="yes":
        return "high","R7: Customer services + prolonged outage => HIGH"

    # LOW rules
    if c["attack_type"]=="phishing" and c["exfiltration"]=="no" and c["hosts_affected"]<=5 and c["containment"]=="yes" and c["time_to_containment"] in ["lt_1h","h1_6"]:
        return "low","R8: Contained phishing, small scope => LOW"
    if c["critical_server"]=="no" and c["downtime_gt_2h"]=="no" and c["customer_services"]=="no" and c["encryption"]=="none":
        return "low","R9: No critical impact or encryption => LOW"

    # Default
    return "medium","R10: Otherwise => MEDIUM"

def main():
    print("\n=== Cybersecurity Incident Expert System (Interactive) ===")
    answers = {}

    # We ask a **core gate of 10 questions first** (meets the '≥7 per branch' rule)
    core_order = [
        "encryption","exfiltration","data_type","hosts_affected","domain_admin",
        "admin_compromised","containment","time_to_containment","critical_server","customer_services"
    ]

    # After core, we continue through the rest (total >30 questions asked)
    remaining = [k for k in QUESTIONS.keys() if k not in core_order]

    # Ask core gate
    for key in core_order:
        opts = QUESTIONS[key]
        if key == "hosts_affected":
            answers[key] = ask_numeric_like(key, opts)
        else:
            answers[key] = ask_nominal(key, opts)

    # Branching follow-ups (still asking, not concluding yet)
    if answers["encryption"] != "none":
        for key in ["attack_type","backup_affected","dr_plan_triggered","lateral_movement"]:
            answers[key] = ask_nominal(key, QUESTIONS[key])

    if answers["exfiltration"] == "yes":
        for key in ["ip_stolen","customer_trust","financial_loss","regulatory_fine"]:
            answers[key] = ask_nominal(key, QUESTIONS[key])

    if answers["domain_admin"] == "no":
        # ask about lower-privilege compromise
        for key in ["user_compromised","admin_compromised","mfa_bypass","priv_escalation_tool"]:
            answers[key] = ask_nominal(key, QUESTIONS[key])

    # Ask the rest so the system **asks between 30 and 50 in total**
    asked = set(answers.keys())
    for key in remaining:
        if key not in asked:
            if key == "hosts_affected":
                continue
            answers[key] = ask_nominal(key, QUESTIONS[key])

    # Evaluate (after the user has answered 30–40+ questions)
    severity, rule = evaluate_case(answers)
    print("\n=== RESULT ===")
    print(f"Severity: {severity.upper()}")
    print(f"Rule fired: {rule}")

    # Show a compact summary of key signals used by rules
    keys_to_show = ["attack_type","encryption","exfiltration","data_type","hosts_affected",
                    "domain_admin","admin_compromised","mfa_bypass","critical_server",
                    "customer_services","backup_affected","dr_plan_triggered","financial_loss"]
    print("\nKey answers:")
    for k in keys_to_show:
        if k in answers:
            print(f"- {k}: {answers[k]}")

if __name__ == "__main__":
    main()
