# question_bank.py
import json

# ARFF-safe tokens (underscores instead of spaces).
QUESTIONS = {
  "attack_type": ["phishing","ransomware","insider","ddos","malware","supply_chain"],
  "malware_detected": ["yes","no"],
  "suspicious_email": ["yes","no"],
  "lateral_movement": ["yes","no"],
  "attack_source": ["internal","external","unknown"],

  "hosts_affected": [1,5,10,20,50,100,200],  # numeric-like

  "critical_server": ["yes","no"],
  "cloud_systems": ["yes","no"],
  "downtime_gt_2h": ["yes","no"],
  "customer_services": ["yes","no"],

  "data_type": ["none","PII","PHI","PCI","trade_secrets"],
  "exfiltration": ["yes","no"],
  "encryption": ["none","some","widespread"],  # MCQ (not just yes/no)
  "db_compromised": ["yes","no"],
  "backup_affected": ["yes","no"],

  "user_compromised": ["yes","no"],
  "admin_compromised": ["yes","no"],
  "domain_admin": ["yes","no"],
  "priv_escalation_tool": ["yes","no"],
  "mfa_bypass": ["yes","no"],

  "containment": ["yes","no"],
  "time_to_containment": ["lt_1h","h1_6","h6_24","gt_24h"],  # MCQ
  "forensic_logging": ["yes","no"],
  "detection_source": ["SOC","IDS","EDR","none"],            # MCQ
  "law_enforcement": ["yes","no"],

  "financial_loss": ["lt_10k","_10k_100k","_100k_1m","gt_1m"],  # MCQ
  "regulatory_fine": ["yes","no"],
  "customer_trust": ["yes","no"],
  "ip_stolen": ["yes","no"],
  "dr_plan_triggered": ["yes","no"],

  "attack_targeting": ["targeted","opportunistic"],  # MCQ
  "larger_campaign": ["yes","no"],
  "actor_identified": ["state","criminal","insider","unknown"],  # MCQ
  "seen_before": ["yes","no"],
  "zero_day": ["yes","no"],

  "social_engineering": ["yes","no"],
  "vendor_involved": ["yes","no"],
  "supply_chain": ["yes","no"],
  "logs_tampered": ["yes","no"],
  "detected_by": ["internal","external"]  # MCQ
}

with open("questions.json","w") as f:
    json.dump(QUESTIONS, f, indent=2)

print(f"✅ Saved 40 questions to questions.json")
for i,k in enumerate(QUESTIONS.keys(),1):
    print(f"{i:02d}. {k}: {QUESTIONS[k]}")
