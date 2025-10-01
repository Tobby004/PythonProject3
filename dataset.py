# generate_dataset.py
import json, random
import pandas as pd

QUESTIONS = json.load(open("questions.json","r"))

def severity_from_case(c):
    if c["attack_type"] == "ransomware" and c["encryption"] in ["some","widespread"] and (c["backup_affected"]=="yes" or c["dr_plan_triggered"]=="yes"):
        return "critical"
    if c["domain_admin"] == "yes" and (c["lateral_movement"]=="yes" or c["hosts_affected"]>=100):
        return "critical"
    if c["exfiltration"] == "yes" and c["data_type"] in ["PII","PHI","PCI"] and c["financial_loss"] in ["_100k_1m","gt_1m"]:
        return "critical"

    if c["admin_compromised"]=="yes" or c["mfa_bypass"]=="yes":
        return "high"
    if c["encryption"] in ["some","widespread"] and c["hosts_affected"]>=20:
        return "high"
    if c["exfiltration"]=="yes" and c["data_type"] in ["PII","PHI","PCI","trade_secrets"]:
        return "high"
    if c["customer_services"]=="yes" and c["downtime_gt_2h"]=="yes":
        return "high"

    if c["attack_type"]=="phishing" and c["exfiltration"]=="no" and c["hosts_affected"]<=5 and c["containment"]=="yes" and c["time_to_containment"] in ["lt_1h","h1_6"]:
        return "low"
    if c["critical_server"]=="no" and c["downtime_gt_2h"]=="no" and c["customer_services"]=="no" and c["encryption"]=="none":
        return "low"

    return "medium"

def sample_case():
    case = {}
    for k, opts in QUESTIONS.items():
        if k == "hosts_affected":
            case[k] = random.choice(opts)
        else:
            case[k] = random.choice(opts)
    case["severity"] = severity_from_case(case)
    return case

random.seed(42)
N = 120
rows = [sample_case() for _ in range(N)]
df = pd.DataFrame(rows)

# Write ARFF
with open("cyber_incidents.arff","w") as f:
    f.write("@relation cyber_incidents\n\n")
    for col in df.columns:
        if col == "severity":
            f.write("@attribute severity {low,medium,high,critical}\n")
        elif col == "hosts_affected":
            f.write("@attribute hosts_affected numeric\n")
        else:
            dom = ",".join(QUESTIONS[col])
            f.write(f"@attribute {col} {{{dom}}}\n")
    f.write("\n@data\n")
    for _, r in df.iterrows():
        f.write(",".join(str(v) for v in r.values) + "\n")
dir cyber_incidents.arff

print(f"✅ Wrote {N} rows to cyber_incidents.arff")
