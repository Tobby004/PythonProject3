from graphviz import Digraph

# Create decision tree
dot = Digraph(comment="Cybersecurity Incident Severity Expert System")

# Root
dot.node("Q1", "Encryption/Destruction observed?\n(MCQ: none/some/widespread)")

# Branch: No Encryption
dot.node("Q2", "Data Exfiltration suspected? (yes/no)")
dot.edge("Q1", "Q2", label="No")

dot.node("Q3", "Business Criticality? (low/mod/high/critical)")
dot.edge("Q2", "Q3", label="No")

dot.node("LOW", "LOW Severity", shape="box", style="filled", color="lightblue")
dot.edge("Q3", "LOW", label="Low/Moderate")

dot.node("MED1", "MEDIUM Severity", shape="box", style="filled", color="orange")
dot.edge("Q3", "MED1", label="High/Critical")

dot.node("Q4", "Regulated Data involved? (PII/PHI/PCI/Trade secrets/None)")
dot.edge("Q2", "Q4", label="Yes")

dot.node("HIGH1", "HIGH Severity", shape="box", style="filled", color="red")
dot.edge("Q4", "HIGH1", label="PII/PHI/PCI")

dot.node("MED2", "MEDIUM Severity", shape="box", style="filled", color="orange")
dot.edge("Q4", "MED2", label="None")

# Branch: Yes Encryption
dot.node("Q5", "Privilege Level Compromised?\n(user/admin/domain_admin)")
dot.edge("Q1", "Q5", label="Yes")

dot.node("Q6", "Containment Applied? (yes/no)")
dot.edge("Q5", "Q6", label="User/Admin")

dot.node("HIGH2", "HIGH Severity", shape="box", style="filled", color="red")
dot.edge("Q6", "HIGH2", label="Yes")

dot.node("CRIT1", "CRITICAL Severity", shape="box", style="filled", color="purple")
dot.edge("Q6", "CRIT1", label="No")

dot.node("Q7", "Hosts Affected? (<=20 / >20)")
dot.edge("Q5", "Q7", label="Domain Admin")

dot.node("HIGH3", "HIGH Severity", shape="box", style="filled", color="red")
dot.edge("Q7", "HIGH3", label="<=20")

dot.node("CRIT2", "CRITICAL Severity", shape="box", style="filled", color="purple")
dot.edge("Q7", "CRIT2", label=">20")

# Export to file
dot.render("expert_system_tree", format="png", cleanup=True)
print("✅ Expert system decision tree saved as expert_system_tree.png")
