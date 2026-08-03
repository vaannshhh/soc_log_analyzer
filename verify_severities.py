import re
with open('modules/rule_engine.py', 'r', encoding='utf-8') as f:
    src = f.read()
pairs = re.findall(r'"attack_type":\s*"([^"]+)"[^}]*?"severity":\s*"([^"]+)"', src, re.DOTALL)
print(f"{'Attack Type':<40} Severity")
print('-' * 55)
for name, sev in pairs:
    icon = "[CRIT]" if sev == "Critical" else ("[HIGH]" if sev == "High" else ("[MED]" if sev == "Medium" else "[LOW]"))
    print(f"  {icon} {name:<38} {sev}")
