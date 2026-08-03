import csv
import os

def generate_csv_report(filepath, alerts):
    """
    Generates a CSV report from the active alerts.
    """
    os.makedirs(os.path.dirname(filepath), exist_ok=True)
    
    with open(filepath, 'w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=[
            "timestamp", "ip_address", "endpoint", 
            "attack_type", "severity", "description", "suggested_action"
        ])
        writer.writeheader()
        writer.writerows(alerts)
        
    return filepath
