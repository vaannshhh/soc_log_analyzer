import time
import os
import requests
import threading

LOG_FILES = ["vuln_access.log", "data/scan_events.log"]
SOC_API_URL = "http://127.0.0.1:5000/api/ingest_stream"

def follow_file(filepath):
    """Generator that yields new lines added to a file (like 'tail -f')."""
    # Wait until the file exists
    while not os.path.exists(filepath):
        print(f"Waiting for {filepath} to be created...")
        time.sleep(2)
        
    with open(filepath, 'r') as file:
        file.seek(0, 2)  # Go to the end of the file
        print(f"Tailing {filepath} successfully. Waiting for live events...\n")
        while True:
            # Check for file truncation
            try:
                if os.path.exists(filepath):
                    curr_pos = file.tell()
                    if os.path.getsize(filepath) < curr_pos:
                        file.seek(0)
            except Exception:
                pass
                
            line = file.readline()
            if not line:
                time.sleep(0.5)  # Sleep briefly
                continue
            yield line

def ship_log_file(filepath):
    # Ensure directory and file exist
    dir_name = os.path.dirname(filepath)
    if dir_name:
        os.makedirs(dir_name, exist_ok=True)
    if not os.path.exists(filepath):
        with open(filepath, 'w') as f:
            pass

    for raw_log_line in follow_file(filepath):
        raw_log_line = raw_log_line.strip()
        if not raw_log_line: 
            continue
        
        print(f"[{os.path.basename(filepath)}] Detected traffic! Forwarding -> {raw_log_line[:60]}...")
        
        try:
            payload = {"raw_log": raw_log_line}
            response = requests.post(SOC_API_URL, json=payload, timeout=2)
            
            if response.status_code == 200:
                result = response.json()
                alerts = result.get('alerts_generated', 0)
                if alerts > 0:
                    print(f"   [{os.path.basename(filepath)}] SOC Triggered {alerts} Alerts on Dashboard!")
                else:
                    print(f"   [{os.path.basename(filepath)}] Processed as benign traffic.")
            else:
                 print(f"   [{os.path.basename(filepath)}] SOC returned Error {response.status_code}.")
                 
        except Exception as e:
            print(f"   [{os.path.basename(filepath)}] Network failure forwarding to SOC: {e}")

if __name__ == '__main__':
    print("=================================================")
    print("SIEM Log Shipper / Agent")
    print(f"Targeting files: {LOG_FILES}")
    print(f"Forwarding to SOC: {SOC_API_URL}")
    print("=================================================\n")

    threads = []
    for log_file in LOG_FILES:
        t = threading.Thread(target=ship_log_file, args=(log_file,))
        t.daemon = True
        t.start()
        threads.append(t)
        
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nShutting down SIEM Log Shipper...")
