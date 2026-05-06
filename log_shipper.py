import time
import os
import requests

LOG_FILE = "vuln_access.log"
SOC_API_URL = "http://127.0.0.1:5000/api/ingest_stream"

def follow_file(filepath):
    """Generator that yields new lines added to a file (like 'tail -f')."""
    # Wait until the file exists
    while not os.path.exists(filepath):
        print(f"Waiting for {filepath} to be created by the server...")
        time.sleep(2)
        
    with open(filepath, 'r') as file:
        file.seek(0, 2)  # Go to the end of the file
        # Keep console output ASCII-compatible (Windows default encoding can fail on emoji).
        print(f"Tailing {filepath} successfully. Waiting for live attacks...\n")
        while True:
            line = file.readline()
            if not line:
                time.sleep(0.5)  # Sleep briefly
                continue
            yield line

if __name__ == '__main__':
    print("=================================================")
    print("SIEM Log Shipper / Agent")
    print(f"Targeting: {LOG_FILE}")
    print(f"Forwarding to SOC: {SOC_API_URL}")
    print("=================================================")
    print("Instructions:")
    print("1. Ensure your SOC is running on port 5000")
    print("2. Ensure vuln_server.py is running on port 8888")
    print("3. Attack port 8888 via web browser or curl commands")
    print("=================================================\n")

    for raw_log_line in follow_file(LOG_FILE):
        raw_log_line = raw_log_line.strip()
        if not raw_log_line: continue
        
        print(f"Detected attack traffic! Forwarding -> {raw_log_line[:60]}...")
        
        try:
            payload = {"raw_log": raw_log_line}
            response = requests.post(SOC_API_URL, json=payload, timeout=2)
            
            if response.status_code == 200:
                result = response.json()
                alerts = result.get('alerts_generated', 0)
                if alerts > 0:
                    print(f"   SOC Triggered {alerts} Alerts on Dashboard!")
                else:
                    print(f"   Processed as benign traffic.")
            else:
                 print(f"   SOC returned Error {response.status_code}.")
                 
        except Exception as e:
            print(f"   Network failure forwarding to SOC: {e}")
