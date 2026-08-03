import socket
import threading
import time
import os

# Ports to listen on (Honeyports)
# If a port is already in use on your system, it will simply skip it and listen on the remaining ones.
HONEYPORTS = [21, 22, 23, 110, 143, 445, 1433, 3306, 3389, 8081]
LOG_FILE = "data/scan_events.log"

def handle_connection(client_sock, client_addr, port):
    try:
        ip = client_addr[0]
        timestamp = time.strftime('%d/%b/%Y:%H:%M:%S +0000')
        log_line = f'{ip} - - [{timestamp}] "PORT_SCAN_ATTEMPT target_port={port}" 200 0\n'
        
        # Write to log file
        os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(log_line)
            
        print(f"[PORT SCAN DETECTED] IP {ip} connected to honeyport {port}.")
    except Exception as e:
        print(f"Error handling connection: {e}")
    finally:
        try:
            client_sock.close()
        except:
            pass

def start_honeyport(port):
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        server.bind(('0.0.0.0', port))
        server.listen(10)
        print(f"Honeyport listener active on port {port}...")
        while True:
            client_sock, client_addr = server.accept()
            t = threading.Thread(target=handle_connection, args=(client_sock, client_addr, port))
            t.daemon = True
            t.start()
    except OSError:
        # Port is already in use by the OS or another service, skip silently
        pass
    except Exception as e:
        print(f"Failed to start Honeyport on port {port}: {e}")

def main():
    print("Vansh Systems Active Port Scan Detector initializing...")
    os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
    
    threads = []
    for port in HONEYPORTS:
        t = threading.Thread(target=start_honeyport, args=(port,))
        t.daemon = True
        t.start()
        threads.append(t)
        
    print(f"Scan detection active! Events will be written to {LOG_FILE}\n")
    
    # Keep the main thread alive
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nShutting down Port Scan Detector...")

if __name__ == '__main__':
    main()
