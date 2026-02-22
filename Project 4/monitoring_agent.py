import psutil
import wmi
import time
from datetime import datetime

# 1. Configuration: Whitelist of allowed processes [cite: 39, 62]
WHITELIST = ['python.exe', 'explorer.exe', 'chrome.exe', 'svchost.exe', 'lsass.exe']
SUSPICIOUS_PARENTS = ['winword.exe', 'excel.exe', 'outlook.exe']
SUSPICIOUS_CHILDREN = ['cmd.exe', 'powershell.exe', 'calc.exe']

def monitor_processes():
    print(f"[{datetime.now()}] Starting Process & Service Audit...")
    
    # Initialize WMI for Service Auditing [cite: 52, 73]
    f = wmi.WMI()
    
    # 2. Parent-Child Relationship Monitor [cite: 24, 30]
    print("\n--- Scanning Parent-Child Relationships ---")
    for proc in psutil.process_iter(['pid', 'name', 'ppid']):
        try:
            process_name = proc.info['name'].lower()
            parent_pid = proc.info['ppid']
            parent_name = psutil.Process(parent_pid).name().lower()
            
            # Detect anomalous relationships (e.g., Office spawning Shell) [cite: 32, 105]
            if parent_name in SUSPICIOUS_PARENTS and process_name in SUSPICIOUS_CHILDREN:
                print(f"[ALERT] Suspicious Chain: {parent_name} (PID: {parent_pid}) -> {process_name} (PID: {proc.info['pid']})")
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    # 3. Startup Service Audit [cite: 25, 34, 88]
    print("\n--- Auditing Startup Services ---")
    for service in f.Win32_Service():
        # Identify services with unusual status or manual start [cite: 36, 106]
        if service.StartMode == "Auto" and service.State != "Running":
            print(f"[WARNING] Service '{service.Name}' is set to Auto but is NOT running. Path: {service.PathName}")

    # 4. Unauthorized Process Detection [cite: 26, 38, 75]
    print("\n--- Checking for Unauthorized Processes ---")
    for proc in psutil.process_iter(['name', 'exe']):
        try:
            name = proc.info['name']
            exe_path = proc.info['exe']
            
            # Check against Whitelist [cite: 39, 76]
            if name.lower() not in WHITELIST:
                # Flag processes running from suspicious/temp directories [cite: 41, 107]
                if "temp" in exe_path.lower() or "appdata" in exe_path.lower():
                    print(f"[ALERT] Unauthorized process from Temp/AppData: {name} | Path: {exe_path}")
        except (psutil.NoSuchProcess, psutil.AccessDenied, TypeError):
            continue

if __name__ == "__main__":
    # Continuous monitoring loop [cite: 65, 112]
    try:
        while True:
            monitor_processes()
            print("\nScan Complete. Waiting 60 seconds for next cycle...")
            time.sleep(60)
    except KeyboardInterrupt:
        print("Monitoring stopped by user.")