import subprocess
import platform

def run_command(cmd):
    """Executes a shell command and returns the output."""
    try:
        # Running commands safely, returning output
        result = subprocess.check_output(cmd, shell=True, stderr=subprocess.DEVNULL).decode('utf-8')
        return [line.strip() for line in result.split('\n') if line.strip()]
    except subprocess.CalledProcessError:
        return []
    def gather_system_info():
    print("=== STEP 1: System Information Collection ===")
    print(f"[*] Kernel Release: {platform.release()}")
    user = run_command("whoami")
    print(f"[*] Current User: {user[0] if user else 'Unknown'}")

def scan_suid_binaries():
    print("\n=== STEP 2.A: Scanning for SUID/SGID Binaries ===")
    print("[*] Searching for binaries with SUID bit set...")
    # Using find to search for binaries 
    suid_bins = run_command("find / -perm -4000 -type f 2>/dev/null | head -n 15")
    if suid_bins:
        for b in suid_bins:
            print(f"  [!] Found: {b}")
        print("  [-] Action: Cross-reference these with GTFOBins for attack paths.")
    else:
        print("  [-] No accessible SUID binaries found in this quick scan.")

def scan_world_writable():
    print("\n=== STEP 2.B: Scanning for Weak Permissions ===")
    print("[*] Checking for world-writable files in /etc...")
    ww_files = run_command("find /etc -type f -perm -0002 2>/dev/null")
    if ww_files:
        for f in ww_files:
            print(f"  [!] World-Writable: {f}")
    else:
        print("  [-] No world-writable files found in /etc.")

def scan_cron_jobs():
    print("\n=== STEP 2.C: Extracting Cron Entries ===")
    print("[*] Reading system-level cron jobs from /etc/crontab...")
    cron_entries = run_command("cat /etc/crontab 2>/dev/null")
    for entry in cron_entries:
        if not entry.startswith('#'):
            print(f"  [!] Cron Entry: {entry}")

if __name__ == "__main__":
    print("Starting Linux PrivEsc Automation Toolkit...\n")
    gather_system_info()
    scan_suid_binaries()
    scan_world_writable()
    scan_cron_jobs()
    print("\n=== STEP 3: Analysis Engine & Report Generation ===")
    print("[+] Scan complete. Please review the findings to generate your final security report.")