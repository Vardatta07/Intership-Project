"""
Secure File Transfer Monitoring System
Author: Vardatta Rajendra Deshpande

Description: Monitors a specified directory for file creation, modification, 
deletion, and movement. Calculates SHA-256 hashes to verify file integrity.
"""

import os
import time
import logging
import hashlib
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

# Configure logging to generate detailed audit logs and security reports
logging.basicConfig(
    filename='file_monitor_audit.log',
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)

# Define sensitive directories or file extensions for authorization checks
RESTRICTED_EXTENSIONS = ['.pdf', '.docx', '.csv', '.key']

def calculate_hash(filepath):
    """Calculate the SHA-256 hash of a file for integrity checking."""
    sha256_hash = hashlib.sha256()
    try:
        with open(filepath, "rb") as f:
            # Read and update hash string value in blocks of 4K
            for byte_block in iter(lambda: f.read(4096), b""):
                sha256_hash.update(byte_block)
        return sha256_hash.hexdigest()
    except Exception as e:
        return None

class SecureMonitorHandler(FileSystemEventHandler):
    """Handles file system events and applies security logic."""

    def check_authorization(self, filepath):
        """Identify whether the event involves sensitive or normal files."""
        _, ext = os.path.splitext(filepath)
        if ext.lower() in RESTRICTED_EXTENSIONS:
            return False # Requires authorization
        return True

    def on_created(self, event):
        if not event.is_directory:
            file_hash = calculate_hash(event.src_path)
            auth_status = "Authorized" if self.check_authorization(event.src_path) else "SENSITIVE/UNAUTHORIZED"
            
            log_msg = f"CREATED: {event.src_path} | Status: {auth_status} | Hash: {file_hash}"
            print(log_msg)
            logging.info(log_msg)

            if auth_status == "SENSITIVE/UNAUTHORIZED":
                logging.warning(f"ALERT: Suspicious creation of sensitive file detected at {event.src_path}")

    def on_modified(self, event):
        if not event.is_directory:
            file_hash = calculate_hash(event.src_path)
            log_msg = f"MODIFIED: {event.src_path} | New Hash: {file_hash}"
            print(log_msg)
            logging.info(log_msg)

    def on_deleted(self, event):
        if not event.is_directory:
            log_msg = f"DELETED: {event.src_path}"
            print(log_msg)
            logging.info(log_msg)

    def on_moved(self, event):
        if not event.is_directory:
            auth_status = "Authorized" if self.check_authorization(event.dest_path) else "SENSITIVE/UNAUTHORIZED"
            log_msg = f"MOVED: From {event.src_path} To {event.dest_path} | Status: {auth_status}"
            print(log_msg)
            logging.info(log_msg)
            
            if auth_status == "SENSITIVE/UNAUTHORIZED":
                logging.warning(f"ALERT: Unauthorized movement of sensitive file to {event.dest_path}")

if __name__ == "__main__":
    # Specify the directory you want to monitor (e.g., a test folder)
    path_to_monitor = "./test_monitor_folder"
    
    if not os.path.exists(path_to_monitor):
        os.makedirs(path_to_monitor)
        
    print(f"[*] Starting Secure File Transfer Monitor on: {path_to_monitor}")
    print("[*] Press Ctrl+C to stop.")
    
    event_handler = SecureMonitorHandler()
    observer = Observer()
    observer.schedule(event_handler, path_to_monitor, recursive=True)
    
    observer.start()
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()
        print("\n[*] Stopping Monitor...")
    observer.join()