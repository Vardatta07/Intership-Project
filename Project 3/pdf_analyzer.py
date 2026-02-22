import subprocess
import os
import sys

class PDFMalwareToolkit:
    def __init__(self, pdf_path):
        self.pdf_path = pdf_path
        self.report_data = {}
        self.severity_score = 0

    def run_command(self, cmd):
        """Helper to run shell commands and return output."""
        try:
            result = subprocess.check_output(cmd, shell=True, stderr=subprocess.STDOUT)
            return result.decode('utf-8', errors='ignore')
        except subprocess.CalledProcessError as e:
            return f"Error: {e.output.decode()}"

    def step1_load_and_metadata(self):
        print(f"[*] Step 1: Loading {self.pdf_path} and Extracting Metadata...")
        # Using pdfid to get quick metadata and structural keywords
        output = self.run_command(f"python3 pdfid.py {self.pdf_path}")
        self.report_data['metadata'] = output
        return output

    def step2_3_keyword_detection(self):
        print("[*] Step 2 & 3: Detecting Suspicious Keywords...")
        # Check for high-risk tags identified in project scope
        keywords = ['/JavaScript', '/JS', '/OpenAction', '/EmbeddedFile', '/AcroForm']
        detected = []
        for kw in keywords:
            if kw in self.report_data['metadata']:
                count = self.report_data['metadata'].split(kw)[1].split()[0]
                if int(count) > 0:
                    detected.append(f"{kw}: {count}")
                    self.severity_score += 20 # Scoring logic from Step 6
        self.report_data['suspicious_keywords'] = detected

    def step4_5_deep_parsing_ioc(self):
        print("[*] Step 4 & 5: Deep Parsing & IOC Extraction...")
        # Extracting URLs and Javascript using pdf-parser
        js_objs = self.run_command(f"python3 pdf-parser.py -s /JavaScript {self.pdf_path}")
        urls = self.run_command(f"python3 pdf-parser.py -s http {self.pdf_path}")
        self.report_data['js_objects'] = js_objs
        self.report_data['urls'] = urls

    def step6_7_risk_and_report(self):
        print("[*] Step 6 & 7: Generating Risk Score and Final Report...")
        status = "CLEAN" if self.severity_score < 20 else "SUSPICIOUS"
        if self.severity_score >= 40: status = "MALICIOUS"

        with open("Malware_Analysis_Report.txt", "w") as f:
            f.write("=== PDF MALWARE ANALYSIS REPORT ===\n")
            f.write(f"File: {self.pdf_path}\n")
            f.write(f"Risk Status: {status} (Score: {self.severity_score})\n")
            f.write("-" * 35 + "\n")
            f.write("Detected Keywords:\n" + "\n".join(self.report_data['suspicious_keywords']) + "\n\n")
            f.write("JavaScript/Object Details:\n" + self.report_data['js_objects'] + "\n")
            f.write("Found URLs/IOCs:\n" + self.report_data['urls'] + "\n")
        print(f"[+] Report generated: Malware_Analysis_Report.txt")

    def analyze(self):
        self.step1_load_and_metadata()
        self.step2_3_keyword_detection()
        self.step4_5_deep_parsing_ioc()
        self.step6_7_risk_and_report()

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 pdf_analyzer.py <malicious_file.pdf>")
    else:
        analyzer = PDFMalwareToolkit(sys.argv[1])
        analyzer.analyze()