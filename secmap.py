import customtkinter as ctk
import socket
import threading
import os
import re
import subprocess
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor
from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import cm

PORTS_INFO = {
    21:   {"name": "FTP",        "risk": "high",   "desc": "File Transfer - No Encryption",         "fix_win": "netsh advfirewall firewall add rule name='Block FTP' protocol=TCP dir=in localport=21 action=block",    "fix_tip": "Use SFTP instead"},
    22:   {"name": "SSH",        "risk": "medium", "desc": "Remote Server Access",                  "fix_win": "netsh advfirewall firewall add rule name='Block SSH' protocol=TCP dir=in localport=22 action=block",    "fix_tip": "Close if not in use"},
    23:   {"name": "Telnet",     "risk": "high",   "desc": "Old dangerous protocol - No Encryption","fix_win": "netsh advfirewall firewall add rule name='Block Telnet' protocol=TCP dir=in localport=23 action=block", "fix_tip": "Replace with SSH immediately"},
    25:   {"name": "SMTP",       "risk": "medium", "desc": "Email Sending Protocol",                "fix_win": "netsh advfirewall firewall add rule name='Block SMTP' protocol=TCP dir=in localport=25 action=block",   "fix_tip": "Close if no mail server"},
    53:   {"name": "DNS",        "risk": "low",    "desc": "Domain Name Resolution",                "fix_win": "netsh advfirewall firewall add rule name='Block DNS' protocol=TCP dir=in localport=53 action=block",    "fix_tip": "Use trusted DNS like 1.1.1.1"},
    69:   {"name": "TFTP",       "risk": "high",   "desc": "Trivial FTP - No authentication",       "fix_win": "netsh advfirewall firewall add rule name='Block TFTP' protocol=UDP dir=in localport=69 action=block",  "fix_tip": "Block immediately"},
    80:   {"name": "HTTP",       "risk": "medium", "desc": "Web Traffic - No Encryption",           "fix_win": "netsh advfirewall firewall add rule name='Block HTTP' protocol=TCP dir=in localport=80 action=block",   "fix_tip": "Always use HTTPS"},
    110:  {"name": "POP3",       "risk": "high",   "desc": "Email retrieval - No Encryption",       "fix_win": "netsh advfirewall firewall add rule name='Block POP3' protocol=TCP dir=in localport=110 action=block",  "fix_tip": "Use POP3S (995) instead"},
    135:  {"name": "RPC",        "risk": "high",   "desc": "Windows RPC - major attack vector",     "fix_win": "netsh advfirewall firewall add rule name='Block RPC' protocol=TCP dir=in localport=135 action=block",   "fix_tip": "Block from internet"},
    139:  {"name": "NetBIOS",    "risk": "high",   "desc": "Old Windows File Sharing",              "fix_win": "netsh advfirewall firewall add rule name='Block NetBIOS' protocol=TCP dir=in localport=139 action=block","fix_tip": "Disable if not needed"},
    143:  {"name": "IMAP",       "risk": "high",   "desc": "Email Access - No Encryption",          "fix_win": "netsh advfirewall firewall add rule name='Block IMAP' protocol=TCP dir=in localport=143 action=block",  "fix_tip": "Use IMAPS (993) instead"},
    161:  {"name": "SNMP",       "risk": "high",   "desc": "Network Management - weak security",    "fix_win": "netsh advfirewall firewall add rule name='Block SNMP' protocol=UDP dir=in localport=161 action=block",  "fix_tip": "Use SNMPv3 or disable"},
    389:  {"name": "LDAP",       "risk": "high",   "desc": "Directory Service - No Encryption",     "fix_win": "netsh advfirewall firewall add rule name='Block LDAP' protocol=TCP dir=in localport=389 action=block",  "fix_tip": "Use LDAPS (636) instead"},
    443:  {"name": "HTTPS",      "risk": "low",    "desc": "Secure Web Traffic - Encrypted",        "fix_win": "Usually safe - verify SSL certificate",                                                                  "fix_tip": "Check SSL certificate expiry"},
    445:  {"name": "SMB",        "risk": "high",   "desc": "File Sharing - Ransomware Target",      "fix_win": "netsh advfirewall firewall add rule name='Block SMB' protocol=TCP dir=in localport=445 action=block",   "fix_tip": "Block immediately on internet"},
    902:  {"name": "VMware",     "risk": "low",    "desc": "VMware Virtual Machine Port",           "fix_win": "Close VMware if not in use",                                                                             "fix_tip": "Safe if using VMware"},
    912:  {"name": "VMware-2",   "risk": "low",    "desc": "VMware Authentication Port",            "fix_win": "Close VMware if not in use",                                                                             "fix_tip": "Safe if using VMware"},
    993:  {"name": "IMAPS",      "risk": "low",    "desc": "Secure Email Access - Encrypted",       "fix_win": "Usually safe for email",                                                                                 "fix_tip": "Keep if using mail client"},
    995:  {"name": "POP3S",      "risk": "low",    "desc": "Secure Email Retrieval - Encrypted",    "fix_win": "Usually safe for email",                                                                                 "fix_tip": "Keep if using mail client"},
    1433: {"name": "MSSQL",      "risk": "high",   "desc": "SQL Server Database Exposed",           "fix_win": "netsh advfirewall firewall add rule name='Block MSSQL' protocol=TCP dir=in localport=1433 action=block","fix_tip": "Never expose DB to internet"},
    3306: {"name": "MySQL",      "risk": "high",   "desc": "MySQL Database Exposed",                "fix_win": "netsh advfirewall firewall add rule name='Block MySQL' protocol=TCP dir=in localport=3306 action=block", "fix_tip": "Never expose DB to internet"},
    3389: {"name": "RDP",        "risk": "high",   "desc": "Remote Desktop - Hackers Target",       "fix_win": "netsh advfirewall firewall add rule name='Block RDP' protocol=TCP dir=in localport=3389 action=block",  "fix_tip": "Use VPN instead of RDP"},
    8080: {"name": "HTTP-Alt",   "risk": "medium", "desc": "Alternative HTTP Port",                 "fix_win": "netsh advfirewall firewall add rule name='Block 8080' protocol=TCP dir=in localport=8080 action=block",  "fix_tip": "Close if not in use"},
}

RISK_COLORS = {"high": "#FF4444", "medium": "#FFA500", "low": "#00CC66"}
RISK_LABELS = {"high": "HIGH RISK", "medium": "MEDIUM RISK", "low": "SAFE"}
RISK_AR     = {"high": "خطر عالي", "medium": "خطر متوسط", "low": "آمن"}

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

class SecMapApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("SecMap — Network Security Scanner v2.0")
        self.geometry("1050x750")
        self.resizable(True, True)
        self.scan_results = []
        self.scanning = False
        self.build_ui()

    def build_ui(self):
        hdr = ctk.CTkFrame(self, fg_color="#04040F", corner_radius=0, height=70)
        hdr.pack(fill="x")
        hdr.pack_propagate(False)
        ctk.CTkLabel(hdr, text="🛡  SecMap", font=ctk.CTkFont(size=28, weight="bold"), text_color="#00BFFF").pack(side="left", padx=22, pady=10)
        ctk.CTkLabel(hdr, text="Network Security Scanner  v2.0", font=ctk.CTkFont(size=12), text_color="#444").pack(side="left")

        self.tabview = ctk.CTkTabview(self, fg_color="#07071A",
                                       segmented_button_fg_color="#0A0A1E",
                                       segmented_button_selected_color="#0055CC",
                                       segmented_button_selected_hover_color="#0077FF",
                                       text_color="#AAA",
                                       segmented_button_unselected_color="#0A0A1E")
        self.tabview.pack(fill="both", expand=True, padx=8, pady=8)
        self.tabview.add("🔍  Port Scanner")
        self.tabview.add("📡  Network Devices")
        self.tabview.add("🔐  Password Checker")
        self._build_scanner_tab()
        self._build_devices_tab()
        self._build_password_tab()

    def _build_scanner_tab(self):
        tab = self.tabview.tab("🔍  Port Scanner")
        inp = ctk.CTkFrame(tab, fg_color="#0A0A1E", corner_radius=8, height=55)
        inp.pack(fill="x", pady=(8,4))
        inp.pack_propagate(False)
        ctk.CTkLabel(inp, text="Target:", font=ctk.CTkFont(size=13), text_color="#888").pack(side="left", padx=(15,4), pady=14)
        self.target_entry = ctk.CTkEntry(inp, width=200, font=ctk.CTkFont(size=13))
        self.target_entry.pack(side="left", padx=4, pady=14)
        self.target_entry.insert(0, "127.0.0.1")
        ctk.CTkLabel(inp, text="Ports:", font=ctk.CTkFont(size=13), text_color="#888").pack(side="left", padx=(12,4))
        self.port_range = ctk.CTkEntry(inp, width=100, font=ctk.CTkFont(size=13))
        self.port_range.pack(side="left", padx=4)
        self.port_range.insert(0, "1-1024")
        self.scan_btn = ctk.CTkButton(inp, text="🔍  Start Scan", width=135, font=ctk.CTkFont(size=13, weight="bold"), fg_color="#0055CC", hover_color="#0077FF", command=self.start_scan)
        self.scan_btn.pack(side="left", padx=12)
        self.export_btn = ctk.CTkButton(inp, text="📄  Export PDF", width=125, font=ctk.CTkFont(size=13), fg_color="#004422", hover_color="#006633", command=self.export_pdf, state="disabled")
        self.export_btn.pack(side="left", padx=4)

        prog = ctk.CTkFrame(tab, fg_color="#060614", corner_radius=6, height=28)
        prog.pack(fill="x", pady=(2,4))
        prog.pack_propagate(False)
        self.status_lbl = ctk.CTkLabel(prog, text="Ready...", font=ctk.CTkFont(size=11), text_color="#555")
        self.status_lbl.pack(side="left", padx=12)
        self.progress_bar = ctk.CTkProgressBar(prog, width=260, height=8)
        self.progress_bar.pack(side="left", padx=8, pady=8)
        self.progress_bar.set(0)

        sc_f = ctk.CTkFrame(tab, fg_color="#060614", corner_radius=8, height=60)
        sc_f.pack(fill="x", pady=(0,4))
        sc_f.pack_propagate(False)
        self.score_lbl = ctk.CTkLabel(sc_f, text="Risk Score: --/100", font=ctk.CTkFont(size=22, weight="bold"), text_color="#00BFFF")
        self.score_lbl.pack(side="left", padx=22, pady=10)
        self.score_desc = ctk.CTkLabel(sc_f, text="Run a scan to see your security score", font=ctk.CTkFont(size=12), text_color="#555")
        self.score_desc.pack(side="left", padx=6)

        res_f = ctk.CTkFrame(tab, fg_color="#040410", corner_radius=8)
        res_f.pack(fill="both", expand=True)
        ctk.CTkLabel(res_f, text="Scan Results", font=ctk.CTkFont(size=13, weight="bold"), text_color="#00BFFF").pack(anchor="w", padx=14, pady=(8,4))
        self.results_scroll = ctk.CTkScrollableFrame(res_f, fg_color="#040410")
        self.results_scroll.pack(fill="both", expand=True, padx=6, pady=(0,6))

    def _build_devices_tab(self):
        tab = self.tabview.tab("📡  Network Devices")
        top = ctk.CTkFrame(tab, fg_color="#0A0A1E", corner_radius=8, height=55)
        top.pack(fill="x", pady=(8,4))
        top.pack_propagate(False)
        ctk.CTkLabel(top, text="Network Range:", font=ctk.CTkFont(size=13), text_color="#888").pack(side="left", padx=15, pady=14)
        self.net_entry = ctk.CTkEntry(top, width=180, font=ctk.CTkFont(size=13))
        self.net_entry.pack(side="left", padx=6, pady=14)
        self.net_btn = ctk.CTkButton(top, text="📡  Discover Devices", width=160, font=ctk.CTkFont(size=13, weight="bold"), fg_color="#0055CC", hover_color="#0077FF", command=self.discover_devices)
        self.net_btn.pack(side="left", padx=12)
        self.net_status = ctk.CTkLabel(top, text="", font=ctk.CTkFont(size=11), text_color="#555")
        self.net_status.pack(side="left", padx=8)

        dev_f = ctk.CTkFrame(tab, fg_color="#040410", corner_radius=8)
        dev_f.pack(fill="both", expand=True, pady=4)
        hdr_row = ctk.CTkFrame(dev_f, fg_color="#0A0A2A", corner_radius=6, height=36)
        hdr_row.pack(fill="x", padx=8, pady=(8,2))
        hdr_row.pack_propagate(False)
        for txt, w in [("#", 40), ("IP Address", 160), ("Hostname", 280), ("Status", 120), ("Response Time", 140)]:
            ctk.CTkLabel(hdr_row, text=txt, font=ctk.CTkFont(size=12, weight="bold"), text_color="#00BFFF", width=w, anchor="w").pack(side="left", padx=8, pady=8)
        self.devices_scroll = ctk.CTkScrollableFrame(dev_f, fg_color="#040410")
        self.devices_scroll.pack(fill="both", expand=True, padx=6, pady=(0,6))

        try:
            my_ip = socket.gethostbyname(socket.gethostname())
            parts = my_ip.split(".")
            self.net_entry.insert(0, f"{parts[0]}.{parts[1]}.{parts[2]}.1-254")
        except:
            self.net_entry.insert(0, "192.168.1.1-254")

    def _build_password_tab(self):
        tab = self.tabview.tab("🔐  Password Checker")
        card = ctk.CTkFrame(tab, fg_color="#0A0A1E", corner_radius=12)
        card.pack(fill="x", padx=20, pady=(20,10))
        ctk.CTkLabel(card, text="🔐  Password Strength Checker", font=ctk.CTkFont(size=18, weight="bold"), text_color="#00BFFF").pack(pady=(18,6))
        ctk.CTkLabel(card, text="Enter your password to check how strong it is", font=ctk.CTkFont(size=12), text_color="#555").pack(pady=(0,12))
        pw_row = ctk.CTkFrame(card, fg_color="transparent")
        pw_row.pack(pady=(0,16))
        self.pw_entry = ctk.CTkEntry(pw_row, width=320, show="●", font=ctk.CTkFont(size=15), placeholder_text="Type your password here...")
        self.pw_entry.pack(side="left", padx=8)
        self.pw_entry.bind("<KeyRelease>", lambda e: self.check_password())
        ctk.CTkButton(pw_row, text="👁", width=40, fg_color="#1A1A3A", hover_color="#2A2A5A", command=self.toggle_password).pack(side="left", padx=4)
        self.strength_bar = ctk.CTkProgressBar(card, width=400, height=14)
        self.strength_bar.pack(pady=(0,8))
        self.strength_bar.set(0)
        self.strength_lbl = ctk.CTkLabel(card, text="", font=ctk.CTkFont(size=16, weight="bold"), text_color="#555")
        self.strength_lbl.pack(pady=(0,16))
        self.pw_details = ctk.CTkFrame(tab, fg_color="#060614", corner_radius=10)
        self.pw_details.pack(fill="both", expand=True, padx=20, pady=8)
        ctk.CTkLabel(self.pw_details, text="Password Analysis", font=ctk.CTkFont(size=14, weight="bold"), text_color="#00BFFF").pack(anchor="w", padx=18, pady=(14,8))
        self.pw_checks_frame = ctk.CTkScrollableFrame(self.pw_details, fg_color="transparent")
        self.pw_checks_frame.pack(fill="both", expand=True, padx=10, pady=(0,10))

    def start_scan(self):
        if self.scanning: return
        target = self.target_entry.get().strip()
        try:
            s_p, e_p = map(int, self.port_range.get().strip().split("-"))
        except:
            self.status_lbl.configure(text="❌ Wrong format! Use: 1-1024")
            return
        self.scan_results = []
        self.scanning = True
        self.scan_btn.configure(state="disabled", text="⏳  Scanning...")
        self.export_btn.configure(state="disabled")
        for w in self.results_scroll.winfo_children():
            w.destroy()
        threading.Thread(target=self._run_scan, args=(target, s_p, e_p), daemon=True).start()

    def _run_scan(self, target, s_p, e_p):
        open_ports = []
        lock = threading.Lock()
        scanned = [0]
        total = e_p - s_p + 1

        def scan_port(port):
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(0.5)
                if s.connect_ex((target, port)) == 0:
                    info = PORTS_INFO.get(port, {
                        "name": f"Port {port}", "risk": "low",
                        "desc": "Unknown open port",
                        "fix_win": f"netsh advfirewall firewall add rule name='Block {port}' protocol=TCP dir=in localport={port} action=block",
                        "fix_tip": "Close if not in use"
                    })
                    with lock:
                        open_ports.append({"port": port, **info})
                s.close()
            except: pass
            with lock:
                scanned[0] += 1
                if scanned[0] % 50 == 0:
                    self.after(0, self._upd_progress, scanned[0]/total, f"Scanned {scanned[0]}/{total} ports...")

        with ThreadPoolExecutor(max_workers=100) as executor:
            executor.map(scan_port, range(s_p, e_p + 1))

        self.after(0, self._show_results, open_ports, target)

    def _upd_progress(self, v, t):
        self.progress_bar.set(v)
        self.status_lbl.configure(text=t)

    def _show_results(self, open_ports, target):
        self.scanning = False
        self.scan_btn.configure(state="normal", text="🔍  Start Scan")
        self.progress_bar.set(1)
        self.scan_results = open_ports
        high   = sum(1 for p in open_ports if p["risk"] == "high")
        medium = sum(1 for p in open_ports if p["risk"] == "medium")
        score  = max(0, 100 - high*20 - medium*10 - len(open_ports)*2)
        sc     = "#00CC66" if score >= 70 else "#FFA500" if score >= 40 else "#FF4444"
        st     = "Excellent 🛡" if score >= 70 else "Average ⚠️" if score >= 40 else "Danger! 🚨"
        self.score_lbl.configure(text=f"Risk Score: {score}/100 — {st}", text_color=sc)
        self.score_desc.configure(text=f"Target: {target}  |  Open: {len(open_ports)}  |  High: {high}  |  Medium: {medium}")
        if not open_ports:
            ctk.CTkLabel(self.results_scroll, text="✅  No open ports — Your device is secure!", font=ctk.CTkFont(size=14), text_color="#00CC66").pack(pady=40)
        else:
            for p in sorted(open_ports, key=lambda x: {"high":0,"medium":1,"low":2}[x["risk"]]):
                self._add_port_card(p)
        self.export_btn.configure(state="normal")
        self.status_lbl.configure(text=f"✅  Done — {len(open_ports)} open ports found")

    def _add_port_card(self, p):
        rc = RISK_COLORS[p["risk"]]
        card = ctk.CTkFrame(self.results_scroll, fg_color="#0E0E22", corner_radius=10)
        card.pack(fill="x", padx=4, pady=5)
        tb = ctk.CTkFrame(card, fg_color="#0A0A1E", corner_radius=8, height=46)
        tb.pack(fill="x", padx=8, pady=(8,0))
        tb.pack_propagate(False)
        ctk.CTkFrame(tb, fg_color=rc, width=4, corner_radius=2).pack(side="left", fill="y", padx=(8,10), pady=8)
        ctk.CTkLabel(tb, text=f"Port {p['port']}", font=ctk.CTkFont(size=15, weight="bold"), text_color=rc).pack(side="left")
        ctk.CTkLabel(tb, text=f"—  {p['name']}", font=ctk.CTkFont(size=14), text_color="#FFF").pack(side="left", padx=8)
        ctk.CTkLabel(tb, text=f"● {RISK_LABELS[p['risk']]}", font=ctk.CTkFont(size=11, weight="bold"), text_color=rc).pack(side="right", padx=14)
        body = ctk.CTkFrame(card, fg_color="transparent")
        body.pack(fill="x", padx=16, pady=(6,4))

        def row(icon, lbl, val, vc="#CCC"):
            r = ctk.CTkFrame(body, fg_color="transparent")
            r.pack(fill="x", pady=2)
            ctk.CTkLabel(r, text=f"{icon}  {lbl}", font=ctk.CTkFont(size=11, weight="bold"), text_color="#555", width=115, anchor="w").pack(side="left")
            ctk.CTkLabel(r, text=val, font=ctk.CTkFont(size=12), text_color=vc, anchor="w", wraplength=780).pack(side="left", padx=5)

        row("📌", "Description :", p["desc"])
        row("🌐", "Arabic       :", f"{RISK_AR[p['risk']]}  —  {p['desc']}", rc)
        row("💡", "Tip          :", p["fix_tip"], "#7DF9FF")
        cf = ctk.CTkFrame(card, fg_color="#08081A", corner_radius=6)
        cf.pack(fill="x", padx=10, pady=(4,10))
        ctk.CTkLabel(cf, text="💻  Block Command:", font=ctk.CTkFont(size=10, weight="bold"), text_color="#444").pack(anchor="w", padx=10, pady=(6,2))
        ctk.CTkLabel(cf, text=p["fix_win"], font=ctk.CTkFont(size=10, family="Courier"), text_color="#00FF88", wraplength=880, anchor="w").pack(anchor="w", padx=10, pady=(0,8))

    def discover_devices(self):
        for w in self.devices_scroll.winfo_children():
            w.destroy()
        self.net_btn.configure(state="disabled", text="⏳  Scanning...")
        self.net_status.configure(text="Discovering devices...")
        threading.Thread(target=self._run_discovery, args=(self.net_entry.get().strip(),), daemon=True).start()

    def _run_discovery(self, net_range):
        found = []
        try:
            parts = net_range.split(".")
            base  = ".".join(parts[:3])
            r     = parts[3]
            s, e  = map(int, r.split("-")) if "-" in r else (int(r), int(r))
            ips   = [f"{base}.{i}" for i in range(s, e+1)]
        except:
            self.after(0, lambda: self.net_status.configure(text="❌ Wrong range format"))
            return

        def ping(ip):
            try:
                start = datetime.now()
                res = subprocess.run(["ping", "-n", "1", "-w", "300", ip],
                                     capture_output=True, text=True, timeout=2,
                                     creationflags=subprocess.CREATE_NO_WINDOW)
                ms = (datetime.now() - start).microseconds // 1000
                if "TTL=" in res.stdout or "ttl=" in res.stdout:
                    try: hn = socket.gethostbyaddr(ip)[0]
                    except: hn = "Unknown"
                    found.append({"ip": ip, "hostname": hn, "time": ms})
            except: pass

        threads = [threading.Thread(target=ping, args=(ip,), daemon=True) for ip in ips]
        for t in threads: t.start()
        for t in threads: t.join(timeout=3)
        self.after(0, self._show_devices, found)

    def _show_devices(self, devices):
        self.net_btn.configure(state="normal", text="📡  Discover Devices")
        self.net_status.configure(text=f"Found {len(devices)} device(s)")
        if not devices:
            ctk.CTkLabel(self.devices_scroll, text="No devices found", font=ctk.CTkFont(size=13), text_color="#555").pack(pady=30)
            return
        for i, d in enumerate(sorted(devices, key=lambda x: [int(n) for n in x["ip"].split(".")])):
            row = ctk.CTkFrame(self.devices_scroll, fg_color="#0E0E22" if i%2==0 else "#0A0A1A", corner_radius=8, height=42)
            row.pack(fill="x", padx=4, pady=2)
            row.pack_propagate(False)
            ctk.CTkLabel(row, text=str(i+1), font=ctk.CTkFont(size=12), text_color="#555", width=40, anchor="w").pack(side="left", padx=10, pady=10)
            ctk.CTkLabel(row, text=d["ip"], font=ctk.CTkFont(size=13, weight="bold"), text_color="#00BFFF", width=160, anchor="w").pack(side="left", padx=4)
            ctk.CTkLabel(row, text=d["hostname"], font=ctk.CTkFont(size=12), text_color="#CCC", width=280, anchor="w").pack(side="left", padx=4)
            ctk.CTkLabel(row, text="🟢 Online", font=ctk.CTkFont(size=12), text_color="#00CC66", width=120, anchor="w").pack(side="left", padx=4)
            ctk.CTkLabel(row, text=f"{d['time']} ms", font=ctk.CTkFont(size=12), text_color="#888", width=140, anchor="w").pack(side="left", padx=4)

    def toggle_password(self):
        self.pw_entry.configure(show="" if self.pw_entry.cget("show") == "●" else "●")

    def check_password(self):
        for w in self.pw_checks_frame.winfo_children():
            w.destroy()
        pw = self.pw_entry.get()
        if not pw:
            self.strength_bar.set(0)
            self.strength_lbl.configure(text="")
            return
        checks = [
            ("Length >= 8 characters",        len(pw) >= 8),
            ("Length >= 12 characters",       len(pw) >= 12),
            ("Length >= 16 characters",       len(pw) >= 16),
            ("Contains uppercase (A-Z)",      bool(re.search(r"[A-Z]", pw))),
            ("Contains lowercase (a-z)",      bool(re.search(r"[a-z]", pw))),
            ("Contains numbers (0-9)",        bool(re.search(r"\d", pw))),
            ("Contains symbols (!@#$...)",    bool(re.search(r"[!@#$%^&*()_+=\-\[\]{};':\"\\|,.<>\/?]", pw))),
            ("No common patterns",            not bool(re.search(r"(123|abc|password|qwerty|111|000)", pw.lower()))),
            ("No repeated characters",        not bool(re.search(r"(.)\1{2,}", pw))),
        ]
        passed = sum(1 for _, v in checks if v)
        score  = passed / len(checks)
        if score < 0.35:   strength, color = "Very Weak", "#FF2222"
        elif score < 0.55: strength, color = "Weak", "#FF6600"
        elif score < 0.70: strength, color = "Medium", "#FFA500"
        elif score < 0.88: strength, color = "Strong", "#00AA44"
        else:              strength, color = "Very Strong", "#00FF88"
        self.strength_bar.set(score)
        self.strength_bar.configure(progress_color=color)
        self.strength_lbl.configure(text=strength, text_color=color)
        for label, ok in checks:
            r = ctk.CTkFrame(self.pw_checks_frame, fg_color="transparent", height=32)
            r.pack(fill="x", pady=2)
            r.pack_propagate(False)
            ctk.CTkLabel(r, text=f"{'✅' if ok else '❌'}  {label}", font=ctk.CTkFont(size=13),
                         text_color="#00CC66" if ok else "#FF4444").pack(anchor="w", padx=10, pady=4)

    def export_pdf(self):
        if not self.scan_results: return
        fname = f"SecMap_Report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"
        path  = os.path.join(os.path.expanduser("~"), "Desktop", fname)
        doc   = SimpleDocTemplate(path, pagesize=A4, leftMargin=2*cm, rightMargin=2*cm, topMargin=2*cm, bottomMargin=2*cm)
        styles = getSampleStyleSheet()
        story  = []
        story.append(Paragraph('<font color="#0055CC" size="20"><b>SecMap - Security Report</b></font>', styles["Normal"]))
        story.append(Spacer(1,4))
        story.append(Paragraph(f'<font color="grey" size="9">Date: {datetime.now().strftime("%Y-%m-%d %H:%M")}</font>', styles["Normal"]))
        story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#0055CC")))
        story.append(Spacer(1,10))
        high   = sum(1 for p in self.scan_results if p["risk"] == "high")
        medium = sum(1 for p in self.scan_results if p["risk"] == "medium")
        score  = max(0, 100 - high*20 - medium*10 - len(self.scan_results)*2)
        sc     = "#00AA44" if score >= 70 else "#FF8800" if score >= 40 else "#FF2222"
        story.append(Paragraph(f'<font color="{sc}" size="16"><b>Risk Score: {score}/100</b></font>', styles["Normal"]))
        story.append(Spacer(1,4))
        story.append(Paragraph(f'Open Ports: <b>{len(self.scan_results)}</b> | High: <b>{high}</b> | Medium: <b>{medium}</b>', styles["Normal"]))
        story.append(Spacer(1,14))
        story.append(Paragraph("<b>Port Analysis</b>", styles["Heading2"]))
        story.append(Spacer(1,6))
        hrow = [Paragraph(f'<font color="white"><b>{t}</b></font>', styles["Normal"]) for t in ["Port","Service","Risk","Description","Security Tip"]]
        data = [hrow]
        for p in sorted(self.scan_results, key=lambda x: {"high":0,"medium":1,"low":2}[x["risk"]]):
            data.append([str(p["port"]), p["name"], p["risk"].upper(), p["desc"][:45], p["fix_tip"][:45]])
        tbl = Table(data, colWidths=[1.2*cm,2.5*cm,2.2*cm,6.5*cm,5*cm])
        tbl.setStyle(TableStyle([
            ("BACKGROUND",(0,0),(-1,0),colors.HexColor("#0055CC")),
            ("TEXTCOLOR",(0,0),(-1,0),colors.white),
            ("FONTNAME",(0,0),(-1,0),"Helvetica-Bold"),
            ("FONTSIZE",(0,0),(-1,-1),8),
            ("ROWBACKGROUNDS",(0,1),(-1,-1),[colors.HexColor("#F5F5F5"),colors.white]),
            ("GRID",(0,0),(-1,-1),0.4,colors.HexColor("#CCCCCC")),
            ("ALIGN",(0,0),(2,-1),"CENTER"),
            ("VALIGN",(0,0),(-1,-1),"MIDDLE"),
            ("TOPPADDING",(0,0),(-1,-1),5),
            ("BOTTOMPADDING",(0,0),(-1,-1),5),
        ]))
        story.append(tbl)
        story.append(Spacer(1,16))
        story.append(Paragraph('<font size="8" color="grey">SecMap v2.0 | For educational use only</font>', styles["Normal"]))
        doc.build(story)
        self.status_lbl.configure(text=f"✅  PDF saved to Desktop: {fname}")

if __name__ == "__main__":
    app = SecMapApp()
    app.mainloop()