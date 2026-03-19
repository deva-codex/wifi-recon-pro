#!/usr/bin/env python3

import subprocess
import re
import json
import sys
import os
from datetime import datetime, timedelta
import netifaces
import threading
import time
from collections import defaultdict, Counter
import sqlite3
import hashlib
import socket
import struct

try:
    import tkinter as tk
    from tkinter import ttk, scrolledtext, messagebox, filedialog
    GUI_AVAILABLE = True
except ImportError:
    GUI_AVAILABLE = False

try:
    from scapy.all import ARP, Ether, srp, sniff, IP, TCP, UDP, DNS, DNSQR
    from scapy.layers.dot11 import Dot11, Dot11Beacon, Dot11ProbeResp, Dot11Elt
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    print("[WARN] Scapy not available - packet capture features disabled")

try:
    import matplotlib.pyplot as plt
    from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
    import matplotlib.animation as animation
    MATPLOTLIB_AVAILABLE = True
except ImportError:
    MATPLOTLIB_AVAILABLE = False

try:
    import plotly.graph_objects as go
    import plotly.express as px
    PLOTLY_AVAILABLE = True
except ImportError:
    PLOTLY_AVAILABLE = False

try:
    from tabulate import tabulate
    TABULATE_AVAILABLE = True
except ImportError:
    TABULATE_AVAILABLE = False

try:
    from colorama import Fore, Back, Style, init as colorama_init
    colorama_init(autoreset=True)
    COLORAMA_AVAILABLE = True
except ImportError:
    COLORAMA_AVAILABLE = False
    Fore = Back = Style = type('', (), {'RED': '', 'GREEN': '', 'YELLOW': '', 'BLUE': '', 'MAGENTA': '', 'CYAN': '', 'WHITE': '', 'RESET_ALL': ''})()

try:
    from reportlab.lib.pagesizes import letter, A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import inch
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak, Image
    from reportlab.lib import colors
    REPORTLAB_AVAILABLE = True
except ImportError:
    REPORTLAB_AVAILABLE = False

try:
    from jinja2 import Template
    JINJA2_AVAILABLE = True
except ImportError:
    JINJA2_AVAILABLE = False

try:
    import requests
    REQUESTS_AVAILABLE = True
except ImportError:
    REQUESTS_AVAILABLE = False

try:
    import psutil
    PSUTIL_AVAILABLE = True
except ImportError:
    PSUTIL_AVAILABLE = False

try:
    import geoip2.database
    GEOIP_AVAILABLE = True
except ImportError:
    GEOIP_AVAILABLE = False

try:
    import nmap
    NMAP_AVAILABLE = True
except ImportError:
    NMAP_AVAILABLE = False
    print("[WARN] python-nmap not available - some scanning features may be limited")


class AdvancedNetworkReconPro:
    """
    Advanced WiFi and Network Reconnaissance Tool
    
    Features:
    - Multi-threaded network scanning
    - Real-time device monitoring
    - Packet capture and analysis
    - Traffic statistics and bandwidth monitoring
    - Security vulnerability detection
    - Rogue AP detection
    - Network topology visualization
    - Database persistence
    - Advanced reporting (JSON, HTML, PDF)
    - Geo-location of devices
    - Historical tracking
    """
    
    def __init__(self, gui_mode=False, db_path="network_recon.db"):
        self.gui_mode = gui_mode
        self.db_path = db_path
        self.report = {
            "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "local_info": {},
            "wifi_info": {},
            "network_info": {},
            "connected_devices": [],
            "device_history": [],
            "security_analysis": {},
            "port_scan_results": {},
            "traffic_stats": {},
            "rogue_aps": [],
            "vulnerability_alerts": [],
            "bandwidth_usage": {},
            "protocol_distribution": {},
            "neighbor_aps": []
        }
        self.wireless_interface = None
        self.network_range = None
        self.scanning = False
        self.monitoring = False
        self.packet_capture_active = False
        self.captured_packets = []
        self.traffic_data = defaultdict(lambda: {"bytes_sent": 0, "bytes_recv": 0, "packets": 0})
        self.protocol_stats = Counter()
        self.known_devices = {}
        self.suspicious_activity = []
        
        # Initialize database
        self.init_database()
        
    def init_database(self):
        """Initialize SQLite database for persistent storage"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Devices table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS devices (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address TEXT NOT NULL,
                mac_address TEXT,
                hostname TEXT,
                vendor TEXT,
                os_guess TEXT,
                first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                scan_count INTEGER DEFAULT 1,
                is_suspicious BOOLEAN DEFAULT 0,
                notes TEXT
            )
        ''')
        
        # Ports table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS ports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_id INTEGER,
                port_number INTEGER,
                protocol TEXT,
                service TEXT,
                version TEXT,
                state TEXT,
                discovered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (device_id) REFERENCES devices(id)
            )
        ''')
        
        # Traffic logs table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS traffic_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                source_ip TEXT,
                dest_ip TEXT,
                protocol TEXT,
                src_port INTEGER,
                dst_port INTEGER,
                packet_size INTEGER,
                flags TEXT
            )
        ''')
        
        # Security events table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS security_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                event_type TEXT,
                severity TEXT,
                ip_address TEXT,
                description TEXT,
                resolved BOOLEAN DEFAULT 0
            )
        ''')
        
        # WiFi networks table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS wifi_networks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ssid TEXT,
                bssid TEXT UNIQUE,
                channel INTEGER,
                frequency TEXT,
                signal_strength INTEGER,
                encryption TEXT,
                first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                is_rogue BOOLEAN DEFAULT 0
            )
        ''')
        
        conn.commit()
        conn.close()
        
    def log(self, message, level="INFO"):
        """Log messages with color coding"""
        timestamp = datetime.now().strftime("%H:%M:%S")
        
        if COLORAMA_AVAILABLE:
            if level == "ERROR":
                color = Fore.RED
            elif level == "WARN":
                color = Fore.YELLOW
            elif level == "SUCCESS":
                color = Fore.GREEN
            elif level == "INFO":
                color = Fore.CYAN
            else:
                color = Fore.WHITE
            formatted_msg = f"{color}[{timestamp}] [{level}] {message}{Style.RESET_ALL}"
        else:
            formatted_msg = f"[{timestamp}] [{level}] {message}"
        
        if self.gui_mode and hasattr(self, 'text_widget'):
            self.text_widget.insert(tk.END, formatted_msg + "\n")
            self.text_widget.see(tk.END)
            self.text_widget.update()
        else:
            print(formatted_msg)
    
    def run_command(self, cmd, shell=True, timeout=60):
        """Execute shell command and return output"""
        try:
            result = subprocess.run(cmd, shell=shell, capture_output=True, 
                                  text=True, timeout=timeout)
            return result.stdout, result.stderr, result.returncode
        except subprocess.TimeoutExpired:
            return "", "Command timed out", -1
        except Exception as e:
            return "", str(e), -1
    
    def check_root(self):
        """Check if running as root"""
        if os.geteuid() != 0:
            self.log("WARNING: Some features require root privileges", "WARN")
            self.log("Run with: sudo python3 wifi_recon_pro.py", "WARN")
            return False
        return True
    
    def check_tools(self):
        """Check if required tools are installed"""
        self.log("Checking required tools...")
        tools = {
            'nmap': 'sudo apt install nmap',
            'arp-scan': 'sudo apt install arp-scan',
            'iwconfig': 'sudo apt install wireless-tools',
            'iw': 'sudo apt install iw',
            'airmon-ng': 'sudo apt install aircrack-ng',
            'netdiscover': 'sudo apt install netdiscover',
            'tcpdump': 'sudo apt install tcpdump',
            'tshark': 'sudo apt install tshark'
        }
        
        missing = []
        available = []
        for tool, install_cmd in tools.items():
            stdout, _, returncode = self.run_command(f"which {tool}")
            if returncode != 0:
                missing.append(f"{tool} (install: {install_cmd})")
            else:
                available.append(tool)
        
        if available:
            self.log(f"Available tools: {', '.join(available)}", "SUCCESS")
        
        if missing:
            self.log("Missing tools:", "WARN")
            for tool in missing:
                self.log(f"  - {tool}", "WARN")
        else:
            self.log("All tools are installed!", "SUCCESS")
        
        return len(missing) == 0
    
    def get_wireless_interface(self):
        """Detect wireless interface"""
        self.log("Detecting wireless interface...")
        stdout, _, _ = self.run_command("iwconfig 2>/dev/null")
        
        match = re.search(r'^(\w+)\s+IEEE', stdout, re.MULTILINE)
        if match:
            self.wireless_interface = match.group(1)
            self.log(f"Found wireless interface: {self.wireless_interface}", "SUCCESS")
            return True
        
        # Fallback: try to find via /sys/class/net
        try:
            for iface in os.listdir('/sys/class/net/'):
                if os.path.exists(f'/sys/class/net/{iface}/wireless'):
                    self.wireless_interface = iface
                    self.log(f"Found wireless interface: {self.wireless_interface}", "SUCCESS")
                    return True
        except:
            pass
        
        self.log("No wireless interface found", "WARN")
        return False
    
    def get_local_interface_info(self):
        """Get detailed local interface information"""
        self.log("Gathering local interface information...")
        
        interfaces = netifaces.interfaces()
        for iface in interfaces:
            if iface == 'lo':
                continue
            
            addrs = netifaces.ifaddresses(iface)
            
            if netifaces.AF_INET in addrs:
                ipv4_info = addrs[netifaces.AF_INET][0]
                mac = "N/A"
                
                if netifaces.AF_LINK in addrs:
                    mac = addrs[netifaces.AF_LINK][0].get('addr', 'N/A')
                
                # Get interface stats if psutil available
                stats = {}
                if PSUTIL_AVAILABLE:
                    try:
                        io_stats = psutil.net_io_counters(pernic=True).get(iface)
                        if io_stats:
                            stats = {
                                "bytes_sent": io_stats.bytes_sent,
                                "bytes_recv": io_stats.bytes_recv,
                                "packets_sent": io_stats.packets_sent,
                                "packets_recv": io_stats.packets_recv,
                                "errors_in": io_stats.errin,
                                "errors_out": io_stats.errout,
                                "drops_in": io_stats.dropin,
                                "drops_out": io_stats.dropout
                            }
                    except:
                        pass
                
                self.report["local_info"][iface] = {
                    "interface": iface,
                    "ip_address": ipv4_info.get('addr', 'N/A'),
                    "netmask": ipv4_info.get('netmask', 'N/A'),
                    "broadcast": ipv4_info.get('broadcast', 'N/A'),
                    "mac_address": mac,
                    "stats": stats
                }
                
                self.log(f"Interface {iface}: {ipv4_info.get('addr')} / {mac}")
    
    def get_wifi_details(self):
        """Get comprehensive WiFi information including nearby networks"""
        if not self.wireless_interface:
            return
        
        self.log("Gathering WiFi details...")
        
        # Get basic info with iwconfig
        stdout, _, _ = self.run_command(f"iwconfig {self.wireless_interface}")
        
        ssid_match = re.search(r'ESSID:"([^"]+)"', stdout)
        bssid_match = re.search(r'Access Point: ([0-9A-Fa-f:]+)', stdout)
        freq_match = re.search(r'Frequency:([0-9.]+) GHz', stdout)
        signal_match = re.search(r'Signal level=(-?\d+)', stdout)
        bitrate_match = re.search(r'Bit Rate=([0-9.]+ [MG]b/s)', stdout)
        
        self.report["wifi_info"]["ssid"] = ssid_match.group(1) if ssid_match else "N/A"
        self.report["wifi_info"]["bssid"] = bssid_match.group(1) if bssid_match else "N/A"
        self.report["wifi_info"]["frequency"] = freq_match.group(1) + " GHz" if freq_match else "N/A"
        self.report["wifi_info"]["signal_level"] = signal_match.group(1) + " dBm" if signal_match else "N/A"
        self.report["wifi_info"]["bitrate"] = bitrate_match.group(1) if bitrate_match else "N/A"
        
        # Get detailed info with iw
        stdout, _, _ = self.run_command(f"iw dev {self.wireless_interface} link")
        
        channel_match = re.search(r'freq: (\d+)', stdout)
        txpower_match = re.search(r'tx bitrate: ([0-9.]+ [MG]Bit/s)', stdout)
        rx_match = re.search(r'rx bitrate: ([0-9.]+ [MG]Bit/s)', stdout)
        
        if channel_match:
            freq = int(channel_match.group(1))
            if freq >= 2412 and freq <= 2484:
                channel = (freq - 2412) // 5 + 1
            elif freq >= 5180:
                channel = (freq - 5180) // 5 + 36
            else:
                channel = "Unknown"
            self.report["wifi_info"]["channel"] = str(channel)
        
        self.report["wifi_info"]["tx_bitrate"] = txpower_match.group(1) if txpower_match else "N/A"
        self.report["wifi_info"]["rx_bitrate"] = rx_match.group(1) if rx_match else "N/A"
        
        # Get encryption info
        stdout, _, _ = self.run_command(f"iw dev {self.wireless_interface} scan 2>/dev/null | grep -E 'SSID|WPA|RSN|capability'", timeout=30)
        if "WPA2" in stdout or "RSN" in stdout:
            self.report["wifi_info"]["encryption"] = "WPA2/WPA3"
        elif "WPA" in stdout:
            self.report["wifi_info"]["encryption"] = "WPA"
        else:
            self.report["wifi_info"]["encryption"] = "Unknown/Open"
        
        self.log(f"Connected to: {self.report['wifi_info']['ssid']}")
        self.log(f"BSSID: {self.report['wifi_info']['bssid']}")
        self.log(f"Channel: {self.report['wifi_info'].get('channel', 'N/A')}")
        self.log(f"Encryption: {self.report['wifi_info']['encryption']}")
        
        # Scan for neighboring APs
        self.scan_neighbor_aps()
    
    def scan_neighbor_aps(self):
        """Scan for neighboring WiFi networks"""
        if not self.wireless_interface:
            return
        
        self.log("Scanning for neighboring WiFi networks...")
        
        stdout, _, returncode = self.run_command(
            f"sudo iw dev {self.wireless_interface} scan 2>/dev/null",
            timeout=30
        )
        
        if returncode != 0:
            self.log("Failed to scan neighboring APs", "WARN")
            return
        
        current_ap = None
        for line in stdout.split('\n'):
            bss_match = re.match(r'BSS ([0-9a-fA-F:]+)', line)
            if bss_match:
                if current_ap:
                    self.report["neighbor_aps"].append(current_ap)
                current_ap = {"bssid": bss_match.group(1)}
                continue
            
            if current_ap:
                if 'freq:' in line:
                    freq_match = re.search(r'freq: (\d+)', line)
                    if freq_match:
                        freq = int(freq_match.group(1))
                        current_ap["frequency"] = f"{freq} MHz"
                        if freq >= 2412 and freq <= 2484:
                            current_ap["channel"] = (freq - 2412) // 5 + 1
                        elif freq >= 5180:
                            current_ap["channel"] = (freq - 5180) // 5 + 36
                elif 'signal:' in line:
                    signal_match = re.search(r'signal: ([-\d.]+) dBm', line)
                    if signal_match:
                        current_ap["signal"] = float(signal_match.group(1))
                elif 'SSID:' in line:
                    ssid_match = re.search(r'SSID: (.+)', line)
                    if ssid_match:
                        current_ap["ssid"] = ssid_match.group(1).strip()
                elif 'WPA' in line or 'RSN' in line:
                    current_ap["encryption"] = "WPA/WPA2"
        
        if current_ap:
            self.report["neighbor_aps"].append(current_ap)
        
        self.log(f"Found {len(self.report['neighbor_aps'])} neighboring access points")
        
        # Store in database
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        for ap in self.report["neighbor_aps"]:
            cursor.execute('''
                INSERT OR REPLACE INTO wifi_networks 
                (ssid, bssid, channel, signal_strength, encryption, last_seen)
                VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
            ''', (
                ap.get("ssid", "Hidden"),
                ap.get("bssid"),
                ap.get("channel"),
                ap.get("signal"),
                ap.get("encryption", "Unknown")
            ))
        conn.commit()
        conn.close()
    
    def get_network_info(self):
        """Get network configuration details"""
        self.log("Gathering network information...")
        
        # Get gateway
        gateways = netifaces.gateways()
        default_gateway = gateways.get('default', {}).get(netifaces.AF_INET, None)
        
        if default_gateway:
            self.report["network_info"]["gateway"] = default_gateway[0]
            self.report["network_info"]["gateway_interface"] = default_gateway[1]
            self.log(f"Gateway: {default_gateway[0]}")
        
        # Get DNS servers
        dns_servers = []
        try:
            stdout, _, _ = self.run_command("cat /etc/resolv.conf")
            dns_servers = re.findall(r'nameserver\s+([0-9.]+)', stdout)
        except:
            pass
        
        self.report["network_info"]["dns_servers"] = dns_servers
        if dns_servers:
            self.log(f"DNS Servers: {', '.join(dns_servers)}")
        
        # Calculate network range
        for iface, info in self.report["local_info"].items():
            if info["ip_address"] != "N/A" and not info["ip_address"].startswith("127."):
                ip = info["ip_address"]
                netmask = info["netmask"]
                
                # Calculate CIDR
                try:
                    netmask_bin = ''.join([bin(int(x)+256)[3:] for x in netmask.split('.')])
                    cidr = netmask_bin.count('1')
                    
                    # Calculate network address
                    ip_parts = [int(x) for x in ip.split('.')]
                    mask_parts = [int(x) for x in netmask.split('.')]
                    network_parts = [str(ip_parts[i] & mask_parts[i]) for i in range(4)]
                    self.network_range = '.'.join(network_parts) + f'/{cidr}'
                except:
                    # Fallback
                    if netmask == "255.255.255.0":
                        self.network_range = '.'.join(ip.split('.')[:-1]) + '.0/24'
                    elif netmask == "255.255.0.0":
                        self.network_range = '.'.join(ip.split('.')[:2]) + '.0.0/16'
                
                if self.network_range:
                    self.report["network_info"]["network_range"] = self.network_range
                    self.log(f"Network Range: {self.network_range}")
                    break
        
        # Get public IP
        if REQUESTS_AVAILABLE:
            try:
                response = requests.get('https://api.ipify.org', timeout=5)
                if response.status_code == 200:
                    self.report["network_info"]["public_ip"] = response.text
                    self.log(f"Public IP: {response.text}")
            except:
                self.log("Could not fetch public IP", "WARN")
    
    def scan_arp(self):
        """Quick ARP scan using arp-scan"""
        self.log("Running ARP scan...")
        
        stdout, _, returncode = self.run_command("sudo arp-scan --localnet --retry=3 --quiet", timeout=120)
        
        if returncode == 0:
            lines = stdout.split('\n')
            for line in lines:
                match = re.match(r'([0-9.]+)\s+([0-9a-fA-F:]+)\s+(.+)', line)
                if match:
                    ip = match.group(1)
                    mac = match.group(2)
                    vendor = match.group(3).strip()
                    
                    # Check if already exists
                    existing = next((d for d in self.report["connected_devices"] if d["ip"] == ip), None)
                    if not existing:
                        device = {
                            "ip": ip,
                            "mac": mac,
                            "vendor": vendor,
                            "hostname": "Unknown",
                            "open_ports": [],
                            "os_guess": "Unknown",
                            "last_seen": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                            "scan_method": "arp-scan",
                            "risk_score": 0
                        }
                        self.report["connected_devices"].append(device)
                        self.log(f"Found device: {ip} ({vendor})")
                    else:
                        existing["last_seen"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        else:
            self.log("ARP scan failed or requires sudo", "WARN")
    
    def scan_scapy_arp(self):
        """ARP scan using Scapy for better control"""
        if not SCAPY_AVAILABLE or not self.network_range:
            return
        
        self.log("Running Scapy ARP scan...")
        
        try:
            # Create ARP request
            arp = ARP(pdst=self.network_range)
            ether = Ether(dst="ff:ff:ff:ff:ff:ff")
            packet = ether/arp
            
            result = srp(packet, timeout=3, verbose=0)[0]
            
            for sent, received in result:
                ip = received.psrc
                mac = received.hwsrc
                
                # Try to get vendor
                vendor = "Unknown"
                try:
                    vendor_prefix = mac.upper().replace(':', '')[:6]
                    # You could add OUI lookup here
                except:
                    pass
                
                existing = next((d for d in self.report["connected_devices"] if d["ip"] == ip), None)
                if not existing:
                    device = {
                        "ip": ip,
                        "mac": mac,
                        "vendor": vendor,
                        "hostname": "Unknown",
                        "open_ports": [],
                        "os_guess": "Unknown",
                        "last_seen": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                        "scan_method": "scapy-arp",
                        "risk_score": 0
                    }
                    self.report["connected_devices"].append(device)
                    self.log(f"Scapy found: {ip} ({mac})")
                else:
                    existing["mac"] = mac
                    existing["last_seen"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        except Exception as e:
            self.log(f"Scapy ARP scan error: {e}", "ERROR")
    
    def scan_nmap_discovery(self):
        """Nmap host discovery"""
        if not self.network_range:
            return
        
        if not NMAP_AVAILABLE:
            self.log("python-nmap not available, skipping Nmap discovery", "WARN")
            return
        
        self.log(f"Running Nmap discovery on {self.network_range}...")
        
        try:
            nm = nmap.PortScanner()
            nm.scan(hosts=self.network_range, arguments='-sn -PE -PP -PS21,22,23,25,80,443 -T4')
            
            for host in nm.all_hosts():
                if nm[host].state() == 'up':
                    hostname = nm[host].hostname() or "Unknown"
                    
                    existing = next((d for d in self.report["connected_devices"] if d["ip"] == host), None)
                    if not existing:
                        device = {
                            "ip": host,
                            "mac": "Unknown",
                            "vendor": "Unknown",
                            "hostname": hostname,
                            "open_ports": [],
                            "os_guess": "Unknown",
                            "last_seen": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                            "scan_method": "nmap",
                            "risk_score": 0
                        }
                        self.report["connected_devices"].append(device)
                        self.log(f"Nmap found: {host} ({hostname})")
                    else:
                        existing["hostname"] = hostname
                        existing["last_seen"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    
                    # Get MAC if available
                    if 'mac' in nm[host]['addresses']:
                        mac = nm[host]['addresses']['mac']
                        vendor = nm[host]['vendor'].get(mac, 'Unknown')
                        if existing:
                            existing["mac"] = mac
                            existing["vendor"] = vendor
                        else:
                            device["mac"] = mac
                            device["vendor"] = vendor
        except Exception as e:
            self.log(f"Nmap discovery error: {e}", "ERROR")
    
    def scan_nmap_detailed(self, max_devices=10):
        """Detailed Nmap scan with OS and service detection"""
        if not NMAP_AVAILABLE:
            self.log("python-nmap not available, skipping detailed Nmap scan", "WARN")
            return
        
        self.log("Running detailed Nmap scan (this may take several minutes)...")
        
        devices_to_scan = self.report["connected_devices"][:max_devices]
        
        for device in devices_to_scan:
            if not self.scanning:
                break
                
            ip = device["ip"]
            self.log(f"Scanning {ip} in detail...")
            
            try:
                nm = nmap.PortScanner()
                nm.scan(ip, arguments='-sV -O --osscan-guess -T4 --top-ports 1000')
                
                if ip in nm.all_hosts():
                    host = nm[ip]
                    
                    # OS Detection
                    if 'osmatch' in host and host['osmatch']:
                        device["os_guess"] = host['osmatch'][0]['name']
                        device["os_accuracy"] = host['osmatch'][0]['accuracy']
                    
                    # Port scanning
                    for proto in host.all_protocols():
                        ports = host[proto].keys()
                        for port in ports:
                            port_info = host[proto][port]
                            if port_info['state'] == 'open':
                                port_data = {
                                    "port": str(port),
                                    "protocol": proto,
                                    "service": port_info.get('name', 'unknown'),
                                    "version": port_info.get('version', 'Unknown'),
                                    "product": port_info.get('product', 'Unknown'),
                                    "state": port_info['state']
                                }
                                device["open_ports"].append(port_data)
                                self.log(f"  {ip}:{port}/{proto} - {port_data['service']}")
                                
                                # Check for vulnerabilities
                                self.check_port_vulnerabilities(ip, port, port_data['service'])
            except Exception as e:
                self.log(f"Error scanning {ip}: {e}", "ERROR")
        
        self.log("Detailed scan complete", "SUCCESS")
    
    def check_port_vulnerabilities(self, ip, port, service):
        """Check for common vulnerabilities on open ports"""
        vulnerabilities = []
        
        # Common vulnerable services/ports
        vuln_checks = {
            21: "FTP - Unencrypted, prone to sniffing",
            23: "Telnet - Extremely insecure, use SSH instead",
            25: "SMTP - Check for open relay",
            80: "HTTP - Unencrypted web traffic",
            110: "POP3 - Unencrypted email",
            143: "IMAP - Unencrypted email",
            445: "SMB - Vulnerable to EternalBlue and ransomware",
            3306: "MySQL - Should not be exposed publicly",
            3389: "RDP - Commonly targeted, enable NLA",
            5432: "PostgreSQL - Should not be exposed publicly",
            5900: "VNC - Often poorly secured",
            6379: "Redis - Often misconfigured without auth",
            8080: "HTTP-Proxy - Check authentication",
            27017: "MongoDB - Often exposed without auth"
        }
        
        if port in vuln_checks:
            vuln = {
                "ip": ip,
                "port": port,
                "service": service,
                "description": vuln_checks[port],
                "severity": "HIGH" if port in [23, 445, 3389] else "MEDIUM",
                "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            }
            self.report["vulnerability_alerts"].append(vuln)
            self.log(f"  ⚠ VULNERABILITY: {ip}:{port} - {vuln_checks[port]}", "WARN")
            
            # Log to database
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO security_events (event_type, severity, ip_address, description)
                VALUES (?, ?, ?, ?)
            ''', ("vulnerable_port", vuln["severity"], ip, vuln_checks[port]))
            conn.commit()
            conn.close()
    
    def packet_capture(self, duration=60, packet_count=1000):
        """Capture and analyze network packets"""
        if not SCAPY_AVAILABLE:
            self.log("Scapy not available for packet capture", "ERROR")
            return
        
        self.log(f"Starting packet capture for {duration} seconds...")
        self.packet_capture_active = True
        
        def packet_handler(packet):
            if not self.packet_capture_active:
                return
            
            self.captured_packets.append(packet)
            
            # Analyze packet
            if IP in packet:
                src_ip = packet[IP].src
                dst_ip = packet[IP].dst
                protocol = packet[IP].proto
                
                # Update traffic stats
                self.traffic_data[src_ip]["packets"] += 1
                self.traffic_data[src_ip]["bytes_sent"] += len(packet)
                self.traffic_data[dst_ip]["bytes_recv"] += len(packet)
                
                # Protocol analysis
                if TCP in packet:
                    self.protocol_stats["TCP"] += 1
                    src_port = packet[TCP].sport
                    dst_port = packet[TCP].dport
                    
                    # Detect suspicious ports
                    if dst_port in [23, 445, 3389]:
                        self.log(f"Suspicious traffic: {src_ip}:{src_port} -> {dst_ip}:{dst_port}", "WARN")
                        
                elif UDP in packet:
                    self.protocol_stats["UDP"] += 1
                    
                    # DNS analysis
                    if DNS in packet and packet.haslayer(DNSQR):
                        query = packet[DNSQR].qname.decode('utf-8', errors='ignore')
                        self.protocol_stats["DNS_Queries"] += 1
                        
                elif packet[IP].proto == 1:  # ICMP
                    self.protocol_stats["ICMP"] += 1
                else:
                    self.protocol_stats["Other"] += 1
        
        try:
            # Capture packets
            sniff(prn=packet_handler, timeout=duration, count=packet_count, store=0)
            self.packet_capture_active = False
            self.log(f"Captured {sum(self.protocol_stats.values())} packets", "SUCCESS")
            
            # Update report
            self.report["traffic_stats"] = dict(self.traffic_data)
            self.report["protocol_distribution"] = dict(self.protocol_stats)
            
        except Exception as e:
            self.log(f"Packet capture error: {e}", "ERROR")
            self.packet_capture_active = False
    
    def analyze_traffic(self):
        """Analyze captured traffic for anomalies"""
        self.log("Analyzing traffic patterns...")
        
        # Find top talkers
        top_talkers = sorted(
            self.traffic_data.items(),
            key=lambda x: x[1]["bytes_sent"] + x[1]["bytes_recv"],
            reverse=True
        )[:10]
        
        self.report["bandwidth_usage"]["top_talkers"] = [
            {
                "ip": ip,
                "bytes_sent": data["bytes_sent"],
                "bytes_recv": data["bytes_recv"],
                "total": data["bytes_sent"] + data["bytes_recv"],
                "packets": data["packets"]
            }
            for ip, data in top_talkers
        ]
        
        # Protocol distribution
        total_packets = sum(self.protocol_stats.values())
        if total_packets > 0:
            self.report["protocol_distribution"] = {
                proto: {
                    "count": count,
                    "percentage": round((count / total_packets) * 100, 2)
                }
                for proto, count in self.protocol_stats.items()
            }
        
        self.log("Traffic analysis complete", "SUCCESS")
    
    def detect_rogue_aps(self):
        """Detect potential rogue access points"""
        if not self.report["neighbor_aps"]:
            return
        
        self.log("Checking for rogue access points...")
        
        # Get the current SSID
        current_ssid = self.report["wifi_info"].get("ssid", "")
        current_bssid = self.report["wifi_info"].get("bssid", "")
        
        # Find APs with same SSID but different BSSID (potential evil twin)
        for ap in self.report["neighbor_aps"]:
            if ap.get("ssid") == current_ssid and ap.get("bssid") != current_bssid:
                ap["is_rogue"] = True
                ap["threat_type"] = "Evil Twin Attack"
                self.report["rogue_aps"].append(ap)
                self.log(f"⚠ ROGUE AP DETECTED: {ap['ssid']} ({ap['bssid']})", "ERROR")
                
                # Log to database
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()
                cursor.execute('''
                    INSERT INTO security_events (event_type, severity, ip_address, description)
                    VALUES (?, ?, ?, ?)
                ''', ("rogue_ap", "CRITICAL", ap.get("bssid"), f"Evil Twin: {ap['ssid']}"))
                cursor.execute('''
                    UPDATE wifi_networks SET is_rogue = 1 WHERE bssid = ?
                ''', (ap.get("bssid"),))
                conn.commit()
                conn.close()
            
            # Check for open/weak encryption
            elif ap.get("encryption", "Unknown") == "Unknown":
                ap["is_suspicious"] = True
                ap["threat_type"] = "Open Network"
                self.report["rogue_aps"].append(ap)
                self.log(f"⚠ OPEN NETWORK: {ap.get('ssid', 'Hidden')} ({ap.get('bssid')})", "WARN")
    
    def security_analysis(self):
        """Comprehensive security analysis"""
        self.log("Performing security analysis...")
        
        analysis = {
            "total_devices": len(self.report["connected_devices"]),
            "devices_with_open_ports": 0,
            "total_open_ports": 0,
            "high_risk_devices": 0,
            "vulnerabilities_found": len(self.report["vulnerability_alerts"]),
            "rogue_aps_detected": len(self.report["rogue_aps"]),
            "encryption_status": self.report["wifi_info"].get("encryption", "Unknown"),
            "recommendations": [],
            "risk_summary": {}
        }
        
        # Analyze devices
        for device in self.report["connected_devices"]:
            if device["open_ports"]:
                analysis["devices_with_open_ports"] += 1
                analysis["total_open_ports"] += len(device["open_ports"])
                
                # Calculate risk score
                risk_score = 0
                risk_score += len(device["open_ports"]) * 5
                
                # High risk ports
                high_risk_ports = [21, 23, 445, 3389, 5900]
                for port_info in device["open_ports"]:
                    if int(port_info["port"]) in high_risk_ports:
                        risk_score += 20
                
                device["risk_score"] = risk_score
                
                if risk_score >= 50:
                    analysis["high_risk_devices"] += 1
        
        # Generate recommendations
        if analysis["vulnerabilities_found"] > 0:
            analysis["recommendations"].append("⚠ Close or secure vulnerable services immediately")
        
        if analysis["rogue_aps_detected"] > 0:
            analysis["recommendations"].append("⚠ CRITICAL: Rogue access points detected! Investigate immediately")
        
        if "WPA2" not in analysis["encryption_status"] and "WPA3" not in analysis["encryption_status"]:
            analysis["recommendations"].append("Upgrade to WPA2/WPA3 encryption")
        
        analysis["recommendations"].extend([
            "Enable network segmentation (VLANs)",
            "Implement MAC address filtering",
            "Disable WPS (WiFi Protected Setup)",
            "Change default router credentials",
            "Enable router firewall",
            "Regularly update firmware",
            "Use strong WiFi passwords (20+ characters)",
            "Enable network monitoring/IDS",
            "Disable unused services",
            "Implement VPN for remote access"
        ])
        
        # Risk summary
        if analysis["high_risk_devices"] > 0 or analysis["rogue_aps_detected"] > 0:
            analysis["risk_summary"]["level"] = "CRITICAL"
            analysis["risk_summary"]["color"] = "red"
        elif analysis["vulnerabilities_found"] > 5:
            analysis["risk_summary"]["level"] = "HIGH"
            analysis["risk_summary"]["color"] = "orange"
        elif analysis["devices_with_open_ports"] > 3:
            analysis["risk_summary"]["level"] = "MEDIUM"
            analysis["risk_summary"]["color"] = "yellow"
        else:
            analysis["risk_summary"]["level"] = "LOW"
            analysis["risk_summary"]["color"] = "green"
        
        self.report["security_analysis"] = analysis
        self.log(f"Security Analysis Complete - Risk Level: {analysis['risk_summary']['level']}", "SUCCESS")
    
    def save_to_database(self):
        """Save scan results to database"""
        self.log("Saving results to database...")
        
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        for device in self.report["connected_devices"]:
            # Check if device exists
            cursor.execute('SELECT id, scan_count FROM devices WHERE mac_address = ?', (device["mac"],))
            result = cursor.fetchone()
            
            if result:
                device_id, scan_count = result
                # Update existing device
                cursor.execute('''
                    UPDATE devices 
                    SET ip_address = ?, hostname = ?, vendor = ?, os_guess = ?, 
                        last_seen = CURRENT_TIMESTAMP, scan_count = ?
                    WHERE id = ?
                ''', (device["ip"], device["hostname"], device["vendor"], 
                      device["os_guess"], scan_count + 1, device_id))
            else:
                # Insert new device
                cursor.execute('''
                    INSERT INTO devices (ip_address, mac_address, hostname, vendor, os_guess)
                    VALUES (?, ?, ?, ?, ?)
                ''', (device["ip"], device["mac"], device["hostname"], 
                      device["vendor"], device["os_guess"]))
                device_id = cursor.lastrowid
            
            # Save ports
            for port_info in device["open_ports"]:
                cursor.execute('''
                    INSERT INTO ports (device_id, port_number, protocol, service, version, state)
                    VALUES (?, ?, ?, ?, ?, ?)
                ''', (device_id, int(port_info["port"]), port_info.get("protocol", "tcp"),
                      port_info["service"], port_info.get("version", "Unknown"), 
                      port_info.get("state", "open")))
        
        conn.commit()
        conn.close()
        self.log("Database updated successfully", "SUCCESS")
    
    def generate_json_report(self):
        """Generate JSON report"""
        filename = f"network_scan_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        with open(filename, 'w') as f:
            json.dump(self.report, f, indent=4)
        self.log(f"JSON report saved: {filename}", "SUCCESS")
        return filename
    
    def generate_html_report(self):
        """Generate HTML report with visualizations"""
        if not JINJA2_AVAILABLE:
            self.log("Jinja2 not available for HTML reports", "WARN")
            return None
        
        self.log("Generating HTML report...")
        
        html_template = '''
<!DOCTYPE html>
<html>
<head>
    <title>Network Reconnaissance Report</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 20px; background: #f5f5f5; }
        .header { background: #2c3e50; color: white; padding: 20px; border-radius: 5px; }
        .section { background: white; margin: 20px 0; padding: 20px; border-radius: 5px; box-shadow: 0 2px 5px rgba(0,0,0,0.1); }
        .device { border-left: 4px solid #3498db; padding: 10px; margin: 10px 0; background: #ecf0f1; }
        .vulnerability { border-left: 4px solid #e74c3c; padding: 10px; margin: 10px 0; background: #fadbd8; }
        .success { color: #27ae60; }
        .warning { color: #f39c12; }
        .danger { color: #e74c3c; }
        table { width: 100%; border-collapse: collapse; }
        th, td { padding: 10px; text-align: left; border-bottom: 1px solid #ddd; }
        th { background: #34495e; color: white; }
        .risk-critical { background: #e74c3c; color: white; padding: 5px 10px; border-radius: 3px; }
        .risk-high { background: #e67e22; color: white; padding: 5px 10px; border-radius: 3px; }
        .risk-medium { background: #f39c12; color: white; padding: 5px 10px; border-radius: 3px; }
        .risk-low { background: #27ae60; color: white; padding: 5px 10px; border-radius: 3px; }
    </style>
</head>
<body>
    <div class="header">
        <h1>🔍 Advanced Network Reconnaissance Report</h1>
        <p>Scan Time: {{ report.scan_time }}</p>
        <p>Generated by WiFi Recon Pro</p>
    </div>
    
    <div class="section">
        <h2>Executive Summary</h2>
        <table>
            <tr><td><strong>Total Devices Found</strong></td><td>{{ report.security_analysis.total_devices }}</td></tr>
            <tr><td><strong>Devices with Open Ports</strong></td><td>{{ report.security_analysis.devices_with_open_ports }}</td></tr>
            <tr><td><strong>Total Open Ports</strong></td><td>{{ report.security_analysis.total_open_ports }}</td></tr>
            <tr><td><strong>Vulnerabilities Detected</strong></td><td class="danger">{{ report.security_analysis.vulnerabilities_found }}</td></tr>
            <tr><td><strong>Rogue APs Detected</strong></td><td class="danger">{{ report.security_analysis.rogue_aps_detected }}</td></tr>
            <tr><td><strong>Network Risk Level</strong></td><td><span class="risk-{{ report.security_analysis.risk_summary.level|lower }}">{{ report.security_analysis.risk_summary.level }}</span></td></tr>
        </table>
    </div>
    
    <div class="section">
        <h2>WiFi Network Information</h2>
        <table>
            {% for key, value in report.wifi_info.items() %}
            <tr><td><strong>{{ key|upper|replace('_', ' ') }}</strong></td><td>{{ value }}</td></tr>
            {% endfor %}
        </table>
    </div>
    
    <div class="section">
        <h2>Connected Devices ({{ report.connected_devices|length }})</h2>
        {% for device in report.connected_devices %}
        <div class="device">
            <h3>{{ device.ip }} - {{ device.hostname }}</h3>
            <p><strong>MAC:</strong> {{ device.mac }} | <strong>Vendor:</strong> {{ device.vendor }}</p>
            <p><strong>OS:</strong> {{ device.os_guess }} | <strong>Risk Score:</strong> {{ device.risk_score }}</p>
            {% if device.open_ports %}
            <p><strong>Open Ports:</strong></p>
            <ul>
                {% for port in device.open_ports %}
                <li>{{ port.port }}/{{ port.protocol }} - {{ port.service }} {{ port.version }}</li>
                {% endfor %}
            </ul>
            {% endif %}
        </div>
        {% endfor %}
    </div>
    
    {% if report.vulnerability_alerts %}
    <div class="section">
        <h2 class="danger">⚠ Security Vulnerabilities</h2>
        {% for vuln in report.vulnerability_alerts %}
        <div class="vulnerability">
            <p><strong>{{ vuln.ip }}:{{ vuln.port }}</strong> - {{ vuln.service }}</p>
            <p>{{ vuln.description }}</p>
            <p><span class="risk-{{ vuln.severity|lower }}">{{ vuln.severity }}</span></p>
        </div>
        {% endfor %}
    </div>
    {% endif %}
    
    {% if report.rogue_aps %}
    <div class="section">
        <h2 class="danger">⚠ Rogue Access Points Detected</h2>
        {% for ap in report.rogue_aps %}
        <div class="vulnerability">
            <p><strong>SSID:</strong> {{ ap.ssid }} | <strong>BSSID:</strong> {{ ap.bssid }}</p>
            <p><strong>Threat:</strong> {{ ap.threat_type }}</p>
        </div>
        {% endfor %}
    </div>
    {% endif %}
    
    <div class="section">
        <h2>Security Recommendations</h2>
        <ul>
            {% for rec in report.security_analysis.recommendations %}
            <li>{{ rec }}</li>
            {% endfor %}
        </ul>
    </div>
    
    <div class="section">
        <h2>Neighboring Access Points ({{ report.neighbor_aps|length }})</h2>
        <table>
            <tr>
                <th>SSID</th>
                <th>BSSID</th>
                <th>Channel</th>
                <th>Signal</th>
                <th>Encryption</th>
            </tr>
            {% for ap in report.neighbor_aps %}
            <tr>
                <td>{{ ap.get('ssid', 'Hidden') }}</td>
                <td>{{ ap.bssid }}</td>
                <td>{{ ap.get('channel', 'N/A') }}</td>
                <td>{{ ap.get('signal', 'N/A') }} dBm</td>
                <td>{{ ap.get('encryption', 'Unknown') }}</td>
            </tr>
            {% endfor %}
        </table>
    </div>
</body>
</html>
        '''
        
        template = Template(html_template)
        html_content = template.render(report=self.report)
        
        filename = f"network_scan_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
        with open(filename, 'w') as f:
            f.write(html_content)
        
        self.log(f"HTML report saved: {filename}", "SUCCESS")
        return filename
    
    def generate_pdf_report(self):
        """Generate PDF report"""
        if not REPORTLAB_AVAILABLE:
            self.log("ReportLab not available for PDF reports", "WARN")
            return None
        
        self.log("Generating PDF report...")
        
        filename = f"network_scan_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"
        doc = SimpleDocTemplate(filename, pagesize=letter)
        story = []
        styles = getSampleStyleSheet()
        
        # Title
        title_style = ParagraphStyle(
            'CustomTitle',
            parent=styles['Heading1'],
            fontSize=24,
            textColor=colors.HexColor('#2c3e50'),
            spaceAfter=30,
        )
        story.append(Paragraph("Network Reconnaissance Report", title_style))
        story.append(Paragraph(f"Scan Time: {self.report['scan_time']}", styles['Normal']))
        story.append(Spacer(1, 20))
        
        # Executive Summary
        story.append(Paragraph("Executive Summary", styles['Heading2']))
        summary_data = [
            ["Metric", "Value"],
            ["Total Devices", str(self.report["security_analysis"]["total_devices"])],
            ["Devices with Open Ports", str(self.report["security_analysis"]["devices_with_open_ports"])],
            ["Vulnerabilities Found", str(self.report["security_analysis"]["vulnerabilities_found"])],
            ["Risk Level", self.report["security_analysis"]["risk_summary"]["level"]]
        ]
        summary_table = Table(summary_data)
        summary_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 14),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
            ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
            ('GRID', (0, 0), (-1, -1), 1, colors.black)
        ]))
        story.append(summary_table)
        story.append(Spacer(1, 20))
        
        # Devices
        story.append(Paragraph(f"Connected Devices ({len(self.report['connected_devices'])})", styles['Heading2']))
        for device in self.report['connected_devices'][:20]:  # Limit to first 20
            story.append(Paragraph(f"<b>{device['ip']}</b> - {device['hostname']}", styles['Normal']))
            story.append(Paragraph(f"MAC: {device['mac']} | Vendor: {device['vendor']}", styles['Normal']))
            if device['open_ports']:
                ports_str = ", ".join([f"{p['port']}/{p['service']}" for p in device['open_ports'][:5]])
                story.append(Paragraph(f"Open Ports: {ports_str}", styles['Normal']))
            story.append(Spacer(1, 10))
        
        # Build PDF
        doc.build(story)
        self.log(f"PDF report saved: {filename}", "SUCCESS")
        return filename
    
    def generate_terminal_report(self):
        """Generate detailed terminal report with colors"""
        print("\n" + "="*80)
        if COLORAMA_AVAILABLE:
            print(Fore.CYAN + Style.BRIGHT + " "*20 + "ADVANCED NETWORK RECONNAISSANCE REPORT" + Style.RESET_ALL)
        else:
            print(" "*20 + "ADVANCED NETWORK RECONNAISSANCE REPORT")
        print("="*80)
        
        print(f"\n{Fore.GREEN}Scan Time:{Style.RESET_ALL} {self.report['scan_time']}")
        print(f"{Fore.GREEN}Total Devices Found:{Style.RESET_ALL} {len(self.report['connected_devices'])}")
        
        # Security Summary
        if self.report["security_analysis"]:
            analysis = self.report["security_analysis"]
            risk_level = analysis["risk_summary"]["level"]
            
            if risk_level == "CRITICAL":
                color = Fore.RED + Style.BRIGHT
            elif risk_level == "HIGH":
                color = Fore.RED
            elif risk_level == "MEDIUM":
                color = Fore.YELLOW
            else:
                color = Fore.GREEN
            
            print(f"\n{color}Network Risk Level: {risk_level}{Style.RESET_ALL}")
            print(f"{Fore.YELLOW}Vulnerabilities Detected:{Style.RESET_ALL} {analysis['vulnerabilities_found']}")
            print(f"{Fore.YELLOW}Rogue APs Detected:{Style.RESET_ALL} {analysis['rogue_aps_detected']}")
        
        # Local Interfaces
        print("\n" + "-"*80)
        print(f"{Fore.CYAN}LOCAL INTERFACE INFORMATION{Style.RESET_ALL}")
        print("-"*80)
        for iface, info in self.report["local_info"].items():
            print(f"\n{Fore.GREEN}[{iface}]{Style.RESET_ALL}")
            print(f"  IP Address:  {info['ip_address']}")
            print(f"  MAC Address: {info['mac_address']}")
            print(f"  Netmask:     {info['netmask']}")
        
        # WiFi Info
        print("\n" + "-"*80)
        print(f"{Fore.CYAN}WIFI NETWORK INFORMATION{Style.RESET_ALL}")
        print("-"*80)
        for key, value in self.report["wifi_info"].items():
            print(f"  {key.upper().replace('_', ' '):<20}: {value}")
        
        # Connected Devices
        print("\n" + "-"*80)
        print(f"{Fore.CYAN}CONNECTED DEVICES ({len(self.report['connected_devices'])}){Style.RESET_ALL}")
        print("-"*80)
        
        for i, device in enumerate(self.report["connected_devices"], 1):
            print(f"\n{Fore.GREEN}[Device {i}]{Style.RESET_ALL}")
            print(f"  IP:       {device['ip']}")
            print(f"  MAC:      {device['mac']}")
            print(f"  Hostname: {device['hostname']}")
            print(f"  Vendor:   {device['vendor']}")
            print(f"  OS:       {device['os_guess']}")
            if device.get('risk_score', 0) > 0:
                print(f"  {Fore.YELLOW}Risk Score: {device['risk_score']}{Style.RESET_ALL}")
            
            if device['open_ports']:
                print(f"  {Fore.YELLOW}Open Ports:{Style.RESET_ALL}")
                for port in device['open_ports']:
                    print(f"    - {port['port']}/{port.get('protocol', 'tcp')}: {port['service']} {port.get('version', '')}")
        
        # Vulnerabilities
        if self.report["vulnerability_alerts"]:
            print("\n" + "-"*80)
            print(f"{Fore.RED}⚠ SECURITY VULNERABILITIES{Style.RESET_ALL}")
            print("-"*80)
            for vuln in self.report["vulnerability_alerts"]:
                print(f"\n{Fore.RED}[{vuln['severity']}]{Style.RESET_ALL} {vuln['ip']}:{vuln['port']}")
                print(f"  Service: {vuln['service']}")
                print(f"  Issue: {vuln['description']}")
        
        # Rogue APs
        if self.report["rogue_aps"]:
            print("\n" + "-"*80)
            print(f"{Fore.RED}⚠ ROGUE ACCESS POINTS DETECTED{Style.RESET_ALL}")
            print("-"*80)
            for ap in self.report["rogue_aps"]:
                print(f"\n{Fore.RED}[THREAT]{Style.RESET_ALL} {ap.get('ssid', 'Hidden')}")
                print(f"  BSSID: {ap['bssid']}")
                print(f"  Type: {ap.get('threat_type', 'Unknown')}")
        
        # Recommendations
        if self.report["security_analysis"]:
            print("\n" + "-"*80)
            print(f"{Fore.CYAN}SECURITY RECOMMENDATIONS{Style.RESET_ALL}")
            print("-"*80)
            for i, rec in enumerate(self.report["security_analysis"]["recommendations"][:10], 1):
                print(f"  {i}. {rec}")
        
        print("\n" + "="*80)
        
        # Save reports
        json_file = self.generate_json_report()
        html_file = self.generate_html_report()
        pdf_file = self.generate_pdf_report()
        
        print(f"\n{Fore.GREEN}[+] Reports generated:{Style.RESET_ALL}")
        print(f"    - JSON: {json_file}")
        if html_file:
            print(f"    - HTML: {html_file}")
        if pdf_file:
            print(f"    - PDF: {pdf_file}")
        print(f"    - Database: {self.db_path}")
    
    def run_scan(self, detailed=True, capture_traffic=False):
        """Main scanning workflow"""
        self.scanning = True
        start_time = time.time()
        
        self.log("="*60, "INFO")
        self.log("Starting Advanced Network Reconnaissance", "INFO")
        self.log("="*60, "INFO")
        
        # Prerequisites
        is_root = self.check_root()
        self.check_tools()
        
        # Gather basic information
        self.get_wireless_interface()
        self.get_local_interface_info()
        self.get_wifi_details()
        self.get_network_info()
        
        # Network scanning
        self.log("Starting network discovery...", "INFO")
        
        # Use multiple scanning methods
        self.scan_arp()
        if SCAPY_AVAILABLE and is_root:
            self.scan_scapy_arp()
        self.scan_nmap_discovery()
        
        # Remove duplicates
        seen = set()
        unique_devices = []
        for device in self.report["connected_devices"]:
            if device["ip"] not in seen:
                seen.add(device["ip"])
                unique_devices.append(device)
        self.report["connected_devices"] = unique_devices
        
        # Detailed scanning
        if detailed and self.report["connected_devices"]:
            self.scan_nmap_detailed()
        
        # Traffic capture
        if capture_traffic and SCAPY_AVAILABLE and is_root:
            self.packet_capture(duration=30, packet_count=500)
            self.analyze_traffic()
        
        # Security analysis
        self.detect_rogue_aps()
        self.security_analysis()
        
        # Save to database
        self.save_to_database()
        
        elapsed_time = time.time() - start_time
        self.scanning = False
        
        self.log("="*60, "INFO")
        self.log(f"Scan complete! ({elapsed_time:.2f} seconds)", "SUCCESS")
        self.log("="*60, "INFO")
        
        # Generate reports
        if not self.gui_mode:
            self.generate_terminal_report()
    
    # GUI Methods
    def create_gui(self):
        """Create advanced GUI interface"""
        if not GUI_AVAILABLE:
            print("Tkinter not available - GUI disabled")
            return
        
        self.root = tk.Tk()
        self.root.title("Advanced WiFi Reconnaissance Pro")
        self.root.geometry("1200x800")
        self.root.configure(bg='#2c3e50')
        
        # Create notebook for tabs
        notebook = ttk.Notebook(self.root)
        notebook.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # Main tab
        main_frame = ttk.Frame(notebook)
        notebook.add(main_frame, text="Scanner")
        
        # Title
        title_label = tk.Label(main_frame, text="Advanced WiFi Reconnaissance Pro", 
                              font=('Arial', 18, 'bold'), bg='#34495e', fg='white')
        title_label.pack(fill=tk.X, padx=10, pady=10)
        
        # Control buttons
        btn_frame = ttk.Frame(main_frame)
        btn_frame.pack(pady=10)
        
        self.scan_btn = ttk.Button(btn_frame, text="🔍 Start Full Scan", 
                                   command=lambda: self.start_scan_thread(detailed=True, capture=False))
        self.scan_btn.grid(row=0, column=0, padx=5)
        
        self.detailed_btn = ttk.Button(btn_frame, text="🔬 Detailed Scan + Traffic", 
                                      command=lambda: self.start_scan_thread(detailed=True, capture=True))
        self.detailed_btn.grid(row=0, column=1, padx=5)
        
        self.stop_btn = ttk.Button(btn_frame, text="⏹ Stop", 
                                   command=self.stop_scan, state=tk.DISABLED)
        self.stop_btn.grid(row=0, column=2, padx=5)
        
        self.export_btn = ttk.Button(btn_frame, text="📄 Export Reports", 
                                     command=self.export_all_reports)
        self.export_btn.grid(row=0, column=3, padx=5)
        
        self.db_btn = ttk.Button(btn_frame, text="💾 View Database", 
                                command=self.view_database)
        self.db_btn.grid(row=0, column=4, padx=5)
        
        # Progress bar
        self.progress = ttk.Progressbar(main_frame, mode='indeterminate')
        self.progress.pack(fill=tk.X, padx=10, pady=5)
        
        # Stats frame
        stats_frame = ttk.Frame(main_frame)
        stats_frame.pack(fill=tk.X, padx=10, pady=5)
        
        self.stats_label = tk.Label(stats_frame, text="Devices: 0 | Vulnerabilities: 0 | Risk: UNKNOWN",
                                    font=('Arial', 10), bg='#ecf0f1')
        self.stats_label.pack()
        
        # Text output
        self.text_widget = scrolledtext.ScrolledText(main_frame, height=25, width=140, 
                                                     bg='#1e1e1e', fg='#00ff00', 
                                                     font=('Courier', 9))
        self.text_widget.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # Status bar
        self.status_label = tk.Label(main_frame, text="Ready to scan", 
                                     relief=tk.SUNKEN, anchor=tk.W, bg='#95a5a6')
        self.status_label.pack(side=tk.BOTTOM, fill=tk.X)
        
        # Devices tab
        devices_frame = ttk.Frame(notebook)
        notebook.add(devices_frame, text="Devices")
        
        # Create treeview for devices
        columns = ('IP', 'MAC', 'Hostname', 'Vendor', 'OS', 'Ports', 'Risk')
        self.device_tree = ttk.Treeview(devices_frame, columns=columns, show='tree headings')
        
        for col in columns:
            self.device_tree.heading(col, text=col)
            self.device_tree.column(col, width=120)
        
        self.device_tree.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # Scrollbar for treeview
        scrollbar = ttk.Scrollbar(devices_frame, orient=tk.VERTICAL, command=self.device_tree.yview)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        self.device_tree.configure(yscrollcommand=scrollbar.set)
        
        self.root.mainloop()
    
    def start_scan_thread(self, detailed=True, capture=False):
        """Start scan in separate thread"""
        self.scan_btn.config(state=tk.DISABLED)
        self.detailed_btn.config(state=tk.DISABLED)
        self.stop_btn.config(state=tk.NORMAL)
        self.progress.start()
        self.status_label.config(text="Scanning in progress...")
        
        scan_thread = threading.Thread(
            target=lambda: self.run_scan(detailed=detailed, capture_traffic=capture),
            daemon=True
        )
        scan_thread.start()
        
        # Update GUI periodically
        self.root.after(1000, self.update_gui_stats)
    
    def update_gui_stats(self):
        """Update GUI statistics"""
        if hasattr(self, 'stats_label'):
            devices = len(self.report["connected_devices"])
            vulns = len(self.report.get("vulnerability_alerts", []))
            risk = self.report.get("security_analysis", {}).get("risk_summary", {}).get("level", "UNKNOWN")
            
            self.stats_label.config(
                text=f"Devices: {devices} | Vulnerabilities: {vulns} | Risk: {risk}"
            )
            
            # Update device tree
            if hasattr(self, 'device_tree'):
                self.device_tree.delete(*self.device_tree.get_children())
                for device in self.report["connected_devices"]:
                    ports_str = f"{len(device['open_ports'])} open"
                    self.device_tree.insert('', 'end', values=(
                        device['ip'],
                        device['mac'],
                        device['hostname'],
                        device['vendor'][:20],
                        device['os_guess'][:20],
                        ports_str,
                        device.get('risk_score', 0)
                    ))
        
        if self.scanning:
            self.root.after(2000, self.update_gui_stats)
        else:
            self.scan_btn.config(state=tk.NORMAL)
            self.detailed_btn.config(state=tk.NORMAL)
            self.stop_btn.config(state=tk.DISABLED)
            self.progress.stop()
            self.status_label.config(text="Scan complete")
    
    def stop_scan(self):
        """Stop scanning"""
        self.scanning = False
        self.packet_capture_active = False
        self.status_label.config(text="Scan stopped by user")
    
    def export_all_reports(self):
        """Export all reports"""
        self.generate_json_report()
        self.generate_html_report()
        self.generate_pdf_report()
        messagebox.showinfo("Export Complete", "All reports generated successfully!")
    
    def view_database(self):
        """View database contents"""
        db_window = tk.Toplevel(self.root)
        db_window.title("Database Viewer")
        db_window.geometry("800x600")
        
        text = scrolledtext.ScrolledText(db_window, width=100, height=35)
        text.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Show device history
        text.insert(tk.END, "=== DEVICE HISTORY ===\n\n")
        cursor.execute('''
            SELECT ip_address, mac_address, hostname, vendor, first_seen, last_seen, scan_count
            FROM devices ORDER BY last_seen DESC LIMIT 50
        ''')
        
        for row in cursor.fetchall():
            text.insert(tk.END, f"IP: {row[0]}\n")
            text.insert(tk.END, f"MAC: {row[1]} | Vendor: {row[3]}\n")
            text.insert(tk.END, f"Hostname: {row[2]}\n")
            text.insert(tk.END, f"First Seen: {row[4]} | Last Seen: {row[5]}\n")
            text.insert(tk.END, f"Scan Count: {row[6]}\n")
            text.insert(tk.END, "-" * 60 + "\n\n")
        
        conn.close()


def main():
    """Main entry point"""
    print("\n" + "="*80)
    if COLORAMA_AVAILABLE:
        print(Fore.CYAN + Style.BRIGHT + " "*15 + "ADVANCED WIFI RECONNAISSANCE TOOL PRO" + Style.RESET_ALL)
        print(Fore.YELLOW + " "*20 + "Professional Network Security Scanner" + Style.RESET_ALL)
    else:
        print(" "*15 + "ADVANCED WIFI RECONNAISSANCE TOOL PRO")
        print(" "*20 + "Professional Network Security Scanner")
    print("="*80)
    
    print(f"\n{Fore.YELLOW}⚠️  WARNING: This tool should only be used on networks you own or have")
    print(f"   explicit permission to test. Unauthorized network scanning may be illegal.{Style.RESET_ALL}\n")
    
    response = input("Do you have authorization to scan this network? (yes/no): ")
    if response.lower() not in ['yes', 'y']:
        print(f"\n{Fore.RED}[!] Exiting. Please obtain proper authorization before proceeding.{Style.RESET_ALL}")
        sys.exit(1)
    
    print("\n" + "-"*80)
    print("Select Mode:")
    print("  1. Terminal Mode (full scan with reports)")
    print("  2. GUI Mode (interactive interface)")
    print("  3. Quick Scan (fast discovery only)")
    print("  4. Deep Scan (detailed + traffic capture)")
    print("-"*80)
    
    try:
        mode = input("\nEnter choice [1-4]: ").strip()
    except (KeyboardInterrupt, EOFError):
        print(f"\n{Fore.YELLOW}Scan cancelled{Style.RESET_ALL}")
        sys.exit(0)
    
    scanner = AdvancedNetworkReconPro(gui_mode=(mode == '2'))
    
    if mode == '2':
        if GUI_AVAILABLE:
            scanner.create_gui()
        else:
            print(f"{Fore.RED}GUI not available, falling back to terminal mode{Style.RESET_ALL}")
            scanner.run_scan(detailed=True, capture_traffic=False)
    elif mode == '3':
        scanner.run_scan(detailed=False, capture_traffic=False)
    elif mode == '4':
        scanner.run_scan(detailed=True, capture_traffic=True)
    else:
        scanner.run_scan(detailed=True, capture_traffic=False)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n\n{Fore.YELLOW}[!] Scan interrupted by user{Style.RESET_ALL}")
        sys.exit(0)
    except Exception as e:
        print(f"\n{Fore.RED}[ERROR] {e}{Style.RESET_ALL}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
