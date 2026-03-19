# 🔍 Advanced WiFi Reconnaissance Tool Pro

A professional-grade network security scanner with advanced WiFi reconnaissance capabilities, real-time monitoring, and comprehensive security analysis.

## ✨ Features

### Core Scanning Capabilities
- **Multi-Method Network Discovery**
  - ARP scanning (arp-scan)
  - Scapy-based ARP discovery
  - Nmap host discovery
  - Multi-threaded parallel scanning

- **Advanced WiFi Analysis**
  - Current network details (SSID, BSSID, channel, signal strength, encryption)
  - Neighboring access point scanning
  - Channel utilization analysis
  - Signal strength mapping
  - Encryption type detection (WEP/WPA/WPA2/WPA3)

- **Comprehensive Device Fingerprinting**
  - IP and MAC address discovery
  - Hostname resolution
  - Vendor identification (OUI lookup)
  - Operating system detection
  - Service version enumeration

### Security Features
- **Vulnerability Scanning**
  - Common port vulnerability detection
  - Insecure service identification (Telnet, FTP, SMB, etc.)
  - Open database server detection
  - Default service configuration checks
  - Risk scoring for each device

- **Rogue Access Point Detection**
  - Evil Twin attack detection
  - Open network identification
  - Same SSID, different BSSID detection
  - Automatic threat classification

- **Port Scanning**
  - Service detection on top 1000 ports
  - Version fingerprinting
  - Protocol identification
  - State tracking (open/closed/filtered)

### Traffic Analysis
- **Packet Capture** (requires root)
  - Real-time packet sniffing with Scapy
  - Protocol distribution analysis (TCP/UDP/ICMP)
  - DNS query monitoring
  - Bandwidth usage tracking per device
  - Top talkers identification

- **Traffic Statistics**
  - Bytes sent/received per device
  - Packet counts
  - Protocol breakdown
  - Suspicious traffic detection

### Persistence & Tracking
- **SQLite Database**
  - Device history tracking
  - First seen / last seen timestamps
  - Scan count per device
  - Port history
  - Security event logging
  - WiFi network history

- **Historical Analysis**
  - Device behavior patterns
  - Connection frequency
  - Network change detection

### Reporting
- **Multiple Export Formats**
  - JSON (machine-readable)
  - HTML (interactive with styling)
  - PDF (professional reports)
  - Colored terminal output

- **Report Content**
  - Executive summary
  - Device inventory
  - Security vulnerabilities
  - Risk assessment
  - Recommendations
  - Network topology
  - Traffic statistics

### User Interfaces
- **Terminal Mode**
  - Colored output with ANSI support
  - Real-time progress updates
  - Detailed logging
  - Multiple scan modes

- **GUI Mode** (Tkinter)
  - Interactive dashboard
  - Real-time device monitoring
  - Tabbed interface
  - Progress indicators
  - Database viewer
  - One-click report generation

## 🚀 Installation

### Prerequisites
```bash
# Update system
sudo apt update && sudo apt upgrade -y

# Install required system tools
sudo apt install -y nmap arp-scan wireless-tools iw aircrack-ng netdiscover tcpdump tshark

# Install Python 3.11+
sudo apt install -y python3 python3-pip
```

### Python Dependencies
```bash
# Install all required Python packages
pip3 install netifaces scapy matplotlib plotly sqlalchemy schedule python-nmap psutil tabulate colorama requests geoip2 cryptography Pillow reportlab jinja2 pandas numpy
```

## 📖 Usage

### Quick Start
```bash
# Run with sudo for full features
sudo python3 wifi_recon_pro.py
```

### Scan Modes

#### 1. Terminal Mode (Full Scan)
Complete scan with all features and automatic report generation.
```bash
sudo python3 wifi_recon_pro.py
# Select option 1
```

Features:
- Network discovery (ARP, Nmap, Scapy)
- Detailed port scanning
- OS detection
- Security analysis
- Rogue AP detection
- JSON/HTML/PDF reports

#### 2. GUI Mode
Interactive graphical interface with real-time monitoring.
```bash
sudo python3 wifi_recon_pro.py
# Select option 2
```

Features:
- Live device tree view
- Progress tracking
- One-click scanning
- Database viewer
- Export manager

#### 3. Quick Scan
Fast network discovery without detailed analysis.
```bash
sudo python3 wifi_recon_pro.py
# Select option 3
```

Perfect for:
- Quick device enumeration
- Network overview
- Fast reconnaissance

#### 4. Deep Scan
Comprehensive scan with traffic capture and analysis.
```bash
sudo python3 wifi_recon_pro.py
# Select option 4
```

Includes:
- All standard features
- 30-second packet capture
- Traffic analysis
- Protocol distribution
- Bandwidth monitoring

## 🔐 Security Features

### Vulnerability Detection
The tool automatically identifies:
- **Critical**: Telnet (23), SMB vulnerabilities (445), RDP exposure (3389)
- **High**: Unencrypted FTP (21), Open databases (3306, 5432, 27017)
- **Medium**: HTTP (80), Misconfigured services

### Risk Scoring
Each device receives a risk score based on:
- Number of open ports (5 points each)
- High-risk services (20 points each)
- Overall network security posture

Risk Levels:
- **CRITICAL**: Rogue APs or high-risk devices detected
- **HIGH**: Multiple vulnerabilities (5+)
- **MEDIUM**: Some open ports (3+)
- **LOW**: Minimal exposure

### Rogue AP Detection
Automatically detects:
- Evil Twin attacks (same SSID, different BSSID)
- Open/unencrypted networks
- Suspicious signal patterns
- New networks in vicinity

## 📊 Generated Reports

### JSON Report
```json
{
  "scan_time": "2024-11-26 10:30:00",
  "connected_devices": [...],
  "vulnerability_alerts": [...],
  "security_analysis": {...},
  "neighbor_aps": [...]
}
```

### HTML Report
Professional web-based report with:
- Color-coded risk levels
- Interactive tables
- Executive summary
- Detailed device information
- Security recommendations

### PDF Report
Print-ready document with:
- Title page
- Executive summary
- Device inventory
- Security findings
- Recommendations

## 🗄️ Database Structure

The tool maintains a SQLite database (`network_recon.db`) with:

### Tables
- `devices` - All discovered devices with history
- `ports` - Open port tracking per device
- `traffic_logs` - Packet capture data
- `security_events` - Vulnerability and threat logs
- `wifi_networks` - WiFi network history

### Query Examples
```sql
-- Find devices seen multiple times
SELECT ip_address, hostname, scan_count FROM devices 
WHERE scan_count > 1 ORDER BY last_seen DESC;

-- Check security events
SELECT * FROM security_events 
WHERE severity = 'CRITICAL' AND resolved = 0;

-- View WiFi network history
SELECT ssid, bssid, channel, first_seen, last_seen 
FROM wifi_networks ORDER BY last_seen DESC;
```

## ⚙️ Configuration

### Customization Options

Modify these parameters in the code:

```python
# Scan timeout
timeout=60  # seconds

# Max devices for detailed scan
max_devices=10

# Packet capture duration
duration=60  # seconds
packet_count=1000

# Database path
db_path="network_recon.db"
```

## 🎯 Use Cases

1. **Home Network Security**
   - Identify all connected devices
   - Find unauthorized access
   - Detect IoT vulnerabilities
   - Monitor for rogue APs

2. **Enterprise Network Auditing**
   - Asset discovery
   - Compliance checking
   - Security posture assessment
   - Change detection

3. **Penetration Testing**
   - Reconnaissance phase
   - Attack surface mapping
   - Vulnerability identification
   - Network documentation

4. **WiFi Security Assessment**
   - Encryption verification
   - Rogue AP detection
   - Channel interference analysis
   - Signal strength mapping

## 📋 Advanced Features Added

### Compared to Original Version

✅ **New Features:**
1. SQLite database for persistent tracking
2. Scapy integration for packet capture
3. Real-time traffic analysis
4. Rogue AP detection
5. Advanced GUI with device tree
6. Risk scoring system
7. HTML report generation
8. PDF export capability
9. Protocol distribution analysis
10. Bandwidth monitoring
11. Historical device tracking
12. Security event logging
13. Multiple scan modes
14. Colored terminal output
15. Progress indicators
16. Neighbor AP scanning
17. Vulnerability database
18. Network topology data
19. Top talkers identification
20. DNS query monitoring

## 🔮 Future Enhancement Suggestions

### Phase 1 - Advanced Analytics
- [ ] **Machine Learning Integration**
  - Anomaly detection for unusual network behavior
  - Device classification using ML models
  - Predictive security analytics
  - Behavioral analysis

- [ ] **Geolocation Services**
  - IP geolocation using MaxMind GeoIP2
  - Physical location mapping
  - Distance calculations
  - Coverage area visualization

- [ ] **Network Visualization**
  - Interactive network topology graphs with Plotly
  - 3D network maps
  - Real-time traffic flow visualization
  - Heat maps for signal strength

### Phase 2 - Active Security Testing
- [ ] **Penetration Testing Modules**
  - WPS PIN attack integration
  - Deauthentication attack testing
  - Handshake capture for WPA cracking
  - Evil Twin AP deployment (ethical testing only)

- [ ] **Automated Exploitation**
  - Metasploit integration
  - Exploit suggestion based on service versions
  - Automated vulnerability verification
  - Compliance checking (PCI DSS, HIPAA)

### Phase 3 - Enterprise Features
- [ ] **REST API**
  - RESTful API for remote monitoring
  - Webhook notifications
  - Integration with SIEM systems
  - Programmatic access

- [ ] **Cloud Integration**
  - Cloud-based threat intelligence feeds
  - Shodan API integration
  - VirusTotal integration
  - CVE database lookups

- [ ] **Multi-Network Support**
  - Scan multiple networks simultaneously
  - Distributed scanning
  - Agent-based architecture
  - Central management console

### Phase 4 - Advanced Monitoring
- [ ] **Continuous Monitoring**
  - 24/7 network monitoring daemon
  - Real-time alerting (email, SMS, Slack)
  - Automatic incident response
  - Historical trend analysis

- [ ] **Deep Packet Inspection (DPI)**
  - Application layer protocol analysis
  - Data extraction from packets
  - SSL/TLS decryption (with proper authorization)
  - Content filtering

### Phase 5 - Forensics & Compliance
- [ ] **Network Forensics**
  - PCAP file analysis
  - Timeline reconstruction
  - Evidence collection
  - Chain of custody tracking

- [ ] **Compliance Reporting**
  - GDPR compliance checks
  - PCI DSS reports
  - HIPAA audit trails
  - Custom compliance frameworks

### Phase 6 - Performance & Scale
- [ ] **Performance Optimization**
  - Masscan integration for ultra-fast scanning
  - GPU acceleration for cracking
  - Distributed computing
  - Load balancing

- [ ] **Advanced Wireless**
  - 5GHz and WiFi 6E support
  - Bluetooth scanning (BLE)
  - Zigbee/Z-Wave detection
  - IoT protocol analysis (MQTT, CoAP)

### Phase 7 - Intelligence & Automation
- [ ] **Threat Intelligence**
  - Integration with threat feeds (AlienVault, ThreatCrowd)
  - Reputation scoring for IPs/domains
  - Malware detection
  - C2 server identification

- [ ] **Automation & Orchestration**
  - Automated remediation actions
  - Integration with IDS/IPS
  - SOAR platform integration
  - Playbook execution

## ⚠️ Legal Disclaimer

**IMPORTANT**: This tool is designed for:
- Network administrators managing their own networks
- Security professionals with proper authorization
- Educational and research purposes
- Ethical penetration testing

**DO NOT**:
- Scan networks without explicit written permission
- Use for unauthorized access attempts
- Deploy in production without legal clearance
- Violate computer fraud laws

Unauthorized network scanning may be illegal in your jurisdiction. Always obtain proper authorization before use.

## 📝 License

This tool is for educational and authorized security testing only. Use responsibly.

## 🤝 Contributing

Suggestions for improvements:
1. Fork the project
2. Create feature branch
3. Submit pull request
4. Follow security best practices

## 💡 Tips

1. **Always run with sudo** for full functionality
2. **Use Quick Scan** first to get an overview
3. **Deep Scan** only when needed (resource intensive)
4. **Check database** regularly for historical trends
5. **Export reports** before each scan for comparison
6. **Schedule scans** using cron for monitoring
7. **Review security events** in database
8. **Update tools** regularly (nmap, aircrack-ng)

## 🐛 Troubleshooting

### Common Issues

**"Permission denied" errors**
```bash
# Run with sudo
sudo python3 wifi_recon_pro.py
```

**"Tool not found" warnings**
```bash
# Install missing tools
sudo apt install nmap arp-scan wireless-tools aircrack-ng
```

**GUI not working**
```bash
# Install tkinter
sudo apt install python3-tk
```

**No wireless interface detected**
```bash
# Check wireless interface
iwconfig
ip link show
```

## 📞 Support

For issues and questions:
- Review documentation
- Check database logs
- Verify tool installation
- Ensure proper permissions

## 🎓 Learning Resources

- Network Security fundamentals
- WiFi protocols (802.11)
- Ethical hacking methodologies
- Python network programming
- Scapy packet manipulation

---

**Version**: 2.0 Pro
**Author**: Enhanced Network Reconnaissance Tool
**Last Updated**: November 2024

*For authorized security testing only. Use responsibly and ethically.*
