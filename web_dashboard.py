"""
NetSpec - Web Dashboard (Streamlit)
Modern web-based interface for network scanning and monitoring
"""

import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import json
import sys
import os
from datetime import datetime

# Add parent directory to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from wifi_recon_pro import AdvancedNetworkReconPro
from config_manager import ConfigManager
from logging_audit import LoggerManager, AuditLogger

# Page configuration
st.set_page_config(
    page_title="NetSpec - Network Security Scanner",
    page_icon="🔍",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom CSS
st.markdown("""
<style>
    .main-header {
        font-size: 3rem;
        font-weight: bold;
        color: #2c3e50;
        text-align: center;
        margin-bottom: 2rem;
    }
    .sub-header {
        font-size: 1.5rem;
        color: #34495e;
        margin-bottom: 1rem;
    }
    .metric-card {
        background-color: #f8f9fa;
        padding: 1rem;
        border-radius: 0.5rem;
        border-left: 4px solid #3498db;
    }
    .risk-critical {
        color: #e74c3c;
        font-weight: bold;
    }
    .risk-high {
        color: #e67e22;
        font-weight: bold;
    }
    .risk-medium {
        color: #f39c12;
        font-weight: bold;
    }
    .risk-low {
        color: #27ae60;
        font-weight: bold;
    }
</style>
""", unsafe_allow_html=True)

# Initialize components
@st.cache_resource
def get_scanner():
    """Get or create scanner instance."""
    config = ConfigManager()
    scanner = AdvancedNetworkReconPro(
        gui_mode=False,
        db_path=config.get('database.path', 'network_recon.db')
    )
    return scanner, config

scanner, config = get_scanner()

# Sidebar
st.sidebar.markdown("## 🔍 NetSpec Dashboard")
st.sidebar.markdown("---")

# Navigation
page = st.sidebar.radio(
    "Navigation",
    ["🏠 Dashboard", "📊 Scan", "📱 Devices", "⚠️ Security", "📡 WiFi", "📈 Traffic", "⚙️ Settings"]
)

# Scan controls in sidebar
st.sidebar.markdown("---")
st.sidebar.markdown("### Quick Actions")

if st.sidebar.button("🚀 Start Quick Scan", use_container_width=True):
    with st.spinner("Scanning network..."):
        scanner.run_scan(detailed=False, capture_traffic=False)
        st.sidebar.success("Scan complete!")
        st.rerun()

if st.sidebar.button("🔬 Start Full Scan", use_container_width=True):
    with st.spinner("Running detailed scan..."):
        scanner.run_scan(detailed=True, capture_traffic=True)
        st.sidebar.success("Scan complete!")
        st.rerun()

# Main content based on page selection
if page == "🏠 Dashboard":
    st.markdown('<div class="main-header">NetSpec Dashboard</div>', unsafe_allow_html=True)
    st.markdown('<div class="sub-header">Network Security Overview</div>', unsafe_allow_html=True)
    
    # Key metrics
    col1, col2, col3, col4 = st.columns(4)
    
    with col1:
        st.metric(
            label="Devices Found",
            value=len(scanner.report.get('connected_devices', [])),
            delta=None
        )
    
    with col2:
        vulns = len(scanner.report.get('vulnerability_alerts', []))
        st.metric(
            label="Vulnerabilities",
            value=vulns,
            delta=None
        )
    
    with col3:
        rogue_aps = len(scanner.report.get('rogue_aps', []))
        st.metric(
            label="Rogue APs",
            value=rogue_aps,
            delta=None
        )
    
    with col4:
        risk_level = scanner.report.get('security_analysis', {}).get('risk_summary', {}).get('level', 'UNKNOWN')
        risk_color = {
            'CRITICAL': 'risk-critical',
            'HIGH': 'risk-high',
            'MEDIUM': 'risk-medium',
            'LOW': 'risk-low'
        }.get(risk_level, '')
        
        st.markdown(f"""
        <div class="metric-card">
            <p>Risk Level</p>
            <p class="{risk_color}">{risk_level}</p>
        </div>
        """, unsafe_allow_html=True)
    
    st.markdown("---")
    
    # Recent scan info
    col1, col2 = st.columns(2)
    
    with col1:
        st.subheader("📊 Scan Information")
        scan_time = scanner.report.get('scan_time', 'No scan yet')
        st.write(f"**Last Scan:** {scan_time}")
        
        wifi_info = scanner.report.get('wifi_info', {})
        if wifi_info:
            st.write(f"**Current Network:** {wifi_info.get('ssid', 'Unknown')}")
            st.write(f"**Encryption:** {wifi_info.get('encryption', 'Unknown')}")
    
    with col2:
        st.subheader("🎯 Quick Actions")
        
        if st.button("📄 Generate JSON Report"):
            filename = scanner.generate_json_report()
            st.success(f"Report saved: {filename}")
        
        if st.button("🌐 Generate HTML Report"):
            filename = scanner.generate_html_report()
            st.success(f"Report saved: {filename}")
        
        if st.button("📑 Generate PDF Report"):
            filename = scanner.generate_pdf_report()
            st.success(f"Report saved: {filename}")

elif page == "📊 Scan":
    st.markdown('<div class="main-header">Network Scan</div>', unsafe_allow_html=True)
    
    # Scan configuration
    st.subheader("Scan Configuration")
    
    col1, col2, col3 = st.columns(3)
    
    with col1:
        detailed_scan = st.checkbox("Detailed Scan", value=True)
    
    with col2:
        capture_traffic = st.checkbox("Capture Traffic", value=False)
    
    with col3:
        scan_timeout = st.slider("Timeout (seconds)", 10, 300, 60)
    
    if st.button("▶️ Start Scan", use_container_width=True):
        progress_bar = st.progress(0)
        status_text = st.empty()
        
        status_text.text("Initializing scan...")
        progress_bar.progress(10)
        
        scanner.run_scan(detailed=detailed_scan, capture_traffic=capture_traffic)
        
        progress_bar.progress(100)
        status_text.text("Scan complete!")
        
        st.success("Network scan completed successfully!")
        st.rerun()
    
    # Scan results
    if scanner.report.get('connected_devices'):
        st.markdown("---")
        st.subheader("Scan Results")
        
        devices = scanner.report.get('connected_devices', [])
        df = pd.DataFrame(devices)
        st.dataframe(df, use_container_width=True)

elif page == "📱 Devices":
    st.markdown('<div class="main-header">Network Devices</div>', unsafe_allow_html=True)
    
    devices = scanner.report.get('connected_devices', [])
    
    if devices:
        # Convert to DataFrame
        df = pd.DataFrame(devices)
        
        # Filters
        st.sidebar.markdown("### Device Filters")
        
        # Search
        search_ip = st.sidebar.text_input("Search by IP")
        if search_ip:
            df = df[df['ip'].str.contains(search_ip, na=False)]
        
        # Risk score filter
        min_risk = st.sidebar.slider("Min Risk Score", 0, 100, 0)
        df = df[df.get('risk_score', 0) >= min_risk]
        
        # Display devices
        st.subheader(f"Discovered Devices ({len(df)})")
        
        for _, device in df.iterrows():
            with st.expander(f"📱 {device.get('ip', 'Unknown')} - {device.get('hostname', 'Unknown')}"):
                col1, col2 = st.columns(2)
                
                with col1:
                    st.write(f"**MAC:** {device.get('mac', 'N/A')}")
                    st.write(f"**Vendor:** {device.get('vendor', 'N/A')}")
                    st.write(f"**OS:** {device.get('os_guess', 'Unknown')}")
                
                with col2:
                    st.write(f"**Risk Score:** {device.get('risk_score', 0)}")
                    st.write(f"**Last Seen:** {device.get('last_seen', 'N/A')}")
                    st.write(f"**Method:** {device.get('scan_method', 'N/A')}")
                
                # Open ports
                open_ports = device.get('open_ports', [])
                if open_ports:
                    st.write("**Open Ports:**")
                    ports_df = pd.DataFrame(open_ports)
                    st.dataframe(ports_df)
    else:
        st.info("No devices discovered yet. Run a scan to see devices.")

elif page == "⚠️ Security":
    st.markdown('<div class="main-header">Security Analysis</div>', unsafe_allow_html=True)
    
    # Security analysis
    security = scanner.report.get('security_analysis', {})
    
    if security:
        col1, col2, col3 = st.columns(3)
        
        with col1:
            st.metric("Total Devices", security.get('total_devices', 0))
        
        with col2:
            st.metric("High Risk Devices", security.get('high_risk_devices', 0))
        
        with col3:
            st.metric("Vulnerabilities", security.get('vulnerabilities_found', 0))
    
    # Vulnerabilities
    vulns = scanner.report.get('vulnerability_alerts', [])
    
    if vulns:
        st.markdown("---")
        st.subheader(f"⚠️ Vulnerabilities ({len(vulns)})")
        
        vulns_df = pd.DataFrame(vulns)
        
        # Color code by severity
        def color_severity(val):
            colors = {
                'CRITICAL': 'background-color: #e74c3c; color: white',
                'HIGH': 'background-color: #e67e22; color: white',
                'MEDIUM': 'background-color: #f39c12; color: white',
                'LOW': 'background-color: #27ae60; color: white'
            }
            return colors.get(val, '')
        
        styled_df = vulns_df.style.applymap(color_severity, subset=['severity'])
        st.dataframe(styled_df, use_container_width=True)
    
    # Rogue APs
    rogue_aps = scanner.report.get('rogue_aps', [])
    
    if rogue_aps:
        st.markdown("---")
        st.subheader(f"🚨 Rogue Access Points ({len(rogue_aps)})")
        
        for ap in rogue_aps:
            st.error(f"**{ap.get('threat_type', 'Unknown Threat')}**: {ap.get('ssid', 'Hidden')} ({ap.get('bssid', 'Unknown')})")
    
    # Recommendations
    recommendations = security.get('recommendations', [])
    
    if recommendations:
        st.markdown("---")
        st.subheader("💡 Security Recommendations")
        
        for i, rec in enumerate(recommendations, 1):
            st.write(f"{i}. {rec}")

elif page == "📡 WiFi":
    st.markdown('<div class="main-header">WiFi Networks</div>', unsafe_allow_html=True)
    
    # Current network
    wifi_info = scanner.report.get('wifi_info', {})
    
    if wifi_info:
        st.subheader("Current Network")
        
        col1, col2, col3 = st.columns(3)
        
        with col1:
            st.write(f"**SSID:** {wifi_info.get('ssid', 'N/A')}")
            st.write(f"**BSSID:** {wifi_info.get('bssid', 'N/A')}")
        
        with col2:
            st.write(f"**Channel:** {wifi_info.get('channel', 'N/A')}")
            st.write(f"**Frequency:** {wifi_info.get('frequency', 'N/A')}")
        
        with col3:
            st.write(f"**Encryption:** {wifi_info.get('encryption', 'N/A')}")
            st.write(f"**Signal:** {wifi_info.get('signal_level', 'N/A')}")
    
    # Neighboring APs
    neighbor_aps = scanner.report.get('neighbor_aps', [])
    
    if neighbor_aps:
        st.markdown("---")
        st.subheader(f"Neighboring Access Points ({len(neighbor_aps)})")
        
        aps_df = pd.DataFrame(neighbor_aps)
        st.dataframe(aps_df, use_container_width=True)
        
        # Signal strength chart
        if 'signal' in aps_df.columns and 'ssid' in aps_df.columns:
            fig = px.bar(
                aps_df,
                x='ssid',
                y='signal',
                title='WiFi Signal Strength by Network',
                labels={'signal': 'Signal Strength (dBm)', 'ssid': 'Network Name'}
            )
            st.plotly_chart(fig, use_container_width=True)

elif page == "📈 Traffic":
    st.markdown('<div class="main-header">Traffic Analysis</div>', unsafe_allow_html=True)
    
    traffic_stats = scanner.report.get('traffic_stats', {})
    protocol_dist = scanner.report.get('protocol_distribution', {})
    bandwidth = scanner.report.get('bandwidth_usage', {})
    
    if traffic_stats:
        st.subheader("Traffic Statistics")
        
        # Convert to DataFrame
        traffic_data = []
        for ip, stats in traffic_stats.items():
            stats['ip'] = ip
            traffic_data.append(stats)
        
        df = pd.DataFrame(traffic_data)
        st.dataframe(df, use_container_width=True)
    
    if protocol_dist:
        st.markdown("---")
        st.subheader("Protocol Distribution")
        
        protocols = list(protocol_dist.keys())
        counts = [protocol_dist[p].get('count', 0) if isinstance(protocol_dist[p], dict) else protocol_dist[p] for p in protocols]
        
        fig = px.pie(
            names=protocols,
            values=counts,
            title='Protocol Distribution'
        )
        st.plotly_chart(fig, use_container_width=True)

elif page == "⚙️ Settings":
    st.markdown('<div class="main-header">Settings</div>', unsafe_allow_html=True)
    
    st.subheader("Configuration")
    
    # Display current config
    config_json = json.dumps(config.config, indent=4)
    st.code(config_json, language='json')
    
    # Settings form
    st.markdown("---")
    st.subheader("Update Settings")
    
    with st.form("settings_form"):
        timeout = st.number_input("Scan Timeout (seconds)", min_value=10, max_value=300, value=config.get('scan_settings.timeout', 60))
        max_devices = st.number_input("Max Devices for Detailed Scan", min_value=1, max_value=50, value=config.get('scan_settings.max_devices_detailed_scan', 10))
        
        submitted = st.form_submit_button("Save Settings")
        
        if submitted:
            config.set('scan_settings.timeout', timeout)
            config.set('scan_settings.max_devices_detailed_scan', max_devices)
            
            if config.save_config():
                st.success("Settings saved successfully!")
            else:
                st.error("Failed to save settings")

# Footer
st.markdown("---")
st.markdown(
    "<div style='text-align: center; color: #7f8c8d;'>NetSpec v2.0 - Advanced Network Security Scanner</div>",
    unsafe_allow_html=True
)
