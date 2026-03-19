#!/bin/bash

# WiFi Recon Pro - Linux/macOS Setup Script
# This script installs all required system dependencies and Python packages

set -e  # Exit on error

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

# Function to print colored output
print_status() {
    echo -e "${BLUE}[INFO]${NC} $1"
}

print_success() {
    echo -e "${GREEN}[✓]${NC} $1"
}

print_warning() {
    echo -e "${YELLOW}[!]${NC} $1"
}

print_error() {
    echo -e "${RED}[✗]${NC} $1"
}

print_banner() {
    echo -e "${CYAN}"
    echo "╔══════════════════════════════════════════════════════════════════╗"
    echo "║                                                                  ║"
    echo "║              🔍 WiFi RECON PRO - Linux/macOS Setup            ║"
    echo "║                    Advanced Network Security Scanner             ║"
    echo "║                                                                  ║"
    echo "╚══════════════════════════════════════════════════════════════════╝"
    echo -e "${NC}"
}

# Check if running as root
check_root() {
    if [ "$EUID" -ne 0 ]; then
        print_error "This script must be run as root (use sudo)"
        echo "Usage: sudo ./setup.sh"
        exit 1
    fi
    print_success "Running with root privileges"
}

# Detect OS
detect_os() {
    if [ -f /etc/os-release ]; then
        . /etc/os-release
        OS=$NAME
        VER=$VERSION_ID
    elif type lsb_release >/dev/null 2>&1; then
        OS=$(lsb_release -si)
        VER=$(lsb_release -sr)
    elif [ -f /etc/lsb-release ]; then
        . /etc/lsb-release
        OS=$DISTRIB_ID
        VER=$DISTRIB_RELEASE
    elif [ -f /etc/debian_version ]; then
        OS=Debian
        VER=$(cat /etc/debian_version)
    elif [ -f /etc/redhat-release ]; then
        OS=RedHat
    else
        OS=$(uname -s)
        VER=$(uname -r)
    fi
    print_status "Detected OS: $OS $VER"
}

# Install system packages based on OS
install_system_packages() {
    print_status "Installing system dependencies..."
    
    case $OS in
        Ubuntu|Debian|*Mint*|*Pop!_OS*|*elementary*)
            apt-get update
            apt-get install -y \
                nmap \
                arp-scan \
                wireless-tools \
                iw \
                aircrack-ng \
                netdiscover \
                tcpdump \
                tshark \
                python3 \
                python3-pip \
                python3-tk \
                python3-dev \
                libpcap-dev \
                libnet1-dev \
                libffi-dev \
                libssl-dev \
                libxml2-dev \
                libxslt1-dev \
                zlib1g-dev
            print_success "System packages installed (Debian/Ubuntu based)"
            ;;
            
        Fedora|CentOS|Red\ Hat|*RHEL*|*Rocky*|*AlmaLinux*)
            if command -v dnf &> /dev/null; then
                dnf install -y \
                    nmap \
                    arp-scan \
                    wireless-tools \
                    iw \
                    aircrack-ng \
                    netdiscover \
                    tcpdump \
                    wireshark-cli \
                    python3 \
                    python3-pip \
                    python3-tkinter \
                    python3-devel \
                    libpcap-devel \
                    libnet-devel \
                    libffi-devel \
                    openssl-devel \
                    libxml2-devel \
                    libxslt-devel \
                    zlib-devel
            else
                yum install -y \
                    nmap \
                    arp-scan \
                    wireless-tools \
                    iw \
                    aircrack-ng \
                    netdiscover \
                    tcpdump \
                    wireshark-cli \
                    python3 \
                    python3-pip \
                    python3-tkinter \
                    python3-devel \
                    libpcap-devel \
                    libnet-devel \
                    libffi-devel \
                    openssl-devel \
                    libxml2-devel \
                    libxslt-devel \
                    zlib-devel
            fi
            print_success "System packages installed (RedHat based)"
            ;;
            
        Arch\ Linux|Manjaro|*Endeavour*)
            pacman -Sy --noconfirm \
                nmap \
                arp-scan \
                wireless_tools \
                iw \
                aircrack-ng \
                netdiscover \
                tcpdump \
                wireshark-cli \
                python \
                python-pip \
                tk \
                python-pcap \
                libnet \
                libffi \
                openssl \
                libxml2 \
                libxslt \
                zlib
            print_success "System packages installed (Arch based)"
            ;;
            
        openSUSE*|SUSE*)
            zypper install -y \
                nmap \
                arp-scan \
                wireless-tools \
                iw \
                aircrack-ng \
                netdiscover \
                tcpdump \
                wireshark-cli \
                python3 \
                python3-pip \
                python3-tk \
                python3-devel \
                libpcap-devel \
                libnet-devel \
                libffi-devel \
                libopenssl-devel \
                libxml2-devel \
                libxslt-devel \
                zlib-devel
            print_success "System packages installed (openSUSE)"
            ;;
            
        Darwin|Mac*)
            if command -v brew &> /dev/null; then
                brew install \
                    nmap \
                    arp-scan \
                    tcpdump \
                    tshark \
                    python@3.11 \
                    libpcap \
                    openssl
                print_success "System packages installed (macOS via Homebrew)"
            else
                print_error "Homebrew not found. Please install Homebrew first:"
                echo "  /bin/bash -c \"\$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)\""
                exit 1
            fi
            ;;
            
        *)
            print_warning "Unknown OS: $OS"
            print_warning "Please install these packages manually:"
            echo "  - nmap, arp-scan, wireless-tools, iw"
            echo "  - aircrack-ng, netdiscover, tcpdump, tshark"
            echo "  - python3, python3-pip, python3-tk"
            echo "  - libpcap-dev, libssl-dev, libffi-dev"
            read -p "Press Enter to continue with Python package installation..."
            ;;
    esac
}

# Check Python installation
check_python() {
    print_status "Checking Python installation..."
    
    if command -v python3 &> /dev/null; then
        PYTHON_CMD=python3
    elif command -v python &> /dev/null; then
        PYTHON_CMD=python
    else
        print_error "Python is not installed!"
        exit 1
    fi
    
    PYTHON_VERSION=$($PYTHON_CMD --version 2>&1 | awk '{print $2}')
    print_success "Python version: $PYTHON_VERSION"
    
    # Check if Python version is 3.8 or higher
    VERSION_CHECK=$($PYTHON_CMD -c "import sys; print(sys.version_info >= (3, 8))")
    if [ "$VERSION_CHECK" != "True" ]; then
        print_error "Python 3.8 or higher is required!"
        exit 1
    fi
}

# Upgrade pip
upgrade_pip() {
    print_status "Upgrading pip..."
    $PYTHON_CMD -m pip install --upgrade pip -q
    print_success "pip upgraded successfully"
}

# Install Python packages
install_python_packages() {
    print_status "Installing Python packages..."
    
    if [ -f "requirements.txt" ]; then
        $PYTHON_CMD -m pip install -r requirements.txt -q
        print_success "Python packages installed from requirements.txt"
    else
        print_warning "requirements.txt not found, installing default packages..."
        $PYTHON_CMD -m pip install \
            netifaces scapy python-nmap netaddr requests \
            psutil matplotlib plotly pandas numpy \
            reportlab jinja2 pillow \
            colorama tabulate tqdm \
            geoip2 cryptography pyopenssl -q
        print_success "Default Python packages installed"
    fi
}

# Create desktop entry (Linux only)
create_desktop_entry() {
    if [ "$OS" != "Darwin" ] && [ -d "/usr/share/applications" ]; then
        print_status "Creating desktop entry..."
        
        DESKTOP_FILE="/usr/share/applications/wifi-recon-pro.desktop"
        
        cat > "$DESKTOP_FILE" << EOF
[Desktop Entry]
Version=1.0
Type=Application
Name=WiFi Recon Pro
Comment=Advanced Network Security Scanner
Exec=python3 $(pwd)/wifi_recon_pro.py
Icon=network-workgroup
Terminal=true
Categories=Network;System;Security;
Keywords=network;scanner;security;wifi;nmap;
EOF
        
        chmod +x "$DESKTOP_FILE"
        print_success "Desktop entry created"
    fi
}

# Set permissions
set_permissions() {
    print_status "Setting permissions..."
    chmod +x wifi_recon_pro.py
    print_success "Permissions set"
}

# Create config backup
backup_config() {
    if [ -f "config.json" ]; then
        print_status "Creating configuration backup..."
        mkdir -p config_backup
        cp config.json config_backup/
        print_success "Configuration backed up"
    fi
}

# Run tests (if available)
run_tests() {
    if [ -d "tests" ] && [ -f "tests/test_scanner.py" ]; then
        print_status "Running tests..."
        $PYTHON_CMD -m pytest tests/ -v || print_warning "Some tests failed"
    fi
}

# Main installation process
main() {
    print_banner
    
    # Check if requirements need root
    if [ "$EUID" -ne 0 ]; then
        print_warning "Some operations may require root privileges"
        read -p "Continue without root? (y/N): " -n 1 -r
        echo
        if [[ ! $REPLY =~ ^[Yy]$ ]]; then
            echo "Please run: sudo ./setup.sh"
            exit 1
        fi
    fi
    
    check_root
    detect_os
    install_system_packages
    check_python
    upgrade_pip
    install_python_packages
    backup_config
    create_desktop_entry
    set_permissions
    run_tests
    
    print_banner
    print_success "Installation complete!"
    echo ""
    echo -e "${CYAN}Next Steps:${NC}"
    echo "  1. Restart your terminal session"
    echo "  2. Run the tool with: sudo python3 wifi_recon_pro.py"
    echo "  3. Or double-click the desktop icon (Linux GUI)"
    echo ""
    echo -e "${YELLOW}Note:${NC} Some features require root privileges (packet capture, WiFi scanning)"
    echo -e "${YELLOW}Note:${NC} For best results, run with: sudo python3 wifi_recon_pro.py"
    echo ""
    echo -e "${RED}WARNING:${NC} Only scan networks you own or have permission to test!"
    echo ""
}

# Handle errors
error_exit() {
    print_error "Installation failed at line $1"
    exit 1
}

trap 'error_exit $LINENO' ERR

# Run main function
main
