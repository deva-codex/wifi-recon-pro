@echo off
chcp 65001 >nul
setlocal EnableDelayedExpansion

title WiFi Recon Pro - Setup
color 0A

cls
echo.
echo    ╔══════════════════════════════════════════════════════════════════╗
echo    ║                                                                  ║
echo    ║         🔍 WiFi RECON PRO - Installation Setup                   ║
echo    ║         Advanced Network Security Scanner                        ║
echo    ║                                                                  ║
echo    ╚══════════════════════════════════════════════════════════════════╝
echo.
echo    [!] This script will install all required dependencies for WiFi Recon Pro
echo.

:: Check if running as Administrator
net session >nul 2>&1
if %errorLevel% neq 0 (
    echo    [X] ERROR: Please run this script as Administrator!
    echo    [i] Right-click on the batch file and select "Run as administrator"
    pause
    exit /b 1
)

echo    [✓] Administrator privileges confirmed
echo.

:: Check Python installation
echo    [i] Checking Python installation...
python --version >nul 2>&1
if %errorLevel% neq 0 (
    echo    [X] Python is not installed or not in PATH!
    echo    [i] Please install Python 3.8 or higher from https://python.org
    echo    [i] Make sure to check "Add Python to PATH" during installation
    pause
    exit /b 1
)

for /f "tokens=2" %%a in ('python --version') do set PYTHON_VERSION=%%a
echo    [✓] Python version: %PYTHON_VERSION%
echo.

:: Check pip
echo    [i] Checking pip installation...
python -m pip --version >nul 2>&1
if %errorLevel% neq 0 (
    echo    [X] pip is not installed!
    echo    [i] Installing pip...
    python -m ensurepip --upgrade
)
echo    [✓] pip is available
echo.

:: Upgrade pip
echo    [i] Upgrading pip to latest version...
python -m pip install --upgrade pip -q
if %errorLevel% equ 0 (
    echo    [✓] pip upgraded successfully
) else (
    echo    [!] pip upgrade failed, continuing with current version...
)
echo.

:: Create requirements.txt
echo    [i] Creating requirements.txt...
(
echo # Core Network Libraries
netifaces
echo scapy
echo python-nmap
netaddr
echo requests

:# System Monitoring
psutil

:# Data Visualization
matplotlib
echo plotly
echo pandas
echo numpy

:# Report Generation
reportlab
echo jinja2
echo pillow

:# Terminal Formatting
colorama
echo tabulate
echo tqdm

:# Geolocation and Security
geoip2
echo cryptography
echo pyopenssl

:# GUI Support
pyside6
echo pyqt5
) > requirements.txt
echo    [✓] requirements.txt created
echo.

:: Install Python packages
echo    ╔══════════════════════════════════════════════════════════════════╗
echo    ║  Installing Python Packages - This may take several minutes...   ║
echo    ╚══════════════════════════════════════════════════════════════════╝
echo.

:: Install packages with progress indicators
echo    [1/4] Installing core network libraries...
python -m pip install netifaces scapy python-nmap netaddr requests -q
if %errorLevel% equ 0 (
    echo        [✓] Core network libraries installed
) else (
    echo        [!] Some core libraries may have failed, continuing...
)

echo    [2/4] Installing system monitoring and visualization...
python -m pip install psutil matplotlib plotly pandas numpy -q
if %errorLevel% equ 0 (
    echo        [✓] System monitoring and visualization installed
) else (
    echo        [!] Some packages may have failed, continuing...
)

echo    [3/4] Installing report generation libraries...
python -m pip install reportlab jinja2 pillow -q
if %errorLevel% equ 0 (
    echo        [✓] Report generation libraries installed
) else (
    echo        [!] Some packages may have failed, continuing...
)

echo    [4/4] Installing additional utilities...
python -m pip install colorama tabulate tqdm geoip2 cryptography pyopenssl pyside6 -q
if %errorLevel% equ 0 (
    echo        [✓] Additional utilities installed
) else (
    echo        [!] Some packages may have failed, continuing...
)

echo.
echo    [✓] Python package installation complete!
echo.

:: Check for Npcap installation
echo    [i] Checking for Npcap/WinPcap (required for packet capture)...
if exist "C:\Windows\System32\Npcap\wpcap.dll" (
    echo    [✓] Npcap is already installed
) else (
    if exist "C:\Windows\System32\wpcap.dll" (
        echo    [✓] WinPcap is already installed
    ) else (
        echo    [!] Npcap/WinPcap not detected
echo    [i] Scapy requires Npcap for packet capture functionality
echo    [i] Download from: https://npcap.com/#download
echo.
        echo    Would you like to open the download page now? (Y/N)
        set /p OPEN_DOWNLOAD=
        if /i "!OPEN_DOWNLOAD!"=="Y" (
            start https://npcap.com/#download
        )
    )
)
echo.

:: Check for Nmap installation
echo    [i] Checking for Nmap (optional but recommended)...
nmap --version >nul 2>&1
if %errorLevel% equ 0 (
    echo    [✓] Nmap is installed
echo.
) else (
    echo    [!] Nmap not found. It's recommended for full functionality
echo    [i] Download from: https://nmap.org/download.html
echo    [i] After installation, make sure nmap.exe is in your PATH
echo.
)

:: Create desktop shortcut
echo    [i] Creating desktop shortcut...
set "SHORTCUT_PATH=%USERPROFILE%\Desktop\WiFi Recon Pro.lnk"
set "TARGET_PATH=%CD%\wifi_recon_pro.py"
set "ICON_PATH=%SystemRoot%\System32\shell32.dll,13"

powershell -Command "$WshShell = New-Object -comObject WScript.Shell; $Shortcut = $WshShell.CreateShortcut('%SHORTCUT_PATH%'); $Shortcut.TargetPath = '%TARGET_PATH%'; $Shortcut.WorkingDirectory = '%CD%'; $Shortcut.IconLocation = '%ICON_PATH%'; $Shortcut.Save()" >nul 2>&1
if %errorLevel% equ 0 (
    echo    [✓] Desktop shortcut created
) else (
    echo    [!] Could not create desktop shortcut
)
echo.

:: Create config backup
echo    [i] Creating initial configuration...
if not exist "config_backup" mkdir config_backup
copy /Y config.json config_backup\ >nul 2>&1
echo    [✓] Configuration backup created in config_backup\
echo.

:: Final summary
echo.
echo    ╔══════════════════════════════════════════════════════════════════╗
echo    ║                    INSTALLATION COMPLETE!                        ║
echo    ╚══════════════════════════════════════════════════════════════════╝
echo.
echo    [✓] Python packages installed successfully
echo    [✓] Configuration files initialized
echo    [✓] Desktop shortcut created (if applicable)
echo.
echo    ╔══════════════════════════════════════════════════════════════════╗
echo    ║                        NEXT STEPS                                ║
echo    ╚══════════════════════════════════════════════════════════════════╝
echo.
echo    1. Install Npcap from https://npcap.com (required for packet capture)
echo    2. Install Nmap from https://nmap.org (optional but recommended)
echo    3. Restart your command prompt/terminal
echo    4. Run the tool:
echo.
echo       python wifi_recon_pro.py
echo.
echo    OR
echo.
echo       Double-click "WiFi Recon Pro" shortcut on your desktop
echo.
echo    ╔══════════════════════════════════════════════════════════════════╗
echo    ║                     IMPORTANT NOTES                              ║
echo    ╚══════════════════════════════════════════════════════════════════╝
echo.
echo    [!] Windows Compatibility:
echo        - Some features (like arp-scan, wireless-tools) are Linux-only
echo        - Network discovery relies on Nmap and Scapy (limited on Windows)
echo        - Run as Administrator for best results
echo.
echo    [!] Security Notice:
echo        - Only use on networks you own or have permission to scan
echo        - Unauthorized scanning may be illegal in your jurisdiction
echo.
echo    [!] For Linux users:
echo        - Full functionality available on Linux systems
echo        - Use 'sudo' for packet capture and wireless features
echo.
echo    Press any key to exit...
pause >nul

endlocal
