# Changelog

All notable changes to NetSpec (formerly WiFi Recon Pro) will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Configuration management module (`config_manager.py`) with JSON config loading and validation
- Comprehensive logging and audit system (`logging_audit.py`)
  - Rotating file logs with configurable size limits
  - Security audit logging for compliance
  - Error handling with centralized error management
- Unit test suite (`tests/test_netspec.py`) with 25+ test cases
  - ConfigManager tests
  - AuditLogger tests
  - ErrorHandler tests
  - Database operation tests
- REST API server (`api_server.py`) with Flask
  - 15+ API endpoints for remote scanning
  - API key authentication
  - JSON response format
  - Comprehensive error handling
- Web dashboard (`web_dashboard.py`) with Streamlit
  - 7 dashboard pages (Dashboard, Scan, Devices, Security, WiFi, Traffic, Settings)
  - Interactive data visualization with Plotly
  - Real-time metrics and filtering
  - Export functionality
- CHANGELOG.md for tracking version changes

### Changed
- Project renamed from `WiFi Recon Pro` to `NetSpec`
- Repository renamed from `wifi-recon_pro` to `NetSpec`
- Repository renamed from `Quantum-File-Encryptor` to `Entangle`
- Updated all file references to use new project name
- Enhanced config.json with new sections for logging and audit

### Improved
- Added comprehensive docstrings to all new modules
- Implemented proper error handling with decorators
- Added security audit trail for all actions
- Created modular architecture with separate components

## [2.0.0] - 2024-11-26

### Added
- Initial release of WiFi Recon Pro
- Multi-method network discovery (ARP, Scapy, Nmap)
- WiFi analysis with neighboring AP scanning
- Device fingerprinting (IP, MAC, OS, vendor)
- Vulnerability scanning with risk scoring
- Rogue AP detection (evil twin attacks)
- Traffic analysis with protocol breakdown
- SQLite database for historical tracking
- Multiple export formats (JSON, HTML, PDF)
- Tkinter GUI with real-time monitoring
- Colored terminal output
- Windows setup script (setup.bat)
- Linux/macOS setup script (setup.sh)
- Comprehensive README documentation
- MIT License

### Features
- 4 scanning modes (Terminal Full, GUI, Quick, Deep)
- Security vulnerability detection
- Bandwidth monitoring
- Protocol distribution analysis
- Historical device tracking
- Network topology visualization
- Automatic report generation

## [1.0.0] - 2024-11-25

### Added
- Basic network scanning functionality
- ARP scan implementation
- Simple device discovery
- Basic CLI interface

---

## Release Notes Template

### Added
- New features

### Changed
- Changes in existing functionality

### Deprecated
- Soon-to-be removed features

### Removed
- Now removed features

### Fixed
- Bug fixes

### Security
- Security improvements and vulnerability fixes

---

## Version History

- **v2.1.0** (Upcoming) - API, Web Dashboard, Config Management, Logging
- **v2.0.0** (2024-11-26) - Major release with GUI, database, reports
- **v1.0.0** (2024-11-25) - Initial release
