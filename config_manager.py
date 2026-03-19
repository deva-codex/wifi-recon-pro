"""
NetSpec - Configuration Management Module
Handles loading and validation of configuration from config.json
"""

import json
import os
from typing import Dict, Any


class ConfigManager:
    """Manages configuration loading and validation for NetSpec."""
    
    DEFAULT_CONFIG = {
        "scan_settings": {
            "timeout": 60,
            "max_devices_detailed_scan": 10,
            "packet_capture_duration": 30,
            "packet_count_limit": 1000,
            "nmap_timing": "T4",
            "top_ports": 1000
        },
        "database": {
            "path": "network_recon.db",
            "enable_logging": True,
            "retention_days": 90
        },
        "reporting": {
            "generate_json": True,
            "generate_html": True,
            "generate_pdf": True,
            "auto_export": False,
            "report_directory": "./reports"
        },
        "security": {
            "enable_vulnerability_scanning": True,
            "enable_rogue_ap_detection": True,
            "risk_threshold_critical": 100,
            "risk_threshold_high": 50,
            "risk_threshold_medium": 20,
            "alert_on_rogue_ap": True,
            "alert_on_critical_vuln": True
        },
        "traffic_analysis": {
            "enable_packet_capture": False,
            "capture_interface": "auto",
            "capture_filter": "",
            "protocol_analysis": True,
            "dns_monitoring": True
        },
        "scanning_methods": {
            "use_arp_scan": True,
            "use_scapy_arp": True,
            "use_nmap": True,
            "parallel_scanning": True
        },
        "gui": {
            "window_width": 1200,
            "window_height": 800,
            "theme": "default",
            "auto_refresh_interval": 5000
        },
        "notifications": {
            "enable_terminal_notifications": True,
            "enable_gui_notifications": True,
            "sound_alerts": False
        },
        "advanced": {
            "geolocation_enabled": False,
            "threat_intelligence_enabled": False,
            "machine_learning_enabled": False,
            "api_enabled": False
        },
        "logging": {
            "level": "INFO",
            "file": "netspec.log",
            "max_size_mb": 10,
            "backup_count": 5,
            "format": "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
        },
        "audit": {
            "enabled": True,
            "file": "audit.log",
            "log_actions": ["scan_start", "scan_complete", "security_alert", "config_change"]
        }
    }
    
    def __init__(self, config_path: str = "config.json"):
        """
        Initialize ConfigManager with path to config file.
        
        Args:
            config_path: Path to configuration JSON file
        """
        self.config_path = config_path
        self.config = self.load_config()
    
    def load_config(self) -> Dict[str, Any]:
        """
        Load configuration from file or return defaults.
        
        Returns:
            Dictionary containing configuration settings
        """
        try:
            if os.path.exists(self.config_path):
                with open(self.config_path, 'r') as f:
                    user_config = json.load(f)
                # Merge with defaults to ensure all keys exist
                return self._merge_configs(self.DEFAULT_CONFIG, user_config)
            else:
                print(f"[WARN] Config file not found: {self.config_path}")
                print("[INFO] Using default configuration")
                return self.DEFAULT_CONFIG.copy()
        except json.JSONDecodeError as e:
            print(f"[ERROR] Invalid JSON in config file: {e}")
            print("[INFO] Using default configuration")
            return self.DEFAULT_CONFIG.copy()
        except Exception as e:
            print(f"[ERROR] Failed to load config: {e}")
            return self.DEFAULT_CONFIG.copy()
    
    def _merge_configs(self, default: Dict, user: Dict) -> Dict:
        """
        Recursively merge user config with defaults.
        
        Args:
            default: Default configuration dictionary
            user: User-provided configuration dictionary
            
        Returns:
            Merged configuration dictionary
        """
        result = default.copy()
        for key, value in user.items():
            if key in result and isinstance(result[key], dict) and isinstance(value, dict):
                result[key] = self._merge_configs(result[key], value)
            else:
                result[key] = value
        return result
    
    def get(self, key: str, default: Any = None) -> Any:
        """
        Get configuration value by key (supports nested keys with dots).
        
        Args:
            key: Configuration key (e.g., 'scan_settings.timeout')
            default: Default value if key not found
            
        Returns:
            Configuration value or default
        """
        keys = key.split('.')
        value = self.config
        for k in keys:
            if isinstance(value, dict) and k in value:
                value = value[k]
            else:
                return default
        return value
    
    def set(self, key: str, value: Any) -> None:
        """
        Set configuration value by key.
        
        Args:
            key: Configuration key
            value: Value to set
        """
        keys = key.split('.')
        config = self.config
        for k in keys[:-1]:
            if k not in config:
                config[k] = {}
            config = config[k]
        config[keys[-1]] = value
    
    def save_config(self) -> bool:
        """
        Save current configuration to file.
        
        Returns:
            True if saved successfully, False otherwise
        """
        try:
            with open(self.config_path, 'w') as f:
                json.dump(self.config, f, indent=4)
            return True
        except Exception as e:
            print(f"[ERROR] Failed to save config: {e}")
            return False
    
    def validate_config(self) -> list:
        """
        Validate configuration and return list of issues.
        
        Returns:
            List of validation error messages
        """
        issues = []
        
        # Validate scan settings
        timeout = self.get('scan_settings.timeout')
        if not isinstance(timeout, int) or timeout < 1 or timeout > 3600:
            issues.append("scan_settings.timeout must be an integer between 1 and 3600")
        
        # Validate database path
        db_path = self.get('database.path')
        if not db_path or not isinstance(db_path, str):
            issues.append("database.path must be a non-empty string")
        
        # Validate logging level
        log_level = self.get('logging.level')
        valid_levels = ['DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL']
        if log_level not in valid_levels:
            issues.append(f"logging.level must be one of {valid_levels}")
        
        return issues
