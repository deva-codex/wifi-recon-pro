"""
NetSpec - Logging and Audit Module
Handles application logging and security audit trails
"""

import logging
import logging.handlers
import os
from datetime import datetime
from functools import wraps
from typing import Optional, Callable, Any


class LoggerManager:
    """Manages application logging with file and console output."""
    
    def __init__(self, config: dict = None):
        """
        Initialize LoggerManager with configuration.
        
        Args:
            config: Logging configuration dictionary
        """
        self.config = config or {}
        self.logger = self._setup_logger()
    
    def _setup_logger(self) -> logging.Logger:
        """Setup and configure the logger."""
        logger = logging.getLogger('NetSpec')
        logger.setLevel(getattr(logging, self.config.get('level', 'INFO')))
        
        # Clear existing handlers
        logger.handlers.clear()
        
        # File handler with rotation
        log_file = self.config.get('file', 'netspec.log')
        max_size = self.config.get('max_size_mb', 10) * 1024 * 1024
        backup_count = self.config.get('backup_count', 5)
        
        file_handler = logging.handlers.RotatingFileHandler(
            log_file,
            maxBytes=max_size,
            backupCount=backup_count
        )
        file_handler.setLevel(logging.DEBUG)
        
        # Console handler
        console_handler = logging.StreamHandler()
        console_handler.setLevel(logging.INFO)
        
        # Formatters
        log_format = self.config.get(
            'format',
            '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
        )
        file_formatter = logging.Formatter(log_format)
        console_formatter = logging.Formatter('%(levelname)s: %(message)s')
        
        file_handler.setFormatter(file_formatter)
        console_handler.setFormatter(console_formatter)
        
        logger.addHandler(file_handler)
        logger.addHandler(console_handler)
        
        return logger
    
    def debug(self, message: str) -> None:
        """Log debug message."""
        self.logger.debug(message)
    
    def info(self, message: str) -> None:
        """Log info message."""
        self.logger.info(message)
    
    def warning(self, message: str) -> None:
        """Log warning message."""
        self.logger.warning(message)
    
    def error(self, message: str) -> None:
        """Log error message."""
        self.logger.error(message)
    
    def critical(self, message: str) -> None:
        """Log critical message."""
        self.logger.critical(message)


class AuditLogger:
    """Handles security audit logging for compliance and tracking."""
    
    def __init__(self, config: dict = None):
        """
        Initialize AuditLogger.
        
        Args:
            config: Audit configuration dictionary
        """
        self.config = config or {}
        self.enabled = self.config.get('enabled', True)
        self.log_file = self.config.get('file', 'audit.log')
        self.log_actions = self.config.get('log_actions', [])
        
        if self.enabled:
            self._ensure_log_file()
    
    def _ensure_log_file(self) -> None:
        """Ensure audit log file exists."""
        if not os.path.exists(self.log_file):
            with open(self.log_file, 'w') as f:
                f.write(f"# NetSpec Audit Log - Created {datetime.now()}\n")
    
    def log(self, action: str, user: str = 'system', 
            details: str = '', result: str = 'success') -> None:
        """
        Log an audit event.
        
        Args:
            action: Action performed (e.g., 'scan_start', 'security_alert')
            user: User or system component performing action
            details: Additional details about the action
            result: Result of the action (success/failure)
        """
        if not self.enabled:
            return
        
        # Check if action should be logged
        if self.log_actions and action not in self.log_actions:
            return
        
        timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        log_entry = f"[{timestamp}] ACTION={action} USER={user} RESULT={result} DETAILS={details}\n"
        
        try:
            with open(self.log_file, 'a') as f:
                f.write(log_entry)
        except Exception as e:
            print(f"[ERROR] Failed to write audit log: {e}")
    
    def log_scan_start(self, user: str = 'system', network_range: str = '') -> None:
        """Log scan start event."""
        self.log('scan_start', user, f'Network: {network_range}')
    
    def log_scan_complete(self, user: str = 'system', 
                         devices_found: int = 0, duration: float = 0) -> None:
        """Log scan completion event."""
        self.log('scan_complete', user, 
                f'Devices: {devices_found}, Duration: {duration:.2f}s')
    
    def log_security_alert(self, alert_type: str, severity: str, 
                          details: str) -> None:
        """Log security alert event."""
        self.log('security_alert', 'system', 
                f'Type: {alert_type}, Severity: {severity}, {details}')
    
    def log_config_change(self, user: str, setting: str, 
                         old_value: Any, new_value: Any) -> None:
        """Log configuration change event."""
        self.log('config_change', user, 
                f'{setting}: {old_value} -> {new_value}')
    
    def get_recent_logs(self, count: int = 100) -> list:
        """
        Get recent audit log entries.
        
        Args:
            count: Number of entries to retrieve
            
        Returns:
            List of log entries
        """
        if not os.path.exists(self.log_file):
            return []
        
        try:
            with open(self.log_file, 'r') as f:
                lines = f.readlines()
            return lines[-count:] if len(lines) > count else lines
        except Exception as e:
            print(f"[ERROR] Failed to read audit log: {e}")
            return []


def safe_execute(logger: Optional[LoggerManager] = None, 
                 default_return: Any = None):
    """
    Decorator for safe execution with error handling and logging.
    
    Args:
        logger: Logger instance for logging errors
        default_return: Default value to return on exception
    """
    def decorator(func: Callable) -> Callable:
        @wraps(func)
        def wrapper(*args, **kwargs) -> Any:
            try:
                return func(*args, **kwargs)
            except PermissionError as e:
                msg = f"Permission denied in {func.__name__}: {e}"
                if logger:
                    logger.error(msg)
                else:
                    print(f"[ERROR] {msg}")
                return default_return
            except Exception as e:
                msg = f"Error in {func.__name__}: {e}"
                if logger:
                    logger.error(msg)
                else:
                    print(f"[ERROR] {msg}")
                return default_return
        return wrapper
    return decorator


class ErrorHandler:
    """Centralized error handling for NetSpec."""
    
    def __init__(self, logger: Optional[LoggerManager] = None):
        """
        Initialize ErrorHandler.
        
        Args:
            logger: Logger instance for error logging
        """
        self.logger = logger
        self.error_counts = {}
    
    def handle_error(self, error: Exception, context: str = '') -> str:
        """
        Handle and log an error.
        
        Args:
            error: Exception that occurred
            context: Context where error occurred
            
        Returns:
            Error message string
        """
        error_type = type(error).__name__
        error_msg = str(error)
        
        # Count errors
        self.error_counts[error_type] = self.error_counts.get(error_type, 0) + 1
        
        # Log error
        full_msg = f"[{context}] {error_type}: {error_msg}"
        if self.logger:
            self.logger.error(full_msg)
        else:
            print(f"[ERROR] {full_msg}")
        
        return full_msg
    
    def get_error_summary(self) -> dict:
        """Get summary of errors encountered."""
        return self.error_counts.copy()
