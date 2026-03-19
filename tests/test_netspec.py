"""
NetSpec - Unit Tests
Comprehensive test suite for the network scanner
"""

import unittest
import os
import sys
import json
import sqlite3
from datetime import datetime

# Add parent directory to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from config_manager import ConfigManager
from logging_audit import LoggerManager, AuditLogger, ErrorHandler


class TestConfigManager(unittest.TestCase):
    """Test cases for ConfigManager."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.test_config_path = 'test_config.json'
        self.config = ConfigManager(self.test_config_path)
    
    def tearDown(self):
        """Clean up test fixtures."""
        if os.path.exists(self.test_config_path):
            os.remove(self.test_config_path)
    
    def test_default_config_loaded(self):
        """Test that default config is loaded when file doesn't exist."""
        self.assertIsNotNone(self.config.config)
        self.assertIn('scan_settings', self.config.config)
        self.assertIn('database', self.config.config)
    
    def test_get_existing_key(self):
        """Test getting existing configuration key."""
        timeout = self.config.get('scan_settings.timeout')
        self.assertIsNotNone(timeout)
        self.assertIsInstance(timeout, int)
    
    def test_get_nonexistent_key(self):
        """Test getting non-existent key returns default."""
        value = self.config.get('nonexistent.key', 'default')
        self.assertEqual(value, 'default')
    
    def test_set_and_save(self):
        """Test setting and saving configuration."""
        self.config.set('scan_settings.timeout', 120)
        self.assertEqual(self.config.get('scan_settings.timeout'), 120)
        
        # Save and reload
        self.config.save_config()
        new_config = ConfigManager(self.test_config_path)
        self.assertEqual(new_config.get('scan_settings.timeout'), 120)
    
    def test_validate_config(self):
        """Test configuration validation."""
        issues = self.config.validate_config()
        self.assertIsInstance(issues, list)


class TestAuditLogger(unittest.TestCase):
    """Test cases for AuditLogger."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.test_log_file = 'test_audit.log'
        config = {'enabled': True, 'file': self.test_log_file}
        self.audit = AuditLogger(config)
    
    def tearDown(self):
        """Clean up test fixtures."""
        if os.path.exists(self.test_log_file):
            os.remove(self.test_log_file)
    
    def test_log_creation(self):
        """Test that log file is created."""
        self.assertTrue(os.path.exists(self.test_log_file))
    
    def test_log_entry(self):
        """Test that log entries are written."""
        self.audit.log('test_action', 'test_user', 'test_details')
        
        with open(self.test_log_file, 'r') as f:
            content = f.read()
        
        self.assertIn('test_action', content)
        self.assertIn('test_user', content)
        self.assertIn('test_details', content)
    
    def test_log_scan_start(self):
        """Test scan start logging."""
        self.audit.log_scan_start('admin', '192.168.1.0/24')
        
        with open(self.test_log_file, 'r') as f:
            content = f.read()
        
        self.assertIn('scan_start', content)
        self.assertIn('192.168.1.0/24', content)
    
    def test_get_recent_logs(self):
        """Test retrieving recent logs."""
        self.audit.log('action1', 'user1')
        self.audit.log('action2', 'user2')
        
        logs = self.audit.get_recent_logs(10)
        self.assertIsInstance(logs, list)
        self.assertGreater(len(logs), 0)


class TestErrorHandler(unittest.TestCase):
    """Test cases for ErrorHandler."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.handler = ErrorHandler()
    
    def test_handle_error(self):
        """Test error handling."""
        error = ValueError("Test error")
        msg = self.handler.handle_error(error, "test_context")
        
        self.assertIn("ValueError", msg)
        self.assertIn("Test error", msg)
        self.assertIn("test_context", msg)
    
    def test_error_counting(self):
        """Test that errors are counted."""
        self.handler.handle_error(ValueError("Error 1"))
        self.handler.handle_error(ValueError("Error 2"))
        self.handler.handle_error(TypeError("Error 3"))
        
        summary = self.handler.get_error_summary()
        self.assertEqual(summary.get('ValueError'), 2)
        self.assertEqual(summary.get('TypeError'), 1)


class TestDatabaseOperations(unittest.TestCase):
    """Test database operations."""
    
    def setUp(self):
        """Set up test database."""
        self.test_db = 'test_network_recon.db'
        self.conn = sqlite3.connect(self.test_db)
        self.cursor = self.conn.cursor()
        
        # Create test table
        self.cursor.execute('''
            CREATE TABLE IF NOT EXISTS devices (
                id INTEGER PRIMARY KEY,
                ip_address TEXT,
                mac_address TEXT
            )
        ''')
        self.conn.commit()
    
    def tearDown(self):
        """Clean up test database."""
        self.conn.close()
        if os.path.exists(self.test_db):
            os.remove(self.test_db)
    
    def test_insert_device(self):
        """Test inserting device into database."""
        self.cursor.execute(
            'INSERT INTO devices (ip_address, mac_address) VALUES (?, ?)',
            ('192.168.1.1', '00:11:22:33:44:55')
        )
        self.conn.commit()
        
        self.cursor.execute('SELECT * FROM devices WHERE ip_address = ?', ('192.168.1.1',))
        result = self.cursor.fetchone()
        
        self.assertIsNotNone(result)
        self.assertEqual(result[1], '192.168.1.1')
        self.assertEqual(result[2], '00:11:22:33:44:55')
    
    def test_query_nonexistent_device(self):
        """Test querying non-existent device."""
        self.cursor.execute('SELECT * FROM devices WHERE ip_address = ?', ('10.0.0.1',))
        result = self.cursor.fetchone()
        
        self.assertIsNone(result)


class TestUtils(unittest.TestCase):
    """Test utility functions."""
    
    def test_config_merge(self):
        """Test configuration merging."""
        config = ConfigManager()
        
        default = {'a': 1, 'b': {'c': 2, 'd': 3}}
        user = {'b': {'c': 99}, 'e': 4}
        
        merged = config._merge_configs(default, user)
        
        self.assertEqual(merged['a'], 1)
        self.assertEqual(merged['b']['c'], 99)
        self.assertEqual(merged['b']['d'], 3)
        self.assertEqual(merged['e'], 4)


def run_tests():
    """Run all unit tests."""
    # Create test suite
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    
    # Add test classes
    suite.addTests(loader.loadTestsFromTestCase(TestConfigManager))
    suite.addTests(loader.loadTestsFromTestCase(TestAuditLogger))
    suite.addTests(loader.loadTestsFromTestCase(TestErrorHandler))
    suite.addTests(loader.loadTestsFromTestCase(TestDatabaseOperations))
    suite.addTests(loader.loadTestsFromTestCase(TestUtils))
    
    # Run tests
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    
    return result.wasSuccessful()


if __name__ == '__main__':
    success = run_tests()
    sys.exit(0 if success else 1)
