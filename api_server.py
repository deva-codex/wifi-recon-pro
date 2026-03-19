"""
NetSpec - REST API Module
Provides RESTful API for remote network scanning and monitoring
"""

from flask import Flask, jsonify, request, abort
from functools import wraps
from datetime import datetime
import os
import sys

# Import main scanner class
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from wifi_recon_pro import AdvancedNetworkReconPro
from config_manager import ConfigManager
from logging_audit import LoggerManager, AuditLogger

app = Flask(__name__)

# Configuration
config = ConfigManager()
logger = LoggerManager(config.get('logging', {}))
audit = AuditLogger(config.get('audit', {}))

# API Authentication
def require_api_key(f):
    """Decorator to require API key for endpoints."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        api_key = request.headers.get('X-API-Key')
        expected_key = config.get('api.api_key', 'netspec-default-key')
        
        if not api_key or api_key != expected_key:
            audit.log('api_auth_failure', request.remote_addr, 'Invalid API key')
            abort(401, description="Invalid or missing API key")
        
        return f(*args, **kwargs)
    return decorated_function

# Global scanner instance (for caching between requests)
scanner_instance = None
last_scan_time = None

def get_scanner():
    """Get or create scanner instance."""
    global scanner_instance
    if scanner_instance is None:
        scanner_instance = AdvancedNetworkReconPro(
            gui_mode=False,
            db_path=config.get('database.path', 'network_recon.db')
        )
    return scanner_instance


@app.route('/api/health', methods=['GET'])
def health_check():
    """Health check endpoint."""
    return jsonify({
        'status': 'healthy',
        'timestamp': datetime.now().isoformat(),
        'version': '2.0.0'
    })


@app.route('/api/config', methods=['GET'])
@require_api_key
def get_config():
    """Get current configuration."""
    return jsonify(config.config)


@app.route('/api/config', methods=['POST'])
@require_api_key
def update_config():
    """Update configuration."""
    if not request.json:
        abort(400, description="JSON data required")
    
    # Log config change
    audit.log_config_change(
        request.headers.get('X-User', 'api'),
        'config_update',
        'previous',
        'updated'
    )
    
    # Update config (in production, validate first)
    for key, value in request.json.items():
        config.set(key, value)
    
    config.save_config()
    
    return jsonify({'success': True, 'message': 'Configuration updated'})


@app.route('/api/scan', methods=['POST'])
@require_api_key
def start_scan():
    """Start network scan."""
    global last_scan_time
    
    data = request.json or {}
    detailed = data.get('detailed', True)
    capture_traffic = data.get('capture_traffic', False)
    
    logger.info(f"API scan requested from {request.remote_addr}")
    audit.log_scan_start(
        request.headers.get('X-User', 'api'),
        'network_scan'
    )
    
    try:
        scanner = get_scanner()
        scanner.run_scan(detailed=detailed, capture_traffic=capture_traffic)
        last_scan_time = datetime.now().isoformat()
        
        audit.log_scan_complete(
            request.headers.get('X-User', 'api'),
            len(scanner.report.get('connected_devices', [])),
            0  # Duration would be calculated in real implementation
        )
        
        return jsonify({
            'success': True,
            'scan_time': scanner.report.get('scan_time'),
            'devices_found': len(scanner.report.get('connected_devices', [])),
            'vulnerabilities': len(scanner.report.get('vulnerability_alerts', [])),
            'risk_level': scanner.report.get('security_analysis', {}).get('risk_summary', {}).get('level', 'UNKNOWN'),
            'report': scanner.report
        })
        
    except Exception as e:
        logger.error(f"Scan failed: {e}")
        audit.log('scan_failed', request.headers.get('X-User', 'api'), str(e), 'failure')
        return jsonify({'success': False, 'error': str(e)}), 500


@app.route('/api/devices', methods=['GET'])
@require_api_key
def get_devices():
    """Get list of discovered devices."""
    scanner = get_scanner()
    
    # Get devices from database or last scan
    devices = scanner.report.get('connected_devices', [])
    
    return jsonify({
        'count': len(devices),
        'devices': devices,
        'last_scan': last_scan_time
    })


@app.route('/api/devices/<ip>', methods=['GET'])
@require_api_key
def get_device_details(ip):
    """Get details for specific device by IP."""
    scanner = get_scanner()
    
    device = next(
        (d for d in scanner.report.get('connected_devices', []) if d['ip'] == ip),
        None
    )
    
    if device is None:
        abort(404, description=f"Device with IP {ip} not found")
    
    return jsonify(device)


@app.route('/api/vulnerabilities', methods=['GET'])
@require_api_key
def get_vulnerabilities():
    """Get list of detected vulnerabilities."""
    scanner = get_scanner()
    
    vulnerabilities = scanner.report.get('vulnerability_alerts', [])
    
    # Filter by severity if specified
    severity = request.args.get('severity')
    if severity:
        vulnerabilities = [v for v in vulnerabilities if v.get('severity') == severity]
    
    return jsonify({
        'count': len(vulnerabilities),
        'vulnerabilities': vulnerabilities
    })


@app.route('/api/rogue-aps', methods=['GET'])
@require_api_key
def get_rogue_aps():
    """Get list of detected rogue access points."""
    scanner = get_scanner()
    
    rogue_aps = scanner.report.get('rogue_aps', [])
    
    return jsonify({
        'count': len(rogue_aps),
        'rogue_aps': rogue_aps
    })


@app.route('/api/wifi', methods=['GET'])
@require_api_key
def get_wifi_info():
    """Get WiFi network information."""
    scanner = get_scanner()
    
    return jsonify({
        'current_network': scanner.report.get('wifi_info', {}),
        'neighboring_aps': scanner.report.get('neighbor_aps', [])
    })


@app.route('/api/traffic', methods=['GET'])
@require_api_key
def get_traffic_stats():
    """Get traffic statistics."""
    scanner = get_scanner()
    
    return jsonify({
        'traffic_stats': scanner.report.get('traffic_stats', {}),
        'protocol_distribution': scanner.report.get('protocol_distribution', {}),
        'bandwidth_usage': scanner.report.get('bandwidth_usage', {})
    })


@app.route('/api/reports', methods=['GET'])
@require_api_key
def list_reports():
    """List generated reports."""
    import glob
    
    reports_dir = config.get('reporting.report_directory', './reports')
    
    # Find all report files
    json_reports = glob.glob('network_scan_*.json')
    html_reports = glob.glob('network_scan_*.html')
    pdf_reports = glob.glob('network_scan_*.pdf')
    
    return jsonify({
        'json_reports': json_reports,
        'html_reports': html_reports,
        'pdf_reports': pdf_reports,
        'report_directory': reports_dir
    })


@app.route('/api/reports/generate', methods=['POST'])
@require_api_key
def generate_reports():
    """Generate new reports."""
    data = request.json or {}
    formats = data.get('formats', ['json', 'html'])
    
    scanner = get_scanner()
    
    generated = {}
    
    if 'json' in formats:
        json_file = scanner.generate_json_report()
        generated['json'] = json_file
    
    if 'html' in formats:
        html_file = scanner.generate_html_report()
        generated['html'] = html_file
    
    if 'pdf' in formats:
        pdf_file = scanner.generate_pdf_report()
        generated['pdf'] = pdf_file
    
    audit.log(
        'reports_generated',
        request.headers.get('X-User', 'api'),
        f"Formats: {', '.join(formats)}"
    )
    
    return jsonify({
        'success': True,
        'generated_files': generated
    })


@app.route('/api/audit-logs', methods=['GET'])
@require_api_key
def get_audit_logs():
    """Get audit logs."""
    count = request.args.get('count', 100, type=int)
    logs = audit.get_recent_logs(count)
    
    return jsonify({
        'count': len(logs),
        'logs': logs
    })


@app.route('/api/status', methods=['GET'])
@require_api_key
def get_system_status():
    """Get system status and statistics."""
    import psutil
    
    # System metrics
    cpu_percent = psutil.cpu_percent(interval=1)
    memory = psutil.virtual_memory()
    disk = psutil.disk_usage('/')
    
    # NetSpec metrics
    scanner = get_scanner()
    
    return jsonify({
        'system': {
            'cpu_percent': cpu_percent,
            'memory_percent': memory.percent,
            'disk_percent': disk.percent,
            'uptime': datetime.now().isoformat()
        },
        'netspec': {
            'total_devices_scanned': len(scanner.report.get('connected_devices', [])),
            'total_vulnerabilities': len(scanner.report.get('vulnerability_alerts', [])),
            'last_scan': last_scan_time,
            'database_path': config.get('database.path')
        }
    })


# Error handlers
@app.errorhandler(400)
def bad_request(error):
    return jsonify({'error': 'Bad Request', 'message': str(error.description)}), 400

@app.errorhandler(401)
def unauthorized(error):
    return jsonify({'error': 'Unauthorized', 'message': str(error.description)}), 401

@app.errorhandler(404)
def not_found(error):
    return jsonify({'error': 'Not Found', 'message': str(error.description)}), 404

@app.errorhandler(500)
def internal_error(error):
    logger.error(f"Internal server error: {error}")
    return jsonify({'error': 'Internal Server Error', 'message': 'An unexpected error occurred'}), 500


def run_api(host='0.0.0.0', port=5000, debug=False):
    """Run the Flask API server."""
    logger.info(f"Starting NetSpec API server on {host}:{port}")
    app.run(host=host, port=port, debug=debug)


if __name__ == '__main__':
    run_api()
