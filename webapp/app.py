"""
Splunk to Microsoft Security Migration Platform

This application provides a comprehensive platform for migrating from Splunk to Microsoft Security (Sentinel, Defender),
featuring AI-powered discovery tools, compliance mapping, and automated migration utilities.
"""

import os
import logging
from datetime import datetime
from flask import Flask, render_template, request, jsonify, redirect, url_for, flash
from werkzeug.utils import secure_filename
import json

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Initialize Flask app
app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY', 'dev-key-change-in-production')

# Configuration
UPLOAD_FOLDER = 'uploads'
ALLOWED_EXTENSIONS = {'txt', 'pdf', 'png', 'jpg', 'jpeg', 'gif', 'csv', 'json', 'xml', 'conf'}
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024  # 16MB max file size

# Ensure upload directory exists
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

def allowed_file(filename):
    """Check if uploaded file has allowed extension"""
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

@app.route('/')
def index():
    """Main dashboard page"""
    return render_template('index.html', 
                         current_time=datetime.now().strftime('%Y-%m-%d %H:%M:%S'))

@app.route('/discovery')
def discovery():
    """Discovery and assessment tools page"""
    return render_template('discovery.html')

@app.route('/migration')
def migration():
    """Migration utilities page"""
    return render_template('migration.html')

@app.route('/microsoft-security')
def microsoft_security():
    """Microsoft Security configuration page"""
    return render_template('microsoft_security.html')

@app.route('/compliance')
def compliance():
    """Compliance mapping page"""
    return render_template('compliance.html')

@app.route('/threat_hunting')
def threat_hunting():
    """Threat hunting page"""
    return render_template('threat_hunting.html')

@app.route('/incident_reports')
def incident_reports():
    """Incident reports page"""
    return render_template('incident_reports.html')

@app.route('/conversion')
def conversion():
    """Data conversion utility page"""
    return render_template('conversion.html')

@app.route('/migration-mapping')
def migration_mapping():
    """Migration mapping page"""
    return render_template('migration_mapping.html')

@app.route('/api/discovery/analyze', methods=['POST'])
def analyze_splunk_environment():
    """API endpoint to analyze Splunk environment"""
    try:
        data = request.get_json()
        splunk_url = data.get('splunk_url')
        username = data.get('username')
        
        # Mock analysis results for now
        analysis_results = {
            'status': 'success',
            'environment_info': {
                'splunk_version': '9.1.2',
                'indexers': 5,
                'search_heads': 2,
                'data_connectors': 150,
                'daily_volume_gb': 2500,
                'apps_installed': 45,
                'custom_searches': 234,
                'dashboards': 67,
                'alerts': 89,
                'users': 125
            },
            'security_frameworks': {
                'mitre_attack_coverage': 78,
                'nist_csf_alignment': 85,
                'iso27001_compliance': 72
            },
            'migration_complexity': 'Medium',
            'estimated_timeline': '12-16 weeks',
            'recommendations': [
                'Prioritize high-value detection rules for migration',
                'Plan phased approach for data migration',
                'Set up Microsoft Security data connectors in parallel',
                'Train SOC team on Microsoft Security interface'
            ]
        }
        
        return jsonify(analysis_results)
    
    except Exception as e:
        logger.error(f"Error analyzing Splunk environment: {str(e)}")
        return jsonify({'status': 'error', 'message': str(e)}), 500

@app.route('/api/migration/convert-rules', methods=['POST'])
def convert_detection_rules():
    """API endpoint to convert Splunk detection rules to Microsoft Security format"""
    try:
        data = request.get_json()
        splunk_rules = data.get('rules', [])
        
        converted_rules = []
        for rule in splunk_rules:
            # Mock conversion logic
            converted_rule = {
                'original_name': rule.get('name', 'Unknown'),
                'converted_name': f"MicrosoftSecurity_{rule.get('name', 'Unknown')}",
                'original_search': rule.get('search', ''),
                'converted_kql': f'''// Microsoft Sentinel Analytics Rule: {rule.get("name", "Unknown").replace(" ", "_")}
// Description: {rule.get("description", "")}
// Converted from Splunk search

let timeframe = 1h;
SecurityEvent
| where TimeGenerated >= ago(timeframe)
| where EventID == 4625  // Failed logon attempts
| summarize FailedAttempts = count() by Account, Computer
| where FailedAttempts > 5
| project Account, Computer, FailedAttempts, TimeGenerated = now()
''',
                'confidence': 85,
                'status': 'converted'
            }
            converted_rules.append(converted_rule)
        
        return jsonify({
            'status': 'success',
            'converted_rules': converted_rules,
            'total_converted': len(converted_rules)
        })
    
    except Exception as e:
        logger.error(f"Error converting detection rules: {str(e)}")
        return jsonify({'status': 'error', 'message': str(e)}), 500

@app.route('/api/microsoft-security/setup-data-connector', methods=['POST'])
def setup_microsoft_security_data_connector():
    """API endpoint to set up Microsoft Security data connector configuration"""
    try:
        data = request.get_json()
        
        data_connector_config = {
            'status': 'success',
            'connector_id': f"connector_{datetime.now().strftime('%Y%m%d_%H%M%S')}",
            'configuration': {
                'endpoint': 'sentinel-ingestion.azure.com:443',
                'protocol': 'https',
                'format': 'json',
                'tls_enabled': True,
                'batch_size': 1000,
                'retry_attempts': 3
            },
            'deployment_command': 'docker run -d --name microsoft-sentinel-connector mcr.microsoft.com/azure-sentinel/data-connector:latest',
            'status_check': 'curl -f http://localhost:8080/health'
        }
        
        return jsonify(data_connector_config)
    
    except Exception as e:
        logger.error(f"Error setting up Microsoft Security data connector: {str(e)}")
        return jsonify({'status': 'error', 'message': str(e)}), 500

@app.route('/api/compliance/map-requirements', methods=['POST'])
def map_compliance_requirements():
    """API endpoint to map compliance requirements"""
    try:
        data = request.get_json()
        framework = data.get('framework', 'NIST')
        
        compliance_mapping = {
            'status': 'success',
            'framework': framework,
            'mappings': {
                'NIST_CSF': {
                    'identify': {
                        'current_coverage': 85,
                        'microsoft_security_coverage': 95,
                        'gap_analysis': ['Asset inventory automation', 'Risk assessment workflows']
                    },
                    'protect': {
                        'current_coverage': 78,
                        'microsoft_security_coverage': 92,
                        'gap_analysis': ['Identity management integration', 'Data protection policies']
                    },
                    'detect': {
                        'current_coverage': 90,
                        'microsoft_security_coverage': 98,
                        'gap_analysis': ['Advanced threat detection', 'Behavioral analytics']
                    },
                    'respond': {
                        'current_coverage': 75,
                        'microsoft_security_coverage': 94,
                        'gap_analysis': ['Automated response workflows', 'Incident coordination']
                    },
                    'recover': {
                        'current_coverage': 70,
                        'microsoft_security_coverage': 88,
                        'gap_analysis': ['Recovery planning automation', 'Lessons learned integration']
                    }
                }
            },
            'overall_improvement': 18,
            'priority_areas': ['Response automation', 'Recovery planning', 'Asset inventory']
        }
        
        return jsonify(compliance_mapping)
    
    except Exception as e:
        logger.error(f"Error mapping compliance requirements: {str(e)}")
        return jsonify({'status': 'error', 'message': str(e)}), 500

@app.route('/upload', methods=['POST'])
def upload_file():
    """Handle file uploads for analysis"""
    try:
        if 'file' not in request.files:
            flash('No file selected')
            return redirect(request.url)
        
        file = request.files['file']
        if file.filename == '':
            flash('No file selected')
            return redirect(request.url)
        
        if file and allowed_file(file.filename):
            filename = secure_filename(file.filename)
            file_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
            file.save(file_path)
            
            flash(f'File {filename} uploaded successfully')
            return jsonify({
                'status': 'success',
                'filename': filename,
                'message': 'File uploaded and ready for analysis'
            })
        else:
            flash('Invalid file type')
            return jsonify({'status': 'error', 'message': 'Invalid file type'}), 400
    
    except Exception as e:
        logger.error(f"Error uploading file: {str(e)}")
        return jsonify({'status': 'error', 'message': str(e)}), 500

@app.route('/api/threat_hunting/start', methods=['POST'])
def start_threat_hunt():
    """API endpoint to start a threat hunting session"""
    try:
        data = request.get_json()
        hunt_type = data.get('hunt_type', 'quick_scan')
        time_range = data.get('time_range', '1h')
        target_hosts = data.get('target_hosts', [])
        mitre_tactics = data.get('mitre_tactics', [])
        
        # Mock hunt session
        hunt_session = {
            "hunt_id": f"HUNT-{datetime.now().strftime('%Y%m%d%H%M%S')}",
            "status": "running",
            "hunt_type": hunt_type,
            "time_range": time_range,
            "target_hosts": target_hosts,
            "mitre_tactics": mitre_tactics,
            "started_at": datetime.now().isoformat(),
            "progress": 0,
            "events_processed": 0,
            "threats_detected": 0
        }
        
        return jsonify(hunt_session)
    
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/threat_hunting/status/<hunt_id>')
def get_hunt_status(hunt_id):
    """API endpoint to get threat hunting status"""
    try:
        # Mock hunt status
        hunt_status = {
            "hunt_id": hunt_id,
            "status": "running",
            "progress": 75,
            "events_processed": 7500,
            "threats_detected": 3,
            "started_at": "2024-01-15T14:30:00Z",
            "estimated_completion": "2024-01-15T14:35:00Z",
            "current_activity": "Analyzing network traffic patterns"
        }
        
        return jsonify(hunt_status)
    
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/threat_hunting/stop/<hunt_id>', methods=['POST'])
def stop_threat_hunt(hunt_id):
    """API endpoint to stop a threat hunting session"""
    try:
        # Mock stop response
        response = {
            "hunt_id": hunt_id,
            "status": "stopped",
            "stopped_at": datetime.now().isoformat(),
            "final_stats": {
                "events_processed": 5432,
                "threats_detected": 2,
                "duration": "4m 32s"
            }
        }
        
        return jsonify(response)
    
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/threat_hunting/logs/<hunt_id>')
def get_hunt_logs(hunt_id):
    """API endpoint to get threat hunting logs"""
    try:
        # Mock hunt logs
        logs = [
            {
                "timestamp": "2024-01-15T14:30:15Z",
                "level": "INFO",
                "message": "Starting threat hunt session"
            },
            {
                "timestamp": "2024-01-15T14:30:22Z",
                "level": "INFO",
                "message": "Initializing PowerShell detection rules"
            },
            {
                "timestamp": "2024-01-15T14:30:45Z",
                "level": "WARNING",
                "message": "Suspicious PowerShell execution detected on WORKSTATION-001"
            },
            {
                "timestamp": "2024-01-15T14:31:12Z",
                "level": "INFO",
                "message": "Analyzing lateral movement patterns"
            },
            {
                "timestamp": "2024-01-15T14:31:33Z",
                "level": "CRITICAL",
                "message": "Credential access attempt detected on SERVER-DB-01"
            }
        ]
        
        return jsonify({"logs": logs})
    
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/incidents')
def get_incidents():
    """API endpoint to get incident reports"""
    try:
        # Mock incident data
        incidents = [
            {
                "incident_id": "INC-20240115-A001",
                "title": "Suspicious PowerShell Execution",
                "severity": "high",
                "category": "execution",
                "status": "investigating",
                "affected_hosts": ["WORKSTATION-001", "WORKSTATION-002"],
                "created_at": "2024-01-15T14:30:22Z",
                "updated_at": "2024-01-15T14:45:10Z",
                "assignee": "Security Analyst"
            },
            {
                "incident_id": "INC-20240115-A002",
                "title": "Lateral Movement Detection",
                "severity": "critical",
                "category": "lateral_movement",
                "status": "open",
                "affected_hosts": ["SERVER-DB-01", "SERVER-WEB-01"],
                "created_at": "2024-01-15T13:45:15Z",
                "updated_at": "2024-01-15T13:45:15Z",
                "assignee": "Senior Analyst"
            },
            {
                "incident_id": "INC-20240115-A003",
                "title": "Data Exfiltration Attempt",
                "severity": "critical",
                "category": "data_exfiltration",
                "status": "resolved",
                "affected_hosts": ["FILE-SERVER-01"],
                "created_at": "2024-01-15T12:20:30Z",
                "updated_at": "2024-01-15T14:15:45Z",
                "assignee": "Lead Investigator"
            },
            {
                "incident_id": "INC-20240115-A004",
                "title": "Credential Access Detection",
                "severity": "high",
                "category": "credential_access",
                "status": "false_positive",
                "affected_hosts": ["WORKSTATION-005"],
                "created_at": "2024-01-15T11:30:12Z",
                "updated_at": "2024-01-15T12:00:30Z",
                "assignee": "Junior Analyst"
            }
        ]
        
        return jsonify({"incidents": incidents})
    
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/incidents/<incident_id>')
def get_incident_details(incident_id):
    """API endpoint to get detailed incident information"""
    try:
        # Mock detailed incident data
        incident_details = {
            "incident_id": incident_id,
            "title": "Suspicious PowerShell Execution",
            "description": "Detected potentially malicious PowerShell commands with encoded payloads",
            "severity": "high",
            "category": "execution",
            "status": "investigating",
            "affected_hosts": ["WORKSTATION-001", "WORKSTATION-002"],
            "created_at": "2024-01-15T14:30:22Z",
            "updated_at": "2024-01-15T14:45:10Z",
            "assignee": "Security Analyst",
            "mitre_tactics": ["Execution", "Defense Evasion"],
            "mitre_techniques": ["T1059.001", "T1027"],
            "indicators": [
                {
                    "type": "process",
                    "value": "powershell.exe",
                    "description": "Suspicious process execution"
                },
                {
                    "type": "command",
                    "value": "powershell.exe -EncodedCommand ...",
                    "description": "Encoded PowerShell command"
                }
            ],
            "timeline": [
                {
                    "timestamp": "2024-01-15T14:30:22Z",
                    "event_type": "detection",
                    "description": "Initial threat detection"
                },
                {
                    "timestamp": "2024-01-15T14:32:15Z",
                    "event_type": "analysis",
                    "description": "Analyst assigned to investigate"
                },
                {
                    "timestamp": "2024-01-15T14:45:10Z",
                    "event_type": "update",
                    "description": "Additional affected hosts identified"
                }
            ],
            "recommendations": [
                "Isolate affected workstations",
                "Review PowerShell execution policies",
                "Scan for additional indicators",
                "Update endpoint protection rules"
            ]
        }
        
        return jsonify(incident_details)
    
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/incidents/<incident_id>/update', methods=['POST'])
def update_incident(incident_id):
    """API endpoint to update incident status"""
    try:
        data = request.get_json()
        new_status = data.get('status')
        comment = data.get('comment', '')
        
        # Mock update response
        response = {
            "incident_id": incident_id,
            "status": new_status,
            "updated_at": datetime.now().isoformat(),
            "comment": comment,
            "success": True
        }
        
        return jsonify(response)
    
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/dashboard/metrics')
def get_dashboard_metrics():
    """API endpoint to get dashboard metrics"""
    try:
        # Mock dashboard metrics
        metrics = {
            "threat_hunting": {
                "active_hunts": 2,
                "completed_hunts_today": 8,
                "threats_detected_today": 12,
                "events_processed_today": 45678
            },
            "incidents": {
                "total_incidents": 156,
                "open_incidents": 23,
                "critical_incidents": 4,
                "high_incidents": 12,
                "medium_incidents": 7,
                "resolved_today": 5
            },
            "system_health": {
                "agent_status": "active",
                "last_update": "2024-01-15T14:50:00Z",
                "cpu_usage": 45,
                "memory_usage": 67,
                "disk_usage": 23
            }
        }
        
        return jsonify(metrics)
    
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.errorhandler(404)
def not_found_error(error):
    """Handle 404 errors"""
    return render_template('404.html'), 404

@app.errorhandler(500)
def internal_error(error):
    """Handle 500 errors"""
    return render_template('500.html'), 500

if __name__ == '__main__':
    # Get port from environment variable for Heroku deployment
    port = int(os.environ.get('PORT', 8026))
    debug_mode = os.environ.get('FLASK_ENV') == 'development'
    
    logger.info(f"Starting Splunk to Microsoft Security Migration Platform on port {port}")
    app.run(debug=debug_mode, host='0.0.0.0', port=port)
