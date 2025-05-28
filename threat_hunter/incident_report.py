#!/usr/bin/env python3
"""
Incident Report Generator for Microsoft Security Migration Platform

This module generates comprehensive incident reports from threat hunting results
and security events detected by the MCP agent.
"""

import json
import os
import logging
from datetime import datetime, timedelta
from collections import defaultdict, Counter
import uuid

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger('incident_report')

class IncidentReport:
    """Class to represent a security incident report"""
    
    def __init__(self, incident_id=None, title="", description="", severity="medium", 
                 category="unknown", affected_hosts=None, status="open"):
        """
        Initialize an incident report
        
        Args:
            incident_id: Unique incident identifier
            title: Incident title
            description: Detailed description
            severity: Severity level (low, medium, high, critical)
            category: Incident category
            affected_hosts: List of affected hosts
            status: Current status (open, investigating, resolved, false_positive)
        """
        self.incident_id = incident_id or f"INC-{datetime.now().strftime('%Y%m%d')}-{str(uuid.uuid4())[:8]}"
        self.title = title
        self.description = description
        self.severity = severity
        self.category = category
        self.affected_hosts = affected_hosts or []
        self.status = status
        self.created_at = datetime.now().isoformat()
        self.updated_at = self.created_at
        self.events = []
        self.mitre_tactics = []
        self.mitre_techniques = []
        self.indicators = []
        self.recommendations = []
        self.timeline = []
    
    def add_event(self, event):
        """Add a security event to the incident"""
        self.events.append(event)
        self.updated_at = datetime.now().isoformat()
    
    def add_mitre_mapping(self, tactic, technique):
        """Add MITRE ATT&CK mapping"""
        if tactic not in self.mitre_tactics:
            self.mitre_tactics.append(tactic)
        if technique not in self.mitre_techniques:
            self.mitre_techniques.append(technique)
    
    def add_indicator(self, indicator_type, value, description=""):
        """Add an indicator of compromise"""
        indicator = {
            'type': indicator_type,
            'value': value,
            'description': description,
            'timestamp': datetime.now().isoformat()
        }
        self.indicators.append(indicator)
    
    def add_recommendation(self, recommendation):
        """Add a remediation recommendation"""
        self.recommendations.append(recommendation)
    
    def add_timeline_entry(self, timestamp, event_type, description):
        """Add an entry to the incident timeline"""
        entry = {
            'timestamp': timestamp,
            'event_type': event_type,
            'description': description
        }
        self.timeline.append(entry)
        # Sort timeline by timestamp
        self.timeline.sort(key=lambda x: x['timestamp'])
    
    def update_status(self, new_status, comment=""):
        """Update incident status"""
        old_status = self.status
        self.status = new_status
        self.updated_at = datetime.now().isoformat()
        
        self.add_timeline_entry(
            self.updated_at,
            "status_change",
            f"Status changed from {old_status} to {new_status}. {comment}".strip()
        )
    
    def to_dict(self):
        """Convert incident to dictionary"""
        return {
            'incident_id': self.incident_id,
            'title': self.title,
            'description': self.description,
            'severity': self.severity,
            'category': self.category,
            'affected_hosts': self.affected_hosts,
            'status': self.status,
            'created_at': self.created_at,
            'updated_at': self.updated_at,
            'events': self.events,
            'mitre_tactics': self.mitre_tactics,
            'mitre_techniques': self.mitre_techniques,
            'indicators': self.indicators,
            'recommendations': self.recommendations,
            'timeline': self.timeline
        }

class IncidentReportGenerator:
    """Generate incident reports from threat hunting results"""
    
    def __init__(self):
        """Initialize the incident report generator"""
        self.incidents = []
        self.severity_mapping = {
            'low': 1,
            'medium': 2,
            'high': 3,
            'critical': 4
        }
        
        # MITRE ATT&CK technique mappings
        self.mitre_mappings = {
            'powershell': ('Execution', 'T1059.001'),
            'lateral_movement': ('Lateral Movement', 'T1021'),
            'credential_access': ('Credential Access', 'T1003'),
            'data_exfiltration': ('Exfiltration', 'T1041'),
            'privilege_escalation': ('Privilege Escalation', 'T1068'),
            'persistence': ('Persistence', 'T1547'),
            'defense_evasion': ('Defense Evasion', 'T1055'),
            'discovery': ('Discovery', 'T1083'),
            'collection': ('Collection', 'T1005'),
            'command_control': ('Command and Control', 'T1071')
        }
        
        # Remediation recommendations by category
        self.recommendations_db = {
            'powershell': [
                "Review and restrict PowerShell execution policies",
                "Implement PowerShell logging and monitoring",
                "Consider using PowerShell Constrained Language Mode",
                "Block suspicious PowerShell commands at the endpoint"
            ],
            'lateral_movement': [
                "Implement network segmentation",
                "Review and restrict administrative privileges",
                "Enable RDP/WinRM logging and monitoring",
                "Implement just-in-time (JIT) access controls"
            ],
            'credential_access': [
                "Implement credential guard and LSASS protection",
                "Review privileged account usage",
                "Enable advanced authentication methods (MFA)",
                "Monitor for suspicious process access to LSASS"
            ],
            'data_exfiltration': [
                "Implement data loss prevention (DLP) controls",
                "Monitor and restrict large data transfers",
                "Review network access controls",
                "Implement file integrity monitoring"
            ]
        }
    
    def generate_from_hunt_results(self, hunt_results):
        """
        Generate incident reports from threat hunting results
        
        Args:
            hunt_results: Results from threat hunting analysis
            
        Returns:
            list: List of generated incident reports
        """
        if not hunt_results or 'alerts' not in hunt_results:
            logger.warning("No alerts found in hunt results")
            return []
        
        # Group alerts by similarity
        grouped_alerts = self._group_related_alerts(hunt_results['alerts'])
        
        generated_incidents = []
        
        for group in grouped_alerts:
            incident = self._create_incident_from_alerts(group)
            generated_incidents.append(incident)
            self.incidents.append(incident)
        
        logger.info(f"Generated {len(generated_incidents)} incident reports")
        return generated_incidents
    
    def _group_related_alerts(self, alerts):
        """Group related alerts into potential incidents"""
        # Group by rule name and affected host
        groups = defaultdict(list)
        
        for alert in alerts:
            # Extract host information
            event = alert.get('event', {})
            host = (event.get('host', '') or 
                   event.get('hostname', '') or 
                   event.get('computer_name', '') or 
                   'unknown')
            
            # Create grouping key
            group_key = f"{alert['rule_name']}_{host}"
            groups[group_key].append(alert)
        
        # Convert to list of groups
        return list(groups.values())
    
    def _create_incident_from_alerts(self, alerts):
        """Create an incident report from a group of related alerts"""
        if not alerts:
            return None
        
        # Use the first alert as the primary alert
        primary_alert = alerts[0]
        
        # Determine severity (highest among all alerts)
        max_severity = max(alerts, key=lambda x: self.severity_mapping.get(x['severity'], 0))['severity']
        
        # Extract affected hosts
        affected_hosts = set()
        for alert in alerts:
            event = alert.get('event', {})
            host = (event.get('host', '') or 
                   event.get('hostname', '') or 
                   event.get('computer_name', ''))
            if host:
                affected_hosts.add(host)
        
        # Determine category from tags
        category = self._determine_category(primary_alert.get('tags', []))
        
        # Create incident
        incident = IncidentReport(
            title=primary_alert['rule_name'],
            description=primary_alert['description'],
            severity=max_severity,
            category=category,
            affected_hosts=list(affected_hosts)
        )
        
        # Add all events
        for alert in alerts:
            incident.add_event(alert)
        
        # Add MITRE mappings
        for tag in primary_alert.get('tags', []):
            if tag in self.mitre_mappings:
                tactic, technique = self.mitre_mappings[tag]
                incident.add_mitre_mapping(tactic, technique)
        
        # Add indicators
        self._extract_indicators(incident, alerts)
        
        # Add recommendations
        if category in self.recommendations_db:
            for rec in self.recommendations_db[category]:
                incident.add_recommendation(rec)
        
        # Create timeline
        for alert in alerts:
            incident.add_timeline_entry(
                alert['timestamp'],
                'threat_detected',
                f"Threat detected: {alert['rule_name']}"
            )
        
        return incident
    
    def _determine_category(self, tags):
        """Determine incident category from alert tags"""
        category_keywords = {
            'malware': ['malware', 'virus', 'trojan'],
            'phishing': ['phishing', 'email'],
            'lateral_movement': ['lateral_movement', 'lateral'],
            'data_exfiltration': ['exfiltration', 'data_theft'],
            'privilege_escalation': ['privilege_escalation', 'escalation'],
            'credential_access': ['credential_access', 'credential'],
            'persistence': ['persistence', 'backdoor'],
            'defense_evasion': ['defense_evasion', 'evasion'],
            'execution': ['execution', 'powershell', 'script']
        }
        
        for category, keywords in category_keywords.items():
            for tag in tags:
                if any(keyword in tag.lower() for keyword in keywords):
                    return category
        
        return 'unknown'
    
    def _extract_indicators(self, incident, alerts):
        """Extract indicators of compromise from alerts"""
        for alert in alerts:
            event = alert.get('event', {})
            
            # Extract IP addresses
            for ip_field in ['source_ip', 'destination_ip', 'source.ip', 'destination.ip']:
                ip = event.get(ip_field)
                if ip:
                    incident.add_indicator('ip', ip, f"IP address from {ip_field}")
            
            # Extract domains
            for domain_field in ['domain', 'dns_query', 'url']:
                domain = event.get(domain_field)
                if domain:
                    incident.add_indicator('domain', domain, f"Domain from {domain_field}")
            
            # Extract file hashes
            for hash_field in ['md5', 'sha1', 'sha256', 'file_hash']:
                hash_value = event.get(hash_field)
                if hash_value:
                    incident.add_indicator('hash', hash_value, f"File hash from {hash_field}")
            
            # Extract process names
            process_name = event.get('process_name') or event.get('process.name')
            if process_name:
                incident.add_indicator('process', process_name, "Suspicious process")
            
            # Extract command lines
            command_line = event.get('command_line') or event.get('process.command_line')
            if command_line:
                incident.add_indicator('command', command_line, "Suspicious command execution")
    
    def get_incident_by_id(self, incident_id):
        """Get incident by ID"""
        for incident in self.incidents:
            if incident.incident_id == incident_id:
                return incident
        return None
    
    def get_incidents_by_severity(self, severity):
        """Get incidents by severity level"""
        return [inc for inc in self.incidents if inc.severity == severity]
    
    def get_incidents_by_status(self, status):
        """Get incidents by status"""
        return [inc for inc in self.incidents if inc.status == status]
    
    def get_incidents_summary(self):
        """Get summary statistics of incidents"""
        total_incidents = len(self.incidents)
        
        severity_counts = Counter(inc.severity for inc in self.incidents)
        status_counts = Counter(inc.status for inc in self.incidents)
        category_counts = Counter(inc.category for inc in self.incidents)
        
        return {
            'total_incidents': total_incidents,
            'severity_breakdown': dict(severity_counts),
            'status_breakdown': dict(status_counts),
            'category_breakdown': dict(category_counts),
            'generated_at': datetime.now().isoformat()
        }
    
    def export_incidents(self, output_file, format='json'):
        """
        Export incidents to file
        
        Args:
            output_file: Output file path
            format: Export format (json, csv)
        """
        try:
            if format.lower() == 'json':
                incidents_data = [inc.to_dict() for inc in self.incidents]
                with open(output_file, 'w') as f:
                    json.dump(incidents_data, f, indent=2)
            
            elif format.lower() == 'csv':
                import csv
                with open(output_file, 'w', newline='') as f:
                    writer = csv.writer(f)
                    # Write header
                    writer.writerow([
                        'Incident ID', 'Title', 'Severity', 'Category', 
                        'Status', 'Affected Hosts', 'Created At', 'Updated At'
                    ])
                    # Write incidents
                    for inc in self.incidents:
                        writer.writerow([
                            inc.incident_id, inc.title, inc.severity, inc.category,
                            inc.status, ';'.join(inc.affected_hosts), 
                            inc.created_at, inc.updated_at
                        ])
            
            logger.info(f"Exported {len(self.incidents)} incidents to {output_file}")
            
        except Exception as e:
            logger.error(f"Error exporting incidents: {e}")

def main():
    """Main function for testing"""
    # Sample hunt results for testing
    sample_hunt_results = {
        'events_processed': 1000,
        'threats_detected': 5,
        'alerts': [
            {
                'rule_name': 'Suspicious PowerShell Execution',
                'description': 'Detected potentially malicious PowerShell commands',
                'severity': 'high',
                'tags': ['powershell', 'execution', 'T1059.001'],
                'event': {
                    'host': 'WORKSTATION-001',
                    'process_name': 'powershell.exe',
                    'command_line': 'powershell.exe -EncodedCommand ...',
                    'timestamp': '2024-01-15T14:30:22Z'
                },
                'timestamp': '2024-01-15T14:30:22Z'
            },
            {
                'rule_name': 'Lateral Movement Detection',
                'description': 'Detected potential lateral movement activities',
                'severity': 'high',
                'tags': ['lateral_movement', 'T1021'],
                'event': {
                    'host': 'SERVER-DB-01',
                    'source_ip': '192.168.1.100',
                    'destination_ip': '192.168.1.200',
                    'destination_port': 3389,
                    'timestamp': '2024-01-15T13:45:15Z'
                },
                'timestamp': '2024-01-15T13:45:15Z'
            }
        ]
    }
    
    # Generate incident reports
    generator = IncidentReportGenerator()
    incidents = generator.generate_from_hunt_results(sample_hunt_results)
    
    # Print summary
    summary = generator.get_incidents_summary()
    print(f"Generated {summary['total_incidents']} incidents")
    print(f"Severity breakdown: {summary['severity_breakdown']}")
    
    # Export to file
    generator.export_incidents('sample_incidents.json')

if __name__ == '__main__':
    main()
