#!/usr/bin/env python3
"""
Threat Hunting MCP Agent with Microsoft Security Support

This agent analyzes security events in Microsoft Security format
to detect suspicious activities and potential threats.
"""

import json
import argparse
import os
import logging
import yaml
from datetime import datetime, timedelta
import re
import ipaddress
from collections import defaultdict, Counter

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger('threat_hunter')

class ThreatHuntingRule:
    """Base class for threat hunting rules"""
    
    def __init__(self, name, description, severity="medium", tags=None):
        """
        Initialize a threat hunting rule
        
        Args:
            name: Rule name
            description: Rule description
            severity: Alert severity (low, medium, high, critical)
            tags: List of tags for categorization
        """
        self.name = name
        self.description = description
        self.severity = severity
        self.tags = tags or []
        self.matches = []
    
    def evaluate(self, event):
        """
        Evaluate the rule against an event
        
        Args:
            event: Event to evaluate
            
        Returns:
            bool: True if rule matches, False otherwise
        """
        raise NotImplementedError("Subclasses must implement evaluate method")

class SuspiciousPowerShellRule(ThreatHuntingRule):
    """Detect suspicious PowerShell execution patterns"""
    
    def __init__(self):
        super().__init__(
            name="Suspicious PowerShell Execution",
            description="Detects potentially malicious PowerShell commands",
            severity="high",
            tags=["powershell", "execution", "T1059.001"]
        )
        
        # Suspicious PowerShell patterns
        self.suspicious_patterns = [
            r'(?i)invoke-expression',
            r'(?i)iex\s+',
            r'(?i)downloadstring',
            r'(?i)encodedcommand',
            r'(?i)bypass.*executionpolicy',
            r'(?i)hidden.*windowstyle',
            r'(?i)noprofile.*noninteractive',
            r'(?i)invoke-webrequest.*iex',
            r'(?i)system\.net\.webclient',
            r'(?i)start-process.*hidden'
        ]
    
    def evaluate(self, event):
        """Check if event contains suspicious PowerShell activity"""
        command_line = event.get('command_line', '') or event.get('process.command_line', '')
        process_name = event.get('process_name', '') or event.get('process.name', '')
        
        if 'powershell' in process_name.lower():
            for pattern in self.suspicious_patterns:
                if re.search(pattern, command_line):
                    self.matches.append({
                        'event': event,
                        'pattern': pattern,
                        'timestamp': event.get('timestamp', datetime.now().isoformat())
                    })
                    return True
        return False

class LateralMovementRule(ThreatHuntingRule):
    """Detect lateral movement patterns"""
    
    def __init__(self):
        super().__init__(
            name="Lateral Movement Detection",
            description="Detects potential lateral movement activities",
            severity="high",
            tags=["lateral_movement", "T1021"]
        )
        
        self.suspicious_services = [
            'psexec', 'wmiexec', 'smbexec', 'atexec',
            'winrm', 'rdp', 'ssh'
        ]
        
        self.admin_shares = [
            'admin$', 'c$', 'ipc$'
        ]
    
    def evaluate(self, event):
        """Check for lateral movement indicators"""
        event_type = event.get('event_type', '') or event.get('event.category', '')
        network_protocol = event.get('network_protocol', '') or event.get('network.protocol', '')
        destination_port = event.get('destination_port', '') or event.get('destination.port', '')
        source_ip = event.get('source_ip', '') or event.get('source.ip', '')
        destination_ip = event.get('destination_ip', '') or event.get('destination.ip', '')
        
        # Check for suspicious network connections
        if event_type in ['network', 'connection']:
            # RDP connections
            if destination_port in ['3389', 3389]:
                self.matches.append({
                    'event': event,
                    'indicator': 'RDP connection',
                    'timestamp': event.get('timestamp', datetime.now().isoformat())
                })
                return True
            
            # WinRM connections
            if destination_port in ['5985', '5986', 5985, 5986]:
                self.matches.append({
                    'event': event,
                    'indicator': 'WinRM connection',
                    'timestamp': event.get('timestamp', datetime.now().isoformat())
                })
                return True
        
        return False

class CredentialAccessRule(ThreatHuntingRule):
    """Detect credential access attempts"""
    
    def __init__(self):
        super().__init__(
            name="Credential Access Detection",
            description="Detects credential dumping and access attempts",
            severity="critical",
            tags=["credential_access", "T1003"]
        )
        
        self.credential_tools = [
            'mimikatz', 'sekurlsa', 'lsadump', 'procdump',
            'pwdump', 'fgdump', 'gsecdump', 'wce'
        ]
        
        self.suspicious_processes = [
            'lsass.exe', 'winlogon.exe', 'csrss.exe'
        ]
    
    def evaluate(self, event):
        """Check for credential access indicators"""
        process_name = event.get('process_name', '') or event.get('process.name', '')
        command_line = event.get('command_line', '') or event.get('process.command_line', '')
        parent_process = event.get('parent_process', '') or event.get('process.parent.name', '')
        
        # Check for credential dumping tools
        for tool in self.credential_tools:
            if tool.lower() in process_name.lower() or tool.lower() in command_line.lower():
                self.matches.append({
                    'event': event,
                    'tool': tool,
                    'timestamp': event.get('timestamp', datetime.now().isoformat())
                })
                return True
        
        # Check for suspicious process access
        if 'lsass' in process_name.lower() and parent_process not in ['wininit.exe', 'services.exe']:
            self.matches.append({
                'event': event,
                'indicator': 'Suspicious LSASS access',
                'timestamp': event.get('timestamp', datetime.now().isoformat())
            })
            return True
        
        return False

class DataExfiltrationRule(ThreatHuntingRule):
    """Detect data exfiltration patterns"""
    
    def __init__(self):
        super().__init__(
            name="Data Exfiltration Detection",
            description="Detects potential data exfiltration activities",
            severity="critical",
            tags=["exfiltration", "T1041"]
        )
        
        self.large_transfer_threshold = 100 * 1024 * 1024  # 100MB
        self.suspicious_protocols = ['ftp', 'sftp', 'scp', 'http', 'https']
    
    def evaluate(self, event):
        """Check for data exfiltration indicators"""
        bytes_out = event.get('bytes_out', 0) or event.get('network.bytes', 0)
        protocol = event.get('protocol', '') or event.get('network.protocol', '')
        destination_ip = event.get('destination_ip', '') or event.get('destination.ip', '')
        
        try:
            bytes_out = int(bytes_out)
            
            # Check for large data transfers
            if bytes_out > self.large_transfer_threshold:
                # Check if destination is external
                if destination_ip and self._is_external_ip(destination_ip):
                    self.matches.append({
                        'event': event,
                        'bytes_transferred': bytes_out,
                        'destination': destination_ip,
                        'timestamp': event.get('timestamp', datetime.now().isoformat())
                    })
                    return True
        except (ValueError, TypeError):
            pass
        
        return False
    
    def _is_external_ip(self, ip_str):
        """Check if IP address is external (not private)"""
        try:
            ip = ipaddress.ip_address(ip_str)
            return not ip.is_private
        except ValueError:
            return False

class MicrosoftSecurityThreatHunter:
    """Main threat hunting engine for Microsoft Security events"""
    
    def __init__(self, config_file=None):
        """
        Initialize the threat hunter
        
        Args:
            config_file: Path to configuration file
        """
        self.rules = []
        self.events_processed = 0
        self.threats_detected = 0
        self.alerts = []
        
        # Load configuration
        self.config = self._load_config(config_file)
        
        # Initialize rules
        self._initialize_rules()
        
        logger.info(f"Initialized threat hunter with {len(self.rules)} rules")
    
    def _load_config(self, config_file):
        """Load configuration from file"""
        default_config = {
            'rules': {
                'powershell': True,
                'lateral_movement': True,
                'credential_access': True,
                'data_exfiltration': True
            },
            'output': {
                'format': 'json',
                'file': 'threat_alerts.json'
            },
            'thresholds': {
                'large_transfer': 100 * 1024 * 1024
            }
        }
        
        if config_file and os.path.exists(config_file):
            try:
                with open(config_file, 'r') as f:
                    config = yaml.safe_load(f)
                    # Merge with defaults
                    for key, value in default_config.items():
                        if key not in config:
                            config[key] = value
                    return config
            except Exception as e:
                logger.warning(f"Error loading config file: {e}, using defaults")
        
        return default_config
    
    def _initialize_rules(self):
        """Initialize threat hunting rules based on configuration"""
        if self.config['rules'].get('powershell', True):
            self.rules.append(SuspiciousPowerShellRule())
        
        if self.config['rules'].get('lateral_movement', True):
            self.rules.append(LateralMovementRule())
        
        if self.config['rules'].get('credential_access', True):
            self.rules.append(CredentialAccessRule())
        
        if self.config['rules'].get('data_exfiltration', True):
            self.rules.append(DataExfiltrationRule())
    
    def hunt(self, events):
        """
        Run threat hunting on a list of events
        
        Args:
            events: List of events to analyze
            
        Returns:
            dict: Hunt results
        """
        logger.info(f"Starting threat hunt on {len(events)} events")
        
        for event in events:
            self.events_processed += 1
            
            for rule in self.rules:
                if rule.evaluate(event):
                    self.threats_detected += 1
                    alert = {
                        'rule_name': rule.name,
                        'description': rule.description,
                        'severity': rule.severity,
                        'tags': rule.tags,
                        'event': event,
                        'timestamp': datetime.now().isoformat()
                    }
                    self.alerts.append(alert)
                    logger.warning(f"Threat detected: {rule.name}")
        
        results = {
            'events_processed': self.events_processed,
            'threats_detected': self.threats_detected,
            'alerts': self.alerts,
            'rules_executed': len(self.rules),
            'hunt_timestamp': datetime.now().isoformat()
        }
        
        logger.info(f"Hunt completed: {self.threats_detected} threats detected from {self.events_processed} events")
        
        return results
    
    def hunt_file(self, file_path):
        """
        Hunt threats in a JSON file containing events
        
        Args:
            file_path: Path to JSON file with events
            
        Returns:
            dict: Hunt results
        """
        try:
            with open(file_path, 'r') as f:
                events = json.load(f)
            
            if isinstance(events, dict):
                events = [events]
            
            return self.hunt(events)
        
        except Exception as e:
            logger.error(f"Error processing file {file_path}: {e}")
            return None
    
    def save_results(self, results, output_file=None):
        """
        Save hunt results to file
        
        Args:
            results: Hunt results dictionary
            output_file: Output file path (optional)
        """
        if not output_file:
            output_file = self.config['output']['file']
        
        try:
            with open(output_file, 'w') as f:
                json.dump(results, f, indent=2)
            logger.info(f"Results saved to {output_file}")
        except Exception as e:
            logger.error(f"Error saving results: {e}")

def main():
    """Main function for command-line usage"""
    parser = argparse.ArgumentParser(description='Microsoft Security Threat Hunter')
    parser.add_argument('--config', '-c', help='Configuration file path')
    parser.add_argument('--input', '-i', required=True, help='Input JSON file with events')
    parser.add_argument('--output', '-o', help='Output file for results')
    parser.add_argument('--verbose', '-v', action='store_true', help='Verbose logging')
    
    args = parser.parse_args()
    
    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)
    
    # Initialize hunter
    hunter = MicrosoftSecurityThreatHunter(args.config)
    
    # Run hunt
    results = hunter.hunt_file(args.input)
    
    if results:
        # Save results
        hunter.save_results(results, args.output)
        
        # Print summary
        print(f"\nThreat Hunt Summary:")
        print(f"Events Processed: {results['events_processed']}")
        print(f"Threats Detected: {results['threats_detected']}")
        print(f"Rules Executed: {results['rules_executed']}")
        
        if results['alerts']:
            print(f"\nTop Alerts:")
            for alert in results['alerts'][:5]:
                print(f"- {alert['rule_name']} ({alert['severity']})")

if __name__ == '__main__':
    main()
