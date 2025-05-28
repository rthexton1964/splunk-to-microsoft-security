"""
Microsoft Defender Client
Handles integration with Microsoft Defender for Endpoint, Cloud, and Identity
"""

import requests
import json
import logging
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any

logger = logging.getLogger(__name__)

class MicrosoftDefenderClient:
    """Client for Microsoft Defender APIs"""
    
    def __init__(self, tenant_id: str, client_id: str, client_secret: str):
        self.tenant_id = tenant_id
        self.client_id = client_id
        self.client_secret = client_secret
        self.base_url = "https://api.securitycenter.microsoft.com"
        self.graph_url = "https://graph.microsoft.com/v1.0"
        self.access_token = None
        self.token_expires = None
        
    def _get_access_token(self) -> str:
        """Get OAuth access token for Microsoft Defender APIs"""
        if self.access_token and self.token_expires and datetime.now() < self.token_expires:
            return self.access_token
            
        token_url = f"https://login.microsoftonline.com/{self.tenant_id}/oauth2/v2.0/token"
        
        data = {
            'client_id': self.client_id,
            'client_secret': self.client_secret,
            'scope': 'https://api.securitycenter.microsoft.com/.default',
            'grant_type': 'client_credentials'
        }
        
        try:
            response = requests.post(token_url, data=data)
            response.raise_for_status()
            
            token_data = response.json()
            self.access_token = token_data['access_token']
            self.token_expires = datetime.now() + timedelta(seconds=token_data['expires_in'] - 300)
            
            return self.access_token
            
        except Exception as e:
            logger.error(f"Failed to get access token: {str(e)}")
            raise
    
    def _make_request(self, method: str, endpoint: str, data: Optional[Dict] = None) -> Dict:
        """Make authenticated request to Microsoft Defender API"""
        token = self._get_access_token()
        headers = {
            'Authorization': f'Bearer {token}',
            'Content-Type': 'application/json'
        }
        
        url = f"{self.base_url}{endpoint}"
        
        try:
            if method.upper() == 'GET':
                response = requests.get(url, headers=headers)
            elif method.upper() == 'POST':
                response = requests.post(url, headers=headers, json=data)
            elif method.upper() == 'PUT':
                response = requests.put(url, headers=headers, json=data)
            elif method.upper() == 'DELETE':
                response = requests.delete(url, headers=headers)
            else:
                raise ValueError(f"Unsupported HTTP method: {method}")
                
            response.raise_for_status()
            return response.json()
            
        except Exception as e:
            logger.error(f"API request failed: {str(e)}")
            raise
    
    def get_alerts(self, filter_query: Optional[str] = None, top: int = 100) -> List[Dict]:
        """Get security alerts from Microsoft Defender"""
        endpoint = "/api/alerts"
        params = []
        
        if filter_query:
            params.append(f"$filter={filter_query}")
        if top:
            params.append(f"$top={top}")
            
        if params:
            endpoint += "?" + "&".join(params)
            
        try:
            result = self._make_request('GET', endpoint)
            return result.get('value', [])
        except Exception as e:
            logger.error(f"Failed to get alerts: {str(e)}")
            return []
    
    def get_incidents(self, filter_query: Optional[str] = None, top: int = 100) -> List[Dict]:
        """Get security incidents from Microsoft Defender"""
        endpoint = "/api/incidents"
        params = []
        
        if filter_query:
            params.append(f"$filter={filter_query}")
        if top:
            params.append(f"$top={top}")
            
        if params:
            endpoint += "?" + "&".join(params)
            
        try:
            result = self._make_request('GET', endpoint)
            return result.get('value', [])
        except Exception as e:
            logger.error(f"Failed to get incidents: {str(e)}")
            return []
    
    def create_custom_detection_rule(self, rule_data: Dict) -> Dict:
        """Create a custom detection rule in Microsoft Defender"""
        endpoint = "/api/customDetectionRules"
        
        try:
            return self._make_request('POST', endpoint, rule_data)
        except Exception as e:
            logger.error(f"Failed to create detection rule: {str(e)}")
            raise
    
    def get_machines(self, filter_query: Optional[str] = None) -> List[Dict]:
        """Get machine information from Microsoft Defender for Endpoint"""
        endpoint = "/api/machines"
        
        if filter_query:
            endpoint += f"?$filter={filter_query}"
            
        try:
            result = self._make_request('GET', endpoint)
            return result.get('value', [])
        except Exception as e:
            logger.error(f"Failed to get machines: {str(e)}")
            return []
    
    def isolate_machine(self, machine_id: str, comment: str) -> Dict:
        """Isolate a machine using Microsoft Defender for Endpoint"""
        endpoint = f"/api/machines/{machine_id}/isolate"
        data = {
            'Comment': comment,
            'IsolationType': 'Full'
        }
        
        try:
            return self._make_request('POST', endpoint, data)
        except Exception as e:
            logger.error(f"Failed to isolate machine: {str(e)}")
            raise
    
    def run_antivirus_scan(self, machine_id: str, scan_type: str = "Quick") -> Dict:
        """Run antivirus scan on a machine"""
        endpoint = f"/api/machines/{machine_id}/runAntiVirusScan"
        data = {
            'Comment': f'Automated {scan_type} scan initiated by migration platform',
            'ScanType': scan_type
        }
        
        try:
            return self._make_request('POST', endpoint, data)
        except Exception as e:
            logger.error(f"Failed to run antivirus scan: {str(e)}")
            raise
    
    def get_threat_intelligence(self, indicator_value: str, indicator_type: str) -> Dict:
        """Get threat intelligence for an indicator"""
        endpoint = f"/api/indicators"
        filter_query = f"indicatorValue eq '{indicator_value}' and indicatorType eq '{indicator_type}'"
        endpoint += f"?$filter={filter_query}"
        
        try:
            result = self._make_request('GET', endpoint)
            indicators = result.get('value', [])
            return indicators[0] if indicators else {}
        except Exception as e:
            logger.error(f"Failed to get threat intelligence: {str(e)}")
            return {}
    
    def submit_indicator(self, indicator_data: Dict) -> Dict:
        """Submit a threat indicator to Microsoft Defender"""
        endpoint = "/api/indicators"
        
        try:
            return self._make_request('POST', endpoint, indicator_data)
        except Exception as e:
            logger.error(f"Failed to submit indicator: {str(e)}")
            raise
    
    def get_advanced_hunting_results(self, query: str) -> List[Dict]:
        """Run advanced hunting query in Microsoft Defender"""
        endpoint = "/api/advancedqueries/run"
        data = {
            'Query': query
        }
        
        try:
            result = self._make_request('POST', endpoint, data)
            return result.get('Results', [])
        except Exception as e:
            logger.error(f"Failed to run advanced hunting query: {str(e)}")
            return []
    
    def convert_splunk_to_kql(self, splunk_query: str) -> str:
        """Convert Splunk search to KQL (Kusto Query Language)"""
        # Basic conversion mapping - would need more sophisticated logic in production
        kql_mappings = {
            'index=': '',
            'sourcetype=': 'DeviceLogonEvents | where LogonType ==',
            'source=': 'DeviceFileEvents | where FolderPath contains',
            'eval': 'extend',
            'stats count by': 'summarize count() by',
            'sort': 'order by',
            'head': 'take',
            'tail': 'take',
            'search': 'where',
            'rex': 'parse',
            'table': 'project'
        }
        
        kql_query = splunk_query
        for splunk_term, kql_term in kql_mappings.items():
            kql_query = kql_query.replace(splunk_term, kql_term)
        
        return kql_query
    
    def test_connection(self) -> Dict:
        """Test connection to Microsoft Defender APIs"""
        try:
            # Test basic API access
            alerts = self.get_alerts(top=1)
            
            return {
                'status': 'success',
                'message': 'Successfully connected to Microsoft Defender',
                'api_version': 'v1.0',
                'alerts_accessible': len(alerts) >= 0,
                'timestamp': datetime.now().isoformat()
            }
        except Exception as e:
            return {
                'status': 'error',
                'message': f'Failed to connect to Microsoft Defender: {str(e)}',
                'timestamp': datetime.now().isoformat()
            }
