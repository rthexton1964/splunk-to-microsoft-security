"""
Microsoft Purview Client
Handles integration with Microsoft Purview for data governance, compliance, and data discovery
"""

import requests
import json
import logging
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any

logger = logging.getLogger(__name__)

class MicrosoftPurviewClient:
    """Client for Microsoft Purview APIs"""
    
    def __init__(self, tenant_id: str, client_id: str, client_secret: str, purview_account: str):
        self.tenant_id = tenant_id
        self.client_id = client_id
        self.client_secret = client_secret
        self.purview_account = purview_account
        self.base_url = f"https://{purview_account}.purview.azure.com"
        self.catalog_url = f"{self.base_url}/catalog/api"
        self.scan_url = f"{self.base_url}/scan/api"
        self.access_token = None
        self.token_expires = None
        
    def _get_access_token(self) -> str:
        """Get OAuth access token for Microsoft Purview APIs"""
        if self.access_token and self.token_expires and datetime.now() < self.token_expires:
            return self.access_token
            
        token_url = f"https://login.microsoftonline.com/{self.tenant_id}/oauth2/v2.0/token"
        
        data = {
            'client_id': self.client_id,
            'client_secret': self.client_secret,
            'scope': 'https://purview.azure.net/.default',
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
    
    def _make_request(self, method: str, url: str, data: Optional[Dict] = None) -> Dict:
        """Make authenticated request to Microsoft Purview API"""
        token = self._get_access_token()
        headers = {
            'Authorization': f'Bearer {token}',
            'Content-Type': 'application/json'
        }
        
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
            return response.json() if response.content else {}
            
        except Exception as e:
            logger.error(f"API request failed: {str(e)}")
            raise
    
    def discover_data_sources(self) -> List[Dict]:
        """Discover data sources in the organization"""
        url = f"{self.scan_url}/datasources"
        
        try:
            result = self._make_request('GET', url)
            return result.get('value', [])
        except Exception as e:
            logger.error(f"Failed to discover data sources: {str(e)}")
            return []
    
    def create_data_source(self, data_source_config: Dict) -> Dict:
        """Create a new data source for scanning"""
        url = f"{self.scan_url}/datasources/{data_source_config['name']}"
        
        try:
            return self._make_request('PUT', url, data_source_config)
        except Exception as e:
            logger.error(f"Failed to create data source: {str(e)}")
            raise
    
    def run_scan(self, data_source_name: str, scan_name: str) -> Dict:
        """Run a scan on a data source"""
        url = f"{self.scan_url}/datasources/{data_source_name}/scans/{scan_name}/run"
        
        try:
            return self._make_request('POST', url)
        except Exception as e:
            logger.error(f"Failed to run scan: {str(e)}")
            raise
    
    def get_scan_results(self, data_source_name: str, scan_name: str) -> Dict:
        """Get results from a completed scan"""
        url = f"{self.scan_url}/datasources/{data_source_name}/scans/{scan_name}/runs"
        
        try:
            return self._make_request('GET', url)
        except Exception as e:
            logger.error(f"Failed to get scan results: {str(e)}")
            return {}
    
    def search_catalog(self, query: str, limit: int = 100) -> List[Dict]:
        """Search the data catalog"""
        url = f"{self.catalog_url}/search/query"
        data = {
            'keywords': query,
            'limit': limit
        }
        
        try:
            result = self._make_request('POST', url, data)
            return result.get('value', [])
        except Exception as e:
            logger.error(f"Failed to search catalog: {str(e)}")
            return []
    
    def get_asset_lineage(self, asset_guid: str) -> Dict:
        """Get data lineage for an asset"""
        url = f"{self.catalog_url}/lineage/{asset_guid}"
        
        try:
            return self._make_request('GET', url)
        except Exception as e:
            logger.error(f"Failed to get asset lineage: {str(e)}")
            return {}
    
    def create_classification_rule(self, rule_config: Dict) -> Dict:
        """Create a custom classification rule"""
        url = f"{self.scan_url}/classificationrules/{rule_config['name']}"
        
        try:
            return self._make_request('PUT', url, rule_config)
        except Exception as e:
            logger.error(f"Failed to create classification rule: {str(e)}")
            raise
    
    def get_data_map_statistics(self) -> Dict:
        """Get statistics about the data map"""
        url = f"{self.catalog_url}/atlas/v2/admin/metrics"
        
        try:
            return self._make_request('GET', url)
        except Exception as e:
            logger.error(f"Failed to get data map statistics: {str(e)}")
            return {}
    
    def apply_sensitivity_labels(self, asset_guid: str, labels: List[str]) -> Dict:
        """Apply sensitivity labels to an asset"""
        url = f"{self.catalog_url}/atlas/v2/entity/guid/{asset_guid}"
        
        # Get current entity
        entity = self._make_request('GET', url)
        
        # Add sensitivity labels
        if 'entity' in entity:
            if 'attributes' not in entity['entity']:
                entity['entity']['attributes'] = {}
            entity['entity']['attributes']['sensitivityLabels'] = labels
            
            try:
                return self._make_request('PUT', url, entity)
            except Exception as e:
                logger.error(f"Failed to apply sensitivity labels: {str(e)}")
                raise
        
        return {}
    
    def get_compliance_report(self, data_source_name: Optional[str] = None) -> Dict:
        """Generate compliance report"""
        # This would typically involve multiple API calls to gather compliance data
        try:
            # Get all assets
            assets = self.search_catalog("*", limit=1000)
            
            # Analyze compliance status
            compliance_data = {
                'total_assets': len(assets),
                'classified_assets': 0,
                'labeled_assets': 0,
                'compliance_score': 0,
                'sensitive_data_found': 0,
                'policy_violations': 0
            }
            
            for asset in assets:
                # Check if asset has classifications
                if asset.get('classifications'):
                    compliance_data['classified_assets'] += 1
                
                # Check for sensitivity labels
                if asset.get('attributes', {}).get('sensitivityLabels'):
                    compliance_data['labeled_assets'] += 1
                
                # Check for sensitive data patterns
                if any(classification.get('typeName', '').lower() in ['pii', 'phi', 'financial'] 
                       for classification in asset.get('classifications', [])):
                    compliance_data['sensitive_data_found'] += 1
            
            # Calculate compliance score
            if compliance_data['total_assets'] > 0:
                compliance_data['compliance_score'] = round(
                    (compliance_data['classified_assets'] / compliance_data['total_assets']) * 100, 2
                )
            
            return compliance_data
            
        except Exception as e:
            logger.error(f"Failed to generate compliance report: {str(e)}")
            return {}
    
    def migrate_splunk_data_sources(self, splunk_data_sources: List[Dict]) -> List[Dict]:
        """Migrate Splunk data sources to Purview data sources"""
        migration_results = []
        
        for splunk_source in splunk_data_sources:
            try:
                # Map Splunk source to Purview data source
                purview_source = self._map_splunk_to_purview_source(splunk_source)
                
                # Create data source in Purview
                result = self.create_data_source(purview_source)
                migration_results.append({
                    'splunk_source': splunk_source.get('name', 'Unknown'),
                    'purview_source': purview_source.get('name', 'Unknown'),
                    'status': 'success',
                    'result': result
                })
                
            except Exception as e:
                migration_results.append({
                    'splunk_source': splunk_source.get('name', 'Unknown'),
                    'status': 'error',
                    'error': str(e)
                })
        
        return migration_results
    
    def _map_splunk_to_purview_source(self, splunk_source: Dict) -> Dict:
        """Map Splunk data source configuration to Purview format"""
        source_type_mapping = {
            'database': 'AzureSqlDatabase',
            'file': 'AzureFileService',
            'api': 'RestApi',
            'syslog': 'Syslog'
        }
        
        purview_source = {
            'name': f"migrated_{splunk_source.get('name', 'unknown')}",
            'kind': source_type_mapping.get(splunk_source.get('type', 'api'), 'RestApi'),
            'properties': {
                'description': f"Migrated from Splunk: {splunk_source.get('description', '')}",
                'collection': {
                    'referenceName': 'default',
                    'type': 'CollectionReference'
                }
            }
        }
        
        return purview_source
    
    def test_connection(self) -> Dict:
        """Test connection to Microsoft Purview APIs"""
        try:
            # Test basic API access
            stats = self.get_data_map_statistics()
            
            return {
                'status': 'success',
                'message': 'Successfully connected to Microsoft Purview',
                'account': self.purview_account,
                'api_accessible': True,
                'timestamp': datetime.now().isoformat()
            }
        except Exception as e:
            return {
                'status': 'error',
                'message': f'Failed to connect to Microsoft Purview: {str(e)}',
                'timestamp': datetime.now().isoformat()
            }
