"""
SOAR Integration for Zero-Day Threat Prediction System

This module implements integration with Security Orchestration, Automation and Response (SOAR)
platforms for automated incident response.
"""

import logging
import requests
import json
from datetime import datetime
from typing import Dict, Any, List, Optional
import time

from utils.config import Config

logger = logging.getLogger(__name__)

class SOARIntegrator:
    """Integrate with SOAR platforms for automated incident response"""
    
    def __init__(self, config: Config):
        """
        Initialize the SOAR integrator
        
        Args:
            config: Configuration object
        """
        self.config = config
        self.enabled = config.get('soar.enabled', False)
        self.platform = config.get('soar.platform', 'splunk_phantom')
        self.api_url = config.get('soar.api_url', '')
        self.api_key = config.get('soar.api_key', '')
        self.verify_ssl = config.get('soar.verify_ssl', True)
        
        logger.info("SOARIntegrator initialized")
    
    def create_incident(self, threat_data: Dict[str, Any]) -> Optional[str]:
        """
        Create an incident in the SOAR platform
        
        Args:
            threat_data: Threat data for the incident
            
        Returns:
            Incident ID if successful, None otherwise
        """
        if not self.enabled or not self.api_url or not self.api_key:
            logger.info("SOAR integration is disabled or not configured")
            return None
        
        logger.info(f"Creating incident in {self.platform}")
        
        try:
            # Prepare incident data
            incident_data = self._prepare_incident_data(threat_data)
            
            # Send request to SOAR platform
            headers = {
                'Authorization': f'Bearer {self.api_key}',
                'Content-Type': 'application/json'
            }
            
            # Platform-specific endpoint
            if self.platform == 'splunk_phantom':
                endpoint = f"{self.api_url}/rest/incident"
            elif self.platform == 'swimlane':
                endpoint = f"{self.api_url}/api/incidents"
            elif self.platform == 'thehive':
                endpoint = f"{self.api_url}/api/case"
            else:
                endpoint = f"{self.api_url}/incidents"
            
            response = requests.post(
                endpoint,
                headers=headers,
                json=incident_data,
                verify=self.verify_ssl,
                timeout=30
            )
            
            if response.status_code in [200, 201]:
                response_data = response.json()
                incident_id = self._extract_incident_id(response_data)
                logger.info(f"Incident created successfully with ID: {incident_id}")
                return incident_id
            else:
                logger.error(f"Failed to create incident. Status code: {response.status_code}")
                logger.error(f"Response: {response.text}")
                return None
                
        except requests.exceptions.RequestException as e:
            logger.error(f"Network error creating incident: {str(e)}")
            return None
        except Exception as e:
            logger.error(f"Error creating incident: {str(e)}")
            return None
    
    def _prepare_incident_data(self, threat_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Prepare incident data for SOAR platform
        
        Args:
            threat_data: Threat data for the incident
            
        Returns:
            Formatted incident data
        """
        # Extract key information from threat data
        cve_id = threat_data.get('cve_id', 'Unknown')
        asset_name = threat_data.get('asset_name', 'Unknown')
        risk_score = threat_data.get('risk_score', 0)
        explanation = threat_data.get('explanation', 'No explanation provided')
        recommendation = threat_data.get('recommendation', 'No recommendation provided')
        
        # Determine severity based on risk score
        if risk_score >= 0.8:
            severity = 'critical'
        elif risk_score >= 0.6:
            severity = 'high'
        elif risk_score >= 0.4:
            severity = 'medium'
        else:
            severity = 'low'
        
        # Platform-specific incident data format
        if self.platform == 'splunk_phantom':
            incident_data = {
                'name': f'Zero-Day Threat: {cve_id} on {asset_name}',
                'severity': severity,
                'status': 'open',
                'description': f'Automated incident for zero-day threat prediction\n\n'
                              f'CVE: {cve_id}\n'
                              f'Asset: {asset_name}\n'
                              f'Risk Score: {risk_score}\n'
                              f'Explanation: {explanation}\n'
                              f'Recommendation: {recommendation}',
                'label': 'zero_day_threat',
                'custom_fields': {
                    'cve_id': cve_id,
                    'asset_name': asset_name,
                    'risk_score': risk_score
                }
            }
        elif self.platform == 'swimlane':
            incident_data = {
                'title': f'Zero-Day Threat: {cve_id} on {asset_name}',
                'severity': severity.upper(),
                'status': 'Open',
                'description': f'Automated incident for zero-day threat prediction\n\n'
                              f'CVE: {cve_id}\n'
                              f'Asset: {asset_name}\n'
                              f'Risk Score: {risk_score}\n'
                              f'Explanation: {explanation}\n'
                              f'Recommendation: {recommendation}',
                'customFields': {
                    'cveId': cve_id,
                    'assetName': asset_name,
                    'riskScore': risk_score
                }
            }
        elif self.platform == 'thehive':
            incident_data = {
                'title': f'Zero-Day Threat: {cve_id} on {asset_name}',
                'severity': 3 if severity == 'critical' else 2 if severity == 'high' else 1,
                'tlp': 2,  # AMBER
                'pap': 2,  # AMBER
                'description': f'Automated incident for zero-day threat prediction\n\n'
                              f'CVE: {cve_id}\n'
                              f'Asset: {asset_name}\n'
                              f'Risk Score: {risk_score}\n'
                              f'Explanation: {explanation}\n'
                              f'Recommendation: {recommendation}',
                'tags': ['zero_day', 'threat_prediction', cve_id]
            }
        else:
            # Generic format
            incident_data = {
                'title': f'Zero-Day Threat: {cve_id} on {asset_name}',
                'severity': severity,
                'status': 'open',
                'description': f'Automated incident for zero-day threat prediction\n\n'
                              f'CVE: {cve_id}\n'
                              f'Asset: {asset_name}\n'
                              f'Risk Score: {risk_score}\n'
                              f'Explanation: {explanation}\n'
                              f'Recommendation: {recommendation}',
                'custom_fields': {
                    'cve_id': cve_id,
                    'asset_name': asset_name,
                    'risk_score': risk_score
                }
            }
        
        return incident_data
    
    def _extract_incident_id(self, response_data: Dict[str, Any]) -> str:
        """
        Extract incident ID from SOAR platform response
        
        Args:
            response_data: Response data from SOAR platform
            
        Returns:
            Incident ID
        """
        # Platform-specific incident ID extraction
        if self.platform == 'splunk_phantom':
            return str(response_data.get('id', response_data.get('incident_id', 'unknown')))
        elif self.platform == 'swimlane':
            return str(response_data.get('id', 'unknown'))
        elif self.platform == 'thehive':
            return str(response_data.get('id', 'unknown'))
        else:
            # Generic extraction
            return str(response_data.get('id', response_data.get('incident_id', 'unknown')))
    
    def add_artifacts(self, incident_id: str, artifacts: List[Dict[str, Any]]) -> bool:
        """
        Add artifacts to an existing incident
        
        Args:
            incident_id: ID of the incident
            artifacts: List of artifact data
            
        Returns:
            True if successful, False otherwise
        """
        if not self.enabled or not self.api_url or not self.api_key:
            logger.info("SOAR integration is disabled or not configured")
            return False
        
        logger.info(f"Adding artifacts to incident {incident_id}")
        
        try:
            headers = {
                'Authorization': f'Bearer {self.api_key}',
                'Content-Type': 'application/json'
            }
            
            # Platform-specific endpoint for artifacts
            if self.platform == 'splunk_phantom':
                endpoint = f"{self.api_url}/rest/artifact"
            elif self.platform == 'swimlane':
                endpoint = f"{self.api_url}/api/artifacts"
            elif self.platform == 'thehive':
                endpoint = f"{self.api_url}/api/case/artifact"
            else:
                endpoint = f"{self.api_url}/artifacts"
            
            success_count = 0
            for artifact in artifacts:
                # Prepare artifact data
                artifact_data = self._prepare_artifact_data(incident_id, artifact)
                
                response = requests.post(
                    endpoint,
                    headers=headers,
                    json=artifact_data,
                    verify=self.verify_ssl,
                    timeout=30
                )
                
                if response.status_code in [200, 201]:
                    success_count += 1
                else:
                    logger.error(f"Failed to add artifact. Status code: {response.status_code}")
                    logger.error(f"Response: {response.text}")
            
            logger.info(f"Successfully added {success_count}/{len(artifacts)} artifacts to incident {incident_id}")
            return success_count == len(artifacts)
            
        except requests.exceptions.RequestException as e:
            logger.error(f"Network error adding artifacts: {str(e)}")
            return False
        except Exception as e:
            logger.error(f"Error adding artifacts: {str(e)}")
            return False
    
    def _prepare_artifact_data(self, incident_id: str, artifact: Dict[str, Any]) -> Dict[str, Any]:
        """
        Prepare artifact data for SOAR platform
        
        Args:
            incident_id: ID of the incident
            artifact: Artifact data
            
        Returns:
            Formatted artifact data
        """
        # Platform-specific artifact data format
        if self.platform == 'splunk_phantom':
            artifact_data = {
                'incident_id': incident_id,
                'name': artifact.get('name', 'Unknown Artifact'),
                'label': artifact.get('type', 'custom'),
                'type': artifact.get('type', 'custom'),
                'value': artifact.get('value', ''),
                'description': artifact.get('description', ''),
                'severity': artifact.get('severity', 'medium'),
                'tags': artifact.get('tags', [])
            }
        elif self.platform == 'swimlane':
            artifact_data = {
                'incidentId': incident_id,
                'name': artifact.get('name', 'Unknown Artifact'),
                'type': artifact.get('type', 'Custom'),
                'value': artifact.get('value', ''),
                'description': artifact.get('description', ''),
                'severity': artifact.get('severity', 'Medium'),
                'tags': artifact.get('tags', [])
            }
        elif self.platform == 'thehive':
            artifact_data = {
                'caseId': incident_id,
                'dataType': artifact.get('type', 'other'),
                'data': artifact.get('value', ''),
                'message': artifact.get('description', ''),
                'tags': artifact.get('tags', [])
            }
        else:
            # Generic format
            artifact_data = {
                'incident_id': incident_id,
                'name': artifact.get('name', 'Unknown Artifact'),
                'type': artifact.get('type', 'custom'),
                'value': artifact.get('value', ''),
                'description': artifact.get('description', ''),
                'severity': artifact.get('severity', 'medium'),
                'tags': artifact.get('tags', [])
            }
        
        return artifact_data
    
    def execute_playbook(self, playbook_name: str, parameters: Dict[str, Any]) -> Optional[str]:
        """
        Execute a playbook in the SOAR platform
        
        Args:
            playbook_name: Name of the playbook to execute
            parameters: Parameters for the playbook
            
        Returns:
            Playbook execution ID if successful, None otherwise
        """
        if not self.enabled or not self.api_url or not self.api_key:
            logger.info("SOAR integration is disabled or not configured")
            return None
        
        logger.info(f"Executing playbook '{playbook_name}'")
        
        try:
            headers = {
                'Authorization': f'Bearer {self.api_key}',
                'Content-Type': 'application/json'
            }
            
            # Platform-specific endpoint for playbook execution
            if self.platform == 'splunk_phantom':
                endpoint = f"{self.api_url}/rest/playbook/{playbook_name}/action/run"
            elif self.platform == 'swimlane':
                endpoint = f"{self.api_url}/api/playbooks/{playbook_name}/execute"
            elif self.platform == 'thehive':
                endpoint = f"{self.api_url}/api/connector/playbook/{playbook_name}"
            else:
                endpoint = f"{self.api_url}/playbooks/{playbook_name}/execute"
            
            response = requests.post(
                endpoint,
                headers=headers,
                json=parameters,
                verify=self.verify_ssl,
                timeout=30
            )
            
            if response.status_code in [200, 201]:
                response_data = response.json()
                execution_id = self._extract_execution_id(response_data)
                logger.info(f"Playbook '{playbook_name}' executed successfully with ID: {execution_id}")
                return execution_id
            else:
                logger.error(f"Failed to execute playbook. Status code: {response.status_code}")
                logger.error(f"Response: {response.text}")
                return None
                
        except requests.exceptions.RequestException as e:
            logger.error(f"Network error executing playbook: {str(e)}")
            return None
        except Exception as e:
            logger.error(f"Error executing playbook: {str(e)}")
            return None
    
    def _extract_execution_id(self, response_data: Dict[str, Any]) -> str:
        """
        Extract execution ID from SOAR platform response
        
        Args:
            response_data: Response data from SOAR platform
            
        Returns:
            Execution ID
        """
        # Platform-specific execution ID extraction
        if self.platform == 'splunk_phantom':
            return str(response_data.get('execution_id', response_data.get('id', 'unknown')))
        elif self.platform == 'swimlane':
            return str(response_data.get('executionId', response_data.get('id', 'unknown')))
        elif self.platform == 'thehive':
            return str(response_data.get('id', 'unknown'))
        else:
            # Generic extraction
            return str(response_data.get('execution_id', response_data.get('id', 'unknown')))
    
    def update_incident_status(self, incident_id: str, status: str, resolution: str = '') -> bool:
        """
        Update the status of an incident
        
        Args:
            incident_id: ID of the incident
            status: New status (open, closed, in_progress, etc.)
            resolution: Resolution notes (for closed incidents)
            
        Returns:
            True if successful, False otherwise
        """
        if not self.enabled or not self.api_url or not self.api_key:
            logger.info("SOAR integration is disabled or not configured")
            return False
        
        logger.info(f"Updating incident {incident_id} status to {status}")
        
        try:
            headers = {
                'Authorization': f'Bearer {self.api_key}',
                'Content-Type': 'application/json'
            }
            
            # Prepare update data
            update_data = self._prepare_status_update_data(incident_id, status, resolution)
            
            # Platform-specific endpoint for incident updates
            if self.platform == 'splunk_phantom':
                endpoint = f"{self.api_url}/rest/incident/{incident_id}"
            elif self.platform == 'swimlane':
                endpoint = f"{self.api_url}/api/incidents/{incident_id}"
            elif self.platform == 'thehive':
                endpoint = f"{self.api_url}/api/case/{incident_id}"
            else:
                endpoint = f"{self.api_url}/incidents/{incident_id}"
            
            response = requests.post(  # Some platforms use POST, others PUT
                endpoint,
                headers=headers,
                json=update_data,
                verify=self.verify_ssl,
                timeout=30
            )
            
            # Try PUT if POST fails
            if response.status_code not in [200, 201]:
                response = requests.put(
                    endpoint,
                    headers=headers,
                    json=update_data,
                    verify=self.verify_ssl,
                    timeout=30
                )
            
            if response.status_code in [200, 201]:
                logger.info(f"Incident {incident_id} status updated successfully")
                return True
            else:
                logger.error(f"Failed to update incident status. Status code: {response.status_code}")
                logger.error(f"Response: {response.text}")
                return False
                
        except requests.exceptions.RequestException as e:
            logger.error(f"Network error updating incident status: {str(e)}")
            return False
        except Exception as e:
            logger.error(f"Error updating incident status: {str(e)}")
            return False
    
    def _prepare_status_update_data(self, incident_id: str, status: str, resolution: str) -> Dict[str, Any]:
        """
        Prepare status update data for SOAR platform
        
        Args:
            incident_id: ID of the incident
            status: New status
            resolution: Resolution notes
            
        Returns:
            Formatted status update data
        """
        # Platform-specific status update data format
        if self.platform == 'splunk_phantom':
            update_data = {
                'incident_id': incident_id,
                'status': status,
                'resolution': resolution
            }
        elif self.platform == 'swimlane':
            update_data = {
                'incidentId': incident_id,
                'status': status.title(),  # Capitalize first letter
                'resolution': resolution
            }
        elif self.platform == 'thehive':
            update_data = {
                'id': incident_id,
                'status': status.upper() if status.lower() == 'closed' else status.title()
            }
            if resolution:
                update_data['resolutionStatus'] = 'Fixed'  # Default resolution status
                update_data['summary'] = resolution
        else:
            # Generic format
            update_data = {
                'incident_id': incident_id,
                'status': status,
                'resolution': resolution
            }
        
        return update_data

# Example usage:
# config = Config()
# soar = SOARIntegrator(config)
# 
# # Create an incident
# threat_data = {
#     'cve_id': 'CVE-2021-1234',
#     'asset_name': 'Web Server 01',
#     'risk_score': 0.85,
#     'explanation': 'High EPSS score and recent publication indicate high probability of exploitation',
#     'recommendation': 'Apply security patches immediately and implement network controls'
# }
# 
# incident_id = soar.create_incident(threat_data)
# 
# # Add artifacts
# if incident_id:
#     artifacts = [
#         {
#             'name': 'Vulnerable IP Address',
#             'type': 'ip',
#             'value': '192.168.1.100',
#             'description': 'IP address of vulnerable web server',
#             'severity': 'high'
#         },
#         {
#             'name': 'CVE Reference',
#             'type': 'url',
#             'value': 'https://nvd.nist.gov/vuln/detail/CVE-2021-1234',
#             'description': 'NVD reference for the vulnerability',
#             'severity': 'medium'
#         }
#     ]
#     soar.add_artifacts(incident_id, artifacts)
# 
# # Execute a playbook
# playbook_params = {
#     'incident_id': incident_id,
#     'target_asset': 'Web Server 01',
#     'cve_id': 'CVE-2021-1234'
# }
# execution_id = soar.execute_playbook('zero_day_response', playbook_params)