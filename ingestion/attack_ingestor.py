"""
MITRE ATT&CK Data Ingestor for Zero-Day Threat Prediction System

This module handles ingestion of threat intelligence data from the MITRE ATT&CK framework.
"""

import logging
import requests
import json
from typing import Dict, Any

from utils.config import Config

logger = logging.getLogger(__name__)

class AttackIngestor:
    """Ingestor for MITRE ATT&CK threat intelligence data"""
    
    def __init__(self, config: Config):
        """
        Initialize the ATT&CK ingestor
        
        Args:
            config: Configuration object
        """
        self.config = config
        self.data_url = config.get('data_sources.attack.data_url', 
                                  'https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json')
        logger.info("AttackIngestor initialized")
    
    def ingest(self) -> Dict[str, Any]:
        """
        Ingest ATT&CK data from MITRE CTI repository
        
        Returns:
            Dictionary containing ATT&CK data
        """
        logger.info("Starting MITRE ATT&CK data ingestion")
        
        try:
            # Make API request to fetch ATT&CK data
            logger.info(f"Fetching ATT&CK data from {self.data_url}")
            response = requests.get(self.data_url)
            
            # Check if request was successful
            if response.status_code == 200:
                # Check if the response is actually JSON before parsing
                if 'application/json' in response.headers.get('content-type', '').lower():
                    attack_data = response.json()
                    logger.info(f"Successfully fetched ATT&CK data with {len(attack_data.get('objects', []))} objects")
                    return attack_data
                else:
                    # If not JSON, it might be an HTML error page
                    logger.warning(f"Received non-JSON response: {response.text[:200]}...")
                    return {
                        "type": "bundle",
                        "id": "bundle--empty",
                        "spec_version": "2.1",
                        "objects": []
                    }
            else:
                logger.error(f"ATT&CK data request failed with status code {response.status_code}")
                logger.error(f"Response: {response.text}")
                # Return empty data structure in case of failure
                return {
                    "type": "bundle",
                    "id": "bundle--empty",
                    "spec_version": "2.1",
                    "objects": []
                }
                
        except requests.exceptions.RequestException as e:
            logger.error(f"Network error during ATT&CK data ingestion: {str(e)}")
            # Return empty data structure in case of network error
            return {
                "type": "bundle",
                "id": "bundle--empty",
                "spec_version": "2.1",
                "objects": []
            }
        except json.JSONDecodeError as e:
            logger.error(f"JSON decode error in ATT&CK response: {str(e)}")
            # Return empty data structure in case of JSON error
            return {
                "type": "bundle",
                "id": "bundle--empty",
                "spec_version": "2.1",
                "objects": []
            }
        except Exception as e:
            logger.error(f"Unexpected error during ATT&CK data ingestion: {str(e)}")
            # Return empty data structure in case of unexpected error
            return {
                "type": "bundle",
                "id": "bundle--empty",
                "spec_version": "2.1",
                "objects": []
            }

# Example usage:
# attack_ingestor = AttackIngestor(config)
# attack_data = attack_ingestor.ingest()