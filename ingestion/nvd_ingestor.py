"""
NVD Data Ingestor for Zero-Day Threat Prediction System

This module handles ingestion of vulnerability data from the National Vulnerability Database (NVD).
"""

import logging
import requests
import json
from datetime import datetime, timedelta
from typing import Dict, Any

from utils.config import Config

logger = logging.getLogger(__name__)

class NVDIngestor:
    """Ingestor for NVD vulnerability data"""
    
    def __init__(self, config: Config):
        """
        Initialize the NVD ingestor
        
        Args:
            config: Configuration object
        """
        self.config = config
        self.api_url = config.get('data_sources.nvd.api_url', 
                                 'https://services.nvd.nist.gov/rest/json/cves/2.0')
        self.api_key = config.get('data_sources.nvd.api_key', '')
        logger.info("NVDIngestor initialized")
    
    def ingest(self) -> Dict[str, Any]:
        """
        Ingest recent CVE data from NVD
        
        Returns:
            Dictionary containing NVD CVE data
        """
        logger.info("Starting NVD data ingestion")
        
        try:
            # Calculate date range for recent CVEs (last 7 days)
            end_date = datetime.now()
            start_date = end_date - timedelta(days=7)
            
            # Format dates for NVD API
            start_date_str = start_date.strftime('%Y-%m-%dT%H:%M:%S')
            end_date_str = end_date.strftime('%Y-%m-%dT%H:%M:%S')
            
            # Prepare API request parameters
            params = {
                'pubStartDate': start_date_str,
                'pubEndDate': end_date_str,
                'resultsPerPage': 2000  # Maximum allowed
            }
            
            # Prepare headers
            headers = {}
            if self.api_key:
                headers['apiKey'] = self.api_key
            
            # Make API request
            logger.info(f"Fetching CVE data from {start_date_str} to {end_date_str}")
            response = requests.get(self.api_url, params=params, headers=headers)
            
            # Check if request was successful
            if response.status_code == 200:
                # Check if the response is actually JSON before parsing
                if 'application/json' in response.headers.get('content-type', '').lower():
                    nvd_data = response.json()
                    logger.info(f"Successfully fetched {nvd_data.get('totalResults', 0)} CVE records")
                    return nvd_data
                else:
                    # If not JSON, it might be an HTML error page
                    logger.warning(f"Received non-JSON response: {response.text[:200]}...")
                    return {
                        "resultsPerPage": 0,
                        "startIndex": 0,
                        "totalResults": 0,
                        "format": "NVD_CVE",
                        "version": "2.0",
                        "timestamp": datetime.now().isoformat(),
                        "vulnerabilities": []
                    }
            else:
                logger.error(f"NVD API request failed with status code {response.status_code}")
                logger.error(f"Response: {response.text}")
                # Return empty data structure in case of failure
                return {
                    "resultsPerPage": 0,
                    "startIndex": 0,
                    "totalResults": 0,
                    "format": "NVD_CVE",
                    "version": "2.0",
                    "timestamp": datetime.now().isoformat(),
                    "vulnerabilities": []
                }
                
        except requests.exceptions.RequestException as e:
            logger.error(f"Network error during NVD data ingestion: {str(e)}")
            # Return empty data structure in case of network error
            return {
                "resultsPerPage": 0,
                "startIndex": 0,
                "totalResults": 0,
                "format": "NVD_CVE",
                "version": "2.0",
                "timestamp": datetime.now().isoformat(),
                "vulnerabilities": []
            }
        except json.JSONDecodeError as e:
            logger.error(f"JSON decode error in NVD response: {str(e)}")
            # Return empty data structure in case of JSON error
            return {
                "resultsPerPage": 0,
                "startIndex": 0,
                "totalResults": 0,
                "format": "NVD_CVE",
                "version": "2.0",
                "timestamp": datetime.now().isoformat(),
                "vulnerabilities": []
            }
        except Exception as e:
            logger.error(f"Unexpected error during NVD data ingestion: {str(e)}")
            # Return empty data structure in case of unexpected error
            return {
                "resultsPerPage": 0,
                "startIndex": 0,
                "totalResults": 0,
                "format": "NVD_CVE",
                "version": "2.0",
                "timestamp": datetime.now().isoformat(),
                "vulnerabilities": []
            }

# Example usage:
# nvd_ingestor = NVDIngestor(config)
# nvd_data = nvd_ingestor.ingest()