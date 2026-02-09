"""
Data Lakehouse for Zero-Day Threat Prediction System

This module handles data storage, processing, and feature engineering for the threat prediction system.
"""

import logging
import os
import json
import pandas as pd
from datetime import datetime, timedelta
from typing import List, Dict, Any

from utils.config import Config

logger = logging.getLogger(__name__)

class Lakehouse:
    """Data lakehouse for storing and processing threat intelligence data"""
    
    def __init__(self, config: Config):
        """
        Initialize the lakehouse
        
        Args:
            config: Configuration object
        """
        self.config = config
        self.lakehouse_path = config.get('storage.lakehouse_path', 'data/lakehouse')
        self.temp_path = config.get('storage.temp_path', 'data/temp')
        
        # Create directories if they don't exist
        os.makedirs(self.lakehouse_path, exist_ok=True)
        os.makedirs(self.temp_path, exist_ok=True)
        
        logger.info(f"Lakehouse initialized with path: {self.lakehouse_path}")
    
    def store_nvd_data(self, nvd_data: Dict[str, Any]) -> None:
        """
        Store NVD data in the lakehouse
        
        Args:
            nvd_data: NVD data dictionary
        """
        try:
            file_path = os.path.join(self.lakehouse_path, "nvd_data.json")
            with open(file_path, 'w') as f:
                json.dump(nvd_data, f)
            logger.info(f"NVD data stored successfully at {file_path}")
        except Exception as e:
            logger.error(f"Error storing NVD data: {str(e)}")
            raise
    
    def store_attack_data(self, attack_data: Dict[str, Any]) -> None:
        """
        Store MITRE ATT&CK data in the lakehouse
        
        Args:
            attack_data: ATT&CK data dictionary
        """
        try:
            file_path = os.path.join(self.lakehouse_path, "attack_data.json")
            with open(file_path, 'w') as f:
                json.dump(attack_data, f)
            logger.info(f"ATT&CK data stored successfully at {file_path}")
        except Exception as e:
            logger.error(f"Error storing ATT&CK data: {str(e)}")
            raise
    
    def store_epss_data(self, epss_data: pd.DataFrame) -> None:
        """
        Store EPSS data in the lakehouse
        
        Args:
            epss_data: EPSS data DataFrame
        """
        try:
            file_path = os.path.join(self.lakehouse_path, "epss_data.csv")
            # Check if epss_data is a DataFrame and not empty
            if isinstance(epss_data, pd.DataFrame) and not epss_data.empty:
                epss_data.to_csv(file_path, index=False)
                logger.info(f"EPSS data stored successfully at {file_path}")
            else:
                # Create an empty file with headers if no data
                with open(file_path, 'w') as f:
                    f.write("cve,epss,percentile\n")
                logger.info(f"Empty EPSS data file created at {file_path}")
        except Exception as e:
            logger.error(f"Error storing EPSS data: {str(e)}")
            raise
    
    def store_threat_intel_data(self, source: str, data: List[Dict[str, Any]]) -> None:
        """
        Store additional threat intelligence data in the lakehouse
        
        Args:
            source: Source of the threat intelligence (e.g., 'virustotal', 'alienvault', 'xforce')
            data: Threat intelligence data
        """
        try:
            file_path = os.path.join(self.lakehouse_path, f"{source}_data.json")
            with open(file_path, 'w') as f:
                json.dump(data, f)
            logger.info(f"{source.title()} threat intelligence data stored successfully at {file_path}")
        except Exception as e:
            logger.error(f"Error storing {source} threat intelligence data: {str(e)}")
            raise
    
    def generate_features(self, days_ahead: int = 7) -> List[Dict[str, Any]]:
        """
        Generate features for risk scoring based on stored data
        
        Args:
            days_ahead: Number of days ahead to consider for prediction
            
        Returns:
            List of feature dictionaries for each asset/vulnerability
        """
        logger.info(f"Generating features for {days_ahead}-day prediction window")
        
        try:
            # Load stored data
            nvd_data = self._load_nvd_data()
            attack_data = self._load_attack_data()
            epss_data = self._load_epss_data()
            
            # Process data and generate features
            features = self._process_features(nvd_data, attack_data, epss_data, days_ahead)
            
            logger.info(f"Generated {len(features)} feature records")
            return features
        except Exception as e:
            logger.error(f"Error generating features: {str(e)}")
            raise
    
    def _load_nvd_data(self) -> Dict[str, Any]:
        """Load NVD data from storage"""
        file_path = os.path.join(self.lakehouse_path, "nvd_data.json")
        if os.path.exists(file_path):
            try:
                with open(file_path, 'r') as f:
                    return json.load(f)
            except json.JSONDecodeError as e:
                logger.error(f"NVD data file is corrupted: {str(e)}")
                logger.warning("Returning empty NVD data to continue processing")
                return {}
            except Exception as e:
                logger.error(f"Error loading NVD data: {str(e)}")
                logger.warning("Returning empty NVD data to continue processing")
                return {}
        else:
            logger.warning("NVD data file not found, returning empty data")
            return {}
    
    def _load_attack_data(self) -> Dict[str, Any]:
        """Load ATT&CK data from storage"""
        file_path = os.path.join(self.lakehouse_path, "attack_data.json")
        if os.path.exists(file_path):
            try:
                with open(file_path, 'r') as f:
                    return json.load(f)
            except json.JSONDecodeError as e:
                logger.error(f"ATT&CK data file is corrupted: {str(e)}")
                logger.warning("Returning empty ATT&CK data to continue processing")
                return {}
            except Exception as e:
                logger.error(f"Error loading ATT&CK data: {str(e)}")
                logger.warning("Returning empty ATT&CK data to continue processing")
                return {}
        else:
            logger.warning("ATT&CK data file not found, returning empty data")
            return {}
    
    def _load_epss_data(self) -> pd.DataFrame:
        """Load EPSS data from storage"""
        file_path = os.path.join(self.lakehouse_path, "epss_data.csv")
        if os.path.exists(file_path):
            try:
                df = pd.read_csv(file_path)
                if df.empty:
                    logger.warning("EPSS data file is empty")
                    return pd.DataFrame(columns=["cve", "epss", "percentile"])
                return df
            except pd.errors.EmptyDataError:
                logger.warning("EPSS data file is empty or corrupted")
                return pd.DataFrame(columns=["cve", "epss", "percentile"])
            except Exception as e:
                logger.error(f"Error loading EPSS data: {str(e)}")
                logger.warning("Returning empty EPSS DataFrame to continue processing")
                return pd.DataFrame(columns=["cve", "epss", "percentile"])
        else:
            logger.warning("EPSS data file not found, returning empty DataFrame")
            return pd.DataFrame(columns=["cve", "epss", "percentile"])
    
    def _process_features(self, nvd_data: Dict[str, Any], attack_data: Dict[str, Any], 
                         epss_data: pd.DataFrame, days_ahead: int) -> List[Dict[str, Any]]:
        """
        Process raw data into features for scoring
        
        Args:
            nvd_data: NVD data dictionary
            attack_data: ATT&CK data dictionary
            epss_data: EPSS data DataFrame
            days_ahead: Number of days ahead to consider for prediction
            
        Returns:
            List of feature dictionaries
        """
        features = []
        
        # Handle case where epss_data might be None or not a DataFrame
        if epss_data is None or not isinstance(epss_data, pd.DataFrame):
            logger.warning("EPSS data is None or not a DataFrame, creating empty DataFrame")
            epss_data = pd.DataFrame(columns=["cve", "epss", "percentile"])
        
        # Create a dictionary for quick EPSS lookup if data is available
        epss_lookup = {}
        if not epss_data.empty:
            for _, row in epss_data.iterrows():
                if 'cve' in row and 'epss' in row:
                    epss_lookup[row['cve']] = float(row['epss'])
        
        # Process real NVD data instead of sample data
        vulnerabilities = nvd_data.get('vulnerabilities', [])
        
        # Sample asset data for demonstration purposes
        # In a real system, this would come from an asset inventory system
        sample_assets = [
            {"name": "Web Application Server", "criticality": 0.9, "type": "server"},
            {"name": "Database Server", "criticality": 0.8, "type": "server"},
            {"name": "Employee Workstation", "criticality": 0.5, "type": "workstation"},
            {"name": "Network Router", "criticality": 0.7, "type": "network"},
            {"name": "Email Server", "criticality": 0.6, "type": "server"}
        ]
        
        # Process each vulnerability from NVD data
        for vuln in vulnerabilities:
            cve_item = vuln.get('cve', {})
            cve_id = cve_item.get('id', '')
            
            # Get publication date
            published_date = cve_item.get('published', '')
            if published_date:
                try:
                    pub_date = datetime.fromisoformat(published_date.replace("Z", "+00:00"))
                    days_since_pub = (datetime.now() - pub_date).days
                except ValueError:
                    days_since_pub = 30  # Default value if parsing fails
            else:
                days_since_pub = 30  # Default value if no date
            
            # Get EPSS score if available
            epss_score = epss_lookup.get(cve_id, 0.5)  # Default to 0.5 if not found
            
            # Extract metrics from NVD data
            metrics = cve_item.get('metrics', {})
            attack_complexity = 0.5  # Default value
            
            # Try to get CVSS metrics
            cvss_data = None
            if 'cvssMetricV31' in metrics:
                cvss_data = metrics['cvssMetricV31'][0] if metrics['cvssMetricV31'] else None
            elif 'cvssMetricV30' in metrics:
                cvss_data = metrics['cvssMetricV30'][0] if metrics['cvssMetricV30'] else None
            
            if cvss_data and 'cvssData' in cvss_data:
                cvss_details = cvss_data['cvssData']
                # Map attack complexity to our scale (0.0-1.0)
                ac = cvss_details.get('attackComplexity', 'HIGH')
                if ac == 'LOW':
                    attack_complexity = 0.2
                elif ac == 'HIGH':
                    attack_complexity = 0.8
                else:
                    attack_complexity = 0.5
            
            # Determine patch availability (this is a simplification)
            # In a real system, you would check for official patches
            patch_available = False
            configurations = cve_item.get('configurations', [])
            if configurations:
                # If there are configurations, we assume patch information might be available
                patch_available = True
            
            # For exploit availability, we would typically check other sources
            # For now, we'll use a simple heuristic
            exploit_available = epss_score > 0.7  # High EPSS suggests exploit availability
            
            # Generate features for each asset
            for asset in sample_assets:
                feature_dict = {
                    "asset_name": asset["name"],
                    "asset_type": asset["type"],
                    "asset_criticality": asset["criticality"],
                    "cve_id": cve_id,
                    "epss_score": epss_score,
                    "days_since_publication": days_since_pub,
                    "attack_complexity": attack_complexity,
                    "patch_availability": 0.0 if patch_available else 1.0,  # 0 = available, 1 = not available
                    "exploit_availability": 1.0 if exploit_available else 0.0,  # 0 = not available, 1 = available
                    "prediction_date": datetime.now().isoformat(),
                    "prediction_window_days": days_ahead
                }
                
                features.append(feature_dict)
        
        return features