"""
Configuration management for Zero-Day Threat Prediction System
"""

import yaml
import os
from typing import Any, Dict

class Config:
    """Configuration manager for the threat prediction system"""
    
    def __init__(self, config_path: str = "config/default.yaml"):
        """
        Initialize configuration manager
        
        Args:
            config_path: Path to the configuration file
        """
        self.config_path = config_path
        self.config = self._load_config()
    
    def _load_config(self) -> Dict[str, Any]:
        """
        Load configuration from YAML file
        
        Returns:
            Configuration dictionary
        """
        # Load default configuration
        if os.path.exists(self.config_path):
            with open(self.config_path, 'r') as f:
                default_config = yaml.safe_load(f) or {}
        else:
            # Return default configuration if file doesn't exist
            default_config = self._get_default_config()
        
        # Load user settings if they exist
        user_config_path = "config/user_settings.yaml"
        if os.path.exists(user_config_path):
            with open(user_config_path, 'r') as f:
                user_config = yaml.safe_load(f) or {}
            # Merge user config with default config (user config takes precedence)
            self._merge_config(default_config, user_config)
        
        return default_config
    
    def _merge_config(self, default_config: Dict, user_config: Dict) -> None:
        """
        Merge user configuration with default configuration
        
        Args:
            default_config: Default configuration dictionary
            user_config: User configuration dictionary
        """
        for key, value in user_config.items():
            if key in default_config and isinstance(default_config[key], dict) and isinstance(value, dict):
                self._merge_config(default_config[key], value)
            else:
                default_config[key] = value
    
    def _get_default_config(self) -> Dict[str, Any]:
        """
        Get default configuration values
        
        Returns:
            Default configuration dictionary
        """
        return {
            "data_sources": {
                "nvd": {
                    "api_url": "https://services.nvd.nist.gov/rest/json/cves/2.0",
                    "api_key": os.environ.get("NVD_API_KEY", ""),
                    "update_frequency_hours": 24
                },
                "attack": {
                    "data_url": "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json",
                    "update_frequency_hours": 168  # Weekly
                },
                "epss": {
                    "data_url": "https://epss.cyentia.com/epss_scores-current.csv",
                    "update_frequency_hours": 24
                }
            },
            "storage": {
                "lakehouse_path": "data/lakehouse",
                "temp_path": "data/temp"
            },
            "scoring": {
                "model_path": "models/baseline_model.pkl",
                "feature_weights": {
                    "epss_score": 0.3,
                    "days_since_publication": 0.2,
                    "attack_complexity": 0.15,
                    "asset_criticality": 0.15,
                    "patch_availability": 0.1,
                    "exploit_availability": 0.1
                }
            },
            "output": {
                "reports_path": "reports",
                "log_level": "INFO"
            }
        }
    
    def get(self, key_path: str, default: Any = None) -> Any:
        """
        Get configuration value using dot notation path
        
        Args:
            key_path: Dot-separated path to configuration value (e.g., 'data_sources.nvd.api_url')
            default: Default value if key is not found
            
        Returns:
            Configuration value
        """
        keys = key_path.split('.')
        value = self.config
        
        try:
            for key in keys:
                value = value[key]
            return value
        except (KeyError, TypeError):
            return default
    
    def set(self, key_path: str, value: Any) -> None:
        """
        Set configuration value using dot notation path
        
        Args:
            key_path: Dot-separated path to configuration value
            value: Value to set
        """
        keys = key_path.split('.')
        config = self.config
        
        # Navigate to the parent of the target key
        for key in keys[:-1]:
            if key not in config:
                config[key] = {}
            config = config[key]
        
        # Set the value
        config[keys[-1]] = value