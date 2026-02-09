"""
Baseline Risk Scorer for Zero-Day Threat Prediction System

This module implements a baseline risk scoring algorithm that combines
multiple threat indicators to produce a risk score for each asset/vulnerability.
"""

import logging
import numpy as np
from typing import List, Dict, Any
from datetime import datetime
import joblib
from sklearn.ensemble import RandomForestRegressor
from sklearn.model_selection import train_test_split
from sklearn.metrics import mean_squared_error

from utils.config import Config

logger = logging.getLogger(__name__)

class BaselineScorer:
    """Baseline risk scorer for vulnerability assessment"""
    
    def __init__(self, config: Config):
        """
        Initialize the baseline scorer
        
        Args:
            config: Configuration object
        """
        self.config = config
        self.model_path = config.get('scoring.model_path', 'models/baseline_model.pkl')
        self.feature_weights = config.get('scoring.feature_weights', {})
        
        # Initialize or load model
        self.model = None
        self._load_or_initialize_model()
        
        logger.info("BaselineScorer initialized")
    
    def _load_or_initialize_model(self):
        """Load existing model or initialize a new one"""
        try:
            self.model = joblib.load(self.model_path)
            logger.info("Loaded existing baseline model")
        except FileNotFoundError:
            # Initialize a new Random Forest model for better performance
            self.model = RandomForestRegressor(
                n_estimators=100,
                max_depth=10,
                random_state=42,
                n_jobs=-1  # Use all available cores
            )
            logger.info("Initialized new Random Forest model")
        except Exception as e:
            logger.warning(f"Failed to load model, initializing new one: {str(e)}")
            self.model = RandomForestRegressor(
                n_estimators=100,
                max_depth=10,
                random_state=42,
                n_jobs=-1
            )
    
    def score(self, features: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Score vulnerabilities based on features
        
        Args:
            features: List of feature dictionaries
            
        Returns:
            List of scored vulnerabilities with risk scores and explanations
        """
        if not features:
            logger.warning("No features provided for scoring")
            return []
        
        # Ensure model is initialized
        if self.model is None:
            logger.error("Model not initialized")
            return []
        
        logger.info(f"Scoring {len(features)} vulnerabilities")
        
        try:
            # Convert features to numerical format for model
            X, feature_names = self._convert_to_numerical(features)
            
            # Check if we have data to score
            if len(X) == 0:
                logger.warning("No valid numerical features for scoring")
                return []
            
            # Use model to predict risk scores
            risk_scores = self.model.predict(X)
            
            # Ensure scores are between 0 and 1
            risk_scores = np.clip(risk_scores, 0, 1)
            
            # Create scored vulnerabilities with explanations
            scored_vulnerabilities = []
            for i, (feature, score) in enumerate(zip(features, risk_scores)):
                explanation = self._generate_explanation(feature, score, X[i], feature_names)
                scored_vuln = {
                    'asset_name': feature.get('asset_name', 'Unknown'),
                    'asset_type': feature.get('asset_type', 'Unknown'),
                    'cve_id': feature.get('cve_id', 'Unknown'),
                    'risk_score': float(score),
                    'explanation': explanation,
                    'recommendation': self._generate_recommendation(score, feature),
                    'timestamp': datetime.now().isoformat()
                }
                scored_vulnerabilities.append(scored_vuln)
            
            # Sort by risk score (highest first)
            scored_vulnerabilities.sort(key=lambda x: x['risk_score'], reverse=True)
            
            logger.info(f"Successfully scored {len(scored_vulnerabilities)} vulnerabilities")
            return scored_vulnerabilities
            
        except Exception as e:
            logger.error(f"Error in scoring: {str(e)}")
            # Fallback to simple weighted scoring
            return self._simple_weighted_scoring(features)
    
    def _convert_to_numerical(self, features: List[Dict[str, Any]]) -> tuple:
        """
        Convert feature dictionaries to numerical format for model
        
        Args:
            features: List of feature dictionaries
            
        Returns:
            Tuple of (numerical_features_array, feature_names)
        """
        if not features:
            return np.array([]).reshape(0, 0), []
        
        # Define numerical feature columns
        numerical_columns = [
            'epss_score', 'days_since_publication', 'attack_complexity',
            'asset_criticality', 'patch_availability', 'exploit_availability'
        ]
        
        # Extract numerical values
        numerical_data = []
        
        for feature in features:
            row = []
            for col in numerical_columns:
                value = feature.get(col, 0.5)  # Default to 0.5 if missing
                # Ensure value is numerical
                if not isinstance(value, (int, float)):
                    try:
                        value = float(value)
                    except (ValueError, TypeError):
                        value = 0.5  # Default value for conversion errors
                row.append(value)
            numerical_data.append(row)
        
        if not numerical_data:
            return np.array([]).reshape(0, len(numerical_columns)), numerical_columns
        
        return np.array(numerical_data), numerical_columns
    
    def _generate_explanation(self, feature: Dict[str, Any], score: float, 
                            numerical_features: np.ndarray, feature_names: List[str]) -> str:
        """
        Generate explanation for the risk score
        
        Args:
            feature: Original feature dictionary
            score: Calculated risk score
            numerical_features: Numerical feature values
            feature_names: Names of features
            
        Returns:
            Explanation string
        """
        # Find the most influential factors
        max_feature_idx = np.argmax(numerical_features)
        max_feature_name = feature_names[max_feature_idx]
        max_feature_value = numerical_features[max_feature_idx]
        
        # Generate explanation based on score range
        if score >= 0.8:
            risk_level = "CRITICAL"
        elif score >= 0.6:
            risk_level = "HIGH"
        elif score >= 0.4:
            risk_level = "MEDIUM"
        else:
            risk_level = "LOW"
        
        explanation = (f"Risk assessed as {risk_level} ({score:.3f}) primarily due to "
                      f"{max_feature_name.replace('_', ' ')} value of {max_feature_value:.3f}. "
                      f"CVE {feature.get('cve_id', 'Unknown')} on {feature.get('asset_name', 'Unknown')} "
                      f"with asset criticality {feature.get('asset_criticality', 0.5):.2f}.")
        
        return explanation
    
    def _generate_recommendation(self, score: float, feature: Dict[str, Any]) -> str:
        """
        Generate recommendation based on risk score
        
        Args:
            score: Risk score
            feature: Feature dictionary
            
        Returns:
            Recommendation string
        """
        if score >= 0.8:
            return ("IMMEDIATE ACTION REQUIRED: Isolate affected systems, deploy temporary network controls, "
                   "and engage vendor for emergency patch/fix.")
        elif score >= 0.6:
            return ("HIGH PRIORITY: Prioritize patch deployment within 48 hours, implement compensating controls, "
                   "and increase monitoring frequency.")
        elif score >= 0.4:
            return ("MEDIUM PRIORITY: Schedule patch deployment within 30 days and monitor threat intelligence feeds.")
        else:
            return ("LOW PRIORITY: Monitor for updates and review existing security controls periodically.")
    
    def _simple_weighted_scoring(self, features: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Simple weighted scoring as fallback method
        
        Args:
            features: List of feature dictionaries
            
        Returns:
            List of scored vulnerabilities
        """
        logger.info("Using fallback simple weighted scoring")
        
        scored_vulnerabilities = []
        for feature in features:
            # Calculate weighted score
            score = (
                feature.get('epss_score', 0.5) * self.feature_weights.get('epss_score', 0.3) +
                min(feature.get('days_since_publication', 30) / 365, 1.0) * self.feature_weights.get('days_since_publication', 0.2) +
                feature.get('attack_complexity', 0.5) * self.feature_weights.get('attack_complexity', 0.15) +
                feature.get('asset_criticality', 0.5) * self.feature_weights.get('asset_criticality', 0.15) +
                (1 - feature.get('patch_availability', 0.5)) * self.feature_weights.get('patch_availability', 0.1) +
                feature.get('exploit_availability', 0.5) * self.feature_weights.get('exploit_availability', 0.1)
            )
            
            # Ensure score is between 0 and 1
            score = max(0, min(1, score))
            
            explanation = self._generate_explanation(feature, score, 
                np.array([feature.get('epss_score', 0.5), 
                         min(feature.get('days_since_publication', 30) / 365, 1.0),
                         feature.get('attack_complexity', 0.5),
                         feature.get('asset_criticality', 0.5),
                         feature.get('patch_availability', 0.5),
                         feature.get('exploit_availability', 0.5)]),
                ['epss_score', 'days_since_publication', 'attack_complexity', 
                 'asset_criticality', 'patch_availability', 'exploit_availability'])
            
            scored_vuln = {
                'asset_name': feature.get('asset_name', 'Unknown'),
                'asset_type': feature.get('asset_type', 'Unknown'),
                'cve_id': feature.get('cve_id', 'Unknown'),
                'risk_score': float(score),
                'explanation': explanation,
                'recommendation': self._generate_recommendation(score, feature),
                'timestamp': datetime.now().isoformat()
            }
            scored_vulnerabilities.append(scored_vuln)
        
        # Sort by risk score (highest first)
        scored_vulnerabilities.sort(key=lambda x: x['risk_score'], reverse=True)
        return scored_vulnerabilities
    
    def train_model(self, features: List[Dict[str, Any]], labels: List[float]) -> Dict[str, Any]:
        """
        Train the model with new data
        
        Args:
            features: List of feature dictionaries
            labels: List of actual risk scores (0-1)
            
        Returns:
            Training metrics
        """
        # Ensure model is initialized
        if self.model is None:
            logger.error("Model not initialized")
            return {'error': 'Model not initialized'}
        
        try:
            # Convert features to numerical format
            X, _ = self._convert_to_numerical(features)
            y = np.array(labels)
            
            # Split data for training and validation
            X_train, X_val, y_train, y_val = train_test_split(X, y, test_size=0.2, random_state=42)
            
            # Train the model
            self.model.fit(X_train, y_train)
            
            # Validate the model
            y_pred = self.model.predict(X_val)
            mse = mean_squared_error(y_val, y_pred)
            
            # Save the trained model
            import os
            os.makedirs(os.path.dirname(self.model_path), exist_ok=True)
            joblib.dump(self.model, self.model_path)
            logger.info(f"Model trained and saved to {self.model_path}")
            
            return {
                'mse': float(mse),
                'rmse': float(np.sqrt(mse)),
                'samples': len(features)
            }
        except Exception as e:
            logger.error(f"Error training model: {str(e)}")
            return {'error': str(e)}