"""
Real-time Anomaly Detection for Zero-Day Threat Prediction System

This module implements real-time anomaly detection for identifying unusual
threat patterns that may indicate zero-day exploits.
"""

import logging
import numpy as np
import pandas as pd
from datetime import datetime, timedelta
from typing import Dict, Any, List, Optional, Tuple
import time
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from sklearn.cluster import DBSCAN
from sklearn.exceptions import NotFittedError
import json

from utils.config import Config

logger = logging.getLogger(__name__)

class AnomalyDetector:
    """Detect anomalies in threat intelligence data"""
    
    def __init__(self, config: Config):
        """
        Initialize the anomaly detector
        
        Args:
            config: Configuration object
        """
        self.config = config
        self.enabled = config.get('anomaly_detection.enabled', False)
        self.contamination = config.get('anomaly_detection.contamination', 0.1)
        self.n_estimators = config.get('anomaly_detection.n_estimators', 100)
        self.max_samples = config.get('anomaly_detection.max_samples', 'auto')
        
        # Initialize models
        self.isolation_forest = None
        self.scaler = StandardScaler()
        self.dbscan = None
        
        # Initialize data storage
        self.feature_history = []
        self.anomaly_history = []
        
        # Model parameters
        self.model_trained = False
        self.last_training_time = None
        self.training_interval = config.get('anomaly_detection.training_interval_hours', 24) * 3600  # Convert to seconds
        
        logger.info("AnomalyDetector initialized")
    
    def detect_anomalies(self, features: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Detect anomalies in feature data
        
        Args:
            features: List of feature dictionaries
            
        Returns:
            List of anomalies detected
        """
        if not self.enabled:
            logger.info("Anomaly detection is disabled")
            return []
        
        if not features:
            logger.info("No features provided for anomaly detection")
            return []
        
        logger.info(f"Detecting anomalies in {len(features)} feature records")
        
        try:
            # Convert features to numerical format
            numerical_features, feature_names = self._convert_to_numerical(features)
            
            if len(numerical_features) == 0:
                logger.warning("No numerical features available for anomaly detection")
                return []
            
            # Check if we need to retrain the model
            self._check_and_retrain_model()
            
            # Detect anomalies using Isolation Forest
            isolation_anomalies = self._detect_with_isolation_forest(numerical_features, features)
            
            # Detect anomalies using DBSCAN
            dbscan_anomalies = self._detect_with_dbscan(numerical_features, features)
            
            # Combine anomalies from both methods
            all_anomalies = self._combine_anomalies(isolation_anomalies, dbscan_anomalies)
            
            # Update anomaly history
            self.anomaly_history.extend(all_anomalies)
            # Keep only recent anomalies (last 24 hours)
            self._prune_anomaly_history()
            
            logger.info(f"Detected {len(all_anomalies)} anomalies")
            return all_anomalies
            
        except Exception as e:
            logger.error(f"Error in anomaly detection: {str(e)}")
            return []
    
    def _convert_to_numerical(self, features: List[Dict[str, Any]]) -> Tuple[np.ndarray, List[str]]:
        """
        Convert feature dictionaries to numerical format for anomaly detection
        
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
        valid_features = []
        
        for feature in features:
            row = []
            valid_row = True
            
            for col in numerical_columns:
                value = feature.get(col)
                if value is None:
                    # Use default values for missing data
                    if col == 'epss_score':
                        value = 0.5
                    elif col == 'days_since_publication':
                        value = 30
                    elif col == 'attack_complexity':
                        value = 0.5
                    elif col == 'asset_criticality':
                        value = 0.5
                    elif col == 'patch_availability':
                        value = 0.5
                    elif col == 'exploit_availability':
                        value = 0.5
                elif not isinstance(value, (int, float)):
                    # Try to convert to float
                    try:
                        value = float(value)
                    except (ValueError, TypeError):
                        value = 0.5  # Default value for conversion errors
                
                row.append(value)
            
            # Only add rows with valid numerical data
            if valid_row:
                numerical_data.append(row)
                valid_features.append(feature)
        
        if not numerical_data:
            return np.array([]).reshape(0, len(numerical_columns)), numerical_columns
        
        return np.array(numerical_data), numerical_columns
    
    def _check_and_retrain_model(self):
        """Check if model needs retraining and retrain if necessary"""
        current_time = time.time()
        
        # Train model if not yet trained
        if not self.model_trained:
            self._train_model()
            return
        
        # Retrain if enough time has passed
        if (self.last_training_time and 
            current_time - self.last_training_time > self.training_interval):
            self._train_model()
    
    def _train_model(self):
        """Train the anomaly detection models"""
        logger.info("Training anomaly detection models")
        
        try:
            # We need historical data to train the model
            # In a real implementation, this would come from a database or file
            # For now, we'll use a simple approach
            
            # Initialize Isolation Forest
            self.isolation_forest = IsolationForest(
                contamination=self.contamination,
                n_estimators=self.n_estimators,
                max_samples=self.max_samples,
                random_state=42
            )
            
            # Initialize DBSCAN
            self.dbscan = DBSCAN(eps=0.5, min_samples=5)
            
            self.model_trained = True
            self.last_training_time = time.time()
            
            logger.info("Anomaly detection models trained successfully")
            
        except Exception as e:
            logger.error(f"Error training anomaly detection models: {str(e)}")
    
    def _detect_with_isolation_forest(self, numerical_features: np.ndarray, 
                                    original_features: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Detect anomalies using Isolation Forest
        
        Args:
            numerical_features: Numerical feature array
            original_features: Original feature dictionaries
            
        Returns:
            List of detected anomalies
        """
        if self.isolation_forest is None:
            logger.warning("Isolation Forest model not trained")
            return []
        
        # Check if we have data to process
        if len(numerical_features) == 0:
            return []
        
        try:
            # Check if the model is fitted, if not, fit it first
            # We need to train the model with some data before using it
            if not hasattr(self.isolation_forest, 'fit'):
                logger.warning("Isolation Forest model not properly initialized")
                return []
            
            # Scale features (we should fit the scaler only once, then transform)
            # For the first run, we fit and transform
            # For subsequent runs, we just transform
            try:
                # Try to transform first (assuming scaler is already fitted)
                scaled_features = self.scaler.transform(numerical_features)
            except ValueError:
                # If transform fails, it means scaler is not fitted yet, so fit it
                scaled_features = self.scaler.fit_transform(numerical_features)
            
            # Check if Isolation Forest is fitted, if not, fit it first
            try:
                # Try to predict (assuming model is already fitted)
                anomaly_labels = self.isolation_forest.predict(scaled_features)
            except NotFittedError:
                # If predict fails, it means model is not fitted yet, so fit it
                self.isolation_forest.fit(scaled_features)
                anomaly_labels = self.isolation_forest.predict(scaled_features)
            
            # Get decision scores
            anomaly_scores = self.isolation_forest.decision_function(scaled_features)
            
            # Extract anomalies (label = -1 for anomalies)
            anomalies = []
            for i, (label, score) in enumerate(zip(anomaly_labels, anomaly_scores)):
                if label == -1:  # Anomaly detected
                    anomaly = {
                        'type': 'isolation_forest',
                        'feature': original_features[i],
                        'anomaly_score': float(score),
                        'confidence': float(abs(score)),  # Higher absolute score = higher confidence
                        'timestamp': datetime.now().isoformat(),
                        'description': f"Anomaly detected by Isolation Forest (score: {score:.3f})"
                    }
                    anomalies.append(anomaly)
            
            return anomalies
            
        except Exception as e:
            logger.error(f"Error in Isolation Forest anomaly detection: {str(e)}")
            return []
    
    def _detect_with_dbscan(self, numerical_features: np.ndarray, 
                          original_features: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Detect anomalies using DBSCAN clustering
        
        Args:
            numerical_features: Numerical feature array
            original_features: Original feature dictionaries
            
        Returns:
            List of detected anomalies
        """
        if self.dbscan is None:
            logger.warning("DBSCAN model not initialized")
            return []
        
        # Check if we have data to process
        if len(numerical_features) == 0:
            return []
        
        try:
            # Scale features (we should fit the scaler only once, then transform)
            # For the first run, we fit and transform
            # For subsequent runs, we just transform
            try:
                # Try to transform first (assuming scaler is already fitted)
                scaled_features = self.scaler.transform(numerical_features)
            except ValueError:
                # If transform fails, it means scaler is not fitted yet, so fit it
                scaled_features = self.scaler.fit_transform(numerical_features)
            
            # Check if DBSCAN is fitted, if not, fit it first
            # DBSCAN doesn't have a NotFittedError, so we'll check if it has the components attribute
            if not hasattr(self.dbscan, 'components_'):
                # Fit DBSCAN
                cluster_labels = self.dbscan.fit_predict(scaled_features)
            else:
                # Predict clusters
                cluster_labels = self.dbscan.fit_predict(scaled_features)
            
            # Points labeled as -1 are considered noise/anomalies
            anomalies = []
            for i, label in enumerate(cluster_labels):
                if label == -1:  # Anomaly detected
                    anomaly = {
                        'type': 'dbscan',
                        'feature': original_features[i],
                        'anomaly_score': -1.0,  # DBSCAN doesn't provide scores
                        'confidence': 0.8,  # Default confidence for DBSCAN anomalies
                        'timestamp': datetime.now().isoformat(),
                        'description': "Anomaly detected by DBSCAN clustering"
                    }
                    anomalies.append(anomaly)
            
            return anomalies
            
        except Exception as e:
            logger.error(f"Error in DBSCAN anomaly detection: {str(e)}")
            return []
    
    def _combine_anomalies(self, isolation_anomalies: List[Dict[str, Any]], 
                          dbscan_anomalies: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Combine anomalies detected by different methods
        
        Args:
            isolation_anomalies: Anomalies detected by Isolation Forest
            dbscan_anomalies: Anomalies detected by DBSCAN
            
        Returns:
            Combined list of unique anomalies
        """
        # Create a set to track unique anomalies
        unique_anomalies = {}
        
        # Add Isolation Forest anomalies
        for anomaly in isolation_anomalies:
            feature = anomaly['feature']
            # Create a unique key based on CVE and asset
            key = f"{feature.get('cve_id', 'unknown')}_{feature.get('asset_name', 'unknown')}"
            if key not in unique_anomalies:
                unique_anomalies[key] = anomaly
            else:
                # If DBSCAN also detected this, increase confidence
                if unique_anomalies[key]['type'] == 'dbscan':
                    anomaly['confidence'] = min(1.0, anomaly['confidence'] * 1.2)
                    unique_anomalies[key] = anomaly
        
        # Add DBSCAN anomalies that weren't detected by Isolation Forest
        for anomaly in dbscan_anomalies:
            feature = anomaly['feature']
            key = f"{feature.get('cve_id', 'unknown')}_{feature.get('asset_name', 'unknown')}"
            if key not in unique_anomalies:
                unique_anomalies[key] = anomaly
            else:
                # If both methods detected this, increase confidence
                unique_anomalies[key]['confidence'] = min(1.0, 
                    unique_anomalies[key]['confidence'] * 1.2)
        
        return list(unique_anomalies.values())
    
    def _prune_anomaly_history(self):
        """Remove old anomalies from history"""
        if not self.anomaly_history:
            return
        
        # Keep anomalies from the last 24 hours
        cutoff_time = datetime.now() - timedelta(hours=24)
        self.anomaly_history = [
            anomaly for anomaly in self.anomaly_history
            if datetime.fromisoformat(anomaly['timestamp']) > cutoff_time
        ]
    
    def get_anomaly_summary(self) -> Dict[str, Any]:
        """
        Get a summary of detected anomalies
        
        Returns:
            Dictionary containing anomaly summary statistics
        """
        if not self.anomaly_history:
            return {
                'total_anomalies': 0,
                'anomalies_by_type': {},
                'average_confidence': 0.0,
                'recent_anomalies': []
            }
        
        # Count anomalies by type
        anomalies_by_type = {}
        total_confidence = 0.0
        
        for anomaly in self.anomaly_history:
            anomaly_type = anomaly['type']
            if anomaly_type not in anomalies_by_type:
                anomalies_by_type[anomaly_type] = 0
            anomalies_by_type[anomaly_type] += 1
            total_confidence += anomaly.get('confidence', 0.0)
        
        # Get recent anomalies (last 10)
        recent_anomalies = sorted(
            self.anomaly_history, 
            key=lambda x: x['timestamp'], 
            reverse=True
        )[:10]
        
        return {
            'total_anomalies': len(self.anomaly_history),
            'anomalies_by_type': anomalies_by_type,
            'average_confidence': total_confidence / len(self.anomaly_history) if self.anomaly_history else 0.0,
            'recent_anomalies': recent_anomalies
        }

# Example usage:
# config = Config()
# detector = AnomalyDetector(config)
# 
# # Detect anomalies in features
# anomalies = detector.detect_anomalies(features)
# 
# # Get anomaly summary
# summary = detector.get_anomaly_summary()