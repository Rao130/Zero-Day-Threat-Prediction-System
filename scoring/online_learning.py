"""
Online Learning Module for Zero-Day Threat Prediction System

This module implements continuous learning capabilities that allow the AI model
to adapt to new threat patterns in real-time based on feedback and new data.
"""

import logging
import numpy as np
import pandas as pd
import json
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import SGDClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import accuracy_score
import joblib
import os
from datetime import datetime, timedelta
from typing import List, Dict, Any, Tuple, Optional
import threading
import queue

from utils.config import Config

logger = logging.getLogger(__name__)

class OnlineLearner:
    """Online learning system for continuous model updates"""
    
    def __init__(self, config: Config):
        """
        Initialize the online learning system
        
        Args:
            config: Configuration object
        """
        self.config = config
        self.model_path = config.get('scoring.model_path', 'models/ai_model.pkl')
        self.online_model_path = 'models/online_model.pkl'
        self.feedback_buffer_path = 'data/feedback_buffer.json'
        
        # Model parameters
        self.feature_columns = [
            'epss_score', 'days_since_publication', 'attack_complexity',
            'asset_criticality', 'patch_availability', 'exploit_availability'
        ]
        
        # Online learning model (incremental learner)
        self.online_model = SGDClassifier(
            loss='log_loss',  # For probability estimates
            learning_rate='adaptive',
            eta0=0.01,
            random_state=42
        )
        
        # Scaler for feature normalization
        self.scaler = StandardScaler()
        
        # Feedback buffer for batch updates
        self.feedback_buffer = []
        self.buffer_size = config.get('online_learning.buffer_size', 100)
        self.update_threshold = config.get('online_learning.update_threshold', 10)
        
        # Threading for async processing
        self.is_running = False
        self.feedback_queue = queue.Queue(maxsize=1000)
        self.learning_thread = None
        
        # Load existing online model if available
        self._load_online_model()
        self._load_feedback_buffer()
        
        logger.info("OnlineLearner initialized")
    
    def _load_online_model(self):
        """Load trained online model from file if it exists"""
        try:
            if os.path.exists(self.online_model_path):
                model_data = joblib.load(self.online_model_path)
                self.online_model = model_data['model']
                self.scaler = model_data['scaler']
                logger.info(f"Loaded online model from {self.online_model_path}")
            else:
                logger.info("No existing online model found")
        except Exception as e:
            logger.error(f"Error loading online model: {str(e)}")
    
    def _save_online_model(self):
        """Save trained online model to file"""
        try:
            # Ensure models directory exists
            models_dir = os.path.dirname(self.online_model_path)
            if not os.path.exists(models_dir):
                os.makedirs(models_dir)
            
            model_data = {
                'model': self.online_model,
                'scaler': self.scaler
            }
            joblib.dump(model_data, self.online_model_path)
            logger.info(f"Saved online model to {self.online_model_path}")
        except Exception as e:
            logger.error(f"Error saving online model: {str(e)}")
    
    def _load_feedback_buffer(self):
        """Load feedback buffer from file if it exists"""
        try:
            if os.path.exists(self.feedback_buffer_path):
                with open(self.feedback_buffer_path, 'r') as f:
                    self.feedback_buffer = json.load(f)
                logger.info(f"Loaded feedback buffer with {len(self.feedback_buffer)} entries")
        except Exception as e:
            logger.error(f"Error loading feedback buffer: {str(e)}")
            self.feedback_buffer = []
    
    def _save_feedback_buffer(self):
        """Save feedback buffer to file"""
        try:
            # Ensure data directory exists
            data_dir = os.path.dirname(self.feedback_buffer_path)
            if not os.path.exists(data_dir):
                os.makedirs(data_dir)
            
            with open(self.feedback_buffer_path, 'w') as f:
                json.dump(self.feedback_buffer, f)
            logger.info(f"Saved feedback buffer with {len(self.feedback_buffer)} entries")
        except Exception as e:
            logger.error(f"Error saving feedback buffer: {str(e)}")
    
    def add_feedback(self, features: Dict[str, Any], label: int, confidence: float = 1.0):
        """
        Add feedback data for online learning
        
        Args:
            features: Feature dictionary for the sample
            label: Ground truth label (1 for high risk, 0 for low risk)
            confidence: Confidence level in the label (0.0-1.0)
        """
        try:
            feedback_entry = {
                'features': features,
                'label': label,
                'confidence': confidence,
                'timestamp': datetime.now().isoformat()
            }
            
            # Add to buffer
            self.feedback_buffer.append(feedback_entry)
            
            # Trim buffer if too large
            if len(self.feedback_buffer) > self.buffer_size * 2:
                # Keep the most recent entries
                self.feedback_buffer = self.feedback_buffer[-self.buffer_size:]
            
            # Save buffer
            self._save_feedback_buffer()
            
            # Trigger update if threshold is reached
            if len(self.feedback_buffer) >= self.update_threshold:
                self._trigger_update()
            
            logger.info(f"Added feedback entry. Buffer size: {len(self.feedback_buffer)}")
        except Exception as e:
            logger.error(f"Error adding feedback: {str(e)}")
    
    def _trigger_update(self):
        """Trigger model update with buffered feedback"""
        try:
            if len(self.feedback_buffer) >= self.update_threshold:
                # Prepare data for training
                X_list = []
                y_list = []
                sample_weights = []
                
                for entry in self.feedback_buffer[-self.buffer_size:]:
                    # Extract features
                    features = entry['features']
                    x = [features.get(col, 0.0) for col in self.feature_columns]
                    X_list.append(x)
                    y_list.append(entry['label'])
                    sample_weights.append(entry['confidence'])
                
                X = np.array(X_list)
                y = np.array(y_list)
                weights = np.array(sample_weights)
                
                # Scale features
                if not hasattr(self.scaler, 'n_features_in_'):
                    # First time fitting
                    X_scaled = self.scaler.fit_transform(X)
                else:
                    # Partial fitting
                    X_scaled = self.scaler.transform(X)
                
                # Update model
                self.online_model.partial_fit(X_scaled, y, classes=[0, 1], sample_weight=weights)
                
                # Save updated model
                self._save_online_model()
                
                # Clear processed feedback (keep recent entries for continued learning)
                if len(self.feedback_buffer) > self.buffer_size:
                    self.feedback_buffer = self.feedback_buffer[-self.buffer_size//2:]
                    self._save_feedback_buffer()
                
                logger.info(f"Model updated with {len(X)} new samples")
        except Exception as e:
            logger.error(f"Error updating model: {str(e)}")
    
    def predict(self, features: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Make predictions using the online model
        
        Args:
            features: List of feature dictionaries
            
        Returns:
            List of predictions with probabilities
        """
        try:
            if not hasattr(self.online_model, 'coef_'):
                logger.warning("Online model not trained yet, returning empty predictions")
                return []
            
            # Prepare features
            X_list = []
            valid_features = []
            
            for feature_dict in features:
                # Check if all required features are present
                has_all_features = all(
                    feature_dict.get(key) is not None for key in self.feature_columns
                )
                if has_all_features:
                    x = [feature_dict.get(col, 0.0) for col in self.feature_columns]
                    X_list.append(x)
                    valid_features.append(feature_dict)
            
            if not X_list:
                return []
            
            X = np.array(X_list)
            X_scaled = self.scaler.transform(X)
            
            # Make predictions
            y_pred = self.online_model.predict(X_scaled)
            y_proba = self.online_model.predict_proba(X_scaled)
            
            # Format results
            results = []
            for i, feature_dict in enumerate(valid_features):
                result = {
                    'features': feature_dict,
                    'prediction': int(y_pred[i]),
                    'probability': float(y_proba[i][1]),  # Probability of positive class
                    'confidence': float(max(y_proba[i]))
                }
                results.append(result)
            
            return results
        except Exception as e:
            logger.error(f"Error making predictions: {str(e)}")
            return []
    
    def start_learning_thread(self):
        """Start background thread for continuous learning"""
        if self.is_running:
            logger.warning("Learning thread already running")
            return
        
        self.is_running = True
        self.learning_thread = threading.Thread(target=self._learning_worker, daemon=True)
        self.learning_thread.start()
        logger.info("Online learning thread started")
    
    def stop_learning_thread(self):
        """Stop background thread for continuous learning"""
        if not self.is_running:
            logger.warning("Learning thread not running")
            return
        
        self.is_running = False
        if self.learning_thread:
            self.learning_thread.join(timeout=5)
        logger.info("Online learning thread stopped")
    
    def _learning_worker(self):
        """Background worker for processing feedback"""
        while self.is_running:
            try:
                # Process feedback from queue
                while not self.feedback_queue.empty():
                    feedback = self.feedback_queue.get_nowait()
                    self.add_feedback(**feedback)
                
                # Check for periodic updates
                if len(self.feedback_buffer) >= self.update_threshold:
                    self._trigger_update()
                
                # Sleep briefly
                threading.Event().wait(1)
            except queue.Empty:
                # No feedback in queue, continue
                threading.Event().wait(5)
            except Exception as e:
                logger.error(f"Error in learning worker: {str(e)}")
                threading.Event().wait(10)
    
    def get_model_status(self) -> Dict[str, Any]:
        """
        Get status information about the online learning model
        
        Returns:
            Dictionary with model status information
        """
        return {
            'model_trained': hasattr(self.online_model, 'coef_'),
            'buffer_size': len(self.feedback_buffer),
            'update_threshold': self.update_threshold,
            'feature_columns': self.feature_columns,
            'last_updated': datetime.now().isoformat() if hasattr(self.online_model, 'coef_') else None
        }