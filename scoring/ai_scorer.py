"""
AI Scorer for Zero-Day Threat Prediction System

This module implements an enhanced risk scoring algorithm using machine learning techniques
to improve the accuracy of zero-day threat predictions.
"""

import logging
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, roc_auc_score
from sklearn.preprocessing import StandardScaler
import joblib
import os
from datetime import datetime
from typing import List, Dict, Any, Tuple

from utils.config import Config
from scoring.baseline_scorer import BaselineScorer
from scoring.online_learning import OnlineLearner

logger = logging.getLogger(__name__)

class AIScorer:
    """AI-based risk scorer for zero-day threat prediction using machine learning"""
    
    def __init__(self, config: Config):
        """
        Initialize the AI scorer
        
        Args:
            config: Configuration object
        """
        self.config = config
        self.model_path = config.get('scoring.model_path', 'models/ai_model.pkl')
        self.model = None
        self.scaler = StandardScaler()
        self.feature_columns = [
            'epss_score', 'days_since_publication', 'attack_complexity',
            'asset_criticality', 'patch_availability', 'exploit_availability'
        ]
        
        # Initialize baseline scorer for fallback and feature engineering
        self.baseline_scorer = BaselineScorer(config)
        
        # Initialize online learner for continuous updates
        self.online_learner = OnlineLearner(config)
        self.online_learner.start_learning_thread()
        
        # Load existing model if available
        self._load_model()
        
        logger.info("AIScorer initialized")
    
    def _load_model(self):
        """Load trained model from file if it exists"""
        try:
            if os.path.exists(self.model_path):
                model_data = joblib.load(self.model_path)
                self.model = model_data['model']
                self.scaler = model_data['scaler']
                logger.info(f"Loaded AI model from {self.model_path}")
            else:
                logger.info("No existing AI model found, will train a new one when data is available")
        except Exception as e:
            logger.error(f"Error loading AI model: {str(e)}")
            self.model = None
    
    def _save_model(self):
        """Save trained model to file"""
        try:
            # Ensure models directory exists
            models_dir = os.path.dirname(self.model_path)
            if not os.path.exists(models_dir):
                os.makedirs(models_dir)
            
            model_data = {
                'model': self.model,
                'scaler': self.scaler
            }
            joblib.dump(model_data, self.model_path)
            logger.info(f"Saved AI model to {self.model_path}")
        except Exception as e:
            logger.error(f"Error saving AI model: {str(e)}")
    
    def _prepare_features(self, features: List[Dict[str, Any]]) -> Tuple[np.ndarray, List[Dict[str, Any]]]:
        """
        Prepare features for ML model
        
        Args:
            features: List of feature dictionaries
            
        Returns:
            Tuple of (X array, filtered features)
        """
        # Filter out features with missing critical data
        valid_features = []
        for feature_dict in features:
            # Check if all required features are present
            has_all_features = all(
                feature_dict.get(key) is not None for key in self.feature_columns
            )
            if has_all_features:
                valid_features.append(feature_dict)
        
        if not valid_features:
            logger.warning("No valid features found for ML model, returning empty array")
            return np.array([]).reshape(0, len(self.feature_columns)), []
        
        # Convert to DataFrame for easier handling
        df = pd.DataFrame(valid_features)
        
        # Extract feature columns
        X = df[self.feature_columns].values
        
        # Handle any NaN or infinite values
        X = np.nan_to_num(X, nan=0.0, posinf=1.0, neginf=0.0)
        
        return X, valid_features
    
    def _enhance_features_with_ti(self, features: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Enhance features with threat intelligence data
        
        Args:
            features: List of feature dictionaries
            
        Returns:
            Enhanced features with threat intelligence
        """
        # This method would be called to enhance features with TI data
        # For now, we're just returning the features as-is since the enhancement
        # is handled in the streaming pipeline
        return features
    
    def train(self, features: List[Dict[str, Any]], labels: List[int] = None) -> Dict[str, Any]:
        """
        Train the AI model on provided features
        
        Args:
            features: List of feature dictionaries for training
            labels: Optional labels for supervised learning (1 for high risk, 0 for low risk)
                   If not provided, will use baseline scorer results as pseudo-labels
            
        Returns:
            Dictionary with training metrics
        """
        logger.info(f"Training AI model on {len(features)} samples")
        
        try:
            # Enhance features with threat intelligence data
            enhanced_features = self._enhance_features_with_ti(features)
            
            # Prepare features
            X, valid_features = self._prepare_features(enhanced_features)
            
            if len(X) == 0:
                logger.warning("No valid training data, skipping training")
                return {"status": "failed", "message": "No valid training data"}
            
            # Generate labels if not provided
            if labels is None or len(labels) != len(valid_features):
                logger.info("Generating pseudo-labels using baseline scorer")
                baseline_scores = self.baseline_scorer.score(valid_features)
                # Convert risk scores to binary labels (high risk = 1, low risk = 0)
                labels = [1 if score['risk_score'] >= 0.7 else 0 for score in baseline_scores]
            
            # Convert labels to numpy array
            y = np.array(labels)
            
            # Check if we have both classes
            unique_classes = np.unique(y)
            if len(unique_classes) < 2:
                logger.warning("Training data contains only one class, skipping training")
                return {"status": "failed", "message": "Training data contains only one class"}
            
            # Handle small datasets
            test_size = 0.2
            if len(X) < 5:
                logger.info("Small dataset detected, using all data for training")
                X_train, y_train = X, y
                X_test, y_test = X, y
            else:
                # Split data for training and validation
                X_train, X_test, y_train, y_test = train_test_split(
                    X, y, test_size=test_size, random_state=42, stratify=y
                )
            
            # Scale features
            X_train_scaled = self.scaler.fit_transform(X_train)
            X_test_scaled = self.scaler.transform(X_test)
            
            # Train Random Forest model
            self.model = RandomForestClassifier(
                n_estimators=100,
                max_depth=10,
                random_state=42,
                class_weight='balanced'
            )
            self.model.fit(X_train_scaled, y_train)
            
            # Evaluate model
            y_pred = self.model.predict(X_test_scaled)
            y_pred_proba = self.model.predict_proba(X_test_scaled)[:, 1]
            
            # Calculate metrics
            if len(unique_classes) >= 2:
                auc_score = roc_auc_score(y_test, y_pred_proba)
                report = classification_report(y_test, y_pred, output_dict=True)
            else:
                auc_score = 0.5  # Random guessing for single class
                report = {"message": "Single class in test set, no classification report available"}
            
            # Save the trained model
            self._save_model()
            
            metrics = {
                "auc_score": auc_score,
                "classification_report": report,
                "feature_importance": dict(zip(self.feature_columns, self.model.feature_importances_)),
                "training_samples": len(X_train),
                "validation_samples": len(X_test)
            }
            
            logger.info(f"Model training completed with AUC: {auc_score:.3f}")
            return {"status": "success", "metrics": metrics}
            
        except Exception as e:
            logger.error(f"Error during model training: {str(e)}")
            return {"status": "failed", "message": str(e)}
    
    def score(self, features: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Score vulnerabilities using the AI model
        
        Args:
            features: List of feature dictionaries for each asset/vulnerability
            
        Returns:
            List of scored vulnerabilities with risk scores and explanations
        """
        logger.info(f"Scoring {len(features)} vulnerabilities using AI model")
        
        # If no model is trained, fall back to baseline scorer
        if self.model is None:
            logger.warning("No AI model available, falling back to baseline scorer")
            return self.baseline_scorer.score(features)
        
        try:
            # Prepare features for ML model
            X, valid_features = self._prepare_features(features)
            
            # Score valid features with AI model
            ai_scores = []
            if len(X) > 0:
                # Scale features
                X_scaled = self.scaler.transform(X)
                
                # Get predictions and probabilities
                y_pred = self.model.predict(X_scaled)
                y_pred_proba = self.model.predict_proba(X_scaled)[:, 1]
                
                # Create AI scores
                for i, feature_dict in enumerate(valid_features):
                    ai_score = {
                        "asset_name": feature_dict.get("asset_name", "Unknown"),
                        "cve_id": feature_dict.get("cve_id", "Unknown"),
                        "risk_score": float(y_pred_proba[i]),
                        "prediction": int(y_pred[i]),
                        "confidence": float(max(self.model.predict_proba(X_scaled)[i])),
                        "explanation": self._generate_ai_explanation(feature_dict, y_pred_proba[i]),
                        "recommendation": self._generate_recommendation(y_pred_proba[i]),
                        "features": feature_dict,
                        "scoring_method": "AI"
                    }
                    ai_scores.append(ai_score)
            
            # For features that couldn't be processed by AI model, use baseline scorer
            ai_feature_ids = {(score["asset_name"], score["cve_id"]) for score in ai_scores}
            baseline_features = [
                f for f in features 
                if (f.get("asset_name", "Unknown"), f.get("cve_id", "Unknown")) not in ai_feature_ids
            ]
            
            if baseline_features:
                logger.info(f"Scoring {len(baseline_features)} features with baseline scorer")
                baseline_scores = self.baseline_scorer.score(baseline_features)
                # Mark these as baseline scored
                for score in baseline_scores:
                    score["scoring_method"] = "Baseline"
                ai_scores.extend(baseline_scores)
            
            logger.info(f"AI scoring completed: {len(ai_scores)} total scores")
            return ai_scores
            
        except Exception as e:
            logger.error(f"Error during AI scoring: {str(e)}")
            # Fall back to baseline scorer in case of error
            logger.info("Falling back to baseline scorer due to AI scoring error")
            return self.baseline_scorer.score(features)
    
    def update_model_with_feedback(self, features: Dict[str, Any], label: int, confidence: float = 1.0):
        """
        Update the model with feedback for online learning
        
        Args:
            features: Feature dictionary for the sample
            label: Ground truth label (1 for high risk, 0 for low risk)
            confidence: Confidence level in the label (0.0-1.0)
        """
        try:
            # Add feedback to online learner
            self.online_learner.add_feedback(features, label, confidence)
            logger.info("Feedback added to online learner")
        except Exception as e:
            logger.error(f"Error adding feedback to online learner: {str(e)}")
    
    def get_online_predictions(self, features: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Get predictions from the online learning model
        
        Args:
            features: List of feature dictionaries
            
        Returns:
            List of predictions from online model
        """
        try:
            return self.online_learner.predict(features)
        except Exception as e:
            logger.error(f"Error getting online predictions: {str(e)}")
            return []
    
    def _generate_ai_explanation(self, features: Dict[str, Any], risk_score: float) -> str:
        """
        Generate an explanation for the AI risk score
        
        Args:
            features: Dictionary of features for a vulnerability
            risk_score: AI calculated risk score
            
        Returns:
            Explanation string
        """
        explanations = []
        
        # Get feature importance from the model if available
        if self.model is not None:
            importances = self.model.feature_importances_
            feature_importance = dict(zip(self.feature_columns, importances))
            
            # Sort features by importance
            sorted_features = sorted(feature_importance.items(), key=lambda x: x[1], reverse=True)
            
            # Add top contributing features to explanation
            for feature_name, importance in sorted_features[:3]:  # Top 3 features
                if importance > 0.1:  # Only mention significant features
                    feature_value = features.get(feature_name, 0)
                    if feature_name == "epss_score" and feature_value > 0.7:
                        explanations.append("High EPSS score indicates high probability of exploitation")
                    elif feature_name == "days_since_publication" and feature_value < 30:
                        explanations.append("Recently disclosed vulnerability")
                    elif feature_name == "attack_complexity" and feature_value < 0.3:
                        explanations.append("Low attack complexity makes exploitation easier")
                    elif feature_name == "asset_criticality" and feature_value > 0.8:
                        explanations.append("Affects critical business asset")
                    elif feature_name == "patch_availability" and feature_value > 0.5:
                        explanations.append("No patch currently available")
                    elif feature_name == "exploit_availability" and feature_value > 0.5:
                        explanations.append("Known exploit code is publicly available")
        
        # If no specific explanations, provide a general one
        if not explanations:
            if risk_score > 0.8:
                explanations.append("AI model indicates high probability of zero-day exploitation")
            elif risk_score > 0.6:
                explanations.append("AI model indicates moderate risk of exploitation")
            elif risk_score > 0.4:
                explanations.append("AI model indicates low-moderate risk")
            else:
                explanations.append("AI model indicates low probability of exploitation")
        
        return "; ".join(explanations)
    
    def _generate_recommendation(self, risk_score: float) -> str:
        """
        Generate a recommendation based on the AI risk score
        
        Args:
            risk_score: AI calculated risk score
            
        Returns:
            Recommendation string
        """
        if risk_score >= 0.8:
            return "CRITICAL: Immediate action required. Isolate affected systems and deploy mitigations. AI model indicates high probability of exploitation."
        elif risk_score >= 0.6:
            return "HIGH: Prioritize patching within 48 hours. Implement compensating controls. AI model indicates significant risk."
        elif risk_score >= 0.4:
            return "MEDIUM: Schedule patching within 30 days. Monitor threat intelligence. AI model indicates moderate risk."
        else:
            return "LOW: Monitor for changes. Patch during regular maintenance cycles. AI model indicates low risk."