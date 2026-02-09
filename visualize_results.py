#!/usr/bin/env python3
"""
Visualization script for Zero-Day Threat Prediction System

This script generates a visualization of the risk scores from the latest analysis.
"""

import sys
import os
import matplotlib.pyplot as plt
import numpy as np
import json
from datetime import datetime

# Add the project root to the Python path
sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

from utils.config import Config
from pipeline.lakehouse import Lakehouse
from scoring.baseline_scorer import BaselineScorer

def main():
    """Generate a visualization of the risk scores"""
    print("Generating visualization of zero-day threat predictions...")
    
    try:
        # Load configuration
        config = Config()
        
        # Initialize components
        lakehouse = Lakehouse(config)
        scorer = BaselineScorer(config)
        
        # Generate features from real data
        features = lakehouse.generate_features(7)  # 7-day prediction window
        
        if not features:
            print("No features available for visualization. Please run an analysis first.")
            return
        
        # Score the vulnerabilities
        scores = scorer.score(features)
        
        # Sort by risk score (highest first)
        scores.sort(key=lambda x: x['risk_score'], reverse=True)
        
        # Take only top 20 for better visualization
        scores = scores[:20]
        
        if not scores:
            print("No scores available for visualization.")
            return
        
        # Extract data for plotting
        asset_names = [score['asset_name'] for score in scores]
        risk_scores = [score['risk_score'] for score in scores]
        risk_levels = [get_risk_level(score['risk_score']) for score in scores]
        
        # Create the plot
        fig, ax = plt.subplots(figsize=(12, 6))
        
        # Create bar chart
        bars = ax.bar(range(len(asset_names)), risk_scores, color=get_colors(risk_levels))
        
        # Customize the plot
        ax.set_xlabel('Assets')
        ax.set_ylabel('Risk Score')
        ax.set_title('Zero-Day Threat Prediction - Risk Scores by Asset')
        ax.set_xticks(range(len(asset_names)))
        ax.set_xticklabels(asset_names, rotation=45, ha='right')
        ax.set_ylim(0, 1.0)
        
        # Add a horizontal line for risk thresholds
        ax.axhline(y=0.8, color='red', linestyle='--', alpha=0.7, label='Critical Threshold')
        ax.axhline(y=0.6, color='orange', linestyle='--', alpha=0.7, label='High Threshold')
        ax.axhline(y=0.4, color='yellow', linestyle='--', alpha=0.7, label='Medium Threshold')
        
        # Add value labels on bars
        for i, (bar, score) in enumerate(zip(bars, risk_scores)):
            ax.text(bar.get_x() + bar.get_width()/2, bar.get_height() + 0.01,
                    f'{score:.2f}', ha='center', va='bottom')
        
        # Add legend
        ax.legend()
        
        # Adjust layout to prevent label cutoff
        plt.tight_layout()
        
        # Save the plot
        plt.savefig('reports/risk_scores_visualization.png', dpi=300, bbox_inches='tight')
        print("Visualization saved to reports/risk_scores_visualization.png")
        
        # Show the plot
        plt.show()
        
    except Exception as e:
        print(f"Error generating visualization: {str(e)}")
        print("Please ensure you have run an analysis first.")

def get_risk_level(score):
    """Convert numeric risk score to categorical level"""
    if score >= 0.8:
        return "CRITICAL"
    elif score >= 0.6:
        return "HIGH"
    elif score >= 0.4:
        return "MEDIUM"
    else:
        return "LOW"

def get_colors(risk_levels):
    """Get colors for each risk level"""
    color_map = {
        "CRITICAL": "red",
        "HIGH": "orange",
        "MEDIUM": "yellow",
        "LOW": "green"
    }
    return [color_map[level] for level in risk_levels]

if __name__ == "__main__":
    main()