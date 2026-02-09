#!/usr/bin/env python3
"""
Phase 1 Orchestrator for Zero-Day Threat Prediction System

This module coordinates the ingestion, processing, and scoring of threat intelligence
to predict which assets are at highest risk of zero-day exploitation.
"""

import logging
import argparse
from datetime import datetime, timedelta
import json

# Import core components
from utils.config import Config
from ingestion.nvd_ingestor import NVDIngestor
from ingestion.attack_ingestor import AttackIngestor
from ingestion.epss_ingestor import EPSSIngestor
from pipeline.lakehouse import Lakehouse
from scoring.baseline_scorer import BaselineScorer

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

def main():
    """Main orchestrator function"""
    logger.info("Starting Zero-Day Threat Prediction System - Phase 1")
    
    # Parse command line arguments
    parser = argparse.ArgumentParser(description='Zero-Day Threat Prediction System')
    parser.add_argument('--config', type=str, default='config/default.yaml',
                        help='Path to configuration file')
    parser.add_argument('--days-ahead', type=int, default=7,
                        help='Number of days ahead to predict (7-30)')
    args = parser.parse_args()
    
    # Validate days-ahead parameter
    if not 7 <= args.days_ahead <= 30:
        logger.error("days-ahead must be between 7 and 30")
        return 1
    
    try:
        # Load configuration
        config = Config(args.config)
        logger.info("Configuration loaded successfully")
        
        # Initialize components
        nvd_ingestor = NVDIngestor(config)
        attack_ingestor = AttackIngestor(config)
        epss_ingestor = EPSSIngestor(config)
        lakehouse = Lakehouse(config)
        scorer = BaselineScorer(config)
        
        # Step 1: Ingest data from various sources
        logger.info("Step 1: Ingesting threat intelligence data")
        nvd_data = nvd_ingestor.ingest()
        attack_data = attack_ingestor.ingest()
        epss_data = epss_ingestor.ingest()
        
        # Step 2: Process and store data in lakehouse
        logger.info("Step 2: Processing and storing data in lakehouse")
        lakehouse.store_nvd_data(nvd_data)
        lakehouse.store_attack_data(attack_data)
        lakehouse.store_epss_data(epss_data)
        
        # Step 3: Feature engineering
        logger.info("Step 3: Engineering features for prediction")
        features = lakehouse.generate_features(args.days_ahead)
        
        # Step 4: Score vulnerabilities
        logger.info("Step 4: Scoring vulnerabilities")
        scores = scorer.score(features)
        
        # Step 5: Generate reports
        logger.info("Step 5: Generating reports")
        generate_reports(scores, args.days_ahead)
        
        logger.info("Phase 1 completed successfully")
        return 0
        
    except Exception as e:
        logger.error(f"Error in orchestrator: {str(e)}", exc_info=True)
        return 1

def generate_reports(scores, days_ahead):
    """Generate structured reports with risk scores and recommendations"""
    # Sort scores by risk (highest first)
    sorted_scores = sorted(scores, key=lambda x: x['risk_score'], reverse=True)
    
    # Create report structure
    report = {
        "generated_at": datetime.now().isoformat(),
        "prediction_window_days": days_ahead,
        "total_assets_scored": len(scores),
        "high_risk_assets": [score for score in sorted_scores if score['risk_score'] >= 0.7],
        "top_features": extract_top_features(scores),
        "recommendations": generate_recommendations(sorted_scores[:20])  # Top 20 assets
    }
    
    # Save detailed report
    with open(f"reports/threat_report_{datetime.now().strftime('%Y%m%d')}.json", "w") as f:
        json.dump(report, f, indent=2)
    
    # Print summary to console
    print("\n=== Zero-Day Threat Prediction Report ===")
    print(f"Generated at: {report['generated_at']}")
    print(f"Prediction window: {days_ahead} days")
    print(f"Total assets scored: {report['total_assets_scored']}")
    print(f"High risk assets identified: {len(report['high_risk_assets'])}")
    print("\nTop 5 High-Risk Assets:")
    for i, asset in enumerate(report['high_risk_assets'][:5]):
        print(f"  {i+1}. {asset['asset_name']} (Risk Score: {asset['risk_score']:.3f})")
        print(f"     Reason: {asset['explanation']}")
        print(f"     Recommendation: {asset['recommendation']}")
    
    print("\nTop Contributing Features:")
    for feature in report['top_features'][:5]:
        print(f"  - {feature['name']}: {feature['importance']:.3f}")

def extract_top_features(scores):
    """Extract top contributing features from scored vulnerabilities"""
    # This is a simplified implementation
    # In a real system, this would analyze feature importance from the model
    features = [
        {"name": "EPSS Score", "importance": 0.25},
        {"name": "Days Since CVE Publication", "importance": 0.20},
        {"name": "Attack Vector Complexity", "importance": 0.15},
        {"name": "Asset Criticality", "importance": 0.15},
        {"name": "Patch Availability", "importance": 0.10},
        {"name": "Exploit Availability", "importance": 0.10},
        {"name": "Vendor Advisory", "importance": 0.05}
    ]
    return features

def generate_recommendations(top_scores):
    """Generate actionable recommendations based on risk scores"""
    recommendations = []
    for score in top_scores:
        if score['risk_score'] >= 0.8:
            rec = {
                "asset": score['asset_name'],
                "priority": "CRITICAL",
                "actions": [
                    "Immediate isolation of affected systems",
                    "Deploy temporary network controls/blocking rules",
                    "Enhance logging and monitoring for related activities",
                    "Engage vendor for emergency patch/fix",
                    "Prepare incident response procedures"
                ]
            }
        elif score['risk_score'] >= 0.6:
            rec = {
                "asset": score['asset_name'],
                "priority": "HIGH",
                "actions": [
                    "Prioritize patch deployment within 48 hours",
                    "Implement compensating controls",
                    "Increase monitoring frequency",
                    "Review and update firewall rules",
                    "Coordinate with vulnerability management team"
                ]
            }
        else:
            rec = {
                "asset": score['asset_name'],
                "priority": "MEDIUM",
                "actions": [
                    "Schedule patch deployment within 30 days",
                    "Monitor threat intelligence feeds for updates",
                    "Review existing security controls",
                    "Update asset inventory and ownership information"
                ]
            }
        recommendations.append(rec)
    return recommendations

if __name__ == "__main__":
    exit(main())