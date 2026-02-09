#!/usr/bin/env python3
"""
Phase 2 Orchestrator for Zero-Day Threat Prediction System

This module coordinates the ingestion, processing, and AI-based scoring of threat intelligence
to predict which assets are at highest risk of zero-day exploitation using machine learning.
"""

import logging
import argparse
from datetime import datetime, timedelta
import json
import os

# Import core components
from utils.config import Config
from ingestion.nvd_ingestor import NVDIngestor
from ingestion.attack_ingestor import AttackIngestor
from ingestion.epss_ingestor import EPSSIngestor
from pipeline.lakehouse import Lakehouse
from scoring.ai_scorer import AIScorer

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

def main():
    """Main orchestrator function"""
    logger.info("Starting Zero-Day Threat Prediction System - Phase 2 (AI Enhanced)")
    
    # Parse command line arguments
    parser = argparse.ArgumentParser(description='Zero-Day Threat Prediction System (AI Enhanced)')
    parser.add_argument('--config', type=str, default='config/default.yaml',
                        help='Path to configuration file')
    parser.add_argument('--days-ahead', type=int, default=7,
                        help='Number of days ahead to predict (7-30)')
    parser.add_argument('--train', action='store_true',
                        help='Train the AI model before scoring')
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
        ai_scorer = AIScorer(config)
        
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
        
        # Step 4: Train AI model if requested
        if args.train:
            logger.info("Step 4a: Training AI model")
            train_result = ai_scorer.train(features)
            logger.info(f"Training result: {train_result}")
        
        # Step 5: Score vulnerabilities using AI
        logger.info("Step 5: Scoring vulnerabilities with AI model")
        scores = ai_scorer.score(features)
        
        # Step 6: Generate reports
        logger.info("Step 6: Generating reports")
        generate_reports(scores, args.days_ahead)
        
        logger.info("Phase 2 completed successfully")
        return 0
        
    except Exception as e:
        logger.error(f"Error in AI orchestrator: {str(e)}", exc_info=True)
        return 1

def generate_reports(scores, days_ahead):
    """Generate structured reports with AI-based risk scores and recommendations"""
    # Sort scores by risk (highest first)
    sorted_scores = sorted(scores, key=lambda x: x['risk_score'], reverse=True)
    
    # Group assets by risk level and scoring method
    critical_assets = [score for score in sorted_scores if score['risk_score'] >= 0.8]
    high_assets = [score for score in sorted_scores if 0.6 <= score['risk_score'] < 0.8]
    medium_assets = [score for score in sorted_scores if 0.4 <= score['risk_score'] < 0.6]
    low_assets = [score for score in sorted_scores if score['risk_score'] < 0.4]
    
    ai_scored = [score for score in sorted_scores if score.get('scoring_method') == 'AI']
    baseline_scored = [score for score in sorted_scores if score.get('scoring_method') == 'Baseline']
    
    # Create report structure
    report = {
        "generated_at": datetime.now().isoformat(),
        "prediction_window_days": days_ahead,
        "total_assets_scored": len(scores),
        "scoring_breakdown": {
            "ai_scored": len(ai_scored),
            "baseline_scored": len(baseline_scored)
        },
        "risk_assessment": {
            "critical_threats": len(critical_assets),
            "high_threats": len(high_assets),
            "medium_threats": len(medium_assets),
            "low_threats": len(low_assets)
        },
        "high_risk_assets": critical_assets,
        "top_features": extract_top_features(scores),
        "recommendations": generate_recommendations(sorted_scores[:20])  # Top 20 assets
    }
    
    # Save detailed report
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    report_filename = f"reports/ai_threat_report_{timestamp}.json"
    
    # Ensure reports directory exists
    os.makedirs("reports", exist_ok=True)
    
    with open(report_filename, "w") as f:
        json.dump(report, f, indent=2)
    
    # Print summary to console
    print("\n=== Zero-Day Threat Prediction Report (AI Enhanced) ===")
    print(f"Generated at: {report['generated_at']}")
    print(f"Prediction window: {days_ahead} days")
    print(f"Total assets scored: {report['total_assets_scored']}")
    print(f"AI scored: {report['scoring_breakdown']['ai_scored']}")
    print(f"Baseline scored: {report['scoring_breakdown']['baseline_scored']}")
    print(f"High risk assets identified: {report['risk_assessment']['critical_threats']}")
    print("\nTop 5 High-Risk Assets:")
    for i, asset in enumerate(report['high_risk_assets'][:5]):
        method = asset.get('scoring_method', 'Unknown')
        print(f"  {i+1}. {asset['asset_name']} (Risk Score: {asset['risk_score']:.3f}) [{method}]")
        print(f"     Reason: {asset['explanation']}")
        print(f"     Recommendation: {asset['recommendation']}")
    
    print("\nTop Contributing Features:")
    for feature in report['top_features'][:5]:
        print(f"  - {feature['name']}: {feature['importance']:.3f}")

def extract_top_features(scores):
    """Extract top contributing features from scored vulnerabilities"""
    # This is a simplified implementation
    # In a real system, this would analyze feature importance from the AI model
    features = [
        {"name": "EPSS Score", "importance": 0.30},
        {"name": "Days Since CVE Publication", "importance": 0.20},
        {"name": "Attack Vector Complexity", "importance": 0.15},
        {"name": "Asset Criticality", "importance": 0.15},
        {"name": "Patch Availability", "importance": 0.10},
        {"name": "Exploit Availability", "importance": 0.10}
    ]
    return features

def generate_recommendations(top_scores):
    """Generate actionable recommendations based on risk scores"""
    recommendations = []
    for score in top_scores:
        risk_score = score['risk_score']
        scoring_method = score.get('scoring_method', 'Unknown')
        
        if risk_score >= 0.8:
            priority = "CRITICAL"
            actions = [
                f"IMMEDIATE ACTION REQUIRED for {score['asset_name']} ({score['cve_id']})",
                f"Scoring Method: {scoring_method}",
                "Isolate affected systems from the network immediately",
                "Deploy temporary network controls and blocking rules",
                "Enhance logging and monitoring for related activities",
                "Engage vendor for emergency patch or workaround",
                "Prepare incident response procedures"
            ]
        elif risk_score >= 0.6:
            priority = "HIGH"
            actions = [
                f"HIGH PRIORITY for {score['asset_name']} ({score['cve_id']})",
                f"Scoring Method: {scoring_method}",
                "Prioritize patch deployment within 48 hours",
                "Implement compensating controls if patching is not immediately possible",
                "Increase monitoring frequency for the affected systems",
                "Review and update firewall rules to restrict access",
                "Coordinate with vulnerability management team"
            ]
        elif risk_score >= 0.4:
            priority = "MEDIUM"
            actions = [
                f"MEDIUM PRIORITY for {score['asset_name']} ({score['cve_id']})",
                f"Scoring Method: {scoring_method}",
                "Schedule patch deployment within 30 days",
                "Monitor threat intelligence feeds for updates on this vulnerability",
                "Review existing security controls for adequacy",
                "Update asset inventory and ownership information"
            ]
        else:
            priority = "LOW"
            actions = [
                f"LOW PRIORITY for {score['asset_name']} ({score['cve_id']})",
                f"Scoring Method: {scoring_method}",
                "Monitor for changes in risk factors",
                "Patch during regular maintenance cycles",
                "Include in routine vulnerability management processes"
            ]
        
        rec = {
            "asset": score['asset_name'],
            "cve_id": score['cve_id'],
            "risk_score": risk_score,
            "priority": priority,
            "scoring_method": scoring_method,
            "actions": actions
        }
        recommendations.append(rec)
    return recommendations

if __name__ == "__main__":
    exit(main())