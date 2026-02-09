"""
Web Interface for Zero-Day Threat Prediction System

This module provides a web-based GUI for the Zero-Day Threat Prediction System.
"""

from flask import Flask, render_template, request, jsonify
from flask_socketio import SocketIO, emit
import os
import sys
import json
import logging
import yaml
from datetime import datetime
import threading
import time

# Add the project root to the Python path
sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

from utils.config import Config
from scoring.baseline_scorer import BaselineScorer
from scoring.ai_scorer import AIScorer
from pipeline.lakehouse import Lakehouse
from ingestion.nvd_ingestor import NVDIngestor
from ingestion.attack_ingestor import AttackIngestor
from ingestion.epss_ingestor import EPSSIngestor
from pipeline.streaming_pipeline import StreamingPipeline

# Set up logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = Flask(__name__, template_folder='templates')
import secrets
app.config['SECRET_KEY'] = os.environ.get('FLASK_SECRET_KEY', secrets.token_hex(32))
socketio = SocketIO(app, cors_allowed_origins="*")

# Global variables to store results
latest_results = None
latest_report = None
scoring_method = "baseline"  # Default to baseline
streaming_pipeline = None  # Streaming pipeline instance
pipeline_thread = None  # Thread for running the pipeline

def start_streaming_pipeline():
    """Start the streaming pipeline in a separate thread"""
    global streaming_pipeline, pipeline_thread
    
    if streaming_pipeline is None:
        streaming_pipeline = StreamingPipeline()
        streaming_pipeline.start()
        logger.info("Streaming pipeline started")
    else:
        logger.info("Streaming pipeline already running")

def stop_streaming_pipeline():
    """Stop the streaming pipeline"""
    global streaming_pipeline
    
    if streaming_pipeline:
        try:
            streaming_pipeline.stop()
            streaming_pipeline = None
            logger.info("Streaming pipeline stopped")
        except KeyboardInterrupt:
            logger.warning("Interrupted while stopping streaming pipeline")
            streaming_pipeline = None
        except Exception as e:
            logger.error(f"Error stopping streaming pipeline: {str(e)}")
            streaming_pipeline = None

@app.route('/')
def index():
    """Main dashboard page"""
    return render_template('index.html')

@app.route('/dashboard')
def dashboard():
    """Dashboard with threat predictions"""
    global latest_results, latest_report, scoring_method
    
    return render_template('dashboard.html', 
                          results=latest_results, 
                          report=latest_report,
                          scoring_method=scoring_method)

@app.route('/streaming')
def streaming_dashboard():
    """Live streaming dashboard"""
    return render_template('streaming.html')

@app.route('/run_analysis', methods=['POST'])
def run_analysis():
    """Run the threat prediction analysis"""
    global latest_results, latest_report, scoring_method
    
    try:
        # Get parameters from the request
        days_ahead = int(request.form.get('days_ahead', 7))
        scoring_method = request.form.get('scoring_method', 'baseline')
        
        # Run the actual analysis pipeline
        results = run_full_analysis(days_ahead, scoring_method)
        
        # Store results
        latest_results = results.get('scores', [])
        latest_report = results.get('report', {})
        
        # Save report to file
        save_report_to_file(latest_report, scoring_method)
        
        # Return success response
        return jsonify({
            'status': 'success',
            'message': f'Analysis completed for {days_ahead}-day prediction window using {scoring_method} scoring',
            'results': latest_results,
            'report': latest_report,
            'scoring_method': scoring_method
        })
    except ValueError as e:
        error_msg = f"Invalid input parameter: {str(e)}"
        logger.error(error_msg)
        return jsonify({
            'status': 'error',
            'message': error_msg
        }), 400
    except Exception as e:
        error_msg = f"Error running analysis: {str(e)}"
        logger.error(error_msg)
        logger.exception("Full traceback:")
        return jsonify({
            'status': 'error',
            'message': error_msg
        }), 500

def run_full_analysis(days_ahead=7, method="baseline"):
    """Run the full threat prediction analysis pipeline"""
    try:
        # Load configuration
        config = Config()
        
        # Initialize components
        nvd_ingestor = NVDIngestor(config)
        attack_ingestor = AttackIngestor(config)
        epss_ingestor = EPSSIngestor(config)
        lakehouse = Lakehouse(config)
        
        # Choose scorer based on method
        if method == "ai":
            scorer = AIScorer(config)
            logger.info("Using AI scorer for analysis")
        else:
            scorer = BaselineScorer(config)
            logger.info("Using baseline scorer for analysis")
        
        # Step 1: Ingest data from various sources
        logger.info("Starting data ingestion...")
        nvd_data = nvd_ingestor.ingest()
        logger.info(f"NVD data ingestion complete. Found {nvd_data.get('totalResults', 0)} records.")
        
        attack_data = attack_ingestor.ingest()
        logger.info(f"ATT&CK data ingestion complete. Found {len(attack_data.get('objects', []))} objects.")
        
        epss_data = epss_ingestor.ingest()
        logger.info(f"EPSS data ingestion complete. Found {len(epss_data)} records.")
        
        # Step 2: Process and store data in lakehouse
        logger.info("Storing data in lakehouse...")
        lakehouse.store_nvd_data(nvd_data)
        lakehouse.store_attack_data(attack_data)
        lakehouse.store_epss_data(epss_data)
        
        # Step 3: Feature engineering
        logger.info("Generating features...")
        features = lakehouse.generate_features(days_ahead)
        logger.info(f"Feature generation complete. Generated {len(features)} feature records.")
        
        # Step 4: Score vulnerabilities
        logger.info("Scoring vulnerabilities...")
        scores = scorer.score(features)
        logger.info(f"Scoring complete. Scored {len(scores)} vulnerabilities.")
        
        # Step 5: Generate report
        logger.info("Generating report...")
        report = generate_report(scores, days_ahead, method)
        logger.info("Report generation complete.")
        
        return {
            'scores': scores,
            'report': report,
            'method': method
        }
    except Exception as e:
        logger.error(f"Error in analysis pipeline: {str(e)}")
        raise Exception(f"Error in analysis pipeline: {str(e)}")

def generate_report(scores, days_ahead, method):
    """Generate structured reports with risk scores and recommendations"""
    # Sort scores by risk (highest first)
    sorted_scores = sorted(scores, key=lambda x: x['risk_score'], reverse=True)
    
    # Group assets by risk level
    critical_assets = [score for score in sorted_scores if score['risk_score'] >= 0.8]
    high_assets = [score for score in sorted_scores if 0.6 <= score['risk_score'] < 0.8]
    medium_assets = [score for score in sorted_scores if 0.4 <= score['risk_score'] < 0.6]
    low_assets = [score for score in sorted_scores if score['risk_score'] < 0.4]
    
    # Create detailed report structure
    report = {
        "report_metadata": {
            "generated_at": datetime.now().isoformat(),
            "prediction_window_days": days_ahead,
            "scoring_method": method,
            "total_assets_scored": len(scores),
            "summary": {
                "critical_threats": len(critical_assets),
                "high_threats": len(high_assets),
                "medium_threats": len(medium_assets),
                "low_threats": len(low_assets)
            }
        },
        "risk_assessment": {
            "critical_risks": critical_assets,
            "high_risks": high_assets,
            "medium_risks": medium_assets,
            "low_risks": low_assets
        },
        "top_features": extract_top_features(scores),
        "detailed_findings": create_detailed_findings(sorted_scores),
        "executive_summary": generate_executive_summary(critical_assets, high_assets, days_ahead),
        "recommendations": generate_detailed_recommendations(sorted_scores[:20])  # Top 20 assets
    }
    
    return report

def create_detailed_findings(scores):
    """Create detailed findings with additional context"""
    findings = []
    for score in scores[:50]:  # Limit to top 50 for detailed findings
        finding = {
            "asset_name": score.get("asset_name", "Unknown"),
            "cve_id": score.get("cve_id", "Unknown"),
            "risk_score": round(score.get("risk_score", 0), 4),
            "risk_level": get_risk_level(score.get("risk_score", 0)),
            "scoring_method": score.get("scoring_method", "Unknown"),
            "explanation": score.get("explanation", "No explanation available"),
            "recommendation": score.get("recommendation", "No recommendation available"),
            "key_factors": extract_key_factors(score.get("features", {})),
            "asset_details": {
                "type": score.get("features", {}).get("asset_type", "Unknown"),
                "criticality": score.get("features", {}).get("asset_criticality", 0)
            }
        }
        findings.append(finding)
    return findings

def extract_key_factors(features):
    """Extract key factors that contributed to the risk score"""
    factors = []
    
    if features.get("epss_score", 0) > 0.5:
        factors.append(f"High EPSS Score ({features.get('epss_score', 0)}) - Indicates high probability of exploitation")
    
    if features.get("days_since_publication", 0) < 30:
        factors.append(f"Recently Published ({features.get('days_since_publication', 0)} days) - New vulnerabilities are often targeted")
    
    if features.get("attack_complexity", 1.0) < 0.3:
        factors.append("Low Attack Complexity - Easier to exploit")
    
    if features.get("asset_criticality", 0.5) > 0.8:
        factors.append("High Asset Criticality - Critical business asset")
    
    if features.get("patch_availability", 1.0) == 1.0:
        factors.append("No Patch Available - Cannot be remediated immediately")
    
    if features.get("exploit_availability", 0.0) == 1.0:
        factors.append("Public Exploit Available - Active exploitation likely")
    
    return factors if factors else ["No significant risk factors identified"]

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

def generate_executive_summary(critical_assets, high_assets, days_ahead):
    """Generate an executive summary for the report"""
    total_critical = len(critical_assets)
    total_high = len(high_assets)
    
    summary = {
        "timeframe": f"{days_ahead}-day prediction window",
        "critical_threats_count": total_critical,
        "high_threats_count": total_high,
        "risk_assessment": "High" if total_critical > 0 else "Moderate" if total_high > 0 else "Low",
        "top_threats": [
            {
                "asset": asset.get("asset_name", "Unknown"),
                "cve": asset.get("cve_id", "Unknown"),
                "risk_score": round(asset.get("risk_score", 0), 4),
                "scoring_method": asset.get("scoring_method", "Unknown")
            }
            for asset in critical_assets[:5]  # Top 5 critical threats
        ]
    }
    
    return summary

def generate_detailed_recommendations(top_scores):
    """Generate detailed, actionable recommendations based on risk scores"""
    recommendations = []
    for score in top_scores:
        risk_score = score.get("risk_score", 0)
        asset_name = score.get("asset_name", "Unknown")
        cve_id = score.get("cve_id", "Unknown")
        scoring_method = score.get("scoring_method", "Unknown")
        
        if risk_score >= 0.8:
            priority = "CRITICAL"
            actions = [
                f"IMMEDIATE ACTION REQUIRED for {asset_name} ({cve_id})",
                f"Scoring Method: {scoring_method}",
                "Isolate affected systems from the network immediately",
                "Deploy temporary network controls and blocking rules",
                "Enhance logging and monitoring for related activities",
                "Engage vendor for emergency patch or workaround",
                "Prepare incident response procedures",
                "Notify stakeholders and management"
            ]
        elif risk_score >= 0.6:
            priority = "HIGH"
            actions = [
                f"HIGH PRIORITY for {asset_name} ({cve_id})",
                f"Scoring Method: {scoring_method}",
                "Prioritize patch deployment within 48 hours",
                "Implement compensating controls if patching is not immediately possible",
                "Increase monitoring frequency for the affected systems",
                "Review and update firewall rules to restrict access",
                "Coordinate with vulnerability management team",
                "Prepare rollback plan in case of issues"
            ]
        elif risk_score >= 0.4:
            priority = "MEDIUM"
            actions = [
                f"MEDIUM PRIORITY for {asset_name} ({cve_id})",
                f"Scoring Method: {scoring_method}",
                "Schedule patch deployment within 30 days",
                "Monitor threat intelligence feeds for updates on this vulnerability",
                "Review existing security controls for adequacy",
                "Update asset inventory and ownership information",
                "Plan for next maintenance window deployment"
            ]
        else:
            priority = "LOW"
            actions = [
                f"LOW PRIORITY for {asset_name} ({cve_id})",
                f"Scoring Method: {scoring_method}",
                "Monitor for changes in risk factors",
                "Patch during regular maintenance cycles",
                "Include in routine vulnerability management processes",
                "Review during next quarterly security assessment"
            ]
        
        rec = {
            "asset": asset_name,
            "cve_id": cve_id,
            "risk_score": round(risk_score, 4),
            "risk_level": get_risk_level(risk_score),
            "scoring_method": scoring_method,
            "priority": priority,
            "actions": actions
        }
        recommendations.append(rec)
    return recommendations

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

def save_report_to_file(report, method="baseline"):
    """Save the report to JSON and text files"""
    try:
        # Ensure reports directory exists
        reports_dir = "reports"
        if not os.path.exists(reports_dir):
            os.makedirs(reports_dir)
        
        # Generate filename with timestamp and method
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        method_suffix = "ai" if method == "ai" else "baseline"
        filename_json = f"threat_report_{timestamp}_{method_suffix}.json"
        filename_txt = f"threat_report_{timestamp}_{method_suffix}.txt"
        filepath_json = os.path.join(reports_dir, filename_json)
        filepath_txt = os.path.join(reports_dir, filename_txt)
        
        # Save report to JSON file
        with open(filepath_json, 'w') as f:
            json.dump(report, f, indent=2)
        
        # Save report to human-readable text file
        with open(filepath_txt, 'w') as f:
            f.write(generate_text_report(report))
        
        print(f"Report saved to {filepath_json} and {filepath_txt}")
    except Exception as e:
        print(f"Error saving report to file: {str(e)}")

def generate_text_report(report):
    """Generate a human-readable text version of the report"""
    text_report = []
    
    # Report header
    text_report.append("=" * 80)
    text_report.append("ZERO-DAY THREAT PREDICTION REPORT")
    text_report.append("=" * 80)
    text_report.append(f"Generated At: {report['report_metadata']['generated_at']}")
    text_report.append(f"Prediction Window: {report['report_metadata']['prediction_window_days']} days")
    text_report.append(f"Scoring Method: {report['report_metadata']['scoring_method']}")
    text_report.append(f"Total Assets Scored: {report['report_metadata']['total_assets_scored']}")
    text_report.append("")
    
    # Executive Summary
    text_report.append("EXECUTIVE SUMMARY")
    text_report.append("-" * 30)
    text_report.append(f"Overall Risk Assessment: {report['executive_summary']['risk_assessment']}")
    text_report.append(f"Critical Threats: {report['report_metadata']['summary']['critical_threats']}")
    text_report.append(f"High Threats: {report['report_metadata']['summary']['high_threats']}")
    text_report.append(f"Medium Threats: {report['report_metadata']['summary']['medium_threats']}")
    text_report.append(f"Low Threats: {report['report_metadata']['summary']['low_threats']}")
    text_report.append("")
    
    # Top Critical Threats
    text_report.append("TOP CRITICAL THREATS")
    text_report.append("-" * 30)
    if report['risk_assessment']['critical_risks']:
        for i, asset in enumerate(report['risk_assessment']['critical_risks'][:10], 1):
            text_report.append(f"{i}. Asset: {asset.get('asset_name', 'N/A')}")
            text_report.append(f"   CVE ID: {asset.get('cve_id', 'N/A')}")
            text_report.append(f"   Risk Score: {asset.get('risk_score', 'N/A')}")
            text_report.append(f"   Scoring Method: {asset.get('scoring_method', 'N/A')}")
            text_report.append(f"   Explanation: {asset.get('explanation', 'N/A')}")
            text_report.append(f"   Recommendation: {asset.get('recommendation', 'N/A')}")
            text_report.append("")
    else:
        text_report.append("No critical threats identified.")
        text_report.append("")
    
    # Detailed Findings
    text_report.append("DETAILED FINDINGS (Top 20)")
    text_report.append("-" * 30)
    if report['detailed_findings']:
        for i, finding in enumerate(report['detailed_findings'][:20], 1):
            text_report.append(f"{i}. Asset: {finding.get('asset_name', 'N/A')}")
            text_report.append(f"   CVE ID: {finding.get('cve_id', 'N/A')}")
            text_report.append(f"   Risk Level: {finding.get('risk_level', 'N/A')}")
            text_report.append(f"   Risk Score: {finding.get('risk_score', 'N/A')}")
            text_report.append(f"   Scoring Method: {finding.get('scoring_method', 'N/A')}")
            text_report.append(f"   Asset Type: {finding.get('asset_details', {}).get('type', 'N/A')}")
            text_report.append(f"   Asset Criticality: {finding.get('asset_details', {}).get('criticality', 'N/A')}")
            text_report.append("   Key Risk Factors:")
            for factor in finding.get('key_factors', ['No significant factors']):
                text_report.append(f"     - {factor}")
            text_report.append("")
    else:
        text_report.append("No detailed findings available.")
        text_report.append("")
    
    # Top Features
    text_report.append("TOP RISK FACTORS")
    text_report.append("-" * 30)
    if report['top_features']:
        for feature in report['top_features']:
            importance = feature.get('importance', 0) * 100
            text_report.append(f"- {feature.get('name', 'N/A')}: {importance:.1f}% importance")
        text_report.append("")
    else:
        text_report.append("No feature data available.")
        text_report.append("")
    
    # Recommendations
    text_report.append("DETAILED RECOMMENDATIONS")
    text_report.append("-" * 30)
    if report['recommendations']:
        for i, rec in enumerate(report['recommendations'][:15], 1):
            text_report.append(f"{i}. Asset: {rec.get('asset', 'N/A')} - {rec.get('cve_id', 'N/A')}")
            text_report.append(f"   Risk Level: {rec.get('risk_level', 'N/A')} ({rec.get('risk_score', 'N/A')})")
            text_report.append(f"   Scoring Method: {rec.get('scoring_method', 'N/A')}")
            text_report.append(f"   Priority: {rec.get('priority', 'N/A')}")
            text_report.append("   Recommended Actions:")
            for action in rec.get('actions', []):
                text_report.append(f"     - {action}")
            text_report.append("")
    else:
        text_report.append("No recommendations available.")
        text_report.append("")
    
    # Report footer
    text_report.append("=" * 80)
    text_report.append("END OF REPORT")
    text_report.append("=" * 80)
    
    return "\n".join(text_report)

@app.route('/api/results')
def api_results():
    """API endpoint to get latest results"""
    global latest_results, latest_report, scoring_method
    
    return jsonify({
        'results': latest_results,
        'report': latest_report,
        'scoring_method': scoring_method
    })

@app.route('/settings')
def settings():
    """Settings page"""
    return render_template('settings.html')

@app.route('/api/settings', methods=['GET'])
def get_settings():
    """API endpoint to get current settings"""
    try:
        # Check if user settings file exists
        user_config_path = 'config/user_settings.yaml'
        if os.path.exists(user_config_path):
            # Load user settings
            config = Config(user_config_path)
        else:
            # Load default settings
            config = Config()
        
        settings = {
            'prediction_window': config.get('settings.prediction_window', 7),
            'confidence_threshold': config.get('settings.confidence_threshold', 70),
            'scoring_method': config.get('settings.scoring_method', 'baseline'),
            'auto_refresh': config.get('settings.auto_refresh', 60),
            'notification_email': config.get('settings.notification_email', ''),
            'data_sources': {
                'nvd': config.get('settings.data_sources.nvd', True),
                'attack': config.get('settings.data_sources.attack', True),
                'epss': config.get('settings.data_sources.epss', True),
                'virustotal': config.get('data_sources.virustotal.enabled', False),
                'alienvault_otx': config.get('data_sources.alienvault_otx.enabled', False),
                'ibm_xforce': config.get('data_sources.ibm_xforce.enabled', False)
            },
            'threat_intel_keys': {
                'virustotal_api_key': config.get('data_sources.virustotal.api_key', ''),
                'alienvault_otx_api_key': config.get('data_sources.alienvault_otx.api_key', ''),
                'ibm_xforce_api_key': config.get('data_sources.ibm_xforce.api_key', ''),
                'ibm_xforce_api_password': config.get('data_sources.ibm_xforce.api_password', '')
            },
            'social_media': {
                'enabled': config.get('social_media.enabled', False),
                'twitter_bearer_token': config.get('social_media.twitter.bearer_token', ''),
                'reddit_client_id': config.get('social_media.reddit.client_id', ''),
                'reddit_client_secret': config.get('social_media.reddit.client_secret', '')
            },
            'dark_web': {
                'enabled': config.get('dark_web.enabled', False),
                'tor_proxy': config.get('dark_web.tor_proxy', 'socks5://127.0.0.1:9050')
            },
            'internal_telemetry': {
                'siem_enabled': config.get('internal_telemetry.siem.enabled', False),
                'siem_host': config.get('internal_telemetry.siem.host', 'localhost'),
                'siem_port': config.get('internal_telemetry.siem.port', 514),
                'edr_enabled': config.get('internal_telemetry.edr.enabled', False),
                'edr_api_url': config.get('internal_telemetry.edr.api_url', ''),
                'edr_api_key': config.get('internal_telemetry.edr.api_key', ''),
                'network_enabled': config.get('internal_telemetry.network.enabled', False),
                'network_host': config.get('internal_telemetry.network.host', 'localhost'),
                'network_port': config.get('internal_telemetry.network.port', 9000)
            },
            'anomaly_detection': {
                'enabled': config.get('anomaly_detection.enabled', True),
                'contamination': config.get('anomaly_detection.contamination', 0.1)
            },
            'soar': {
                'enabled': config.get('soar.enabled', False),
                'platform': config.get('soar.platform', 'splunk_phantom'),
                'api_url': config.get('soar.api_url', ''),
                'api_key': config.get('soar.api_key', '')
            },
            'kafka': {
                'enabled': config.get('kafka.enabled', False),
                'bootstrap_servers': config.get('kafka.bootstrap_servers', 'localhost:9092'),
                'topic_prefix': config.get('kafka.topic_prefix', 'zero_day_threats')
            }
        }
        return jsonify(settings)
    except Exception as e:
        logger.error(f"Error getting settings: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/settings', methods=['POST'])
def save_settings():
    """API endpoint to save settings"""
    try:
        # Get JSON data from request
        data = request.get_json()
        
        # Validate input data
        if not data:
            return jsonify({'error': 'No data provided'}), 400
        
        # Validate prediction window
        prediction_window = data.get('prediction_window', 7)
        if not isinstance(prediction_window, int) or not (7 <= prediction_window <= 30):
            return jsonify({'error': 'Prediction window must be an integer between 7 and 30'}), 400
        
        # Validate confidence threshold
        confidence_threshold = data.get('confidence_threshold', 70)
        if not isinstance(confidence_threshold, int) or not (0 <= confidence_threshold <= 100):
            return jsonify({'error': 'Confidence threshold must be an integer between 0 and 100'}), 400
        
        # Validate scoring method
        scoring_method = data.get('scoring_method', 'baseline')
        if scoring_method not in ['baseline', 'ai']:
            return jsonify({'error': 'Scoring method must be either "baseline" or "ai"'}), 400
        
        # Validate auto refresh
        auto_refresh = data.get('auto_refresh', 60)
        if not isinstance(auto_refresh, int) or auto_refresh < 0:
            return jsonify({'error': 'Auto refresh must be a non-negative integer'}), 400
        
        # Validate email if provided
        notification_email = data.get('notification_email', '')
        if notification_email and '@' not in notification_email:
            return jsonify({'error': 'Invalid email format'}), 400
        
        # Validate data sources
        data_sources = data.get('data_sources', {})
        if not isinstance(data_sources, dict):
            return jsonify({'error': 'Data sources must be an object'}), 400
        
        # Validate threat intel keys
        threat_intel_keys = data.get('threat_intel_keys', {})
        if not isinstance(threat_intel_keys, dict):
            return jsonify({'error': 'Threat intel keys must be an object'}), 400
        
        # Validate social media settings
        social_media = data.get('social_media', {})
        if not isinstance(social_media, dict):
            return jsonify({'error': 'Social media settings must be an object'}), 400
        
        # Validate dark web settings
        dark_web = data.get('dark_web', {})
        if not isinstance(dark_web, dict):
            return jsonify({'error': 'Dark web settings must be an object'}), 400
        
        # Validate internal telemetry settings
        internal_telemetry = data.get('internal_telemetry', {})
        if not isinstance(internal_telemetry, dict):
            return jsonify({'error': 'Internal telemetry settings must be an object'}), 400
        
        # Validate anomaly detection settings
        anomaly_detection = data.get('anomaly_detection', {})
        if not isinstance(anomaly_detection, dict):
            return jsonify({'error': 'Anomaly detection settings must be an object'}), 400
        
        # Validate SOAR settings
        soar = data.get('soar', {})
        if not isinstance(soar, dict):
            return jsonify({'error': 'SOAR settings must be an object'}), 400
        
        # Validate Kafka settings
        kafka = data.get('kafka', {})
        if not isinstance(kafka, dict):
            return jsonify({'error': 'Kafka settings must be an object'}), 400
        
        # Load current config
        config = Config()
        
        # Save settings to config
        config.set('settings.prediction_window', prediction_window)
        config.set('settings.confidence_threshold', confidence_threshold)
        config.set('settings.scoring_method', scoring_method)
        config.set('settings.auto_refresh', auto_refresh)
        config.set('settings.notification_email', notification_email)
        config.set('settings.data_sources.nvd', data_sources.get('nvd', True))
        config.set('settings.data_sources.attack', data_sources.get('attack', True))
        config.set('settings.data_sources.epss', data_sources.get('epss', True))
        config.set('data_sources.virustotal.enabled', data_sources.get('virustotal', False))
        config.set('data_sources.alienvault_otx.enabled', data_sources.get('alienvault_otx', False))
        config.set('data_sources.ibm_xforce.enabled', data_sources.get('ibm_xforce', False))
        config.set('data_sources.virustotal.api_key', threat_intel_keys.get('virustotal_api_key', ''))
        config.set('data_sources.alienvault_otx.api_key', threat_intel_keys.get('alienvault_otx_api_key', ''))
        config.set('data_sources.ibm_xforce.api_key', threat_intel_keys.get('ibm_xforce_api_key', ''))
        config.set('data_sources.ibm_xforce.api_password', threat_intel_keys.get('ibm_xforce_api_password', ''))
        config.set('social_media.enabled', social_media.get('enabled', False))
        config.set('social_media.twitter.bearer_token', social_media.get('twitter_bearer_token', ''))
        config.set('social_media.reddit.client_id', social_media.get('reddit_client_id', ''))
        config.set('social_media.reddit.client_secret', social_media.get('reddit_client_secret', ''))
        config.set('dark_web.enabled', dark_web.get('enabled', False))
        config.set('dark_web.tor_proxy', dark_web.get('tor_proxy', 'socks5://127.0.0.1:9050'))
        config.set('internal_telemetry.siem.enabled', internal_telemetry.get('siem_enabled', False))
        config.set('internal_telemetry.siem.host', internal_telemetry.get('siem_host', 'localhost'))
        config.set('internal_telemetry.siem.port', internal_telemetry.get('siem_port', 514))
        config.set('internal_telemetry.edr.enabled', internal_telemetry.get('edr_enabled', False))
        config.set('internal_telemetry.edr.api_url', internal_telemetry.get('edr_api_url', ''))
        config.set('internal_telemetry.edr.api_key', internal_telemetry.get('edr_api_key', ''))
        config.set('internal_telemetry.network.enabled', internal_telemetry.get('network_enabled', False))
        config.set('internal_telemetry.network.host', internal_telemetry.get('network_host', 'localhost'))
        config.set('internal_telemetry.network.port', internal_telemetry.get('network_port', 9000))
        config.set('anomaly_detection.enabled', anomaly_detection.get('enabled', True))
        config.set('anomaly_detection.contamination', anomaly_detection.get('contamination', 0.1))
        config.set('soar.enabled', soar.get('enabled', False))
        config.set('soar.platform', soar.get('platform', 'splunk_phantom'))
        config.set('soar.api_url', soar.get('api_url', ''))
        config.set('soar.api_key', soar.get('api_key', ''))
        config.set('kafka.enabled', kafka.get('enabled', False))
        config.set('kafka.bootstrap_servers', kafka.get('bootstrap_servers', 'localhost:9092'))
        config.set('kafka.topic_prefix', kafka.get('topic_prefix', 'zero_day_threats'))
        
        # Save to user settings file
        config_path = 'config/user_settings.yaml'
        os.makedirs(os.path.dirname(config_path), exist_ok=True)
        with open(config_path, 'w') as f:
            yaml.dump(config.config, f, default_flow_style=False)
        
        # Update streaming pipeline refresh interval if it exists
        global streaming_pipeline
        if streaming_pipeline:
            streaming_pipeline.refresh_interval = auto_refresh * 60  # Convert to seconds
            streaming_pipeline.prediction_window = prediction_window
            streaming_pipeline.scoring_method = scoring_method
            
            # Update scorer based on method
            if scoring_method == "ai":
                streaming_pipeline.scorer = AIScorer(config)
                logger.info("Switched to AI scorer for streaming analysis")
            else:
                streaming_pipeline.scorer = BaselineScorer(config)
                logger.info("Switched to baseline scorer for streaming analysis")
        
        return jsonify({'status': 'success', 'message': 'Settings saved successfully'})
    except Exception as e:
        logger.error(f"Error saving settings: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/about')
def about():
    """About page"""
    return render_template('about.html')

@app.route('/api/reports')
def list_reports():
    """API endpoint to list available reports"""
    try:
        reports_dir = "reports"
        if not os.path.exists(reports_dir):
            return jsonify([])
        
        reports = []
        for filename in os.listdir(reports_dir):
            if filename.endswith('.json'):
                filepath = os.path.join(reports_dir, filename)
                try:
                    # Get file creation time
                    creation_time = os.path.getctime(filepath)
                    # Extract scoring method from filename
                    method = "AI" if "ai" in filename else "Baseline"
                    reports.append({
                        'filename': filename,
                        'scoring_method': method,
                        'created': datetime.fromtimestamp(creation_time).isoformat(),
                        'size': os.path.getsize(filepath)
                    })
                except (OSError, ValueError) as e:
                    # Skip files that cause errors
                    logger.warning(f"Skipping file {filename} due to error: {str(e)}")
                    continue
        
        # Sort by creation time, newest first
        reports.sort(key=lambda x: x['created'], reverse=True)
        return jsonify(reports)
    except Exception as e:
        logger.error(f"Error in list_reports: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/reports/<filename>')
def download_report(filename):
    """API endpoint to download a specific report"""
    try:
        # Validate filename to prevent directory traversal
        if '..' in filename or filename.startswith('/'):
            return jsonify({'error': 'Invalid filename'}), 400
        
        filepath = os.path.join("reports", filename)
        
        # Check if file exists
        if not os.path.exists(filepath):
            return jsonify({'error': 'Report not found'}), 404
        
        # Return the file content
        return jsonify(json.load(open(filepath, 'r')))
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/streaming/status')
def streaming_status():
    """API endpoint to get streaming pipeline status"""
    global streaming_pipeline
    
    try:
        if streaming_pipeline and streaming_pipeline.is_running:
            return jsonify({
                'status': 'running',
                'message': 'Streaming pipeline is active'
            })
        else:
            return jsonify({
                'status': 'stopped',
                'message': 'Streaming pipeline is not active'
            })
    except Exception as e:
        logger.error(f"Error getting streaming status: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/streaming/latest')
def latest_streaming_results():
    """API endpoint to get latest streaming results"""
    global streaming_pipeline
    
    try:
        if not streaming_pipeline or not streaming_pipeline.is_running:
            return jsonify({'error': 'Streaming pipeline is not active'}), 400
        
        results = streaming_pipeline.get_latest_results()
        if results:
            return jsonify(results)
        else:
            return jsonify({'message': 'No results available yet'}), 202
    except Exception as e:
        logger.error(f"Error getting latest streaming results: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/streaming/start', methods=['POST'])
def start_streaming():
    """API endpoint to start streaming pipeline"""
    global streaming_pipeline
    
    try:
        if streaming_pipeline and streaming_pipeline.is_running:
            return jsonify({'status': 'already_running', 'message': 'Streaming pipeline is already active'})
        
        start_streaming_pipeline()
        return jsonify({'status': 'started', 'message': 'Streaming pipeline started successfully'})
    except Exception as e:
        logger.error(f"Error starting streaming pipeline: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/streaming/stop', methods=['POST'])
def stop_streaming():
    """API endpoint to stop streaming pipeline"""
    global streaming_pipeline
    
    try:
        if not streaming_pipeline or not streaming_pipeline.is_running:
            return jsonify({'status': 'already_stopped', 'message': 'Streaming pipeline is not active'})
        
        stop_streaming_pipeline()
        return jsonify({'status': 'stopped', 'message': 'Streaming pipeline stopped successfully'})
    except Exception as e:
        logger.error(f"Error stopping streaming pipeline: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/online_learning/feedback', methods=['POST'])
def add_online_feedback():
    """API endpoint to add feedback for online learning"""
    global streaming_pipeline
    
    try:
        # Get JSON data from request
        data = request.get_json()
        
        # Validate input data
        if not data:
            return jsonify({'error': 'No data provided'}), 400
        
        # Extract required fields
        features = data.get('features')
        label = data.get('label')
        confidence = data.get('confidence', 1.0)
        
        # Validate features
        if not features or not isinstance(features, dict):
            return jsonify({'error': 'Features must be a dictionary'}), 400
        
        # Validate label
        if label not in [0, 1]:
            return jsonify({'error': 'Label must be 0 (low risk) or 1 (high risk)'}), 400
        
        # Validate confidence
        if not isinstance(confidence, (int, float)) or not (0.0 <= confidence <= 1.0):
            return jsonify({'error': 'Confidence must be a number between 0.0 and 1.0'}), 400
        
        # Add feedback to streaming pipeline
        if streaming_pipeline:
            streaming_pipeline.add_feedback(features, label, confidence)
            return jsonify({'status': 'success', 'message': 'Feedback added successfully'})
        else:
            return jsonify({'error': 'Streaming pipeline not available'}), 500
            
    except Exception as e:
        logger.error(f"Error adding online feedback: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/online_learning/status')
def online_learning_status():
    """API endpoint to get online learning status"""
    global streaming_pipeline
    
    try:
        # Check if streaming pipeline exists and has a scorer
        if streaming_pipeline and streaming_pipeline.scorer:
            # Check if scorer is AIScorer (has online_learner) or BaselineScorer
            from scoring.ai_scorer import AIScorer
            if isinstance(streaming_pipeline.scorer, AIScorer) and hasattr(streaming_pipeline.scorer, 'online_learner'):
                status = streaming_pipeline.scorer.online_learner.get_model_status()
                return jsonify(status)
        
        # Return default status for baseline scorer or if no online learner
        return jsonify({
            'model_trained': False,
            'buffer_size': 0,
            'update_threshold': 0,
            'feature_columns': [],
            'last_updated': None
        })
    except Exception as e:
        logger.error(f"Error getting online learning status: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/docs/user_guide')
def user_guide():
    """Serve the user guide documentation"""
    try:
        with open('docs/user_guide.md', 'r', encoding='utf-8') as f:
            content = f.read()
        return render_template('doc_template.html', title='User Guide', content=content)
    except Exception as e:
        logger.error(f"Error serving user guide: {str(e)}")
        return "Documentation not found", 404

@app.route('/docs/quick_start')
def quick_start():
    """Serve the quick start guide documentation"""
    try:
        with open('docs/quick_start.md', 'r', encoding='utf-8') as f:
            content = f.read()
        return render_template('doc_template.html', title='Quick Start Guide', content=content)
    except Exception as e:
        logger.error(f"Error serving quick start guide: {str(e)}")
        return "Documentation not found", 404

@app.route('/docs/api')
def api_documentation():
    """Serve the API documentation"""
    try:
        with open('docs/api_documentation.md', 'r', encoding='utf-8') as f:
            content = f.read()
        return render_template('doc_template.html', title='API Documentation', content=content)
    except Exception as e:
        logger.error(f"Error serving API documentation: {str(e)}")
        return "Documentation not found", 404

# WebSocket event handlers
@socketio.on('connect')
def handle_connect():
    """Handle client connection"""
    logger.info('Client connected')
    emit('status', {'message': 'Connected to threat prediction system'})

@socketio.on('disconnect')
def handle_disconnect():
    """Handle client disconnection"""
    logger.info('Client disconnected')

@socketio.on('request_data')
def handle_data_request(data):
    """Handle data request from client"""
    logger.info(f'Received data request: {data}')
    # Send current data
    global streaming_pipeline
    if streaming_pipeline and streaming_pipeline.latest_results:
        emit('threat_update', streaming_pipeline.latest_results)

def emit_streaming_data():
    """Background function to emit streaming data to clients"""
    while True:
        try:
            global streaming_pipeline
            # Emit latest results
            if streaming_pipeline and streaming_pipeline.latest_results:
                socketio.emit('threat_update', streaming_pipeline.latest_results)
            
            # Emit processing stats
            if streaming_pipeline:
                socketio.emit('stats_update', streaming_pipeline.processing_stats)
            
            # Emit anomalies
            if streaming_pipeline and hasattr(streaming_pipeline, 'anomaly_detector'):
                anomaly_summary = streaming_pipeline.anomaly_detector.get_anomaly_summary()
                socketio.emit('anomaly_update', anomaly_summary)
            
            # Wait before next update
            time.sleep(5)  # Update every 5 seconds
        except Exception as e:
            logger.error(f"Error emitting streaming data: {str(e)}")
            time.sleep(5)

if __name__ == '__main__':
    # Start streaming pipeline
    start_streaming_pipeline()
    
    # Start background thread to emit data
    data_thread = threading.Thread(target=emit_streaming_data, daemon=True)
    data_thread.start()
    
    # Run Flask application with SocketIO
    try:
        socketio.run(app, debug=False, host='0.0.0.0', port=5000)
    finally:
        # Ensure streaming pipeline is stopped when app exits
        stop_streaming_pipeline()