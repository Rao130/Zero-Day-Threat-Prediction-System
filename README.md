# Zero-Day Threat Prediction System

A cybersecurity system designed to predict which assets, software packages, or processes in an enterprise are at highest risk of being exploited as zero-day or near-zero-day threats.

## Overview

This system predicts zero-day threats 7-30 days in advance by analyzing multiple data sources and applying risk scoring algorithms. It provides explainable reasons behind each prediction and recommends actionable mitigation steps.

## Core Components

1. **Data Ingestion Layer**
   - NVD Ingestor: Fetches recent CVE data from the National Vulnerability Database
   - ATT&CK Ingestor: Retrieves threat intelligence from MITRE ATT&CK framework
   - EPSS Ingestor: Obtains Exploit Prediction Scoring System data

2. **Data Processing Layer**
   - Lakehouse: Centralized data storage and feature engineering

3. **Scoring Engine**
   - Baseline Scorer: Calculates risk scores based on weighted features
   - AI Scorer: Machine learning enhanced scoring (optional)

4. **Orchestration**
   - Phase 1 Orchestrator: Coordinates the entire pipeline
   - Phase 2 Orchestrator: Coordinates AI-enhanced pipeline

5. **Web Interface**
   - Flask-based web application for user interaction

## Features

- Predicts zero-day threats 7-30 days in advance
- Provides explainable risk scores with detailed reasoning
- Generates actionable recommendations prioritized by impact and urgency
- Balances probability × impact for risk assessment
- Avoids data leakage by using only available-at-time-of-prediction data
- Web-based GUI for easy interaction and visualization
- Real-time streaming pipeline for continuous threat monitoring
- Kafka integration for high-throughput data processing
- Online learning capabilities for continuous model improvement
- Integration with additional threat intelligence sources (VirusTotal, AlienVault OTX, IBM X-Force)
- Social media monitoring for security discussions
- Dark web monitoring for early exploit detection
- Internal telemetry integration (SIEM, EDR, network monitoring)
- Automated response integration with SOAR platforms

## Installation

1. Clone the repository
2. Install required packages:
   ```
   pip install -r requirements.txt
   ```

## Quick Start

For a fast setup, follow our [Quick Start Guide](docs/quick_start.md):

1. Install dependencies: `pip install -r requirements.txt`
2. Start the web application: `python run_web_app.py`
3. Access the dashboard at `http://127.0.0.1:5000`

## Usage

### Command Line Interface

Run the system with default settings:
```
python phase1_orchestrator.py
```

Run with custom configuration and prediction window:
```
python phase1_orchestrator.py --config config/custom.yaml --days-ahead 14
```

Run the AI-enhanced system:
```
python phase2_orchestrator.py
```

### Web Interface

Run the web application:
```
python web_app.py
```

Then open your browser to http://127.0.0.1:5000

Or use the convenience script:
```
python run_web_app.py
```

## Documentation

- [User Guide](docs/user_guide.md) - Comprehensive guide to installing, configuring, and using the system
- [Quick Start Guide](docs/quick_start.md) - Fast path to getting up and running
- [API Documentation](docs/api_documentation.md) - RESTful API endpoints for programmatic access
- [Kafka Streaming Guide](docs/kafka_streaming.md) - Integration with Apache Kafka for high-throughput processing

## Output

The system generates:
- Structured risk scores per asset/package (0-1 or Low/Medium/High)
- Top features that contributed to each prediction
- Explainable summaries for each identified risk
- Recommended mitigation steps prioritized by impact and urgency
- Visualization-ready JSON/CSV reports for dashboards

## Configuration

The system can be configured via YAML files. See `config/default.yaml` for available options.

## Data Sources

- Public threat intel (CVE/NVD/EPSS feeds, Exploit-DB, vendor advisories, OSINT)
- Enterprise telemetry (asset inventory, software versions, patch delays, network logs)
- Historical incidents (attack logs, IOC matches)
- Analyst feedback (false positive / true positive labels)

## Security Considerations

- All predictions are based only on data available at prediction time to prevent data leakage
- Risk-based approach balances probability × impact
- Recommendations are designed to be actionable by SOC or vulnerability management teams

## Web Interface Features

The web interface provides:

1. **Dashboard** - Overview of threat predictions with visualizations
2. **Live Streaming** - Real-time threat intelligence feed
3. **Settings** - Configuration options for the system
4. **About** - Information about the system and development team
5. **Real-time Analysis** - Run threat predictions on demand
6. **Export Reports** - Download results in various formats

## Advanced Features

### Real-time Streaming Pipeline

The system includes a real-time streaming pipeline that continuously monitors threat intelligence sources and processes data as it becomes available.

### Kafka Integration

For high-throughput environments, the system supports Apache Kafka streaming for distributed threat intelligence processing.

### Online Learning

The AI-enhanced scoring method includes online learning capabilities that allow the model to continuously improve based on feedback and new data patterns.

### Extended Threat Intelligence Sources

The system can integrate with additional threat intelligence platforms:
- VirusTotal for malware analysis
- AlienVault OTX for community-driven threat data
- IBM X-Force for enterprise threat intelligence

### Social Media Monitoring

Monitor security discussions on:
- Twitter for real-time threat mentions
- Reddit for detailed security discussions
- Security forums for in-depth analysis

### Dark Web Monitoring

Scan dark web sources for early exploit detection:
- Exploit databases
- Hacker forums
- Underground marketplaces

### Internal Telemetry Integration

Correlate external threat intelligence with internal security data:
- SIEM alerts for contextual analysis
- EDR events for endpoint visibility
- Network monitoring for traffic anomalies

### Anomaly Detection

Identify unusual threat patterns using machine learning algorithms:
- Isolation Forest for outlier detection
- DBSCAN for clustering-based anomaly detection

### Automated Response Integration

Integrate with SOAR platforms for automated incident response:
- Splunk Phantom
- IBM Resilient
- Phantom Cyber