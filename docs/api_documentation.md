# Zero-Day Threat Prediction System - API Documentation

This document provides detailed information about the RESTful API endpoints available in the Zero-Day Threat Prediction System. These APIs enable programmatic access to threat predictions, system configuration, and real-time streaming data.

## Base URL

All API endpoints are relative to the base URL of your deployment:
```
http://localhost:5000/api/
```

## Authentication

Currently, the API does not require authentication. In production environments, you should implement proper authentication and authorization mechanisms.

## API Endpoints

### System Status

#### Get Streaming Status
```
GET /api/streaming/status
```

**Description**: Check if the real-time streaming pipeline is active.

**Response**:
```json
{
  "status": "running",
  "message": "Streaming pipeline is active"
}
```

**Response Codes**:
- 200: Success
- 500: Internal server error

---

### Threat Analysis

#### Run Threat Analysis
```
POST /api/run_analysis
```

**Description**: Execute a threat analysis for a specified prediction window.

**Parameters**:
- `days_ahead` (integer, optional): Number of days to predict ahead (default: 7)
- `scoring_method` (string, optional): Scoring method to use ("baseline" or "ai", default: "baseline")

**Response**:
```json
{
  "status": "success",
  "message": "Analysis completed for 7-day prediction window using baseline scoring",
  "results": [...],
  "report": {...},
  "scoring_method": "baseline"
}
```

**Response Codes**:
- 200: Success
- 400: Invalid parameters
- 500: Analysis error

#### Get Latest Results
```
GET /api/results
```

**Description**: Retrieve the latest threat analysis results.

**Response**:
```json
{
  "results": [...],
  "report": {...},
  "scoring_method": "baseline"
}
```

**Response Codes**:
- 200: Success
- 500: Internal server error

---

### Real-time Streaming

#### Get Latest Streaming Results
```
GET /api/streaming/latest
```

**Description**: Retrieve the latest results from the real-time streaming pipeline.

**Response**:
```json
{
  "timestamp": "2023-01-01T12:00:00Z",
  "total_vulnerabilities": 150,
  "high_risk_count": 12,
  "top_threats": [...],
  "anomalies": [...],
  "scoring_method": "ai"
}
```

**Response Codes**:
- 200: Success
- 202: No results available yet
- 400: Streaming pipeline not active
- 500: Internal server error

#### Start Streaming Pipeline
```
POST /api/streaming/start
```

**Description**: Start the real-time streaming pipeline.

**Response**:
```json
{
  "status": "started",
  "message": "Streaming pipeline started successfully"
}
```

**Response Codes**:
- 200: Success
- 500: Internal server error

#### Stop Streaming Pipeline
```
POST /api/streaming/stop
```

**Description**: Stop the real-time streaming pipeline.

**Response**:
```json
{
  "status": "stopped",
  "message": "Streaming pipeline stopped successfully"
}
```

**Response Codes**:
- 200: Success
- 500: Internal server error

---

### Configuration Management

#### Get Current Settings
```
GET /api/settings
```

**Description**: Retrieve the current system configuration.

**Response**:
```json
{
  "prediction_window": 7,
  "confidence_threshold": 70,
  "scoring_method": "baseline",
  "auto_refresh": 60,
  "data_sources": {
    "nvd": true,
    "attack": true,
    "epss": true
  },
  ...
}
```

**Response Codes**:
- 200: Success
- 500: Internal server error

#### Save Settings
```
POST /api/settings
```

**Description**: Update system configuration.

**Request Body**:
```json
{
  "prediction_window": 14,
  "confidence_threshold": 80,
  "scoring_method": "ai",
  "auto_refresh": 30,
  "data_sources": {
    "nvd": true,
    "attack": true,
    "epss": true
  }
}
```

**Response**:
```json
{
  "status": "success",
  "message": "Settings saved successfully"
}
```

**Response Codes**:
- 200: Success
- 400: Invalid parameters
- 500: Internal server error

---

### Reporting

#### List Available Reports
```
GET /api/reports
```

**Description**: Get a list of all available threat reports.

**Response**:
```json
[
  {
    "filename": "threat_report_20230101_120000_ai.json",
    "scoring_method": "AI",
    "created": "2023-01-01T12:00:00Z",
    "size": 102400
  },
  ...
]
```

**Response Codes**:
- 200: Success
- 500: Internal server error

#### Download Report
```
GET /api/reports/{filename}
```

**Description**: Download a specific threat report.

**Parameters**:
- `filename`: Name of the report file to download

**Response**:
```json
{
  "report_metadata": {...},
  "risk_assessment": {...},
  "top_features": [...],
  "detailed_findings": [...],
  "executive_summary": {...},
  "recommendations": [...]
}
```

**Response Codes**:
- 200: Success
- 400: Invalid filename
- 404: Report not found
- 500: Internal server error

---

### Online Learning

#### Add Feedback for Online Learning
```
POST /api/online_learning/feedback
```

**Description**: Provide feedback to improve the AI model through online learning.

**Request Body**:
```json
{
  "features": {
    "epss_score": 0.002,
    "days_since_publication": 5,
    "attack_complexity": 0.3,
    "asset_criticality": 0.8,
    "patch_availability": 1.0,
    "exploit_availability": 1.0
  },
  "label": 1,
  "confidence": 0.9
}
```

**Response**:
```json
{
  "status": "success",
  "message": "Feedback added successfully"
}
```

**Response Codes**:
- 200: Success
- 400: Invalid parameters
- 500: Internal server error

#### Get Online Learning Status
```
GET /api/online_learning/status
```

**Description**: Check the status of the online learning system.

**Response**:
```json
{
  "model_trained": true,
  "buffer_size": 25,
  "update_threshold": 10,
  "feature_columns": [
    "epss_score",
    "days_since_publication",
    "attack_complexity",
    "asset_criticality",
    "patch_availability",
    "exploit_availability"
  ],
  "last_updated": "2023-01-01T12:00:00Z"
}
```

**Response Codes**:
- 200: Success
- 500: Internal server error

## Data Models

### Threat Prediction Result

```json
{
  "asset_name": "web-server-01",
  "cve_id": "CVE-2023-12345",
  "risk_score": 0.85,
  "risk_level": "CRITICAL",
  "scoring_method": "ai",
  "explanation": "High EPSS score (0.002) and recent publication (5 days ago)",
  "recommendation": "Immediate patching recommended",
  "features": {
    "epss_score": 0.002,
    "days_since_publication": 5,
    "attack_complexity": 0.3,
    "asset_criticality": 0.8,
    "patch_availability": 1.0,
    "exploit_availability": 1.0
  }
}
```

### Threat Report Structure

```json
{
  "report_metadata": {
    "generated_at": "2023-01-01T12:00:00Z",
    "prediction_window_days": 7,
    "scoring_method": "ai",
    "total_assets_scored": 150
  },
  "risk_assessment": {
    "critical_risks": [...],
    "high_risks": [...],
    "medium_risks": [...],
    "low_risks": [...]
  },
  "top_features": [...],
  "detailed_findings": [...],
  "executive_summary": {...},
  "recommendations": [...]
}
```

## Error Handling

All API endpoints follow standard HTTP status codes:
- 200: Success
- 400: Bad Request - Invalid parameters or data
- 404: Not Found - Resource does not exist
- 500: Internal Server Error - System error occurred

Error responses follow this format:
```json
{
  "error": "Description of the error"
}
```

## Rate Limiting

Currently, the API does not implement rate limiting. In production environments, you should implement appropriate rate limiting to prevent abuse.

## Versioning

This documentation covers API version 1.0. Future versions will maintain backward compatibility when possible and clearly document breaking changes.

## Examples

### Python Example

```python
import requests
import json

# Run threat analysis
response = requests.post('http://localhost:5000/api/run_analysis', 
                        data={'days_ahead': 14, 'scoring_method': 'ai'})
if response.status_code == 200:
    results = response.json()
    print(f"Found {results['report']['report_metadata']['total_assets_scored']} assets")
else:
    print(f"Error: {response.status_code} - {response.json()['error']}")

# Get latest results
response = requests.get('http://localhost:5000/api/results')
if response.status_code == 200:
    results = response.json()
    for threat in results['results'][:5]:  # Top 5 threats
        print(f"{threat['asset_name']}: {threat['risk_score']}")
```

### JavaScript Example

```javascript
// Run threat analysis
fetch('/api/run_analysis', {
    method: 'POST',
    headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
    },
    body: 'days_ahead=14&scoring_method=ai'
})
.then(response => response.json())
.then(data => {
    if (data.status === 'success') {
        console.log(`Analyzed ${data.report.report_metadata.total_assets_scored} assets`);
    } else {
        console.error('Analysis failed:', data.message);
    }
})
.catch(error => {
    console.error('Error:', error);
});

// Get latest streaming results
fetch('/api/streaming/latest')
.then(response => response.json())
.then(data => {
    if (data.error) {
        console.error('Streaming error:', data.error);
    } else {
        console.log(`High risk threats: ${data.high_risk_count}`);
    }
})
.catch(error => {
    console.error('Error:', error);
});
```

## Support

For API-related questions or issues, please:
1. Check the system logs for error messages
2. Verify your request format matches the documentation
3. Contact the development team for assistance