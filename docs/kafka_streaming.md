# Kafka Streaming Integration

This document explains how to use the Kafka streaming functionality in the Zero-Day Threat Prediction System.

## Overview

The system now supports Apache Kafka for high-throughput streaming of threat intelligence data. This enables real-time processing and distribution of threat data to multiple consumers.

## Components

### Kafka Producer (`streaming.kafka_producer.KafkaThreatProducer`)

The Kafka producer sends threat intelligence data to Kafka topics:

- `zero_day_threats_nvd` - NVD vulnerability data
- `zero_day_threats_attack` - MITRE ATT&CK data
- `zero_day_threats_epss` - EPSS scoring data
- `zero_day_threats_virustotal` - VirusTotal threat intelligence
- `zero_day_threats_alienvault` - AlienVault OTX threat intelligence
- `zero_day_threats_xforce` - IBM X-Force threat intelligence
- `zero_day_threats_features` - Processed feature data
- `zero_day_threats_scores` - Risk scoring results
- `zero_day_threats_high_risk` - High-risk threat alerts
- `zero_day_threats_analysis` - Analysis results
- `zero_day_threats_anomalies` - Detected anomalies

### Kafka Consumer (`streaming.kafka_consumer.KafkaThreatConsumer`)

The Kafka consumer receives threat intelligence data from Kafka topics for further processing.

## Configuration

To enable Kafka streaming, update your configuration:

```yaml
kafka:
  enabled: true
  bootstrap_servers: "localhost:9092"
  topic_prefix: "zero_day_threats"
```

Or configure through the web UI settings page.

## Usage

### Sending Data

```python
from utils.config import Config
from streaming.kafka_producer import KafkaThreatProducer

config = Config()
producer = KafkaThreatProducer(config)

# Send NVD data
nvd_data = {
    'cve_id': 'CVE-2023-12345',
    'description': 'Sample vulnerability',
    'cvss_score': 7.5
}
producer.send_threat_intel(nvd_data, 'nvd')

# Send analysis results
results = {
    'total_vulnerabilities': 150,
    'high_risk_count': 12
}
producer.send_analysis_results(results)

# Send anomalies
anomalies = [{'cve_id': 'CVE-2023-12345', 'anomaly_score': 0.92}]
producer.send_anomalies(anomalies)

# Close producer when done
producer.close()
```

### Receiving Data

```python
from utils.config import Config
from streaming.kafka_consumer import KafkaThreatConsumer

config = Config()
consumer = KafkaThreatConsumer(config)

# Consume threat intelligence data
threat_data = consumer.consume_threat_intel(['nvd', 'attack'], timeout=30)
for data in threat_data:
    print(f"Topic: {data['topic']}, Data: {data['value']}")

# Consume analysis results
results = consumer.consume_analysis_results(timeout=30)
for result in results:
    print(f"Analysis result: {result['value']}")

# Close consumer when done
consumer.close()
```

## Integration with Streaming Pipeline

The streaming pipeline automatically sends data to Kafka when enabled:

1. NVD, ATT&CK, and EPSS data are sent as they are ingested
2. Processed features are sent during analysis
3. Risk scores are sent after scoring
4. High-risk threats are sent for immediate alerts
5. Analysis results are sent after each analysis cycle
6. Detected anomalies are sent for further investigation

## Topics Structure

All topics follow the pattern: `{topic_prefix}_{threat_type}`

- `zero_day_threats_nvd` - NVD vulnerability data
- `zero_day_threats_attack` - MITRE ATT&CK data
- `zero_day_threats_epss` - EPSS scoring data
- `zero_day_threats_features` - Processed feature data
- `zero_day_threats_scores` - Risk scoring results
- `zero_day_threats_high_risk` - High-risk threat alerts
- `zero_day_threats_analysis` - Analysis results
- `zero_day_threats_anomalies` - Detected anomalies

## Message Format

All messages include metadata:

```json
{
  "data": {...},  // The actual threat data
  "timestamp": "2023-01-01T12:00:00Z",
  "threat_type": "nvd",
  "producer": "zero_day_system"
}
```

## Example

See `examples/kafka_streaming_example.py` for a complete example of using the Kafka producer and consumer.

## Requirements

- Apache Kafka server running
- `kafka-python` package (included in requirements.txt)