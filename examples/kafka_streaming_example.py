"""
Example script demonstrating Kafka streaming in the Zero-Day Threat Prediction System

This script shows how to use the Kafka producer and consumer components.
"""

import sys
import os
import time
import json
from datetime import datetime

# Add the project root to the Python path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from utils.config import Config
from streaming.kafka_producer import KafkaThreatProducer
from streaming.kafka_consumer import KafkaThreatConsumer

def demonstrate_kafka_streaming():
    """Demonstrate Kafka streaming functionality"""
    print("Starting Kafka streaming demonstration...")
    
    # Load configuration
    config = Config()
    
    # Enable Kafka in configuration for this example
    config.set('kafka.enabled', True)
    config.set('kafka.bootstrap_servers', 'localhost:9092')
    config.set('kafka.topic_prefix', 'zero_day_threats')
    
    # Initialize Kafka producer
    print("Initializing Kafka producer...")
    producer = KafkaThreatProducer(config)
    
    # Initialize Kafka consumer
    print("Initializing Kafka consumer...")
    consumer = KafkaThreatConsumer(config)
    
    try:
        # Send sample threat intelligence data
        print("Sending sample threat intelligence data...")
        
        # Sample NVD data
        nvd_data = {
            'cve_id': 'CVE-2023-12345',
            'description': 'Sample vulnerability for demonstration',
            'published_date': '2023-01-01',
            'cvss_score': 7.5,
            'severity': 'HIGH'
        }
        producer.send_threat_intel(nvd_data, 'nvd')
        
        # Sample ATT&CK data
        attack_data = {
            'technique_id': 'T1059.001',
            'technique_name': 'Command and Scripting Interpreter: PowerShell',
            'tactic': 'Execution',
            'platforms': ['Windows', 'Linux', 'macOS']
        }
        producer.send_threat_intel(attack_data, 'attack')
        
        # Sample analysis results
        analysis_results = {
            'total_vulnerabilities': 150,
            'high_risk_count': 12,
            'medium_risk_count': 45,
            'low_risk_count': 93,
            'top_threats': [
                {'cve_id': 'CVE-2023-12345', 'risk_score': 0.85},
                {'cve_id': 'CVE-2023-54321', 'risk_score': 0.78}
            ]
        }
        producer.send_analysis_results(analysis_results)
        
        # Sample anomalies
        anomalies = [
            {
                'cve_id': 'CVE-2023-12345',
                'anomaly_score': 0.92,
                'features': {'epss_score': 0.002, 'days_since_publication': 5},
                'description': 'Unusually high EPSS score for recent vulnerability'
            },
            {
                'cve_id': 'CVE-2023-54321',
                'anomaly_score': 0.87,
                'features': {'attack_complexity': 0.2, 'asset_criticality': 0.9},
                'description': 'Low complexity attack on critical asset'
            }
        ]
        producer.send_anomalies(anomalies)
        
        print("Sample data sent to Kafka topics")
        
        # Wait a bit for messages to be processed
        time.sleep(2)
        
        # Consume the data we just sent
        print("Consuming threat intelligence data...")
        threat_data = consumer.consume_threat_intel(['nvd', 'attack'], timeout=10)
        print(f"Received {len(threat_data)} threat intelligence messages:")
        for data in threat_data:
            print(f"  Topic: {data['topic']}, Key: {data['key']}")
            print(f"  Value: {json.dumps(data['value'], indent=2)}")
        
        print("\nConsuming analysis results...")
        results = consumer.consume_analysis_results(timeout=10)
        print(f"Received {len(results)} analysis result messages:")
        for result in results:
            print(f"  Topic: {result['topic']}")
            print(f"  Value: {json.dumps(result['value'], indent=2)}")
        
        print("\nConsuming anomalies...")
        anomaly_data = consumer.consume_anomalies(timeout=10)
        print(f"Received {len(anomaly_data)} anomaly messages:")
        for anomaly in anomaly_data:
            print(f"  Topic: {anomaly['topic']}")
            print(f"  Value: {json.dumps(anomaly['value'], indent=2)}")
        
    except Exception as e:
        print(f"Error in Kafka streaming demonstration: {str(e)}")
    finally:
        # Close producer and consumer
        print("Closing Kafka producer and consumer...")
        producer.close()
        consumer.close()
        print("Kafka streaming demonstration completed")

if __name__ == "__main__":
    demonstrate_kafka_streaming()