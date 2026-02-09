"""
Kafka Producer for Zero-Day Threat Prediction System

This module implements a Kafka producer for high-throughput streaming of threat intelligence data.
"""

import logging
import json
import time
from datetime import datetime
from typing import Dict, Any, List, Optional
from kafka import KafkaProducer
from kafka.errors import KafkaError

from utils.config import Config

logger = logging.getLogger(__name__)

class KafkaThreatProducer:
    """Kafka producer for threat intelligence streaming"""
    
    def __init__(self, config: Config):
        """
        Initialize the Kafka producer
        
        Args:
            config: Configuration object
        """
        self.config = config
        self.enabled = config.get('kafka.enabled', False)
        self.bootstrap_servers = config.get('kafka.bootstrap_servers', 'localhost:9092')
        self.topic_prefix = config.get('kafka.topic_prefix', 'zero_day_threats')
        
        self.producer = None
        if self.enabled:
            self._initialize_producer()
        
        logger.info("KafkaThreatProducer initialized")
    
    def _initialize_producer(self):
        """Initialize the Kafka producer"""
        try:
            self.producer = KafkaProducer(
                bootstrap_servers=self.bootstrap_servers,
                value_serializer=lambda v: json.dumps(v).encode('utf-8'),
                key_serializer=lambda k: k.encode('utf-8') if k else None,
                acks='all',  # Wait for all replicas to acknowledge
                retries=3,
                compression_type='gzip'  # Compress messages for better throughput
            )
            logger.info(f"Kafka producer initialized with bootstrap servers: {self.bootstrap_servers}")
        except Exception as e:
            logger.error(f"Error initializing Kafka producer: {str(e)}")
            self.producer = None
    
    def send_threat_intel(self, data: Dict[str, Any], threat_type: str = 'general') -> bool:
        """
        Send threat intelligence data to Kafka
        
        Args:
            data: Threat intelligence data to send
            threat_type: Type of threat data (nvd, attack, epss, etc.)
            
        Returns:
            True if successful, False otherwise
        """
        if not self.enabled or not self.producer:
            logger.debug("Kafka producer is disabled or not initialized")
            return False
        
        try:
            topic = f"{self.topic_prefix}_{threat_type}"
            key = data.get('id', data.get('cve_id', 'unknown'))
            
            # Add metadata
            message = {
                'data': data,
                'timestamp': datetime.now().isoformat(),
                'threat_type': threat_type,
                'producer': 'zero_day_system'
            }
            
            # Send message to Kafka
            future = self.producer.send(topic, key=key, value=message)
            
            # Wait for the send to complete
            record_metadata = future.get(timeout=10)
            logger.debug(f"Sent threat intel to topic {record_metadata.topic}, partition {record_metadata.partition}, offset {record_metadata.offset}")
            return True
            
        except KafkaError as e:
            logger.error(f"Kafka error sending threat intel: {str(e)}")
            return False
        except Exception as e:
            logger.error(f"Error sending threat intel to Kafka: {str(e)}")
            return False
    
    def send_analysis_results(self, results: Dict[str, Any]) -> bool:
        """
        Send analysis results to Kafka
        
        Args:
            results: Analysis results to send
            
        Returns:
            True if successful, False otherwise
        """
        if not self.enabled or not self.producer:
            logger.debug("Kafka producer is disabled or not initialized")
            return False
        
        try:
            topic = f"{self.topic_prefix}_analysis"
            
            # Add metadata
            message = {
                'results': results,
                'timestamp': datetime.now().isoformat(),
                'producer': 'zero_day_system'
            }
            
            # Send message to Kafka
            future = self.producer.send(topic, value=message)
            
            # Wait for the send to complete
            record_metadata = future.get(timeout=10)
            logger.debug(f"Sent analysis results to topic {record_metadata.topic}, partition {record_metadata.partition}, offset {record_metadata.offset}")
            return True
            
        except KafkaError as e:
            logger.error(f"Kafka error sending analysis results: {str(e)}")
            return False
        except Exception as e:
            logger.error(f"Error sending analysis results to Kafka: {str(e)}")
            return False
    
    def send_anomalies(self, anomalies: List[Dict[str, Any]]) -> bool:
        """
        Send detected anomalies to Kafka
        
        Args:
            anomalies: List of anomalies to send
            
        Returns:
            True if successful, False otherwise
        """
        if not self.enabled or not self.producer:
            logger.debug("Kafka producer is disabled or not initialized")
            return False
        
        try:
            topic = f"{self.topic_prefix}_anomalies"
            
            # Add metadata
            message = {
                'anomalies': anomalies,
                'timestamp': datetime.now().isoformat(),
                'producer': 'zero_day_system'
            }
            
            # Send message to Kafka
            future = self.producer.send(topic, value=message)
            
            # Wait for the send to complete
            record_metadata = future.get(timeout=10)
            logger.debug(f"Sent anomalies to topic {record_metadata.topic}, partition {record_metadata.partition}, offset {record_metadata.offset}")
            return True
            
        except KafkaError as e:
            logger.error(f"Kafka error sending anomalies: {str(e)}")
            return False
        except Exception as e:
            logger.error(f"Error sending anomalies to Kafka: {str(e)}")
            return False
    
    def flush(self, timeout: int = 30):
        """
        Flush any pending messages
        
        Args:
            timeout: Timeout in seconds
        """
        if self.producer:
            try:
                self.producer.flush(timeout=timeout)
                logger.info("Kafka producer flushed successfully")
            except Exception as e:
                logger.error(f"Error flushing Kafka producer: {str(e)}")
    
    def close(self):
        """Close the Kafka producer"""
        if self.producer:
            try:
                self.flush()
                self.producer.close()
                logger.info("Kafka producer closed successfully")
            except Exception as e:
                logger.error(f"Error closing Kafka producer: {str(e)}")

# Example usage:
# config = Config()
# producer = KafkaThreatProducer(config)
# 
# # Send threat intelligence data
# nvd_data = {
#     'cve_id': 'CVE-2021-1234',
#     'description': 'Sample vulnerability',
#     'published_date': '2021-01-01'
# }
# producer.send_threat_intel(nvd_data, 'nvd')
# 
# # Send analysis results
# results = {
#     'total_vulnerabilities': 100,
#     'high_risk_count': 10,
#     'top_threats': []
# }
# producer.send_analysis_results(results)
# 
# # Close producer
# producer.close()