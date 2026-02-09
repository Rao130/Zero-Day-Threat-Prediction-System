"""
Kafka Consumer for Zero-Day Threat Prediction System

This module implements a Kafka consumer for processing threat intelligence data streams.
"""

import logging
import json
import time
from datetime import datetime
from typing import Dict, Any, List, Optional
from kafka import KafkaConsumer
from kafka.errors import KafkaError

from utils.config import Config

logger = logging.getLogger(__name__)

class KafkaThreatConsumer:
    """Kafka consumer for threat intelligence streaming"""
    
    def __init__(self, config: Config):
        """
        Initialize the Kafka consumer
        
        Args:
            config: Configuration object
        """
        self.config = config
        self.enabled = config.get('kafka.enabled', False)
        self.bootstrap_servers = config.get('kafka.bootstrap_servers', 'localhost:9092')
        self.topic_prefix = config.get('kafka.topic_prefix', 'zero_day_threats')
        
        self.consumer = None
        if self.enabled:
            self._initialize_consumer()
        
        logger.info("KafkaThreatConsumer initialized")
    
    def _initialize_consumer(self):
        """Initialize the Kafka consumer"""
        try:
            self.consumer = KafkaConsumer(
                bootstrap_servers=self.bootstrap_servers,
                value_deserializer=lambda v: json.loads(v.decode('utf-8')),
                key_deserializer=lambda k: k.decode('utf-8') if k else None,
                auto_offset_reset='latest',  # Start from latest messages
                enable_auto_commit=True,
                group_id='zero_day_threat_consumer_group'
            )
            logger.info(f"Kafka consumer initialized with bootstrap servers: {self.bootstrap_servers}")
        except Exception as e:
            logger.error(f"Error initializing Kafka consumer: {str(e)}")
            self.consumer = None
    
    def consume_threat_intel(self, threat_types: List[str] = None, timeout: int = 30) -> List[Dict[str, Any]]:
        """
        Consume threat intelligence data from Kafka
        
        Args:
            threat_types: List of threat types to consume (nvd, attack, epss, etc.)
            timeout: Timeout in seconds for consuming messages
            
        Returns:
            List of threat intelligence records
        """
        if not self.enabled or not self.consumer:
            logger.debug("Kafka consumer is disabled or not initialized")
            return []
        
        try:
            # Subscribe to topics
            if threat_types:
                topics = [f"{self.topic_prefix}_{threat_type}" for threat_type in threat_types]
            else:
                # Subscribe to all threat intelligence topics
                topics = [
                    f"{self.topic_prefix}_nvd",
                    f"{self.topic_prefix}_attack",
                    f"{self.topic_prefix}_epss",
                    f"{self.topic_prefix}_virustotal",
                    f"{self.topic_prefix}_alienvault",
                    f"{self.topic_prefix}_xforce",
                    f"{self.topic_prefix}_features",
                    f"{self.topic_prefix}_scores",
                    f"{self.topic_prefix}_high_risk",
                    f"{self.topic_prefix}_analysis",
                    f"{self.topic_prefix}_anomalies"
                ]
            
            self.consumer.subscribe(topics)
            logger.info(f"Subscribed to topics: {topics}")
            
            # Consume messages
            messages = []
            start_time = time.time()
            
            while time.time() - start_time < timeout:
                # Poll for messages
                message_batch = self.consumer.poll(timeout_ms=1000)
                
                for topic_partition, messages_batch in message_batch.items():
                    for message in messages_batch:
                        # Process message
                        threat_data = {
                            'topic': message.topic,
                            'key': message.key,
                            'value': message.value,
                            'timestamp': message.timestamp,
                            'offset': message.offset
                        }
                        messages.append(threat_data)
                        logger.debug(f"Consumed message from {message.topic}: {message.key}")
                
                # Break if we have messages
                if messages:
                    break
            
            logger.info(f"Consumed {len(messages)} messages from Kafka")
            return messages
            
        except KafkaError as e:
            logger.error(f"Kafka error consuming threat intel: {str(e)}")
            return []
        except Exception as e:
            logger.error(f"Error consuming threat intel from Kafka: {str(e)}")
            return []
    
    def consume_analysis_results(self, timeout: int = 30) -> List[Dict[str, Any]]:
        """
        Consume analysis results from Kafka
        
        Args:
            timeout: Timeout in seconds for consuming messages
            
        Returns:
            List of analysis results
        """
        return self.consume_threat_intel(['analysis'], timeout)
    
    def consume_anomalies(self, timeout: int = 30) -> List[Dict[str, Any]]:
        """
        Consume detected anomalies from Kafka
        
        Args:
            timeout: Timeout in seconds for consuming messages
            
        Returns:
            List of anomalies
        """
        return self.consume_threat_intel(['anomalies'], timeout)
    
    def consume_high_risk_threats(self, timeout: int = 30) -> List[Dict[str, Any]]:
        """
        Consume high-risk threats from Kafka
        
        Args:
            timeout: Timeout in seconds for consuming messages
            
        Returns:
            List of high-risk threats
        """
        return self.consume_threat_intel(['high_risk'], timeout)
    
    def close(self):
        """Close the Kafka consumer"""
        if self.consumer:
            try:
                self.consumer.close()
                logger.info("Kafka consumer closed successfully")
            except Exception as e:
                logger.error(f"Error closing Kafka consumer: {str(e)}")

# Example usage:
# config = Config()
# consumer = KafkaThreatConsumer(config)
# 
# # Consume threat intelligence data
# threat_data = consumer.consume_threat_intel(['nvd', 'attack'], timeout=60)
# for data in threat_data:
#     print(f"Topic: {data['topic']}, Key: {data['key']}, Value: {data['value']}")
# 
# # Consume analysis results
# results = consumer.consume_analysis_results(timeout=30)
# for result in results:
#     print(f"Analysis result: {result['value']}")
# 
# # Close consumer
# consumer.close()