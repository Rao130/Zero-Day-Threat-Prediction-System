"""
Streaming Pipeline for Zero-Day Threat Prediction System

This module implements a continuous streaming pipeline that fetches threat intelligence
data in real-time and processes it for immediate risk assessment.
"""

import logging
import time
import threading
import json
import re
from datetime import datetime, timedelta
from typing import Dict, Any, List, Optional
import queue
import pandas as pd

from utils.config import Config
from ingestion.nvd_ingestor import NVDIngestor
from ingestion.attack_ingestor import AttackIngestor
from ingestion.epss_ingestor import EPSSIngestor
from ingestion.additional_feeds import VirusTotalIngestor, AlienVaultOTXIngestor, IBMXForceIngestor
from ingestion.social_media_monitor import SocialMediaMonitor
from ingestion.dark_web_monitor import DarkWebMonitor
from ingestion.internal_telemetry import InternalTelemetryIntegrator
from analysis.anomaly_detector import AnomalyDetector
from response.soar_integrator import SOARIntegrator
from pipeline.lakehouse import Lakehouse
from scoring.baseline_scorer import BaselineScorer
from scoring.ai_scorer import AIScorer
from streaming.kafka_producer import KafkaThreatProducer

logger = logging.getLogger(__name__)

class StreamingPipeline:
    """Streaming pipeline for continuous threat intelligence processing"""
    
    def __init__(self, config: Config = None):
        """
        Initialize the streaming pipeline
        
        Args:
            config: Configuration object (optional, will use default if not provided)
        """
        self.config = config or Config()
        self.is_running = False
        self.refresh_interval = self.config.get('settings.auto_refresh', 60) * 60  # Convert to seconds
        self.prediction_window = self.config.get('settings.prediction_window', 7)
        self.scoring_method = self.config.get('settings.scoring_method', 'baseline')
        
        # Initialize components
        self.nvd_ingestor = NVDIngestor(self.config)
        self.attack_ingestor = AttackIngestor(self.config)
        self.epss_ingestor = EPSSIngestor(self.config)
        self.vt_ingestor = VirusTotalIngestor(self.config)
        self.otx_ingestor = AlienVaultOTXIngestor(self.config)
        self.xforce_ingestor = IBMXForceIngestor(self.config)
        self.social_media_monitor = SocialMediaMonitor(self.config)
        self.dark_web_monitor = DarkWebMonitor(self.config)
        self.internal_telemetry = InternalTelemetryIntegrator(self.config)
        self.anomaly_detector = AnomalyDetector(self.config)
        self.soar_integrator = SOARIntegrator(self.config)
        self.lakehouse = Lakehouse(self.config)
        self.kafka_producer = KafkaThreatProducer(self.config)  # Kafka producer for streaming
        
        # Choose scorer based on method
        if self.scoring_method == "ai":
            self.scorer = AIScorer(self.config)
            logger.info("Using AI scorer for streaming analysis")
        else:
            self.scorer = BaselineScorer(self.config)
            logger.info("Using baseline scorer for streaming analysis")
        
        # Data queues for streaming
        self.nvd_queue = queue.Queue(maxsize=100)
        self.attack_queue = queue.Queue(maxsize=100)
        self.epss_queue = queue.Queue(maxsize=100)
        self.vt_queue = queue.Queue(maxsize=100)
        self.otx_queue = queue.Queue(maxsize=100)
        self.xforce_queue = queue.Queue(maxsize=100)
        self.social_media_queue = queue.Queue(maxsize=100)
        self.dark_web_queue = queue.Queue(maxsize=100)
        self.internal_telemetry_queue = queue.Queue(maxsize=100)
        self.results_queue = queue.Queue(maxsize=100)
        
        # Feedback queue for online learning
        self.feedback_queue = queue.Queue(maxsize=1000)
        
        # Threading components
        self.threads = []
        self.lock = threading.Lock()
        
        # Latest data storage
        self.latest_nvd_data = None
        self.latest_attack_data = None
        self.latest_epss_data = None
        self.latest_vt_data = None
        self.latest_otx_data = None
        self.latest_xforce_data = None
        self.latest_social_media_data = None
        self.latest_dark_web_data = None
        self.latest_internal_telemetry_data = None
        self.latest_results = None
        
        # Performance tracking
        self.processing_stats = {
            'total_processed': 0,
            'high_risk_detected': 0,
            'last_update': None
        }
        
        logger.info("StreamingPipeline initialized")
    
    def start(self) -> None:
        """Start the streaming pipeline"""
        if self.is_running:
            logger.warning("Streaming pipeline is already running")
            return
        
        logger.info("Starting streaming pipeline")
        self.is_running = True
        
        # Start data ingestion threads
        nvd_thread = threading.Thread(target=self._ingest_nvd_data, daemon=True, name="NVD_Ingestor")
        attack_thread = threading.Thread(target=self._ingest_attack_data, daemon=True, name="ATTACK_Ingestor")
        epss_thread = threading.Thread(target=self._ingest_epss_data, daemon=True, name="EPSS_Ingestor")
        vt_thread = threading.Thread(target=self._ingest_vt_data, daemon=True, name="VT_Ingestor")
        otx_thread = threading.Thread(target=self._ingest_otx_data, daemon=True, name="OTX_Ingestor")
        xforce_thread = threading.Thread(target=self._ingest_xforce_data, daemon=True, name="XForce_Ingestor")
        social_media_thread = threading.Thread(target=self._monitor_social_media, daemon=True, name="SocialMedia_Monitor")
        dark_web_thread = threading.Thread(target=self._monitor_dark_web, daemon=True, name="DarkWeb_Monitor")
        internal_telemetry_thread = threading.Thread(target=self._collect_internal_telemetry, daemon=True, name="InternalTelemetry_Collector")
        processing_thread = threading.Thread(target=self._process_data, daemon=True, name="Data_Processor")
        feedback_thread = threading.Thread(target=self._process_feedback, daemon=True, name="Feedback_Processor")
        
        self.threads = [nvd_thread, attack_thread, epss_thread, vt_thread, otx_thread, xforce_thread, social_media_thread, dark_web_thread, internal_telemetry_thread, processing_thread, feedback_thread]
        
        # Start all threads
        for thread in self.threads:
            thread.start()
        
        logger.info("Streaming pipeline started with %d threads", len(self.threads))
    
    def stop(self) -> None:
        """Stop the streaming pipeline"""
        if not self.is_running:
            logger.warning("Streaming pipeline is not running")
            return
        
        logger.info("Stopping streaming pipeline")
        self.is_running = False
        
        # Close Kafka producer
        if self.kafka_producer:
            try:
                self.kafka_producer.close()
                logger.info("Kafka producer closed")
            except Exception as e:
                logger.error("Error closing Kafka producer: %s", str(e))
        
        # Wait for threads to finish with better handling
        logger.info("Waiting for %d threads to finish...", len(self.threads))
        for i, thread in enumerate(self.threads):
            if thread.is_alive():
                logger.info("Waiting for thread %d (%s) to finish...", i, thread.name)
                try:
                    thread.join(timeout=2)  # Reduced timeout for better responsiveness
                    if thread.is_alive():
                        logger.warning("Thread %d (%s) did not finish in time", i, thread.name)
                except KeyboardInterrupt:
                    logger.warning("Interrupted while waiting for thread %d (%s)", i, thread.name)
                    # Don't re-raise, continue with other threads
                except Exception as e:
                    logger.error("Error waiting for thread %d (%s): %s", i, thread.name, str(e))
        
        logger.info("Streaming pipeline stopped")
    
    def _ingest_nvd_data(self) -> None:
        """Continuously ingest NVD data"""
        logger.info("Starting NVD data ingestion thread")
        
        # Initial fetch
        try:
            logger.info("Fetching initial NVD data")
            nvd_data = self.nvd_ingestor.ingest()
            self.latest_nvd_data = nvd_data
            if not self.nvd_queue.full():
                self.nvd_queue.put(nvd_data)
            logger.info("Initial NVD data fetched (%d vulnerabilities)", 
                       nvd_data.get('totalResults', 0))
            
            # Send to Kafka if enabled
            if self.kafka_producer.enabled:
                self.kafka_producer.send_threat_intel(nvd_data, 'nvd')
                logger.info("Sent initial NVD data to Kafka")
        except Exception as e:
            logger.error("Error in initial NVD data ingestion: %s", str(e))
        
        while self.is_running:
            try:
                logger.info("Fetching latest NVD data")
                nvd_data = self.nvd_ingestor.ingest()
                
                # Update latest data
                self.latest_nvd_data = nvd_data
                
                # Put data in queue for processing
                if not self.nvd_queue.full():
                    self.nvd_queue.put(nvd_data)
                    logger.info("NVD data queued for processing (%d vulnerabilities)", 
                               nvd_data.get('totalResults', 0))
                else:
                    logger.warning("NVD queue is full, dropping data")
                
                # Send to Kafka if enabled
                if self.kafka_producer.enabled:
                    self.kafka_producer.send_threat_intel(nvd_data, 'nvd')
                    logger.info("Sent NVD data to Kafka")
                
                # Wait for next refresh
                time.sleep(self.refresh_interval)
                
            except Exception as e:
                logger.error("Error in NVD data ingestion: %s", str(e))
                time.sleep(60)  # Wait 1 minute before retrying
    
    def _ingest_attack_data(self) -> None:
        """Continuously ingest ATT&CK data"""
        logger.info("Starting ATT&CK data ingestion thread")
        
        # Initial fetch
        try:
            logger.info("Fetching initial ATT&CK data")
            attack_data = self.attack_ingestor.ingest()
            self.latest_attack_data = attack_data
            if not self.attack_queue.full():
                self.attack_queue.put(attack_data)
            logger.info("Initial ATT&CK data fetched (%d objects)", 
                       len(attack_data.get('objects', [])))
            
            # Send to Kafka if enabled
            if self.kafka_producer.enabled:
                self.kafka_producer.send_threat_intel(attack_data, 'attack')
                logger.info("Sent initial ATT&CK data to Kafka")
        except Exception as e:
            logger.error("Error in initial ATT&CK data ingestion: %s", str(e))
        
        while self.is_running:
            try:
                logger.info("Fetching latest ATT&CK data")
                attack_data = self.attack_ingestor.ingest()
                
                # Update latest data
                self.latest_attack_data = attack_data
                
                # Put data in queue for processing
                if not self.attack_queue.full():
                    self.attack_queue.put(attack_data)
                    logger.info("ATT&CK data queued for processing (%d objects)", 
                               len(attack_data.get('objects', [])))
                else:
                    logger.warning("ATT&CK queue is full, dropping data")
                
                # Send to Kafka if enabled
                if self.kafka_producer.enabled:
                    self.kafka_producer.send_threat_intel(attack_data, 'attack')
                    logger.info("Sent ATT&CK data to Kafka")
                
                # Wait for next refresh (ATT&CK data updates less frequently)
                time.sleep(self.refresh_interval * 4)  # 4 times the normal interval
                
            except Exception as e:
                logger.error("Error in ATT&CK data ingestion: %s", str(e))
                time.sleep(300)  # Wait 5 minutes before retrying
    
    def _ingest_epss_data(self) -> None:
        """Continuously ingest EPSS data"""
        logger.info("Starting EPSS data ingestion thread")
        
        # Initial fetch
        try:
            logger.info("Fetching initial EPSS data")
            epss_data = self.epss_ingestor.ingest()
            self.latest_epss_data = epss_data
            if not self.epss_queue.full():
                self.epss_queue.put(epss_data)
            logger.info("Initial EPSS data fetched (%d records)", len(epss_data))
            
            # Send to Kafka if enabled
            if self.kafka_producer.enabled:
                # Convert DataFrame to dict for Kafka serialization
                if isinstance(epss_data, pd.DataFrame):
                    epss_dict = epss_data.to_dict('records')
                else:
                    epss_dict = epss_data
                self.kafka_producer.send_threat_intel({'data': epss_dict}, 'epss')
                logger.info("Sent initial EPSS data to Kafka")
        except Exception as e:
            logger.error("Error in initial EPSS data ingestion: %s", str(e))
        
        while self.is_running:
            try:
                logger.info("Fetching latest EPSS data")
                epss_data = self.epss_ingestor.ingest()
                
                # Update latest data
                self.latest_epss_data = epss_data
                
                # Put data in queue for processing
                if not self.epss_queue.full():
                    self.epss_queue.put(epss_data)
                    logger.info("EPSS data queued for processing (%d records)", len(epss_data))
                else:
                    logger.warning("EPSS queue is full, dropping data")
                
                # Send to Kafka if enabled
                if self.kafka_producer.enabled:
                    # Convert DataFrame to dict for Kafka serialization
                    if isinstance(epss_data, pd.DataFrame):
                        epss_dict = epss_data.to_dict('records')
                    else:
                        epss_dict = epss_data
                    self.kafka_producer.send_threat_intel({'data': epss_dict}, 'epss')
                    logger.info("Sent EPSS data to Kafka")
                
                # Wait for next refresh
                time.sleep(self.refresh_interval)
                
            except Exception as e:
                logger.error("Error in EPSS data ingestion: %s", str(e))
                time.sleep(60)  # Wait 1 minute before retrying
    
    def _ingest_vt_data(self) -> None:
        """Continuously ingest VirusTotal data"""
        logger.info("Starting VirusTotal data ingestion thread")
        
        # Check if enabled
        if not self.config.get('data_sources.virustotal.enabled', False):
            logger.info("VirusTotal ingestor is disabled, skipping")
            return
        
        # Initial fetch
        try:
            logger.info("Fetching initial VirusTotal data")
            vt_data = self.vt_ingestor.ingest()
            self.latest_vt_data = vt_data
            if not self.vt_queue.full():
                self.vt_queue.put(vt_data)
            logger.info("Initial VirusTotal data fetched (%d records)", len(vt_data))
        except Exception as e:
            logger.error("Error in initial VirusTotal data ingestion: %s", str(e))
        
        while self.is_running:
            try:
                logger.info("Fetching latest VirusTotal data")
                vt_data = self.vt_ingestor.ingest()
                
                # Update latest data
                self.latest_vt_data = vt_data
                
                # Put data in queue for processing
                if not self.vt_queue.full():
                    self.vt_queue.put(vt_data)
                    logger.info("VirusTotal data queued for processing (%d records)", len(vt_data))
                else:
                    logger.warning("VirusTotal queue is full, dropping data")
                
                # Wait for next refresh
                vt_refresh_interval = self.config.get('data_sources.virustotal.update_frequency_hours', 1) * 3600
                time.sleep(vt_refresh_interval)
                
            except Exception as e:
                logger.error("Error in VirusTotal data ingestion: %s", str(e))
                time.sleep(60)  # Wait 1 minute before retrying
    
    def _ingest_otx_data(self) -> None:
        """Continuously ingest AlienVault OTX data"""
        logger.info("Starting AlienVault OTX data ingestion thread")
        
        # Check if enabled
        if not self.config.get('data_sources.alienvault_otx.enabled', False):
            logger.info("AlienVault OTX ingestor is disabled, skipping")
            return
        
        # Initial fetch
        try:
            logger.info("Fetching initial AlienVault OTX data")
            otx_data = self.otx_ingestor.ingest()
            self.latest_otx_data = otx_data
            if not self.otx_queue.full():
                self.otx_queue.put(otx_data)
            logger.info("Initial AlienVault OTX data fetched (%d records)", len(otx_data))
        except Exception as e:
            logger.error("Error in initial AlienVault OTX data ingestion: %s", str(e))
        
        while self.is_running:
            try:
                logger.info("Fetching latest AlienVault OTX data")
                otx_data = self.otx_ingestor.ingest()
                
                # Update latest data
                self.latest_otx_data = otx_data
                
                # Put data in queue for processing
                if not self.otx_queue.full():
                    self.otx_queue.put(otx_data)
                    logger.info("AlienVault OTX data queued for processing (%d records)", len(otx_data))
                else:
                    logger.warning("AlienVault OTX queue is full, dropping data")
                
                # Wait for next refresh
                otx_refresh_interval = self.config.get('data_sources.alienvault_otx.update_frequency_hours', 6) * 3600
                time.sleep(otx_refresh_interval)
                
            except Exception as e:
                logger.error("Error in AlienVault OTX data ingestion: %s", str(e))
                time.sleep(300)  # Wait 5 minutes before retrying
    
    def _ingest_xforce_data(self) -> None:
        """Continuously ingest IBM X-Force data"""
        logger.info("Starting IBM X-Force data ingestion thread")
        
        # Check if enabled
        if not self.config.get('data_sources.ibm_xforce.enabled', False):
            logger.info("IBM X-Force ingestor is disabled, skipping")
            return
        
        # Initial fetch
        try:
            logger.info("Fetching initial IBM X-Force data")
            xforce_data = self.xforce_ingestor.ingest()
            self.latest_xforce_data = xforce_data
            if not self.xforce_queue.full():
                self.xforce_queue.put(xforce_data)
            logger.info("Initial IBM X-Force data fetched (%d records)", len(xforce_data))
        except Exception as e:
            logger.error("Error in initial IBM X-Force data ingestion: %s", str(e))
        
        while self.is_running:
            try:
                logger.info("Fetching latest IBM X-Force data")
                xforce_data = self.xforce_ingestor.ingest()
                
                # Update latest data
                self.latest_xforce_data = xforce_data
                
                # Put data in queue for processing
                if not self.xforce_queue.full():
                    self.xforce_queue.put(xforce_data)
                    logger.info("IBM X-Force data queued for processing (%d records)", len(xforce_data))
                else:
                    logger.warning("IBM X-Force queue is full, dropping data")
                
                # Wait for next refresh
                xforce_refresh_interval = self.config.get('data_sources.ibm_xforce.update_frequency_hours', 6) * 3600
                time.sleep(xforce_refresh_interval)
                
            except Exception as e:
                logger.error("Error in IBM X-Force data ingestion: %s", str(e))
                time.sleep(300)  # Wait 5 minutes before retrying
    
    def _monitor_social_media(self) -> None:
        """Continuously monitor social media for security discussions"""
        logger.info("Starting social media monitoring thread")
        
        # Check if enabled
        if not self.config.get('social_media.enabled', False):
            logger.info("Social media monitoring is disabled, skipping")
            return
        
        # Initial fetch
        try:
            logger.info("Fetching initial social media data")
            twitter_data = self.social_media_monitor.monitor_twitter("zero day exploit OR CVE-", 50)
            reddit_data = self.social_media_monitor.monitor_reddit("cybersecurity", 30)
            forum_data = self.social_media_monitor.monitor_security_forums()
            
            # Combine all social media data
            social_media_data = {
                'twitter': twitter_data,
                'reddit': reddit_data,
                'forums': forum_data,
                'timestamp': datetime.now().isoformat()
            }
            
            self.latest_social_media_data = social_media_data
            if not self.social_media_queue.full():
                self.social_media_queue.put(social_media_data)
            logger.info("Initial social media data fetched (Twitter: %d, Reddit: %d, Forums: %d)", 
                       len(twitter_data), len(reddit_data), len(forum_data))
        except Exception as e:
            logger.error("Error in initial social media monitoring: %s", str(e))
        
        while self.is_running:
            try:
                logger.info("Fetching latest social media data")
                twitter_data = self.social_media_monitor.monitor_twitter("zero day exploit OR CVE-", 50)
                reddit_data = self.social_media_monitor.monitor_reddit("cybersecurity", 30)
                forum_data = self.social_media_monitor.monitor_security_forums()
                
                # Combine all social media data
                social_media_data = {
                    'twitter': twitter_data,
                    'reddit': reddit_data,
                    'forums': forum_data,
                    'timestamp': datetime.now().isoformat()
                }
                
                # Update latest data
                self.latest_social_media_data = social_media_data
                
                # Put data in queue for processing
                if not self.social_media_queue.full():
                    self.social_media_queue.put(social_media_data)
                    logger.info("Social media data queued for processing (Twitter: %d, Reddit: %d, Forums: %d)", 
                               len(twitter_data), len(reddit_data), len(forum_data))
                else:
                    logger.warning("Social media queue is full, dropping data")
                
                # Wait for next refresh (every 30 minutes for social media)
                time.sleep(1800)  # 30 minutes
                
            except Exception as e:
                logger.error("Error in social media monitoring: %s", str(e))
                time.sleep(600)  # Wait 10 minutes before retrying
    
    def _monitor_dark_web(self) -> None:
        """Continuously monitor dark web for early exploit detection"""
        logger.info("Starting dark web monitoring thread")
        
        # Check if enabled
        if not self.config.get('dark_web.enabled', False):
            logger.info("Dark web monitoring is disabled, skipping")
            return
        
        # Initial fetch
        try:
            logger.info("Fetching initial dark web data")
            exploit_data = self.dark_web_monitor.scan_for_exploits()
            forum_data = self.dark_web_monitor.monitor_forums()
            
            # Combine all dark web data
            dark_web_data = {
                'exploits': exploit_data,
                'discussions': forum_data,
                'timestamp': datetime.now().isoformat()
            }
            
            self.latest_dark_web_data = dark_web_data
            if not self.dark_web_queue.full():
                self.dark_web_queue.put(dark_web_data)
            logger.info("Initial dark web data fetched (Exploits: %d, Discussions: %d)", 
                       len(exploit_data), len(forum_data))
        except Exception as e:
            logger.error("Error in initial dark web monitoring: %s", str(e))
        
        while self.is_running:
            try:
                logger.info("Fetching latest dark web data")
                exploit_data = self.dark_web_monitor.scan_for_exploits()
                forum_data = self.dark_web_monitor.monitor_forums()
                
                # Combine all dark web data
                dark_web_data = {
                    'exploits': exploit_data,
                    'discussions': forum_data,
                    'timestamp': datetime.now().isoformat()
                }
                
                # Update latest data
                self.latest_dark_web_data = dark_web_data
                
                # Put data in queue for processing
                if not self.dark_web_queue.full():
                    self.dark_web_queue.put(dark_web_data)
                    logger.info("Dark web data queued for processing (Exploits: %d, Discussions: %d)", 
                               len(exploit_data), len(forum_data))
                else:
                    logger.warning("Dark web queue is full, dropping data")
                
                # Wait for next refresh (every hour for dark web)
                time.sleep(3600)  # 1 hour
                
            except Exception as e:
                logger.error("Error in dark web monitoring: %s", str(e))
                time.sleep(600)  # Wait 10 minutes before retrying
    
    def _collect_internal_telemetry(self) -> None:
        """Continuously collect internal telemetry data"""
        logger.info("Starting internal telemetry collection thread")
        
        # Check if any internal telemetry source is enabled
        siem_enabled = self.config.get('internal_telemetry.siem.enabled', False)
        edr_enabled = self.config.get('internal_telemetry.edr.enabled', False)
        network_enabled = self.config.get('internal_telemetry.network.enabled', False)
        
        if not (siem_enabled or edr_enabled or network_enabled):
            logger.info("All internal telemetry sources are disabled, skipping")
            return
        
        # Initial fetch
        try:
            logger.info("Fetching initial internal telemetry data")
            siem_alerts = self.internal_telemetry.collect_siem_alerts(24) if siem_enabled else []
            edr_events = self.internal_telemetry.collect_edr_events(24) if edr_enabled else []
            network_events = self.internal_telemetry.collect_network_events(24) if network_enabled else []
            
            # Correlate events
            correlated_events = self.internal_telemetry.correlate_events(
                siem_alerts, edr_events, network_events
            )
            
            # Combine all internal telemetry data
            internal_telemetry_data = {
                'siem_alerts': siem_alerts,
                'edr_events': edr_events,
                'network_events': network_events,
                'correlated_events': correlated_events,
                'timestamp': datetime.now().isoformat()
            }
            
            self.latest_internal_telemetry_data = internal_telemetry_data
            if not self.internal_telemetry_queue.full():
                self.internal_telemetry_queue.put(internal_telemetry_data)
            logger.info("Initial internal telemetry data fetched (SIEM: %d, EDR: %d, Network: %d, Correlated: %d)", 
                       len(siem_alerts), len(edr_events), len(network_events), len(correlated_events))
        except Exception as e:
            logger.error("Error in initial internal telemetry collection: %s", str(e))
        
        while self.is_running:
            try:
                logger.info("Fetching latest internal telemetry data")
                siem_alerts = self.internal_telemetry.collect_siem_alerts(24) if siem_enabled else []
                edr_events = self.internal_telemetry.collect_edr_events(24) if edr_enabled else []
                network_events = self.internal_telemetry.collect_network_events(24) if network_enabled else []
                
                # Correlate events
                correlated_events = self.internal_telemetry.correlate_events(
                    siem_alerts, edr_events, network_events
                )
                
                # Combine all internal telemetry data
                internal_telemetry_data = {
                    'siem_alerts': siem_alerts,
                    'edr_events': edr_events,
                    'network_events': network_events,
                    'correlated_events': correlated_events,
                    'timestamp': datetime.now().isoformat()
                }
                
                # Update latest data
                self.latest_internal_telemetry_data = internal_telemetry_data
                
                # Put data in queue for processing
                if not self.internal_telemetry_queue.full():
                    self.internal_telemetry_queue.put(internal_telemetry_data)
                    logger.info("Internal telemetry data queued for processing (SIEM: %d, EDR: %d, Network: %d, Correlated: %d)", 
                               len(siem_alerts), len(edr_events), len(network_events), len(correlated_events))
                else:
                    logger.warning("Internal telemetry queue is full, dropping data")
                
                # Wait for next refresh (every 15 minutes for internal telemetry)
                time.sleep(900)  # 15 minutes
                
            except Exception as e:
                logger.error("Error in internal telemetry collection: %s", str(e))
                time.sleep(300)  # Wait 5 minutes before retrying
    
    def _process_data(self) -> None:
        """Process ingested data and generate risk scores"""
        logger.info("Starting data processing thread")
        
        while self.is_running:
            try:
                # Get data from queues (non-blocking)
                nvd_data = self.latest_nvd_data
                attack_data = self.latest_attack_data
                epss_data = self.latest_epss_data
                vt_data = self.latest_vt_data
                otx_data = self.latest_otx_data
                xforce_data = self.latest_xforce_data
                social_media_data = self.latest_social_media_data
                dark_web_data = self.latest_dark_web_data
                internal_telemetry_data = self.latest_internal_telemetry_data
                
                # Process data if we have any
                if nvd_data or attack_data or epss_data or vt_data or otx_data or xforce_data or social_media_data or dark_web_data or internal_telemetry_data:
                    results = self._analyze_threats(
                        nvd_data or {},
                        attack_data or {},
                        epss_data,
                        vt_data or [],
                        otx_data or [],
                        xforce_data or [],
                        social_media_data or {},
                        dark_web_data or {},
                        internal_telemetry_data or {}
                    )
                    
                    # Update latest results
                    self.latest_results = results
                    
                    # Update processing stats
                    self.processing_stats['total_processed'] += results.get('total_vulnerabilities', 0)
                    self.processing_stats['high_risk_detected'] += results.get('high_risk_count', 0)
                    self.processing_stats['last_update'] = datetime.now().isoformat()
                    
                    # Put results in queue
                    if not self.results_queue.full():
                        self.results_queue.put(results)
                        logger.info("Analysis results queued")
                    else:
                        logger.warning("Results queue is full, dropping results")
                
                # Store data in lakehouse periodically
                if nvd_data and attack_data:
                    # Only store NVD and ATT&CK data, EPSS data might be empty
                    try:
                        logger.info("Storing data in lakehouse")
                        self.lakehouse.store_nvd_data(nvd_data)
                        self.lakehouse.store_attack_data(attack_data)
                        # Store EPSS data only if it's not empty
                        if epss_data is not None and not (isinstance(epss_data, pd.DataFrame) and epss_data.empty):
                            self.lakehouse.store_epss_data(epss_data)
                        # Store threat intelligence data
                        if vt_data:
                            self.lakehouse.store_threat_intel_data('virustotal', vt_data)
                        if otx_data:
                            self.lakehouse.store_threat_intel_data('alienvault', otx_data)
                        if xforce_data:
                            self.lakehouse.store_threat_intel_data('xforce', xforce_data)
                        # Store social media data
                        if social_media_data:
                            # For now, we'll just log that we have social media data
                            logger.info("Social media data available for analysis")
                        # Store dark web data
                        if dark_web_data:
                            self.lakehouse.store_threat_intel_data('darkweb', dark_web_data.get('exploits', []))
                        # Store internal telemetry data
                        if internal_telemetry_data:
                            self.lakehouse.store_threat_intel_data('internal_telemetry', internal_telemetry_data.get('correlated_events', []))
                        logger.info("Data stored successfully in lakehouse")
                    except Exception as e:
                        logger.error("Error storing data in lakehouse: %s", str(e))
                
                # Wait a bit before next check
                time.sleep(30)  # Check every 30 seconds
                
            except Exception as e:
                logger.error("Error in data processing: %s", str(e))
                time.sleep(30)  # Wait 30 seconds before retrying
    
    def _process_feedback(self) -> None:
        """Process feedback for online learning"""
        logger.info("Starting feedback processing thread")
        
        while self.is_running:
            try:
                # Process feedback from queue
                while not self.feedback_queue.empty():
                    feedback = self.feedback_queue.get_nowait()
                    self._handle_feedback(feedback)
                
                # Sleep briefly
                time.sleep(5)
            except queue.Empty:
                # No feedback in queue, continue
                time.sleep(10)
            except Exception as e:
                logger.error("Error in feedback processing: %s", str(e))
                time.sleep(30)
    
    def _handle_feedback(self, feedback: Dict[str, Any]) -> None:
        """
        Handle feedback for online learning
        
        Args:
            feedback: Feedback data dictionary
        """
        try:
            if isinstance(self.scorer, AIScorer):
                # Add feedback to AI scorer for online learning
                self.scorer.update_model_with_feedback(
                    feedback.get('features', {}),
                    feedback.get('label', 0),
                    feedback.get('confidence', 1.0)
                )
                logger.info("Feedback processed for online learning")
            else:
                logger.info("Feedback received but scorer is not AI-based, ignoring")
        except Exception as e:
            logger.error("Error handling feedback: %s", str(e))
    
    def _store_data(self, nvd_data: Dict[str, Any], attack_data: Dict[str, Any], 
                   epss_data: Any) -> None:
        """
        Store data in lakehouse for persistence
        
        Args:
            nvd_data: NVD data dictionary
            attack_data: ATT&CK data dictionary
            epss_data: EPSS data DataFrame or similar structure
        """
        try:
            logger.info("Storing data in lakehouse")
            self.lakehouse.store_nvd_data(nvd_data)
            self.lakehouse.store_attack_data(attack_data)
            # Store EPSS data only if it's not empty
            if epss_data is not None and not (isinstance(epss_data, pd.DataFrame) and epss_data.empty):
                self.lakehouse.store_epss_data(epss_data)
            logger.info("Data stored successfully in lakehouse")
        except Exception as e:
            logger.error("Error storing data in lakehouse: %s", str(e))
    
    def _analyze_threats(self, nvd_data: Dict[str, Any], attack_data: Dict[str, Any], 
                        epss_data: Any, vt_data: List[Dict[str, Any]] = None,
                        otx_data: List[Dict[str, Any]] = None, 
                        xforce_data: List[Dict[str, Any]] = None,
                        social_media_data: Dict[str, Any] = None,
                        dark_web_data: Dict[str, Any] = None,
                        internal_telemetry_data: Dict[str, Any] = None) -> Dict[str, Any]:
        """
        Analyze threats and generate risk scores
        
        Args:
            nvd_data: NVD data dictionary
            attack_data: ATT&CK data dictionary
            epss_data: EPSS data DataFrame or similar structure
            vt_data: VirusTotal data list
            otx_data: AlienVault OTX data list
            xforce_data: IBM X-Force data list
            social_media_data: Social media monitoring data
            dark_web_data: Dark web monitoring data
            internal_telemetry_data: Internal telemetry data
            
        Returns:
            Dictionary containing analysis results
        """
        try:
            logger.info("Starting threat analysis")
            
            # Generate features using lakehouse
            # Handle case where epss_data might be None or empty
            if epss_data is None or (isinstance(epss_data, pd.DataFrame) and epss_data.empty):
                # Create an empty DataFrame with the expected structure
                epss_data = pd.DataFrame(columns=['cve', 'epss', 'percentile'])
            
            features = self.lakehouse._process_features(
                nvd_data, attack_data, epss_data, self.prediction_window
            )
            logger.info("Generated %d feature records", len(features))
            
            # Send features to Kafka for stream processing
            if self.kafka_producer.enabled:
                for feature in features:
                    self.kafka_producer.send_threat_intel(feature, 'features')
                logger.info("Sent %d features to Kafka", len(features))
            
            # Enhance features with additional threat intelligence
            enhanced_features = self._enhance_features_with_ti(
                features, vt_data, otx_data, xforce_data
            )
            
            # Further enhance with social media intelligence
            if social_media_data:
                enhanced_features = self._enhance_features_with_social_media(
                    enhanced_features, social_media_data
                )
            
            # Further enhance with dark web intelligence
            if dark_web_data:
                enhanced_features = self._enhance_features_with_dark_web(
                    enhanced_features, dark_web_data
                )
            
            # Further enhance with internal telemetry intelligence
            if internal_telemetry_data:
                enhanced_features = self._enhance_features_with_internal_telemetry(
                    enhanced_features, internal_telemetry_data
                )
            
            # Detect anomalies in the enhanced features
            anomalies = self.anomaly_detector.detect_anomalies(enhanced_features)
            logger.info(f"Detected {len(anomalies)} anomalies")
            
            # Send anomalies to Kafka
            if self.kafka_producer.enabled and anomalies:
                self.kafka_producer.send_anomalies(anomalies)
                logger.info("Sent %d anomalies to Kafka", len(anomalies))
            
            # Score vulnerabilities
            scores = self.scorer.score(enhanced_features)
            logger.info("Scored %d vulnerabilities", len(scores))
            
            # Send scores to Kafka
            if self.kafka_producer.enabled and scores:
                for score in scores:
                    self.kafka_producer.send_threat_intel(score, 'scores')
                logger.info("Sent %d scores to Kafka", len(scores))
            
            # Sort by risk score (highest first)
            sorted_scores = sorted(scores, key=lambda x: x['risk_score'], reverse=True)
            
            # Trigger automated responses for high-risk threats
            high_risk_threats = [score for score in scores if score['risk_score'] >= 0.8]
            if high_risk_threats:
                self._trigger_automated_responses(high_risk_threats)
            
            # Send high-risk threats to Kafka
            if self.kafka_producer.enabled and high_risk_threats:
                for threat in high_risk_threats:
                    self.kafka_producer.send_threat_intel(threat, 'high_risk')
                logger.info("Sent %d high-risk threats to Kafka", len(high_risk_threats))
            
            # Create results structure
            results = {
                "timestamp": datetime.now().isoformat(),
                "total_vulnerabilities": len(scores),
                "high_risk_count": len([s for s in scores if s['risk_score'] >= 0.8]),
                "top_threats": sorted_scores[:20],  # Top 20 threats
                "anomalies": anomalies[:10],  # Top 10 anomalies
                "anomaly_summary": self.anomaly_detector.get_anomaly_summary(),
                "scoring_method": self.scoring_method,
                "processing_stats": self.processing_stats
            }
            
            # Send results to Kafka
            if self.kafka_producer.enabled:
                self.kafka_producer.send_analysis_results(results)
                logger.info("Sent analysis results to Kafka")
            
            logger.info("Threat analysis completed")
            return results
            
        except Exception as e:
            logger.error("Error in threat analysis: %s", str(e))
            return {
                "timestamp": datetime.now().isoformat(),
                "error": str(e),
                "total_vulnerabilities": 0,
                "high_risk_count": 0,
                "top_threats": [],
                "anomalies": [],
                "anomaly_summary": {},
                "scoring_method": self.scoring_method,
                "processing_stats": self.processing_stats
            }
    
    def _trigger_automated_responses(self, high_risk_threats: List[Dict[str, Any]]) -> None:
        """
        Trigger automated responses for high-risk threats
        
        Args:
            high_risk_threats: List of high-risk threat scores
        """
        if not self.soar_integrator.enabled:
            logger.info("SOAR integration is disabled, skipping automated responses")
            return
        
        logger.info(f"Triggering automated responses for {len(high_risk_threats)} high-risk threats")
        
        try:
            for threat in high_risk_threats:
                # Create incident in SOAR platform
                incident_id = self.soar_integrator.create_incident(threat)
                
                if incident_id:
                    logger.info(f"Created incident {incident_id} for threat {threat.get('cve_id', 'unknown')}")
                    
                    # Add relevant artifacts
                    artifacts = self._prepare_artifacts_for_threat(threat)
                    if artifacts:
                        self.soar_integrator.add_artifacts(incident_id, artifacts)
                    
                    # Execute response playbook
                    playbook_params = {
                        'incident_id': incident_id,
                        'cve_id': threat.get('cve_id', 'unknown'),
                        'asset_name': threat.get('asset_name', 'unknown'),
                        'risk_score': threat.get('risk_score', 0)
                    }
                    execution_id = self.soar_integrator.execute_playbook('zero_day_response', playbook_params)
                    
                    if execution_id:
                        logger.info(f"Executed response playbook for incident {incident_id}")
                else:
                    logger.warning(f"Failed to create incident for threat {threat.get('cve_id', 'unknown')}")
        
        except Exception as e:
            logger.error(f"Error triggering automated responses: {str(e)}")
    
    def _prepare_artifacts_for_threat(self, threat: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Prepare artifacts for a threat
        
        Args:
            threat: Threat data
            
        Returns:
            List of artifact data
        """
        artifacts = []
        
        # Add CVE information
        cve_id = threat.get('cve_id')
        if cve_id and cve_id != 'Unknown':
            artifacts.append({
                'name': f'CVE Reference: {cve_id}',
                'type': 'url',
                'value': f'https://nvd.nist.gov/vuln/detail/{cve_id}',
                'description': f'NVD reference for {cve_id}',
                'severity': 'high',
                'tags': ['cve', 'vulnerability']
            })
        
        # Add asset information
        asset_name = threat.get('asset_name')
        if asset_name and asset_name != 'Unknown':
            artifacts.append({
                'name': f'Affected Asset: {asset_name}',
                'type': 'hostname',
                'value': asset_name,
                'description': f'Asset affected by the threat',
                'severity': 'medium',
                'tags': ['asset', 'host']
            })
        
        # Add risk score information
        risk_score = threat.get('risk_score', 0)
        if risk_score > 0:
            artifacts.append({
                'name': f'Risk Score: {risk_score:.3f}',
                'type': 'custom',
                'value': str(risk_score),
                'description': f'Calculated risk score for the threat',
                'severity': 'high' if risk_score >= 0.8 else 'medium' if risk_score >= 0.6 else 'low',
                'tags': ['risk', 'score']
            })
        
        return artifacts
    
    def _enhance_features_with_ti(self, features: List[Dict[str, Any]], 
                                 vt_data: List[Dict[str, Any]], 
                                 otx_data: List[Dict[str, Any]], 
                                 xforce_data: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Enhance features with additional threat intelligence data
        
        Args:
            features: Base features from NVD/EPSS/ATT&CK
            vt_data: VirusTotal threat intelligence data
            otx_data: AlienVault OTX threat intelligence data
            xforce_data: IBM X-Force threat intelligence data
            
        Returns:
            Enhanced features with additional threat intelligence
        """
        # Create lookup dictionaries for quick access
        vt_lookup = {item.get('hash', item.get('id')): item for item in vt_data if item}
        otx_lookup = {item.get('indicator', item.get('id')): item for item in otx_data if item}
        xforce_lookup = {item.get('ip', item.get('hash', item.get('id'))): item for item in xforce_data if item}
        
        # Enhance each feature with threat intelligence
        enhanced_features = []
        for feature in features:
            cve_id = feature.get('cve_id', '')
            enhanced_feature = feature.copy()
            
            # Add threat intelligence indicators
            ti_indicators = []
            
            # Check VirusTotal for the CVE
            if cve_id in vt_lookup:
                vt_info = vt_lookup[cve_id]
                ti_indicators.append(f"VT: {vt_info.get('malicious_votes', 0)} malicious reports")
                # Increase risk score based on VT reports
                malicious_votes = vt_info.get('malicious_votes', 0)
                if malicious_votes > 10:
                    enhanced_feature['vt_risk_factor'] = 1.5
                elif malicious_votes > 5:
                    enhanced_feature['vt_risk_factor'] = 1.2
                else:
                    enhanced_feature['vt_risk_factor'] = 1.0
            
            # Check AlienVault OTX for the CVE
            if cve_id in otx_lookup:
                otx_info = otx_lookup[cve_id]
                ti_indicators.append(f"OTX: {len(otx_info.get('pulse_info', {}).get('pulses', []))} pulses")
                # Increase risk score based on pulse count
                pulse_count = len(otx_info.get('pulse_info', {}).get('pulses', []))
                if pulse_count > 5:
                    enhanced_feature['otx_risk_factor'] = 1.4
                elif pulse_count > 2:
                    enhanced_feature['otx_risk_factor'] = 1.2
                else:
                    enhanced_feature['otx_risk_factor'] = 1.0
            
            # Check IBM X-Force for the CVE
            if cve_id in xforce_lookup:
                xforce_info = xforce_lookup[cve_id]
                risk_level = xforce_info.get('risk', 0)
                ti_indicators.append(f"X-Force: Risk level {risk_level}")
                # Increase risk score based on X-Force risk level
                if risk_level > 8:
                    enhanced_feature['xforce_risk_factor'] = 1.6
                elif risk_level > 5:
                    enhanced_feature['xforce_risk_factor'] = 1.3
                else:
                    enhanced_feature['xforce_risk_factor'] = 1.0
            
            # Add TI indicators to feature
            enhanced_feature['threat_intel_indicators'] = '; '.join(ti_indicators) if ti_indicators else 'None'
            
            # Calculate combined risk factor
            vt_factor = enhanced_feature.get('vt_risk_factor', 1.0)
            otx_factor = enhanced_feature.get('otx_risk_factor', 1.0)
            xforce_factor = enhanced_feature.get('xforce_risk_factor', 1.0)
            combined_factor = vt_factor * otx_factor * xforce_factor
            
            # Apply combined factor to EPSS score if it exists
            if 'epss_score' in enhanced_feature:
                enhanced_feature['epss_score'] = min(1.0, enhanced_feature['epss_score'] * combined_factor)
            
            enhanced_features.append(enhanced_feature)
        
        return enhanced_features
    
    def _enhance_features_with_social_media(self, features: List[Dict[str, Any]], 
                                          social_media_data: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Enhance features with social media intelligence data
        
        Args:
            features: Base features from NVD/EPSS/ATT&CK
            social_media_data: Social media monitoring data
            
        Returns:
            Enhanced features with social media intelligence
        """
        # Extract threat indicators from social media data
        threat_indicators = {}
        
        # Process Twitter data
        twitter_posts = social_media_data.get('twitter', [])
        for post in twitter_posts:
            indicators = post.get('potential_threat_indicators', [])
            for indicator in indicators:
                if indicator not in threat_indicators:
                    threat_indicators[indicator] = {'count': 0, 'sources': []}
                threat_indicators[indicator]['count'] += 1
                threat_indicators[indicator]['sources'].append({
                    'platform': 'twitter',
                    'post_id': post.get('id'),
                    'created_at': post.get('created_at')
                })
        
        # Process Reddit data
        reddit_posts = social_media_data.get('reddit', [])
        for post in reddit_posts:
            indicators = post.get('potential_threat_indicators', [])
            for indicator in indicators:
                if indicator not in threat_indicators:
                    threat_indicators[indicator] = {'count': 0, 'sources': []}
                threat_indicators[indicator]['count'] += 1
                threat_indicators[indicator]['sources'].append({
                    'platform': 'reddit',
                    'post_id': post.get('id'),
                    'created_at': post.get('created_at')
                })
        
        # Process forum data
        forum_posts = social_media_data.get('forums', [])
        for post in forum_posts:
            indicators = post.get('potential_threat_indicators', [])
            for indicator in indicators:
                if indicator not in threat_indicators:
                    threat_indicators[indicator] = {'count': 0, 'sources': []}
                threat_indicators[indicator]['count'] += 1
                threat_indicators[indicator]['sources'].append({
                    'platform': 'forum',
                    'post_id': post.get('id'),
                    'created_at': post.get('created_at')
                })
        
        # Enhance features based on social media threat indicators
        enhanced_features = []
        for feature in features:
            cve_id = feature.get('cve_id', '')
            enhanced_feature = feature.copy()
            
            # Check if CVE is mentioned in social media
            social_media_mentions = []
            social_media_risk_factor = 1.0
            
            # Look for exact CVE matches
            if cve_id in threat_indicators:
                mention_data = threat_indicators[cve_id]
                social_media_mentions.append(f"CVE mentioned {mention_data['count']} times on social media")
                # Increase risk factor based on mention count
                if mention_data['count'] > 10:
                    social_media_risk_factor = 1.5
                elif mention_data['count'] > 5:
                    social_media_risk_factor = 1.3
                elif mention_data['count'] > 2:
                    social_media_risk_factor = 1.1
            
            # Look for related keywords
            related_mentions = []
            for indicator, data in threat_indicators.items():
                # Check if indicator is related to this CVE
                if cve_id and indicator.lower() in cve_id.lower():
                    related_mentions.extend(data['sources'])
            
            if related_mentions:
                social_media_mentions.append(f"Related discussions: {len(related_mentions)} posts")
                # Increase risk factor if there are related discussions
                if len(related_mentions) > 5:
                    social_media_risk_factor = max(social_media_risk_factor, 1.4)
                elif len(related_mentions) > 2:
                    social_media_risk_factor = max(social_media_risk_factor, 1.2)
            
            # Add social media information to feature
            enhanced_feature['social_media_mentions'] = '; '.join(social_media_mentions) if social_media_mentions else 'None'
            enhanced_feature['social_media_risk_factor'] = social_media_risk_factor
            
            # Apply social media risk factor to EPSS score if it exists
            if 'epss_score' in enhanced_feature:
                enhanced_feature['epss_score'] = min(1.0, enhanced_feature['epss_score'] * social_media_risk_factor)
            
            enhanced_features.append(enhanced_feature)
        
        return enhanced_features
    
    def _enhance_features_with_dark_web(self, features: List[Dict[str, Any]], 
                                      dark_web_data: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Enhance features with dark web intelligence data
        
        Args:
            features: Base features from NVD/EPSS/ATT&CK
            dark_web_data: Dark web monitoring data
            
        Returns:
            Enhanced features with dark web intelligence
        """
        # Extract threat indicators from dark web data
        threat_indicators = {}
        
        # Process exploit data
        exploit_data = dark_web_data.get('exploits', [])
        for exploit in exploit_data:
            cve_id = exploit.get('cve_id', '')
            if cve_id:
                if cve_id not in threat_indicators:
                    threat_indicators[cve_id] = {'count': 0, 'sources': [], 'risk_level': 'medium'}
                threat_indicators[cve_id]['count'] += 1
                threat_indicators[cve_id]['sources'].append({
                    'type': 'exploit',
                    'title': exploit.get('title'),
                    'discovered_date': exploit.get('discovered_date'),
                    'risk_level': exploit.get('risk_level', 'medium')
                })
                # Update risk level if higher
                if exploit.get('risk_level') == 'critical':
                    threat_indicators[cve_id]['risk_level'] = 'critical'
                elif exploit.get('risk_level') == 'high' and threat_indicators[cve_id]['risk_level'] != 'critical':
                    threat_indicators[cve_id]['risk_level'] = 'high'
        
        # Process discussion data
        discussion_data = dark_web_data.get('discussions', [])
        for discussion in discussion_data:
            indicators = discussion.get('threat_indicators', [])
            for indicator in indicators:
                # Look for CVE patterns in indicators
                cve_matches = re.findall(r'CVE-\d{4}-\d{4,7}', indicator, re.IGNORECASE)
                for cve_id in cve_matches:
                    if cve_id not in threat_indicators:
                        threat_indicators[cve_id] = {'count': 0, 'sources': [], 'risk_level': 'low'}
                    threat_indicators[cve_id]['count'] += 1
                    threat_indicators[cve_id]['sources'].append({
                        'type': 'discussion',
                        'title': discussion.get('title'),
                        'posted_date': discussion.get('posted_date'),
                        'risk_level': discussion.get('risk_level', 'low')
                    })
                    # Update risk level if higher
                    if discussion.get('risk_level') == 'critical':
                        threat_indicators[cve_id]['risk_level'] = 'critical'
                    elif discussion.get('risk_level') == 'high' and threat_indicators[cve_id]['risk_level'] != 'critical':
                        threat_indicators[cve_id]['risk_level'] = 'high'
                    elif discussion.get('risk_level') == 'medium' and threat_indicators[cve_id]['risk_level'] not in ['critical', 'high']:
                        threat_indicators[cve_id]['risk_level'] = 'medium'
        
        # Enhance features based on dark web threat indicators
        enhanced_features = []
        for feature in features:
            cve_id = feature.get('cve_id', '')
            enhanced_feature = feature.copy()
            
            # Check if CVE is mentioned in dark web
            dark_web_mentions = []
            dark_web_risk_factor = 1.0
            
            # Look for exact CVE matches
            if cve_id in threat_indicators:
                mention_data = threat_indicators[cve_id]
                dark_web_mentions.append(f"CVE mentioned in {mention_data['count']} dark web sources")
                
                # Increase risk factor based on risk level and mention count
                risk_level = mention_data['risk_level']
                mention_count = mention_data['count']
                
                if risk_level == 'critical':
                    dark_web_risk_factor = 1.8
                elif risk_level == 'high':
                    dark_web_risk_factor = 1.5
                elif risk_level == 'medium':
                    dark_web_risk_factor = 1.2
                
                # Further increase based on mention count
                if mention_count > 5:
                    dark_web_risk_factor *= 1.3
                elif mention_count > 2:
                    dark_web_risk_factor *= 1.1
            
            # Add dark web information to feature
            enhanced_feature['dark_web_mentions'] = '; '.join(dark_web_mentions) if dark_web_mentions else 'None'
            enhanced_feature['dark_web_risk_factor'] = dark_web_risk_factor
            
            # Apply dark web risk factor to EPSS score if it exists
            if 'epss_score' in enhanced_feature:
                enhanced_feature['epss_score'] = min(1.0, enhanced_feature['epss_score'] * dark_web_risk_factor)
            
            enhanced_features.append(enhanced_feature)
        
        return enhanced_features
    
    def _enhance_features_with_internal_telemetry(self, features: List[Dict[str, Any]], 
                                                internal_telemetry_data: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Enhance features with internal telemetry intelligence data
        
        Args:
            features: Base features from NVD/EPSS/ATT&CK
            internal_telemetry_data: Internal telemetry data
            
        Returns:
            Enhanced features with internal telemetry intelligence
        """
        # Extract threat indicators from internal telemetry data
        threat_indicators = {}
        
        # Process correlated events
        correlated_events = internal_telemetry_data.get('correlated_events', [])
        for event in correlated_events:
            event_id = event.get('correlation_id', '')
            affected_hosts = event.get('affected_hosts', [])
            risk_indicators = event.get('risk_indicators', [])
            confidence = event.get('confidence', 0.5)
            severity = event.get('severity', 'medium')
            
            # Create threat indicator for each affected host
            for host in affected_hosts:
                if host not in threat_indicators:
                    threat_indicators[host] = {
                        'events': [],
                        'risk_indicators': set(),
                        'max_confidence': 0,
                        'max_severity': 'low'
                    }
                
                threat_indicators[host]['events'].append(event_id)
                threat_indicators[host]['risk_indicators'].update(risk_indicators)
                threat_indicators[host]['max_confidence'] = max(
                    threat_indicators[host]['max_confidence'], confidence
                )
                
                # Update severity level (critical > high > medium > low)
                severity_order = {'low': 0, 'medium': 1, 'high': 2, 'critical': 3}
                if severity_order[severity] > severity_order[threat_indicators[host]['max_severity']]:
                    threat_indicators[host]['max_severity'] = severity
        
        # Process SIEM alerts
        siem_alerts = internal_telemetry_data.get('siem_alerts', [])
        for alert in siem_alerts:
            source_ip = alert.get('source_ip', '')
            destination_ip = alert.get('destination_ip', '')
            severity = alert.get('severity', 'low')
            risk_indicators = alert.get('risk_indicators', [])
            
            # Add to threat indicators for source IP
            if source_ip and source_ip != 'N/A':
                if source_ip not in threat_indicators:
                    threat_indicators[source_ip] = {
                        'events': [],
                        'risk_indicators': set(),
                        'max_confidence': 0.3,  # Default confidence for SIEM alerts
                        'max_severity': 'low'
                    }
                
                threat_indicators[source_ip]['events'].append(alert.get('alert_id', ''))
                threat_indicators[source_ip]['risk_indicators'].update(risk_indicators)
                
                # Update severity level
                severity_order = {'low': 0, 'medium': 1, 'high': 2, 'critical': 3}
                if severity_order[severity] > severity_order[threat_indicators[source_ip]['max_severity']]:
                    threat_indicators[source_ip]['max_severity'] = severity
        
        # Process EDR events
        edr_events = internal_telemetry_data.get('edr_events', [])
        for event in edr_events:
            host = event.get('host', '')
            severity = event.get('severity', 'low')
            risk_indicators = event.get('risk_indicators', [])
            
            # Add to threat indicators for host
            if host and host != 'N/A':
                if host not in threat_indicators:
                    threat_indicators[host] = {
                        'events': [],
                        'risk_indicators': set(),
                        'max_confidence': 0.4,  # Default confidence for EDR events
                        'max_severity': 'low'
                    }
                
                threat_indicators[host]['events'].append(event.get('event_id', ''))
                threat_indicators[host]['risk_indicators'].update(risk_indicators)
                
                # Update severity level
                severity_order = {'low': 0, 'medium': 1, 'high': 2, 'critical': 3}
                if severity_order[severity] > severity_order[threat_indicators[host]['max_severity']]:
                    threat_indicators[host]['max_severity'] = severity
        
        # Process network events
        network_events = internal_telemetry_data.get('network_events', [])
        for event in network_events:
            source_ip = event.get('source_ip', '')
            destination_ip = event.get('destination_ip', '')
            severity = event.get('severity', 'low')
            risk_indicators = event.get('risk_indicators', [])
            
            # Add to threat indicators for source IP
            if source_ip and source_ip != 'N/A':
                if source_ip not in threat_indicators:
                    threat_indicators[source_ip] = {
                        'events': [],
                        'risk_indicators': set(),
                        'max_confidence': 0.35,  # Default confidence for network events
                        'max_severity': 'low'
                    }
                
                threat_indicators[source_ip]['events'].append(event.get('event_id', ''))
                threat_indicators[source_ip]['risk_indicators'].update(risk_indicators)
                
                # Update severity level
                severity_order = {'low': 0, 'medium': 1, 'high': 2, 'critical': 3}
                if severity_order[severity] > severity_order[threat_indicators[source_ip]['max_severity']]:
                    threat_indicators[source_ip]['max_severity'] = severity
        
        # Enhance features based on internal telemetry threat indicators
        enhanced_features = []
        for feature in features:
            asset_name = feature.get('asset_name', '')
            enhanced_feature = feature.copy()
            
            # Check if asset is mentioned in internal telemetry
            internal_telemetry_mentions = []
            internal_telemetry_risk_factor = 1.0
            
            # Look for exact asset name matches
            if asset_name in threat_indicators:
                indicator_data = threat_indicators[asset_name]
                internal_telemetry_mentions.append(
                    f"Asset involved in {len(indicator_data['events'])} internal security events"
                )
                
                # Increase risk factor based on severity and confidence
                severity = indicator_data['max_severity']
                confidence = indicator_data['max_confidence']
                
                if severity == 'critical':
                    internal_telemetry_risk_factor = 1.8
                elif severity == 'high':
                    internal_telemetry_risk_factor = 1.5
                elif severity == 'medium':
                    internal_telemetry_risk_factor = 1.2
                
                # Further increase based on confidence
                if confidence > 0.8:
                    internal_telemetry_risk_factor *= 1.2
                elif confidence > 0.6:
                    internal_telemetry_risk_factor *= 1.1
            
            # Add internal telemetry information to feature
            enhanced_feature['internal_telemetry_mentions'] = '; '.join(internal_telemetry_mentions) if internal_telemetry_mentions else 'None'
            enhanced_feature['internal_telemetry_risk_factor'] = internal_telemetry_risk_factor
            
            # Apply internal telemetry risk factor to EPSS score if it exists
            if 'epss_score' in enhanced_feature:
                enhanced_feature['epss_score'] = min(1.0, enhanced_feature['epss_score'] * internal_telemetry_risk_factor)
            
            enhanced_features.append(enhanced_feature)
        
        return enhanced_features
    
    def get_latest_results(self) -> Optional[Dict[str, Any]]:
        """
        Get the latest analysis results
        
        Returns:
            Dictionary containing latest results or None if no results available
        """
        try:
            # Return the latest results
            return self.latest_results
        except Exception as e:
            logger.error("Error getting latest results: %s", str(e))
            return None
    
    def get_real_time_features(self) -> List[Dict[str, Any]]:
        """
        Get real-time features for immediate scoring
        
        Returns:
            List of feature dictionaries
        """
        try:
            # Use latest data
            nvd_data = self.latest_nvd_data or {}
            attack_data = self.latest_attack_data or {}
            epss_data = self.latest_epss_data
            
            # Handle case where epss_data might be None or empty
            if epss_data is None or (isinstance(epss_data, pd.DataFrame) and epss_data.empty):
                # Create an empty DataFrame with the expected structure
                epss_data = pd.DataFrame(columns=['cve', 'epss', 'percentile'])
            
            # Generate features using lakehouse
            features = self.lakehouse._process_features(
                nvd_data, attack_data, epss_data, self.prediction_window
            )
            
            return features
        except Exception as e:
            logger.error("Error getting real-time features: %s", str(e))
            return []
    
    def add_feedback(self, features: Dict[str, Any], label: int, confidence: float = 1.0):
        """
        Add feedback for online learning
        
        Args:
            features: Feature dictionary for the sample
            label: Ground truth label (1 for high risk, 0 for low risk)
            confidence: Confidence level in the label (0.0-1.0)
        """
        try:
            feedback = {
                'features': features,
                'label': label,
                'confidence': confidence,
                'timestamp': datetime.now().isoformat()
            }
            
            if not self.feedback_queue.full():
                self.feedback_queue.put(feedback)
                logger.info("Feedback added to queue")
            else:
                logger.warning("Feedback queue is full, dropping feedback")
        except Exception as e:
            logger.error("Error adding feedback: %s", str(e))

# Example usage:
# if __name__ == "__main__":
#     # Configure logging
#     logging.basicConfig(level=logging.INFO)
#     
#     # Create and start streaming pipeline
#     pipeline = StreamingPipeline()
#     pipeline.start()
#     
#     try:
#         # Run for 10 minutes
#         time.sleep(600)
#         
#         # Get latest results
#         results = pipeline.get_latest_results()
#         if results:
#             print(f"Latest analysis: {results['total_vulnerabilities']} vulnerabilities analyzed")
#             print(f"High risk threats: {results['high_risk_count']}")
#     finally:
#         pipeline.stop()