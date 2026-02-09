"""
EPSS Data Ingestor for Zero-Day Threat Prediction System

This module handles ingestion of Exploit Prediction Scoring System (EPSS) data.
"""

import logging
import requests
import pandas as pd
from io import StringIO
from typing import Any
import time
import os

from utils.config import Config

logger = logging.getLogger(__name__)

class EPSSIngestor:
    """Ingestor for EPSS exploit prediction data"""
    
    def __init__(self, config: Config):
        """
        Initialize the EPSS ingestor
        
        Args:
            config: Configuration object
        """
        self.config = config
        self.data_url = config.get('data_sources.epss.data_url', 
                                  'https://epss.cyentia.com/epss_scores-current.csv')
        # Add alternative URLs as fallbacks
        self.fallback_urls = [
            'https://epss.cyentia.com/epss_scores-current.csv.gz',  # Compressed version
            'https://raw.githubusercontent.com/ycarrot/epss/main/data/epss_scores-current.csv'  # Mirror
        ]
        logger.info("EPSSIngestor initialized")
    
    def ingest(self) -> pd.DataFrame:
        """
        Ingest EPSS data from Cyentia Institute
        
        Returns:
            DataFrame containing EPSS data
        """
        logger.info("Starting EPSS data ingestion")
        
        # Try primary URL first
        logger.info(f"Fetching EPSS data from primary URL: {self.data_url}")
        result = self._fetch_epss_data(self.data_url)
        if not result.empty:
            return result
        
        # Try fallback URLs
        for fallback_url in self.fallback_urls:
            logger.info(f"Trying fallback URL: {fallback_url}")
            result = self._fetch_epss_data(fallback_url)
            if not result.empty:
                return result
        
        # If all URLs fail, try to load from local cache if available
        logger.info("All URLs failed, checking for local cache")
        cached_data = self._load_from_cache()
        if not cached_data.empty:
            logger.info("Successfully loaded EPSS data from local cache")
            return cached_data
        
        # If everything fails, return empty DataFrame
        logger.warning("All EPSS data sources failed, returning empty DataFrame")
        return self._get_empty_dataframe()
    
    def _fetch_epss_data(self, url: str) -> pd.DataFrame:
        """
        Fetch EPSS data from a specific URL
        
        Args:
            url: URL to fetch data from
            
        Returns:
            DataFrame containing EPSS data or empty DataFrame on failure
        """
        # Try up to 3 times with exponential backoff
        for attempt in range(3):
            try:
                # Make API request to fetch EPSS data
                logger.info(f"Fetching EPSS data from {url} (attempt {attempt + 1}/3)")
                # Add headers to mimic a browser request and handle different content types
                headers = {
                    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36',
                    'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8',
                    'Accept-Language': 'en-US,en;q=0.9',
                    'Accept-Encoding': 'gzip, deflate, br',
                    'Connection': 'keep-alive',
                    'Upgrade-Insecure-Requests': '1',
                    'Sec-Fetch-Dest': 'document',
                    'Sec-Fetch-Mode': 'navigate',
                    'Sec-Fetch-Site': 'none',
                    'Cache-Control': 'max-age=0'
                }
                response = requests.get(url, timeout=60, headers=headers)
                
                # Check if request was successful
                if response.status_code == 200:
                    # Handle different content types
                    content_type = response.headers.get('content-type', '')
                    content = response.text
                    
                    # Handle compressed content
                    if 'gzip' in content_type or url.endswith('.gz'):
                        import gzip
                        try:
                            # Try to decompress if it's actually compressed
                            content = gzip.decompress(response.content).decode('utf-8')
                        except Exception:
                            # If decompression fails, use the raw content
                            pass
                    
                    # Skip comment lines and read CSV data
                    csv_lines = [line for line in content.split('\n') if not line.startswith('#') and line.strip()]
                    
                    # Check if content is not empty
                    if csv_lines:
                        csv_content = '\n'.join(csv_lines)
                        # Read CSV data into DataFrame
                        epss_data = pd.read_csv(StringIO(csv_content))
                        logger.info(f"Successfully fetched EPSS data with {len(epss_data)} records")
                        # Save to cache for future use
                        self._save_to_cache(epss_data)
                        return epss_data
                    else:
                        logger.warning("EPSS data file is empty")
                        return self._get_empty_dataframe()
                elif response.status_code == 403 and attempt < 2:
                    # For 403 errors, wait longer before retrying
                    logger.warning(f"Access denied (403) on attempt {attempt + 1}, waiting before retry...")
                    time.sleep(2 ** attempt * 10)  # Exponential backoff: 10s, 20s
                    continue
                elif response.status_code == 429 and attempt < 2:
                    # For rate limiting, wait even longer
                    logger.warning(f"Rate limited (429) on attempt {attempt + 1}, waiting before retry...")
                    time.sleep(2 ** attempt * 30)  # Exponential backoff: 30s, 60s
                    continue
                else:
                    logger.error(f"EPSS data request failed with status code {response.status_code}")
                    logger.error(f"Response: {response.text[:500]}...")  # Limit log size
                    if attempt < 2:  # Don't retry on last attempt
                        time.sleep(2 ** attempt * 5)  # Exponential backoff: 5s, 10s
                        continue
                    else:
                        # Try alternative sources or return empty DataFrame
                        return self._handle_access_error(response.status_code, response.text)
                        
            except requests.exceptions.Timeout:
                logger.error(f"EPSS data request timed out on attempt {attempt + 1}")
                if attempt < 2:  # Don't retry on last attempt
                    time.sleep(2 ** attempt * 5)  # Exponential backoff: 5s, 10s
                    continue
                else:
                    return self._get_empty_dataframe()
            except requests.exceptions.RequestException as e:
                logger.error(f"Network error during EPSS data ingestion: {str(e)}")
                if attempt < 2:  # Don't retry on last attempt
                    time.sleep(2 ** attempt * 5)  # Exponential backoff: 5s, 10s
                    continue
                else:
                    # Return empty DataFrame in case of network error
                    return self._get_empty_dataframe()
            except Exception as e:
                logger.error(f"Unexpected error during EPSS data ingestion: {str(e)}")
                if attempt < 2:  # Don't retry on last attempt
                    time.sleep(2 ** attempt * 5)  # Exponential backoff: 5s, 10s
                    continue
                else:
                    # Return empty DataFrame in case of unexpected error
                    return self._get_empty_dataframe()
        
        # This should never be reached, but just in case
        return self._get_empty_dataframe()
    
    def _handle_access_error(self, status_code: int, response_text: str) -> pd.DataFrame:
        """
        Handle access errors (like 403 Forbidden) by trying alternative approaches
        
        Args:
            status_code: HTTP status code
            response_text: Response text
            
        Returns:
            DataFrame (empty or with fallback data)
        """
        logger.warning(f"Handling access error (status {status_code})")
        
        # Log the specific error for debugging
        if "AccessDenied" in response_text or status_code == 403:
            logger.warning("Access denied to EPSS data source. This may be due to rate limiting, authentication requirements, or URL changes.")
            logger.warning("The system will continue with reduced functionality using default EPSS scores.")
        
        # Return empty DataFrame to allow system to continue
        return self._get_empty_dataframe()
    
    def _save_to_cache(self, data: pd.DataFrame) -> None:
        """
        Save EPSS data to local cache
        
        Args:
            data: EPSS data to cache
        """
        try:
            cache_dir = "data/cache"
            os.makedirs(cache_dir, exist_ok=True)
            cache_file = os.path.join(cache_dir, "epss_cache.csv")
            data.to_csv(cache_file, index=False)
            logger.info(f"EPSS data cached to {cache_file}")
        except Exception as e:
            logger.warning(f"Failed to cache EPSS data: {str(e)}")
    
    def _load_from_cache(self) -> pd.DataFrame:
        """
        Load EPSS data from local cache if available and not too old
        
        Returns:
            Cached EPSS data or empty DataFrame
        """
        try:
            cache_file = "data/cache/epss_cache.csv"
            if os.path.exists(cache_file):
                # Check if file is not too old (less than 7 days)
                import time
                file_age = time.time() - os.path.getmtime(cache_file)
                if file_age < 7 * 24 * 60 * 60:  # 7 days in seconds
                    data = pd.read_csv(cache_file)
                    logger.info(f"Loaded {len(data)} records from cache")
                    return data
                else:
                    logger.info("Cached EPSS data is too old, ignoring")
                    return self._get_empty_dataframe()
            else:
                return self._get_empty_dataframe()
        except Exception as e:
            logger.warning(f"Failed to load EPSS data from cache: {str(e)}")
            return self._get_empty_dataframe()
    
    def _get_empty_dataframe(self) -> pd.DataFrame:
        """
        Get an empty DataFrame with the expected EPSS columns
        
        Returns:
            Empty DataFrame with EPSS column structure
        """
        # Return empty DataFrame with expected column structure
        return pd.DataFrame(columns=['cve', 'epss', 'percentile'])