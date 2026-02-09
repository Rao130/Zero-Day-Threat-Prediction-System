"""
Social Media Monitoring for Zero-Day Threat Prediction System

This module implements monitoring of social media platforms for security discussions
that might indicate emerging threats or zero-day exploits.
"""

import logging
import requests
import json
import pandas as pd
from datetime import datetime, timedelta
from typing import Dict, Any, List, Optional
import time
import re

from utils.config import Config

logger = logging.getLogger(__name__)

class SocialMediaMonitor:
    """Monitor social media platforms for security discussions"""
    
    def __init__(self, config: Config):
        """
        Initialize the social media monitor
        
        Args:
            config: Configuration object
        """
        self.config = config
        self.twitter_bearer_token = config.get('social_media.twitter.bearer_token', '')
        self.reddit_client_id = config.get('social_media.reddit.client_id', '')
        self.reddit_client_secret = config.get('social_media.reddit.client_secret', '')
        self.enabled = config.get('social_media.enabled', False)
        
        logger.info("SocialMediaMonitor initialized")
    
    def monitor_twitter(self, query: str = "zero day exploit", max_results: int = 100) -> List[Dict[str, Any]]:
        """
        Monitor Twitter for security discussions
        
        Args:
            query: Search query for Twitter
            max_results: Maximum number of results to return
            
        Returns:
            List of tweets related to security discussions
        """
        if not self.enabled or not self.twitter_bearer_token:
            logger.info("Twitter monitoring is disabled or no bearer token provided")
            return []
        
        logger.info(f"Monitoring Twitter for query: {query}")
        
        try:
            # Twitter API v2 endpoint for searching tweets
            url = "https://api.twitter.com/2/tweets/search/recent"
            
            headers = {
                "Authorization": f"Bearer {self.twitter_bearer_token}"
            }
            
            params = {
                "query": query,
                "max_results": min(max_results, 100),  # Twitter API limit
                "tweet.fields": "created_at,author_id,public_metrics,context_annotations",
                "expansions": "author_id",
                "user.fields": "username,name,verified"
            }
            
            response = requests.get(url, headers=headers, params=params, timeout=30)
            
            if response.status_code == 200:
                data = response.json()
                tweets = data.get('data', [])
                
                # Process tweets to extract relevant information
                processed_tweets = []
                for tweet in tweets:
                    processed_tweet = {
                        'platform': 'twitter',
                        'id': tweet.get('id'),
                        'text': tweet.get('text'),
                        'created_at': tweet.get('created_at'),
                        'author_id': tweet.get('author_id'),
                        'retweet_count': tweet.get('public_metrics', {}).get('retweet_count', 0),
                        'like_count': tweet.get('public_metrics', {}).get('like_count', 0),
                        'reply_count': tweet.get('public_metrics', {}).get('reply_count', 0),
                        'quote_count': tweet.get('public_metrics', {}).get('quote_count', 0),
                        'potential_threat_indicators': self._extract_threat_indicators(tweet.get('text', ''))
                    }
                    processed_tweets.append(processed_tweet)
                
                logger.info(f"Found {len(processed_tweets)} tweets related to security discussions")
                return processed_tweets
            else:
                logger.error(f"Twitter API request failed with status code {response.status_code}")
                logger.error(f"Response: {response.text}")
                return []
                
        except requests.exceptions.RequestException as e:
            logger.error(f"Network error during Twitter monitoring: {str(e)}")
            return []
        except Exception as e:
            logger.error(f"Unexpected error during Twitter monitoring: {str(e)}")
            return []
    
    def monitor_reddit(self, subreddit: str = "cybersecurity", limit: int = 50) -> List[Dict[str, Any]]:
        """
        Monitor Reddit for security discussions
        
        Args:
            subreddit: Subreddit to monitor
            limit: Number of posts to retrieve
            
        Returns:
            List of Reddit posts related to security discussions
        """
        if not self.enabled:
            logger.info("Reddit monitoring is disabled")
            return []
        
        logger.info(f"Monitoring Reddit subreddit: {subreddit}")
        
        try:
            # Reddit API endpoint for getting new posts
            url = f"https://www.reddit.com/r/{subreddit}/new.json"
            
            headers = {
                "User-Agent": "Zero-Day Threat Prediction System/1.0"
            }
            
            params = {
                "limit": min(limit, 100)  # Reddit API limit
            }
            
            response = requests.get(url, headers=headers, params=params, timeout=30)
            
            if response.status_code == 200:
                data = response.json()
                posts = data.get('data', {}).get('children', [])
                
                # Process posts to extract relevant information
                processed_posts = []
                for post in posts:
                    post_data = post.get('data', {})
                    processed_post = {
                        'platform': 'reddit',
                        'id': post_data.get('id'),
                        'title': post_data.get('title'),
                        'text': post_data.get('selftext', ''),
                        'url': post_data.get('url'),
                        'created_at': datetime.fromtimestamp(post_data.get('created_utc', 0)).isoformat(),
                        'author': post_data.get('author'),
                        'score': post_data.get('score', 0),
                        'num_comments': post_data.get('num_comments', 0),
                        'upvote_ratio': post_data.get('upvote_ratio', 0),
                        'potential_threat_indicators': self._extract_threat_indicators(
                            post_data.get('title', '') + ' ' + post_data.get('selftext', '')
                        )
                    }
                    processed_posts.append(processed_post)
                
                logger.info(f"Found {len(processed_posts)} Reddit posts related to security discussions")
                return processed_posts
            else:
                logger.error(f"Reddit API request failed with status code {response.status_code}")
                logger.error(f"Response: {response.text}")
                return []
                
        except requests.exceptions.RequestException as e:
            logger.error(f"Network error during Reddit monitoring: {str(e)}")
            return []
        except Exception as e:
            logger.error(f"Unexpected error during Reddit monitoring: {str(e)}")
            return []
    
    def monitor_security_forums(self) -> List[Dict[str, Any]]:
        """
        Monitor security forums for threat discussions
        This is a placeholder implementation that would be expanded based on specific forums
        
        Returns:
            List of forum posts related to security discussions
        """
        if not self.enabled:
            logger.info("Security forum monitoring is disabled")
            return []
        
        logger.info("Monitoring security forums for threat discussions")
        
        # This would be implemented based on specific security forums
        # For now, returning an empty list as a placeholder
        logger.warning("Security forum monitoring is not yet implemented")
        return []
    
    def _extract_threat_indicators(self, text: str) -> List[str]:
        """
        Extract potential threat indicators from text
        
        Args:
            text: Text to analyze
            
        Returns:
            List of potential threat indicators
        """
        indicators = []
        
        # Common threat-related keywords
        threat_keywords = [
            'zero day', 'zero-day', '0day', '0-day', 'exploit', 'vulnerability', 'cve-',
            'patch', 'update', 'malware', 'ransomware', 'trojan', 'backdoor', 'rootkit',
            'privilege escalation', 'remote code execution', 'denial of service', 'dos',
            'buffer overflow', 'sql injection', 'xss', 'cross-site scripting'
        ]
        
        # CVE pattern
        cve_pattern = r'CVE-\d{4}-\d{4,7}'
        cve_matches = re.findall(cve_pattern, text, re.IGNORECASE)
        indicators.extend(cve_matches)
        
        # Check for threat keywords
        text_lower = text.lower()
        for keyword in threat_keywords:
            if keyword in text_lower:
                indicators.append(keyword)
        
        # Remove duplicates while preserving order
        seen = set()
        unique_indicators = []
        for indicator in indicators:
            if indicator.lower() not in seen:
                seen.add(indicator.lower())
                unique_indicators.append(indicator)
        
        return unique_indicators

# Example usage:
# config = Config()
# monitor = SocialMediaMonitor(config)
# 
# # Monitor Twitter for zero-day discussions
# twitter_posts = monitor.monitor_twitter("zero day exploit")
# 
# # Monitor Reddit cybersecurity subreddit
# reddit_posts = monitor.monitor_reddit("cybersecurity")
# 
# # Monitor security forums
# forum_posts = monitor.monitor_security_forums()