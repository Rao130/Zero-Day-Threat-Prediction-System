#!/usr/bin/env python3
"""
Runner script for Advanced Zero-Day Threat Prediction Web Interface

This script starts the enhanced web application with real-time streaming capabilities.
"""

import sys
import os
import logging
import argparse
import webbrowser
import threading
import time

# Add the project root to the Python path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from web_app_advanced import create_app
from flask_socketio import SocketIO

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

def open_browser():
    """Open the web browser after a short delay"""
    time.sleep(2)  # Wait for server to start
    webbrowser.open('http://127.0.0.1:5000/')

def main():
    """Main function to run the advanced web application"""
    parser = argparse.ArgumentParser(description='Advanced Zero-Day Threat Prediction Web Interface')
    parser.add_argument('--host', type=str, default='127.0.0.1', help='Host to run the server on')
    parser.add_argument('--port', type=int, default=5000, help='Port to run the server on')
    parser.add_argument('--config', type=str, default='config/default.yaml', help='Path to configuration file')
    parser.add_argument('--no-browser', action='store_true', help='Do not automatically open web browser')
    
    args = parser.parse_args()
    
    try:
        logger.info("Initializing Advanced Zero-Day Threat Prediction System")
        
        # Create the Flask application
        app = create_app(args.config)
        
        # Open browser in a separate thread if requested
        if not args.no_browser:
            browser_thread = threading.Thread(target=open_browser, daemon=True)
            browser_thread.start()
        
        # Run the application with SocketIO support
        logger.info(f"Starting advanced web interface on http://{args.host}:{args.port}")
        from web_app_advanced import socketio
        socketio.run(app, host=args.host, port=args.port, debug=False)
        
    except KeyboardInterrupt:
        logger.info("Shutting down Advanced Zero-Day Threat Prediction System")
        sys.exit(0)
    except Exception as e:
        logger.error(f"Error running advanced web interface: {str(e)}")
        sys.exit(1)

if __name__ == "__main__":
    main()