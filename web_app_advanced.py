"""
Advanced Web Application for Zero-Day Threat Prediction System

This module implements an enhanced web interface with real-time streaming analytics,
interactive dashboards, and advanced visualization capabilities.
"""

import logging
import json
import threading
import time
from datetime import datetime
from flask import Flask, render_template, request, jsonify, stream_template
from flask_socketio import SocketIO, emit
import pandas as pd

from utils.config import Config
from pipeline.streaming_pipeline import StreamingPipeline

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Initialize Flask app with enhanced configuration
app = Flask(__name__)
import secrets
app.config['SECRET_KEY'] = os.environ.get('FLASK_SECRET_KEY', secrets.token_hex(32))
socketio = SocketIO(app, cors_allowed_origins="*")

# Global variables for streaming data
streaming_pipeline = None
streaming_thread = None
is_streaming = False

def create_app(config_path='config/default.yaml'):
    """Create and configure the Flask application"""
    global streaming_pipeline
    
    # Load configuration
    config = Config(config_path)
    
    # Initialize streaming pipeline
    streaming_pipeline = StreamingPipeline(config)
    
    # Register routes
    register_routes()
    
    return app

def register_routes():
    """Register all routes for the application"""
    
    @app.route('/')
    def index():
        """Render the main dashboard"""
        return render_template('dashboard_advanced.html', title='Advanced Threat Dashboard')
    
    @app.route('/api/threats')
    def get_threats():
        """Get current threat data"""
        if streaming_pipeline and streaming_pipeline.latest_results:
            return jsonify(streaming_pipeline.latest_results)
        else:
            return jsonify({'error': 'No data available'})
    
    @app.route('/api/stats')
    def get_stats():
        """Get system statistics"""
        if streaming_pipeline:
            return jsonify(streaming_pipeline.processing_stats)
        else:
            return jsonify({'error': 'Pipeline not initialized'})
    
    @app.route('/api/start_streaming', methods=['POST'])
    def start_streaming():
        """Start the streaming pipeline"""
        global is_streaming, streaming_thread
        
        if not is_streaming and streaming_pipeline:
            try:
                streaming_pipeline.start()
                is_streaming = True
                
                # Start background thread to emit data
                streaming_thread = threading.Thread(target=emit_streaming_data, daemon=True)
                streaming_thread.start()
                
                return jsonify({'status': 'success', 'message': 'Streaming started'})
            except Exception as e:
                logger.error(f"Error starting streaming: {str(e)}")
                return jsonify({'status': 'error', 'message': str(e)}), 500
        else:
            return jsonify({'status': 'warning', 'message': 'Streaming already running or pipeline not initialized'})
    
    @app.route('/api/stop_streaming', methods=['POST'])
    def stop_streaming():
        """Stop the streaming pipeline"""
        global is_streaming
        
        if is_streaming and streaming_pipeline:
            try:
                streaming_pipeline.stop()
                is_streaming = False
                return jsonify({'status': 'success', 'message': 'Streaming stopped'})
            except Exception as e:
                logger.error(f"Error stopping streaming: {str(e)}")
                return jsonify({'status': 'error', 'message': str(e)}), 500
        else:
            return jsonify({'status': 'warning', 'message': 'Streaming not running or pipeline not initialized'})

def emit_streaming_data():
    """Background function to emit streaming data to clients"""
    while is_streaming and streaming_pipeline:
        try:
            # Emit latest results
            if streaming_pipeline.latest_results:
                socketio.emit('threat_update', streaming_pipeline.latest_results)
            
            # Emit processing stats
            socketio.emit('stats_update', streaming_pipeline.processing_stats)
            
            # Emit anomalies
            if hasattr(streaming_pipeline.anomaly_detector, 'anomaly_history'):
                anomaly_summary = streaming_pipeline.anomaly_detector.get_anomaly_summary()
                socketio.emit('anomaly_update', anomaly_summary)
            
            # Wait before next update
            time.sleep(5)  # Update every 5 seconds
        except Exception as e:
            logger.error(f"Error emitting streaming data: {str(e)}")
            time.sleep(5)

@app.template_filter('datetimeformat')
def datetimeformat(value, format='%Y-%m-%d %H:%M:%S'):
    """Custom template filter for datetime formatting"""
    if value:
        try:
            dt = datetime.fromisoformat(value.replace('Z', '+00:00'))
            return dt.strftime(format)
        except:
            return value
    return ''

# WebSocket event handlers
@socketio.on('connect')
def handle_connect():
    """Handle client connection"""
    logger.info('Client connected')
    emit('status', {'message': 'Connected to threat prediction system'})

@socketio.on('disconnect')
def handle_disconnect():
    """Handle client disconnection"""
    logger.info('Client disconnected')

@socketio.on('request_data')
def handle_data_request(data):
    """Handle data request from client"""
    logger.info(f'Received data request: {data}')
    # Send current data
    if streaming_pipeline and streaming_pipeline.latest_results:
        emit('threat_update', streaming_pipeline.latest_results)

if __name__ == '__main__':
    # Create and run the application
    app = create_app()
    logger.info("Starting Advanced Zero-Day Threat Prediction Web Interface")
    socketio.run(app, host='127.0.0.1', port=5000, debug=False)