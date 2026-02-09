"""
Script to run the Zero-Day Threat Prediction System web application
"""

import webbrowser
import time
import subprocess
import sys
import os

def main():
    """Run the web application and open browser"""
    print("Starting Zero-Day Threat Prediction System Web Interface...")
    
    # Change to the project directory
    os.chdir(r"c:\Users\Shweat Yadav\Desktop\Zero-Day")
    
    # Start the web application in the background
    print("Launching web server...")
    process = subprocess.Popen([sys.executable, "web_app.py"], 
                              stdout=subprocess.PIPE, 
                              stderr=subprocess.PIPE,
                              text=True)
    
    # Wait a moment for the server to start
    time.sleep(3)
    
    # Open the web browser
    print("Opening web interface in browser...")
    webbrowser.open("http://127.0.0.1:5000")
    
    print("Web interface is now running at http://127.0.0.1:5000")
    print("Press Ctrl+C to stop the server")
    
    try:
        # Keep the script running
        process.wait()
    except KeyboardInterrupt:
        print("\nShutting down server...")
        process.terminate()
        process.wait()
        print("Server stopped.")

if __name__ == "__main__":
    main()