# Zero-Day Threat Prediction System - Quick Start Guide

This guide provides a fast path to getting the Zero-Day Threat Prediction System up and running with minimal configuration.

## Prerequisites

- Python 3.8 or higher
- pip package manager
- Git (optional, for cloning the repository)

## Installation (5 minutes)

1. **Download the System**

   ```bash
   git clone https://github.com/your-organization/zero-day-threat-prediction.git
   cd zero-day-threat-prediction
   ```

   *Or download and extract the ZIP file if you don't have Git.*

2. **Install Dependencies**

   ```bash
   pip install -r requirements.txt
   ```

## Quick Configuration (2 minutes)

1. **Create User Configuration**

   ```bash
   cp config/default.yaml config/user_settings.yaml
   ```

2. **Enable Key Features** (Optional)

   Edit `config/user_settings.yaml` to enable additional features:
   ```yaml
   settings:
     prediction_window: 14  # Predict 14 days ahead
     scoring_method: ai     # Use AI-enhanced scoring
   ```

## Running the System (1 minute)

### Option 1: Web Interface (Recommended)

1. **Start the Web Application**

   ```bash
   python run_web_app.py
   ```

2. **Access the Dashboard**

   Open your browser to `http://127.0.0.1:5000`

3. **Run Your First Analysis**

   - Click "RUN ANALYSIS" on the dashboard
   - Wait for the system to process threat intelligence data
   - View results in the "HIGH RISK ASSETS" table

### Option 2: Command Line

```bash
python phase1_orchestrator.py
```

## First Analysis Results

After running your first analysis, you'll see:

1. **Threat Statistics** - Count of critical, high, medium, and low risk threats
2. **High-Risk Assets** - List of assets most vulnerable to zero-day exploits
3. **Risk Scores** - Numerical scores indicating threat likelihood
4. **Recommendations** - Actionable steps to mitigate identified risks

## Next Steps

1. **Explore the Dashboard** - Familiarize yourself with all visualization options
2. **Configure Data Sources** - Add API keys for enhanced threat intelligence
3. **Enable Real-time Streaming** - Set up continuous threat monitoring
4. **Customize Settings** - Adjust prediction windows and scoring methods
5. **Review Reports** - Examine generated reports in the `reports/` directory

## Need Help?

- Check the [User Guide](user_guide.md) for detailed instructions
- Review logs in the console output for troubleshooting
- Contact support if you encounter any issues

Start protecting your enterprise from zero-day threats today!