# Cybersecurity Intelligence System - Usage Guide

This guide explains how to use the implemented cybersecurity intelligence system with live geolocation capabilities and Discord webhook alerts.

## System Components

The system consists of the following modules:

1. **[data_processor.py](data_processor.py)** - Handles ethical data governance and feature cleansing
2. **[geolocation_engine.py](geolocation_engine.py)** - Manages geolocation feature engineering
3. **[ai_model.py](ai_model.py)** - Implements AI model training and inference
4. **[discord_alert.py](discord_alert.py)** - Handles Discord webhook integration
5. **[main.py](main.py)** - Main orchestrator that coordinates all components

## Prerequisites

Ensure you have Python 3.6+ installed with the following packages:
- pandas
- numpy
- requests
- scikit-learn

Install dependencies:
```bash
pip install pandas numpy requests scikit-learn
```

## Quick Start

### 1. Prepare Your Data

Create CSV files with your historical log data and current sessions:

**Historical Logs Format:**
```csv
email,ip_address,timestamp
user@example.com,192.168.1.100,2023-01-01 10:00:00
user@example.com,192.168.1.105,2023-01-01 10:25:00
```

**Current Sessions Format:**
```csv
email,ip_address,timestamp
user@example.com,192.168.1.101,2023-01-02 10:00:00
```

### 2. Train Models with Historical Data

```bash
python main.py --historical-data your_historical_logs.csv --train-only
```

### 3. Monitor Active Sessions

```bash
python main.py --historical-data your_historical_logs.csv --session-data your_current_sessions.csv --discord-webhook YOUR_DISCORD_WEBHOOK_URL
```

## Detailed Usage

### Training Mode

To train models using historical data:
```bash
python main.py --historical-data path/to/historical_logs.csv --train-only
```

This will:
1. Process and anonymize historical log data
2. Reconstruct user sessions
3. Generate geolocation features
4. Train personalized models for each user

### Monitoring Mode

To monitor active sessions and send alerts:
```bash
python main.py --historical-data path/to/historical_logs.csv --session-data path/to/current_sessions.csv --discord-webhook YOUR_DISCORD_WEBHOOK_URL
```

This will:
1. Process current sessions through all phases
2. Compare sessions against trained models
3. Identify high-risk sessions
4. Send Discord alerts for anomalies

### Using Sample Data

Try the system with sample data:
```bash
python main.py --historical-data sample_historical_logs.csv --session-data sample_current_sessions.csv
```

## Testing the System

### Run Full Workflow Test
```bash
python test_full_workflow.py
```

### Run Anomaly Detection Test
```bash
python test_anomaly_detection.py
```

## Customization

### Adjusting Sensitivity

Modify the outlier threshold in [discord_alert.py](discord_alert.py):
```python
self.outlier_threshold = 0.85  # Lower = more sensitive
```

### Adding Features

Extend the feature columns in [main.py](main.py):
```python
feature_columns = [
    'deviation_km', 'threat_score', 'country', 'region',
    'latitude', 'longitude', 'additional_feature'
]
```

### Session Reconstruction

Adjust the session time gap in [data_processor.py](data_processor.py):
```python
time_threshold_minutes: int = 30  # Change as needed
```

## Security Features

### PII Protection
- Email addresses are hashed using SHA-256
- IP addresses are truncated to prevent identification
- Original PII data is immediately destroyed

### Compliance
- GDPR-compliant data handling
- Ethical data governance practices
- No persistent storage of sensitive information

## Discord Webhook Integration

To enable Discord alerts:

1. Create a webhook in your Discord server:
   - Go to Server Settings > Integrations > Webhooks
   - Create a new webhook and copy the URL

2. Use the webhook URL in the command:
   ```bash
   python main.py --discord-webhook YOUR_WEBHOOK_URL
   ```

## Troubleshooting

### Missing Dependencies
If you encounter import errors, install the required packages:
```bash
pip install pandas numpy requests scikit-learn
```

### Data Format Issues
Ensure your CSV files have the required columns:
- email
- ip_address
- timestamp

### Permission Errors
Ensure you have read permissions for input files and write permissions for the working directory.

## System Architecture

The system follows a four-phase approach:

### Phase 1: Ethical Data Governance
- PII de-identification through cryptographic hashing
- Quasi-identifier handling through truncation
- Data integrity and standardization

### Phase 2: Geolocation Feature Engineering
- Retrospective IP geolocation
- Habitual Geography calculation
- Deviation scoring and threat intelligence

### Phase 3: AI Model Training
- Statistical baseline modeling
- Risk-Based Authentication scoring
- Active session inference

### Phase 4: Discord Webhook Integration
- Structured anomaly reporting
- Real-time alerting system
- Configurable risk thresholds

## Performance Considerations

### Large Datasets
For large datasets, consider:
- Processing data in batches
- Using more powerful hardware
- Implementing distributed computing

### Real-time Processing
For real-time processing:
- Use streaming data pipelines
- Implement caching mechanisms
- Optimize feature calculation algorithms

## Extending the System

### Adding New Features
1. Modify the feature columns list in [main.py](main.py)
2. Update the [data_processor.py](data_processor.py) to handle new data
3. Extend the [geolocation_engine.py](geolocation_engine.py) for new geolocation features
4. Update the [ai_model.py](ai_model.py) to incorporate new features

### Advanced AI Models
To implement more sophisticated models:
1. Add PyTorch/TensorFlow dependencies
2. Extend the [ai_model.py](ai_model.py) with transformer architectures
3. Implement sequence modeling for temporal patterns

### Additional Alert Channels
To add more alert channels:
1. Extend the [discord_alert.py](discord_alert.py) with new classes
2. Implement Slack, Email, or SMS notifications
3. Add alert deduplication and escalation logic

## Support

For issues or questions, please check:
1. Ensure all dependencies are installed
2. Verify data format matches requirements
3. Check system logs for error messages

The system has been tested with Python 3.6+ on Windows, macOS, and Linux platforms.