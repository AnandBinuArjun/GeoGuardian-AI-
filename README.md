# GeoGuardian AI

An advanced cybersecurity intelligence system with live geolocation monitoring and adaptive threat detection using reinforcement learning.

## Overview

GeoGuardian AI transforms historical log data into a dynamic, predictive cybersecurity intelligence platform. The system detects anomalous user sessions through geolocation analysis and behavioral pattern recognition, providing real-time alerts via Discord webhooks.

Created by **ANAND BINU ARJUN**

## Key Features

### 🔐 Ethical Data Governance
- PII de-identification through cryptographic SHA-256 hashing
- Aggressive IP address truncation for privacy protection
- Timestamp coarse-graining to reduce re-identification risks
- Session reconstruction using time-based heuristics

### 🌍 Geolocation Intelligence
- Retrospective IP geolocation to handle IP address churn
- Habitual Geography (H-Geo) profiling for user baseline behavior
- Geographical deviation scoring using haversine distance calculation
- Threat intelligence integration for known malicious IP detection

### 🤖 Adaptive AI with Reinforcement Learning
- Statistical baseline modeling for user behavior patterns
- Q-Learning based reinforcement learning for continuous improvement
- Risk-Based Authentication (RBA) scoring system (0.0-1.0 scale)
- Personalized models with persistent storage (`rl_model.pkl`)

### ⚠️ Real-time Threat Detection
- Multi-dimensional anomaly detection combining geolocation and behavior
- Configurable risk thresholds for alert triggering
- Discord webhook integration for security team notifications
- Structured anomaly reporting with comprehensive session details

## System Architecture

The implementation follows four critical phases:

### Phase 1: Ethical Data Governance
Processes and anonymizes raw log data while maintaining analytical value.

### Phase 2: Geolocation Feature Engineering
Generates location-based features for anomaly detection.

### Phase 3: AI Model Training & Inference
Trains personalized models and performs real-time risk assessment.

### Phase 4: Discord Webhook Integration
Sends alerts for high-risk sessions to security teams.

## Installation

```bash
pip install pandas numpy requests scikit-learn
```

## Usage

### Training Models
```bash
python main.py --historical-data your_logs.csv --train-only
```

### Monitoring Sessions
```bash
python main.py --historical-data your_logs.csv --session-data current_sessions.csv --discord-webhook YOUR_WEBHOOK_URL
```

### Providing Feedback (for RL improvement)
Use the `provide_feedback()` method in the main orchestrator to improve model accuracy.

## Files

- `main.py` - Main orchestrator coordinating all components
- `data_processor.py` - Handles data anonymization and session reconstruction
- `geolocation_engine.py` - Manages geolocation features and analysis
- `ai_model.py` - Implements statistical and reinforcement learning models
- `discord_alert.py` - Handles Discord webhook integration
- `rl_model.pkl` - Persistent storage for trained RL models

## Security & Privacy

- GDPR-compliant data handling practices
- No persistent storage of personally identifiable information
- Ethical data governance framework
- Secure model persistence with automatic saving/loading

## Creator

**ANAND BINU ARJUN**

## License

This project is open source and available under the MIT License.