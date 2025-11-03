#!/usr/bin/env python3
"""
Test script to demonstrate the full workflow of the cybersecurity intelligence system.
"""

import pandas as pd
import sys
import os

# Add the current directory to Python path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from data_processor import DataProcessor
from geolocation_engine import RetrospectiveGeolocator
from ai_model import UserModeler
from discord_alert import DiscordAlertSystem

def test_full_workflow():
    """Test the complete workflow of the cybersecurity intelligence system."""
    print("=== Cybersecurity Intelligence System Test ===\n")
    
    # Sample historical data for training
    print("1. Creating sample historical data...")
    historical_data = pd.DataFrame({
        'email': [
            'user1@example.com', 'user1@example.com', 'user1@example.com',
            'user2@test.org', 'user2@test.org',
            'admin@corp.com', 'admin@corp.com'
        ],
        'ip_address': [
            '192.168.1.100', '192.168.1.105', '192.168.1.110',
            '10.0.0.50', '10.0.0.55',
            '192.168.10.200', '192.168.10.205'
        ],
        'timestamp': [
            '2023-01-01 10:00:00', '2023-01-01 10:25:00', '2023-01-01 15:00:00',
            '2023-01-01 11:00:00', '2023-01-01 11:30:00',
            '2023-01-01 08:00:00', '2023-01-01 12:00:00'
        ]
    })
    print(f"   Created {len(historical_data)} historical records\n")
    
    # Phase 1: Data Processing
    print("2. Phase 1 - Ethical Data Governance...")
    processor = DataProcessor()
    anonymized_data = processor.process_logs_for_anonymity(historical_data)
    session_data = processor.reconstruct_sessions(anonymized_data)
    print(f"   Processed data for {session_data['uid'].nunique()} unique users\n")
    
    # Phase 2: Geolocation Feature Engineering
    print("3. Phase 2 - Geolocation Feature Engineering...")
    geolocator = RetrospectiveGeolocator()
    featured_data = geolocator.generate_anomaly_features(session_data)
    print(f"   Generated features for {len(featured_data)} sessions\n")
    
    # Phase 3: AI Model Training
    print("4. Phase 3 - AI Model Training...")
    feature_columns = [
        'deviation_km', 'threat_score', 'country', 'region',
        'latitude', 'longitude'
    ]
    modeler = UserModeler(feature_columns)
    
    # Train models for each user
    user_groups = featured_data.groupby('uid')
    for uid, user_data in user_groups:
        print(f"   Training model for user {uid[:10]}...")
        modeler.train_user_model(uid, user_data)
    print(f"   Trained models for {len(user_groups)} users\n")
    
    # Phase 4: Active Session Monitoring
    print("5. Phase 4 - Active Session Monitoring...")
    
    # Create a sample anomalous session
    anomalous_session = pd.DataFrame({
        'email': ['user1@example.com'],
        'ip_address': ['203.0.113.45'],  # Suspicious IP
        'timestamp': ['2023-01-02 10:00:00']
    })
    
    # Process the session through Phases 1-2
    processed_session = processor.process_logs_for_anonymity(anomalous_session)
    featured_session = geolocator.generate_anomaly_features(processed_session)
    
    # Analyze for anomalies
    uid = featured_session['uid'].iloc[0]
    risk_score, additional_info = modeler.infer_risk(uid, featured_session)
    is_high_risk = modeler.is_high_risk_session(risk_score)
    
    print(f"   Analyzed session for user {uid[:10]}...")
    print(f"   Risk Score: {risk_score:.3f}")
    print(f"   High Risk: {is_high_risk}")
    print(f"   Location: {additional_info['location']['country']}/{additional_info['location']['region']}")
    print(f"   Deviation: {additional_info['deviation_km']:.0f} km\n")
    
    # Phase 4: Discord Alert (Simulation)
    print("6. Phase 4 - Discord Alert Simulation...")
    # Note: This would normally send a real alert to Discord
    # For this test, we'll just show what would be sent
    
    discord_system = DiscordAlertSystem("https://discord webhook url")  # Placeholder URL
    
    if is_high_risk:
        anomaly_type = "Geo-Inconsistent Login" if additional_info['deviation_km'] > 1000 else "Unusual Activity"
        report = discord_system.format_anomaly_report(uid, risk_score, additional_info, anomaly_type)
        print("   ALERT WOULD BE SENT:")
        print(f"   - User ID: {report['UID'][:10]}...")
        print(f"   - Risk Score: {report['RBA_Score']:.2f}")
        print(f"   - Location: {report['Inferred_Location']}")
        print(f"   - Deviation: {report['Deviation_km']:.0f} km")
        print(f"   - Type: {report['Anomaly_Type']}")
    else:
        print("   No high-risk session detected - no alert would be sent")
    
    print("\n=== Test Completed Successfully ===")

if __name__ == "__main__":
    test_full_workflow()