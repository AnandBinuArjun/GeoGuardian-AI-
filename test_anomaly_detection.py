#!/usr/bin/env python3
"""
Test script to demonstrate anomaly detection and alert functionality.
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

def test_anomaly_detection():
    """Test anomaly detection with a clearly anomalous session."""
    print("=== Anomaly Detection Test ===\n")
    
    # Create baseline data for a user in California
    print("1. Creating baseline data for user in California...")
    baseline_data = pd.DataFrame({
        'email': ['user@example.com'] * 5,
        'ip_address': ['192.168.1.100', '192.168.1.101', '192.168.1.102', '192.168.1.103', '192.168.1.104'],
        'timestamp': [
            '2023-01-01 10:00:00', '2023-01-01 10:30:00', '2023-01-01 11:00:00',
            '2023-01-01 14:00:00', '2023-01-01 15:00:00'
        ]
    })
    
    # Process baseline data
    processor = DataProcessor()
    anonymized_baseline = processor.process_logs_for_anonymity(baseline_data)
    session_baseline = processor.reconstruct_sessions(anonymized_baseline)
    
    # Generate features (this will establish the user's habitual geography in California)
    geolocator = RetrospectiveGeolocator()
    featured_baseline = geolocator.generate_anomaly_features(session_baseline)
    
    print(f"   Created {len(featured_baseline)} baseline sessions")
    print(f"   User established in: {featured_baseline['country'].iloc[0]}/{featured_baseline['region'].iloc[0]}\n")
    
    # Train model for the user
    print("2. Training model for user...")
    feature_columns = [
        'deviation_km', 'threat_score', 'country', 'region',
        'latitude', 'longitude'
    ]
    modeler = UserModeler(feature_columns)
    user_uid = featured_baseline['uid'].iloc[0]
    modeler.train_user_model(user_uid, featured_baseline)
    print(f"   Model trained for user {user_uid[:10]}...\n")
    
    # Create an anomalous session from a different country (Russia)
    print("3. Creating anomalous session from Russia...")
    # We'll simulate this by manually creating session data that would result in a Russian location
    anomalous_session = pd.DataFrame({
        'uid': [user_uid],
        'session_uid': [f"{user_uid}_session_anomalous"],
        'session_id': [999],
        'anonymized_ip': ['203.0.113.45'],  # IP that will be mapped to Russia
        'coarse_timestamp': [pd.to_datetime('2023-01-02 10:00:00')],
        'time_diff_minutes': [120.0],
        'country': ['Russia'],
        'region': ['Moscow'],
        'latitude': [55.7558],
        'longitude': [37.6173],
        'deviation_km': [8500.0],  # Large deviation from California
        'threat_score': [0.8]  # High threat score
    })
    
    print(f"   Created anomalous session with {anomalous_session['deviation_km'].iloc[0]:.0f} km deviation\n")
    
    # Test anomaly detection
    print("4. Testing anomaly detection...")
    risk_score, additional_info = modeler.infer_risk(user_uid, anomalous_session)
    is_high_risk = modeler.is_high_risk_session(risk_score)
    
    print(f"   Risk Score: {risk_score:.3f}")
    print(f"   High Risk: {is_high_risk}")
    print(f"   Location: {additional_info['location']['country']}/{additional_info['location']['region']}")
    print(f"   Deviation: {additional_info['deviation_km']:.0f} km")
    print(f"   Threat Score: {anomalous_session['threat_score'].iloc[0]:.2f}\n")
    
    # Demonstrate Discord alert
    print("5. Demonstrating Discord alert...")
    discord_system = DiscordAlertSystem("https://discord webhook url")  # Placeholder URL
    
    if is_high_risk:
        anomaly_type = "Geo-Inconsistent Login"
        report = discord_system.format_anomaly_report(user_uid, risk_score, additional_info, anomaly_type)
        
        print("   HIGH-RISK ALERT GENERATED:")
        print(f"   =========================")
        print(f"   User ID: {report['UID'][:16]}...")
        print(f"   Risk Score: {report['RBA_Score']:.2f} (Threshold: {discord_system.outlier_threshold})")
        print(f"   Location: {report['Inferred_Location']}")
        print(f"   Deviation: {report['Deviation_km']:.0f} km")
        print(f"   Anomaly Type: {report['Anomaly_Type']}")
        print(f"   =========================")
        
        # Show what the Discord embed would look like
        embed = discord_system.create_discord_embed(report)
        print(f"\n   Discord Embed Title: {embed['title']}")
        print(f"   Alert Color: Red (High Risk)")
        print(f"   Fields: {len(embed['fields'])} fields with detailed information")
    else:
        print("   No high-risk session detected")
    
    print("\n=== Anomaly Detection Test Completed ===")

if __name__ == "__main__":
    test_anomaly_detection()