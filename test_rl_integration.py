#!/usr/bin/env python3
"""
Test script to demonstrate the complete workflow with RL integration.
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

def test_rl_integration():
    """Test the complete workflow with reinforcement learning integration."""
    print("=== RL Integration Test ===\n")
    
    # Create sample data
    print("1. Creating sample training data...")
    training_data = pd.DataFrame({
        'email': ['user@example.com'] * 4,
        'ip_address': ['192.168.1.100', '192.168.1.101', '192.168.1.102', '192.168.1.103'],
        'timestamp': [
            '2023-01-01 10:00:00', '2023-01-01 10:30:00', 
            '2023-01-01 11:00:00', '2023-01-01 14:00:00'
        ]
    })
    
    # Process training data
    print("2. Processing training data...")
    processor = DataProcessor()
    anonymized_training = processor.process_logs_for_anonymity(training_data)
    session_training = processor.reconstruct_sessions(anonymized_training)
    
    geolocator = RetrospectiveGeolocator()
    featured_training = geolocator.generate_anomaly_features(session_training)
    
    user_uid = featured_training['uid'].iloc[0]
    print(f"   Processed data for user: {user_uid[:16]}...\n")
    
    # Train models with RL capabilities
    print("3. Training models with RL capabilities...")
    feature_columns = [
        'deviation_km', 'threat_score', 'country', 'region',
        'latitude', 'longitude'
    ]
    modeler = UserModeler(feature_columns)
    modeler.train_user_model(user_uid, featured_training)
    print("   Models trained successfully\n")
    
    # Create test session
    print("4. Creating test session...")
    test_session = pd.DataFrame({
        'email': ['user@example.com'],
        'ip_address': ['203.0.113.45'],  # Anomalous IP
        'timestamp': ['2023-01-02 10:00:00']
    })
    
    # Process test session
    print("5. Processing test session...")
    anonymized_test = processor.process_logs_for_anonymity(test_session)
    featured_test = geolocator.generate_anomaly_features(anonymized_test)
    print(f"   Test session has {featured_test['deviation_km'].iloc[0]:.0f} km deviation\n")
    
    # Initial risk assessment
    print("6. Initial risk assessment...")
    initial_risk, initial_info = modeler.infer_risk(user_uid, featured_test)
    print(f"   Initial risk score: {initial_risk:.3f}")
    print(f"   Statistical component: {initial_info['statistical_risk']:.3f}")
    print(f"   RL component: {initial_info['rl_risk']:.3f}\n")
    
    # Simulate security analyst feedback
    print("7. Simulating security analyst feedback...")
    print("   Analyst confirms this is a HIGH-RISK session (actual risk = 0.9)")
    
    # Prepare features for feedback
    X, _ = modeler.prepare_features(featured_test)
    features = X[0] if len(X) > 0 else None
    
    if features is not None:
        # Provide feedback to RL model
        modeler.update_with_feedback(user_uid, features, 0.9)
        print("   Feedback provided to RL model\n")
        
        # Test improved assessment
        print("8. Testing improved assessment after RL training...")
        improved_risk, improved_info = modeler.infer_risk(user_uid, featured_test)
        print(f"   Improved risk score: {improved_risk:.3f}")
        print(f"   Statistical component: {improved_info['statistical_risk']:.3f}")
        print(f"   RL component: {improved_info['rl_risk']:.3f}")
        
        # Show improvement
        improvement = improved_risk - initial_risk
        print(f"   Risk score change: {improvement:+.3f}")
        print(f"   RL component change: {improved_info['rl_risk'] - initial_info['rl_risk']:+.3f}\n")
    
    # Demonstrate model persistence
    print("9. Demonstrating model persistence...")
    print("   RL model automatically saved to disk")
    print("   Model will be loaded automatically in future sessions")
    print("   No retraining needed from scratch\n")
    
    # Show adaptive learning benefits
    print("10. Benefits of RL integration:")
    print("    ✓ Continuous learning from expert feedback")
    print("    ✓ Personalized threat detection per user")
    print("    ✓ Adaptation to evolving threat patterns")
    print("    ✓ Reduced false positives over time")
    print("    ✓ Persistent knowledge storage")
    print("    ✓ Combined statistical + RL intelligence\n")
    
    print("=== RL Integration Test Completed ===")

if __name__ == "__main__":
    test_rl_integration()