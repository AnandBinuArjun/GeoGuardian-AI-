#!/usr/bin/env python3
"""
Main orchestrator for the cybersecurity intelligence system.

Implements all four phases:
1. Ethical Data Governance and Feature Cleansing
2. Geolocation Feature Engineering
3. AI Model Training
4. Discord Webhook Integration
"""

import pandas as pd
import numpy as np
import logging
from typing import Dict, Any, Optional
import argparse
import sys
import os

# Add the current directory to Python path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from data_processor import DataProcessor
from geolocation_engine import RetrospectiveGeolocator
from ai_model import UserModeler
from discord_alert import DiscordAlertSystem

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

class CybersecurityIntelligenceSystem:
    """
    Main orchestrator for the cybersecurity intelligence system.
    
    Coordinates all four phases of the implementation with RL capabilities.
    """
    
    def __init__(self, discord_webhook_url: Optional[str] = None):
        """
        Initialize the cybersecurity intelligence system.
        
        Args:
            discord_webhook_url (str, optional): Discord webhook URL for alerts
        """
        # Phase 1: Data Processing
        self.data_processor = DataProcessor()
        
        # Phase 2: Geolocation Engine
        self.geolocator = RetrospectiveGeolocator()
        
        # Phase 3: AI Model with RL capabilities
        self.feature_columns = [
            'deviation_km', 'threat_score', 'country', 'region',
            'latitude', 'longitude'
        ]
        self.modeler = UserModeler(self.feature_columns)
        
        # Phase 4: Discord Alerts
        self.discord_alerts = None
        if discord_webhook_url:
            self.discord_alerts = DiscordAlertSystem(discord_webhook_url)
    
    def process_historical_data(self, log_file_path: str) -> pd.DataFrame:
        """
        Process historical log data through Phase 1 and 2.
        
        Args:
            log_file_path (str): Path to historical log data CSV
            
        Returns:
            pd.DataFrame: Processed and feature-enriched data
        """
        logger.info("Phase 1: Starting ethical data governance")
        
        # Load raw log data
        try:
            raw_data = pd.read_csv(log_file_path)
            logger.info(f"Loaded {len(raw_data)} records from {log_file_path}")
        except FileNotFoundError:
            logger.error(f"Log file not found: {log_file_path}")
            # Create sample data for demonstration
            logger.info("Creating sample data for demonstration")
            raw_data = self._create_sample_data()
        
        # Phase 1: Ethical Data Governance
        anonymized_data = self.data_processor.process_logs_for_anonymity(raw_data)
        session_data = self.data_processor.reconstruct_sessions(anonymized_data)
        
        logger.info("Phase 2: Starting geolocation feature engineering")
        
        # Phase 2: Geolocation Feature Engineering
        featured_data = self.geolocator.generate_anomaly_features(session_data)
        
        logger.info("Completed Phases 1-2: Data processing and feature engineering")
        return featured_data
    
    def train_models(self, processed_data: pd.DataFrame):
        """
        Train AI models for each user (Phase 3).
        
        Args:
            processed_data (pd.DataFrame): Data processed through Phases 1-2
        """
        logger.info("Phase 3: Starting AI model training with RL capabilities")
        
        # Group data by user
        user_groups = processed_data.groupby('uid')
        
        # Train a model for each user
        for uid, user_data in user_groups:
            logger.info(f"Training model for user {uid}")
            self.modeler.train_user_model(uid, user_data)
        
        logger.info(f"Completed model training for {len(user_groups)} users")
    
    def monitor_active_sessions(self, session_file_path: str):
        """
        Monitor active sessions and alert on anomalies (Phases 3-4).
        
        Args:
            session_file_path (str): Path to current session data CSV
        """
        logger.info("Phase 3-4: Monitoring active sessions for anomalies")
        
        # Load current session data
        try:
            current_sessions = pd.read_csv(session_file_path)
            logger.info(f"Loaded {len(current_sessions)} current sessions")
        except FileNotFoundError:
            logger.error(f"Session file not found: {session_file_path}")
            # Create sample data for demonstration
            logger.info("Creating sample session data for demonstration")
            current_sessions = self._create_sample_session_data()
        
        # Process current sessions (Phases 1-2)
        anonymized_sessions = self.data_processor.process_logs_for_anonymity(current_sessions)
        featured_sessions = self.geolocator.generate_anomaly_features(anonymized_sessions)
        
        # Analyze each session for anomalies (Phase 3)
        for idx, session in featured_sessions.iterrows():
            uid = session['uid']
            session_df = pd.DataFrame([session])
            
            # Get risk assessment
            risk_score, additional_info = self.modeler.infer_risk(uid, session_df)
            
            logger.info(f"User {uid} session risk score: {risk_score:.3f}")
            
            # Send alert if high-risk (Phase 4)
            if self.discord_alerts and self.modeler.is_high_risk_session(risk_score):
                self.discord_alerts.process_and_alert(uid, risk_score, additional_info)
    
    def provide_feedback(self, uid: str, session_features: dict, actual_risk: float):
        """
        Provide feedback to the RL model for adaptive learning.
        
        Args:
            uid (str): User identifier
            session_features (dict): Features of the session
            actual_risk (float): Actual risk score from security analyst
        """
        # Convert features to numpy array
        feature_vector = []
        for col in self.feature_columns:
            feature_vector.append(session_features.get(col, 0))
        
        feature_array = np.array(feature_vector)
        
        # Update RL model with feedback
        self.modeler.update_with_feedback(uid, feature_array, actual_risk)
        logger.info(f"Provided feedback for user {uid}: actual risk = {actual_risk}")
    
    def _create_sample_data(self) -> pd.DataFrame:
        """Create sample historical log data for demonstration."""
        sample_data = pd.DataFrame({
            'email': [
                'user1@example.com', 'user1@example.com', 'user1@example.com',
                'user2@test.org', 'user2@test.org',
                'user3@company.com', 'user3@company.com', 'user3@company.com'
            ],
            'ip_address': [
                '192.168.1.100', '192.168.1.105', '192.168.1.110',
                '10.0.0.50', '10.0.0.55',
                '172.16.0.100', '172.16.0.105', '172.16.0.110'
            ],
            'timestamp': [
                '2023-01-01 10:00:00', '2023-01-01 10:25:00', '2023-01-01 15:00:00',
                '2023-01-01 11:00:00', '2023-01-01 11:30:00',
                '2023-01-01 09:00:00', '2023-01-01 09:15:00', '2023-01-01 14:00:00'
            ]
        })
        return sample_data
    
    def _create_sample_session_data(self) -> pd.DataFrame:
        """Create sample current session data for demonstration."""
        # Include one normal session and one anomalous session
        sample_sessions = pd.DataFrame({
            'email': ['user1@example.com', 'user2@test.org'],
            'ip_address': ['192.168.1.101', '203.0.113.45'],  # Second IP is anomalous
            'timestamp': ['2023-01-02 10:00:00', '2023-01-02 10:05:00']
        })
        return sample_sessions

def main():
    """Main entry point for the cybersecurity intelligence system."""
    parser = argparse.ArgumentParser(description="Cybersecurity Intelligence System with RL")
    parser.add_argument(
        "--historical-data",
        help="Path to historical log data CSV file",
        default="historical_logs.csv"
    )
    parser.add_argument(
        "--session-data",
        help="Path to current session data CSV file",
        default="current_sessions.csv"
    )
    parser.add_argument(
        "--discord-webhook",
        help="Discord webhook URL for alerts",
        default=None
    )
    parser.add_argument(
        "--train-only",
        action="store_true",
        help="Only train models, don't monitor sessions"
    )
    
    args = parser.parse_args()
    
    # Initialize the system
    system = CybersecurityIntelligenceSystem(args.discord_webhook)
    
    # Process historical data (Phases 1-2)
    processed_data = system.process_historical_data(args.historical_data)
    
    # Train models (Phase 3)
    system.train_models(processed_data)
    
    # Monitor active sessions unless train-only mode
    if not args.train_only:
        system.monitor_active_sessions(args.session_data)
    
    logger.info("Cybersecurity intelligence system execution completed")

if __name__ == "__main__":
    main()