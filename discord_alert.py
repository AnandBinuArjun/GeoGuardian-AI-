import requests
import json
import logging
from typing import Dict, Any
from datetime import datetime

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class DiscordAlertSystem:
    """
    Handles output orchestration and Discord webhook integration.
    
    Sends alerts for high-risk active sessions to Discord channels.
    """
    
    def __init__(self, webhook_url: str, outlier_threshold: float = 0.85):
        """
        Initialize the Discord alert system.
        
        Args:
            webhook_url (str): Discord webhook URL
            outlier_threshold (float): Threshold for determining high-risk sessions
        """
        self.webhook_url = webhook_url
        self.outlier_threshold = outlier_threshold
    
    def format_anomaly_report(self, uid: str, risk_score: float, 
                            additional_info: Dict[str, Any], anomaly_type: str) -> Dict[str, Any]:
        """
        Format an anomaly report according to the defined schema.
        
        Args:
            uid (str): User identifier
            risk_score (float): Risk score from AI model
            additional_info (dict): Additional information from inference
            anomaly_type (str): Type of detected anomaly
            
        Returns:
            dict: Formatted anomaly report
        """
        location_info = additional_info.get('location', {})
        inferred_location = f"{location_info.get('country', 'Unknown')}/{location_info.get('region', 'Unknown')}"
        
        report = {
            'UID': uid,
            'RBA_Score': risk_score,
            'Anomaly_Type': anomaly_type,
            'Inferred_Location': inferred_location,
            'Deviation_km': additional_info.get('deviation_km', 0)
        }
        
        logger.info(f"Formatted anomaly report for {uid}")
        return report
    
    def create_discord_embed(self, anomaly_report: Dict[str, Any]) -> Dict[str, Any]:
        """
        Create a Discord embed structure for the alert.
        
        Args:
            anomaly_report (dict): Formatted anomaly report
            
        Returns:
            dict: Discord embed structure
        """
        # Determine color based on risk score
        risk_score = anomaly_report['RBA_Score']
        if risk_score > 0.9:
            color = 16711680  # Red
        elif risk_score > 0.7:
            color = 16776960  # Yellow
        else:
            color = 16753920  # Orange
        
        embed = {
            "title": f"🚨 HIGH-RISK ACTIVE SESSION DETECTED",
            "color": color,
            "timestamp": datetime.utcnow().isoformat(),
            "fields": [
                {
                    "name": "User ID", 
                    "value": anomaly_report['UID'], 
                    "inline": True
                },
                {
                    "name": "Risk Score", 
                    "value": f"**{anomaly_report['RBA_Score']:.2f}** (Threshold: {self.outlier_threshold})", 
                    "inline": True
                },
                {
                    "name": "Inferred Location", 
                    "value": anomaly_report['Inferred_Location'], 
                    "inline": True
                },
                {
                    "name": "Geo Deviation", 
                    "value": f"{anomaly_report['Deviation_km']:.0f} km from Habitual Geography", 
                    "inline": True
                },
                {
                    "name": "Anomaly Type", 
                    "value": anomaly_report['Anomaly_Type'], 
                    "inline": False
                }
            ]
        }
        
        return embed
    
    def send_discord_alert(self, anomaly_report: Dict[str, Any]) -> bool:
        """
        Send a Discord alert for a high-risk session.
        
        Args:
            anomaly_report (dict): Formatted anomaly report
            
        Returns:
            bool: True if alert was sent successfully
        """
        try:
            # Create Discord embed
            embed = self.create_discord_embed(anomaly_report)
            
            # Prepare payload
            payload = {
                "content": "@here High-Risk Compromise Alert",
                "embeds": [embed]
            }
            
            # Send HTTP POST request to Discord webhook
            response = requests.post(
                self.webhook_url,
                data=json.dumps(payload),
                headers={'Content-Type': 'application/json'}
            )
            
            if response.status_code in [200, 204]:
                logger.info("Discord alert sent successfully")
                return True
            else:
                logger.error(f"Failed to send Discord alert: {response.status_code} - {response.text}")
                return False
                
        except Exception as e:
            logger.error(f"Exception occurred while sending Discord alert: {e}")
            return False
    
    def process_and_alert(self, uid: str, risk_score: float, 
                         additional_info: Dict[str, Any]) -> bool:
        """
        Process a risk assessment and send alert if high-risk.
        
        Args:
            uid (str): User identifier
            risk_score (float): Risk score from AI model
            additional_info (dict): Additional information from inference
            
        Returns:
            bool: True if alert was sent, False otherwise
        """
        # Determine if this is a high-risk session
        if risk_score <= self.outlier_threshold:
            logger.info(f"Session for {uid} is not high-risk (score: {risk_score:.3f})")
            return False
        
        # Determine anomaly type based on information
        anomaly_type = "Unusual Activity"
        if additional_info.get('deviation_km', 0) > 1000:
            anomaly_type = "Geo-Inconsistent Login"
        elif additional_info.get('threat_score', 0) > 0.7:
            anomaly_type = "Known Malicious Source"
        
        # Format the anomaly report
        report = self.format_anomaly_report(uid, risk_score, additional_info, anomaly_type)
        
        # Send the Discord alert
        success = self.send_discord_alert(report)
        
        if success:
            logger.info(f"Successfully alerted on high-risk session for {uid}")
        else:
            logger.error(f"Failed to alert on high-risk session for {uid}")
            
        return success

# Example usage
if __name__ == "__main__":
    # Initialize with a placeholder webhook URL
    # In practice, you would get this from your Discord server settings
    discord_system = DiscordAlertSystem("YOUR_DISCORD_WEBHOOK_URL_HERE")
    
    # Sample anomaly report
    sample_report = {
        'UID': 'abcdef1234567890',
        'RBA_Score': 0.95,
        'Anomaly_Type': 'Geo-Inconsistent Login',
        'Inferred_Location': 'Russia/Moscow',
        'Deviation_km': 8500
    }
    
    # Send alert (this would fail with the placeholder URL)
    # success = discord_system.send_discord_alert(sample_report)
    # print(f"Alert sent: {success}")
    
    print("Discord alert system initialized")
    print("To use, replace 'YOUR_DISCORD_WEBHOOK_URL_HERE' with your actual webhook URL")