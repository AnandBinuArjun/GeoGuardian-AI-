import pandas as pd
import numpy as np
import logging
from typing import Dict, Tuple, Optional, Any
import json
import requests
from datetime import datetime
import math

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class RetrospectiveGeolocator:
    """
    Handles geolocation feature engineering with retrospective analysis.
    
    Addresses IP churn by implementing parametric models of location lifetime
    and calculating geographical deviation scores for anomaly detection.
    """
    
    def __init__(self, geoip_database_path: Optional[str] = None):
        """
        Initialize the geolocator.
        
        Args:
            geoip_database_path (str, optional): Path to historical GeoIP database
        """
        self.geoip_database = {}  # In practice, this would load from a database
        self.habitual_geographies = {}  # Store H-Geo for each UID
        self.threat_intel_cache = {}  # Cache for threat intelligence lookups
        
        # Load historical GeoIP data if provided
        if geoip_database_path:
            self._load_historical_geoip_data(geoip_database_path)
    
    def _load_historical_geoip_data(self, database_path: str):
        """
        Load historical GeoIP data from file.
        
        Args:
            database_path (str): Path to historical GeoIP database
        """
        try:
            # In practice, this would load from a database or file
            # For now, we'll simulate with a simple structure
            logger.info(f"Loading historical GeoIP data from {database_path}")
            # This would typically be a database lookup or file read
            pass
        except Exception as e:
            logger.error(f"Failed to load historical GeoIP data: {e}")
    
    def get_retrospective_location(self, ip_address: str, timestamp: datetime) -> Dict[str, Any]:
        """
        Get location for IP at specific historical time (handling IP churn).
        
        This is a simplified implementation. In practice, this would use:
        1. Historical GeoIP snapshots close to the log timestamp
        2. Parametric models of location lifetime
        
        Args:
            ip_address (str): IP address to geolocate
            timestamp (datetime): Time of the log entry
            
        Returns:
            dict: Location information with keys ['country', 'region', 'latitude', 'longitude']
        """
        # In a real implementation, this would look up historical data
        # For now, we'll simulate with fixed locations based on IP patterns
        
        # Simple simulation - in practice, use historical GeoIP database
        location_data = {
            "country": "United States",
            "region": "California",
            "latitude": 37.7749,
            "longitude": -122.4194,
            "accuracy_radius": 5
        }
        
        logger.debug(f"Retrospective location for {ip_address} at {timestamp}: {location_data}")
        return location_data
    
    def calculate_habitual_geography(self, uid: str, session_data: pd.DataFrame) -> Dict[str, Any]:
        """
        Calculate Habitual Geography (H-Geo) for a UID based on historical sessions.
        
        Args:
            uid (str): User identifier
            session_data (pd.DataFrame): Historical session data for this UID
            
        Returns:
            dict: H-Geo statistics (mean location, common region, etc.)
        """
        locations = []
        
        # Get retrospective locations for all sessions
        for _, row in session_data.iterrows():
            location = self.get_retrospective_location(
                row['anonymized_ip'], 
                row['coarse_timestamp']
            )
            locations.append(location)
        
        if not locations:
            return {}
        
        # Calculate statistical mean location
        avg_lat = np.mean([loc['latitude'] for loc in locations])
        avg_lon = np.mean([loc['longitude'] for loc in locations])
        
        # Find most common country/region
        countries = [loc['country'] for loc in locations]
        regions = [loc['region'] for loc in locations]
        
        most_common_country = max(set(countries), key=countries.count) if countries else "Unknown"
        most_common_region = max(set(regions), key=regions.count) if regions else "Unknown"
        
        h_geo = {
            "mean_latitude": avg_lat,
            "mean_longitude": avg_lon,
            "common_country": most_common_country,
            "common_region": most_common_region,
            "location_count": len(locations)
        }
        
        # Store for future use
        self.habitual_geographies[uid] = h_geo
        logger.info(f"Calculated H-Geo for {uid}: {most_common_country}/{most_common_region}")
        
        return h_geo
    
    def calculate_geographical_deviation(self, uid: str, current_location: Dict[str, Any]) -> float:
        """
        Calculate geographical deviation score from H-Geo.
        
        Args:
            uid (str): User identifier
            current_location (dict): Current session location
            
        Returns:
            float: Distance in kilometers from H-Geo
        """
        # Get H-Geo for this UID
        if uid not in self.habitual_geographies:
            logger.warning(f"No H-Geo found for {uid}, returning 0 deviation")
            return 0.0
        
        h_geo = self.habitual_geographies[uid]
        
        # Calculate great-circle distance using haversine formula
        h_geo_point = (h_geo['mean_latitude'], h_geo['mean_longitude'])
        current_point = (current_location['latitude'], current_location['longitude'])
        
        try:
            distance_km = self._haversine_distance(h_geo_point, current_point)
            logger.debug(f"Geographical deviation for {uid}: {distance_km:.2f} km")
            return distance_km
        except Exception as e:
            logger.error(f"Error calculating geographical deviation: {e}")
            return 0.0
    
    def _haversine_distance(self, point1: Tuple[float, float], point2: Tuple[float, float]) -> float:
        """
        Calculate the great circle distance between two points on the earth.
        
        Args:
            point1 (tuple): (latitude, longitude) in decimal degrees
            point2 (tuple): (latitude, longitude) in decimal degrees
            
        Returns:
            float: Distance in kilometers
        """
        # Convert decimal degrees to radians
        lat1, lon1 = map(math.radians, point1)
        lat2, lon2 = map(math.radians, point2)
        
        # Haversine formula
        dlat = lat2 - lat1
        dlon = lon2 - lon1
        a = math.sin(dlat/2)**2 + math.cos(lat1) * math.cos(lat2) * math.sin(dlon/2)**2
        c = 2 * math.asin(math.sqrt(a))
        
        # Radius of earth in kilometers
        r = 6371
        
        return c * r
    
    def check_threat_intelligence(self, ip_address: str) -> Dict[str, Any]:
        """
        Check IP against threat intelligence feeds.
        
        Args:
            ip_address (str): IP address to check
            
        Returns:
            dict: Threat intelligence information
        """
        # Check cache first
        if ip_address in self.threat_intel_cache:
            return self.threat_intel_cache[ip_address]
        
        # In practice, this would query multiple threat intelligence feeds
        # For simulation, we'll use a simple heuristic
        threat_info = {
            "is_malicious": False,
            "threat_score": 0.0,
            "threat_sources": []
        }
        
        # Simple simulation - flag certain IP patterns as malicious
        if ip_address.startswith("10.") or "malicious" in ip_address:
            threat_info = {
                "is_malicious": True,
                "threat_score": 0.9,
                "threat_sources": ["SimulatedThreatFeed"]
            }
        
        # Cache the result
        self.threat_intel_cache[ip_address] = threat_info
        return threat_info
    
    def generate_anomaly_features(self, session_data: pd.DataFrame) -> pd.DataFrame:
        """
        Generate features for anomaly detection.
        
        Args:
            session_data (pd.DataFrame): Session data with anonymized IPs and timestamps
            
        Returns:
            pd.DataFrame: Data with added anomaly features
        """
        logger.info("Generating anomaly features for sessions")
        
        # Add location data
        location_data = []
        deviation_scores = []
        threat_scores = []
        
        for _, row in session_data.iterrows():
            # Get retrospective location
            location = self.get_retrospective_location(
                row['anonymized_ip'],
                row['coarse_timestamp']
            )
            location_data.append(location)
            
            # Check threat intelligence
            threat_info = self.check_threat_intelligence(row['anonymized_ip'])
            threat_scores.append(threat_info['threat_score'])
            
            # Calculate deviation score if we have H-Geo
            if row['uid'] in self.habitual_geographies:
                deviation = self.calculate_geographical_deviation(row['uid'], location)
                deviation_scores.append(deviation)
            else:
                # Calculate and store H-Geo if this is first encounter
                user_sessions = session_data[session_data['uid'] == row['uid']]
                self.calculate_habitual_geography(row['uid'], user_sessions)
                deviation = self.calculate_geographical_deviation(row['uid'], location)
                deviation_scores.append(deviation)
        
        # Add features to dataframe
        session_data['country'] = [loc['country'] for loc in location_data]
        session_data['region'] = [loc['region'] for loc in location_data]
        session_data['latitude'] = [loc['latitude'] for loc in location_data]
        session_data['longitude'] = [loc['longitude'] for loc in location_data]
        session_data['deviation_km'] = deviation_scores
        session_data['threat_score'] = threat_scores
        
        logger.info(f"Generated features for {len(session_data)} sessions")
        return session_data

if __name__ == "__main__":
    # Example usage
    geolocator = RetrospectiveGeolocator()
    
    # Sample session data
    sample_sessions = pd.DataFrame({
        'uid': ['abc123', 'abc123', 'def456'],
        'session_uid': ['abc123_session_1', 'abc123_session_2', 'def456_session_1'],
        'anonymized_ip': ['192.168.1.100', '192.168.1.105', '10.0.0.50'],
        'coarse_timestamp': pd.to_datetime(['2023-01-01 10:00:00', '2023-01-01 15:00:00', '2023-01-01 11:00:00'])
    })
    
    # Generate features
    featured_data = geolocator.generate_anomaly_features(sample_sessions)
    print("Feature-Enriched Session Data:")
    print(featured_data.head())