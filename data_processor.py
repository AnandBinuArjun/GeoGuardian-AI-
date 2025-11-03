import pandas as pd
import hashlib
import ipaddress
import numpy as np
from typing import Tuple, Dict, Any
import logging

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class DataProcessor:
    """
    Handles ethical data governance and feature cleansing for cybersecurity logs.
    
    Implements PII de-identification, quasi-identifier handling, and data integrity measures.
    """
    
    def __init__(self):
        self.ip_geolocation_cache = {}
        
    def hash_email_to_uid(self, email: str) -> str:
        """
        Irreversibly hashes email to UID using SHA-256.
        
        Args:
            email (str): Original email address
            
        Returns:
            str: SHA-256 hash of the email as UID
        """
        # Create a SHA-256 hash of the email
        uid = hashlib.sha256(email.encode('utf-8')).hexdigest()
        logger.info(f"Converted email to UID: {email[:5]}*** -> {uid[:10]}...")
        return uid
    
    def truncate_ip_address(self, ip_str: str, bits_to_truncate: int = 16) -> str:
        """
        Aggressively truncates IP address to prevent re-identification.
        
        Args:
            ip_str (str): Original IP address
            bits_to_truncate (int): Number of bits to zero out (default 16 for /16 subnet)
            
        Returns:
            str: Truncated IP address
        """
        try:
            ip = ipaddress.ip_address(ip_str)
            if isinstance(ip, ipaddress.IPv4Address):
                # For IPv4, convert to integer, mask lower bits, convert back
                ip_int = int(ip)
                # Create mask to zero out specified number of lower bits
                mask = (0xFFFFFFFF << bits_to_truncate) & 0xFFFFFFFF
                truncated_int = ip_int & mask
                truncated_ip = ipaddress.IPv4Address(truncated_int)
                logger.debug(f"Truncated IP: {ip} -> {truncated_ip}")
                return str(truncated_ip)
            else:
                # For IPv6, truncate similarly
                ip_int = int(ip)
                mask = (0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF << bits_to_truncate) & 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF
                truncated_int = ip_int & mask
                truncated_ip = ipaddress.IPv6Address(truncated_int)
                logger.debug(f"Truncated IP: {ip} -> {truncated_ip}")
                return str(truncated_ip)
        except Exception as e:
            logger.error(f"Error truncating IP {ip_str}: {e}")
            return "0.0.0.0"  # Return anonymized default on error
    
    def coarse_grain_timestamp(self, timestamp_series: pd.Series, freq: str = 'H') -> pd.Series:
        """
        Coarsen timestamps to reduce re-identification risk.
        
        Args:
            timestamp_series (pd.Series): Series of timestamps
            freq (str): Frequency for rounding ('H' for hourly, '30min' for 30-min intervals)
            
        Returns:
            pd.Series: Coarsened timestamps
        """
        try:
            # Ensure series is datetime type
            if not pd.api.types.is_datetime64_any_dtype(timestamp_series):
                timestamp_series = pd.to_datetime(timestamp_series)
                
            # Round to specified frequency
            coarsened = timestamp_series.dt.round(freq)
            logger.info(f"Coarsened {len(timestamp_series)} timestamps to {freq} frequency")
            return coarsened
        except Exception as e:
            logger.error(f"Error coarsening timestamps: {e}")
            return timestamp_series
    
    def clean_and_standardize_data(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Perform forensic cleaning of data.
        
        Handles missing values, outliers, and standardizes formats.
        
        Args:
            df (pd.DataFrame): Raw log data
            
        Returns:
            pd.DataFrame: Cleaned and standardized dataframe
        """
        logger.info(f"Starting data cleaning on {len(df)} records")
        
        # Handle missing values
        original_rows = len(df)
        df = df.dropna(subset=['email', 'ip_address', 'timestamp'])
        logger.info(f"Dropped {original_rows - len(df)} rows with missing key fields")
        
        # Standardize timestamp format to UTC
        try:
            df['timestamp'] = pd.to_datetime(df['timestamp'], utc=True)
        except Exception as e:
            logger.warning(f"Could not parse timestamps to UTC: {e}")
            
        # Remove obvious outliers in numerical fields if they exist
        # This is a placeholder - actual implementation would depend on data schema
        
        logger.info(f"Completed data cleaning. Final row count: {len(df)}")
        return df
    
    def process_logs_for_anonymity(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Main processing pipeline for anonymizing logs.
        
        Args:
            df (pd.DataFrame): Raw log data with columns ['email', 'ip_address', 'timestamp', ...]
            
        Returns:
            pd.DataFrame: Anonymized log data
        """
        logger.info("Starting log anonymization pipeline")
        
        # Step 1: Clean and standardize data
        df = self.clean_and_standardize_data(df)
        
        # Step 2: Replace emails with UIDs
        df['uid'] = df['email'].apply(self.hash_email_to_uid)
        # Remove original email column to ensure PII destruction
        df = df.drop(columns=['email'])
        
        # Step 3: Truncate IP addresses
        df['anonymized_ip'] = df['ip_address'].apply(lambda x: self.truncate_ip_address(x, 16))
        # Remove original IP column
        df = df.drop(columns=['ip_address'])
        
        # Step 4: Coarsen timestamps
        df['coarse_timestamp'] = self.coarse_grain_timestamp(df['timestamp'])
        # Keep original timestamp for session reconstruction but note it should be handled securely
        # In production, even the original timestamp might need additional protection
        
        logger.info("Completed log anonymization pipeline")
        return df

    def reconstruct_sessions(self, df: pd.DataFrame, time_threshold_minutes: int = 30) -> pd.DataFrame:
        """
        Reconstruct user sessions based on UID and time gaps.
        
        Args:
            df (pd.DataFrame): Anonymized log data
            time_threshold_minutes (int): Minutes gap to consider new session
            
        Returns:
            pd.DataFrame: Log data with session IDs
        """
        logger.info("Reconstructing user sessions")
        
        # Sort by UID and timestamp
        df_sorted = df.sort_values(['uid', 'coarse_timestamp']).reset_index(drop=True)
        
        # Calculate time differences within each UID group
        df_sorted['time_diff'] = df_sorted.groupby('uid')['coarse_timestamp'].diff()
        df_sorted['time_diff_minutes'] = df_sorted['time_diff'].dt.total_seconds() / 60
        
        # Assign session IDs
        df_sorted['new_session'] = (
            (df_sorted['time_diff_minutes'] > time_threshold_minutes) | 
            (df_sorted['time_diff_minutes'].isna())
        )
        
        # Create cumulative session ID per UID
        df_sorted['session_id'] = df_sorted.groupby('uid')['new_session'].cumsum()
        
        # Create globally unique session identifier
        df_sorted['session_uid'] = df_sorted['uid'] + "_session_" + df_sorted['session_id'].astype(str)
        
        logger.info(f"Reconstructed sessions for {df_sorted['uid'].nunique()} unique users")
        return df_sorted[['uid', 'session_uid', 'session_id', 'anonymized_ip', 'coarse_timestamp', 
                         'time_diff_minutes'] + [col for col in df_sorted.columns 
                                                if col not in ['uid', 'session_uid', 'session_id', 
                                                              'anonymized_ip', 'coarse_timestamp', 
                                                              'time_diff_minutes', 'time_diff', 'new_session']]]

if __name__ == "__main__":
    # Example usage
    processor = DataProcessor()
    
    # Sample data for demonstration
    sample_data = pd.DataFrame({
        'email': ['user1@example.com', 'user1@example.com', 'user2@test.org'],
        'ip_address': ['192.168.1.100', '192.168.1.105', '10.0.0.50'],
        'timestamp': ['2023-01-01 10:00:00', '2023-01-01 10:25:00', '2023-01-01 11:00:00']
    })
    
    # Process the data
    anonymized_data = processor.process_logs_for_anonymity(sample_data)
    session_data = processor.reconstruct_sessions(anonymized_data)
    
    print("Anonymized Data:")
    print(anonymized_data.head())
    print("\nSession-Reconstructed Data:")
    print(session_data.head())