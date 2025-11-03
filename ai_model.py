import pandas as pd
import numpy as np
from typing import Dict, List, Tuple, Optional, Any
import logging
from datetime import datetime
import pickle
import os

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class ReinforcementLearner:
    """
    Reinforcement Learning model for adaptive cybersecurity threat detection.
    
    Uses Q-Learning to continuously improve threat detection based on feedback.
    """
    
    def __init__(self, feature_columns: List[str], learning_rate=0.1, discount_factor=0.95, epsilon=0.1):
        self.feature_columns = feature_columns
        self.learning_rate = learning_rate
        self.discount_factor = discount_factor
        self.epsilon = epsilon  # Exploration rate
        self.q_table = {}  # State-action value table
        self.state_visits = {}  # Track state visit counts
        self.model_file = "rl_model.pkl"
        self.load_model()  # Load existing model if available
    
    def _state_to_key(self, features: np.ndarray) -> str:
        """Convert feature vector to a hashable state key."""
        # Discretize continuous features for state representation
        discretized = np.round(features, 2)  # Round to 2 decimal places
        return str(discretized.tolist())
    
    def _get_action_space(self) -> List[str]:
        """Define possible actions for the RL agent."""
        return ["low_risk", "medium_risk", "high_risk"]
    
    def _get_reward(self, action: str, actual_risk: float) -> float:
        """Calculate reward based on action and actual risk level."""
        action_risk_map = {"low_risk": 0.0, "medium_risk": 0.5, "high_risk": 1.0}
        predicted_risk = action_risk_map.get(action, 0.5)
        
        # Reward is higher when prediction matches actual risk
        reward = 1.0 - abs(predicted_risk - actual_risk)
        
        # Bonus reward for correctly identifying high-risk sessions
        if actual_risk > 0.8 and action == "high_risk":
            reward += 0.5
        elif actual_risk <= 0.8 and action == "high_risk":
            reward -= 0.3  # Penalty for false positive
            
        return reward
    
    def choose_action(self, state_key: str) -> str:
        """Choose action using epsilon-greedy policy."""
        # Exploration: random action
        if np.random.random() < self.epsilon:
            return np.random.choice(self._get_action_space())
        
        # Exploitation: best known action
        if state_key in self.q_table:
            return max(self.q_table[state_key], key=self.q_table[state_key].get)
        else:
            # Initialize Q-values for new state
            self.q_table[state_key] = {action: 0.0 for action in self._get_action_space()}
            return np.random.choice(self._get_action_space())
    
    def update_q_table(self, state_key: str, action: str, reward: float, next_state_key: str):
        """Update Q-table using Q-learning update rule."""
        # Initialize Q-values if state not seen before
        if state_key not in self.q_table:
            self.q_table[state_key] = {a: 0.0 for a in self._get_action_space()}
        if next_state_key not in self.q_table:
            self.q_table[next_state_key] = {a: 0.0 for a in self._get_action_space()}
        
        # Q-learning update
        current_q = self.q_table[state_key][action]
        max_next_q = max(self.q_table[next_state_key].values())
        new_q = current_q + self.learning_rate * (reward + self.discount_factor * max_next_q - current_q)
        self.q_table[state_key][action] = new_q
        
        # Track state visits
        if state_key not in self.state_visits:
            self.state_visits[state_key] = 0
        self.state_visits[state_key] += 1
    
    def predict_risk(self, features: np.ndarray) -> float:
        """Predict risk score based on current Q-table."""
        state_key = self._state_to_key(features)
        
        if state_key not in self.q_table:
            return 0.5  # Neutral risk if unknown state
        
        # Get action with highest Q-value
        best_action = max(self.q_table[state_key], key=self.q_table[state_key].get)
        
        # Map action to risk score
        action_risk_map = {"low_risk": 0.1, "medium_risk": 0.5, "high_risk": 0.9}
        return action_risk_map.get(best_action, 0.5)
    
    def train_on_feedback(self, features: np.ndarray, actual_risk: float):
        """Train model based on feedback from security analysts."""
        state_key = self._state_to_key(features)
        action = self.choose_action(state_key)
        reward = self._get_reward(action, actual_risk)
        
        # For sequential training, we assume next state is similar
        next_state_key = state_key
        
        self.update_q_table(state_key, action, reward, next_state_key)
        logger.debug(f"RL Training - State: {state_key[:20]}..., Action: {action}, Reward: {reward:.3f}")
    
    def save_model(self):
        """Save the trained model to disk."""
        model_data = {
            'q_table': self.q_table,
            'state_visits': self.state_visits,
            'feature_columns': self.feature_columns
        }
        with open(self.model_file, 'wb') as f:
            pickle.dump(model_data, f)
        logger.info(f"RL model saved to {self.model_file}")
    
    def load_model(self):
        """Load previously trained model from disk."""
        if os.path.exists(self.model_file):
            try:
                with open(self.model_file, 'rb') as f:
                    model_data = pickle.load(f)
                self.q_table = model_data['q_table']
                self.state_visits = model_data['state_visits']
                logger.info(f"RL model loaded from {self.model_file}")
            except Exception as e:
                logger.warning(f"Failed to load RL model: {e}")

class UserModeler:
    """
    Enhanced user modeler with reinforcement learning capabilities.
    
    Combines statistical modeling with RL for adaptive threat detection.
    """
    
    def __init__(self, feature_columns: List[str]):
        """
        Initialize the enhanced user modeler.
        
        Args:
            feature_columns (List[str]): List of feature column names
        """
        self.feature_columns = feature_columns
        self.models = {}  # Store statistical models per UID
        self.rl_models = {}  # Store RL models per UID
        self.outlier_threshold = 0.85  # Default threshold
    
    def prepare_features(self, session_data: pd.DataFrame) -> Tuple[np.ndarray, List[str]]:
        """
        Prepare features for model training/inference.
        
        Args:
            session_data (pd.DataFrame): Session data with features
            
        Returns:
            tuple: (feature_matrix, feature_names)
        """
        # Select relevant feature columns
        feature_cols = [col for col in self.feature_columns if col in session_data.columns]
        
        # Handle categorical features by converting to numerical
        df_processed = session_data[feature_cols].copy()
        
        # Convert categorical features to numerical using simple mapping
        for col in ['country', 'region']:
            if col in df_processed.columns:
                # Create a simple mapping for categorical values
                unique_vals = df_processed[col].unique()
                mapping = {val: i for i, val in enumerate(unique_vals)}
                df_processed[col] = df_processed[col].map(mapping)
        
        # Fill NaN values with 0
        df_processed = df_processed.fillna(0)
        
        feature_matrix = df_processed.values
        feature_names = df_processed.columns.tolist()
        
        logger.info(f"Prepared features: {len(feature_names)} dimensions")
        return feature_matrix, feature_names
    
    def train_user_model(self, uid: str, user_sessions: pd.DataFrame):
        """
        Train a personalized model for a specific user.
        
        Args:
            uid (str): User identifier
            user_sessions (pd.DataFrame): Historical sessions for this user
        """
        logger.info(f"Training model for user {uid} with {len(user_sessions)} sessions")
        
        # Prepare features
        X, feature_names = self.prepare_features(user_sessions)
        
        # Statistical baseline model
        model_params = {
            'feature_mean': np.mean(X, axis=0) if len(X) > 0 else np.zeros(X.shape[1]),
            'feature_std': np.std(X, axis=0) if len(X) > 0 else np.ones(X.shape[1]),
            'session_count': len(user_sessions),
            'trained_at': datetime.now()
        }
        
        self.models[uid] = model_params
        
        # Initialize RL model for this user
        if uid not in self.rl_models:
            self.rl_models[uid] = ReinforcementLearner(self.feature_columns)
        
        # Train RL model on historical data
        for features in X:
            # Use statistical model prediction as training signal
            risk_score = self._statistical_risk_score(uid, features)
            self.rl_models[uid].train_on_feedback(features, risk_score)
        
        logger.info(f"Trained models for user {uid}")
    
    def _statistical_risk_score(self, uid: str, features: np.ndarray) -> float:
        """Calculate risk score using statistical model."""
        if uid not in self.models:
            return 0.5
            
        model = self.models[uid]
        feature_diff = np.abs(features - model['feature_mean'])
        normalized_diff = feature_diff / (model['feature_std'] + 1e-8)
        mean_deviation = np.mean(normalized_diff)
        
        # Convert deviation to risk score
        risk_score = 1 - np.exp(-mean_deviation)
        return min(risk_score, 1.0)
    
    def infer_risk(self, uid: str, current_session: pd.DataFrame) -> Tuple[float, Dict[str, Any]]:
        """
        Infer risk score for a current session using both models.
        
        Args:
            uid (str): User identifier
            current_session (pd.DataFrame): Current session data
            
        Returns:
            tuple: (risk_score, additional_info)
        """
        # Prepare features
        X, _ = self.prepare_features(current_session)
        features = X[0] if len(X) > 0 else np.zeros(len(self.feature_columns))
        
        # Get statistical risk score
        stat_risk = self._statistical_risk_score(uid, features)
        
        # Get RL risk score if model exists
        rl_risk = stat_risk  # Default to statistical if no RL model
        if uid in self.rl_models:
            rl_risk = self.rl_models[uid].predict_risk(features)
        
        # Combine both scores (weighted average)
        combined_risk = 0.5 * stat_risk + 0.5 * rl_risk
        
        location_info = {
            "country": current_session['country'].iloc[0] if 'country' in current_session.columns else "Unknown",
            "region": current_session['region'].iloc[0] if 'region' in current_session.columns else "Unknown"
        }
        
        additional_info = {
            "statistical_risk": stat_risk,
            "rl_risk": rl_risk,
            "location": location_info,
            "deviation_km": current_session['deviation_km'].iloc[0] if 'deviation_km' in current_session.columns else 0
        }
        
        logger.info(f"Inferred risk for user {uid}: {combined_risk:.3f}")
        return combined_risk, additional_info
    
    def update_with_feedback(self, uid: str, features: np.ndarray, actual_risk: float):
        """
        Update RL model with feedback from security analysts.
        
        Args:
            uid (str): User identifier
            features (np.ndarray): Feature vector for the session
            actual_risk (float): Actual risk score from analyst feedback
        """
        if uid not in self.rl_models:
            self.rl_models[uid] = ReinforcementLearner(self.feature_columns)
        
        self.rl_models[uid].train_on_feedback(features, actual_risk)
        self.rl_models[uid].save_model()
        logger.info(f"Updated RL model for user {uid} with feedback")
    
    def is_high_risk_session(self, risk_score: float) -> bool:
        """
        Determine if a session is high-risk based on threshold.
        
        Args:
            risk_score (float): Calculated risk score
            
        Returns:
            bool: True if session is high-risk
        """
        return risk_score > self.outlier_threshold

# Example usage
if __name__ == "__main__":
    # Define feature columns
    feature_columns = [
        'deviation_km', 'threat_score', 'country', 'region',
        'latitude', 'longitude'
    ]
    
    # Initialize modeler
    modeler = UserModeler(feature_columns)
    
    # Sample session data for training
    train_data = pd.DataFrame({
        'uid': ['user1', 'user1', 'user1'],
        'deviation_km': [10.5, 15.2, 8.7],
        'threat_score': [0.1, 0.2, 0.05],
        'country': ['US', 'US', 'US'],
        'region': ['CA', 'CA', 'CA']
    })
    
    # Train model for user
    modeler.train_user_model('user1', train_data)
    
    # Sample current session for inference
    current_session = pd.DataFrame({
        'uid': ['user1'],
        'deviation_km': [5000.0],  # Large geographical deviation
        'threat_score': [0.8],     # High threat score
        'country': ['RU'],
        'region': ['Moscow']
    })
    
    # Infer risk
    risk_score, info = modeler.infer_risk('user1', current_session)
    is_high_risk = modeler.is_high_risk_session(risk_score)
    
    print(f"Risk Score: {risk_score:.3f}")
    print(f"High Risk: {is_high_risk}")
    print(f"Additional Info: {info}")
    
    # Simulate feedback update
    X, _ = modeler.prepare_features(current_session)
    if len(X) > 0:
        modeler.update_with_feedback('user1', X[0], 0.9)  # Analyst confirms high risk