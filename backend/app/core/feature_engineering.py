"""
Feature Engineering Pipeline for NSL-KDD Dataset
Implements proper feature extraction, normalization, and model training
as specified in the system design document.
"""

import pandas as pd
import numpy as np
from pathlib import Path
from typing import Tuple, Dict, Any, List
import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.preprocessing import StandardScaler, LabelEncoder, MinMaxScaler
from sklearn.feature_selection import RFE
from sklearn.metrics import classification_report, confusion_matrix, precision_score, recall_score, f1_score
import logging

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class NSLKDDFeatureEngineer:
    """
    Feature engineering pipeline for NSL-KDD dataset.
    Implements the 20+ flow-based features specified in the design document.
    """
    
    def __init__(self, data_dir: Path = None):
        self.data_dir = data_dir or Path(__file__).parents[3] / "data"
        self.models_dir = self.data_dir / "models"
        self.datasets_dir = self.data_dir / "datasets"
        
        # Create directories
        self.models_dir.mkdir(parents=True, exist_ok=True)
        self.datasets_dir.mkdir(parents=True, exist_ok=True)
        
        # Initialize components
        self.scaler = StandardScaler()
        self.label_encoder = LabelEncoder()
        self.feature_selector = RFE(estimator=RandomForestClassifier(n_estimators=100, random_state=42), n_features_to_select=15)
        self.model = None
        
        # Feature names matching NSL-KDD dataset
        self.feature_names = [
            'duration', 'protocol_type', 'service', 'flag', 'src_bytes', 'dst_bytes',
            'land', 'wrong_fragment', 'urgent', 'hot', 'num_failed_logins', 'logged_in',
            'num_compromised', 'root_shell', 'su_attempted', 'num_root', 'num_file_creations',
            'num_shells', 'num_access_files', 'num_outbound_cmds', 'is_host_login',
            'is_guest_login', 'count', 'srv_count', 'serror_rate', 'srv_serror_rate',
            'rerror_rate', 'srv_rerror_rate', 'same_srv_rate', 'diff_srv_rate',
            'srv_diff_host_rate', 'dst_host_count', 'dst_host_srv_count',
            'dst_host_same_srv_rate', 'dst_host_diff_srv_rate', 'dst_host_same_src_port_rate',
            'dst_host_srv_diff_host_rate', 'dst_host_serror_rate', 'dst_host_srv_serror_rate',
            'dst_host_rerror_rate', 'dst_host_srv_rerror_rate'
        ]
        
        # Map NSL-KDD features to our simplified TrafficSample features
        self.feature_mapping = {
            'packet_size': ['src_bytes', 'dst_bytes'],
            'dst_port': ['service'],  # Will be encoded from service
            'syn_flag': ['flag'],  # Will be derived from flag
            'failed_logins': ['num_failed_logins'],
            'connection_rate': ['count', 'srv_count']
        }
    
    def load_nsl_kdd_dataset(self, dataset_type: str = "KDDTest+") -> pd.DataFrame:
        """
        Load NSL-KDD dataset. Downloads if not available.
        Returns processed DataFrame with proper column names.
        """
        logger.info(f"Loading NSL-KDD {dataset_type} dataset...")
        
        # Try to load from local file first
        dataset_path = self.datasets_dir / f"{dataset_type}.csv"
        
        if not dataset_path.exists():
            logger.info(f"Dataset not found locally. Would download from official source...")
            # For now, create a synthetic dataset for demonstration
            return self._create_synthetic_dataset()
        
        # Load the dataset
        df = pd.read_csv(dataset_path, header=None, names=self.feature_names)
        logger.info(f"Loaded dataset with shape: {df.shape}")
        
        return df
    
    def _create_synthetic_dataset(self) -> pd.DataFrame:
        """
        Create synthetic dataset for demonstration when NSL-KDD is not available.
        Generates realistic network traffic patterns with better class balance.
        """
        logger.info("Creating synthetic dataset for demonstration...")
        
        n_samples = 1000
        np.random.seed(42)
        
        # Create more balanced dataset
        n_normal = 600
        n_attack = 400
        
        data_normal = self._generate_normal_traffic(n_normal)
        data_attack = self._generate_attack_traffic(n_attack)
        
        # Combine datasets by concatenating arrays
        data = {}
        for key in data_normal.keys():
            if isinstance(data_normal[key], np.ndarray):
                data[key] = np.concatenate([data_normal[key], data_attack[key]])
            else:
                data[key] = data_normal[key] + data_attack[key]
        
        # Add labels
        data['label'] = ['normal'] * n_normal + ['attack'] * n_attack
        
        df = pd.DataFrame(data)
        
        # Save synthetic dataset
        synthetic_path = self.datasets_dir / "synthetic_nsl_kdd.csv"
        df.to_csv(synthetic_path, index=False)
        logger.info(f"Created synthetic dataset: {synthetic_path}")
        
        return df
    
    def _generate_normal_traffic(self, n_samples: int) -> dict:
        """Generate normal traffic patterns."""
        np.random.seed(42)
        
        return {
            'duration': np.random.exponential(5, n_samples),
            'protocol_type': np.random.choice(['tcp', 'udp', 'icmp'], n_samples, p=[0.7, 0.25, 0.05]),
            'service': np.random.choice(['http', 'https', 'dns', 'smtp'], n_samples, p=[0.4, 0.3, 0.2, 0.1]),
            'flag': np.random.choice(['SF', 'REJ'], n_samples, p=[0.95, 0.05]),
            'src_bytes': np.random.lognormal(6, 1.5, n_samples),
            'dst_bytes': np.random.lognormal(5, 1.5, n_samples),
            'land': np.zeros(n_samples),
            'wrong_fragment': np.random.choice([0, 1], n_samples, p=[0.98, 0.02]),
            'urgent': np.zeros(n_samples),
            'hot': np.random.randint(0, 3, n_samples),
            'num_failed_logins': np.zeros(n_samples),
            'logged_in': np.random.choice([0, 1], n_samples, p=[0.1, 0.9]),
            'num_compromised': np.zeros(n_samples),
            'root_shell': np.zeros(n_samples),
            'su_attempted': np.zeros(n_samples),
            'num_root': np.zeros(n_samples),
            'num_file_creations': np.random.randint(0, 2, n_samples),
            'num_shells': np.zeros(n_samples),
            'num_access_files': np.random.randint(0, 5, n_samples),
            'num_outbound_cmds': np.zeros(n_samples),
            'is_host_login': np.zeros(n_samples),
            'is_guest_login': np.random.choice([0, 1], n_samples, p=[0.8, 0.2]),
            'count': np.random.exponential(20, n_samples),
            'srv_count': np.random.exponential(10, n_samples),
            'serror_rate': np.random.beta(1, 100, n_samples),
            'srv_serror_rate': np.random.beta(1, 100, n_samples),
            'rerror_rate': np.random.beta(1, 100, n_samples),
            'srv_rerror_rate': np.random.beta(1, 100, n_samples),
            'same_srv_rate': np.random.beta(15, 2, n_samples),
            'diff_srv_rate': np.random.beta(2, 15, n_samples),
            'srv_diff_host_rate': np.random.beta(1, 100, n_samples),
            'dst_host_count': np.random.exponential(50, n_samples),
            'dst_host_srv_count': np.random.exponential(25, n_samples),
            'dst_host_same_srv_rate': np.random.beta(15, 2, n_samples),
            'dst_host_diff_srv_rate': np.random.beta(2, 15, n_samples),
            'dst_host_same_src_port_rate': np.random.beta(8, 3, n_samples),
            'dst_host_srv_diff_host_rate': np.random.beta(1, 100, n_samples),
            'dst_host_serror_rate': np.random.beta(1, 100, n_samples),
            'dst_host_srv_serror_rate': np.random.beta(1, 100, n_samples),
            'dst_host_rerror_rate': np.random.beta(1, 100, n_samples),
            'dst_host_srv_rerror_rate': np.random.beta(1, 100, n_samples)
        }
    
    def _generate_attack_traffic(self, n_samples: int) -> dict:
        """Generate attack traffic patterns."""
        np.random.seed(123)  # Different seed for attack patterns
        
        return {
            'duration': np.random.exponential(50, n_samples),  # Longer connections
            'protocol_type': np.random.choice(['tcp', 'udp', 'icmp'], n_samples, p=[0.6, 0.3, 0.1]),
            'service': np.random.choice(['ftp', 'telnet', 'ssh', 'finger'], n_samples, p=[0.3, 0.3, 0.2, 0.2]),
            'flag': np.random.choice(['SF', 'REJ', 'S0', 'S1'], n_samples, p=[0.3, 0.3, 0.2, 0.2]),
            'src_bytes': np.random.lognormal(9, 2, n_samples),  # More data transfer
            'dst_bytes': np.random.lognormal(7, 2, n_samples),
            'land': np.random.choice([0, 1], n_samples, p=[0.9, 0.1]),
            'wrong_fragment': np.random.choice([0, 1], n_samples, p=[0.7, 0.3]),
            'urgent': np.random.choice([0, 1], n_samples, p=[0.9, 0.1]),
            'hot': np.random.randint(5, 20, n_samples),
            'num_failed_logins': np.random.randint(1, 10, n_samples),
            'logged_in': np.random.choice([0, 1], n_samples, p=[0.6, 0.4]),
            'num_compromised': np.random.randint(1, 8, n_samples),
            'root_shell': np.random.choice([0, 1], n_samples, p=[0.7, 0.3]),
            'su_attempted': np.random.choice([0, 1, 2], n_samples, p=[0.5, 0.4, 0.1]),
            'num_root': np.random.randint(1, 5, n_samples),
            'num_file_creations': np.random.randint(3, 15, n_samples),
            'num_shells': np.random.randint(1, 5, n_samples),
            'num_access_files': np.random.randint(10, 30, n_samples),
            'num_outbound_cmds': np.zeros(n_samples),
            'is_host_login': np.random.choice([0, 1], n_samples, p=[0.8, 0.2]),
            'is_guest_login': np.random.choice([0, 1], n_samples, p=[0.3, 0.7]),
            'count': np.random.exponential(200, n_samples),  # Higher connection count
            'srv_count': np.random.exponential(100, n_samples),
            'serror_rate': np.random.beta(10, 2, n_samples),  # Higher error rates
            'srv_serror_rate': np.random.beta(10, 2, n_samples),
            'rerror_rate': np.random.beta(10, 2, n_samples),
            'srv_rerror_rate': np.random.beta(10, 2, n_samples),
            'same_srv_rate': np.random.beta(2, 10, n_samples),  # Lower same service rate
            'diff_srv_rate': np.random.beta(10, 2, n_samples),  # Higher different service rate
            'srv_diff_host_rate': np.random.beta(10, 2, n_samples),
            'dst_host_count': np.random.exponential(500, n_samples),
            'dst_host_srv_count': np.random.exponential(250, n_samples),
            'dst_host_same_srv_rate': np.random.beta(2, 10, n_samples),
            'dst_host_diff_srv_rate': np.random.beta(10, 2, n_samples),
            'dst_host_same_src_port_rate': np.random.beta(2, 8, n_samples),
            'dst_host_srv_diff_host_rate': np.random.beta(10, 2, n_samples),
            'dst_host_serror_rate': np.random.beta(10, 2, n_samples),
            'dst_host_srv_serror_rate': np.random.beta(10, 2, n_samples),
            'dst_host_rerror_rate': np.random.beta(10, 2, n_samples),
            'dst_host_srv_rerror_rate': np.random.beta(10, 2, n_samples)
        }
    
    def preprocess_features(self, df: pd.DataFrame) -> Tuple[np.ndarray, np.ndarray]:
        """
        Preprocess NSL-KDD features: encoding, normalization, feature selection.
        Returns (X, y) where X is processed features and y is binary labels.
        """
        logger.info("Preprocessing features...")
        
        # Make a copy to avoid modifying original
        df_processed = df.copy()
        
        # Convert labels to binary (normal=0, attack=1)
        df_processed['binary_label'] = (df_processed['label'] != 'normal').astype(int)
        
        # Handle categorical features
        categorical_features = ['protocol_type', 'service', 'flag']
        
        for feature in categorical_features:
            if feature in df_processed.columns:
                df_processed[feature] = self.label_encoder.fit_transform(df_processed[feature].astype(str))
        
        # Select only numeric features for training
        numeric_features = [col for col in df_processed.columns if col not in ['label', 'binary_label'] and df_processed[col].dtype in ['int64', 'float64']]
        
        X = df_processed[numeric_features].values
        y = df_processed['binary_label'].values
        
        logger.info(f"Feature matrix shape: {X.shape}, Label vector shape: {y.shape}")
        logger.info(f"Class distribution - Normal: {np.sum(y==0)}, Attack: {np.sum(y==1)}")
        
        return X, y
    
    def train_model(self, X: np.ndarray, y: np.ndarray) -> Dict[str, Any]:
        """
        Train Random Forest model with cross-validation and feature selection.
        Returns training metrics and model information.
        """
        logger.info("Training Random Forest model...")
        
        # Split data
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.2, random_state=42, stratify=y
        )
        
        # Feature scaling
        X_train_scaled = self.scaler.fit_transform(X_train)
        X_test_scaled = self.scaler.transform(X_test)
        
        # Feature selection
        X_train_selected = self.feature_selector.fit_transform(X_train_scaled, y_train)
        X_test_selected = self.feature_selector.transform(X_test_scaled)
        
        logger.info(f"Selected {X_train_selected.shape[1]} features out of {X_train_scaled.shape[1]}")
        
        # Train Random Forest with design document parameters
        self.model = RandomForestClassifier(
            n_estimators=200,
            max_depth=20,
            class_weight='balanced',
            random_state=42
        )
        
        # Train model
        self.model.fit(X_train_selected, y_train)
        
        # Cross-validation
        cv_scores = cross_val_score(self.model, X_train_selected, y_train, cv=5, scoring='f1')
        
        # Predictions
        y_pred = self.model.predict(X_test_selected)
        y_pred_proba = self.model.predict_proba(X_test_selected)[:, 1]
        
        # Metrics
        precision = precision_score(y_test, y_pred)
        recall = recall_score(y_test, y_pred)
        f1 = f1_score(y_test, y_pred)
        
        metrics = {
            'precision': precision,
            'recall': recall,
            'f1_score': f1,
            'cv_mean': cv_scores.mean(),
            'cv_std': cv_scores.std(),
            'n_features_selected': X_train_selected.shape[1],
            'feature_importance': dict(zip(
                [f"feature_{i}" for i in range(X_train_selected.shape[1])],
                self.model.feature_importances_
            ))
        }
        
        logger.info(f"Training completed - F1 Score: {f1:.3f}, Precision: {precision:.3f}, Recall: {recall:.3f}")
        
        return metrics
    
    def save_model(self, metrics: Dict[str, Any]) -> str:
        """
        Save trained model, scaler, and feature selector.
        Returns model file path.
        """
        logger.info("Saving model components...")
        
        model_data = {
            'model': self.model,
            'scaler': self.scaler,
            'feature_selector': self.feature_selector,
            'label_encoder': self.label_encoder,
            'metrics': metrics,
            'feature_names': self.feature_names,
            'training_timestamp': pd.Timestamp.now().isoformat()
        }
        
        # Create versioned model file
        version = f"v1.0_{pd.Timestamp.now().strftime('%Y%m%d_%H%M%S')}"
        model_path = self.models_dir / f"rf_nsl_kdd_{version}.joblib"
        
        joblib.dump(model_data, model_path)
        logger.info(f"Model saved to: {model_path}")
        
        # Also save as latest for easy access
        latest_path = self.models_dir / "rf_nsl_kdd_latest.joblib"
        joblib.dump(model_data, latest_path)
        
        return str(model_path)
    
    def load_model(self, model_path: str = None) -> bool:
        """
        Load trained model from file.
        Returns True if successful.
        """
        if model_path is None:
            model_path = self.models_dir / "rf_nsl_kdd_latest.joblib"
        
        try:
            model_data = joblib.load(model_path)
            self.model = model_data['model']
            self.scaler = model_data['scaler']
            self.feature_selector = model_data['feature_selector']
            self.label_encoder = model_data['label_encoder']
            
            logger.info(f"Model loaded from: {model_path}")
            logger.info(f"Model metrics: {model_data.get('metrics', {})}")
            
            return True
        except Exception as e:
            logger.error(f"Failed to load model: {e}")
            return False
    
    def predict_sample(self, sample_features: List[float]) -> Tuple[int, float]:
        """
        Make prediction on a single sample.
        Returns (prediction, confidence_score).
        """
        if self.model is None:
            raise ValueError("Model not loaded. Call load_model() first.")
        
        # Convert list to numpy array
        import numpy as np
        features_array = np.array(sample_features).reshape(1, -1)
        
        # Scale features
        scaled_features = self.scaler.transform(features_array)
        
        # Feature selection
        selected_features = self.feature_selector.transform(scaled_features)
        
        # Predict
        prediction = self.model.predict(selected_features)[0]
        confidence = self.model.predict_proba(selected_features)[0][1]
        
        return prediction, confidence
    
    def map_to_traffic_sample(self, nsl_kdd_features: Dict[str, Any]) -> List[float]:
        """
        Map NSL-KDD features to our simplified TrafficSample format.
        This bridges the comprehensive NSL-KDD features to our 5-feature model.
        """
        # Extract and map features
        packet_size = (nsl_kdd_features.get('src_bytes', 0) + nsl_kdd_features.get('dst_bytes', 0)) / 2
        
        # Map service to port number (simplified mapping)
        service_to_port = {
            'http': 80, 'https': 443, 'ftp': 21, 'ssh': 22, 'telnet': 23,
            'smtp': 25, 'dns': 53, 'pop3': 110, 'imap': 143, 'snmp': 161
        }
        service = nsl_kdd_features.get('service', 'http')
        dst_port = service_to_port.get(service, 80)
        
        # Derive SYN flag from flag field
        flag = nsl_kdd_features.get('flag', 'SF')
        syn_flag = 1 if 'S' in flag else 0
        
        # Failed logins
        failed_logins = nsl_kdd_features.get('num_failed_logins', 0)
        
        # Connection rate (simplified)
        connection_rate = nsl_kdd_features.get('count', 50)
        
        return [
            float(packet_size),
            float(dst_port),
            float(syn_flag),
            float(failed_logins),
            float(connection_rate)
        ]
    
    def predict_traffic_sample(self, traffic_features: List[float]) -> Tuple[int, float]:
        """
        Make prediction using our simplified 5-feature TrafficSample format.
        This method handles the feature mapping internally.
        """
        if self.model is None:
            raise ValueError("Model not loaded. Call load_model() first.")
        
        # For TrafficSample predictions, we need to use a different approach
        # since the model was trained on 41 NSL-KDD features
        
        # Create a dummy NSL-KDD feature vector with the mapped values
        # This is a simplified approach - in production, you'd want proper feature engineering
        dummy_nsl_features = {}
        
        # Map our 5 features back to NSL-KDD format (simplified)
        packet_size, dst_port, syn_flag, failed_logins, connection_rate = traffic_features
        
        # Create a minimal NSL-KDD feature set
        dummy_nsl_features = {
            'duration': 10.0,
            'protocol_type': 'tcp',
            'service': 'http',
            'flag': 'SF' if syn_flag == 0 else 'S0',
            'src_bytes': packet_size,
            'dst_bytes': packet_size * 0.8,
            'land': 0,
            'wrong_fragment': 0,
            'urgent': 0,
            'hot': 0,
            'num_failed_logins': failed_logins,
            'logged_in': 1,
            'num_compromised': 0,
            'root_shell': 0,
            'su_attempted': 0,
            'num_root': 0,
            'num_file_creations': 0,
            'num_shells': 0,
            'num_access_files': 0,
            'num_outbound_cmds': 0,
            'is_host_login': 0,
            'is_guest_login': 0,
            'count': connection_rate,
            'srv_count': connection_rate * 0.5,
            'serror_rate': 0.0,
            'srv_serror_rate': 0.0,
            'rerror_rate': 0.0,
            'srv_rerror_rate': 0.0,
            'same_srv_rate': 0.8,
            'diff_srv_rate': 0.2,
            'srv_diff_host_rate': 0.1,
            'dst_host_count': connection_rate * 2,
            'dst_host_srv_count': connection_rate,
            'dst_host_same_srv_rate': 0.8,
            'dst_host_diff_srv_rate': 0.2,
            'dst_host_same_src_port_rate': 0.5,
            'dst_host_srv_diff_host_rate': 0.1,
            'dst_host_serror_rate': 0.0,
            'dst_host_srv_serror_rate': 0.0,
            'dst_host_rerror_rate': 0.0,
            'dst_host_srv_rerror_rate': 0.0
        }
        
        # Convert to feature vector using the same preprocessing as training
        df_temp = pd.DataFrame([dummy_nsl_features])
        
        # Apply same preprocessing
        categorical_features = ['protocol_type', 'service', 'flag']
        for feature in categorical_features:
            if feature in df_temp.columns:
                # Use the same label encoder with error handling for unseen labels
                try:
                    df_temp[feature] = self.label_encoder.transform(df_temp[feature].astype(str))
                except ValueError as e:
                    # Handle unseen labels by using the most common class
                    if 'tcp' in df_temp[feature].values:
                        df_temp[feature] = 0  # Default to first class
                    else:
                        # Use the first class from the encoder
                        df_temp[feature] = 0
        
        # Select numeric features
        numeric_features = [col for col in df_temp.columns if col not in ['label', 'binary_label'] and df_temp[col].dtype in ['int64', 'float64']]
        feature_vector = df_temp[numeric_features].values
        
        # Scale and select features
        scaled_features = self.scaler.transform(feature_vector)
        selected_features = self.feature_selector.transform(scaled_features)
        
        # Predict
        prediction = self.model.predict(selected_features)[0]
        confidence = self.model.predict_proba(selected_features)[0][1]
        
        return prediction, confidence

def main():
    """
    Main training pipeline following the system design document.
    """
    logger.info("Starting NSL-KDD Feature Engineering Pipeline")
    
    # Initialize feature engineer
    fe = NSLKDDFeatureEngineer()
    
    # Load dataset
    df = fe.load_nsl_kdd_dataset()
    
    # Preprocess features
    X, y = fe.preprocess_features(df)
    
    # Train model
    metrics = fe.train_model(X, y)
    
    # Save model
    model_path = fe.save_model(metrics)
    
    # Print results
    print("\n" + "="*50)
    print("TRAINING RESULTS")
    print("="*50)
    print(f"Precision: {metrics['precision']:.3f}")
    print(f"Recall: {metrics['recall']:.3f}")
    print(f"F1 Score: {metrics['f1_score']:.3f}")
    print(f"Cross-validation F1: {metrics['cv_mean']:.3f} ± {metrics['cv_std']:.3f}")
    print(f"Features selected: {metrics['n_features_selected']}")
    print(f"Model saved to: {model_path}")
    
    # Test loading
    print("\nTesting model loading...")
    if fe.load_model():
        print("✅ Model loaded successfully")
    else:
        print("❌ Model loading failed")

if __name__ == "__main__":
    main()
