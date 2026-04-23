#!/usr/bin/env python3
"""
Train NSL-KDD model and integrate with NIDS service.
This script trains the feature engineering pipeline and updates the NIDS service.
"""

import sys
import os
from pathlib import Path

# Add the app directory to Python path
sys.path.insert(0, str(Path(__file__).parent / "backend" / "app"))

from core.feature_engineering import NSLKDDFeatureEngineer
import logging

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

def main():
    """Train NSL-KDD model and integrate with NIDS."""
    print("🚀 Training NSL-KDD Feature Engineering Pipeline")
    print("=" * 60)
    
    try:
        # Initialize feature engineer
        fe = NSLKDDFeatureEngineer()
        
        # Load dataset (will create synthetic if NSL-KDD not available)
        print("\n📊 Loading dataset...")
        df = fe.load_nsl_kdd_dataset()
        
        # Preprocess features
        print("\n🔧 Preprocessing features...")
        X, y = fe.preprocess_features(df)
        
        # Train model
        print("\n🧠 Training Random Forest model...")
        metrics = fe.train_model(X, y)
        
        # Save model
        print("\n💾 Saving model...")
        model_path = fe.save_model(metrics)
        
        # Print results
        print("\n" + "="*60)
        print("🎯 TRAINING RESULTS")
        print("="*60)
        print(f"✅ Precision: {metrics['precision']:.3f}")
        print(f"✅ Recall: {metrics['recall']:.3f}")
        print(f"✅ F1 Score: {metrics['f1_score']:.3f}")
        print(f"✅ Cross-validation F1: {metrics['cv_mean']:.3f} ± {metrics['cv_std']:.3f}")
        print(f"✅ Features selected: {metrics['n_features_selected']}")
        print(f"✅ Model saved to: {model_path}")
        
        # Test model loading
        print("\n🔄 Testing model integration...")
        if fe.load_model():
            print("✅ Model loaded successfully")
            
            # Test prediction
            test_features = [100.0, 22.0, 1.0, 3.0, 150.0]  # packet_size, dst_port, syn_flag, failed_logins, connection_rate
            prediction, confidence = fe.predict_traffic_sample(test_features)
            print(f"✅ Test prediction: {prediction} (confidence: {confidence:.3f})")
            
            print("\n🎉 NSL-KDD model training completed successfully!")
            print("🔄 NIDS service will now use the trained model automatically.")
            
        else:
            print("❌ Model loading failed")
            return 1
            
    except Exception as e:
        print(f"❌ Training failed: {e}")
        logger.exception("Training pipeline failed")
        return 1
    
    return 0

if __name__ == "__main__":
    sys.exit(main())
