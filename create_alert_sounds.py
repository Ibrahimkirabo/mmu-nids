#!/usr/bin/env python3
"""
Create alert sound files for different severity levels
"""

import os
import numpy as np
from scipy.io.wavfile import write as write_wav
import base64

# Create static directory
static_dir = "/mnt/IBRAHIM/nids/frontend/static/sounds"
os.makedirs(static_dir, exist_ok=True)

def generate_alert_sound(frequency, duration, sample_rate=44100, volume=0.5):
    """Generate a simple alert sound"""
    t = np.linspace(0, duration, int(sample_rate * duration), False)
    
    # Create a more complex sound for different severities
    if frequency == 440:  # Critical - urgent, high pitch
        wave = np.sin(2 * np.pi * frequency * t) * 0.8
        wave += np.sin(2 * np.pi * frequency * 1.5 * t) * 0.3  # Harmonic
        envelope = np.exp(-t * 3)  # Quick decay
    elif frequency == 330:  # High - medium-high pitch
        wave = np.sin(2 * np.pi * frequency * t) * 0.6
        wave += np.sin(2 * np.pi * frequency * 2 * t) * 0.2
        envelope = np.exp(-t * 2)
    elif frequency == 260:  # Medium - medium pitch
        wave = np.sin(2 * np.pi * frequency * t) * 0.5
        envelope = np.exp(-t * 1.5)
    else:  # Low - gentle, low pitch
        wave = np.sin(2 * np.pi * frequency * t) * 0.4
        envelope = np.exp(-t)
    
    # Apply envelope
    wave = wave * envelope * volume
    
    # Convert to 16-bit PCM
    wave = np.int16(wave * 32767)
    
    return wave

def create_sound_files():
    """Create all alert sound files"""
    
    # Sound configurations
    sounds = {
        'alert_critical': {'frequency': 440, 'duration': 0.8, 'volume': 0.8},
        'alert_high': {'frequency': 330, 'duration': 0.6, 'volume': 0.7},
        'alert_medium': {'frequency': 260, 'duration': 0.4, 'volume': 0.6},
        'alert_low': {'frequency': 200, 'duration': 0.3, 'volume': 0.5}
    }
    
    sample_rate = 44100
    
    for sound_name, config in sounds.items():
        # Generate sound
        wave = generate_alert_sound(
            config['frequency'], 
            config['duration'], 
            sample_rate, 
            config['volume']
        )
        
        # Save as WAV file
        file_path = os.path.join(static_dir, f"{sound_name}.wav")
        write_wav(file_path, sample_rate, wave)
        print(f"Created: {file_path}")

def create_base64_sounds():
    """Create base64 encoded sounds for embedding in HTML"""
    
    sounds = {
        'alert_critical': {'frequency': 440, 'duration': 0.8, 'volume': 0.8},
        'alert_high': {'frequency': 330, 'duration': 0.6, 'volume': 0.7},
        'alert_medium': {'frequency': 260, 'duration': 0.4, 'volume': 0.6},
        'alert_low': {'frequency': 200, 'duration': 0.3, 'volume': 0.5}
    }
    
    sample_rate = 44100
    base64_sounds = {}
    
    for sound_name, config in sounds.items():
        # Generate sound
        wave = generate_alert_sound(
            config['frequency'], 
            config['duration'], 
            sample_rate, 
            config['volume']
        )
        
        # Convert to base64
        import io
        buffer = io.BytesIO()
        write_wav(buffer, sample_rate, wave)
        buffer.seek(0)
        
        base64_data = base64.b64encode(buffer.read()).decode('utf-8')
        base64_sounds[sound_name] = base64_data
    
    return base64_sounds

if __name__ == "__main__":
    print("Creating alert sound files...")
    
    try:
        create_sound_files()
        print("✅ Sound files created successfully!")
        
        # Also create base64 versions for embedding
        base64_sounds = create_base64_sounds()
        print(f"✅ Base64 sound data created for {len(base64_sounds)} sounds")
        
    except ImportError:
        print("⚠️  scipy not available, creating placeholder files...")
        
        # Create placeholder text files
        for sound in ['alert_critical', 'alert_high', 'alert_medium', 'alert_low']:
            file_path = os.path.join(static_dir, f"{sound}.mp3")
            with open(file_path, 'w') as f:
                f.write(f"# Placeholder for {sound}\n# Install scipy to generate actual sounds")
            print(f"Created placeholder: {file_path}")
    
    except Exception as e:
        print(f"❌ Error creating sounds: {e}")
