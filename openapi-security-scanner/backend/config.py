"""
Configuration module for OpenAPI Security Scanner
"""
import os
from datetime import timedelta

class Config:
    """Base configuration"""
    DEBUG = False
    TESTING = False
    
    # API Configuration
    API_VERSION = "1.0.0"
    API_NAME = "OpenAPI Security Scanner"
    
    # CORS Configuration
    CORS_ORIGINS = ["*"]
    
    # Scanner Configuration
    SCAN_TIMEOUT = 30  # seconds
    MAX_SPEC_SIZE = 5 * 1024 * 1024  # 5MB
    
    # Severity Levels
    SEVERITY_LEVELS = {
        "CRITICAL": 4,
        "HIGH": 3,
        "MEDIUM": 2,
        "LOW": 1,
        "INFO": 0
    }

class DevelopmentConfig(Config):
    """Development configuration"""
    DEBUG = True
    ENV = 'development'

class TestingConfig(Config):
    """Testing configuration"""
    TESTING = True
    ENV = 'testing'

class ProductionConfig(Config):
    """Production configuration"""
    ENV = 'production'
    DEBUG = False

def get_config():
    """Get configuration based on environment"""
    env = os.getenv('FLASK_ENV', 'development')
    configs = {
        'development': DevelopmentConfig,
        'testing': TestingConfig,
        'production': ProductionConfig
    }
    return configs.get(env, DevelopmentConfig)
