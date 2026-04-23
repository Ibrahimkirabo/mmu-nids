#!/bin/bash

# NIDS Production Backup Script
# Automated database and configuration backups

set -e

# Configuration
BACKUP_DIR="/backups"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
RETENTION_DAYS=30
DB_NAME="nids_db"
DB_USER="nids_user"
DB_HOST="postgres"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

print_status() {
    echo -e "${GREEN}[BACKUP]${NC} $1"
}

print_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

print_warning() {
    echo -e "${YELLOW}[WARNING]${NC} $1"
}

# Create backup directory
mkdir -p $BACKUP_DIR

# Database backup
backup_database() {
    print_status "Starting database backup..."
    
    BACKUP_FILE="$BACKUP_DIR/nids_db_$TIMESTAMP.sql"
    
    # Create database backup
    pg_dump -h $DB_HOST -U $DB_USER -d $DB_NAME > $BACKUP_FILE
    
    # Compress backup
    gzip $BACKUP_FILE
    
    print_status "Database backup completed: ${BACKUP_FILE}.gz"
}

# Configuration backup
backup_config() {
    print_status "Starting configuration backup..."
    
    CONFIG_FILE="$BACKUP_DIR/nids_config_$TIMESTAMP.tar.gz"
    
    # Backup configuration files
    tar -czf $CONFIG_FILE \
        /app/backend/app/core/config.py \
        /app/frontend/nginx.conf \
        /app/database/ \
        /app/monitoring/ 2>/dev/null || true
    
    print_status "Configuration backup completed: $CONFIG_FILE"
}

# Models backup
backup_models() {
    print_status "Starting ML models backup..."
    
    MODELS_DIR="/app/models"
    if [ -d "$MODELS_DIR" ] && [ "$(ls -A $MODELS_DIR)" ]; then
        MODELS_FILE="$BACKUP_DIR/nids_models_$TIMESTAMP.tar.gz"
        tar -czf $MODELS_FILE -C /app models/
        print_status "Models backup completed: $MODELS_FILE"
    else
        print_warning "No models found to backup"
    fi
}

# Cleanup old backups
cleanup_old_backups() {
    print_status "Cleaning up old backups (older than $RETENTION_DAYS days)..."
    
    # Remove old database backups
    find $BACKUP_DIR -name "nids_db_*.sql.gz" -mtime +$RETENTION_DAYS -delete
    
    # Remove old configuration backups
    find $BACKUP_DIR -name "nids_config_*.tar.gz" -mtime +$RETENTION_DAYS -delete
    
    # Remove old model backups
    find $BACKUP_DIR -name "nids_models_*.tar.gz" -mtime +$RETENTION_DAYS -delete
    
    print_status "Cleanup completed"
}

# Verify backup integrity
verify_backups() {
    print_status "Verifying backup integrity..."
    
    # Check if backup files exist and are not empty
    for file in "$BACKUP_DIR"/*_$TIMESTAMP*; do
        if [ -f "$file" ] && [ -s "$file" ]; then
            print_status "Backup verified: $(basename $file)"
        else
            print_error "Backup verification failed: $file"
        fi
    done
}

# Main backup function
main() {
    print_status "Starting NIDS backup process..."
    print_status "Timestamp: $TIMESTAMP"
    
    backup_database
    backup_config
    backup_models
    verify_backups
    cleanup_old_backups
    
    print_status "Backup process completed successfully!"
    print_status "Backup location: $BACKUP_DIR"
}

# Run backup if script is executed directly
if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    main "$@"
fi
