#!/bin/bash

# Simple NIDS Docker Deployment
# Works with basic Docker installation

set -e

# Colors
GREEN='\033[0;32m'
BLUE='\033[0;34m'
RED='\033[0;31m'
NC='\033[0m'

print_status() {
    echo -e "${BLUE}[INFO]${NC} $1"
}

print_success() {
    echo -e "${GREEN}[SUCCESS]${NC} $1"
}

print_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

# Check Docker
check_docker() {
    if ! command -v docker &> /dev/null; then
        print_error "Docker is not installed"
        exit 1
    fi
    
    if ! docker info &> /dev/null; then
        print_error "Docker daemon is not running"
        exit 1
    fi
    
    print_success "Docker is available"
}

# Build and run NIDS
deploy_nids() {
    print_status "Building NIDS Docker image..."
    
    # Build image
    docker build -f Dockerfile.simple -t nids-system .
    
    print_success "Docker image built successfully"
    
    # Create network
    docker network create nids-network 2>/dev/null || true
    
    # Stop existing container
    docker stop nids-container 2>/dev/null || true
    docker rm nids-container 2>/dev/null || true
    
    # Run container
    print_status "Starting NIDS container..."
    
    docker run -d \
        --name nids-container \
        --network nids-network \
        -p 8080:8080 \
        -p 3000:3000 \
        -v $(pwd)/data:/app/data \
        -v $(pwd)/logs:/app/logs \
        -e ENVIRONMENT=docker \
        --restart unless-stopped \
        nids-system
    
    print_success "NIDS container started"
    
    # Wait for startup
    print_status "Waiting for NIDS to start..."
    sleep 10
    
    # Health check
    for i in {1..30}; do
        if docker container inspect -f '{{.State.Health.Status}}' nids-container | grep -q "healthy"; then
            print_success "NIDS is healthy and ready!"
            break
        fi
        if [ $i -eq 30 ]; then
            print_error "NIDS health check failed"
            return 1
        fi
        sleep 2
    done
}

# Show info
show_info() {
    print_success "🎉 NIDS Docker Deployment Complete!"
    echo ""
    echo "📊 Access URLs:"
    echo "   🌐 NIDS Dashboard: http://localhost:8080"
    echo "   🔧 API Documentation: http://localhost:8080/docs"
    echo ""
    echo "👤 Login Credentials:"
    echo "   Username: admin"
    echo "   Password: admin123"
    echo ""
    echo "🔧 Management Commands:"
    echo "   View logs: docker logs -f nids-container"
    echo "   Stop: docker stop nids-container"
    echo "   Start: docker start nids-container"
    echo "   Restart: docker restart nids-container"
    echo ""
    echo "📁 Data Persistence:"
    echo "   Data stored in: $(pwd)/data"
    echo "   Logs stored in: $(pwd)/logs"
    echo ""
    echo "🚀 Your NIDS is now running in Docker!"
}

# Main
main() {
    print_status "🐳 NIDS Docker Deployment"
    echo ""
    
    check_docker
    deploy_nids
    show_info
}

# Run
main "$@"
