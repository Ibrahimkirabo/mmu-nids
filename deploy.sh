#!/bin/bash

# NIDS Docker Deployment Script
# Cross-platform deployment automation

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Function to print colored output
print_status() {
    echo -e "${BLUE}[INFO]${NC} $1"
}

print_success() {
    echo -e "${GREEN}[SUCCESS]${NC} $1"
}

print_warning() {
    echo -e "${YELLOW}[WARNING]${NC} $1"
}

print_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

# Check if Docker is installed
check_docker() {
    if ! command -v docker &> /dev/null; then
        print_error "Docker is not installed. Please install Docker first."
        exit 1
    fi
    
    if ! command -v docker-compose &> /dev/null; then
        print_error "Docker Compose is not installed. Please install Docker Compose first."
        exit 1
    fi
    
    print_success "Docker and Docker Compose are installed"
}

# Check if Docker daemon is running
check_docker_daemon() {
    if ! docker info &> /dev/null; then
        print_error "Docker daemon is not running. Please start Docker."
        exit 1
    fi
    
    print_success "Docker daemon is running"
}

# Create necessary directories
create_directories() {
    print_status "Creating necessary directories..."
    
    mkdir -p data logs models database monitoring
    
    # Set permissions
    chmod 755 data logs models
    
    print_success "Directories created"
}

# Build Docker images
build_images() {
    print_status "Building Docker images..."
    
    docker-compose build --no-cache
    
    print_success "Docker images built successfully"
}

# Start services
start_services() {
    print_status "Starting NIDS services..."
    
    # Start core services
    docker-compose up -d postgres redis
    
    # Wait for database to be ready
    print_status "Waiting for database to be ready..."
    sleep 10
    
    # Start backend
    docker-compose up -d nids-backend
    
    # Wait for backend to be ready
    print_status "Waiting for backend to be ready..."
    sleep 15
    
    # Start frontend
    docker-compose up -d nids-frontend
    
    print_success "All services started"
}

# Check service health
check_health() {
    print_status "Checking service health..."
    
    # Check backend health
    for i in {1..30}; do
        if curl -f http://localhost:8080/health &> /dev/null; then
            print_success "Backend is healthy"
            break
        fi
        if [ $i -eq 30 ]; then
            print_error "Backend health check failed"
            return 1
        fi
        sleep 2
    done
    
    # Check frontend
    if curl -f http://localhost:3000/health &> /dev/null; then
        print_success "Frontend is healthy"
    else
        print_warning "Frontend health check failed (may be normal)"
    fi
    
    # Show service status
    docker-compose ps
}

# Run database migrations
run_migrations() {
    print_status "Running database migrations..."
    
    # This would run Alembic migrations if they exist
    # For now, we'll just check if database is accessible
    docker-compose exec -T nids-backend python -c "
from backend.app.core.database import DatabaseManager
try:
    db = DatabaseManager()
    print('Database connection successful')
except Exception as e:
    print(f'Database connection failed: {e}')
        exit(1)
"
    
    print_success "Database is ready"
}

# Setup monitoring (optional)
setup_monitoring() {
    if [ "$1" = "--with-monitoring" ]; then
        print_status "Setting up monitoring services..."
        
        docker-compose --profile monitoring up -d prometheus grafana
        
        print_success "Monitoring services started"
        print_status "Prometheus: http://localhost:9090"
        print_status "Grafana: http://localhost:3001 (admin/admin)"
    fi
}

# Show deployment info
show_deployment_info() {
    print_success "🎉 NIDS Deployment Complete!"
    echo ""
    echo "📊 Service URLs:"
    echo "   🌐 Frontend: http://localhost:3000"
    echo "   🔧 Backend API: http://localhost:8080"
    echo "   🗄️  Database: localhost:5432"
    echo "   💾 Redis: localhost:6379"
    echo ""
    echo "👤 Default Login:"
    echo "   Username: admin"
    echo "   Password: admin123"
    echo ""
    echo "🔧 Management Commands:"
    echo "   View logs: docker-compose logs -f [service]"
    echo "   Stop services: docker-compose down"
    echo "   Restart services: docker-compose restart [service]"
    echo "   View status: docker-compose ps"
    echo ""
    if [ "$1" = "--with-monitoring" ]; then
        echo "📈 Monitoring:"
        echo "   Prometheus: http://localhost:9090"
        echo "   Grafana: http://localhost:3001 (admin/admin)"
        echo ""
    fi
    echo "🚀 Your NIDS is now running in Docker!"
}

# Cleanup function
cleanup() {
    print_status "Cleaning up..."
    docker-compose down
    docker system prune -f
    print_success "Cleanup complete"
}

# Main deployment function
deploy() {
    print_status "🐳 Starting NIDS Docker Deployment..."
    echo ""
    
    check_docker
    check_docker_daemon
    create_directories
    build_images
    start_services
    run_migrations
    check_health
    setup_monitoring "$1"
    show_deployment_info "$1"
}

# Parse command line arguments
case "${1:-deploy}" in
    deploy)
        deploy "$2"
        ;;
    --with-monitoring)
        deploy --with-monitoring
        ;;
    start)
        docker-compose up -d
        print_success "Services started"
        ;;
    stop)
        docker-compose down
        print_success "Services stopped"
        ;;
    restart)
        docker-compose restart
        print_success "Services restarted"
        ;;
    logs)
        docker-compose logs -f "${2:-}"
        ;;
    status)
        docker-compose ps
        ;;
    health)
        check_health
        ;;
    cleanup)
        cleanup
        ;;
    rebuild)
        docker-compose down
        docker-compose build --no-cache
        deploy "$2"
        ;;
    *)
        echo "Usage: $0 {deploy|start|stop|restart|logs|status|health|cleanup|rebuild} [--with-monitoring]"
        echo ""
        echo "Commands:"
        echo "  deploy [--with-monitoring]  - Deploy NIDS with optional monitoring"
        echo "  start                       - Start all services"
        echo "  stop                        - Stop all services"
        echo "  restart                     - Restart all services"
        echo "  logs [service]              - Show logs for all or specific service"
        echo "  status                      - Show service status"
        echo "  health                      - Check service health"
        echo "  cleanup                     - Stop services and clean up"
        echo "  rebuild [--with-monitoring] - Rebuild and deploy"
        exit 1
        ;;
esac
