#!/bin/bash

echo "🐳 WebSight Docker Setup"
echo "======================="
echo ""

# Check if Docker is installed
if ! command -v docker &> /dev/null; then
    echo "❌ Docker is not installed!"
    echo "   Install from: https://docs.docker.com/get-docker/"
    exit 1
fi

# Build the image
echo "📦 Building Docker image..."
docker build -t websight .

# Check if docker-compose is available
if command -v docker-compose &> /dev/null; then
    echo ""
    echo "🚀 Starting with docker-compose..."
    docker-compose up -d
    echo ""
    echo "✅ App running at: http://localhost:8000"
    echo "   Admin panel: http://localhost:8000/admin/"
    echo ""
    echo "📝 Default credentials:"
    echo "   Username: admin"
    echo "   Password: admin123"
else
    echo ""
    echo "🚀 Starting container..."
    docker run -d \
        --name websight \
        -p 8000:8000 \
        -v "$(pwd)/db.sqlite3:/app/db.sqlite3" \
        -v "$(pwd)/output:/app/output" \
        websight
    echo ""
    echo "✅ App running at: http://localhost:8000"
fi

echo ""
echo "🛠️  Useful commands:"
echo "   docker logs websight     - View logs"
echo "   docker exec -it websight python manage.py createsuperuser  - Create admin"
echo "   docker-compose down      - Stop (or docker stop websight)"
