FROM python:3.11-slim

WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y \
    libpq-dev \
    && rm -rf /var/lib/apt/lists/*

# Copy requirements first for caching
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application files
COPY . .

# Create output directory
RUN mkdir -p output/subdomain output/directory output/wayback output/jsurl output/secrets output/linkfinder

# Collect static files
ENV DJANGO_SETTINGS_MODULE=wapf.settings
RUN python manage.py collectstatic --noinput || true

EXPOSE 8000

# Run with gunicorn
CMD ["gunicorn", "--bind", "0.0.0.0:8000", "--workers", "3", "wapf.wsgi:application"]
