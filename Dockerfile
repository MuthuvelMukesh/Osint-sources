FROM python:3.11-slim

WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y \
    gcc \
    && rm -rf /var/lib/apt/lists/*

# Copy requirements
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application
COPY . .

# Create config if not exists
RUN if [ ! -f config.json ]; then cp config.template.json config.json; fi

# Expose port
EXPOSE 8000

# Run the application
CMD ["python", "app.py"]
