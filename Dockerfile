# Use Python 3.11 Alpine image
FROM python:3.11-alpine

# Set working directory
WORKDIR /app

# Install system dependencies required for Python packages and uv
RUN apk add --no-cache \
    curl \
    gcc \
    musl-dev \
    linux-headers \
    g++ \
    libffi-dev

# Install uv
RUN pip install uv

# Copy dependency files
COPY pyproject.toml ./

# Install Python dependencies
RUN uv sync

# Copy application code
COPY main.py filters.py ./

# Expose port
EXPOSE 8000

# Set default environment variables
ENV HOST=0.0.0.0
ENV PORT=8000

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=40s --retries=3 \
    CMD curl -f http://localhost:${PORT}/docs || exit 1

# Run the application
CMD ["uv", "run", "main.py"]