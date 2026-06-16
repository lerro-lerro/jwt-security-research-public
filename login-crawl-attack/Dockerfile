FROM mcr.microsoft.com/playwright/python:v1.40.0-focal

# Install additional system dependencies for VNC
RUN apt-get update && apt-get install -y --no-install-recommends \
    wget \
    curl \
    # VNC/X11 dependencies
    xvfb \
    x11vnc \
    fluxbox \
    x11-apps \
    hsetroot \
    x11-utils \
    # gmpy2 build dependencies (for RSA key recovery in algorithm confusion attack)
    libgmp-dev \
    libmpfr-dev \
    libmpc-dev \
    && rm -rf /var/lib/apt/lists/*

# Install cloudflared binary directly
RUN curl -L https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64 -o /usr/local/bin/cloudflared && \
    chmod +x /usr/local/bin/cloudflared

WORKDIR /app

# Copy requirements
COPY requirements.txt .

# Install Python dependencies
RUN pip install --no-cache-dir -r requirements.txt

# Clean old Playwright browsers and reinstall fresh
RUN rm -rf /root/.cache/ms-playwright && python -m playwright install chromium

# Copy project files first
COPY . .

# Copy startup scripts and ensure they have execute permissions
COPY container_start.sh /app/container_start.sh
RUN chmod +x /app/container_start.sh
RUN chmod +x /app/scripts/verify_and_install_deps.sh 2>/dev/null || true
RUN echo "Build timestamp: $(date)" > /app/build_timestamp.txt

# Create data directory
RUN mkdir -p /app/data

# Clean up any .pyc files and __pycache__ directories
RUN find /app -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
RUN find /app -type f -name "*.pyc" -delete 2>/dev/null || true
RUN find /app -type f -name "*.pyo" -delete 2>/dev/null || true

# Set PYTHONDONTWRITEBYTECODE to prevent .pyc generation during runtime
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

# Workaround for missing audio libraries - use dummy ALSA card
ENV ALSA_CARD=dummy
ENV PULSE_RUNTIME_PATH=/tmp/pulse

# Create additional startup scripts
RUN mkdir -p /app/scripts && \
    printf '#!/bin/bash\nexport DISPLAY=:99\nwhile true; do\n  x11vnc -display :99 -forever -nopw -listen 0.0.0.0\ndone\n' > /app/scripts/start_vnc.sh && \
    chmod +x /app/scripts/start_vnc.sh

# Expose VNC port
EXPOSE 5900
