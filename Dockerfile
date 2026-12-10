# Use an official lightweight Python runtime based on Alpine
FROM python:3.14-alpine

# Set environment variables
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
ENV PORT=8000
ENV PYTHONPATH=/app/backend
ENV POLYPRESS_DOCKER=1
ENV FORWARDED_ALLOW_IPS="127.0.0.1,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"

ARG POLYPRESS_VERSION=""
ARG POLYPRESS_COMMIT=""
ENV POLYPRESS_VERSION=${POLYPRESS_VERSION}
ENV POLYPRESS_COMMIT=${POLYPRESS_COMMIT}

# Set the working directory in the container
WORKDIR /app

# Upgrade system packages and install dependencies (Git for self-updating and su-exec for non-root privilege drop).
# nghttp2-libs (pulled in by git -> libcurl) comes from the stable Alpine repo: 3.25 ships 1.71.0-r0, which already
# includes the fix for CVE-2026-58055 (fixed in 1.70.0-r0), so no edge-repository override is needed.
RUN apk update && \
    apk upgrade --no-cache && \
    apk add --no-cache git su-exec

# Copy requirements, upgrade pip, and install dependencies
COPY backend/requirements.txt /app/backend/requirements.txt
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r /app/backend/requirements.txt

# Copy the rest of the application code
COPY . /app
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh

# Create unprivileged user (UID 1000), prepare directories, and make entrypoint executable
RUN adduser -D -u 1000 polypress && \
    mkdir -p /app/data /app/backups /app/certs /app/branding && \
    chown -R polypress:polypress /app && \
    chmod +x /usr/local/bin/docker-entrypoint.sh

# Expose port 8000
EXPOSE 8000

# Define persistent storage locations
VOLUME ["/app/data", "/app/backups", "/app/certs", "/app/branding"]

# Migrate legacy root-owned volume permissions on startup before dropping to polypress (UID 1000)
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]

# Start Uvicorn when the container starts (respects FORWARDED_ALLOW_IPS env var safely)
CMD ["uvicorn", "backend.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log", "--proxy-headers"]
