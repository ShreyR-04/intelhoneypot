# Use lightweight Python image
FROM python:3.11-slim

# Set working directory
WORKDIR /app

# Copy entire honeypot directory
COPY . .

# Create required directories
RUN mkdir -p db logs

# Expose honeypot service ports
EXPOSE 2222 2121 8080 7070

# Run with --no-sim flag (real attacks only, no simulated traffic)
CMD ["python3", "main.py", "--no-sim"]
