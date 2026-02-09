# Zero-Day Threat Prediction System - Production Deployment Guide

## Prerequisites

- Docker and Docker Compose
- Python 3.8+ (for local development)
- At least 4GB RAM and 2 CPU cores
- Network access to threat intelligence feeds

## Quick Deployment

### Option 1: Local Deployment
```bash
# Clone the repository
git clone <repository-url>
cd zero-day-threat-prediction

# Install dependencies
pip install -r requirements.txt

# Run the application
python run_web_app.py
```

### Option 2: Containerized Deployment (Recommended)
```bash
# Build and run with Docker Compose
docker-compose up --build -d

# Check status
docker-compose ps
```

## Production Configuration

### Environment Variables
Create a `.env` file with the following variables:

```bash
# Security
FLASK_SECRET_KEY=your-very-long-secret-key-here
FLASK_ENV=production

# External API Keys (optional but recommended for enhanced functionality)
NVD_API_KEY=your_nvd_api_key
VT_API_KEY=your_virustotal_api_key
ALIENVAULT_API_KEY=your_alienvault_api_key

# Database (if using persistent storage)
DATABASE_URL=postgresql://user:password@localhost/threat_db

# Logging
LOG_LEVEL=INFO
LOG_FILE=/var/log/threat_prediction/app.log
```

### SSL Configuration
For production deployments, configure SSL in the nginx.conf file:

```nginx
server {
    listen 443 ssl;
    server_name your-domain.com;

    ssl_certificate /etc/nginx/ssl/cert.pem;
    ssl_certificate_key /etc/nginx/ssl/private.key;

    location / {
        proxy_pass http://threat-prediction-system:5000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

## Scaling Guidelines

### Horizontal Scaling
- Add more workers in Gunicorn configuration
- Use a load balancer for multiple instances
- Implement distributed caching (Redis)

### Vertical Scaling
- Increase container resources
- Optimize database connections
- Tune application pool sizes

## Security Hardening

### Network Security
- Restrict network access to trusted IPs
- Use VPN for administrative access
- Implement DDoS protection

### Application Security
- Regular security audits
- Dependency vulnerability scans
- Input validation and sanitization

### Data Protection
- Encrypt data at rest
- Secure data transmission
- Regular backups with encryption

## Monitoring and Logging

### System Metrics
- CPU and memory usage
- Disk space monitoring
- Network I/O metrics

### Application Logs
- Access logs
- Error logs
- Security events
- Performance metrics

### Alerting
- High CPU/memory usage
- Failed login attempts
- System errors
- Data processing delays

## Backup and Recovery

### Data Backup
```bash
# Backup configuration
tar -czf config-backup-$(date +%Y%m%d).tar.gz config/

# Backup reports
tar -czf reports-backup-$(date +%Y%m%d).tar.gz reports/
```

### Disaster Recovery
1. Restore from latest backup
2. Reconfigure environment variables
3. Verify system integrity
4. Resume operations

## Performance Tuning

### Database Optimization
- Index frequently queried fields
- Optimize query performance
- Archive old data

### Cache Configuration
- Implement Redis for session storage
- Cache frequently accessed data
- Configure cache expiration policies

### Resource Allocation
- Adjust worker processes based on CPU cores
- Configure memory limits
- Optimize I/O operations

## Maintenance Schedule

### Daily Tasks
- Log rotation
- System health checks
- Performance monitoring

### Weekly Tasks
- Security updates
- Backup verification
- Report generation

### Monthly Tasks
- Performance review
- Capacity planning
- Security audit

## Troubleshooting

### Common Issues
- Connection timeouts to threat feeds
- Memory leaks in long-running processes
- Database connection issues

### Diagnostic Commands
```bash
# Check container status
docker-compose ps

# View application logs
docker-compose logs threat-prediction-system

# Check system resources
docker stats

# Run health check
curl -I http://localhost:5000/health
```

## Upgrade Procedures

### Minor Updates
1. Pull latest code
2. Build new containers
3. Deploy with rolling update

### Major Updates
1. Backup current system
2. Test in staging environment
3. Schedule maintenance window
4. Perform update
5. Verify functionality
6. Monitor for issues

## Support Contacts

- Technical Support: support@company.com
- Security Issues: security@company.com
- Sales Inquiries: sales@company.com