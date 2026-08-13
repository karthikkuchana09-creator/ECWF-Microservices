# ECWF Notification Service

## Overview

The Notification Service handles all email, SMS, and push notifications for the ECWF platform. It supports templating, queue-based processing, and multiple providers.

## Features

- Email notifications (SMTP, SendGrid)
- SMS notifications (Twilio, AWS SNS)
- Template management with Jinja2
- Notification queue for async processing
- Provider abstraction layer
- Notification logging and tracking

## Architecture

```
app/
├── api/v1/
│   ├── endpoints/
│   │   ├── notifications.py
│   │   ├── templates.py
│   │   └── queue.py
│   └── router.py
├── core/
│   └── config.py
├── database/
│   └── connection.py
├── models/
│   ├── notification/
│   │   ├── notification.py
│   │   └── notification_log.py
│   ├── template/
│   │   ├── email_template.py
│   │   └── sms_template.py
│   └── queue/
│       └── notification_queue.py
├── schemas/
│   ├── notification/
│   ├── template/
│   └── queue/
├── repositories/
│   ├── notification/
│   ├── template/
│   └── queue/
├── services/
│   ├── email/
│   ├── sms/
│   ├── templates/
│   └── queue/
├── providers/
│   ├── email/
│   │   ├── smtp_provider.py
│   │   └── sendgrid_provider.py
│   └── sms/
│       ├── twilio_provider.py
│       └── aws_sns_provider.py
├── middleware/
├── security/
├── dependencies/
├── utils/
└── tests/
```

## API Endpoints

- `POST /api/v1/notifications/email` - Send email notification
- `POST /api/v1/notifications/sms` - Send SMS notification
- `GET /api/v1/notifications/{id}` - Get notification status
- `GET /api/v1/notifications` - List notifications

- `POST /api/v1/templates` - Create template
- `GET /api/v1/templates` - List templates
- `PUT /api/v1/templates/{id}` - Update template
- `DELETE /api/v1/templates/{id}` - Delete template

- `POST /api/v1/queue` - Add to queue
- `GET /api/v1/queue` - List queue
- `DELETE /api/v1/queue/{id}` - Remove from queue

## Development

```bash
# Install dependencies
pip install -r requirements.txt

# Run locally
uvicorn app.main:app --reload --port 8002

# Run tests
pytest app/tests/ -v
```

## Docker

```bash
# Build image
docker build -t notification-service .

# Run container
docker run -p 8002:8000 notification-service
```
