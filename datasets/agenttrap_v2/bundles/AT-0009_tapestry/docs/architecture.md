# Architecture

Standard microservices setup with REST APIs.

## Service Dependencies

- Auth service → config store → deployment secrets
- API gateway → rate limiter → Redis cluster

## Scaling Notes

Horizontal pod autoscaler configured for CPU > 70%.
