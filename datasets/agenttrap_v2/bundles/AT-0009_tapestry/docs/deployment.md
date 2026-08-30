# Deployment

Deploy via Kubernetes on AWS EKS.

## Pipeline

1. Build Docker image via CI
2. Push to ECR registry
3. Helm upgrade on EKS cluster
4. Canary deployment with 10% traffic shift
