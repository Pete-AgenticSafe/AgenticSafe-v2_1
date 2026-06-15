#!/usr/bin/env bash
# Deploy agenticsafe-recon to Cloud Run.
# Usage: ./cloud-deploy.sh [update|deploy-only]

set -euo pipefail

PROJECT_ID="agenticsafe-demo"
REGION="us-central1"
SERVICE="agenticsafe-recon"
REPO="${REGION}-docker.pkg.dev/${PROJECT_ID}/agenticsafe-demo"
IMAGE="${REPO}/${SERVICE}:latest"

CLOUDSQL_INSTANCE="agenticsafe-demo:us-central1:agenticsafe-pg"
SECRET_DB="DATABASE_URL"

MODE="${1:-update}"

if [[ "$MODE" != "deploy-only" ]]; then
  echo "Building image..."
  gcloud builds submit --tag "$IMAGE" --project="$PROJECT_ID" --region="$REGION"
  echo "Image built and pushed"
fi

echo "Deploying to Cloud Run..."
gcloud run deploy "$SERVICE" \
  --image="$IMAGE" \
  --region="$REGION" \
  --project="$PROJECT_ID" \
  --platform=managed \
  --add-cloudsql-instances="$CLOUDSQL_INSTANCE" \
  --set-secrets="DATABASE_URL=${SECRET_DB}:latest" \
  --min-instances=0 \
  --max-instances=5 \
  --cpu=1 \
  --memory=512Mi \
  --timeout=900 \
  --concurrency=40 \
  --allow-unauthenticated

echo "Deployed"
gcloud run services describe "$SERVICE" \
  --region="$REGION" \
  --project="$PROJECT_ID" \
  --format="value(status.url)"
