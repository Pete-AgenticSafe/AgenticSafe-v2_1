#!/usr/bin/env bash
set -euo pipefail

PROJECT_ID="agenticsafe-demo"
REGION="us-central1"
SERVICE="agenticsafe-characterize"
IMAGE="${REGION}-docker.pkg.dev/${PROJECT_ID}/agenticsafe-demo/${SERVICE}:latest"
CLOUDSQL_INSTANCE="agenticsafe-demo:us-central1:agenticsafe-pg"

echo "Building image..."
gcloud builds submit --tag "$IMAGE" --project="$PROJECT_ID" --region="$REGION"

echo "Deploying..."
gcloud run deploy "$SERVICE" \
  --image="$IMAGE" \
  --region="$REGION" \
  --project="$PROJECT_ID" \
  --platform=managed \
  --add-cloudsql-instances="$CLOUDSQL_INSTANCE" \
  --update-secrets="DATABASE_URL=DATABASE_URL:latest,ANTHROPIC_API_KEY=ANTHROPIC_API_KEY:latest" \
  --min-instances=0 \
  --max-instances=10 \
  --cpu=1 \
  --memory=512Mi \
  --timeout=60 \
  --concurrency=40 \
  --allow-unauthenticated

URL=$(gcloud run services describe "$SERVICE" --region="$REGION" --project="$PROJECT_ID" --format='value(status.url)')
echo "Deployed: $URL"
