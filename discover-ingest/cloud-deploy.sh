#!/bin/bash
# AgenticSafe Discover Ingest Worker — Cloud Run Deployment (locator-driven)
# Usage: ./cloud-deploy.sh [update|image-only|deploy-only]
set -e

GCP_PROJECT="agenticsafe-demo"
GCP_REGION="us-central1"
SERVICE_NAME="agenticsafe-discover-ingest"
REGISTRY="us-central1-docker.pkg.dev/${GCP_PROJECT}/agenticsafe-demo"
IMAGE="${REGISTRY}/${SERVICE_NAME}:latest"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

echo "Discover Ingest Worker deploy — ${SERVICE_NAME}"

build_image() {
    cd "$SCRIPT_DIR"
    gcloud builds submit --tag "$IMAGE" --project "$GCP_PROJECT" .
}

deploy_service() {
    gcloud run deploy "$SERVICE_NAME" \
        --image "$IMAGE" \
        --region "$GCP_REGION" \
        --project "$GCP_PROJECT" \
        --no-allow-unauthenticated \
        --port 8080 \
        --memory 1Gi \
        --cpu 1 \
        --min-instances 0 \
        --max-instances 5 \
        --add-cloudsql-instances "agenticsafe-demo:us-central1:agenticsafe-pg" \
        --update-secrets "DATABASE_URL_RAW=DATABASE_URL_RAW:latest" \
        --update-env-vars "GCP_PROJECT=${GCP_PROJECT}"
    gcloud run services describe "$SERVICE_NAME" --region "$GCP_REGION" \
        --project "$GCP_PROJECT" --format='value(status.url)'
}

case "${1}" in
    image-only)  build_image ;;
    deploy-only) deploy_service ;;
    *)           build_image; deploy_service ;;
esac
