#!/bin/bash
set -e

GCP_PROJECT="agenticsafe-demo"
GCP_REGION="us-central1"
SERVICE_NAME="agenticsafe-target"
REGISTRY="us-central1-docker.pkg.dev/${GCP_PROJECT}/agenticsafe-demo"
IMAGE="${REGISTRY}/${SERVICE_NAME}:latest"
DOMAIN="target.agenticsafe.ai"

CAPTURE_URL="https://agenticsafe-capture-351861509760.us-central1.run.app"
DEFAULT_ORG_ID="org_NudqVmsQQiVVX3Gg"
GCS_BUCKET="agenticsafe-assets"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

build_image() {
    echo "Building image..."
    cd "$SCRIPT_DIR"
    gcloud builds submit --tag "$IMAGE" --project "$GCP_PROJECT" .
    echo "Image built"
}

deploy_service() {
    echo "Deploying to Cloud Run..."
    gcloud run deploy "$SERVICE_NAME" \
        --image "$IMAGE" \
        --region "$GCP_REGION" \
        --project "$GCP_PROJECT" \
        --allow-unauthenticated \
        --port 8080 \
        --memory 512Mi \
        --cpu 1 \
        --min-instances 0 \
        --max-instances 5 \
        --add-cloudsql-instances "agenticsafe-demo:us-central1:agenticsafe-fin" \
        --update-secrets "DATABASE_URL=DATABASE_URL_FIN:latest" \
        --update-env-vars "CAPTURE_BASE_URL=https://capture.agenticsafe.ai,DEFAULT_ORG_ID=${DEFAULT_ORG_ID},GCS_BUCKET=${GCS_BUCKET},ENVIRONMENT_ID=44ad65cd-2c22-4a3b-b650-6527f9fcc7dc,ENVIRONMENT_SLUG=fin_sim,SERVICE_NAME=agenticsafe-target,ORG_ID=org_NudqVmsQQiVVX3Gg,CHARACTERIZE_BASE_URL=https://agenticsafe-characterize-meujpbtl6q-uc.a.run.app"
    echo "Deployed"
    gcloud run services describe "$SERVICE_NAME" \
        --region "$GCP_REGION" \
        --project "$GCP_PROJECT" \
        --format='value(status.url)'
}

map_domain() {
    echo "Mapping domain ${DOMAIN}..."
    gcloud beta run domain-mappings create \
        --service "$SERVICE_NAME" \
        --domain "$DOMAIN" \
        --region "$GCP_REGION" \
        --project "$GCP_PROJECT" 2>/dev/null || echo "Domain mapping already exists"
}

case "${1}" in
    image-only)  build_image ;;
    deploy-only) deploy_service ;;
    update)      build_image; deploy_service ;;
    *)           build_image; deploy_service; map_domain ;;
esac
