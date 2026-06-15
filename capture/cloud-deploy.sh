#!/bin/bash
# AgenticSafe Capture API — Cloud Run Deployment
# Usage:
#   ./cloud-deploy.sh           → Full build + deploy + domain
#   ./cloud-deploy.sh update    → Rebuild + redeploy (most common)
#   ./cloud-deploy.sh image-only
#   ./cloud-deploy.sh deploy-only

set -e

GCP_PROJECT="agenticsafe-demo"
GCP_REGION="us-central1"
SERVICE_NAME="agenticsafe-capture"
REGISTRY="us-central1-docker.pkg.dev/${GCP_PROJECT}/agenticsafe-demo"
IMAGE="${REGISTRY}/${SERVICE_NAME}:latest"
DOMAIN="capture.agenticsafe.ai"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

echo "═══════════════════════════════════════════════"
echo "  AgenticSafe Capture API — Cloud Deployment"
echo "  Project: ${GCP_PROJECT}"
echo "  Service: ${SERVICE_NAME}"
echo "  Domain:  ${DOMAIN}"
echo "═══════════════════════════════════════════════"

build_image() {
    echo ""
    echo "Building container image via Cloud Build..."
    cd "$SCRIPT_DIR"
    gcloud builds submit \
        --tag "$IMAGE" \
        --project "$GCP_PROJECT" \
        .
    echo "Image built and pushed"
}

deploy_service() {
    echo ""
    echo "Deploying to Cloud Run..."
    gcloud run deploy "$SERVICE_NAME" \
        --image "$IMAGE" \
        --region "$GCP_REGION" \
        --project "$GCP_PROJECT" \
        --allow-unauthenticated \
        --port 8080 \
        --memory 512Mi \
        --cpu 1 \
        --min-instances 1 \
        --max-instances 10 \
        --add-cloudsql-instances "agenticsafe-demo:us-central1:agenticsafe-pg" \
        --update-secrets "DATABASE_URL=DATABASE_URL_RAW:latest" \
        --update-env-vars "GCP_PROJECT=${GCP_PROJECT},BQ_DATASET=behavioral_identity_vault,BQ_TABLE=agent_events"

    echo "Deployed"
    gcloud run services describe "$SERVICE_NAME" \
        --region "$GCP_REGION" \
        --project "$GCP_PROJECT" \
        --format='value(status.url)'
}

map_domain() {
    echo ""
    echo "Mapping domain ${DOMAIN}..."
    gcloud beta run domain-mappings create \
        --service "$DOMAIN" \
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
