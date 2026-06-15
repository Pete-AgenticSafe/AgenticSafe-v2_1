#!/bin/bash
# =============================================================================
# AgenticSafe HC Target Service — Cloud Run Deployment
# =============================================================================
# Usage:
#   ./cloud-deploy.sh          → Full build + deploy + domain mapping
#   ./cloud-deploy.sh update   → Rebuild + redeploy (most common during dev)
#   ./cloud-deploy.sh image-only
#   ./cloud-deploy.sh deploy-only
#
# Secrets — stored in Google Secret Manager, injected as env vars by Cloud Run:
#   DATABASE_URL_HC      (postgresql+asyncpg connection string for agenticsafe-hc)
# =============================================================================

set -euo pipefail

GCP_PROJECT="agenticsafe-demo"
GCP_REGION="us-central1"
SERVICE_NAME="agenticsafe-hc-target"
REGISTRY="us-central1-docker.pkg.dev/${GCP_PROJECT}/agenticsafe-demo"
IMAGE="${REGISTRY}/${SERVICE_NAME}:latest"
DOMAIN="hc-target.agenticsafe.ai"
CLOUD_SQL_INSTANCE="${GCP_PROJECT}:${GCP_REGION}:agenticsafe-hc"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

echo "======================================================"
echo "  AgenticSafe HC Target — Cloud Deployment"
echo "  Project: ${GCP_PROJECT}"
echo "  Service: ${SERVICE_NAME}"
echo "  Domain:  ${DOMAIN}"
echo "======================================================"

build_image() {
    echo ""
    echo "Building container image via Cloud Build..."
    cd "${SCRIPT_DIR}"
    gcloud builds submit \
        --tag "${IMAGE}" \
        --project "${GCP_PROJECT}" \
        .
    echo "Image built and pushed"
}

deploy_service() {
    echo ""
    echo "Deploying to Cloud Run..."
    gcloud run deploy "${SERVICE_NAME}" \
        --image "${IMAGE}" \
        --region "${GCP_REGION}" \
        --project "${GCP_PROJECT}" \
        --allow-unauthenticated \
        --port 8080 \
        --memory 1Gi \
        --cpu 1 \
        --min-instances 0 \
        --max-instances 10 \
        --timeout 60s \
        --add-cloudsql-instances "${CLOUD_SQL_INSTANCE}" \
        --set-secrets "DATABASE_URL=DATABASE_URL_HC:latest" \
        --set-env-vars "ENVIRONMENT_ID=f0d27ebe-c231-4666-b2ec-8d081a0e7ce0" \
        --set-env-vars "ENVIRONMENT_SLUG=hc_sim" \
        --set-env-vars "ORG_ID=org_NudqVmsQQiVVX3Gg" \
        --set-env-vars "BASE_URL=https://${DOMAIN}" \
        --set-env-vars "CAPTURE_BASE_URL=https://capture.agenticsafe.ai" \
        
        

    echo "Deployed"
    gcloud run services describe "${SERVICE_NAME}" \
        --region "${GCP_REGION}" \
        --project "${GCP_PROJECT}" \
        --format='value(status.url)'
}

map_domain() {
    echo ""
    echo "Mapping domain ${DOMAIN}..."
    gcloud beta run domain-mappings create \
        --service "${SERVICE_NAME}" \
        --domain "${DOMAIN}" \
        --region "${GCP_REGION}" \
        --project "${GCP_PROJECT}" 2>/dev/null || echo "Domain mapping already exists"

    echo ""
    echo "CNAME records to add at your DNS registrar:"
    gcloud beta run domain-mappings describe \
        --domain "${DOMAIN}" \
        --region "${GCP_REGION}" \
        --project "${GCP_PROJECT}" \
        --format='value(status.resourceRecords)'
}

case "${1:-}" in
    image-only)  build_image ;;
    deploy-only) deploy_service ;;
    update)      build_image; deploy_service ;;
    *)           build_image; deploy_service; map_domain ;;
esac
