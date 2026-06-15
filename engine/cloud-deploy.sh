#!/bin/bash
# AgenticSafe Engine — Cloud Run Deployment
set -e

GCP_PROJECT="agenticsafe-demo"
GCP_REGION="us-central1"
SERVICE_NAME="agenticsafe-engine"
REGISTRY="us-central1-docker.pkg.dev/${GCP_PROJECT}/agenticsafe-demo"
IMAGE="${REGISTRY}/${SERVICE_NAME}:latest"
DOMAIN="engine.agenticsafe.ai"

AUTH0_DOMAIN="dev-f5urnmwt2sw17cy5.us.auth0.com"
AUTH0_AUDIENCE="https://portal.agenticsafe.ai/api"

build_image() {
  echo "Building engine image..."
  gcloud builds submit \
    --config cloudbuild.yaml \
    --substitutions "_IMAGE=${IMAGE}" \
    --project "$GCP_PROJECT" \
    .
}

deploy_service() {
  echo "Deploying engine to Cloud Run..."
  gcloud run deploy "$SERVICE_NAME" \
    --image "$IMAGE" \
    --region "$GCP_REGION" \
    --project "$GCP_PROJECT" \
    --no-allow-unauthenticated \
    --port 8080 \
    --memory 2Gi \
    --cpu 2 \
    --timeout 3600 \
    --min-instances 1 \
    --max-instances 5 \
    --add-cloudsql-instances agenticsafe-demo:us-central1:agenticsafe-pg \
    --update-secrets "DATABASE_URL=DATABASE_URL_RAW:latest,OPENAI_API_KEY=OPENAI_API_KEY:latest,ANTHROPIC_API_KEY=ANTHROPIC_API_KEY:latest" \
    --update-env-vars "AUTH0_DOMAIN=${AUTH0_DOMAIN},AUTH0_AUDIENCE=${AUTH0_AUDIENCE},GCS_BUCKET=agenticsafe-assets,OPENAI_MODEL=gpt-5.1,TARGET_URL=https://agenticsafe-target-351861509760.us-central1.run.app,BQ_PROJECT=agenticsafe-demo,BQ_DATASET=behavioral_identity_vault"

  echo "Pinning traffic to latest revision..."
  gcloud run services update-traffic "$SERVICE_NAME" \
    --region "$GCP_REGION" \
    --project "$GCP_PROJECT" \
    --to-latest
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
  domain-only) map_domain ;;
  update)      build_image; deploy_service ;;
  *)           build_image; deploy_service; map_domain ;;
esac
