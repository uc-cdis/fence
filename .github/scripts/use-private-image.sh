#!/usr/bin/env bash
# SETUP_SCRIPT_2 for the shared uc-cdis integration test workflow.
#
# Points the CI environment's fence image at ECR, where the BuildImageAndPush job in ci.yaml
# pushes fence-private's branch images, then waits for the branch image to be pushed there.
# The CI cluster runs in the same AWS account as the registry, so it pulls the image without
# a pull secret.
#
# Runs from the workflow's workspace, after the namespace is created and before the environment
# is deployed, with the job's env (BRANCH, COMMIT_TIME, GITHUB_ENV, AWS credentials) already set.
set -euo pipefail

registry="707767160287.dkr.ecr.us-east-1.amazonaws.com"
ecr_repo="gen3/fence"
# Same tag the shared workflow deploys for the branch
tag="$(echo "$BRANCH" | tr '/()' '___')"

yq eval ".fence.image.repository = \"${registry}/${ecr_repo}\"" -i gen3-gitops-ci/ci/default/values/fence.yaml

# The shared workflow's own wait looks for the branch image in Quay, and fence-private never
# pushes to Quay. The ECR wait below replaces it.
echo "SKIP_QUAY_BUILD=true" >> "$GITHUB_ENV"

commit_epoch=$(date -d "$COMMIT_TIME" +%s)
for attempt in $(seq 1 30); do
  # A tag that doesn't exist yet means keep waiting. Any other error, such as the role lacking
  # ecr:DescribeImages, fails.
  if ! pushed=$(aws ecr describe-images --region us-east-1 --repository-name "$ecr_repo" \
      --image-ids imageTag="$tag" --query 'imageDetails[0].imagePushedAt' --output text 2>&1); then
    if [[ "$pushed" != *ImageNotFoundException* ]]; then
      echo "::error::Could not look up ${ecr_repo}:${tag} in ECR: ${pushed}"
      exit 1
    fi
    pushed=""
  fi
  if [[ -n "$pushed" && "$pushed" != "None" ]] && (( $(date -d "$pushed" +%s) > commit_epoch )); then
    echo "Found ${ecr_repo}:${tag}, pushed at ${pushed}"
    exit 0
  fi
  echo "Waiting for ${ecr_repo}:${tag} to be pushed after ${COMMIT_TIME} (${attempt}/30)"
  sleep 60
done
echo "::error::${ecr_repo}:${tag} was not pushed after 30 minutes"
exit 1
