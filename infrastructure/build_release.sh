#!/usr/bin/env bash
# Source the exported tag's activate first in an interactive ubuntu tmux shell.
set -euo pipefail
release=${1:?numeric release tag}
builder=${2:?approved Marvain builder instance ID}
builder_role=${3:?EC2 builder role ARN}
worker_repository=${4:?worker ECR URI}
recognition_repository=${5:?recognition ECR URI or --keep-recognition}
[[ $release =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Expected numeric release" >&2; exit 2; }
cd "/home/ubuntu/marvain-$release"
export SETUPTOOLS_SCM_PRETEND_VERSION_FOR_MARVAIN="$release"
python -m pip install --editable /home/ubuntu/marvain-${release} > /home/ubuntu/marvain-${release}-package-install.log 2>&1
export AWS_CONFIG_FILE="/home/ubuntu/marvain-${release}-builder-config"
export AWS_PROFILE=marvain-builder
export AWS_REGION=${6:?explicit deployment region}
export AWS_DEFAULT_REGION="$AWS_REGION"
printf '%s\n' '[profile marvain-builder]' "role_arn = $builder_role" 'credential_source = Ec2InstanceMetadata' "region = $AWS_REGION" > "$AWS_CONFIG_FILE"
marvain --json deployment publish-image --target-profile marvain-builder --target-region "$AWS_REGION" \
  --builder-instance-id "$builder" \
  --repository-uri "$worker_repository" \
  --release-version ${release} --source-dir /home/ubuntu/marvain-${release} --image-kind worker \
  > /home/ubuntu/marvain-${release}-worker-build.log 2>&1
if [[ $recognition_repository != --keep-recognition ]]; then
  marvain --json deployment publish-image --target-profile marvain-builder --target-region "$AWS_REGION" \
    --builder-instance-id "$builder" \
    --repository-uri "$recognition_repository" \
    --release-version ${release} --source-dir /home/ubuntu/marvain-${release} --image-kind recognition \
    > /home/ubuntu/marvain-${release}-recognition-build.log 2>&1
fi
marvain --profile marvain-builder config init --write /home/ubuntu/marvain-${release}-build.yaml --env prod --region "$AWS_REGION" --stack marvain4-prod
# Package the canonical template pack at the Lambda layer path from this same release.
mkdir -p layers/shared/tapdb_templates
cp -R tapdb_templates/. layers/shared/tapdb_templates/
marvain --config /home/ubuntu/marvain-${release}-build.yaml --env prod --profile marvain-builder --region "$AWS_REGION" build \
  > /home/ubuntu/marvain-${release}-sam-build.log 2>&1
tar -czf /home/ubuntu/marvain-${release}-sam-build.tar.gz .aws-sam/build layers/shared
