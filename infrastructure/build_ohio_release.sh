#!/usr/bin/env bash
# Source the exported tag's activate first in an interactive ubuntu tmux shell.
set -euo pipefail
release=${1:?numeric release tag}
builder=${2:?approved Ohio builder instance ID}
builder_role=${3:?EC2 builder role ARN}
worker_repository=${4:?worker ECR URI}
recognition_repository=${5:?recognition ECR URI}
[[ $release =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Expected numeric release" >&2; exit 2; }
cd "/home/ubuntu/marvain-$release"
export SETUPTOOLS_SCM_PRETEND_VERSION_FOR_MARVAIN="$release"
python -m pip install --editable /home/ubuntu/marvain-${release} > /home/ubuntu/marvain-${release}-package-install.log 2>&1
export AWS_CONFIG_FILE="/home/ubuntu/marvain-${release}-builder-config"
export AWS_PROFILE=marvain-builder
export AWS_REGION=us-east-2
export AWS_DEFAULT_REGION=us-east-2
printf '%s\n' '[profile marvain-builder]' "role_arn = $builder_role" 'credential_source = Ec2InstanceMetadata' 'region = us-east-2' > "$AWS_CONFIG_FILE"
marvain --json deployment publish-image --target-profile marvain-builder --target-region us-east-2 \
  --builder-instance-id "$builder" \
  --repository-uri "$worker_repository" \
  --release-version ${release} --source-dir /home/ubuntu/marvain-${release} --image-kind worker \
  > /home/ubuntu/marvain-${release}-worker-build.log 2>&1
marvain --json deployment publish-image --target-profile marvain-builder --target-region us-east-2 \
  --builder-instance-id "$builder" \
  --repository-uri "$recognition_repository" \
  --release-version ${release} --source-dir /home/ubuntu/marvain-${release} --image-kind recognition \
  > /home/ubuntu/marvain-${release}-recognition-build.log 2>&1
marvain --profile marvain-builder config init --write /home/ubuntu/marvain-${release}-build.yaml --env prod --region us-east-2 --stack marvain4-prod
marvain --config /home/ubuntu/marvain-${release}-build.yaml --env prod --profile marvain-builder --region us-east-2 build \
  > /home/ubuntu/marvain-${release}-sam-build.log 2>&1
tar -czf /home/ubuntu/marvain-${release}-sam-build.tar.gz .aws-sam/build layers/shared
