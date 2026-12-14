#!/usr/bin/env bash
set -euo pipefail
# Run as ubuntu in an interactive named tmux session after Marvain activation.
# Provision the TapDB release-matched PostgreSQL tools on the operator host before activation.
exec marvain deployment initialize-canonical "$@"
