# AWS RDS trust bundle

The [AWS RDS trust bundle](https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem) was provisioned on 2026-11-09. Hub and writer use `/opt/python/agent_hub/certs/rds-ca-bundle.pem` in the Lambda layer. Dot uses `/app/layers/shared/python/agent_hub/certs/rds-ca-bundle.pem`. PostgreSQL uses `sslmode=verify-full`. Update the bundle with a release.
