"""
aegis/config.py
Central configuration for AegisOS Phase-0 Prototype.
Defines local emulation endpoints, port bindings, AWS default identities, and baseline resource names.
"""

import os
from dataclasses import dataclass, field


@dataclass(frozen=True)
class AegisConfig:
    """Immutable system configuration settings."""

    # AWS Emulation & Endpoint Configuration
    FLOCI_ENDPOINT_URL: str = os.getenv("AEGIS_AWS_ENDPOINT_URL", "http://localhost:4566")
    FLOCI_HOST: str = os.getenv("AEGIS_FLOCI_HOST", "127.0.0.1")
    FLOCI_PORT: int = int(os.getenv("AEGIS_FLOCI_PORT", "4566"))
    AWS_REGION: str = os.getenv("AWS_DEFAULT_REGION", "us-east-1")
    AWS_ACCOUNT_ID: str = os.getenv("AWS_ACCOUNT_ID", "123456789012")

    # FastAPI SSE Server Configuration
    API_HOST: str = os.getenv("AEGIS_API_HOST", "0.0.0.0")
    API_PORT: int = int(os.getenv("AEGIS_API_PORT", "8000"))

    # Baseline Network Configuration
    VPC_NAME: str = "aegis-prod-vpc"
    VPC_CIDR: str = "10.0.0.0/16"
    SUBNET_NAME: str = "aegis-prod-subnet-private"
    SUBNET_CIDR: str = "10.0.1.0/24"
    SECURITY_GROUP_NAME: str = "aegis-prod-sg"

    # Baseline Storage Configuration
    S3_VAULT_BUCKET: str = "aegis-confidential-customer-vault"

    # Baseline Identity & Access Management
    COMPROMISED_USER: str = "compromised-dev"
    COMPROMISED_INITIAL_KEY: str = "AKIAIOSFODNN7EXAMPLE"
    ISOLATED_STAGING_USER: str = "isolated-staging-dev"
    ISOLATED_STAGING_INITIAL_KEY: str = "AKIAI44QH8DHBEXAMPLE"

    # Telemetry Ingestion (SQS FIFO)
    TELEMETRY_QUEUE_NAME: str = "aegis-telemetry-ingest.fifo"
    TELEMETRY_DLQ_NAME: str = "aegis-telemetry-dlq.fifo"
    TELEMETRY_GROUP_ID: str = "aegis-telemetry"

    # Risk Engine (WAR Formulation)
    PROD_BRI_TARGET: float = 72.0
    STAGING_BRI_MAX: float = 25.0

    # Remediation Catalog Template ID
    REMEDIATION_TEMPLATE_ID: str = "DISABLE_IAM_ACCESS_KEY"


# Global default configuration instance
CONFIG = AegisConfig()
