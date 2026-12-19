terraform {
  required_version = ">= 1.6.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.65"
    }
  }
}

provider "aws" {
  region = "ap-southeast-1"

  default_tags {
    tags = {
      Project     = "fincrime-compliance-agents"
      Environment = "prod"
      ManagedBy   = "terraform"
      BuildType   = "reference-build"
    }
  }
}

module "fincrime" {
  source = "../../modules/fincrime_stack"

  environment          = "prod"
  vpc_cidr             = "10.80.0.0/16"
  private_subnet_cidrs = ["10.80.10.0/24", "10.80.20.0/24"]
  desired_count        = 2
  log_retention_days   = 365
}
