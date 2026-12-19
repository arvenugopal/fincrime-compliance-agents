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
      Environment = "dev"
      ManagedBy   = "terraform"
      BuildType   = "reference-build"
    }
  }
}

module "fincrime" {
  source = "../../modules/fincrime_stack"

  environment          = "dev"
  vpc_cidr             = "10.70.0.0/16"
  private_subnet_cidrs = ["10.70.10.0/24", "10.70.20.0/24"]
  desired_count        = 1
  log_retention_days   = 365
}
