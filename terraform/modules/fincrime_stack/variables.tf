variable "project_name" {
  description = "Resource prefix."
  type        = string
  default     = "fincrime-agents"
}

variable "environment" {
  description = "Deployment environment (dev or prod)."
  type        = string
}

variable "aws_region" {
  description = "AWS region (Singapore)."
  type        = string
  default     = "ap-southeast-1"
}

variable "vpc_cidr" {
  description = "CIDR block for the isolated banking reference VPC."
  type        = string
}

variable "private_subnet_cidrs" {
  description = "Private subnet CIDRs across ap-southeast-1a and ap-southeast-1b."
  type        = list(string)
}

variable "availability_zones" {
  description = "Pinned availability zones."
  type        = list(string)
  default     = ["ap-southeast-1a", "ap-southeast-1b"]
}

variable "container_image_tag" {
  description = "Immutable container image tag."
  type        = string
  default     = "v0.1.0"
}

variable "desired_count" {
  description = "Number of ECS Fargate API tasks."
  type        = number
  default     = 1
}

variable "log_retention_days" {
  description = "CloudWatch log retention in days."
  type        = number
  default     = 365
}
