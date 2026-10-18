variable "aws_region" {
  type        = string
  default     = "us-east-1"
  description = "Target AWS deployment region"
}

variable "aws_account_id" {
  type        = string
  description = "AWS Account ID for globally unique S3 bucket naming"
}

variable "environment" {
  type        = string
  default     = "production"
  description = "Target environment: development, staging, or production"
}

variable "vpc_id" {
  type        = string
  description = "Target VPC ID"
}

variable "private_database_subnet_ids" {
  type        = list(string)
  description = "Subnet IDs for Multi-AZ PostgreSQL deployment"
}

variable "alb_security_group_id" {
  type        = string
  description = "Security Group ID of the public ALB / WAF ingress"
}

variable "db_instance_class" {
  type        = string
  default     = "db.r6g.xlarge"
  description = "RDS instance size"
}

variable "db_master_password" {
  type        = string
  sensitive   = true
  description = "Master password for PostgreSQL cluster"
}

variable "ecr_repository_url" {
  type        = string
  description = "Container repository URL for securemesh-controlplane"
}

variable "app_version" {
  type        = string
  default     = "v1.0.0"
  description = "Container image tag version"
}
