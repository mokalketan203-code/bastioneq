output "kms_key_arn" {
  value       = aws_kms_key.securemesh.arn
  description = "ARN of the SecureMesh KMS Customer Master Key"
}

output "audit_s3_bucket" {
  value       = aws_s3_bucket.audit_archive.id
  description = "Name of the immutable S3 audit ledger bucket"
}

output "database_endpoint" {
  value       = aws_db_instance.postgres.endpoint
  description = "Connection endpoint for RDS PostgreSQL"
}

output "ecs_cluster_name" {
  value       = aws_ecs_cluster.securemesh.name
  description = "Name of the ECS Fargate cluster"
}
