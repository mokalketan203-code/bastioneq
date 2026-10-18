# SecureMesh AWS Production Infrastructure as Code
# Deploys: ECS Fargate, RDS PostgreSQL Multi-AZ, AWS KMS, Secrets Manager, S3 with Object Lock WORM, CloudWatch

terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.50"
    }
  }
}

provider "aws" {
  region = var.aws_region
}

# 1. KMS Customer Master Key (CMK) for Envelope Encryption
resource "aws_kms_key" "securemesh" {
  description             = "SecureMesh Master Envelope Key for Tenant Data & JWT Token Signing"
  deletion_window_in_days = 30
  enable_key_rotation     = true

  tags = {
    Environment = var.environment
    Platform    = "SecureMesh"
  }
}

resource "aws_kms_alias" "securemesh" {
  name          = "alias/securemesh-${var.environment}"
  target_key_id = aws_kms_key.securemesh.key_id
}

# 2. Immutable S3 Bucket for Tamper-Resistant Audit Log Archives (WORM)
resource "aws_s3_bucket" "audit_archive" {
  bucket        = "securemesh-audit-archive-${var.environment}-${var.aws_account_id}"
  force_destroy = false

  object_lock_configuration {
    object_lock_enabled = "Enabled"
  }

  tags = {
    Environment = var.environment
    Security    = "ImmutableAuditLedger"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "audit_encryption" {
  bucket = aws_s3_bucket.audit_archive.id

  rule {
    apply_server_side_encryption_by_default {
      kms_master_key_id = aws_kms_key.securemesh.arn
      sse_algorithm     = "aws:kms"
    }
  }
}

# 3. RDS PostgreSQL (Multi-AZ for Production High Availability)
resource "aws_db_subnet_group" "rds" {
  name       = "securemesh-rds-subnet-group-${var.environment}"
  subnet_ids = var.private_database_subnet_ids
}

resource "aws_security_group" "rds" {
  name        = "securemesh-rds-sg-${var.environment}"
  description = "Allows ingress strictly from ECS Control Plane tasks"
  vpc_id      = var.vpc_id

  ingress {
    description     = "PostgreSQL from ECS tasks"
    from_port       = 5432
    to_port         = 5432
    protocol        = "tcp"
    security_groups = [aws_security_group.ecs_tasks.id]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_db_instance" "postgres" {
  identifier            = "securemesh-db-${var.environment}"
  engine                = "postgres"
  engine_version        = "16.3"
  instance_class        = var.db_instance_class
  allocated_storage     = 50
  max_allocated_storage = 500
  storage_type          = "gp3"
  storage_encrypted     = true
  kms_key_id            = aws_kms_key.securemesh.arn

  db_name  = "securemesh"
  username = "securemesh_admin"
  password = var.db_master_password

  multi_az               = var.environment == "production"
  db_subnet_group_name   = aws_db_subnet_group.rds.name
  vpc_security_group_ids = [aws_security_group.rds.id]

  skip_final_snapshot       = var.environment != "production"
  final_snapshot_identifier = "securemesh-db-final-snapshot"
  deletion_protection       = var.environment == "production"

  backup_retention_period = 30
  backup_window           = "03:00-04:00"
}

# 4. ECS Fargate Cluster & Service for Modular Go Control Plane
resource "aws_ecs_cluster" "securemesh" {
  name = "securemesh-${var.environment}"

  setting {
    name  = "containerInsights"
    value = "enabled"
  }
}

resource "aws_security_group" "ecs_tasks" {
  name        = "securemesh-ecs-tasks-sg-${var.environment}"
  description = "Security group for SecureMesh Go Control Plane tasks"
  vpc_id      = var.vpc_id

  ingress {
    description = "HTTPS API from Application Load Balancer"
    from_port   = 8080
    to_port     = 8080
    protocol    = "tcp"
    security_groups = [var.alb_security_group_id]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_ecs_task_definition" "controlplane" {
  family                   = "securemesh-controlplane"
  network_mode             = "awsvpc"
  requires_compatibilities = ["FARGATE"]
  cpu                      = "1024"
  memory                   = "2048"
  execution_role_arn       = aws_iam_role.ecs_execution.arn
  task_role_arn            = aws_iam_role.ecs_task.arn

  container_definitions = jsonencode([
    {
      name      = "securemesh-controlplane"
      image     = "${var.ecr_repository_url}:${var.app_version}"
      essential = true
      portMappings = [
        {
          containerPort = 8080
          hostPort      = 8080
        }
      ]
      environment = [
        { name = "SECUREMESH_ENV", value = var.environment },
        { name = "SECUREMESH_SERVER_PORT", value = "8080" },
        { name = "SECUREMESH_DB_HOST", value = aws_db_instance.postgres.address },
        { name = "SECUREMESH_DB_PORT", value = "5432" },
        { name = "SECUREMESH_DB_NAME", value = "securemesh" },
        { name = "SECUREMESH_DB_SSLMODE", value = "require" },
        { name = "SECUREMESH_LOG_LEVEL", value = "info" }
      ]
      secrets = [
        {
          name      = "SECUREMESH_DB_PASSWORD"
          valueFrom = aws_secretsmanager_secret.db_password.arn
        },
        {
          name      = "SECUREMESH_JWT_SECRET"
          valueFrom = aws_secretsmanager_secret.jwt_secret.arn
        }
      ]
      logConfiguration = {
        logDriver = "awslogs"
        options = {
          "awslogs-group"         = "/ecs/securemesh-${var.environment}"
          "awslogs-region"        = var.aws_region
          "awslogs-stream-prefix" = "controlplane"
        }
      }
    }
  ])
}

# 5. Secrets Manager for Master Passwords & JWT Tokens
resource "aws_secretsmanager_secret" "db_password" {
  name                    = "securemesh/${var.environment}/db_password"
  kms_key_id              = aws_kms_key.securemesh.arn
  recovery_window_in_days = 7
}

resource "aws_secretsmanager_secret" "jwt_secret" {
  name                    = "securemesh/${var.environment}/jwt_secret"
  kms_key_id              = aws_kms_key.securemesh.arn
  recovery_window_in_days = 7
}

# 6. IAM Least-Privilege Roles
resource "aws_iam_role" "ecs_execution" {
  name = "securemesh-ecs-execution-${var.environment}"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action = "sts:AssumeRole"
        Effect = "Allow"
        Principal = {
          Service = "ecs-tasks.amazonaws.com"
        }
      }
    ]
  })
}

resource "aws_iam_role_policy_attachment" "ecs_execution" {
  role       = aws_iam_role.ecs_execution.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}

resource "aws_iam_role" "ecs_task" {
  name = "securemesh-ecs-task-${var.environment}"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action = "sts:AssumeRole"
        Effect = "Allow"
        Principal = {
          Service = "ecs-tasks.amazonaws.com"
        }
      }
    ]
  })
}
