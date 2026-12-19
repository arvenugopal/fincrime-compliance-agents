resource "aws_ecr_repository" "api" {
  name                 = "${var.project_name}/${var.environment}/api"
  image_tag_mutability = "IMMUTABLE"

  image_scanning_configuration {
    scan_on_push = true
  }

  encryption_configuration {
    encryption_type = "KMS"
    kms_key         = aws_kms_key.main.arn
  }
}

resource "aws_ecr_lifecycle_policy" "api" {
  repository = aws_ecr_repository.api.name
  policy = jsonencode({
    rules = [{
      rulePriority = 1
      description  = "Expire untagged images after 14 days"
      selection    = { tagStatus = "untagged", countType = "sinceImagePushed", countUnit = "days", countNumber = 14 }
      action       = { type = "expire" }
    }]
  })
}

resource "aws_ecs_cluster" "main" {
  name = "${var.project_name}-${var.environment}"
  setting {
    name  = "containerInsights"
    value = "enabled"
  }
}

resource "aws_ecs_task_definition" "api" {
  family                   = "${var.project_name}-${var.environment}-api"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = "512"
  memory                   = "1024"
  execution_role_arn       = aws_iam_role.ecs_execution.arn
  task_role_arn            = aws_iam_role.ecs_task.arn

  container_definitions = jsonencode([
    {
      name                   = "fincrime-api"
      image                  = "${aws_ecr_repository.api.repository_url}:${var.container_image_tag}"
      essential              = true
      readonlyRootFilesystem = true
      user                   = "1000:1000"
      portMappings           = [{ containerPort = 8000, protocol = "tcp" }]
      environment = [
        { name = "FINCRIME_MODE", value = "bedrock" },
        { name = "AWS_REGION", value = var.aws_region },
        { name = "FINCRIME_STATE_DIR", value = "/tmp/.fincrime" }
      ]
      mountPoints = [{ sourceVolume = "scratch", containerPath = "/tmp", readOnly = false }]
      logConfiguration = {
        logDriver = "awslogs"
        options = {
          "awslogs-group"         = aws_cloudwatch_log_group.app.name
          "awslogs-region"        = var.aws_region
          "awslogs-stream-prefix" = "api"
        }
      }
      linuxParameters = {
        initProcessEnabled = true
        capabilities       = { drop = ["ALL"] }
      }
    }
  ])

  volume { name = "scratch" }
}

resource "aws_ecs_service" "api" {
  name            = "${var.project_name}-${var.environment}-api"
  cluster         = aws_ecs_cluster.main.id
  task_definition = aws_ecs_task_definition.api.arn
  desired_count   = var.desired_count
  launch_type     = "FARGATE"

  network_configuration {
    subnets          = aws_subnet.private[*].id
    security_groups  = [aws_security_group.ecs_tasks.id]
    assign_public_ip = false
  }

  deployment_minimum_healthy_percent = 100
  deployment_maximum_percent         = 200
  enable_execute_command             = false
}

resource "aws_sfn_state_machine" "case_workflow" {
  # checkov:skip=CKV_AWS_285:Full state transition logging (level=ALL) is enabled with include_execution_data=false intentionally to keep PDPA customer PII out of CloudWatch Logs.
  name     = "${var.project_name}-${var.environment}-case-workflow"
  role_arn = aws_iam_role.sfn.arn
  type     = "STANDARD"

  logging_configuration {
    log_destination        = "${aws_cloudwatch_log_group.sfn.arn}:*"
    include_execution_data = false
    level                  = "ALL"
  }

  tracing_configuration {
    enabled = true
  }

  definition = jsonencode({
    Comment = "Reference compliance case triage and human-approval workflow"
    StartAt = "ClassifyCase"
    States = {
      ClassifyCase = {
        Type = "Pass"
        Next = "RequiresHumanApproval"
      }
      RequiresHumanApproval = {
        Type = "Choice"
        Choices = [
          {
            Variable      = "$.requires_human_approval"
            BooleanEquals = true
            Next          = "AwaitAnalystDecision"
          }
        ]
        Default = "CompleteCase"
      }
      AwaitAnalystDecision = {
        Type = "Pass"
        Next = "CompleteCase"
      }
      CompleteCase = {
        Type = "Succeed"
      }
    }
  })
}
