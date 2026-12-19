resource "aws_cloudwatch_log_group" "app" {
  name              = "/aws/${var.project_name}/${var.environment}"
  retention_in_days = var.log_retention_days
  kms_key_id        = aws_kms_key.main.arn
}

resource "aws_cloudwatch_log_group" "flow_logs" {
  name              = "/aws/${var.project_name}/${var.environment}-flow-logs"
  retention_in_days = var.log_retention_days
  kms_key_id        = aws_kms_key.main.arn
}

resource "aws_cloudwatch_log_group" "sfn" {
  name              = "/aws/${var.project_name}/${var.environment}-step-functions"
  retention_in_days = var.log_retention_days
  kms_key_id        = aws_kms_key.main.arn
}

resource "aws_cloudtrail" "main" {
  # checkov:skip=CKV_AWS_252:SNS delivery notification optional in reference build.
  name                          = "${var.project_name}-${var.environment}"
  s3_bucket_name                = aws_s3_bucket.artifacts.id
  s3_key_prefix                 = "cloudtrail"
  include_global_service_events = true
  is_multi_region_trail         = true
  enable_log_file_validation    = true
  kms_key_id                    = aws_kms_key.main.arn
  depends_on                    = [aws_s3_bucket_policy.artifacts]
}
