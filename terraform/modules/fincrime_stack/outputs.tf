output "ecs_cluster_name" {
  value = aws_ecs_cluster.main.name
}

output "ecr_repository_url" {
  value = aws_ecr_repository.api.repository_url
}

output "cases_table_name" {
  value = aws_dynamodb_table.cases.name
}

output "artifacts_bucket_name" {
  value = aws_s3_bucket.artifacts.bucket
}

output "state_machine_arn" {
  value = aws_sfn_state_machine.case_workflow.arn
}

output "cloudtrail_arn" {
  value = aws_cloudtrail.main.arn
}
