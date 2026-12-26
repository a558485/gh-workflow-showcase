output "evidence_bucket_name" {
  description = "Name of the compliance evidence S3 bucket."
  value       = aws_s3_bucket.evidence.bucket
}

output "evidence_bucket_arn" {
  description = "ARN of the compliance evidence S3 bucket."
  value       = aws_s3_bucket.evidence.arn
}

output "access_log_bucket_name" {
  description = "Name of the S3 server-access log bucket."
  value       = aws_s3_bucket.access_logs.bucket
}

output "aws_region" {
  description = "Region of the evidence store."
  value       = var.aws_region
}

output "password_policy_minimum_length" {
  description = "Configured IAM password minimum length."
  value       = aws_iam_account_password_policy.cis.minimum_password_length
}
