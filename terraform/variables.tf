variable "aws_region" {
  description = "AWS region for the compliance evidence store."
  type        = string
  default     = "eu-north-1"
}

variable "aws_account_id" {
  description = "AWS account that owns the evidence bucket. Used only for naming; no credentials are stored here."
  type        = string
  default     = "351559384905"
}

variable "evidence_bucket_name" {
  description = "Globally unique name for the compliance evidence bucket."
  type        = string
  default     = "grc-compliance-evidence-351559384905-eu-north-1"
}

variable "access_log_bucket_name" {
  description = "Globally unique name for the S3 server-access log bucket."
  type        = string
  default     = "grc-compliance-evidence-logs-351559384905-eu-north-1"
}

variable "owner" {
  description = "Mandatory Owner tag for financial-services accountability."
  type        = string
  default     = "grc-engineering"
}

variable "environment" {
  description = "Mandatory Environment tag."
  type        = string
  default     = "prod"
}

variable "data_classification" {
  description = "Mandatory DataClassification tag."
  type        = string
  default     = "internal-confidential"
}
