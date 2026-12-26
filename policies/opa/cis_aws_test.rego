package cis.aws

import rego.v1

compliant_input := {"resources": [
	{
		"type": "aws_s3_bucket",
		"name": "evidence",
		"id": "evidence",
		"tags": {
			"Owner": "grc-engineering",
			"Environment": "prod",
			"DataClassification": "internal-confidential",
		},
	},
	{
		"type": "aws_s3_bucket_public_access_block",
		"name": "evidence",
		"bucket": "evidence",
		"block_public_acls": true,
		"block_public_policy": true,
		"ignore_public_acls": true,
		"restrict_public_buckets": true,
		"tags": {
			"Owner": "grc-engineering",
			"DataClassification": "internal-confidential",
		},
	},
	{
		"type": "aws_s3_bucket_server_side_encryption_configuration",
		"name": "evidence",
		"bucket": "evidence",
		"rule": [{"apply_server_side_encryption_by_default": {"sse_algorithm": "AES256"}}],
		"tags": {
			"Owner": "grc-engineering",
			"DataClassification": "internal-confidential",
		},
	},
	{
		"type": "aws_s3_bucket_policy",
		"name": "evidence",
		"bucket": "evidence",
		"policy": {"Statement": [{
			"Effect": "Deny",
			"Condition": {"Bool": {"aws:SecureTransport": "false"}},
		}]},
		"tags": {
			"Owner": "grc-engineering",
			"DataClassification": "internal-confidential",
		},
	},
	{
		"type": "aws_iam_account_password_policy",
		"name": "cis",
		"minimum_password_length": 14,
		"require_uppercase_characters": true,
		"require_lowercase_characters": true,
		"require_numbers": true,
		"require_symbols": true,
		"password_reuse_prevention": 24,
		"max_password_age": 90,
	},
]}

test_compliant_baseline_allows if {
	result := deny with input as compliant_input
	count(result) == 0
}

test_deny_s3_without_public_access_block if {
	result := deny with input as {"resources": [{
		"type": "aws_s3_bucket",
		"name": "open",
		"id": "open",
		"tags": {"Owner": "grc-engineering", "DataClassification": "internal-confidential"},
		"encryption": {"sse_algorithm": "AES256"},
		"bucket_policy": {"Statement": [{
			"Effect": "Deny",
			"Condition": {"Bool": {"aws:SecureTransport": "false"}},
		}]},
	}]}
	some msg in result
	contains(msg, "s3_public_access_block_required")
}

test_deny_s3_without_encryption if {
	result := deny with input as {"resources": [{
		"type": "aws_s3_bucket",
		"name": "plain",
		"id": "plain",
		"tags": {"Owner": "grc-engineering", "DataClassification": "internal-confidential"},
		"public_access_block": {
			"block_public_acls": true,
			"block_public_policy": true,
			"ignore_public_acls": true,
			"restrict_public_buckets": true,
		},
		"bucket_policy": {"Statement": [{
			"Effect": "Deny",
			"Condition": {"Bool": {"aws:SecureTransport": "false"}},
		}]},
	}]}
	some msg in result
	contains(msg, "s3_encryption_required")
}

test_deny_missing_owner_tag if {
	result := deny with input as {"resources": [{
		"type": "aws_s3_bucket",
		"name": "untagged",
		"id": "untagged",
		"tags": {"DataClassification": "internal-confidential"},
		"public_access_block": {
			"block_public_acls": true,
			"block_public_policy": true,
			"ignore_public_acls": true,
			"restrict_public_buckets": true,
		},
		"encryption": {"sse_algorithm": "AES256"},
		"bucket_policy": {"Statement": [{
			"Effect": "Deny",
			"Condition": {"Bool": {"aws:SecureTransport": "false"}},
		}]},
	}]}
	some msg in result
	contains(msg, "Owner")
}

test_deny_missing_data_classification_tag if {
	result := deny with input as {"resources": [{
		"type": "aws_s3_bucket",
		"name": "untagged",
		"id": "untagged",
		"tags": {"Owner": "grc-engineering"},
		"public_access_block": {
			"block_public_acls": true,
			"block_public_policy": true,
			"ignore_public_acls": true,
			"restrict_public_buckets": true,
		},
		"encryption": {"sse_algorithm": "AES256"},
		"bucket_policy": {"Statement": [{
			"Effect": "Deny",
			"Condition": {"Bool": {"aws:SecureTransport": "false"}},
		}]},
	}]}
	some msg in result
	contains(msg, "DataClassification")
}

test_deny_short_password_policy if {
	result := deny with input as {"resources": [{
		"type": "aws_iam_account_password_policy",
		"name": "weak",
		"minimum_password_length": 8,
		"require_uppercase_characters": true,
		"require_lowercase_characters": true,
		"require_numbers": true,
		"require_symbols": true,
		"password_reuse_prevention": 24,
		"max_password_age": 90,
	}]}
	some msg in result
	contains(msg, "iam_password_min_length")
}

test_deny_password_policy_missing_complexity if {
	result := deny with input as {"resources": [{
		"type": "aws_iam_account_password_policy",
		"name": "weak",
		"minimum_password_length": 14,
		"require_uppercase_characters": false,
		"require_lowercase_characters": true,
		"require_numbers": true,
		"require_symbols": true,
		"password_reuse_prevention": 24,
		"max_password_age": 90,
	}]}
	some msg in result
	contains(msg, "iam_password_complexity")
}

test_deny_password_policy_missing_reuse if {
	result := deny with input as {"resources": [{
		"type": "aws_iam_account_password_policy",
		"name": "weak",
		"minimum_password_length": 14,
		"require_uppercase_characters": true,
		"require_lowercase_characters": true,
		"require_numbers": true,
		"require_symbols": true,
		"password_reuse_prevention": 3,
		"max_password_age": 90,
	}]}
	some msg in result
	contains(msg, "iam_password_reuse")
}

test_deny_static_iam_access_key if {
	result := deny with input as {"resources": [{
		"type": "aws_iam_access_key",
		"name": "ci_user",
		"tags": {"Owner": "grc-engineering", "DataClassification": "internal-confidential"},
	}]}
	some msg in result
	contains(msg, "deny_static_iam_access_keys")
}

test_plan_json_compliant_allows if {
	result := deny with input as {"resource_changes": [
		{
			"type": "aws_s3_bucket",
			"name": "evidence",
			"change": {"after": {
				"id": "evidence",
				"tags": {"Owner": "grc-engineering", "DataClassification": "internal-confidential"},
			}},
		},
		{
			"type": "aws_s3_bucket_public_access_block",
			"name": "evidence",
			"change": {"after": {
				"bucket": "evidence",
				"block_public_acls": true,
				"block_public_policy": true,
				"ignore_public_acls": true,
				"restrict_public_buckets": true,
				"tags": {"Owner": "grc-engineering", "DataClassification": "internal-confidential"},
			}},
		},
		{
			"type": "aws_s3_bucket_server_side_encryption_configuration",
			"name": "evidence",
			"change": {"after": {
				"bucket": "evidence",
				"rule": [{"apply_server_side_encryption_by_default": {"sse_algorithm": "AES256"}}],
				"tags": {"Owner": "grc-engineering", "DataClassification": "internal-confidential"},
			}},
		},
		{
			"type": "aws_s3_bucket_policy",
			"name": "evidence",
			"change": {"after": {
				"bucket": "evidence",
				"policy": "{\"Statement\":[{\"Effect\":\"Deny\",\"Condition\":{\"Bool\":{\"aws:SecureTransport\":\"false\"}}}]}",
				"tags": {"Owner": "grc-engineering", "DataClassification": "internal-confidential"},
			}},
		},
		{
			"type": "aws_iam_account_password_policy",
			"name": "cis",
			"change": {"after": {
				"minimum_password_length": 14,
				"require_uppercase_characters": true,
				"require_lowercase_characters": true,
				"require_numbers": true,
				"require_symbols": true,
				"password_reuse_prevention": 24,
				"max_password_age": 90,
			}},
		},
	]}
	count(result) == 0
}
