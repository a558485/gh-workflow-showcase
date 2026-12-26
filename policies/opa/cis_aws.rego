# CIS AWS / NIST / ISO preventive Policy-as-Code.
# Input is a normalized document:
# {
#   "resources": [
#     {
#       "type": "aws_s3_bucket",
#       "name": "evidence",
#       "tags": {"Owner": "...", "DataClassification": "..."},
#       "public_access_block": { ... } | null,
#       "encryption": { ... } | null,
#       "bucket_policy": { ... } | null
#     },
#     {
#       "type": "aws_iam_account_password_policy",
#       "name": "cis",
#       "minimum_password_length": 14,
#       ...
#     }
#   ]
# }
# Terraform plan JSON (resource_changes) is also accepted.

package cis.aws

import rego.v1

mandatory_tags := {"Owner", "DataClassification"}

resources contains resource if {
	some resource in input.resources
}

resources contains resource if {
	some change in input.resource_changes
	change.change.after != null
	resource := normalize_plan_change(change)
}

normalize_plan_change(change) := resource if {
	after := change.change.after
	resource := object.union(after, {
		"type": change.type,
		"name": change.name,
		"tags": object.get(after, "tags", {}),
	})
}

s3_buckets contains bucket if {
	some bucket in resources
	bucket.type == "aws_s3_bucket"
}

password_policies contains policy if {
	some policy in resources
	policy.type == "aws_iam_account_password_policy"
}

public_access_blocks contains block if {
	some block in resources
	block.type == "aws_s3_bucket_public_access_block"
}

encryption_configs contains cfg if {
	some cfg in resources
	cfg.type == "aws_s3_bucket_server_side_encryption_configuration"
}

bucket_policies contains policy if {
	some policy in resources
	policy.type == "aws_s3_bucket_policy"
}

bucket_id(bucket) := id if {
	id := object.get(bucket, "id", "")
	id != ""
}

bucket_id(bucket) := bucket.name if {
	object.get(bucket, "id", "") == ""
}

block_for_bucket(bucket) := block if {
	some candidate in public_access_blocks
	bucket_ref_matches(candidate.bucket, bucket)
	block := candidate
} else := bucket.public_access_block if {
	bucket.public_access_block != null
}

encryption_for_bucket(bucket) := cfg if {
	some candidate in encryption_configs
	bucket_ref_matches(candidate.bucket, bucket)
	cfg := candidate
} else := bucket.encryption if {
	bucket.encryption != null
}

policy_for_bucket(bucket) := policy if {
	some candidate in bucket_policies
	bucket_ref_matches(candidate.bucket, bucket)
	policy := candidate
} else := bucket.bucket_policy if {
	bucket.bucket_policy != null
}

bucket_ref_matches(ref, bucket) if {
	ref == bucket.name
}

bucket_ref_matches(ref, bucket) if {
	ref == bucket_id(bucket)
}

bucket_ref_matches(ref, bucket) if {
	is_string(ref)
	contains(ref, bucket.name)
}

public_access_fully_blocked(block) if {
	block.block_public_acls == true
	block.block_public_policy == true
	block.ignore_public_acls == true
	block.restrict_public_buckets == true
}

encryption_enabled(cfg) if {
	algo := sse_algorithm(cfg)
	algo != ""
}

encryption_enabled(cfg) if {
	is_array(cfg)
	some rule in cfg
	first_string(rule.apply_server_side_encryption_by_default.sse_algorithm) != ""
}

sse_algorithm(cfg) := algo if {
	algo := first_string(cfg.rule[_].apply_server_side_encryption_by_default.sse_algorithm)
}

sse_algorithm(cfg) := algo if {
	algo := first_string(cfg.rule[_].apply_server_side_encryption_by_default[_].sse_algorithm)
}

sse_algorithm(cfg) := algo if {
	algo := first_string(cfg.sse_algorithm)
}

sse_algorithm(cfg) := algo if {
	algo := first_string(cfg.apply_server_side_encryption_by_default.sse_algorithm)
}

first_string(value) := value if {
	is_string(value)
}

first_string(value) := value[0] if {
	is_array(value)
	is_string(value[0])
}

tls_only_policy(policy) if {
	doc := policy_document(policy)
	some statement in as_array(doc.Statement)
	statement.Effect == "Deny"
	transport := statement.Condition.Bool["aws:SecureTransport"]
	transport in {"false", false}
}

tls_only_policy(policy) if {
	is_string(policy)
	contains(policy, "aws:SecureTransport")
}

tls_only_policy(policy) if {
	is_string(policy.policy)
	contains(policy.policy, "aws:SecureTransport")
}

tls_only_policy(policy) if {
	policy.tls_only == true
}

policy_document(policy) := doc if {
	is_object(policy.policy)
	doc := policy.policy
}

policy_document(policy) := doc if {
	is_string(policy.policy)
	startswith(trim_space(policy.policy), "{")
	doc := json.unmarshal(policy.policy)
}

policy_document(policy) := policy if {
	policy.Statement
}

as_array(value) := value if {
	is_array(value)
}

as_array(value) := [value] if {
	is_object(value)
}

tag_value(resource, key) := value if {
	value := resource.tags[key]
}

tag_value(resource, key) := value if {
	value := resource.tags_all[key]
}

# --- S3 public access block ---
deny contains msg if {
	some bucket in s3_buckets
	not block_for_bucket(bucket)
	msg := sprintf("s3_public_access_block_required: S3 bucket '%s' has no public access block", [bucket.name])
}

deny contains msg if {
	some bucket in s3_buckets
	block := block_for_bucket(bucket)
	not public_access_fully_blocked(block)
	msg := sprintf("s3_public_access_block_required: S3 bucket '%s' does not enable all four Block Public Access settings", [bucket.name])
}

# --- S3 encryption ---
deny contains msg if {
	some bucket in s3_buckets
	not encryption_for_bucket(bucket)
	msg := sprintf("s3_encryption_required: S3 bucket '%s' has no server-side encryption configuration", [bucket.name])
}

deny contains msg if {
	some bucket in s3_buckets
	cfg := encryption_for_bucket(bucket)
	not encryption_enabled(cfg)
	msg := sprintf("s3_encryption_required: S3 bucket '%s' encryption configuration is empty", [bucket.name])
}

# --- S3 TLS-only ---
deny contains msg if {
	some bucket in s3_buckets
	not policy_for_bucket(bucket)
	msg := sprintf("s3_tls_only_required: S3 bucket '%s' has no TLS-only bucket policy", [bucket.name])
}

deny contains msg if {
	some bucket in s3_buckets
	policy := policy_for_bucket(bucket)
	not tls_only_policy(policy)
	msg := sprintf("s3_tls_only_required: S3 bucket '%s' policy does not deny aws:SecureTransport=false", [bucket.name])
}

# --- Mandatory tags ---
# Enforce on taggable inventory resources used by this baseline.
taggable_types := {"aws_s3_bucket"}

deny contains msg if {
	some resource in resources
	resource.type in taggable_types
	some tag in mandatory_tags
	not tag_present(resource, tag)
	msg := sprintf("mandatory_tag_required: %s '%s' is missing mandatory tag '%s'", [resource.type, resource.name, tag])
}

tag_present(resource, tag) if {
	value := tag_value(resource, tag)
	value != ""
}

# --- IAM password policy ---
deny contains msg if {
	some policy in password_policies
	policy.minimum_password_length < 14
	msg := sprintf("iam_password_min_length: minimum_password_length %v is below 14", [policy.minimum_password_length])
}

deny contains msg if {
	some policy in password_policies
	not policy.minimum_password_length
	msg := "iam_password_min_length: minimum_password_length is missing"
}

deny contains msg if {
	some policy in password_policies
	policy.require_uppercase_characters != true
	msg := "iam_password_complexity: require_uppercase_characters must be true"
}

deny contains msg if {
	some policy in password_policies
	policy.require_lowercase_characters != true
	msg := "iam_password_complexity: require_lowercase_characters must be true"
}

deny contains msg if {
	some policy in password_policies
	policy.require_numbers != true
	msg := "iam_password_complexity: require_numbers must be true"
}

deny contains msg if {
	some policy in password_policies
	policy.require_symbols != true
	msg := "iam_password_complexity: require_symbols must be true"
}

deny contains msg if {
	some policy in password_policies
	policy.password_reuse_prevention < 24
	msg := sprintf("iam_password_reuse: password_reuse_prevention %v is below 24", [policy.password_reuse_prevention])
}

deny contains msg if {
	some policy in password_policies
	not policy.password_reuse_prevention
	msg := "iam_password_reuse: password_reuse_prevention is missing"
}

deny contains msg if {
	some policy in password_policies
	policy.max_password_age > 90
	msg := sprintf("iam_password_max_age: max_password_age %v exceeds 90 days", [policy.max_password_age])
}

deny contains msg if {
	some policy in password_policies
	not policy.max_password_age
	msg := "iam_password_max_age: max_password_age is missing"
}

# --- Keyless CI/CD ---
deny contains msg if {
	some resource in resources
	resource.type == "aws_iam_access_key"
	msg := sprintf("deny_static_iam_access_keys: static IAM access key '%s' is forbidden; use GitHub OIDC", [resource.name])
}

deny contains msg if {
	some resource in resources
	resource.type in {"aws_iam_role_policy_attachment", "aws_iam_user_policy_attachment", "aws_iam_group_policy_attachment"}
	endswith(object.get(resource, "policy_arn", ""), "/AdministratorAccess")
	msg := sprintf("deny_administrator_access_policy: %s '%s' attaches AdministratorAccess", [resource.type, resource.name])
}

# Documentary rule name used by the crosswalk for MFA (live state is detective).
iam_console_access_requires_mfa_note := "Root and IAM MFA are verified by Prowler; Terraform cannot enable root MFA."
