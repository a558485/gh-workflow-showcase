# CIS AWS Foundations Benchmark v3.0.0
# 1.8 minimum length >= 14
# 1.9 prevent reuse of the last 24 passwords
# Complexity, reuse, and 90-day expiry are enforced even where later CIS
# revisions relaxed some password-composition rules.

resource "aws_iam_account_password_policy" "cis" {
  minimum_password_length        = 14
  require_uppercase_characters   = true
  require_lowercase_characters   = true
  require_numbers                = true
  require_symbols                = true
  allow_users_to_change_password = true
  password_reuse_prevention      = 24
  max_password_age               = 90
  hard_expiry                    = false
}
