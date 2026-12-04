terraform {
  required_version = ">= 1.6.0"
}

variable "project_prefix" {
  type    = string
  default = "g1-pedigree"
}

variable "worm_retention_days" {
  type    = number
  default = 365
}

# Reference AWS KMS + S3 Object Lock (WORM) foundation for production evidence archival.
resource "aws_kms_key" "pedigree_signer" {
  description             = "G1 Pedigree Ed25519 / WORM evidence archive KMS key"
  deletion_window_in_days = 30
  enable_key_rotation     = true
}

resource "aws_s3_bucket" "pedigree_worm_archive" {
  bucket              = "${var.project_prefix}-worm-evidence-archive"
  object_lock_enabled = true
}
