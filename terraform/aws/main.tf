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

resource "aws_s3_bucket_public_access_block" "pedigree_worm_archive" {
  bucket                  = aws_s3_bucket.pedigree_worm_archive.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "pedigree_worm_archive" {
  bucket = aws_s3_bucket.pedigree_worm_archive.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "pedigree_worm_archive" {
  bucket = aws_s3_bucket.pedigree_worm_archive.id
  rule {
    apply_server_side_encryption_by_default {
      kms_master_key_id = aws_kms_key.pedigree_signer.arn
      sse_algorithm     = "aws:kms"
    }
  }
}
