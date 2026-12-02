terraform {
  required_version = ">= 1.13.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
  backend "s3" {
    bucket       = "northwind-116933114817-tfstate"
    key          = "northwind/terraform.tfstate"
    region       = "ca-central-1"
    encrypt      = true
    use_lockfile = true
  }
}

provider "aws" {
  region = var.region
  default_tags {
    tags = {
      app                = "northwind"
      managed-by         = "terraform"
      DataClassification = "synthetic-only"
    }
  }
}
