variable "name" {
  type    = string
  default = "demo"
}

output "bucket_name" {
  value = var.name
}
