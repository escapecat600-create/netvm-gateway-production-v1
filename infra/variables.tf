variable "firewall_os" {
  description = "Guest operating system selected before provisioning sys-firewall."
  type        = string
  default     = "freebsd"
  validation {
    condition     = contains(["freebsd", "openbsd"], var.firewall_os)
    error_message = "Unsupported sys-firewall OS."
  }
}

variable "nodes" {
  description = "Декларативный список шлюзовых узлов"
  type = map(object({
    memory_mb        = number
    vcpu             = number
    lan_network      = string
    lan_ip           = string
    wan_network      = string
    wan_ip           = string
    upstream_gw      = string
    upstream_dns     = string
    socks_port       = number
    allow_direct_dns = bool
  }))
}


variable "base_image_path" {
  description = "Путь к заранее подготовленному базовому образу FreeBSD Cloud-init."
  type        = string
  default     = "/var/lib/libvirt/images/freebsd-base.qcow2"

  validation {
    condition     = length(var.base_image_path) > 0
    error_message = "base_image_path не может быть пустым."
  }
}

variable "ssh_public_key_path" {
  description = "Путь к публичному SSH-ключу, который будет добавлен в FreeBSD cloud-init."
  type        = string

  validation {
    condition     = startswith(var.ssh_public_key_path, "/")
    error_message = "Передайте абсолютный путь к публичному SSH-ключу через ssh_public_key_path."
  }
}
