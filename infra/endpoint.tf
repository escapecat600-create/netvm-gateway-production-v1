# Generated per deployment before the first reviewed plan. Existing v1 state
# without the file retains the original addresses in nodes.auto.tfvars.
variable "netvm_endpoint" {
  type = object({
    lan_ip     = string
    socks_port = number
  })
  default = null
  validation {
    condition = var.netvm_endpoint == null ? true : try(
      cidrhost("${var.netvm_endpoint.lan_ip}/24", 0) == "10.137.0.0" &&
      cidrhost("${var.netvm_endpoint.lan_ip}/32", 0) == var.netvm_endpoint.lan_ip &&
      !contains(["10.137.0.0", "10.137.0.2", "10.137.0.255"], var.netvm_endpoint.lan_ip) &&
      var.netvm_endpoint.socks_port > 1024 && var.netvm_endpoint.socks_port <= 65535 &&
      floor(var.netvm_endpoint.socks_port) == var.netvm_endpoint.socks_port, false
    )
    error_message = "Invalid FreeBSD LAN address or SOCKS port."
  }
}

locals {
  gateway_nodes = {
    for name, node in var.nodes : name => (
      name == "sys-firewall" && var.netvm_endpoint != null ? merge(node, var.netvm_endpoint) : node
    )
  }
}
