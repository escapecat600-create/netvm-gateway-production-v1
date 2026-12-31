# Legacy defaults only. For new deployments endpoint.tf overlays the per-installation
# LAN IP and SOCKS port generated in netvm-endpoint.auto.tfvars.json.
nodes = {
  "sys-firewall" = {
    memory_mb        = 512
    vcpu             = 1
    lan_network      = "netvm-isolated"
    lan_ip           = "10.137.0.10"
    wan_network      = "netvm-wan"
    wan_ip           = "10.137.1.2"
    upstream_gw      = "10.137.1.1"
    upstream_dns     = "9.9.9.9"
    socks_port       = 41080
    allow_direct_dns = false
  }
}
