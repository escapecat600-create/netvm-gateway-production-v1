resource "libvirt_network" "netvm_wan" {
  name      = "netvm-wan"
  mode      = "none"
  bridge    = "virbr-netwan"
  autostart = true
}

# Keep resource addresses stable for deployed FreeBSD installations.
locals {
  openbsd       = var.firewall_os == "openbsd"
  firewall_base = local.openbsd ? "/var/lib/libvirt/images/openbsd-base.qcow2" : var.base_image_path
}

output "openbsd_installation_sha256" {
  value = local.openbsd ? filesha256("${path.root}/netvm-openbsd.json") : null
}

resource "libvirt_volume" "freebsd_disk" {
  for_each       = local.gateway_nodes
  name           = "${each.key}.qcow2"
  pool           = "default"
  base_volume_id = local.firewall_base
  format         = "qcow2"
  size           = 8589934592

  lifecycle {
    precondition {
      condition = var.netvm_endpoint != null || (
        fileexists("${path.root}/terraform.tfstate") &&
        try(yamldecode(file("${path.module}/../ansible/inventory.yml")).all.hosts["sys-firewall"].lan_ip == each.value.lan_ip &&
        yamldecode(file("${path.module}/../ansible/inventory.yml")).all.hosts["sys-firewall"].socks_port == each.value.socks_port, false)
      )
      error_message = "Prepare the initial deployment with install.sh --review-infra or restore its endpoint file."
    }

    precondition {
      condition     = fileexists(local.firewall_base)
      error_message = "Не найден базовый образ sys-firewall. Выполните ./install.sh --setup."
    }
  }
}

resource "libvirt_cloudinit_disk" "freebsd_seed" {
  for_each = local.openbsd ? {} : local.gateway_nodes
  name     = "${each.key}-seed.iso"
  pool     = "default"

  network_config = templatefile("${path.module}/network-config.yaml.tftpl", each.value)

  meta_data = yamlencode({
    instance-id    = "${each.key}-01"
    local-hostname = each.key
  })

  user_data = templatefile("${path.module}/user-data.yaml.tftpl", {
    hostname   = each.key
    node       = each.value
    public_key = trimspace(file(pathexpand(var.ssh_public_key_path)))
  })
}

resource "libvirt_domain" "freebsd_node" {
  for_each  = local.gateway_nodes
  name      = each.key
  memory    = each.value.memory_mb
  vcpu      = each.value.vcpu
  running   = true
  autostart = false

  cpu {
    mode = "host-passthrough"
  }

  disk {
    volume_id = libvirt_volume.freebsd_disk[each.key].id
  }

  cloudinit = local.openbsd ? null : libvirt_cloudinit_disk.freebsd_seed[each.key].id

  network_interface {
    network_name = each.value.lan_network
  }

  network_interface {
    network_name = each.value.wan_network
  }

  console {
    type        = "pty"
    target_port = "0"
    target_type = "serial"
  }

  depends_on = [libvirt_network.netvm_wan]
}

resource "local_file" "ansible_inventory" {
  filename = "${path.module}/../ansible/inventory.yml"
  content = yamlencode({
    all = {
      vars = {
        ansible_user               = "root"
        ansible_python_interpreter = "/usr/local/bin/python3"
      }
      hosts = {
        for k, v in local.gateway_nodes : k => {
          ansible_host     = v.lan_ip
          lan_ip           = v.lan_ip
          wan_ip           = v.wan_ip
          upstream_gw      = v.upstream_gw
          upstream_dns     = v.upstream_dns
          socks_port       = v.socks_port
          allow_direct_dns = v.allow_direct_dns
        }
      }
    }
  })
}
