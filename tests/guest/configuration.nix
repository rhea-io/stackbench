# The test guest: booted by QEMU from the system's kernel and initrd (no
# bootloader, no disk image), root on tmpfs, and /nix/store an overlay of a
# read-only closure image (built per boot by the host) with a tmpfs upper layer.
# No interface is configured: later phases set up the VFs by hand.
{ config, lib, pkgs, modulesPath, ... }:
{
  imports = [ "${modulesPath}/profiles/minimal.nix" ];

  boot.loader.grub.enable = false;
  boot.initrd.includeDefaultModules = false;
  boot.initrd.availableKernelModules = [ "virtio_pci" "virtio_blk" "squashfs" "overlay" ];
  boot.initrd.kernelModules = [ "virtio_pci" "virtio_blk" "squashfs" "overlay" ];
  # Panic (and so end QEMU, which runs with -no-reboot) instead of waiting on a shell.
  boot.kernelParams = [ "console=ttyS0,115200n8" "panic=1" "boot.panic_on_fail" ];
  systemd.enableEmergencyMode = false;

  fileSystems."/" = {
    fsType = "tmpfs";
    options = [ "mode=0755" ];
  };
  # The host attaches the closure image as a virtio disk with this serial.
  fileSystems."/nix/.ro-store" = {
    fsType = "squashfs";
    device = "/dev/disk/by-id/virtio-nix-store";
    options = [ "ro" ];
    neededForBoot = true;
  };
  fileSystems."/nix/.rw-store" = {
    fsType = "tmpfs";
    options = [ "mode=0755" ];
    neededForBoot = true;
  };
  fileSystems."/nix/store" = {
    overlay = {
      lowerdir = [ "/nix/.ro-store" ];
      upperdir = "/nix/.rw-store/store";
      workdir = "/nix/.rw-store/work";
    };
    neededForBoot = true;
  };

  networking.hostName = "stackbench-guest";
  networking.useDHCP = false;
  networking.dhcpcd.enable = false;
  networking.firewall.enable = false;
  services.timesyncd.enable = false;
  nix.enable = false;
  security.sudo.enable = false;

  # The in-tree mlx5 VF and RDMA drivers come with the kernel's module tree.
  environment.systemPackages = with pkgs; [
    kmod
    iproute2
    ethtool
    util-linux
    procps
    pciutils
    python3
    config.boot.kernelPackages.perf
  ];

  # The host names the agent on the kernel command line (stackbench.agent=<path>);
  # its store path is one of the boot's roots, so the system does not change with it.
  systemd.services.stackbench-agent = {
    description = "Stackbench guest agent";
    wantedBy = [ "multi-user.target" ];
    unitConfig.ConditionKernelCommandLine = "stackbench.agent";
    serviceConfig = {
      ExecStart = pkgs.writeShellScript "stackbench-agent-start" ''
        for arg in $(< /proc/cmdline); do
          case "$arg" in
            stackbench.agent=/nix/store/*) exec "''${arg#stackbench.agent=}" ;;
          esac
        done
        echo "stackbench-agent: no stackbench.agent= on the kernel command line" >&2
        exit 1
      '';
      StandardOutput = "journal+console";
      StandardError = "journal+console";
      LimitMEMLOCK = "infinity";
      LimitNOFILE = 1048576;
    };
  };

  system.stateVersion = "25.05";
}
