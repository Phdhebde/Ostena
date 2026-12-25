#!/bin/sh
# Last step of the initrd of the Ostena appliance (ADR-0050).
#
# The key of the disk is sealed in the TPM under PCR 7 (Secure Boot, its keys,
# who signed what booted), PCR 12 and 13 (nothing added by the EFI partition)
# and PCR 15, still zero here. PCR 15 is extended
# before the system starts: whoever put a volume of their own in the place of
# ours runs a system that cannot ask for the key any more.
#
# shellcheck shell=sh

ostena_seal() {
    # The medium of installation has no volume, and nothing to seal.
    case " $(cat /proc/cmdline) " in *" ostena.installer "*) return 0 ;; esac

    dir="${NEWROOT:-/sysroot}/etc/ostena/appliance"
    disk=/dev/disk/by-partlabel/ostena-crypt
    if [ -s "$dir/enroll.key" ]; then
        # Set by the firmware, not by the disk.
        state=$(od -An -tu1 -j4 -N1 \
            /sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c 2>/dev/null | tr -d ' ')
        if [ "$state" = 1 ]; then
            echo "Ostena : association du disque au TPM..." >/dev/console
            if systemd-cryptenroll --unlock-key-file="$dir/enroll.key" --wipe-slot=tpm2 \
                --tpm2-device=auto --tpm2-pcrs=7+12+13+15 "$disk" >/dev/console 2>&1; then
                mount -o remount,rw "${NEWROOT:-/sysroot}"
                cryptsetup luksRemoveKey "$disk" "$dir/enroll.key" && rm -f "$dir/enroll.key"
                : >"$dir/enrolled"
                sync
                mount -o remount,ro "${NEWROOT:-/sysroot}"
            else
                echo "Ostena : association refusée par le TPM, clé de secours toujours demandée." >/dev/console
            fi
        else
            echo "Ostena : démarrage sécurisé inactif, disque non associé au TPM." >/dev/console
        fi
    fi

    if [ -e /dev/tpmrm0 ]; then
        value=$(printf 'ostena-appliance' | sha256sum | cut -d' ' -f1)
        if ! TPM2TOOLS_TCTI=device:/dev/tpmrm0 tpm2_pcrextend "15:sha256=$value"; then
            echo "Ostena : le TPM ne se ferme pas, arrêt." >/dev/console
            systemctl --force --force poweroff
        fi
    fi
}
ostena_seal
