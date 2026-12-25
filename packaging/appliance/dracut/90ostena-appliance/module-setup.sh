#!/bin/bash
# dracut module of the Ostena appliance (ADR-0050): binds the disk to the TPM
# after the installation, then closes the way to its key.
# Called by dracut.

check() { return 255; }

depends() { echo "crypt lvm tpm2-tss"; }

install() {
    inst_multiple od tr sha256sum cut mount umount rm sync cryptsetup systemd-cryptenroll \
        tpm2_pcrextend
    # tpm2-tools finds its transport by name.
    inst_libdir_file "libtss2-tcti-device.so*"
    # Last: nothing asks the TPM for the key after it.
    # shellcheck disable=SC2154 # set by dracut
    inst_hook pre-pivot 99 "$moddir/seal.sh"
}
