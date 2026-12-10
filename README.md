### TWRP device tree for S108 (uws6152_1h10_go)

=========================================

The S108 (codenamed _"uws6152_1h10_go"_) is a smartwatch produced by XinTaiQi.

This tree is a port of the S100 device tree
([ZeroDreamCat/twrp_device_tree_sprd_uws6152_1h10_go-s100](https://github.com/ZeroDreamCat/twrp_device_tree_sprd_uws6152_1h10_go-s100))
to the S108, which shares the Unisoc UWS6152 platform.

## Work
| function    | status |
|---------|------|
| SCREEN  | ✓    |
| TOUCH   | ✓    |
| ADB     | ✓    |
| MTP     | ✓    |
| FBE     | ✓    |

## Changes vs S100
- FBE decryption: keymaster@3.0, gatekeeper@1.0 and vndservicemanager
  shipped in the recovery ramdisk (`recovery/root/vendor`), with matching
  `init.recovery.decrypt.rc` and `fileencryption=aes-256-xts:aes-256-cts`
  on `/data`.
- Logs are exported to `/data` (or `/data/TWRP` when possible) instead of
  the S100 location; "Install Image" defaults to `/data`.
- Theme adjustments for the 480x480 panel (`watch_mdpi`); screen blank on
  boot enabled.
- Recovery image is padded to the 40 MiB partition and signed at build
  time with the factory AVB blob/footer (`recovery/tools/post_build.sh`),
  because the bootloader stays locked and only DL flashing is allowed.
- Dropped the MicroSD entry from `recovery.fstab` (the S108 has no SD slot).

## Compile

First checkout minimal twrp with omni tree:

```
repo init --depth=1 -u https://github.com/minimal-manifest-twrp/platform_manifest_twrp_omni -b twrp-9.0
repo sync -j$(nproc --all)
```

Place this tree at `device/sprd/uws6152_1h10_go`, then apply the source patch:

```
patch -p1 -d bootable/recovery < device/sprd/uws6152_1h10_go/recovery/patches/0001-twrp-s108-source.patch
```

Finally execute these:

```
source build/envsetup.sh
lunch omni_uws6152_1h10_go-eng
export PATH="$PWD/prebuilts/python/linux-x86/2.7.5/bin:$PATH"
rm -f recovery/root/sbin/recovery ramdisk-recovery.img recovery.img
make recoveryimage -j$(nproc --all)
bash device/sprd/uws6152_1h10_go/recovery/tools/post_build.sh out/target/product/uws6152_1h10_go/recovery.img
```

## Action
[RECOVERY BUILD](.github/workflows/recovery_build.yml)

## To use it:

The bootloader is locked and fastboot is not available. Flash with
ResearchDownload/DLoader, writing the built `recovery.img` to the recovery
partition. Use `trustos-no-avb.img` together with it; never flash the stock
trustos back on its own.
