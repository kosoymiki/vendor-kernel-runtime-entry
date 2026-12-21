#!/system/bin/sh
# KernelSU installer hook for the unified H2 Runtime Entry package.
MODDIR=${0%/*}
chmod 0755 "$MODDIR/post-fs-data.sh" "$MODDIR/service.sh" "$MODDIR/customize.sh" "$MODDIR/uninstall.sh" "$MODDIR/runtime-loader.sh" 2>/dev/null
chmod 0755 "$MODDIR/tools/kpaniclog-arm.sh" "$MODDIR/tools/kpaniclog-read-boot.sh" 2>/dev/null
chmod 0644 "$MODDIR"/bin/*.ko 2>/dev/null
echo "H2 Runtime Entry unified base installed (embedded modules in bin/)."
