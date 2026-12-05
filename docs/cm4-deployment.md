# Deploying on a CM4 with the official IO Board

Ubuntu ARM64 is the primary target. The same procedure uses standard Linux interfaces on Raspberry Pi OS. The board must boot normally, have independent power, and connect to the test host through the IO Board's **J11 micro-USB slave/data port**. [Raspberry Pi Compute Module documentation](https://www.raspberrypi.com/documentation/computers/compute-module.html)

## Kernel and USB Device mode

Use a kernel with ConfigFS, `libcomposite`, the ConfigFS HID function, and a peripheral-capable USB Device Controller (UDC). A CM4 uses `dwc2`. In the active device tree, the controller for J11 must be in peripheral mode. Check the active firmware configuration for the image. Raspberry Pi firmware configurations on Ubuntu commonly use `/boot/firmware/config.txt`, including any files it loads. The peripheral overlay setting is `dtoverlay=dwc2,dr_mode=peripheral` where supported. The Owner decides whether to edit boot configuration or reboot. The emulator scripts only check the runtime environment and manage Gadget registration. [Raspberry Pi OTG application note](https://pip-assets.raspberrypi.com/categories/685-app-notes-guides-whitepapers/documents/RP-009276-WP-1-Using%20OTG%20mode%20on%20Raspberry%20Pi%20SBCs)

On the target, install the common Ubuntu/Debian packages and run the checks as a regular user.

```sh
sudo apt install build-essential pkg-config libssl-dev kmod util-linux mount
pkg-config --modversion libcrypto
sh scripts/check-env.sh
make
make check
```

`/sys/class/udc/*` should contain the available controller. If several are present, pass the controller name as `EPK_UDC` at startup. The startup script loads `dwc2` and `libcomposite`, mounts ConfigFS if required, binds its gadget, and checks that `/dev/hidg0` belongs to the registered HID function. These are also prerequisites when using the script on other Linux boards.

## Start and stop

```sh
sudo make run
sudo make stop
```

Run the second command from another terminal, or stop the foreground process with Ctrl+C. A normal stop unbinds and removes the Gadget. The default state path is `/var/lib/havenlon-epk-emulator-s02`. To use another location, pass `EPK_STATE_DIR=/absolute/path`. The running user must own the directory, which must have mode 0700. If it does not exist, its parent must exist so the registration script can create the leaf.

To run factory mode with dedicated test state:

```sh
make FACTORY_MODE=1
sudo make FACTORY_MODE=1 EPK_STATE_DIR=/var/lib/havenlon-epk-factory-test run
```

Interrupt OUT is the default. To try Control SET_REPORT, stop the gadget and start it again with `sudo make EPK_USB_OUT=control run`. This mode requires the kernel HID function's `no_out_endpoint` attribute. If the kernel exposes `interval`, the script sets it to 1 for both configurations. [Linux HID Gadget documentation](https://docs.kernel.org/usb/gadget_hid.html) · [Linux Gadget ConfigFS documentation](https://docs.kernel.org/usb/gadget_configfs.html)

## Linux ARM64 cross-build

Use a compiler targeting AArch64 Linux and OpenSSL 3.x headers and libcrypto built for the same target. On a Debian/Ubuntu build host, configure the cross compiler (for example, `gcc-aarch64-linux-gnu`) and a target sysroot with the ARM64 development package. If the sysroot has a target pkg-config wrapper, use:

```sh
make cross-arm64 CROSS_CC=aarch64-linux-gnu-gcc CROSS_PKG_CONFIG=aarch64-linux-gnu-pkg-config
```

With a sysroot-aware compiler on Linux or macOS, supply explicit target flags when a pkg-config wrapper is unavailable.

```sh
make cross-arm64 CROSS_CC=/path/to/aarch64-linux-cc \
  OPENSSL_CFLAGS="-I/path/to/target-openssl/include" \
  OPENSSL_LIBS="-L/path/to/target-openssl/lib -lcrypto"
```

The outputs are `build/arm64/linux-factory0/epk-emulator`, `build/arm64/linux-factory1/epk-emulator`, and `build/arm64/s03-check`. A dynamically linked build also requires compatible target runtime libraries.

## Hardware review

Record the Ubuntu image and kernel version. Build and run `make check` natively on the CM4, verify the UDC binding, and inspect enumeration on the test host. On a Linux host with `usbutils`, use `lsusb -d 0483:5750 -v` to inspect the device and endpoint descriptors. Repeat for both OUT configurations, and confirm the host completes its EPK handshake, reports the test device identity, handles USB disconnect and reconnect, and passes the command tests. Keep this environment isolated from real provisioning devices and credentials.

Native CM4 build, physical enumeration and end-to-end HDC interoperability remain **NOT_VERIFIED**.
