# HAVENLON EPK Emulator

The EPK Emulator is a Linux USB HID Gadget implementation of the EPK provisioning key for isolated development and interoperability testing. It implements the reference HID flow for device information, PIN management, P-256 public keys, and signed mutual binding. See the [unified HID contract](Harness/HAVENLON-EPK-S04-C2-C1-20261208/HID-CONTRACT.md) for registration receipts and the [import authorization contract](docs/import-authorization.md) for constrained signing.

## Platforms and hardware

The primary deployment target is a Raspberry Pi Compute Module 4 (CM4) on the official IO Board, running Ubuntu ARM64. Other Linux boards can run the emulator if their kernel and USB controller support USB Device mode and the HID Gadget function. Raspberry Pi OS can use the same Linux interfaces. Linux and macOS development hosts can run the offline tests and cross-compile for Linux ARM64.

## Architecture

| Path | Responsibility |
| --- | --- |
| `src/main.c` | Read runtime arguments, open the device state, and coordinate shutdown |
| `src/protocol/` | 64-byte HID reports, CRC, TLV, fragmentation, and reassembly |
| `src/device/` | Device identity, command dispatch, and device state |
| `src/security/` | PIN state machine and OpenSSL EVP operations |
| `src/storage/` | Local records for test keys, identity, and PIN state |
| `src/transport/` | Linux HID Gadget I/O and connection lifecycle |
| `include/`, `scripts/`, `tests/` | Shared interfaces, setup scripts, and offline tests |

See the [architecture](docs/architecture.md) and [protocol compatibility notes](docs/protocol-compatibility.md).

## Build and run

Install a C11 compiler, Make, pkg-config, and OpenSSL 3.x development headers and libraries. On Ubuntu or Debian:

```sh
sudo apt install build-essential pkg-config libssl-dev
make
make check
```

For USB deployment, also install `kmod`, `util-linux`, and `mount`. The target needs Linux ConfigFS, `libcomposite`, HID Gadget support, and a device-mode USB controller. The CM4 uses `dwc2`. Power the IO Board separately and use its J11 micro-USB data port. Check the [CM4 deployment guide](docs/cm4-deployment.md) for kernel prerequisites and image-specific boot settings.

```sh
sh scripts/check-env.sh
sudo make run
```

The emulator runs in the foreground. Press Ctrl+C or run `sudo make stop` in a second terminal to unregister the gadget. Use `make clean` to remove build products. When running on Linux, `make` builds the gadget executable. On macOS, it builds the offline test executable.

Normal mode is the default. For isolated factory testing, build and run with `FACTORY_MODE=1` and give the run a separate absolute `EPK_STATE_DIR`. The registration script defaults to Interrupt OUT. Set `EPK_USB_OUT=control` with a kernel that supports `no_out_endpoint` to test Control SET_REPORT.

## Tests and verification

- `make check` runs the offline protocol, PIN, cryptography, and persistence suite without root or sibling repositories. On Linux it also checks the USB attributes exported by the native executable.
- `make check-sanitize` runs the offline suite under ASan and UBSan.
- `make cross-arm64` builds normal and factory executables and the offline test executable for Linux ARM64. See the [cross-build instructions](docs/cm4-deployment.md#linux-arm64-cross-build).
- `make check-firmware EPK=/path/to/epk` and `make check-codec HDC=/path/to/hdc` are optional reference regressions. The codec check uses the Go version required by the reference checkout and a C compiler with cgo support.

Offline regression covers all 11 requests, including test key creation and rotation, PIN limits, factory reset, and state recovery. Both modes passed standalone build and offline checks in an Ubuntu 24.04 ARM64 virtual machine. Linux ARM64 cross-compilation also passed for both modes and the offline test program. Native CM4 build, physical USB enumeration, both OUT configurations on hardware, and end-to-end HDC integration are **NOT_VERIFIED**.

## Known limits and test safety

The registration script expects `dwc2`, `libcomposite`, and `/dev/hidg0`. The kernel assigns endpoints and supplies the USB class request behavior. Interrupt OUT and Control SET_REPORT are separate configurations, and exact descriptor and timing parity at the USB bus remains to be verified. The emulator uses the reference USB identifiers for compatibility in an isolated test environment. Keep real devices and production credentials out of that environment.

The emulator stores software test keys on the local filesystem. It lacks the ATECC608B hardware key protection and flash recovery properties. Use disposable test credentials in a private state directory. The emulator is for testing only and must never be used in production.
