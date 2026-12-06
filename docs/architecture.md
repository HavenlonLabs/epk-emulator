# Architecture

`src/main.c` handles command-line options, signal setup and supervisor monitoring, and opens and closes the device. The registration script owns ConfigFS registration and supervises the foreground process. It reads USB properties from the executable, which keeps the ConfigFS settings aligned with the program.

| Module | Inputs and dependencies |
| --- | --- |
| Protocol | C standard library. Defines report and message constants, the HID Report Descriptor, frame parsing and encoding, reassembly, CRC, and TLV. |
| Device | Protocol for the request and response format, security for PIN transitions and cryptographic operations, storage for persisted records. Owns an opaque device instance and the sequencing of recovery and key rotation. |
| Security | The PIN state machine uses the storage API for PIN records and the crypto API for operations on them. The crypto implementation uses OpenSSL 3.x and the C standard library. |
| Storage | POSIX file operations and the crypto API for loading, generating, and exporting the slot 0 key. The storage interface exposes record identifiers and slot operations. |
| Transport | Linux/POSIX I/O, the device report and timer interfaces, and protocol report sizes and offsets. Uses the crypto module's buffer-cleansing function for transient wire data. Logs report metadata only. |

Module-private device operations are declared in `src/device/device.h`. Headers in `include/` are consumed by multiple modules or by the offline tests. The device and storage structs are opaque at their boundaries. The caller owns an independent frame reassembly context, which uses protocol reset functions.

The gadget event loop serializes I/O. It watches UDC state notifications as well as endpoint readiness. A USB session change revokes PIN unlock and clears pending reports and reassembly state. The running process keeps the PIN cooldown and failure count across reconnects. A transmit deadline discards pending reports and reassembly state. Restarting the process reloads persisted records and resets the in-memory PIN state.

The state directory is private and locked for one process at a time. Storage preserves the existing files `device-uid`, `slot0.der`, and `pin-record`. Each update uses a temporary file, atomic replacement, and directory synchronization. PIN replacement and recovery contain more than one commit and keep the firmware's operation order.
