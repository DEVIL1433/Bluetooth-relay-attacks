# Bluetooth-relay-attacks

An ESP32 BLE tool for observing and imitating Bluetooth Low Energy devices: passive advertising capture, spoof detection, and a GATT proxy that mirrors a target's service tree.

Built for a single ESP32 with the Arduino IDE and NimBLE-Arduino 2.x.

## What it does

Three modes, switched over serial:

- **Scan** — logs every nearby advertising packet (address, RSSI, name, raw payload) to CSV on SD.
- **Detect** — passive only. Flags name spoofing, renamed devices, and sudden RSSI jumps.
- **Proxy** — connects to a target, mirrors its GATT tree locally, forwards reads, writes, and notifications.

## Features

- Non-blocking state machine, no `delay()` in the BLE path
- BLE work on core 0, logging and serial console on core 1
- Paced write queue (12 ms gap, 32 deep) so the stack doesn't choke
- Random MAC when acting as central, target MAC when advertising
- Bonding with persistent keys; optional passkey / MITM mode
- Descriptor mirroring including write forwarding
- Notification cache so late subscribers get the last value
- ATT error codes thrown back to the client on failure
- Watchdog, link cap, drop counter, error counters
- CSV log to SD with timestamps

## Hardware

- ESP32 dev board (C3 / S3 recommended, single-radio WROOM works but is worse)
- microSD module, **3.3 V only**
- LED on GPIO 2

### Wiring

| SD module | ESP32 |
|---|---|
| CS | GPIO 5 |
| SCK | GPIO 18 |
| MISO | GPIO 19 |
| MOSI | GPIO 23 |
| VCC | 3.3 V |
| GND | GND |

On C3, GPIO 5 is a strapping pin — remove the SD card at boot if it won't start.

## Install

1. Arduino IDE, ESP32 core installed
2. Library Manager → **NimBLE-Arduino** by h2zero, **version 2.x** (1.x will not compile)
3. Tools → Partition Scheme → **Huge APP (3MB No OTA)**
4. Tools → PSRAM → Enabled, if the board has it
5. Set `TARGET_NAME` (or `TARGET_ADDR`) in the config block
6. Flash

## Usage

Serial at 115200.

| Key | Action |
|---|---|
| `s` | scan mode |
| `d` | detect mode |
| `p` | proxy mode |
| `x` | stop |
| `i` | info: state, link count, queue, error counters |
| `c` | clear watch table |

Log format on SD, `/ble.csv`:

```
ms,addr,rssi,name,payload
```

## How it works

The proxy connects to the target as a central, enumerates services, characteristics, and descriptors, then rebuilds them on a local server and forwards traffic in both directions. Advertising restarts with the target's name and, if enabled, its MAC.

Reads are synchronous inside the callback — the ATT read must be answered within the connection event. Writes are queued and drained from `loop()` instead.

## Limitations

Read these before opening an issue.

- **BLE only.** No Bluetooth Classic. Classic needs Bluedroid and a separate codebase.
- **Not a transparent MITM.** Link-layer encryption terminates at each side. The ESP32 pairs independently with both ends, so a phone bonded to the real device will repair. Android usually does this silently; iOS shows it. This repair is the main detection signal.
- **No key extraction.** LTK / IRK of the original device are not available, so an already-bonded pair cannot be impersonated quietly.
- **MAC spoof only.** The address is copied, the identity behind it is not.
- **No connection sniffing.** Advertising packets only. Real capture needs an nRF52840 or Ubertooth.
- **One client at a time.** A second central is rejected while proxying.
- **Range is short.** ~10–15 m, degrading badly past 30 m and through walls.
- **Serial only.** No web UI or app.
- **Sync reads** can jitter under load; this is a library API limit.

## Modes and safety

Detection is passive and safe. Proxy pairing writes bonds to NVS on both sides — clear them if a device starts behaving oddly.

Bonding is Just Works by default, so encryption is present but not authenticated. Set `USE_PASSKEY = true` for MITM, at the cost of confirming a passkey by hand.

## Roadmap

- [ ] Replay of recorded write sequences
- [ ] Risk scoring for detector hits
- [ ] Web UI over Wi-Fi
- [ ] Two-board relay over ESP-NOW
- [ ] Classic Bluetooth support

## License

MIT
