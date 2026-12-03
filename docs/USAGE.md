# PicoShark Usage Guide

PicoShark is a passive sniffer for LDCN (Logosol Distributed Control Network), the RS-485 protocol that links a Logosol motion controller to its servo drives and I/O nodes. It listens to both directions of the bus and streams what it hears to Wireshark as a live PCAP capture over USB. It never transmits.

The firmware understands LDCN framing and nothing else. Support for other serial protocols may come later.

---

## Hardware

### Required

- Raspberry Pi Pico (RP2040)
- Waveshare Pico-2CH-RS485 expansion board

### Critical hardware modification

**Remove resistors R8 and R18** from the Waveshare board before connecting to any bus.

These are 120 Ω termination resistors, one per channel. A tap must not terminate the bus: an LDCN network is already terminated at its ends, and a third 120 Ω load in the middle changes the line impedance and can corrupt traffic.

Confirm the result with a meter. With the board unpowered and nothing plugged into the tap, measure the resistance between A and B on each channel. A reading in the kilohms means the channel is safe to connect. A reading near 120 Ω means a termination resistor is still in circuit.

### GPIO pin assignments

| Channel | Function | GPIO |
|---------|----------|------|
| CH0     | RX input | GP1  |
| CH1     | RX input | GP5  |

TX pins (GP0, GP4) are never used to transmit. The firmware holds them HIGH (UART idle).

### Wiring for LDCN

LDCN is full-duplex over two RS-485 pairs. The host transmits commands on one pair, and every node answers on a second, shared pair. Tap each pair with one channel.

LDCN cables are ordinary 8-pin RJ-45 patch leads, so the simplest tap is a pair of RJ-45 jacks wired straight through, with the sniffer bridged across the middle:

```
        Jack 1 (from host)                 Jack 2 (to first node)
        pin 1 ──────────────────────────── pin 1    +5 V, pass through only
        pin 2 ───────────┬──────────────── pin 2    ground
        pin 3 ───────────┼──┬───────────── pin 3    replies +
        pin 4 ───────────┼──┼──┬────────── pin 4    replies −
        pin 5 ───────────┼──┼──┼──┬─────── pin 5    commands −
        pin 6 ───────────┼──┼──┼──┼──┬──── pin 6    commands +
        pin 7 ───────────┼──┼──┼──┼──┼──── pin 7    address chain
        pin 8 ───────────┼──┼──┼──┼──┼──── pin 8    address chain
                         │  │  │  │  │
                        GND │  │  │  └── CH0 A
                            │  │  └───── CH0 B
                            │  └──────── CH1 B
                            └─────────── CH1 A
```

| RJ-45 pin | LDCN signal | Sniffer terminal |
|---|---|---|
| 6 | commands + | CH0 A |
| 5 | commands − | CH0 B |
| 3 | replies + | CH1 A |
| 4 | replies − | CH1 B |
| 2 | ground | GND |
| 1, 7, 8 | +5 V, address chain | pass through; do not connect to the sniffer |

Three things to get right:

- **Pass all eight pins through.** Pins 7 and 8 are how each node enables the next one during addressing. Break them and the nodes beyond the tap never get an address.
- **Channel assignment matters.** The firmware reads commands on CH0 and replies on CH1. A reply has no header, address or length of its own, so the pair it arrives on is the only thing that marks it as a reply.
- **Keep the tap wires short**, a few centimetres.

RS-485 vendors do not agree on which line is "A". If one channel shows a framing error on every packet, swap that channel's A and B wires.

The board's third terminal on each channel is not a direct ground. It reaches the board's ground through a 1 nF capacitor, which gives the bus a reference for noise without joining the two grounds outright. Connect LDCN ground (pin 2) there. Each bus line also sees the sniffer's 4.7 kΩ bias resistors and the transceiver's input, a light load beside the bus's own termination.

The transceivers cannot transmit by accident. Each one's driver is switched by its transmit line through a transistor, and a pull-up holds that line in the receive state whenever the microcontroller is not driving it, including during reset and while it waits in bootloader mode. The firmware then holds it there deliberately.

---|---|
| RS-232 (±12 V) | MAX3232 or similar RS-232 ↔ TTL IC |
| 5 V TTL/CMOS | Resistor voltage divider (e.g. 10 kΩ + 20 kΩ) or level-shift IC |
| 3.3 V TTL | Direct connection |

> The Pico's GPIO pins are **not** 5 V tolerant. Always ensure signal levels are ≤ 3.3 V before connecting.

---

## Building the firmware

### Prerequisites

```bash
sudo apt install cmake gcc-arm-none-eabi libnewlib-arm-none-eabi libstdc++-arm-none-eabi-newlib

# Clone pico-sdk if not present
git clone https://github.com/raspberrypi/pico-sdk /opt/pico-sdk --recurse-submodules
export PICO_SDK_PATH=/opt/pico-sdk
```

### Build

```bash
cd picoshark
mkdir build && cd build
PICO_SDK_PATH=/opt/pico-sdk cmake ..
make -j$(nproc)
```

Output: `build/picoshark.uf2` (~47 KB)

---

## Flashing

1. Hold the **BOOTSEL** button on the Pico and connect it to the host via USB.
2. The Pico mounts as a USB mass storage device (e.g. `RPI-RP2`).
3. Copy the UF2 file to the drive:

```bash
cp build/picoshark.uf2 /media/$USER/RPI-RP2/
```

The Pico reboots automatically. After a moment, a CDC serial port appears:

```
Linux:   /dev/ttyACM0  (or ttyACM1, check dmesg)
macOS:   /dev/tty.usbmodem*
Windows: COMx  (check Device Manager)
```

> **WSL2 note:** USB devices are not automatically visible inside WSL2. Either use the UF2 drag-and-drop from Windows Explorer, or set up `usbipd-win` to forward the USB device.

---

## Capturing with Wireshark

PicoShark ships a small Wireshark capture plugin (an "extcap"). Once installed, the sniffer appears in Wireshark's interface list like a network card: pick it and press start. The plugin opens the serial port correctly, finds the start of the stream, and stamps packets with wall-clock time.

### Install the capture plugin

The plugin needs Python 3.8 or newer and pyserial (`pip install pyserial`).

| OS | Copy into | Files |
|----|-----------|-------|
| Linux / macOS | `~/.local/lib/wireshark/extcap/` | `extcap/picoshark_extcap.py` (keep it executable) |
| Windows | `%APPDATA%\Wireshark\extcap\` | `extcap/picoshark_extcap.py` and `extcap/picoshark_extcap.bat` |

Wireshark shows the exact folder under **Help → About Wireshark → Folders → Personal Extcap path**. Restart Wireshark, or press **F5** on the start screen, and look for **PicoShark LDCN sniffer**.

The Windows wrapper has not yet been exercised on a real machine; reports are welcome.

### Without the plugin

The sniffer's serial port emits a plain PCAP stream, so standard tools work as long as the port is put into raw mode first. Without that step the terminal layer rewrites bytes and the capture is corrupt.

```bash
stty -F /dev/ttyACM0 raw -echo
cat /dev/ttyACM0 > capture.pcap
```

Timestamps in a capture taken this way count from when the sniffer was powered on.

---

## Wireshark LDCN dissector

The LDCN dissector decodes PicoShark captures for LDCN traffic. For other protocols, write a dissector for **DLT_USER0 (link type 147)** using the same registration pattern.

### Installation

| OS      | Path |
|---------|------|
| Linux   | `~/.local/lib/wireshark/plugins/ldcn.lua` |
| macOS   | `~/.local/lib/wireshark/plugins/ldcn.lua` |
| Windows | `%APPDATA%\Wireshark\plugins\ldcn.lua` |

Copy `dissector/ldcn.lua` from this repository to the appropriate path, then reload:

**Wireshark → Analyze → Reload Lua Plugins** (or `Ctrl+Shift+L`)

### Display filters

| Filter | Shows |
|--------|-------|
| `ldcn` | Everything the sniffer captured |
| `ldcn.type == 0` | Commands from the host |
| `ldcn.type == 1` | Replies from nodes |
| `ldcn.address == 0x01` | Commands sent to address 1 |
| `ldcn.reply_address == 0x01` | Replies paired with a command to address 1 |
| `ldcn.code == 0xA` | Set Baud Rate commands |
| `ldcn.checksum.valid == false` | Checksum errors |
| `ldcn.flags != 0` | Anything the sniffer flagged (bad checksum, truncated, framing, overlong) |
| `ldcn.dropped` | Places where the sniffer lost records because the host read too slowly |
| `ldcn.device contains "servo"` | Traffic to or from identified servo drives |
| `ldcn.position` | Replies and commands that carry a position |

A reply names neither its sender nor its length, so the dissector follows the conversation: it remembers which status items the host asked each node to send, and what kind of device each node said it is, and reads every reply in that light. Start the capture before the host initialises the bus and everything decodes. Start it mid-session and replies are shown as raw bytes until the host next defines or reads status. The rules are written up in [LDCN_DECODER.md](LDCN_DECODER.md).

--------|-------|
| `ldcn` | All LDCN packets |
| `ldcn.channel == 0` | Packets seen on CH0 |
| `ldcn.channel == 1` | Packets seen on CH1 |
| `ldcn.address == 0x01` | Traffic to/from device address 1 |
| `ldcn.cmd_value == 0x0A` | Set Baud Rate commands |
| `ldcn.checksum_valid == false` | Checksum errors |
| `ldcn.flags != 0` | Any flagged packets (errors, truncated, framing) |

---

## Baud rate

LDCN nodes start at **19200 baud** after power-up or a Hard Reset, and so does the sniffer. From there it follows the bus:

- A `Set Baud Rate` command moves both channels to the new rate.
- A `Hard Reset` sent to a group returns both channels to 19200.

Rates from 9600 to 1.25 Mbit/s are documented by Logosol; the firmware also follows the extra rates the vendor's configuration utility uses, up to 2.5 Mbit/s.

The sniffer can only follow changes it sees. If it is plugged into a bus that has already left 19200, it will capture nothing until the host resets the network. Power the sniffer and start the capture before the host initialises the bus.

---

## Troubleshooting

**No packets captured**
- Confirm R8 and R18 are removed from the Waveshare board, and that A to B reads in the kilohms on each channel.
- Check wiring polarity — RS-485 A/B are swapped on some cables.
- If the bus was already running when the sniffer was attached, it may be at a rate the sniffer never saw it change to. Restart the host so the bus is re-initialised from 19200.
- Check `ldcn.flags` column in Wireshark for framing errors (wrong baud rate symptom).

**Wireshark shows raw bytes / no dissection**
- Install `dissector/ldcn.lua` to the correct plugins path.
- Reload with `Ctrl+Shift+L`.
- Confirm the capture file uses link type 147 (`DLT_USER0`): `tshark -r capture.pcap -V | head`.

**USB port not detected after flashing**
- Use a data-capable USB cable (some cables are charge-only).
- Try a different USB port.

**Framing errors on every packet**
- Baud rate mismatch. Check the actual line rate with an oscilloscope or a known-good UART monitor.
- Check signal voltage levels — levels outside 0–3.3 V will cause framing errors and may damage the Pico.
