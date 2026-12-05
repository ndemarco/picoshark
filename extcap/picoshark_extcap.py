#!/usr/bin/env python3
"""Wireshark extcap plugin for the PicoShark LDCN sniffer.

Wireshark runs this script to list attached sniffers and to capture from one.
It opens the sniffer's USB serial port in raw mode, asks the firmware for a
fresh stream, and copies PCAP records into the pipe Wireshark provides,
rewriting the device's since-boot timestamps to wall-clock time on the way.

Requires Python 3.8+ and pyserial.
"""

import argparse
import signal
import struct
import sys
import time

VERSION = "0.1.0"
HELP_URL = "https://github.com/ndemarco/picoshark"

# USB identity reported by the firmware (src/usb_descriptors.c). The VID/PID
# pair is shared with other RP2040 firmware, so the strings are checked too.
USB_VID = 0x2E8A
USB_PID = 0x000A
USB_MANUFACTURER = "PicoShark"
USB_PRODUCT_HINT = "LDCN"

DLT_USER0 = 147
PCAP_GLOBAL_HEADER = struct.pack(
    "<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, DLT_USER0
)
RECORD_HEADER = struct.Struct("<IIII")
# Firmware records are at most 3 metadata bytes + 128 wire bytes
# (RECORD_META_BYTES and CAPTURE_MAX_BYTES in the firmware).
# Anything larger means the stream is out of step.
MAX_RECORD_PAYLOAD = 131

INTERFACE_PREFIX = "picoshark:"
START_COMMAND = b"S"
HEADER_TIMEOUT_S = 3.0


def fail(message):
    print(f"picoshark: {message}", file=sys.stderr)
    sys.exit(1)


def find_ports():
    try:
        from serial.tools import list_ports
    except ImportError:
        return []
    found = []
    for port in list_ports.comports():
        if port.vid != USB_VID or port.pid != USB_PID:
            continue
        manufacturer = port.manufacturer or ""
        product = port.product or ""
        # Windows reports its own driver vendor and no product string, so the
        # firmware's strings can only be checked where the OS passes them on.
        strings_visible = bool(port.product)
        if (not strings_visible or USB_MANUFACTURER in manufacturer
                or USB_PRODUCT_HINT in product):
            found.append(port.device)
    return sorted(found)


def print_interfaces():
    print(f"extcap {{version={VERSION}}}{{help={HELP_URL}}}")
    for device in find_ports():
        print(
            f"interface {{value={INTERFACE_PREFIX}{device}}}"
            f"{{display=PicoShark LDCN sniffer ({device})}}"
        )


def print_dlts():
    print(f"dlt {{number={DLT_USER0}}}{{name=USER0}}{{display=PicoShark LDCN}}")


def wait_for_stream_start(ser):
    """Discard bytes until the firmware's PCAP global header has gone by.

    Returns any bytes that arrived after the header.
    """
    buf = bytearray()
    deadline = time.monotonic() + HEADER_TIMEOUT_S
    while time.monotonic() < deadline:
        buf += ser.read(ser.in_waiting or 1)
        at = buf.find(PCAP_GLOBAL_HEADER)
        if at >= 0:
            return buf[at + len(PCAP_GLOBAL_HEADER):]
        # Keep only enough tail to match a header split across reads.
        del buf[: max(0, len(buf) - (len(PCAP_GLOBAL_HEADER) - 1))]
    fail(
        "the sniffer did not start a capture stream. "
        "Check that the firmware is current and the port is not open elsewhere."
    )


def capture(device, fifo_path):
    try:
        import serial
    except ImportError:
        fail("pyserial is not installed. Install it with: pip install pyserial")

    stopping = False

    def stop(_signum, _frame):
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)

    try:
        # Baud rate is meaningless for USB CDC; pyserial opens the port raw.
        ser = serial.Serial(device, timeout=0.2)
    except serial.SerialException as err:
        fail(f"cannot open {device}: {err}")

    with ser, open(fifo_path, "wb", buffering=0) as fifo:
        try:
            fifo.write(PCAP_GLOBAL_HEADER)

            # Opening the port makes the firmware start streaming at once.
            # Let that settle, drop it, then ask for a stream whose start we
            # can find unambiguously.
            time.sleep(0.2)
            ser.reset_input_buffer()
            ser.write(START_COMMAND)
            ser.flush()
            buf = wait_for_stream_start(ser)

            clock_offset_us = None
            while not stopping:
                while len(buf) >= RECORD_HEADER.size:
                    sec, usec, incl_len, orig_len = RECORD_HEADER.unpack_from(buf)
                    if incl_len > MAX_RECORD_PAYLOAD or incl_len != orig_len:
                        fail("capture stream out of step; restart the capture")
                    end = RECORD_HEADER.size + incl_len
                    if len(buf) < end:
                        break
                    device_us = sec * 1_000_000 + usec
                    if clock_offset_us is None:
                        clock_offset_us = time.time_ns() // 1000 - device_us
                    wall_us = device_us + clock_offset_us
                    fifo.write(
                        RECORD_HEADER.pack(
                            wall_us // 1_000_000,
                            wall_us % 1_000_000,
                            incl_len,
                            orig_len,
                        )
                        + buf[RECORD_HEADER.size:end]
                    )
                    del buf[:end]
                buf += ser.read(ser.in_waiting or 1)
        except BrokenPipeError:
            pass  # Wireshark closed the capture
        except serial.SerialException as err:
            fail(f"lost {device}: {err}")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--extcap-interfaces", action="store_true")
    parser.add_argument("--extcap-dlts", action="store_true")
    parser.add_argument("--extcap-config", action="store_true")
    parser.add_argument("--extcap-interface")
    parser.add_argument("--extcap-version")
    parser.add_argument("--extcap-capture-filter")
    parser.add_argument("--capture", action="store_true")
    parser.add_argument("--fifo")
    args, _unknown = parser.parse_known_args()

    if args.extcap_interfaces:
        print_interfaces()
    elif args.extcap_dlts:
        print_dlts()
    elif args.extcap_config:
        pass  # no options yet
    elif args.capture:
        interface = args.extcap_interface or ""
        if not interface.startswith(INTERFACE_PREFIX) or not args.fifo:
            fail("capture needs --extcap-interface picoshark:<port> and --fifo")
        capture(interface[len(INTERFACE_PREFIX):], args.fifo)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
