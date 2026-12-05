# LDCN Decoder Specification

This is the reference for how PicoShark reads LDCN, the Logosol Distributed Control Network: what the bytes on the wire mean, how the firmware cuts them into packets, and how the Wireshark dissector (`dissector/ldcn.lua`) decodes them. The firmware and the dissector are written to this document. When they disagree with it, one of them has a bug.

LDCN has a property that shapes everything here: **a reply does not describe itself.** It carries no header, no sender address and no length. What a reply means depends on what the host said earlier. A decoder therefore cannot work packet by packet. It has to follow the conversation.

## 0. Sources and how far to trust them

Each fact carries a tag.

| Tag | Source | Trust |
|---|---|---|
| [DS] | Logosol datasheets: LS-231SE servo drive (Doc 712231004 Rev A), LS-773 network I/O node (Doc 712773001 Rev B), LS-2310g2 supervisor (Doc 710231005 Rev D), LS-832RL USB converter (Doc 711830008 Rev B) | Authoritative |
| [VU] | Traffic the vendor's LDCN Utility (1.5.2.0) is known to send, from static analysis of the program | Real, but not confirmed on a bench |
| [HW] | Read from real hardware | Observed |
| [INF] | Reasoning in this document | Heuristic |

When [DS] and [VU] disagree, decode both. A capture taken while the vendor's utility is running contains traffic the datasheets forbid. The dissector marks it "undocumented", never "malformed".

## 1. The bus

1. LDCN is full-duplex, four-wire RS-485, multidrop [DS]. The host transmits commands on one pair. Every node transmits its replies on a second pair, shared by all nodes.
2. Characters are 8 data bits, no parity, 1 stop bit, least significant bit first [DS].
3. The protocol is strictly master and slave [DS]. The host sends one command; the addressed node acts on it at the end of its 51.2 µs servo cycle and replies. The host normally waits for that reply before sending again.
4. Multi-byte values are little-endian [DS].

### Connector

Network connectors are 8-pin RJ-45, wired straight through from node to node [DS]. Signal names are from the node's point of view, so "transmit" is the reply pair.

| Pin | Signal | Carries |
|---|---|---|
| 1 | +5 V on a node's HOST jack; not connected on its SLAVE jack | Power for an adapter. Not a bus signal |
| 2 | GND | Interface ground |
| 3 | +Tx | Replies, positive line |
| 4 | −Tx | Replies, negative line |
| 5 | −Rx | Commands, negative line |
| 6 | +Rx | Commands, positive line |
| 7, 8 | −A, +A | Address daisy chain between neighbouring nodes |

The LS-832RL converter's drawing states the direction outright: pins 3 and 4 are "from LDCN", pins 5 and 6 are "to LDCN" [DS]. The LS-2310g2 manual labels its 14-pin CN4 connector the other way round, which reads as the same lines named from the far end [INF].

The address lines matter to a tap. After a reset every node has address 0, and a node only answers at address 0 once its upstream neighbour has been given an address and has enabled it through pins 7 and 8. A tap must pass all eight pins through.

### Baud rate

1. After power-up or reset the rate is 19200 [DS].
2. The host changes it with Set Baud Rate (command byte 0x1A, one data byte, the divisor). No node replies. Every node switches at once, and the next command arrives at the new rate.
3. Hard Reset returns every node it reaches to 19200 [DS].

| Baud | Divisor | Source |
|---:|---|---|
| 9600 | 0x81 | [DS] divisor table only; the stated range starts at 19200 |
| 19200 | 0x3F | [DS] |
| 38400 | 0x82 | [VU] |
| 57600 | 0x14 | [DS] |
| 115200 | 0x0A | [DS] |
| 125000 | 0x27 | [DS] |
| 230400 | 0x15 | [VU] |
| 250000 | 0x13 | [VU] |
| 312500 | 0x0F | [DS] |
| 460800 | 0x85 | [VU] |
| 500000 | 0x09 | [VU] |
| 625000 | 0x07 | [DS] |
| 921600 | 0x06 | [VU] |
| 1250000 | 0x03 | [DS], the datasheet maximum |
| 2500000 | 0x01 | [VU] |

## 2. Command packet (host → node)

```
+------+---------+---------+----------------+----------+
| 0xAA | address | cmdbyte | data[0..15]    | checksum |
+------+---------+---------+----------------+----------+
cmdbyte  = (ndata << 4) | code
checksum = (address + cmdbyte + sum(data)) & 0xFF        the 0xAA header is excluded
length   = 4 + ndata                                     4 to 19 bytes
```

## 3. Reply packet (node → host)

```
+--------+----------------------------+----------+
| status | items (0..N bytes)         | checksum |
+--------+----------------------------+----------+
checksum = (status + sum(items)) & 0xFF
```

1. The items are whichever status items the host selected for that node (section 5), in ascending bit order (section 8).
2. After power-up or Hard Reset no items are selected, so a reply is two bytes [DS].

## 4. What the firmware does

The firmware listens to each pair with its own receiver and never mixes them. Channel 0 is the command pair; channel 1 is the reply pair.

### Commands (channel 0)

1. Hunt for 0xAA. Read the address and command byte; the upper nibble of the command byte fixes the length; check the checksum.
2. 0xAA is also a legal address, data or checksum value. `AA 0A 2E 72 00 AA` is a valid command whose checksum happens to be 0xAA. So a candidate that fails its checksum may never have been a command at all. The firmware reports it with the bad-checksum flag, then hunts for a header among the bytes after the candidate's first, and so regains step without help.
3. A candidate that stops arriving for 100 ms is reported as truncated, and hunted through in the same way.

### Replies (channel 1)

A reply has no header and no length, so the firmware uses bus timing. A reply begins with the first byte on the reply pair and ends when either:

1. the host starts its next command, or
2. the reply pair has been quiet for three character times plus 1 ms.

This relies on the host waiting for each reply (section 1). A host that sends commands without waiting would have replies attributed to the wrong command.

The firmware checks the reply's last byte against the sum of the others and flags a mismatch. It does not interpret the items.

### Following the baud rate

The firmware switches both receivers when it sees a good Set Baud Rate, at any address, with a divisor from the table in section 1. The datasheets allow the command only to a group, but the vendor's utility also sends it node by node before changing its own rate [VU]; following the first one leaves the sniffer at the rate the host is about to use. It returns to 19200 on a good Hard Reset sent to a group address.

The firmware can only follow changes it witnesses. Attached to a bus already running at another rate, it captures nothing until the host resets the network.

### Capture records

Each PCAP packet (link type 147, `DLT_USER0`) holds one record:

| Offset | Field | Meaning |
|---|---|---|
| 0 | type | 0 command, 1 reply, 2 loss notice |
| 1 | channel | 0 or 1 |
| 2 | flags | 0x01 bad checksum, 0x04 truncated command, 0x08 a byte arrived with a bad stop bit, 0x10 reply longer than 128 bytes (tail lost) |
| 3… | bytes | exactly as seen on the wire; for a loss notice, a 32-bit little-endian count of records lost |

A loss notice appears where the sniffer had to discard records because the host was reading too slowly. A gap in a capture is therefore never silent.

## 5. Who replies, and with what

| Situation | Reply |
|---|---|
| Address is a node's individual address | Yes |
| Address is a group (0x80–0xFF) that has a leader | Only the leader replies [DS] |
| Address is a group with no leader | None [DS] |
| Hard Reset, any address | None [DS] |
| Set Baud Rate | None in correct use, because it goes to a group with no leader [DS] |
| Address 0x00 | Only the one unaddressed node currently enabled by the address daisy chain [DS] |

What the reply contains:

1. Read Status with mask M: the items in M, for this reply only. The node's defined mask is unchanged [DS].
2. Define Status with mask M: sets the node's defined mask to M. The datasheets do not say whether this same reply already uses M, so a decoder tries the new mask and then the old one [INF].
3. Any other command: the items in the node's defined mask [DS].
4. Some extended sub-commands reply in their own shape (section 9).

0xFF is the default group, not a broadcast address. Hard Reset is the one command that reaches every node at 0xFF whatever group it is in [DS].

## 6. Identifying devices

The status item "device type and version" is two bytes: type, then version [DS]. It is the same item bit (0x20) on every device class, so `AA a 13 20 ck` identifies any node.

| Type | Version | Device | Commands | Status items |
|---|---|---|---|---|
| 0 | 20–29 [DS]; the vendor utility accepts 20–39 [VU]; 21 seen [HW] | LS-231SE servo drive | servo (7.2) | servo (8.1), 16-bit mask |
| 2 | 50 [DS] | LS-773 network I/O node | I/O (7.3) | I/O (8.2), 8-bit mask |
| 2 | 52 [HW] | SK-2310g2 / LS-2310g2 supervisor | I/O (7.3) | I/O (8.2), with supervisor bit names (10.3) |
| 2 | 40 [DS] | CNC-MPG-2317 handwheel pendant | I/O (7.3) | pendant (8.3) |
| 2 | above 54 | Newer I/O firmware | I/O | short format [VU] (8.2) |
| 3 | | Stepper | [VU] only | not covered |
| 0x5A, 0x5B | | "Drive type 90", "Analog servo type 91" | [VU] only | not covered |

Three different devices report type 2. Only the version byte tells them apart.

The LS-2315 spindle drive has LDCN connectors, but its datasheet defines no command set [DS].

Until a node has been identified, the meaning of command codes 0x0, 0x4–0x9 and 0xB–0xD is unknown, and so is the width of its mask. The dissector shows both readings of such a command.

## 7. Commands

### 7.1 Every device

| Code | Command byte | Name | Data |
|---|---|---|---|
| 0x1 | 0x21 | Set Address | `[0]` new individual address, 0x01–0x7F. `[1]` group: with bit 7 set, the node is a member of that group; with bit 7 clear, it is the **leader** of group `byte \| 0x80` [DS]. `AA 00 21 01 70 92` makes node 1 the leader of group 0xF0 |
| 0x2 | 0x12 or 0x22 | Define Status | item mask, 1 byte (I/O) or 2 bytes (servo) |
| 0x3 | 0x13 or 0x23 | Read Status | item mask, for this reply only |
| 0xA | 0x1A | Set Baud Rate | `[0]` divisor (section 1) |
| 0xE | 0x0E | Nop | none; the node returns its defined status |
| 0xF | 0x0F | Hard Reset | none; no reply |

### 7.2 LS-231SE servo drive

| Code | Command byte | Name | Data |
|---|---|---|---|
| 0x0 | 0x00 | Reset Position | none [DS]. The vendor also sends 0x10 with one byte [VU] |
| 0x4 | 0x14–0xF4 | Load Trajectory | `[0]` control, then optional fields (below) |
| 0x5 | 0x05 | Start Motion | none |
| 0x6 | 0xE6 | Set Gain | 14 bytes: KP u16, KD u16, KI u16, IL u16, output limit u8, current limit u8, position error limit u16, servo rate divisor u8 (tick = divisor × 51.2 µs), byte 13 "not used" in the datasheet, deadband compensation in vendor traffic |
| 0x7 | 0x17 or 0x57 | Stop Motor | `[0]` control; `[1..4]` int32 position if bit 4 |
| 0x8 | 0x18 or 0x38 | I/O Control | `[0]` control; `[1..2]` u16 path clock if bit 6. The vendor also sends 0x48 and 0x58 [VU] |
| 0x9 | 0x19 | Set Homing Mode | `[0]` control |
| 0xB | 0x0B | Clear Sticky Bits | none |
| 0xC | 0x0C | Save Current Position as Home | none |
| 0xD | 0x0D–0xED | Add Path Points | no data starts path mode. Otherwise n/2 points, each an int16 in 8.8 fixed point |
| 0xE | 0x1E–0xFE | Extended | `[0]` sub-command (section 9) |

**Load Trajectory control byte** [DS]

| Bit | Meaning |
|---|---|
| 0 | position field present, int32 counts |
| 1 | velocity field present, int32, counts per tick × 65536, magnitude only |
| 2 | acceleration field present, int32, same scaling |
| 3 | PWM field present, 1 or 2 bytes |
| 4 | 1 = position servo mode, 0 = PWM mode |
| 5 | 1 = velocity profile, 0 = trapezoidal |
| 6 | 1 = reverse |
| 7 | start motion now |

The fields follow the control byte in the order position, velocity, acceleration, PWM, each present only if its bit is set. Nothing says whether PWM is one byte or two; it is whatever is left: `pwm_len = ndata − 1 − 4 × (b0 + b1 + b2)`. The datasheet prints this command byte as "0xn5". That is a misprint; every example in it uses 0xn4.

**Stop Motor control** [DS]: bit 0 amplifier enable, 1 motor off, 2 stop abruptly, 3 stop smoothly, 4 stop at position (four more bytes), 5–7 zero. The vendor sets bit 6 "disable safety" and bit 7 "disable motion lock" [VU].

**I/O Control** [DS]: bit 0 brake manual, bit 1 brake on, bit 6 set path clock (u16 × 51.2 µs follows), other bits zero. The vendor also uses bits 4, 5 and 7 with extra data [VU].

**Set Homing Mode** [DS]: bit 0 capture on limit 1, 1 limit 2, 2 motor off on home, 3 index, 4 stop abruptly, 5 stop smoothly, 6 on position error, 7 on current limit.

### 7.3 I/O nodes (LS-773, SK-2310g2, CNC-MPG-2317)

| Code | Command byte | Name | Data |
|---|---|---|---|
| 0x4 | 0x24 | Set PWM | PWM1, PWM2. 255 is off, 0 is 100% |
| 0x5 | 0x05 | Synch Output | none; applies values stored by Set Synch Output |
| 0x6 | 0x26 | Set Output | output byte 0, output byte 1 (byte 1 is ignored by the LS-773) |
| 0x7 | 0x47 | Set Synch Output | outputs, 0x00, PWM1, PWM2 |
| 0x8 | 0x18 | Set Timer Mode | bit 0 enable, bit 1 counter (1) or timer (0), bits 5–4 prescaler 1, 2, 4, 8 |
| 0xC | 0x0C | Synch Input | none; latches inputs and counter for items 6 and 7 |
| 0x0 | 0x20 | Set Direction | vendor only [VU]; the LS-773 datasheet calls code 0x0 unused |
| 0xE | 0x1E | Extended | vendor only: `1E FF` reads a sub-version, 6-byte reply [VU] |

Codes 0x9, 0xB and 0xD are unused [DS].

## 8. Status items

### 8.1 LS-231SE (16-bit mask)

| Bit | Mask | Item | Bytes | Type |
|---|---|---|---|---|
| 0 | 0x0001 | position | 4 | int32 counts |
| 1 | 0x0002 | A/D value | 1 | u8 |
| 2 | 0x0004 | velocity | 2 | int16, counts per servo tick |
| 3 | 0x0008 | auxiliary status | 1 | bit field (10.2) |
| 4 | 0x0010 | home position | 4 | int32 |
| 5 | 0x0020 | device type, version | 2 | u8, u8 |
| 6 | 0x0040 | position error | 2 | int16 |
| 7 | 0x0080 | path points in buffer | 1 | u8 |
| 8 | 0x0100 | digital inputs | 2 | u16 bit field |
| 9 | 0x0200 | analog inputs | 2 | |
| 10 | 0x0400 | latch count and two latched positions | 9 | [VU]; "reserved" in the datasheet |
| 11 | 0x0800 | fractional path count | 1 | [VU]; "reserved" in the datasheet |
| 12 | 0x1000 | watchdog | 2 | u16 × 8.192 ms; 0xFFFF off, 0 expired |
| 13 | 0x2000 | motor position and error | 6 | int32 + int16 [INF] |
| 14 | 0x4000 | reserved | 0 | |
| 15 | 0x8000 | unknown | 2 | [VU] |

The largest reply the datasheet allows is 31 bytes. With the vendor's items it is 43. The vendor's status poll uses mask 0x3BFF, which gives 33-byte replies [VU].

### 8.2 LS-773 and SK-2310g2 (8-bit mask)

| Bit | Item | Bytes |
|---|---|---|
| 0 | input byte 0, input byte 1 | 2 |
| 1 | analog input 0 | 1 |
| 2 | analog input 1 | 1 |
| 3 | analog input 2 | 1 |
| 4 | counter / timer | 4 |
| 5 | device type, version | 2 |
| 6 | inputs latched by Synch Input | 2 |
| 7 | counter latched by Synch Input | 4 |

Mask 0xFF gives a 19-byte reply. An I/O node ignores a second mask byte [VU].

I/O firmware above version 54 uses a short format [VU]: only items 0x01 (1 byte), 0x02 (1 byte) and 0x20 (2 bytes) exist, and the status byte carries input bits 8–15. The dissector does not decode this format yet.

### 8.3 CNC-MPG-2317 pendant

Bit 0 inputs (2 bytes), bit 4 encoder count (4 bytes, signed), bit 5 type and version (2 bytes). The other bits are reserved [DS].

## 9. Extended sub-commands (servo, code 0xE with data)

Data byte 0 is the sub-command. "status" means an ordinary reply (section 5).

| Sub | Data after it | Reply | Meaning | Source |
|---|---|---|---|---|
| 0x00 | limit 1 control, limit 2 control | status | Stop on limits | [DS] |
| 0x01 | | status | Read hall sensors | [DS] |
| 0x02 | | the previous reply, repeated | Repeat last answer | [DS] |
| 0x04 | 0 or 1 | status | Hardware sync off or on | [DS] |
| 0x05 | mode 0–3, timeout | status | Watchdog | [DS] |
| 0x07 | | status | Unknown initialisation step | [VU] |
| 0x09 | u16 | status | Filter test | [VU] |
| 0x0A | int32 | status | Stop deceleration | [VU] |
| 0x10 | u16 | status | Motor error limit | [DS] |
| 0x11 | u16, u16 | status | Feed-forward gains | [VU] |
| 0x13 | 14 bytes | status | PIV gains | [VU] |
| 0x16 | 0 or 1 | status | Unknown | [VU] |
| 0x17 | | 4 bytes | Absolute encoder status | [VU] |
| 0x18 | | 4 bytes | Absolute encoder errors | [VU] |
| 0x19 | command, 0x00 | 2 bytes | Absolute encoder command | [VU] |
| 0x20 | u16 | status | Initialisation current | [VU] |
| 0x30 | 0 or 3 bytes | variable | DSP test | [VU] |
| 0x52 | u16 address | variable | DSP RAM read | [VU] |
| 0x54 | | variable | Read I/O configuration | [VU] |
| 0x57 | 0x0F, u16 | status | Unknown write | [VU] |
| 0x72 | index | `status lo hi checksum` | EEPROM word read | [VU] |
| 0x77 | index, u16 | status | EEPROM word write | [VU] |
| 0x82 | 1 or 2 | status | Master / slave mode | [VU] |
| 0x83 | | status | Overcurrent counter | [VU] |
| 0x84 | | variable | Unknown | [VU] |
| 0x85 | 0 or 1 | status | PVT / PVAT select | [VU] |
| 0x88 | int32 or 12 bytes | status | Deceleration | [VU] |
| 0x90 | index, u16 | status | Indexed DSP parameter | [VU] |
| 0xA8 | 1–4 bytes | variable | Data logger | [VU] |
| 0xFF | | 6 bytes | Sub-version | [VU] |

Fixed and variable replies replace the defined items. Their payload is shown raw.

## 10. Bit fields

### 10.1 LS-231SE status byte [DS]

| Bit | Name |
|---|---|
| 0 | move done |
| 1 | checksum error in the command just received |
| 2 | current limit (sticky) |
| 3 | power on |
| 4 | position error (sticky) |
| 5 | home source |
| 6 | limit 2 |
| 7 | home in progress |

### 10.2 LS-231SE auxiliary status [DS]

Bit 0 index, 1 position wrap (sticky), 2 servo on, 3 acceleration done, 4 slew done, 5 servo overrun (sticky), 6 path mode, 7 undefined.

### 10.3 I/O status byte, inputs and outputs

1. LS-773 and SK-2310g2 status byte: only bit 1, checksum error, is defined [DS].
2. CNC-MPG-2317 status byte: bit 0 MPG enabled, 1 checksum error, 2 host-acknowledge echo, 3 encoder wrap [DS].
3. LS-773 inputs: byte 0 is IN7..IN0. Byte 1 bit 0 is IN8, bit 1 IN9, bit 7 "output shorted" [DS].
4. SK-2310g2 input byte 0: bit 0 program run, 1 program stop, 2 spindle off, 3 spindle fault, 4 spindle at speed, 5 air pressure, 6 measure switch, 7 tool changer closed [DS].
5. SK-2310g2 input byte 1: bit 0 At Home, 1 Test Mode, 2 Servo Fault, bits 7–3 a diagnostic code [DS].
6. SK-2310g2 output byte 0: bit 0 program running lamp, 1 program stopped lamp, 2 spindle on, 3 spindle direction, 4 spindle DC brake, 5 tool clamp, 6 spindle motor cooling, 7 tool cooling [DS].
7. SK-2310g2 output byte 1: bit 0 tool changer unlock, 1 cover lock, 2 home enable, 3 test mode inhibit, 4 safety link bridge, 5 general purpose, 6 reserved, 7 system lock [DS].
8. Spindle on (byte 0 bit 2) and safety link bridge (byte 1 bit 4) must never be set together [DS]. The dissector raises a warning if a command does so.

### 10.4 SK-2310g2 diagnostic code (input byte 1, bits 7–3) [DS]

| Code | Meaning |
|---|---|
| 0x00 | Power-off delay in progress |
| 0x01 | Initializing |
| 0x02 | Control voltage shorted |
| 0x03 | Output shorted |
| 0x04 | Control voltage low (below 18 V) |
| 0x05 | Home or Test Mode switch malfunction |
| 0x06 | Power-up Home error |
| 0x07 | Power-up Test Mode error |
| 0x08 | System locked |
| 0x09 | Watchdog stop |
| 0x0A | Safety link error |
| 0x0B | Cover open, spindle not stopped |
| 0x0C | Cover open, not At Home |
| 0x0D | Cover open, Test Mode without Acknowledge |
| 0x0E | Cover contact fault |
| 0x0F | Limit switch stop |
| 0x10 | Emergency stop |
| 0x11 | Emergency stop contact malfunction, or monitor loop open after an emergency stop |
| 0x12 | Busy |
| 0x13 | Motor supply under-voltage |
| 0x14–0x17 | Ready to power |
| 0x18–0x1B | Test Mode |
| 0x1C–0x1E | At Home, spindle stopped |
| 0x1F | Running, covers 1 and 2 closed |

For 0x14 to 0x1F, bit 0 means cover 1 is closed and bit 1 means cover 2 is closed. The vendor's utility shows different wording for 0x0A, 0x11 and 0x1F; this table follows the manual.

## 11. What the dissector does

### State it keeps

One entry per individual address (0x01–0x7F):

| Field | Set by | Cleared by |
|---|---|---|
| defined mask | Define Status to that address | Hard Reset |
| group, and whether the node leads it | Set Address | Hard Reset |
| device class, model, version | the "device type and version" item in any reply from that node | Hard Reset |
| layout of its last reply | every decoded reply | Hard Reset |

Wireshark runs a dissector over the capture once in order, and again on any packet the user clicks, in any order. The state above is only right when packets arrive in capture order. So the dissector advances it on the first pass only, and saves under each frame number what that frame needs to be displayed again.

### Algorithm

```
on a command with a good checksum:
    Hard Reset:
        to group 0xFF: forget every node
        to another group: forget the nodes in it
        to one address: forget that node
        expect no reply
    Set Address:
        create or re-address the node; record its group and whether it leads
        expect a reply with no items from the new address
    otherwise find the node that will answer:
        an individual address answers for itself
        a group is answered by its leader, if it has one
        nobody: expect no reply
    then:
        Read Status:    expect its mask, once
        Define Status:  store the mask; expect the new mask, else the old one
        Extended:       expect the shape in section 9
        anything else:  expect the node's defined mask

on a reply:
    take the expectation left by the last command, and clear it
    for each candidate mask, and each device class the node could be:
        if the item sizes add up to this reply's length, decode with it
    if an identity item is present, record the node's class, model and version
    remember this layout for "repeat last answer"

on a loss notice:
    clear the expectation; the command that explains the next reply may be gone
```

A command with a bad checksum changes nothing: a node that receives one does not act on it.

### When the capture starts mid-session

A node's defined mask is unknown until a Define Status or a Hard Reset has been seen. Until then:

1. A reply of exactly two bytes means no items are defined. The dissector adopts mask 0 and marks it "inferred".
2. Any other reply to an ordinary command is shown as raw bytes, with a note that its layout is unknown.
3. Read Status replies decode normally, because the command carries its own mask.

The surest way to a fully decoded capture is to start it before the host initialises the bus.

A fuller fallback is possible: enumerate the masks whose item sizes add up to the observed length and adopt one if it is unique [INF]. It is rarely unique, so the dissector does not attempt it.

### Not yet decoded

1. The short status format of I/O firmware above version 54 (section 8.2).
2. Payloads of extended sub-commands and their non-standard replies (section 9), beyond naming them.
3. Stepper drives and device types 0x5A and 0x5B.

## 12. Worked examples

Every checksum below has been verified, and `tests/test_dissector.lua` runs most of these through the dissector.

| From | Bytes | Meaning |
|---|---|---|
| host | `AA FF 0F 0E` | Hard Reset, every node. No reply |
| host | `AA 00 21 01 FF 21` | Set Address: the unaddressed node becomes 1, member of group 0xFF |
| node | `09 09` | status 0x09 (move done, power on), no items |
| host | `AA 01 13 20 34` | Read Status, mask 0x20: who are you? |
| node | `09 00 15 1E` | type 0, version 21: an LS-231SE |
| host | `AA 01 22 0D 00 30` | Define Status, mask 0x000D: position, velocity, auxiliary status |
| node | `09 E8 03 00 00 10 00 07 0B` | position 1000, velocity 16, auxiliary 0x07 |
| host | `AA 01 17 05 1D` | Stop Motor: amplifier on, stop abruptly |
| host | `AA 01 E4 9F 00 00 00 00 00 00 00 00 01 00 00 00 00 85` | Load Trajectory, control 0x9F: position 0, velocity 0, acceleration 1, one-byte PWM 0, position servo, start now |
| host | `AA 01 E6 64 00 00 04 00 00 00 00 FF 00 00 08 01 00 57` | Set Gain: KP 100, KD 1024, output limit 255, error limit 2048, rate divisor 1 |
| host | `AA FF 1A 27 40` | Set Baud Rate to 125000. No reply; the sniffer switches |
| host | `AA 06 13 01 1A` | Read Status, mask 0x01, to an I/O node at address 6 |
| node | `00 05 01 06` | inputs: byte 0 = 0x05, byte 1 = 0x01 |
| node | `00 01 00 80 40 FF C0` | reply to mask 0x0F: inputs 0x01 and 0x00, analog 128, 64, 255 |
| host | `AA 01 1E 02 21` | Extended 0x02: repeat last answer |
| host | `AA 0A 2E 72 00 AA` | Extended 0x72, EEPROM word 0, at address 0x0A. The checksum equals the header byte |

## 13. Where the sources disagree

1. Optional reply bytes: the LS-231SE datasheet gives the maximum as 23 in one place and 16 in another. Neither matches its own item table, which adds up to 29. This document follows the item table.
2. Load Trajectory's command byte is printed "0xn5" in the LS-231SE datasheet. It is 0xn4.
3. SK-2310g2 PWM2: the manual's text says PWM2 drives output 4 only when PWM2 is not 0 and output byte 0 bit 3 is set. Its output table puts output 4 at bit 4. Unresolved.
4. LS-231SE status items 10, 11 and 15 are reserved in the datasheet and used by the vendor's utility.
5. Servo version range: 20–29 in the datasheet, 20–39 in the vendor's utility. The dissector treats any type 0 device as an LS-231SE.
6. Set Baud Rate: group-only in the datasheets; the vendor's utility also sends it to single addresses.
