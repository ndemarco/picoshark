-- PicoShark LDCN dissector for Wireshark
--
-- Decodes captures from the PicoShark sniffer (link type DLT_USER0 = 147).
-- The protocol rules implemented here are written up in docs/LDCN_DECODER.md;
-- section numbers in comments refer to that file.
--
-- Each captured packet is one record from the firmware:
--
--   byte 0   record type   0 = command (host → nodes), 1 = reply (node → host),
--                          2 = notice that the sniffer lost records
--   byte 1   channel       0 or 1
--   byte 2   flags         bad checksum 0x01, truncated 0x04, framing 0x08,
--                          overlong 0x10
--   byte 3…  bytes exactly as seen on the wire
--
-- Install as:
--   Linux / macOS:  ~/.local/lib/wireshark/plugins/ldcn.lua
--   Windows:        %APPDATA%\Wireshark\plugins\ldcn.lua
-- then Analyze → Reload Lua Plugins (Ctrl+Shift+L).
--
-- Bit tests use plain arithmetic so the file runs unchanged on every Lua
-- version Wireshark has shipped.

local ldcn = Proto("ldcn", "LDCN (Logosol Distributed Control Network)")

local REC_COMMAND, REC_REPLY, REC_DROPPED = 0, 1, 2
local META = 3   -- bytes of record metadata before the wire bytes

local function has_bit(value, mask)
    return math.floor(value / mask) % 2 == 1
end

-- ── Fields ────────────────────────────────────────────────────────────────────

local RECORD_TYPES = {
    [REC_COMMAND] = "Command",
    [REC_REPLY]   = "Reply",
    [REC_DROPPED] = "Records lost by sniffer",
}

local f_type        = ProtoField.uint8 ("ldcn.type",            "Record Type", base.DEC, RECORD_TYPES)
local f_channel     = ProtoField.uint8 ("ldcn.channel",         "Channel", base.DEC)
local f_flags       = ProtoField.uint8 ("ldcn.flags",           "Flags", base.HEX)
local f_flag_cksum  = ProtoField.bool  ("ldcn.flags.bad_cksum", "Bad Checksum")
local f_flag_trunc  = ProtoField.bool  ("ldcn.flags.truncated", "Truncated")
local f_flag_frame  = ProtoField.bool  ("ldcn.flags.framing",   "Framing Error")
local f_flag_long   = ProtoField.bool  ("ldcn.flags.overlong",  "Overlong")

local f_header      = ProtoField.uint8 ("ldcn.header",          "Header", base.HEX)
local f_address     = ProtoField.uint8 ("ldcn.address",         "Address", base.HEX)
local f_addr_type   = ProtoField.string("ldcn.address.type",    "Address Type")
local f_command     = ProtoField.uint8 ("ldcn.command",         "Command Byte", base.HEX)
local f_code        = ProtoField.uint8 ("ldcn.code",            "Command Code", base.HEX)
local f_cmd_name    = ProtoField.string("ldcn.command.name",    "Command")
local f_data_count  = ProtoField.uint8 ("ldcn.data_count",      "Data Count", base.DEC)
local f_data        = ProtoField.bytes ("ldcn.data",            "Data")
local f_subcommand  = ProtoField.uint8 ("ldcn.subcommand",      "Extended Sub-command", base.HEX)
local f_baud        = ProtoField.uint32("ldcn.baud",            "New Baud Rate", base.DEC)
local f_mask        = ProtoField.uint16("ldcn.mask",            "Status Item Mask", base.HEX)
local f_device      = ProtoField.string("ldcn.device",          "Device")

local f_status      = ProtoField.uint8 ("ldcn.status",          "Status Byte", base.HEX)
local f_items       = ProtoField.bytes ("ldcn.items",           "Status Items")
local f_reply_to    = ProtoField.framenum("ldcn.reply_to",      "In Reply To", base.NONE, frametype.REQUEST)
local f_reply_addr  = ProtoField.uint8 ("ldcn.reply_address",   "Replying Node", base.HEX)
local f_position    = ProtoField.int32 ("ldcn.position",        "Position", base.DEC)
local f_velocity    = ProtoField.int16 ("ldcn.velocity",        "Velocity", base.DEC)
local f_pos_error   = ProtoField.int16 ("ldcn.position_error",  "Position Error", base.DEC)
local f_inputs      = ProtoField.uint16("ldcn.inputs",          "Inputs", base.HEX)
local f_dev_type    = ProtoField.uint8 ("ldcn.device_type",     "Device Type", base.DEC)
local f_dev_version = ProtoField.uint8 ("ldcn.device_version",  "Device Version", base.DEC)

local f_checksum    = ProtoField.uint8 ("ldcn.checksum",        "Checksum", base.HEX)
local f_cksum_ok    = ProtoField.bool  ("ldcn.checksum.valid",  "Checksum Valid")
local f_cksum_exp   = ProtoField.uint8 ("ldcn.checksum.expected", "Expected", base.HEX)

local f_dropped     = ProtoField.uint32("ldcn.dropped",         "Records Lost", base.DEC)

ldcn.fields = {
    f_type, f_channel, f_flags, f_flag_cksum, f_flag_trunc, f_flag_frame, f_flag_long,
    f_header, f_address, f_addr_type, f_command, f_code, f_cmd_name, f_data_count,
    f_data, f_subcommand, f_baud, f_mask, f_device,
    f_status, f_items, f_reply_to, f_reply_addr, f_position, f_velocity, f_pos_error,
    f_inputs, f_dev_type, f_dev_version,
    f_checksum, f_cksum_ok, f_cksum_exp, f_dropped,
}

-- ── Expert info ───────────────────────────────────────────────────────────────

local e_incomplete = ProtoExpert.new("ldcn.expert.incomplete", "Record ends before the packet does",
                                     expert.group.MALFORMED, expert.severity.ERROR)
local e_bad_cksum  = ProtoExpert.new("ldcn.expert.bad_checksum", "Bad checksum",
                                     expert.group.CHECKSUM, expert.severity.WARN)
local e_framing    = ProtoExpert.new("ldcn.expert.framing", "Byte received with a bad stop bit",
                                     expert.group.MALFORMED, expert.severity.WARN)
local e_dropped    = ProtoExpert.new("ldcn.expert.dropped", "The sniffer lost records here",
                                     expert.group.SEQUENCE, expert.severity.WARN)
local e_orphan     = ProtoExpert.new("ldcn.expert.orphan_reply", "No command in this capture explains this reply",
                                     expert.group.SEQUENCE, expert.severity.NOTE)
local e_undecoded  = ProtoExpert.new("ldcn.expert.undecoded", "Reply layout unknown; items shown raw",
                                     expert.group.UNDECODED, expert.severity.NOTE)
local e_vendor     = ProtoExpert.new("ldcn.expert.undocumented", "Not in the datasheets; seen from the vendor's utility",
                                     expert.group.PROTOCOL, expert.severity.NOTE)
local e_unsafe     = ProtoExpert.new("ldcn.expert.unsafe_outputs", "Spindle on and safety link bridge set together",
                                     expert.group.PROTOCOL, expert.severity.WARN)

ldcn.experts = { e_incomplete, e_bad_cksum, e_framing, e_dropped, e_orphan,
                 e_undecoded, e_vendor, e_unsafe }

-- ── Protocol tables ───────────────────────────────────────────────────────────

local SERVO, IO = "servo", "io"

-- Codes whose meaning is the same on every device (spec 7.1).
local GENERIC_COMMANDS = {
    [0x1] = "Set Address",
    [0x2] = "Define Status",
    [0x3] = "Read Status",
    [0xA] = "Set Baud Rate",
    [0xF] = "Hard Reset",
}

-- Codes whose meaning depends on the device class (spec 7.2, 7.3).
local CLASS_COMMANDS = {
    [SERVO] = {
        [0x0] = "Reset Position",
        [0x4] = "Load Trajectory",
        [0x5] = "Start Motion",
        [0x6] = "Set Gain",
        [0x7] = "Stop Motor",
        [0x8] = "I/O Control",
        [0x9] = "Set Homing Mode",
        [0xB] = "Clear Sticky Bits",
        [0xC] = "Save Position as Home",
        [0xD] = "Add Path Points",
    },
    [IO] = {
        [0x0] = "Set Direction",
        [0x4] = "Set PWM",
        [0x5] = "Synch Output",
        [0x6] = "Set Output",
        [0x7] = "Set Synch Output",
        [0x8] = "Set Timer Mode",
        [0xC] = "Synch Input",
    },
}

-- Set Baud Rate divisor → rate (spec 1). The second group is sent by the
-- vendor's configuration utility and is absent from the datasheets.
local BAUD_DIVISORS = {
    [0x81] = 9600,   [0x3F] = 19200,  [0x14] = 57600,  [0x0A] = 115200,
    [0x27] = 125000, [0x0F] = 312500, [0x07] = 625000, [0x03] = 1250000,
    [0x82] = 38400,  [0x15] = 230400, [0x13] = 250000, [0x85] = 460800,
    [0x09] = 500000, [0x06] = 921600, [0x01] = 2500000,
}

-- Status items, in the order they appear in a reply (spec 8). `kind` selects
-- the decoder; `vendor` marks items the datasheets call reserved.
local STATUS_ITEMS = {
    [SERVO] = {
        { bit = 0x0001, size = 4, name = "Position",                kind = "position" },
        { bit = 0x0002, size = 1, name = "A/D value",               kind = "u8" },
        { bit = 0x0004, size = 2, name = "Velocity",                kind = "velocity" },
        { bit = 0x0008, size = 1, name = "Auxiliary status",        kind = "aux" },
        { bit = 0x0010, size = 4, name = "Home position",           kind = "i32" },
        { bit = 0x0020, size = 2, name = "Device type and version", kind = "ident" },
        { bit = 0x0040, size = 2, name = "Position error",          kind = "pos_error" },
        { bit = 0x0080, size = 1, name = "Path points in buffer",   kind = "u8" },
        { bit = 0x0100, size = 2, name = "Digital inputs",          kind = "u16hex" },
        { bit = 0x0200, size = 2, name = "Analog inputs",           kind = "raw" },
        { bit = 0x0400, size = 9, name = "Latch count and latched positions", kind = "raw", vendor = true },
        { bit = 0x0800, size = 1, name = "Fractional path count",   kind = "u8", vendor = true },
        { bit = 0x1000, size = 2, name = "Watchdog",                kind = "watchdog" },
        { bit = 0x2000, size = 6, name = "Motor position and error", kind = "motor" },
        { bit = 0x8000, size = 2, name = "Unknown item 15",         kind = "raw", vendor = true },
    },
    [IO] = {
        { bit = 0x01, size = 2, name = "Inputs",                    kind = "inputs" },
        { bit = 0x02, size = 1, name = "Analog input 0",            kind = "u8" },
        { bit = 0x04, size = 1, name = "Analog input 1",            kind = "u8" },
        { bit = 0x08, size = 1, name = "Analog input 2",            kind = "u8" },
        { bit = 0x10, size = 4, name = "Counter / timer",           kind = "u32" },
        { bit = 0x20, size = 2, name = "Device type and version",   kind = "ident" },
        { bit = 0x40, size = 2, name = "Inputs latched by Synch Input",  kind = "u16hex" },
        { bit = 0x80, size = 4, name = "Counter latched by Synch Input", kind = "u32" },
    },
}

-- Extended sub-commands (servo, code 0xE with data; spec 9).
-- reply: nil = normal status reply, a number = that many bytes in total,
-- "repeat" = the previous reply again, "variable" = length not known.
local EXTENDED = {
    [0x00] = { name = "Stop on Limits" },
    [0x01] = { name = "Read Hall Sensors" },
    [0x02] = { name = "Repeat Last Answer", reply = "repeat" },
    [0x04] = { name = "Hardware Sync" },
    [0x05] = { name = "Watchdog" },
    [0x07] = { name = "Unknown init step", vendor = true },
    [0x09] = { name = "Filter Test", vendor = true },
    [0x0A] = { name = "Stop Deceleration", vendor = true },
    [0x10] = { name = "Motor Error Limit" },
    [0x11] = { name = "Feed-forward Gains", vendor = true },
    [0x13] = { name = "PIV Gains", vendor = true },
    [0x16] = { name = "Unknown on/off", vendor = true },
    [0x17] = { name = "Absolute Encoder Status", vendor = true, reply = 4 },
    [0x18] = { name = "Absolute Encoder Errors", vendor = true, reply = 4 },
    [0x19] = { name = "Absolute Encoder Command", vendor = true, reply = 2 },
    [0x20] = { name = "Initialisation Current", vendor = true },
    [0x30] = { name = "DSP Test", vendor = true, reply = "variable" },
    [0x52] = { name = "DSP RAM Read", vendor = true, reply = "variable" },
    [0x54] = { name = "Read I/O Configuration", vendor = true, reply = "variable" },
    [0x57] = { name = "Unknown write", vendor = true },
    [0x72] = { name = "EEPROM Word Read", vendor = true, reply = 4 },
    [0x77] = { name = "EEPROM Word Write", vendor = true },
    [0x82] = { name = "Master/Slave Mode", vendor = true },
    [0x83] = { name = "Overcurrent Counter", vendor = true },
    [0x84] = { name = "Unknown", vendor = true, reply = "variable" },
    [0x85] = { name = "PVT / PVAT Select", vendor = true },
    [0x88] = { name = "Deceleration", vendor = true },
    [0x90] = { name = "Indexed DSP Parameter", vendor = true },
    [0xA8] = { name = "Data Logger", vendor = true, reply = "variable" },
    [0xFF] = { name = "Read Sub-version", vendor = true, reply = 6 },
}

local SERVO_STATUS_BITS = {
    "move done", "checksum error", "current limit", "power on",
    "position error", "home source", "limit 2", "home in progress",
}
local SERVO_AUX_BITS = {
    "index", "position wrap", "servo on", "accel done",
    "slew done", "servo overrun", "path mode", "(undefined)",
}
local MPG_STATUS_BITS = {
    "MPG enabled", "checksum error", "host acknowledge", "encoder wrap",
}
local LOAD_TRAJECTORY_BITS = {
    "position", "velocity", "acceleration", "PWM",
    "position servo mode", "velocity profile", "reverse", "start now",
}
local STOP_MOTOR_BITS = {
    "amplifier enable", "motor off", "stop abruptly", "stop smoothly",
    "stop at position", "(bit 5)", "disable safety [vendor]", "disable motion lock [vendor]",
}
local IO_CONTROL_BITS = {
    "brake manual", "brake on", "(bit 2)", "(bit 3)",
    "output word [vendor]", "PWM word [vendor]", "set path clock", "PVT period [vendor]",
}
local HOMING_BITS = {
    "capture on limit 1", "capture on limit 2", "motor off on home", "capture on index",
    "stop abruptly", "stop smoothly", "on position error", "on current limit",
}

-- SK-2310g2 supervisor names (spec 10.3, 10.4).
local SUPERVISOR_INPUTS_0 = {
    "program run", "program stop", "spindle off", "spindle fault",
    "spindle at speed", "air pressure", "measure switch", "tool changer closed",
}
local SUPERVISOR_OUTPUTS_0 = {
    "program running lamp", "program stopped lamp", "spindle on", "spindle direction",
    "spindle DC brake", "tool clamp", "spindle motor cooling", "tool cooling",
}
local SUPERVISOR_OUTPUTS_1 = {
    "tool changer unlock", "cover lock", "home enable", "test mode inhibit",
    "safety link bridge", "general purpose", "(reserved)", "system lock",
}
local SUPERVISOR_DIAGNOSTICS = {
    [0x00] = "Power-off delay in progress",
    [0x01] = "Initializing",
    [0x02] = "Control voltage shorted",
    [0x03] = "Output shorted",
    [0x04] = "Control voltage low (< 18 V)",
    [0x05] = "Home or Test Mode switch malfunction",
    [0x06] = "Power-up Home error",
    [0x07] = "Power-up Test Mode error",
    [0x08] = "System locked",
    [0x09] = "Watchdog stop",
    [0x0A] = "Safety link error",
    [0x0B] = "Cover open, spindle not stopped",
    [0x0C] = "Cover open, not At Home",
    [0x0D] = "Cover open, Test Mode without Acknowledge",
    [0x0E] = "Cover contact fault",
    [0x0F] = "Limit switch stop",
    [0x10] = "Emergency stop",
    [0x11] = "E-stop contact malfunction or monitor loop open after e-stop",
    [0x12] = "Busy",
    [0x13] = "Motor supply under-voltage",
}

local function supervisor_diagnostic(code)
    if SUPERVISOR_DIAGNOSTICS[code] then return SUPERVISOR_DIAGNOSTICS[code] end
    local covers = string.format("cover 1 %s, cover 2 %s",
        has_bit(code, 1) and "closed" or "open", has_bit(code, 2) and "closed" or "open")
    if code <= 0x17 then return "Ready to power (" .. covers .. ")" end
    if code <= 0x1B then return "Test Mode (" .. covers .. ")" end
    if code <= 0x1E then return "At Home, spindle stopped (" .. covers .. ")" end
    return "Running, covers 1 and 2 closed"
end

-- Names of the bits set in `value`, from a table of eight names (bit 0 first).
local function bit_names(value, names)
    local set = {}
    for i = 1, 8 do
        if has_bit(value, 2 ^ (i - 1)) then set[#set + 1] = names[i] end
    end
    if #set == 0 then return "none" end
    return table.concat(set, ", ")
end

-- Device class and model from the "device type and version" item (spec 6).
local function identify(dev_type, version)
    if dev_type == 0 then
        return SERVO, "LS-231SE servo drive"
    elseif dev_type == 2 then
        if version == 50 then return IO, "LS-773 I/O node" end
        if version == 52 then return IO, "SK-2310g2 supervisor" end
        if version == 40 then return IO, "CNC-MPG-2317 pendant" end
        return IO, "I/O node"
    end
    return nil, string.format("Unknown device type %d", dev_type)
end

local function class_label(class)
    if class == SERVO then return "servo drive" end
    if class == IO then return "I/O node" end
    return "unknown device"
end

local function address_type(addr)
    if addr == 0x00 then return "Unaddressed node (after reset)" end
    if addr == 0xFF then return "Default group" end
    if addr >= 0x80 then return "Group" end
    return "Individual"
end

local function command_name(code, data_count, class)
    if code == 0xE then
        return (data_count == 0) and "Nop" or "Extended Command"
    end
    if GENERIC_COMMANDS[code] then return GENERIC_COMMANDS[code] end
    if class then
        return CLASS_COMMANDS[class][code] or string.format("Unknown (0x%X)", code)
    end
    local servo, io = CLASS_COMMANDS[SERVO][code], CLASS_COMMANDS[IO][code]
    if servo and io then return servo .. " (servo) / " .. io .. " (I/O)" end
    return servo or io or string.format("Unknown (0x%X)", code)
end

-- ── Bus model (spec 4, 5, 11) ─────────────────────────────────────────────────
--
-- A reply names neither its sender nor its length. Both follow from what the
-- host said earlier: which node it addressed, and which status items it asked
-- that node to send. The dissector therefore keeps a model of every node and
-- updates it as commands go by.
--
-- Wireshark calls the dissector again whenever a packet is clicked, in any
-- order. The model is only correct when packets are fed in capture order, so
-- it is advanced on the first pass alone, and what each frame needs for
-- display is saved under its frame number.

local nodes          -- individual address → node
local pending        -- what the latest command leads us to expect, or nil
local frame_context  -- frame number → saved decode context
local reset_seen     -- a Hard Reset has gone by, so new nodes start from defaults

local function reset_model()
    nodes, pending, frame_context, reset_seen = {}, nil, {}, false
end
reset_model()

function ldcn.init()
    reset_model()
end

-- A node's defined mask is unknown until a Define Status or a reset is seen.
local function get_node(addr)
    local node = nodes[addr]
    if not node then
        node = { address = addr, mask = reset_seen and 0 or nil, group = 0xFF, leader = false }
        nodes[addr] = node
    end
    return node
end

-- The node that will answer a command sent to `addr`, or nil if none will.
local function resolve(addr)
    if addr >= 0x01 and addr <= 0x7F then return get_node(addr) end
    if addr >= 0x80 then
        for _, node in pairs(nodes) do
            if node.group == addr and node.leader then return node end
        end
    end
    return nil
end

local function mask_from(bytes, first, count)
    local mask = bytes[first] or 0
    if count >= 2 then mask = mask + (bytes[first + 1] or 0) * 256 end
    return mask
end

-- Selected items and their total size for a mask, by device class.
local function layout_for(class, mask)
    local items, total = {}, 0
    for _, item in ipairs(STATUS_ITEMS[class]) do
        if has_bit(mask, item.bit) then
            items[#items + 1] = item
            total = total + item.size
        end
    end
    return items, total
end

-- Advance the model for one good command. Returns the context to save for
-- displaying the command, and sets `pending` for the reply.
local function track_command(frame, addr, cmd_byte, data)
    local code, n = cmd_byte % 16, math.floor(cmd_byte / 16)
    local target = resolve(addr)
    local ctx = { class = target and target.class, model = target and target.model }

    pending = { frame = frame, address = addr, node = target, shape = "status", masks = {} }

    if code == 0xF and n == 0 then                      -- Hard Reset: no reply
        if addr >= 0x80 then
            if addr == 0xFF then
                nodes = {}
            else
                for a, node in pairs(nodes) do
                    if node.group == addr then nodes[a] = nil end
                end
            end
            reset_seen = true
        else
            nodes[addr] = nil
        end
        pending = nil
        return ctx
    end

    if code == 0x1 and n == 2 then                      -- Set Address
        local new_addr, group_byte = data[1], data[2]
        local node = target
        if addr == 0x00 or not node then
            node = { address = new_addr, mask = 0 }
        else
            nodes[addr] = nil
            node.address = new_addr
        end
        node.leader = group_byte < 0x80
        node.group  = (group_byte < 0x80) and (group_byte + 0x80) or group_byte
        nodes[new_addr] = node
        pending.node = node
        pending.address = new_addr
        pending.masks = { node.mask }
        return ctx
    end

    if not target then
        -- Group with no leader, or address 0 outside discovery: nobody answers.
        pending.shape = "none"
        return ctx
    end

    if code == 0x3 and n >= 1 then                      -- Read Status: this reply only
        pending.masks = { mask_from(data, 1, n) }
    elseif code == 0x2 and n >= 1 then                  -- Define Status
        local previous = target.mask
        target.mask = mask_from(data, 1, n)
        -- Whether the reply to Define Status already uses the new mask is
        -- not documented, so both are tried.
        pending.masks = { target.mask, previous }
    elseif code == 0xE and n >= 1 and target.class ~= IO then
        local ext = EXTENDED[data[1]]
        if ext and ext.reply == "repeat" then
            pending.shape = "repeat"
        elseif ext and ext.reply == "variable" then
            pending.shape = "variable"
        elseif ext and ext.reply then
            pending.shape = "fixed"
            pending.fixed = ext.reply
        else
            pending.masks = { target.mask }
        end
    elseif code == 0xE and n >= 1 and data[1] == 0xFF then
        pending.shape = "fixed"                         -- I/O node sub-version read
        pending.fixed = 6
    else
        pending.masks = { target.mask }
    end
    return ctx
end

-- Work out how to read one reply, and learn from it. `bytes` is the reply as
-- a Lua array. Returns the context to save for display.
local function track_reply(bytes, checksum_ok)
    local expect = pending
    pending = nil
    if not expect then return { orphan = true } end

    local node = expect.node
    local ctx = {
        -- A group command is answered by the group's leader
        frame = expect.frame, address = node and node.address or expect.address,
        class = node and node.class, model = node and node.model,
        unexpected = (expect.shape == "none"),
    }
    if not node or not checksum_ok then return ctx end

    local item_bytes = #bytes - 2

    if expect.shape == "repeat" then
        ctx.layout_class, ctx.mask = node.last_class, node.last_mask
        ctx.repeated = true
    elseif expect.shape == "fixed" or expect.shape == "variable" then
        ctx.special = true
    elseif expect.shape == "status" then
        -- Try each candidate mask against each plausible class until the sizes
        -- add up to the reply we actually got.
        local classes = node.class and { node.class } or { SERVO, IO }
        for _, mask in ipairs(expect.masks) do
            if mask and not ctx.mask then
                for _, class in ipairs(classes) do
                    local _, total = layout_for(class, mask)
                    if total == item_bytes then
                        ctx.layout_class, ctx.mask = class, mask
                        break
                    end
                end
            end
        end
        -- Capture began mid-session: a bare status byte still tells us the
        -- node has no items defined.
        if not ctx.mask and item_bytes == 0 and node.mask == nil and #expect.masks == 0 then
            ctx.layout_class, ctx.mask = node.class or IO, 0
            ctx.inferred = true
            node.mask = 0
        end
    end

    if ctx.mask then
        node.last_class, node.last_mask = ctx.layout_class, ctx.mask
        -- The identity item tells us what kind of device this is.
        local offset = 2
        for _, item in ipairs((layout_for(ctx.layout_class, ctx.mask))) do
            if item.kind == "ident" then
                node.dev_type, node.version = bytes[offset], bytes[offset + 1]
                node.class, node.model = identify(node.dev_type, node.version)
                ctx.class, ctx.model = node.class, node.model
            end
            offset = offset + item.size
        end
    end
    ctx.version = node.version
    return ctx
end

-- ── Display helpers ───────────────────────────────────────────────────────────

local function add_checksum(tree, buf, at, expected)
    local received = buf(at, 1):uint()
    local node = tree:add(f_checksum, buf(at, 1))
    local ok = (received == expected)
    node:add(f_cksum_ok, buf(at, 1), ok):set_generated()
    if not ok then
        node:add(f_cksum_exp, buf(at, 1), expected):set_generated()
        node:add_proto_expert_info(e_bad_cksum)
    end
    return ok
end

local function add_text(tree, range, text)
    return tree:add(range, text)
end

local function describe_mask(tree, range, mask, class)
    local node = tree:add_le(f_mask, range)
    if not class then return end
    local names = {}
    for _, item in ipairs((layout_for(class, mask))) do names[#names + 1] = item.name end
    node:append_text("  (" .. (#names > 0 and table.concat(names, ", ") or "no items") .. ")")
end

-- Data bytes of a command, decoded by device class (spec 7).
local function decode_command_data(tree, buf, at, n, code, ctx, pinfo_notes)
    local class, model = ctx.class, ctx.model
    local function range(offset, len) return buf(at + offset, len) end
    local function byte(offset) return buf(at + offset, 1):uint() end

    if code == 0x1 and n == 2 then
        add_text(tree, range(0, 1), string.format("New individual address: 0x%02X", byte(0)))
        local g = byte(1)
        if g >= 0x80 then
            add_text(tree, range(1, 1), string.format("Member of group 0x%02X", g))
        else
            add_text(tree, range(1, 1), string.format("Leader of group 0x%02X", g + 0x80))
        end
        pinfo_notes[#pinfo_notes + 1] = string.format("new address 0x%02X", byte(0))

    elseif (code == 0x2 or code == 0x3) and n >= 1 and n <= 2 then
        describe_mask(tree, range(0, n), buf(at, n):le_uint(), class)
        pinfo_notes[#pinfo_notes + 1] = string.format("mask 0x%0" .. (n * 2) .. "X", buf(at, n):le_uint())

    elseif code == 0xA and n == 1 then
        local baud = BAUD_DIVISORS[byte(0)]
        if baud then
            tree:add(f_baud, range(0, 1), baud):set_generated()
            pinfo_notes[#pinfo_notes + 1] = string.format("%d baud", baud)
        else
            add_text(tree, range(0, 1), string.format("Unknown divisor 0x%02X", byte(0)))
            pinfo_notes[#pinfo_notes + 1] = string.format("unknown divisor 0x%02X", byte(0))
        end

    elseif code == 0xE and n >= 1 and class ~= IO then
        local sub = byte(0)
        local ext = EXTENDED[sub]
        local node = tree:add(f_subcommand, range(0, 1))
        node:append_text("  (" .. (ext and ext.name or "unknown") .. ")")
        if not ext or ext.vendor then node:add_proto_expert_info(e_vendor) end
        pinfo_notes[#pinfo_notes + 1] = ext and ext.name or string.format("sub 0x%02X", sub)

    elseif class == SERVO and code == 0x4 and n >= 1 then          -- Load Trajectory
        local control = byte(0)
        add_text(tree, range(0, 1), "Control: " .. bit_names(control, LOAD_TRAJECTORY_BITS))
        local offset = 1
        local fields = { { 0x01, "Position" }, { 0x02, "Velocity" }, { 0x04, "Acceleration" } }
        for _, field in ipairs(fields) do
            if has_bit(control, field[1]) and offset + 4 <= n then
                local r = range(offset, 4)
                if field[2] == "Position" then
                    tree:add_le(f_position, r)
                else
                    add_text(tree, r, string.format("%s: %d (÷ 65536 counts per tick)", field[2], r:le_int()))
                end
                offset = offset + 4
            end
        end
        if has_bit(control, 0x08) and offset < n and n - offset <= 2 then
            add_text(tree, range(offset, n - offset), string.format("PWM: %d", buf(at + offset, n - offset):le_uint()))
        end

    elseif class == SERVO and code == 0x6 and n == 14 then         -- Set Gain
        local names = { "KP", "KD", "KI", "IL" }
        for i, name in ipairs(names) do
            local r = range((i - 1) * 2, 2)
            add_text(tree, r, string.format("%s: %d", name, r:le_uint()))
        end
        add_text(tree, range(8, 1),  string.format("Output limit: %d", byte(8)))
        add_text(tree, range(9, 1),  string.format("Current limit: %d", byte(9)))
        add_text(tree, range(10, 2), string.format("Position error limit: %d", range(10, 2):le_uint()))
        add_text(tree, range(12, 1), string.format("Servo rate divisor: %d (tick = %.1f µs)", byte(12), byte(12) * 51.2))
        add_text(tree, range(13, 1), string.format("Deadband compensation: %d", byte(13)))

    elseif class == SERVO and code == 0x7 and n >= 1 then          -- Stop Motor
        add_text(tree, range(0, 1), "Control: " .. bit_names(byte(0), STOP_MOTOR_BITS))
        if n >= 5 then tree:add_le(f_position, range(1, 4)) end

    elseif class == SERVO and code == 0x8 and n >= 1 then          -- I/O Control
        add_text(tree, range(0, 1), "Control: " .. bit_names(byte(0), IO_CONTROL_BITS))
        if has_bit(byte(0), 0x40) and n >= 3 then
            local clock = range(1, 2):le_uint()
            add_text(tree, range(1, 2), string.format("Path clock: %d (%.1f µs)", clock, clock * 51.2))
        end

    elseif class == SERVO and code == 0x9 and n == 1 then          -- Set Homing Mode
        add_text(tree, range(0, 1), "Homing: " .. bit_names(byte(0), HOMING_BITS))

    elseif class == SERVO and code == 0xD and n >= 2 then          -- Add Path Points
        add_text(tree, range(0, n), string.format("%d path points", math.floor(n / 2)))

    elseif class == IO and code == 0x4 and n == 2 then             -- Set PWM
        add_text(tree, range(0, 1), string.format("PWM1: %d (255 = off, 0 = 100%%)", byte(0)))
        add_text(tree, range(1, 1), string.format("PWM2: %d", byte(1)))

    elseif class == IO and (code == 0x6 or code == 0x7) and n >= 2 then   -- Set (Synch) Output
        local out0, out1 = byte(0), byte(1)
        if model == "SK-2310g2 supervisor" then
            add_text(tree, range(0, 1), "Outputs 0: " .. bit_names(out0, SUPERVISOR_OUTPUTS_0))
            add_text(tree, range(1, 1), "Outputs 1: " .. bit_names(out1, SUPERVISOR_OUTPUTS_1))
            if has_bit(out0, 0x04) and has_bit(out1, 0x10) then
                tree:add_proto_expert_info(e_unsafe)
            end
        else
            add_text(tree, range(0, 1), string.format("Output byte 0: 0x%02X", out0))
            add_text(tree, range(1, 1), string.format("Output byte 1: 0x%02X", out1))
        end
        if code == 0x7 and n == 4 then
            add_text(tree, range(2, 1), string.format("PWM1: %d", byte(2)))
            add_text(tree, range(3, 1), string.format("PWM2: %d", byte(3)))
        end

    elseif class == IO and code == 0x8 and n == 1 then             -- Set Timer Mode
        local mode = byte(0)
        add_text(tree, range(0, 1), string.format("%s, %s, prescaler %d",
            has_bit(mode, 0x01) and "enabled" or "disabled",
            has_bit(mode, 0x02) and "counter" or "timer",
            2 ^ (math.floor(mode / 16) % 4)))
    end
end

-- One status item, decoded (spec 8, 10).
local function decode_item(tree, range, item, ctx, notes)
    local kind = item.kind
    local node
    if kind == "position" then
        node = tree:add_le(f_position, range)
        notes[#notes + 1] = string.format("pos %d", range:le_int())
    elseif kind == "velocity" then
        node = tree:add_le(f_velocity, range)
    elseif kind == "pos_error" then
        node = tree:add_le(f_pos_error, range)
    elseif kind == "i32" then
        node = add_text(tree, range, string.format("%s: %d", item.name, range:le_int()))
    elseif kind == "u8" or kind == "u32" then
        node = add_text(tree, range, string.format("%s: %d", item.name, range:le_uint()))
    elseif kind == "u16hex" then
        node = add_text(tree, range, string.format("%s: 0x%04X", item.name, range:le_uint()))
    elseif kind == "aux" then
        node = add_text(tree, range, "Auxiliary status: " .. bit_names(range:uint(), SERVO_AUX_BITS))
    elseif kind == "watchdog" then
        local v = range:le_uint()
        local text = (v == 0xFFFF) and "off" or (v == 0) and "expired" or string.format("%.1f ms", v * 8.192)
        node = add_text(tree, range, "Watchdog: " .. text)
    elseif kind == "motor" then
        node = add_text(tree, range, string.format("Motor position: %d, error: %d",
            range:range(0, 4):le_int(), range:range(4, 2):le_int()))
    elseif kind == "ident" then
        local dev_type, version = range:range(0, 1):uint(), range:range(1, 1):uint()
        local _, model = identify(dev_type, version)
        node = add_text(tree, range, "Device: " .. model)
        node:add(f_dev_type, range:range(0, 1))
        node:add(f_dev_version, range:range(1, 1))
        notes[#notes + 1] = string.format("%s v%d", model, version)
    elseif kind == "inputs" then
        node = tree:add_le(f_inputs, range)
        local in0, in1 = range:range(0, 1):uint(), range:range(1, 1):uint()
        if ctx.model == "SK-2310g2 supervisor" then
            node:add(range:range(0, 1), "Inputs 0: " .. bit_names(in0, SUPERVISOR_INPUTS_0))
            node:add(range:range(1, 1), string.format("At Home: %s, Test Mode: %s, Servo Fault: %s",
                tostring(has_bit(in1, 1)), tostring(has_bit(in1, 2)), tostring(has_bit(in1, 4))))
            local diag = math.floor(in1 / 8)
            node:add(range:range(1, 1), string.format("Diagnostic 0x%02X: %s", diag, supervisor_diagnostic(diag)))
            notes[#notes + 1] = supervisor_diagnostic(diag)
        else
            notes[#notes + 1] = string.format("inputs 0x%04X", range:le_uint())
        end
    else
        node = add_text(tree, range, item.name)
    end
    if item.vendor and node then node:add_proto_expert_info(e_vendor) end
end

-- ── Dissection ────────────────────────────────────────────────────────────────

local function wire_bytes(buf, len)
    local bytes = {}
    for i = META, len - 1 do bytes[#bytes + 1] = buf(i, 1):uint() end
    return bytes
end

local function dissect_command(buf, pinfo, root, len, flags)
    local wire = len - META
    if wire < 4 then
        root:add_proto_expert_info(e_incomplete)
        pinfo.cols.info:set("Command (incomplete)")
        return
    end

    root:add(f_header, buf(META, 1))

    local addr = buf(META + 1, 1):uint()
    local addr_node = root:add(f_address, buf(META + 1, 1))
    addr_node:add(f_addr_type, buf(META + 1, 1), address_type(addr)):set_generated()

    local cmd_byte   = buf(META + 2, 1):uint()
    local code       = cmd_byte % 16
    local data_count = math.floor(cmd_byte / 16)

    local complete = (wire >= 4 + data_count)
    local sum = addr + cmd_byte
    local data = {}
    if complete then
        for i = 0, data_count - 1 do
            data[#data + 1] = buf(META + 3 + i, 1):uint()
            sum = sum + data[#data]
        end
    end
    local checksum_ok = complete and (buf(META + 3 + data_count, 1):uint() == sum % 256)

    -- Advance the bus model once, in capture order, and keep what this frame
    -- needs for display.
    if not pinfo.visited then
        if checksum_ok then
            frame_context[pinfo.number] = track_command(pinfo.number, addr, cmd_byte, data)
        else
            frame_context[pinfo.number] = {}
        end
    end
    local ctx = frame_context[pinfo.number] or {}

    local name = command_name(code, data_count, ctx.class)
    local cmd_node = root:add(f_command, buf(META + 2, 1))
    cmd_node:append_text(string.format("  (%s, %d data bytes)", name, data_count))
    cmd_node:add(f_code, buf(META + 2, 1), code)
    cmd_node:add(f_cmd_name, buf(META + 2, 1), name):set_generated()
    cmd_node:add(f_data_count, buf(META + 2, 1), data_count)
    if ctx.model then
        root:add(f_device, ctx.model):set_generated()
    end

    local info = string.format("→ 0x%02X  %s", addr, name)

    if not complete then
        if wire > 3 then root:add(f_data, buf(META + 3, wire - 3)) end
        root:add_proto_expert_info(e_incomplete)
        pinfo.cols.info:set(info .. "  [incomplete]")
        return
    end

    local notes = {}
    if data_count > 0 then
        local data_node = root:add(f_data, buf(META + 3, data_count))
        decode_command_data(data_node, buf, META + 3, data_count, code, ctx, notes)
    end
    add_checksum(root, buf, META + 3 + data_count, sum % 256)

    if #notes > 0 then info = info .. "  " .. table.concat(notes, ", ") end
    if flags ~= 0 then info = info .. "  [ERR]" end
    pinfo.cols.info:set(info)
end

local function dissect_reply(buf, pinfo, root, len, flags)
    local wire = len - META
    local overlong = has_bit(flags, 0x10)

    local bytes = wire_bytes(buf, len)
    local sum = 0
    for i = 1, wire - 1 do sum = sum + bytes[i] end
    local checksum_ok = (wire >= 2) and not overlong and (bytes[wire] == sum % 256)

    if not pinfo.visited then
        frame_context[pinfo.number] = track_reply(bytes, checksum_ok)
    end
    local ctx = frame_context[pinfo.number] or { orphan = true }

    if ctx.orphan then
        root:add_proto_expert_info(e_orphan)
    else
        root:add(f_reply_to, ctx.frame):set_generated()
        root:add(f_reply_addr, ctx.address):set_generated()
        if ctx.model then root:add(f_device, ctx.model):set_generated() end
        if ctx.unexpected then root:add_proto_expert_info(e_orphan) end
    end

    if wire < 1 then
        root:add_proto_expert_info(e_incomplete)
        pinfo.cols.info:set("Reply (empty)")
        return
    end

    local status = bytes[1]
    local status_node = root:add(f_status, buf(META, 1))
    local status_names = { "(bit 0)", "checksum error", "(bit 2)", "(bit 3)", "(bit 4)", "(bit 5)", "(bit 6)", "(bit 7)" }
    if ctx.class == SERVO then
        status_names = SERVO_STATUS_BITS
    elseif ctx.model == "CNC-MPG-2317 pendant" then
        status_names = { MPG_STATUS_BITS[1], MPG_STATUS_BITS[2], MPG_STATUS_BITS[3], MPG_STATUS_BITS[4],
                         "(bit 4)", "(bit 5)", "(bit 6)", "(bit 7)" }
    end
    status_node:append_text("  (" .. bit_names(status, status_names) .. ")")

    local info
    if ctx.orphan then
        info = string.format("← ?     status 0x%02X", status)
    else
        info = string.format("← 0x%02X  status 0x%02X", ctx.address, status)
    end

    if wire < 2 then
        root:add_proto_expert_info(e_incomplete)
        pinfo.cols.info:set(info .. "  [incomplete]")
        return
    end

    local item_bytes = wire - 2
    local notes = {}
    if item_bytes > 0 then
        local items_node = root:add(f_items, buf(META + 1, item_bytes))
        if ctx.mask then
            local offset = META + 1
            for _, item in ipairs((layout_for(ctx.layout_class, ctx.mask))) do
                decode_item(items_node, buf(offset, item.size), item, ctx, notes)
                offset = offset + item.size
            end
        else
            if not ctx.special then items_node:add_proto_expert_info(e_undecoded) end
            notes[#notes + 1] = string.format("%d item bytes", item_bytes)
        end
    end
    if ctx.mask then
        local mask_node = root:add(f_mask, ctx.mask):set_generated()
        if ctx.inferred then mask_node:append_text("  (inferred)") end
        if ctx.repeated then mask_node:append_text("  (repeat of previous reply)") end
    end

    if not overlong then
        add_checksum(root, buf, META + 1 + item_bytes, sum % 256)
    end

    if #notes > 0 then info = info .. "  " .. table.concat(notes, ", ") end
    if flags ~= 0 then info = info .. "  [ERR]" end
    pinfo.cols.info:set(info)
end

function ldcn.dissector(buf, pinfo, tree)
    local len = buf:len()
    if len < META then return end

    pinfo.cols.protocol:set("LDCN")

    local root = tree:add(ldcn, buf(), "LDCN")

    local rec_type = buf(0, 1):uint()
    root:add(f_type, buf(0, 1))
    root:add(f_channel, buf(1, 1))

    local flags = buf(2, 1):uint()
    local flags_node = root:add(f_flags, buf(2, 1))
    flags_node:add(f_flag_cksum, buf(2, 1), has_bit(flags, 0x01))
    flags_node:add(f_flag_trunc, buf(2, 1), has_bit(flags, 0x04))
    flags_node:add(f_flag_frame, buf(2, 1), has_bit(flags, 0x08))
    flags_node:add(f_flag_long,  buf(2, 1), has_bit(flags, 0x10))
    if has_bit(flags, 0x08) then
        flags_node:add_proto_expert_info(e_framing)
    end

    if rec_type == REC_COMMAND then
        dissect_command(buf, pinfo, root, len, flags)
    elseif rec_type == REC_REPLY then
        dissect_reply(buf, pinfo, root, len, flags)
    elseif rec_type == REC_DROPPED and len >= META + 4 then
        local lost = buf(META, 4):le_uint()
        root:add_le(f_dropped, buf(META, 4)):add_proto_expert_info(e_dropped)
        pinfo.cols.info:set(string.format("Sniffer lost %d records here", lost))
        -- Commands may be among the lost records, so what we believed about
        -- the next reply no longer holds.
        if not pinfo.visited then pending = nil end
    else
        pinfo.cols.info:set(string.format("Unknown record type %d", rec_type))
    end
end

-- ── Registration ──────────────────────────────────────────────────────────────

DissectorTable.get("wtap_encap"):add(wtap.USER0, ldcn)
