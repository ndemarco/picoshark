-- Tests for dissector/ldcn.lua, run outside Wireshark.
--
--   lua tests/test_dissector.lua            (from the repository root)
--
-- A small stand-in for the parts of Wireshark's Lua API the dissector uses is
-- defined below. It records what the dissector would have shown, so the tests
-- can check the reply pairing and per-address decoding against known traffic.
-- It does not prove the file loads in Wireshark itself; only Wireshark can.

-- ── Stand-in Wireshark API ────────────────────────────────────────────────────

local registered

base      = { DEC = 1, HEX = 2, NONE = 3 }
frametype = { REQUEST = 1 }
expert    = {
    group    = { MALFORMED = 1, CHECKSUM = 2, SEQUENCE = 3, UNDECODED = 4, PROTOCOL = 5 },
    severity = { ERROR = 1, WARN = 2, NOTE = 3 },
}
wtap = { USER0 = 45 }

local function field(kind)
    return function(abbr, name, _, strings)
        -- The fourth argument is a value-string table for some field types only
        if type(strings) ~= "table" then strings = nil end
        return { is_field = true, kind = kind, abbr = abbr, name = name, strings = strings }
    end
end
ProtoField = {
    uint8 = field("uint"), uint16 = field("uint"), uint32 = field("uint"),
    int16 = field("int"), int32 = field("int"),
    bool = field("bool"), string = field("string"), bytes = field("bytes"),
    framenum = field("uint"),
}
ProtoExpert = { new = function(abbr, text) return { is_expert = true, abbr = abbr, text = text } end }

function Proto(name, description)
    return { is_proto = true, name = name, description = description }
end

DissectorTable = {
    get = function()
        return { add = function(_, _, proto) registered = proto end }
    end,
}

-- A byte buffer that behaves like a Tvb: buf(offset, length) gives a range.
local function make_range(bytes, offset, length)
    assert(offset >= 0 and offset + length <= #bytes,
           string.format("range %d+%d outside %d bytes", offset, length, #bytes))
    local r = { is_range = true }
    local function le_uint()
        local v = 0
        for i = length, 1, -1 do v = v * 256 + bytes[offset + i] end
        return v
    end
    function r:uint()
        local v = 0
        for i = 1, length do v = v * 256 + bytes[offset + i] end
        return v
    end
    function r:le_uint() return le_uint() end
    function r:le_int()
        local v = le_uint()
        local half = 2 ^ (8 * length - 1)
        if v >= half then v = v - 2 * half end
        return v
    end
    function r:range(o, l) return make_range(bytes, offset + o, l) end
    function r:len() return length end
    function r:hex()
        local parts = {}
        for i = 1, length do parts[i] = string.format("%02X", bytes[offset + i]) end
        return table.concat(parts, " ")
    end
    return r
end

local function make_buf(bytes)
    return setmetatable({ len = function() return #bytes end }, {
        __call = function(_, offset, length)
            if offset == nil then return make_range(bytes, 0, #bytes) end
            return make_range(bytes, offset, length)
        end,
    })
end

-- A tree that writes every added line into `out`.
local function make_tree(out)
    local node = {}
    local function new_line(text)
        out[#out + 1] = text
        local index = #out
        local child = make_tree(out)
        function child:append_text(more) out[index] = out[index] .. more; return self end
        return child
    end
    local function render(little_endian, a, b, c)
        if type(a) == "table" and a.is_range then
            return tostring(b)                                   -- (range, label)
        end
        if type(a) == "table" and a.is_proto then
            return tostring(c)                                   -- (proto, range, label)
        end
        assert(type(a) == "table" and a.is_field, "tree:add needs a field, proto or range")
        local value
        if type(b) == "table" and b.is_range then
            if c ~= nil then
                value = c
            elseif a.kind == "bytes" then
                value = b:hex()
            elseif a.kind == "int" then
                value = little_endian and b:le_int() or b:le_int()
            else
                value = little_endian and b:le_uint() or b:uint()
            end
        else
            value = b                                            -- (field, value)
        end
        if a.strings and a.strings[value] then value = a.strings[value] end
        return string.format("%s: %s", a.name, tostring(value))
    end
    function node:add(a, b, c) return new_line(render(false, a, b, c)) end
    function node:add_le(a, b, c) return new_line(render(true, a, b, c)) end
    function node:set_generated() return self end
    function node:append_text() return self end
    function node:add_proto_expert_info(e)
        assert(type(e) == "table" and e.is_expert, "expert info must be a ProtoExpert")
        out[#out + 1] = "EXPERT: " .. e.abbr
        return self
    end
    return node
end

-- ── Load the dissector ────────────────────────────────────────────────────────

dofile(DISSECTOR_PATH or "dissector/ldcn.lua")
assert(registered, "the dissector did not register itself")

local frames = {}          -- frame number → bytes, for revisits
local frame_number = 0

local function dissect(number, bytes, visited)
    local out, info = {}, nil
    local pinfo = {
        visited = visited, number = number,
        cols = {
            protocol = { set = function() end },
            info = { set = function(_, text) info = text end },
        },
    }
    registered.dissector(make_buf(bytes), pinfo, make_tree(out))
    return info, table.concat(out, "\n")
end

local function record(rec_type, channel, flags, wire)
    local bytes = { rec_type, channel, flags }
    for _, b in ipairs(wire) do bytes[#bytes + 1] = b end
    frame_number = frame_number + 1
    frames[frame_number] = bytes
    return dissect(frame_number, bytes, false)
end

local function host(...)  return record(0, 0, 0, { ... }) end
local function node(...)  return record(1, 1, 0, { ... }) end

local function new_capture()
    registered.init()
    frames, frame_number = {}, 0
end

-- ── Checks ────────────────────────────────────────────────────────────────────

local failures, checks = 0, 0

local function expect(label, text, pattern)
    checks = checks + 1
    if not (text and string.find(text, pattern, 1, true)) then
        failures = failures + 1
        print(string.format("FAIL %s\n  wanted: %s\n  got:    %s", label, pattern, tostring(text)))
    end
end

local function refute(label, text, pattern)
    checks = checks + 1
    if text and string.find(text, pattern, 1, true) then
        failures = failures + 1
        print(string.format("FAIL %s\n  did not want: %s\n  got: %s", label, pattern, text))
    end
end

local info, tree

-- Servo drive: discovery, identification, status items ------------------------
new_capture()

info = host(0xAA, 0xFF, 0x0F, 0x0E)
expect("hard reset", info, "→ 0xFF  Hard Reset")

info, tree = host(0xAA, 0x00, 0x21, 0x01, 0xFF, 0x21)
expect("set address", info, "Set Address  new address 0x01")
expect("set address group", tree, "Member of group 0xFF")

info, tree = node(0x09, 0x09)
expect("reply paired with new address", info, "← 0x01  status 0x09")
expect("reply links to command", tree, "In Reply To: 2")
refute("bare reply is fully decoded", tree, "EXPERT")

info = host(0xAA, 0x01, 0x13, 0x20, 0x34)
expect("read status", info, "Read Status  mask 0x20")

info, tree = node(0x09, 0x00, 0x15, 0x1E)
expect("identity reply", info, "LS-231SE servo drive v21")
expect("identity fields", tree, "Device Version: 21")

info, tree = host(0xAA, 0x01, 0x22, 0x0D, 0x00, 0x30)
expect("define status", info, "Define Status  mask 0x000D")
expect("define status item names", tree, "(Position, Velocity, Auxiliary status)")
expect("class known on command", tree, "Device: LS-231SE servo drive")

local status_frame = frame_number + 1
info, tree = node(0x09, 0xE8, 0x03, 0x00, 0x00, 0x10, 0x00, 0x07, 0x0B)
expect("status reply position", info, "pos 1000")
expect("status reply velocity", tree, "Velocity: 16")
expect("status reply aux bits", tree, "Auxiliary status: index, position wrap, servo on")
expect("servo status bit names", tree, "(move done, power on)")
expect("status reply mask", tree, "Status Item Mask: 13")
refute("status reply has no warnings", tree, "EXPERT")

info, tree = host(0xAA, 0x01, 0x17, 0x05, 0x1D)
expect("stop motor name uses class", info, "→ 0x01  Stop Motor")
expect("stop motor bits", tree, "Control: amplifier enable, stop abruptly")

info = node(0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x0E)
expect("defined mask persists", info, "pos 0")

info, tree = host(0xAA, 0x01, 0xE4, 0x9F, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                  0x01, 0x00, 0x00, 0x00, 0x00, 0x85)
expect("load trajectory", info, "Load Trajectory")
expect("load trajectory control", tree, "Control: position, velocity, acceleration, PWM, position servo mode, start now")
expect("load trajectory acceleration", tree, "Acceleration: 1 ")
expect("load trajectory pwm", tree, "PWM: 0")
refute("load trajectory checksum", tree, "EXPERT")
node(0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x0E)

info, tree = host(0xAA, 0x01, 0xE6, 0x64, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0xFF,
                  0x00, 0x00, 0x08, 0x01, 0x00, 0x57)
expect("set gain", tree, "KP: 100")
expect("set gain kd", tree, "KD: 1024")
expect("set gain error limit", tree, "Position error limit: 2048")
node(0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x0E)

-- Read Status applies to one reply only
host(0xAA, 0x01, 0x13, 0x20, 0x34)
info = node(0x09, 0x00, 0x15, 0x1E)
expect("read status one-shot", info, "LS-231SE")
host(0xAA, 0x01, 0x0E, 0x0F)
info = node(0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x0E)
expect("defined mask back after read status", info, "pos 0")

-- Extended: repeat last answer, and a fixed-shape vendor reply
info, tree = host(0xAA, 0x01, 0x1E, 0x02, 0x21)
expect("extended name", info, "Repeat Last Answer")
info, tree = node(0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x0E)
expect("repeat decodes as previous", info, "pos 0")
expect("repeat is labelled", tree, "repeat of previous reply")

info, tree = host(0xAA, 0x01, 0x2E, 0x72, 0x00, 0xA1)
expect("eeprom read", info, "EEPROM Word Read")
expect("vendor command is noted", tree, "EXPERT: ldcn.expert.undocumented")
info, tree = node(0x09, 0x34, 0x12, 0x4F)
expect("eeprom reply raw", info, "2 item bytes")
refute("eeprom reply is not called undecoded", tree, "ldcn.expert.undecoded")

-- Revisit: clicking an old frame must not disturb or depend on current state
info, tree = dissect(status_frame, frames[status_frame], true)
expect("revisit gives same decode", info, "pos 1000")
expect("revisit keeps pairing", tree, "Replying Node: 1")

-- Supervisor I/O node at address 6 --------------------------------------------
host(0xAA, 0x00, 0x21, 0x06, 0xFF, 0x26)
node(0x00, 0x00)
host(0xAA, 0x06, 0x13, 0x20, 0x39)
info = node(0x00, 0x02, 0x34, 0x36)
expect("supervisor identified", info, "SK-2310g2 supervisor v52")

info = host(0xAA, 0x06, 0x13, 0x01, 0x1A)
expect("io read status", info, "→ 0x06  Read Status")
info, tree = node(0x00, 0x05, 0xF9, 0xFE)
expect("supervisor diagnostic", info, "Running, covers 1 and 2 closed")
expect("supervisor input names", tree, "Inputs 0: program run, spindle off")
expect("supervisor at home", tree, "At Home: true")

info, tree = host(0xAA, 0x06, 0x26, 0x04, 0x10, 0x40)
expect("io command name uses class", info, "→ 0x06  Set Output")
expect("supervisor outputs", tree, "Outputs 0: spindle on")
expect("unsafe output pair flagged", tree, "EXPERT: ldcn.expert.unsafe_outputs")
node(0x00, 0x00)

-- Group commands --------------------------------------------------------------
info = host(0xAA, 0xFF, 0x1A, 0x27, 0x40)
expect("set baud", info, "125000 baud")
info, tree = node(0x00, 0x00)
expect("reply to leaderless group is flagged", tree, "EXPERT: ldcn.expert.orphan_reply")

-- A group leader answers for its group
host(0xAA, 0x01, 0x21, 0x01, 0x70, 0x93)          -- node 1 becomes leader of 0xF0
node(0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x0E)
host(0xAA, 0xF0, 0x0E, 0xFE)
info, tree = node(0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x0E)
expect("leader replies for group", tree, "Replying Node: 1")
expect("leader reply decoded", info, "pos 0")

-- Sniffer loss notice clears the expectation
host(0xAA, 0x01, 0x0E, 0x0F)
info, tree = record(2, 0, 0, { 0x07, 0x00, 0x00, 0x00 })
expect("drop notice", info, "Sniffer lost 7 records here")
info, tree = node(0x09, 0x09)
expect("reply after loss is unpaired", tree, "EXPERT: ldcn.expert.orphan_reply")

-- Bad checksums are shown and do not move the model
info, tree = host(0xAA, 0x01, 0x22, 0x01, 0x00, 0x99)
expect("bad command checksum", tree, "EXPERT: ldcn.expert.bad_checksum")
host(0xAA, 0x01, 0x0E, 0x0F)
info = node(0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x0E)
expect("mask unchanged by bad command", info, "pos 0")

-- Capture started mid-session -------------------------------------------------
new_capture()
info = host(0xAA, 0x03, 0x04, 0x07)
expect("class unknown shows both names", info, "Load Trajectory (servo) / Set PWM (I/O)")
info, tree = node(0x00, 0x01, 0x02, 0x03)
expect("unknown layout shown raw", info, "2 item bytes")
expect("unknown layout noted", tree, "EXPERT: ldcn.expert.undecoded")

host(0xAA, 0x04, 0x0E, 0x12)
info, tree = node(0x00, 0x00)
expect("bare reply infers empty mask", tree, "(inferred)")

-- Malformed records must not raise --------------------------------------------
record(0, 0, 0x04, { 0xAA, 0x01 })
record(0, 0, 0x04, { 0xAA, 0x01, 0x24, 0x10 })
record(1, 1, 0x01, { 0x00 })
record(1, 1, 0, {})
record(9, 0, 0, { 0x00 })
local long = {}
for i = 1, 128 do long[i] = 1 end
record(1, 1, 0x10, long)
checks = checks + 1

if failures > 0 then
    print(string.format("%d of %d checks failed", failures, checks))
    os.exit(1)
end
print(string.format("all %d dissector checks passed", checks))
