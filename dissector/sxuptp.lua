-- sxuptp.lua -- Wireshark dissector for Silex SXUPTP discovery and JCP,
-- both on UDP 19540.
--
-- Updated 2026-12-16 from the REAL capture of a WN-G300TVGR
-- (see ../capture/FINDINGS.md and ../capture/events.txt), taken with
-- the official SX Virtual Link 5.2.1 client. The earlier version was
-- written from Sxuptp.dll static analysis alone; field boundaries
-- below are now the captured ones.
--
-- Discovery (UDP 19540):
--   request  88 bytes:  +0 u16be type (4 = IPv4, 5 = IPv6),
--                       +2 u16be SrchRuleCookie = 0x9506, +4.. zero
--   response 164 bytes: +0 type 2, +2 cookie echo,
--                       +0x24 server name (NUL-terminated),
--                       +0x38 MAC (6 bytes), +0x42 IPv4,
--                       +0x48 version string ("Ver 2.2.0"),
--                       +0x52 unknown 2 bytes (80 83 in the capture),
--                       +0x54 manufacturer string, +0x74 model name,
--                       rest zero. No checksum field exists.
--
-- JCP (UDP 19540, unicast; IANA port 19541 is closed on WN-G300TVGR):
--   request  88 bytes:  +0 u16be type (1 or 3), +2 u16be seq,
--                       +4 command string (NUL-terminated),
--                       +0x54 trailer 4 bytes (type 1: 00 00 02 00,
--                       type 3: 00 58 02 00; meaning uninterpreted)
--   response 520 bytes: +0 type, +2/+4/+6 header words
--                       (uninterpreted; 0x0058 sits at +6 for type 1,
--                       at +4 for type 3), then a 512-byte record
--                       (offsets relative to the record):
--                       +0x00 flag, +0x01 path string ("dev-001/005/0"),
--                       +0x0f device name, +0x3c unknown 80 83,
--                       +0x3e VID u16be, +0x40 PID u16be,
--                       +0x42 serial candidate ("H11"), +0x53 0xff.
--
-- NOTE: this VM has no lua/luac, so this file is syntax-checked by
-- eye only. Verify on the first Wireshark run.

local p_sxuptp = Proto("sxuptp", "SXUPTP / JCP (SX Virtual Link)")

local f_type   = ProtoField.uint16("sxuptp.type", "Type", base.DEC)
local f_cookie = ProtoField.uint16("sxuptp.cookie", "SrchRuleCookie", base.HEX)
local f_seq    = ProtoField.uint16("sxuptp.seq", "Seq / header word +0x02", base.HEX)
local f_tail   = ProtoField.bytes("sxuptp.tail", "Tail (all zero in the capture)")
-- discovery response fields
local f_name    = ProtoField.string("sxuptp.name", "Server Name (+0x24)")
local f_mac     = ProtoField.ether("sxuptp.mac", "MAC (+0x38)")
local f_ip      = ProtoField.ipv4("sxuptp.ip", "IPv4 (+0x42)")
local f_version = ProtoField.string("sxuptp.version", "Version (+0x48)")
local f_unk52   = ProtoField.bytes("sxuptp.unknown52", "Unknown (+0x52, uninterpreted)")
local f_maker   = ProtoField.string("sxuptp.manufacturer", "Manufacturer (+0x54)")
local f_model   = ProtoField.string("sxuptp.model", "Model (+0x74)")
local f_rest    = ProtoField.bytes("sxuptp.rest", "Rest")
-- JCP fields
local f_cmd     = ProtoField.string("jcp.command", "Command (+0x04)")
local f_trailer = ProtoField.bytes("jcp.trailer", "Trailer (+0x54, uninterpreted)")
local f_word4   = ProtoField.uint16("jcp.word4", "Header word +0x04 (uninterpreted)", base.HEX)
local f_word6   = ProtoField.uint16("jcp.word6", "Header word +0x06 (uninterpreted)", base.HEX)
local f_record  = ProtoField.bytes("jcp.record", "Record (512 bytes)")
local f_devflag = ProtoField.uint8("jcp.dev.flag", "Record flag (+0x00)", base.HEX)
local f_devpath = ProtoField.string("jcp.dev.path", "Device path (+0x01)")
local f_devname = ProtoField.string("jcp.dev.name", "Device name (+0x0f)")
local f_devunk  = ProtoField.bytes("jcp.dev.unknown3c", "Record unknown (+0x3c, uninterpreted)")
local f_vid     = ProtoField.uint16("jcp.dev.vid", "VID (+0x3e)", base.HEX)
local f_pid     = ProtoField.uint16("jcp.dev.pid", "PID (+0x40)", base.HEX)
local f_serial  = ProtoField.string("jcp.dev.serial", "Serial candidate (+0x42)")
local f_byte53  = ProtoField.uint8("jcp.dev.byte53", "Record byte (+0x53, uninterpreted)", base.HEX)

p_sxuptp.fields = { f_type, f_cookie, f_seq, f_tail,
                    f_name, f_mac, f_ip, f_version, f_unk52, f_maker,
                    f_model, f_rest,
                    f_cmd, f_trailer, f_word4, f_word6, f_record,
                    f_devflag, f_devpath, f_devname, f_devunk, f_vid,
                    f_pid, f_serial, f_byte53 }

local type_names = {
    [1] = "JCP type 1",
    [2] = "Discovery Response",
    [3] = "JCP type 3",
    [4] = "Discovery Request (IPv4)",
    [5] = "Discovery Request (IPv6)",
}

local function dissect_discovery_response(tree, buf)
    local len = buf:len()
    if len > 6 then
        tree:add(f_tail, buf(4, 2)):append_text(" (reserved, zero)")
    end
    if len >= 0x38 then tree:add(f_name, buf(0x24, 0x38 - 0x24)) end
    if len >= 0x3e then tree:add(f_mac, buf(0x38, 6)) end
    if len >= 0x46 then tree:add(f_ip, buf(0x42, 4)) end
    if len >= 0x52 then tree:add(f_version, buf(0x48, 0x52 - 0x48)) end
    if len >= 0x54 then tree:add(f_unk52, buf(0x52, 2)) end
    if len >= 0x74 then tree:add(f_maker, buf(0x54, 0x74 - 0x54)) end
    if len > 0x74 then tree:add(f_model, buf(0x74, len - 0x74)) end
end

local function dissect_jcp(tree, buf)
    local len = buf:len()
    -- +0x02 is the request seq; in responses it is an uninterpreted
    -- header word (0 in the capture). Same field either way.
    tree:add(f_seq, buf(2, 2))
    if len == 88 then
        -- Request frame: command string at +4, trailer at +0x54.
        tree:add(f_cmd, buf(4, 0x54 - 4))
        tree:add(f_trailer, buf(0x54, 4))
    elseif len >= 520 then
        -- Response: remaining header words, then the record at +8.
        tree:add(f_word4, buf(4, 2))
        tree:add(f_word6, buf(6, 2))
        local rec = tree:add(f_record, buf(8, 512))
        rec:add(f_devflag, buf(8 + 0x00, 1))
        rec:add(f_devpath, buf(8 + 0x01, 0x0f - 0x01))
        rec:add(f_devname, buf(8 + 0x0f, 0x3c - 0x0f))
        rec:add(f_devunk, buf(8 + 0x3c, 2))
        rec:add(f_vid, buf(8 + 0x3e, 2))
        rec:add(f_pid, buf(8 + 0x40, 2))
        rec:add(f_serial, buf(8 + 0x42, 0x53 - 0x42))
        rec:add(f_byte53, buf(8 + 0x53, 1))
        if len > 520 then
            tree:add(f_rest, buf(520, len - 520))
        end
    else
        tree:add(f_rest, buf(4, len - 4))
    end
end

function p_sxuptp.dissector(buf, pinfo, tree)
    local len = buf:len()
    if len < 4 then return end
    local typ = buf(0, 2):uint()
    if not type_names[typ] then return end

    pinfo.cols.protocol = "SXUPTP"
    pinfo.cols.info = type_names[typ]
        .. " word2=0x" .. string.format("%04x", buf(2, 2):uint())

    local subtree = tree:add(p_sxuptp, buf(), "SXUPTP / JCP")
    subtree:add(f_type, buf(0, 2)):append_text(" (" .. type_names[typ] .. ")")

    if typ == 4 or typ == 5 then
        subtree:add(f_cookie, buf(2, 2))
        if len > 4 then
            subtree:add(f_tail, buf(4, len - 4))
        end
        if len ~= 88 then
            subtree:add_expert_info(PI_MALFORMED, PI_WARN,
                "request length " .. len .. " != 88 (expected fixed length)")
        end
    elseif typ == 2 then
        subtree:add(f_cookie, buf(2, 2))
        dissect_discovery_response(subtree, buf)
    else -- typ 1 or 3: JCP
        dissect_jcp(subtree, buf)
    end
end

-- Registration: everything confirmed runs on UDP 19540. The old
-- text-heuristic JCP registration on 19541 is gone: 19541 is closed
-- on the WN-G300TVGR, and the real framing carries a binary header,
-- so raw-text matching at offset 0 never applied.
local udp_table = DissectorTable.get("udp.port")
udp_table:add(19540, p_sxuptp)
