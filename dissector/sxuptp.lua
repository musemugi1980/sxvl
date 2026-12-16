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
-- Connect sequence (2026-12-16, ../capture/CONNECT_FINDINGS.md):
--   EXEC SCANNER CONNECT:/DISCONNECT: use the JCP framing with a
--   binary argument block after the colon (0x01, 0x06, server MAC,
--   client IPv4, device path; CONNECT adds "LT" 0x02 + keep-alive
--   UDP port u16be). Type-1 EXEC requests are 510 bytes with the
--   +0x54 field 00 00 02 00; type-3 are 88 bytes with 00 03 02 00.
--   Type-1 EXEC responses carry "OK" in the record and the value 3
--   at +0x06 (type 3: value 3 at +0x04, empty record).
--   The USB session itself runs on TCP 19540 (second protocol
--   below): 22-byte control requests {type 1, seq, flag 1,
--   {device address, endpoint 0} (0x0500 for dev-001/005/0),
--   const 0x0201, setup length 8, setup packet with big-endian
--   wValue/wIndex and zeroed wLength, real wLength u16be at
--   +0x14} and responses {type echo, seq echo, 0, 0, data
--   length u16be, data in genuine USB byte order}. Bulk and
--   interrupt transfers use an 18-byte header on the same
--   connection (see ../capture/BULK_FINDINGS.md).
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
-- EXEC SCANNER argument fields
local f_exarg0  = ProtoField.uint8("jcp.exec.arg0", "EXEC arg +0 (const 0x01, uninterpreted)", base.HEX)
local f_exarg1  = ProtoField.uint8("jcp.exec.arg1", "EXEC arg +1 (const 0x06, uninterpreted)", base.HEX)
local f_exmac   = ProtoField.ether("jcp.exec.mac", "EXEC server MAC (arg +2)")
local f_exip    = ProtoField.ipv4("jcp.exec.clientip", "EXEC client IPv4 (arg +8)")
local f_expath  = ProtoField.string("jcp.exec.path", "EXEC device path (arg +12)")
local f_exlt    = ProtoField.string("jcp.exec.lt", "EXEC keep-alive tag \"LT\"")
local f_exlt2   = ProtoField.uint8("jcp.exec.lt2", "EXEC keep-alive byte (const 0x02, uninterpreted)", base.HEX)
local f_exkap   = ProtoField.uint16("jcp.exec.kaport", "EXEC keep-alive UDP port", base.DEC)

p_sxuptp.fields = { f_type, f_cookie, f_seq, f_tail,
                    f_name, f_mac, f_ip, f_version, f_unk52, f_maker,
                    f_model, f_rest,
                    f_cmd, f_trailer, f_word4, f_word6, f_record,
                    f_devflag, f_devpath, f_devname, f_devunk, f_vid,
                    f_pid, f_serial, f_byte53,
                    f_exarg0, f_exarg1, f_exmac, f_exip, f_expath,
                    f_exlt, f_exlt2, f_exkap }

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

-- EXEC SCANNER ...: the command string is followed by a binary
-- argument block instead of a NUL. Find the command's colon (the
-- command text itself contains no other ':'), then decode the
-- arguments relative to it.
local function dissect_jcp_exec(tree, buf, len)
    local colon = nil
    for i = 4, len - 1 do
        if buf(i, 1):uint() == 0x3a then colon = i break end
    end
    if colon == nil then
        tree:add(f_rest, buf(4, len - 4))
        return
    end
    tree:add(f_cmd, buf(4, colon - 4 + 1))
    local a = colon + 1 -- argument block start
    if len < a + 12 then return end
    tree:add(f_exarg0, buf(a, 1))
    tree:add(f_exarg1, buf(a + 1, 1))
    tree:add(f_exmac, buf(a + 2, 6))
    tree:add(f_exip, buf(a + 8, 4))
    -- Device path: NUL-terminated, starting at a+12.
    local pend = a + 12
    while pend < len and buf(pend, 1):uint() ~= 0 do pend = pend + 1 end
    tree:add(f_expath, buf(a + 12, pend - (a + 12)))
    -- CONNECT only: "LT" 0x02 + keep-alive port right after the NUL.
    local lt = pend + 1
    if len >= lt + 5 and buf(lt, 2):string() == "LT" then
        tree:add(f_exlt, buf(lt, 2))
        tree:add(f_exlt2, buf(lt + 2, 1))
        tree:add(f_exkap, buf(lt + 3, 2))
    end
    if len >= 0x58 then
        tree:add(f_trailer, buf(0x54, 4))
    end
end

local function dissect_jcp(tree, buf)
    local len = buf:len()
    -- +0x02 is the request seq; in responses it is an uninterpreted
    -- header word (0 in the capture). Same field either way.
    tree:add(f_seq, buf(2, 2))
    if len == 88 or len == 510 then
        -- Request frame. EXEC frames carry binary arguments after
        -- the command colon; GET frames are NUL-terminated text.
        if len >= 8 and buf(4, 4):string() == "EXEC" then
            dissect_jcp_exec(tree, buf, len)
        else
            tree:add(f_cmd, buf(4, 0x54 - 4))
            tree:add(f_trailer, buf(0x54, 4))
        end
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

-- TCP 19540: the SXUPTP session framing (control, bulk and
-- interrupt transfers; see ../capture/CONNECT_FINDINGS.md §6 and
-- ../capture/BULK_FINDINGS.md). Decoded per segment; TCP stream
-- reassembly/desegmentation is left to Wireshark's TCP layer
-- preferences, so a frame split across segments will decode
-- partially.
--
-- Type word: base 1 = control, 2 = interrupt, 3 = bulk;
-- 0x8000 = OUT (host to device), 0x4000 = cancel (reuses the
-- target request's seq, length field zeroed, no response).
-- Requests (flag word +0x04 = 1):
--   common: +0x06 {device address, endpoint address},
--           +0x08 const 0x0201.
--   control (22 bytes): +0x0a setup length 8, +0x0c setup packet
--           (wValue/wIndex big-endian, wLength zeroed), +0x14
--           real wLength; OUT transfers append wLength data bytes.
--   bulk/interrupt (18 bytes): +0x0a word (bulk 0x8200,
--           interrupt 0x8040, uninterpreted), +0x0c param (bulk
--           0, interrupt 1, uninterpreted), +0x0e u32be transfer
--           length; bulk OUT appends that many data bytes.
-- Responses (flag = 0): 10-byte header {type echo, seq echo, 0,
-- 0, data length u16be at +0x08} + data in genuine USB order.
local p_sxuptp_tcp = Proto("sxuptp_tcp", "SXUPTP Session (TCP)")

local f_ttype   = ProtoField.uint16("sxuptp_tcp.type", "Type", base.HEX)
local f_tseq    = ProtoField.uint16("sxuptp_tcp.seq", "Seq", base.DEC)
local f_tflag   = ProtoField.uint16("sxuptp_tcp.flag", "Flag (+0x04: 1=request, 0=response)", base.DEC)
local f_tword6  = ProtoField.uint16("sxuptp_tcp.word6", "Word +0x06 (request: {device addr, endpoint addr} / response: 0)", base.HEX)
local f_tword8  = ProtoField.uint16("sxuptp_tcp.word8", "Word +0x08 (request const 0x0201 / response data length)", base.HEX)
local f_tsetupl = ProtoField.uint16("sxuptp_tcp.setuplen", "Setup length (+0x0a)", base.DEC)
local f_tsetup  = ProtoField.bytes("sxuptp_tcp.setup", "USB setup packet (wValue/wIndex big-endian, wLength zeroed)")
local f_twlen   = ProtoField.uint16("sxuptp_tcp.wlength", "Real wLength (+0x14)", base.DEC)
local f_txworda = ProtoField.uint16("sxuptp_tcp.xferworda", "Xfer word +0x0a (bulk 0x8200 / interrupt 0x8040, uninterpreted)", base.HEX)
local f_txparam = ProtoField.uint16("sxuptp_tcp.xferparam", "Xfer param +0x0c (bulk 0 / interrupt 1, uninterpreted)", base.DEC)
local f_txlen   = ProtoField.uint32("sxuptp_tcp.xferlen", "Transfer length (+0x0e)", base.DEC)
local f_tdata   = ProtoField.bytes("sxuptp_tcp.data", "Data (genuine USB byte order)")

p_sxuptp_tcp.fields = { f_ttype, f_tseq, f_tflag, f_tword6, f_tword8,
                        f_tsetupl, f_tsetup, f_twlen,
                        f_txworda, f_txparam, f_txlen, f_tdata }

local tcp_type_names = {
    [0x0001] = "Control IN", [0x8001] = "Control OUT",
    [0x0002] = "Interrupt IN", [0x4002] = "Interrupt cancel",
    [0x0003] = "Bulk IN", [0x8003] = "Bulk OUT",
    [0x4003] = "Bulk cancel",
}

function p_sxuptp_tcp.dissector(buf, pinfo, tree)
    local len = buf:len()
    if len < 10 then return end
    local typ = buf(0, 2):uint()
    if not tcp_type_names[typ] then return end

    pinfo.cols.protocol = "SXUPTP-TCP"
    local flag = buf(4, 2):uint()
    pinfo.cols.info = tcp_type_names[typ]
        .. ((flag == 1) and " request" or " response")

    local subtree = tree:add(p_sxuptp_tcp, buf(), "SXUPTP Session (TCP)")
    subtree:add(f_ttype, buf(0, 2))
    subtree:add(f_tseq, buf(2, 2))
    subtree:add(f_tflag, buf(4, 2))
    subtree:add(f_tword6, buf(6, 2))
    subtree:add(f_tword8, buf(8, 2))
    if flag ~= 1 then
        -- Response: data follows the 10-byte header.
        if len > 10 then
            subtree:add(f_tdata, buf(10, len - 10))
        end
    elseif typ == 0x0001 or typ == 0x8001 then
        -- Control request: 22-byte frame (+ OUT data for 0x8001).
        if len >= 22 then
            subtree:add(f_tsetupl, buf(10, 2))
            subtree:add(f_tsetup, buf(12, 8))
            subtree:add(f_twlen, buf(20, 2))
            if typ == 0x8001 and len > 22 then
                subtree:add(f_tdata, buf(22, len - 22))
            end
        end
    else
        -- Bulk/interrupt request or cancel: 18-byte header
        -- (+ data for bulk OUT).
        if len >= 18 then
            subtree:add(f_txworda, buf(10, 2))
            subtree:add(f_txparam, buf(12, 2))
            subtree:add(f_txlen, buf(14, 4))
            if typ == 0x8003 and len > 18 then
                subtree:add(f_tdata, buf(18, len - 18))
            end
        end
    end
end

-- Registration: everything confirmed runs on port 19540 (UDP for
-- discovery/JCP, TCP for the session). The old text-heuristic JCP
-- registration on 19541 is gone: 19541 is closed on the
-- WN-G300TVGR, and the real framing carries a binary header, so
-- raw-text matching at offset 0 never applied.
local udp_table = DissectorTable.get("udp.port")
udp_table:add(19540, p_sxuptp)
local tcp_table = DissectorTable.get("tcp.port")
tcp_table:add(19540, p_sxuptp_tcp)
