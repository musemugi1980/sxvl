-- sxuptp.lua -- Wireshark dissector for Silex SXUPTP discovery and JCP text.
--
-- Status: written from static analysis of Sxuptp.dll (see ../DESIGN.md and
-- ../analysis/request_fields.md) BEFORE any real capture exists. It is meant
-- to be usable on the day the first pcap from real hardware arrives; expect
-- to adjust field boundaries once real packets are seen.
--
-- Confirmed fields (discovery, UDP 19540):
--   +0  u16be  type: 4 = request, 2 = response
--   +2  u16be  SrchRuleCookie
--   request: 88 bytes fixed; +4..+87 content UNVERIFIED
--   response: payload copied into the client record starts at +6 (66 bytes);
--             checksum inputs are +0x24..+0x33 (16 bytes) and +0x38..+0x3d
--             (6 bytes, MAC-like, unverified)
--
-- JCP: text commands (GET/SET/EXEC/CHK/SAVE/POLLING ...). Port is 19541 per
-- IANA, but CVE write-ups associate the same commands with UDP 19540 on some
-- models, so this dissector registers both ports and treats JCP as a
-- heuristic text decode. Framing (terminator, possible binary header) is
-- UNVERIFIED.

local p_sxuptp = Proto("sxuptp", "SXUPTP Discovery (SX Virtual Link)")
local p_jcp    = Proto("jcp", "JCP (Silex control, text)")

local f_type   = ProtoField.uint16("sxuptp.type", "Type", base.DEC)
local f_cookie = ProtoField.uint16("sxuptp.cookie", "SrchRuleCookie", base.HEX)
local f_tail   = ProtoField.bytes("sxuptp.tail", "Tail (+4..+87, unverified)")
local f_rsvd   = ProtoField.bytes("sxuptp.reserved", "Reserved (+4..+5)")
local f_payload = ProtoField.bytes("sxuptp.payload", "Payload (+6..+71)")
local f_field24 = ProtoField.bytes("sxuptp.field24", "Field +0x24 (16 bytes, unverified)")
local f_ip26    = ProtoField.ipv4("sxuptp.ip26", "IPv4 at +0x26 (unverified)")
local f_field38 = ProtoField.bytes("sxuptp.field38", "Field +0x38 (6 bytes, MAC-like, unverified)")
local f_rest    = ProtoField.bytes("sxuptp.rest", "Rest")

p_sxuptp.fields = { f_type, f_cookie, f_tail, f_rsvd, f_payload,
                    f_field24, f_ip26, f_field38, f_rest }

local type_names = { [2] = "Response", [4] = "Request" }

function p_sxuptp.dissector(buf, pinfo, tree)
    local len = buf:len()
    if len < 4 then return end
    local typ = buf(0, 2):uint()
    -- Only claim packets that look like discovery: known type values.
    if typ ~= 2 and typ ~= 4 then return end

    pinfo.cols.protocol = "SXUPTP"
    pinfo.cols.info = "Discovery " .. (type_names[typ] or tostring(typ))
        .. " cookie=0x" .. string.format("%04x", buf(2, 2):uint())

    local subtree = tree:add(p_sxuptp, buf(), "SXUPTP Discovery")
    subtree:add(f_type, buf(0, 2)):append_text(" (" .. (type_names[typ] or "?") .. ")")
    subtree:add(f_cookie, buf(2, 2))

    if typ == 4 then
        -- Request: fixed 88 bytes. +4.. is unverified content.
        if len > 4 then
            subtree:add(f_tail, buf(4, len - 4))
        end
        if len ~= 88 then
            subtree:add_expert_info(PI_MALFORMED, PI_WARN,
                "request length " .. len .. " != 88 (expected fixed length)")
        end
    else
        -- Response: payload for the client record is +6..+71.
        if len > 6 then
            local plen = math.min(66, len - 6)
            subtree:add(f_rsvd, buf(4, 2))
            subtree:add(f_payload, buf(6, plen))
        end
        if len >= 0x34 then
            subtree:add(f_field24, buf(0x24, 16))
        end
        if len >= 0x2a then
            subtree:add(f_ip26, buf(0x26, 4))
        end
        if len >= 0x3e then
            subtree:add(f_field38, buf(0x38, 6))
        end
        if len > 72 then
            subtree:add(f_rest, buf(72, len - 72))
        end
    end
end

local f_jcp_line = ProtoField.string("jcp.line", "Line")
local f_jcp_raw  = ProtoField.bytes("jcp.raw", "Raw")
p_jcp.fields = { f_jcp_line, f_jcp_raw }

local function looks_like_jcp(buf)
    if buf:len() < 3 then return false end
    local s = buf(0, math.min(buf:len(), 8)):string()
    return s:match("^GET ") or s:match("^SET ") or s:match("^EXEC ")
        or s:match("^CHK ") or s:match("^SAVE") or s:match("^POLLING")
        or s:match("^SAVEP") or s:match("^GETP")
end

function p_jcp.dissector(buf, pinfo, tree)
    if not looks_like_jcp(buf) then
        -- Not recognizably a JCP command; leave the payload alone so the
        -- SXUPTP dissector (same UDP port 19540 case) or data dissector
        -- can have it. For TCP this heuristic simply will not trigger.
        return
    end
    pinfo.cols.protocol = "JCP"
    local text = buf():string()
    pinfo.cols.info = text:gsub("[\r\n].*$", "")
    local subtree = tree:add(p_jcp, buf(), "JCP (text command, framing unverified)")
    -- Show the payload line by line; if the real framing turns out to add
    -- a binary header, the first "line" will show it and this dissector
    -- should be updated.
    local pos = 0
    local len = buf:len()
    while pos < len do
        local nl = text:find("\n", pos + 1, true)
        local endpos = nl and (nl - 1) or len
        local linelen = endpos - pos
        if linelen > 0 then
            subtree:add(f_jcp_line, buf(pos, linelen))
        end
        if not nl then break end
        pos = nl
    end
    subtree:add(f_jcp_raw, buf())
end

-- Registration.
-- Discovery: UDP 19540 only (destination port in the DLL is an immediate).
local udp_table = DissectorTable.get("udp.port")
udp_table:add(19540, p_sxuptp)
-- JCP: IANA 19541 (tcp+udp). Also try 19540 as a heuristic fallback for
-- the CVE-reported variant; the SXUPTP dissector runs first for packets
-- whose type field matches, because it is registered as the port default
-- above -- if both claim a packet, adjust order here after seeing a pcap.
udp_table:add(19541, p_jcp)
local tcp_table = DissectorTable.get("tcp.port")
tcp_table:add(19541, p_jcp)

-- Heuristic registration so "Decode As" / heuristics can find JCP text on
-- other ports as well.
p_jcp:register_heuristic("udp", function(buf, pinfo, tree)
    if looks_like_jcp(buf) then
        p_jcp.dissector(buf, pinfo, tree)
        return true
    end
    return false
end)
