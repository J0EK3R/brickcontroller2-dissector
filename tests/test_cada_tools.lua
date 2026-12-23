-- test_cada_tools.lua
--
-- Pure Lua unit test of CaDA_Tools.lua (no Wireshark needed): CaDATools.Decrypt() is checked
-- against the cipher pairs documented in the CaDA RaceCar document of the bluetooth-protocols
-- repository (CaDA/RaceCar.md, section 3.4 "CaDA encryption" and section 3.5 "Examples").
--
-- Run from the repository root:  lua5.4 tests/test_cada_tools.lua
-- Exit code 0 = all tests passed.

-- Inside Wireshark the global Proto exists (the plugin folder loads every .lua file): do nothing.
if Proto ~= nil then
    return
end

-- Locate the repository root from this script's path and extend package.path.
local script = debug.getinfo(1, "S").source:sub(2)
local root = (script:match("(.+)[/\\]tests[/\\]") or ".")
package.path = package.path .. ";" .. root .. "/?.lua"

local CaDATools = require("CaDA_Tools")

--- Minimal stand-in for the Wireshark ByteArray (0 based get_index / set_index).
-- @param bytes list of byte values
local function makeByteArray(bytes)
    local store = {}
    for i, b in ipairs(bytes) do store[i - 1] = b end
    return {
        get_index = function(_, i) return store[i] end,
        set_index = function(_, i, v) store[i] = v end,
        list = function() local t = {} for i = 0, #bytes - 1 do t[#t + 1] = store[i] end return t end,
    }
end

--- Convert a hex string ("8A FB ...") to a list of byte values.
local function fromHex(s)
    local t = {}
    for h in s:gmatch("%x%x") do t[#t + 1] = tonumber(h, 16) end
    return t
end

--- Format a list of byte values as upper case hex for messages.
local function toHex(t)
    local p = {}
    for _, b in ipairs(t) do p[#p + 1] = string.format("%02X", b) end
    return table.concat(p, " ")
end

-- Documented pairs: { source, encrypted channel block, clear channel block }.
-- The encrypted blocks of RaceCar.md section 3.5 are telegram bytes 8 .. 15.
local PAIRS = {
    -- Flag byte 0xAA has the bit 0x08 set (and 0x02, 0x20, 0x80): the regression case for step 0x08.
    { "RaceCar.md 3.4 test vector (flag 0x08 set)", "8A FB 50 FA DD 73 44 CB", "AA BB 12 34 56 78 9A BC" },
    { "RaceCar.md 3.5 throttle 0, steering 0, lights off", "D6 A4 25 89 25 6D 25 25", "32 40 80 80 00 00 00 00" },
    { "RaceCar.md 3.5 throttle +1", "D6 A4 25 89 25 25 25 25", "32 40 00 80 00 00 00 00" },
    { "RaceCar.md 3.5 throttle -1", "D6 A4 4A 89 25 4A 25 25", "32 40 FF 80 00 00 00 00" },
    { "RaceCar.md 3.5 steering +1", "D6 A4 25 4E 25 6D 25 25", "32 40 80 FF 00 00 00 00" },
    { "RaceCar.md 3.5 steering -1", "D6 A4 25 25 25 6D 25 25", "32 40 80 00 00 00 00 00" },
    { "RaceCar.md 3.5 lights front + rear", "D6 A4 25 89 26 6D 25 25", "32 40 80 80 03 00 00 00" },
}

local failed = 0
for _, p in ipairs(PAIRS) do
    -- Put the block behind two filler bytes to exercise the offset parameter.
    local data = makeByteArray(fromHex("EE EE " .. p[2]))
    CaDATools.Decrypt(data, 1)
    local got = {}
    for i = 2, 9 do got[#got + 1] = data:get_index(i) end
    if toHex(got) == p[3] then
        print("ok   " .. p[1])
    else
        failed = failed + 1
        print("FAIL " .. p[1] .. ": expected " .. p[3] .. ", got " .. toHex(got))
    end
end

if failed > 0 then
    print(failed .. " test(s) failed")
    os.exit(1)
end
print("all tests passed")
