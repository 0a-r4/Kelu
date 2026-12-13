--!strict

local OS = require("@os")

local args = { ... }
local filepath = args[1]

if type(filepath) ~= "string" or #filepath == 0 then
	OS.print("Usage: run watch <filepath>")
	return
end

OS.print(string.format("Watching %s (type 'q' + Enter to stop)...", filepath))

local lastContent: string? = nil
local firstRun = true

while true do
	local content = OS.readFile(filepath)
	if firstRun or content ~= lastContent then
		firstRun = false
		lastContent = content
		if content == nil then
			OS.print("(file not found: " .. filepath .. ")")
		elseif #content == 0 then
			OS.print("(empty)")
		else
			OS.print(content)
		end
	end
	OS.sleep(1)
end
