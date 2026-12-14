--!strict

local OS = require("@os")

local args = { ... }
local pattern = args[1]
local filepath = args[2]

if type(pattern) ~= "string" or #pattern == 0 then
	OS.print("Usage: grep <pattern> [filepath]")
	return
end

local lineNum = 0
local matches = 0

if type(filepath) == "string" and #filepath > 0 then
	local content = OS.readFile(filepath)
	if content == nil then
		OS.print("Error: File not found: " .. filepath)
		return
	end

	local normalized = string.gsub(content, "\r\n", "\n")
	local pos = 1

	while pos <= #normalized do
		local nl = string.find(normalized, "\n", pos, true)
		local line: string
		if nl == nil then
			line = string.sub(normalized, pos)
			pos = #normalized + 1
		else
			line = string.sub(normalized, pos, nl - 1)
			pos = nl + 1
		end
		lineNum += 1
		if string.find(line, pattern, 1, true) ~= nil then
			matches += 1
			OS.print(string.format("[%d] %s", lineNum, line))
		end
	end
else
	if not OS.isPiped() then
		OS.print("Usage: grep <pattern> [filepath]")
		return
	end
	while true do
		local line = OS.readLine()
		if line == nil then
			break
		end
		lineNum += 1
		if string.find(line, pattern, 1, true) ~= nil then
			matches += 1
			OS.print(string.format("[%d] %s", lineNum, line))
		end
	end
end

if matches == 0 then
	OS.print("(no matches)")
end
