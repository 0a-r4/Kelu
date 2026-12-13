--!strict

local OS = require("@os")

local args = { ... }
local rawPath = args[1]

if type(rawPath) ~= "string" or #rawPath == 0 then
	OS.print("Usage: run edit <filepath>")
	return
end

local filepath: string = rawPath

local function splitLines(text: string): { string }
	local out: { string } = {}
	if #text == 0 then
		return out
	end
	local normalized = string.gsub(text, "\r\n", "\n")
	local pos = 1
	while pos <= #normalized do
		local nl = string.find(normalized, "\n", pos, true)
		if nl == nil then
			table.insert(out, string.sub(normalized, pos))
			break
		else
			table.insert(out, string.sub(normalized, pos, nl - 1))
			pos = nl + 1
		end
	end
	return out
end

local lines: { string } = {}
local existing = OS.readFile(filepath)
if existing ~= nil then
	lines = splitLines(existing)
	OS.print(string.format("Opened %s (%d lines)", filepath, #lines))
else
	OS.print(string.format("New file: %s", filepath))
end

local dirty = false

local function printRange(startIdx: number, endIdx: number)
	if #lines == 0 then
		OS.print("(empty)")
		return
	end
	local s = math.max(1, startIdx)
	local e = math.min(#lines, endIdx)
	for i = s, e do
		OS.print(string.format("%4d | %s", i, lines[i]))
	end
end

while true do
	local ok, rawInput = pcall(OS.readLine, "edit> ")
	if not ok or rawInput == nil then
		break
	end
	local cmd = rawInput :: string
	local trimmed = cmd:match("^%s*(.-)%s*$") or ""

	if trimmed == "q" then
		if dirty then
			OS.print("Warning: Unsaved changes were discarded.")
		end
		break
	elseif trimmed == "w" then
		local content = table.concat(lines, "\n")
		local written, writeErr = OS.writeFile(filepath, content)
		if written >= 0 then
			dirty = false
			OS.print("Saved.")
		else
			OS.print("Error: " .. (writeErr or ("Failed to save file: " .. filepath)))
		end
	elseif trimmed == "p" then
		printRange(1, #lines)
	else
		local startStr, endStr = trimmed:match("^(%d+),(%d+)p$")
		if startStr ~= nil and endStr ~= nil then
			local s = tonumber(startStr) :: number
			local e = tonumber(endStr) :: number
			printRange(s, e)
		elseif string.sub(trimmed, 1, 1) == "/" then
			local query = string.sub(trimmed, 2)
			if #query == 0 then
				OS.print("Usage: /<search>")
			else
				local found = 0
				for i = 1, #lines do
					if string.find(lines[i], query, 1, true) ~= nil then
						found += 1
						local ctxStart = math.max(1, i - 1)
						local ctxEnd = math.min(#lines, i + 1)
						OS.print(string.format("-- match at line %d --", i))
						printRange(ctxStart, ctxEnd)
					end
				end
				if found == 0 then
					OS.print("(no matches)")
				end
			end
		elseif string.sub(cmd, 1, 2) == "+ " or trimmed == "+" then
			local content = if #cmd >= 2 then string.sub(cmd, 3) else ""
			table.insert(lines, content)
			dirty = true
			OS.print(string.format("Added line %d", #lines))
		else
			local insLineStr, insContent = cmd:match("^%s*(%d+)i%s?(.*)$")
			if insLineStr ~= nil then
				local idx = tonumber(insLineStr) :: number
				if idx < 1 then
					idx = 1
				elseif idx > #lines + 1 then
					idx = #lines + 1
				end
				table.insert(lines, idx, insContent or "")
				dirty = true
				OS.print(string.format("Inserted at line %d", idx))
			else
				local delLineStr = trimmed:match("^(%d+)d$")
				if delLineStr ~= nil then
					local idx = tonumber(delLineStr) :: number
					if idx >= 1 and idx <= #lines then
						table.remove(lines, idx)
						dirty = true
						OS.print(string.format("Deleted line %d", idx))
					else
						OS.print("Invalid line number: " .. delLineStr)
					end
				else
					local repLineStr, repContent = cmd:match("^%s*(%d+)%s+(.*)$")
					if repLineStr ~= nil then
						local idx = tonumber(repLineStr) :: number
						if idx >= 1 and idx <= #lines then
							lines[idx] = repContent or ""
							dirty = true
							OS.print(string.format("Updated line %d", idx))
						elseif idx == #lines + 1 then
							table.insert(lines, repContent or "")
							dirty = true
							OS.print(string.format("Added line %d", idx))
						else
							OS.print("Invalid line number: " .. repLineStr)
						end
					elseif #trimmed > 0 then
						OS.print("Commands: p | s,ep | /text | <n> <text> | + <text> | <n>i <text> | <n>d | w | q")
					end
				end
			end
		end
	end
end

OS.print("Editor closed.")
