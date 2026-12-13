--!strict

local OS = require("@os")

local TUI = {}

local function displayLen(s: string): number
	local len = utf8.len(s)
	if len ~= nil then
		return len
	end
	return #s
end

function TUI.box(title: string, lines: { string })
	local maxLineLen = 0
	for _, line in lines do
		local len = displayLen(line)
		if len > maxLineLen then
			maxLineLen = len
		end
	end

	local titleLen = displayLen(title)
	local innerWidth = math.max(titleLen + 4, maxLineLen + 2, 24)

	local dashCount = innerWidth - titleLen - 3
	if dashCount < 1 then
		dashCount = 1
	end
	local topBorder = "+-- " .. title .. " " .. string.rep("-", dashCount) .. "+"
	local bottomBorder = "+" .. string.rep("-", innerWidth) .. "+"

	OS.print(topBorder)
	for _, line in lines do
		local pad = innerWidth - 2 - displayLen(line)
		if pad < 0 then
			pad = 0
		end
		OS.print("| " .. line .. string.rep(" ", pad) .. " |")
	end
	OS.print(bottomBorder)
end

function TUI.bar(label: string, current: number, max: number, width: number?): string
	local barWidth = if width ~= nil and width > 0 then math.floor(width) else 16
	local ratio = 0
	if max > 0 then
		ratio = math.clamp(current / max, 0, 1)
	end
	local filled = math.floor(ratio * barWidth + 0.5)
	local empty = barWidth - filled
	local pct = math.floor(ratio * 100 + 0.5)
	local barStr = "[" .. string.rep("█", filled) .. string.rep("░", empty) .. "] " .. tostring(pct) .. "%"
	if #label > 0 then
		return label .. " " .. barStr
	end
	return barStr
end

function TUI.divider(width: number?)
	local w = if width ~= nil and width > 0 then math.floor(width) else 40
	OS.print(string.rep("-", w))
end

return TUI
