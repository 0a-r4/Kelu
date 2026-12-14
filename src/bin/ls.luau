--!strict

local OS = require("@os")

local args = { ... }
local showAll = false
local target: string? = nil

for _, arg in args do
	if arg == "-a" then
		showAll = true
	elseif target == nil and type(arg) == "string" and #arg > 0 then
		target = arg
	end
end

local entries, err = OS.listDir(target)
if entries == nil then
	OS.print("Error: " .. tostring(err))
	return
end

local visibleCount = 0
for _, entry in entries do
	if showAll or string.sub(entry.name, 1, 1) ~= "." then
		visibleCount += 1
		if entry.type == "dir" then
			OS.print(entry.name .. "/")
		else
			OS.print(entry.name)
		end
	end
end

if visibleCount == 0 then
	OS.print("(empty)")
end