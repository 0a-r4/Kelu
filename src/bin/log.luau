--!strict

local OS = require("@os")

local LOG_PATH = "/var/log/system.log"
local BACKUP_LOG_PATH = "/var/log/system.1.log"
local DEFAULT_TAIL_LINES = 20

local function getCombinedLines(): { string }
	local lines: { string } = {}
	local diskContent = OS.readFile(LOG_PATH)
	if diskContent ~= nil and #diskContent > 0 then
		for line in string.gmatch(diskContent, "([^\r\n]+)") do
			table.insert(lines, line)
		end
	end
	local pending = OS._peekLogs()
	for _, line in pending do
		if #line > 0 then
			table.insert(lines, line)
		end
	end
	return lines
end

local function printHelp()
	OS.print("Usage:")
	OS.print("  log            - Show the last 20 log lines")
	OS.print("  log tail [N]   - Show the last N log lines (default: 20)")
	OS.print("  log error      - Show only [ERROR] and [WARN] log lines")
	OS.print("  log clear      - Clear system.log and system.1.log")
	OS.print("  log help       - Show this help message")
end

local args = { ... }
local subcmd = args[1]

if subcmd == "help" or subcmd == "-h" or subcmd == "--help" then
	printHelp()
elseif subcmd == "error" then
	local lines = getCombinedLines()
	local matched = 0
	for _, line in lines do
		if string.find(line, "[ERROR]", 1, true) ~= nil or string.find(line, "[WARN]", 1, true) ~= nil then
			OS.print(line)
			matched += 1
		end
	end
	if matched == 0 then
		OS.print("(no error or warning logs)")
	end
elseif subcmd == "clear" then
	OS._drainLogs()
	OS.remove(LOG_PATH, false)
	OS.remove(BACKUP_LOG_PATH, false)
	OS.log("INFO", "log", "system logs cleared")
	OS.print("System logs cleared.")
elseif subcmd == nil or subcmd == "tail" then
	local count = DEFAULT_TAIL_LINES
	if subcmd == "tail" and args[2] ~= nil then
		local parsed = tonumber(args[2])
		if parsed == nil or parsed < 1 then
			OS.print("Usage: log tail [N] (N must be a positive integer)")
			return
		end
		count = math.floor(parsed)
	elseif subcmd ~= nil and subcmd ~= "tail" then
		printHelp()
		return
	end

	local lines = getCombinedLines()
	if #lines == 0 then
		OS.print("(no logs)")
		return
	end
	local startIdx = math.max(1, #lines - count + 1)
	for i = startIdx, #lines do
		OS.print(lines[i])
	end
else
	OS.print("Unknown subcommand: " .. tostring(subcmd))
	printHelp()
end
