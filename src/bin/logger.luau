--!strict

local OS = require("@os")

local args = { ... }
local forceForeground = false
for _, arg in args do
	if arg == "--fg" then
		forceForeground = true
		break
	end
end

if not OS.isBackground() and not forceForeground then
	OS.print("[Warning] 'logger' is a background daemon. Run 'logger &' instead (or 'logger --fg' to force foreground).")
	return
end

local LOG_PATH = "/var/log/system.log"
local BACKUP_LOG_PATH = "/var/log/system.1.log"
local LOOP_INTERVAL_SECONDS = 1
local HEARTBEAT_INTERVAL_SECONDS = 30
local MAX_RAMFS_SLOTS = 256
local MAX_LOG_BYTES = 65536 -- 64 KB

local function ensureLogDir()
	local entries = OS.listDir("/var/log")
	if entries == nil then
		OS.mkdir("/home/log")
	end
end

local function rotateIfNeeded()
	local content = OS.readFile(LOG_PATH)
	if content ~= nil and #content > MAX_LOG_BYTES then
		OS.remove(BACKUP_LOG_PATH, false)
		OS.move(LOG_PATH, BACKUP_LOG_PATH)
		OS.writeFile(LOG_PATH, "")
	end
end

local function getDiskUsage(): (number, number)
	local files = OS.listFiles()
	local totalBytes = 0
	for _, fname in files do
		local content = OS.readFile(fname)
		if content ~= nil then
			totalBytes += #content
		end
	end
	return #files, totalBytes
end

ensureLogDir()
OS.log("INFO", "logger", "daemon started")

local prevProcs = #OS.ps()
local prevSlots = #OS.listFiles()
local lastLogTime = OS.uptime()

local function flushAndRotate()
	local hadLogFile = OS.readFile(LOG_PATH) ~= nil
	local drained = OS._drainLogs()
	if #drained > 0 then
		local chunk = table.concat(drained, "\n") .. "\n"
		OS.appendFile(LOG_PATH, chunk)
		if not hadLogFile then
			prevSlots = #OS.listFiles()
		end
	end

	local preRotateContent = OS.readFile(LOG_PATH)
	if preRotateContent ~= nil and #preRotateContent > MAX_LOG_BYTES then
		rotateIfNeeded()
		prevSlots = #OS.listFiles()
	end
end

flushAndRotate()

while true do
	OS.sleep(LOOP_INTERVAL_SECONDS)

	-- 1. Flush kernel ring buffer & rotate if > 64 KB
	flushAndRotate()

	-- 2. System monitor (instant event on change, 30s heartbeat when idle)
	local now = OS.uptime()
	local curProcs = #OS.ps()
	local curSlots, curBytes = getDiskUsage()

	if curProcs ~= prevProcs or curSlots ~= prevSlots then
		local procPart = if curProcs ~= prevProcs
			then string.format("procs: %d -> %d", prevProcs, curProcs)
			else string.format("procs: %d", curProcs)
		local diskPart = if curSlots ~= prevSlots
			then string.format("disk: %d -> %d/%d slots (%d B)", prevSlots, curSlots, MAX_RAMFS_SLOTS, curBytes)
			else string.format("disk: %d/%d slots (%d B)", curSlots, MAX_RAMFS_SLOTS, curBytes)
		OS.log("EVENT", "sysmon", procPart .. " | " .. diskPart)
		prevProcs = curProcs
		prevSlots = curSlots
		lastLogTime = now
	elseif (now - lastLogTime) >= HEARTBEAT_INTERVAL_SECONDS then
		local msg = string.format("alive | procs: %d | disk: %d/%d slots (%d B)", curProcs, curSlots, MAX_RAMFS_SLOTS, curBytes)
		OS.log("HEARTBEAT", "sysmon", msg)
		lastLogTime = now
	end
end
