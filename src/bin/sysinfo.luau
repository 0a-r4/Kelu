--!strict

local OS = require("@os")
local TUI = (require :: any)("./tui") :: {
	box: (title: string, lines: { string }) -> (),
	bar: (label: string, current: number, max: number, width: number?) -> string,
	divider: (width: number?) -> (),
}

local MAX_RAMFS_SLOTS = 256
local MAX_FILE_BYTES = 16384
local TOTAL_DISK_BYTES = 2097152 -- 2 MB (2 * 1024 * 1024)

local procs = OS.ps()
local files = OS.listFiles()

local totalBytes = 0
for _, fname in files do
	local content = OS.readFile(fname)
	if content ~= nil then
		totalBytes += #content
	end
end

local lines: { string } = {
	string.format("OS Name         : %s", OS.name),
	string.format("OS Version      : %s", OS.version()),
	"OS Architecture : RISC-V Virtual Hardware + Luau Kernel",
	string.format("Uptime          : %.2f s", OS.uptime()),
	string.format("Active Procs    : %d", #procs),
	string.format("Virtual Disk    : %d / %d slots (%d bytes used)", #files, MAX_RAMFS_SLOTS, totalBytes),
	TUI.bar("Slots", #files, MAX_RAMFS_SLOTS, 18),
	TUI.bar("Space", totalBytes, TOTAL_DISK_BYTES, 18),
}

TUI.box("Kelu System Info", lines)

local procLines: { string } = {
	string.format("%-5s %-20s %-10s %-4s", "PID", "NAME", "STATUS", "MODE"),
}
for _, p in procs do
	local mode = if p.isBackground then "BG" else "FG"
	table.insert(procLines, string.format("%-5d %-20s %-10s %-4s", p.pid, p.name, p.status, mode))
end

TUI.box("Running Processes", procLines)
