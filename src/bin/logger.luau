--!strict

local OS = require("@os")

local LOG_PATH = "log/system.log"
local INTERVAL_SECONDS = 5

while true do
	local procCount = #OS.ps()
	local up = OS.uptime()
	local line = string.format("[uptime=%.1fs] procs=%d\n", up, procCount)
	OS.appendFile(LOG_PATH, line)
	OS.sleep(INTERVAL_SECONDS)
end
