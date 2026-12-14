--!strict

local LuteAdapter = require("./lute_adapter")
local Bus = require("./bus")
local CPU = require("./cpu")
local Kernel = require("../system/kernel")
local SyscallBridge = require("../system/syscall")
local Shell = require("../system/shell")

local KERNEL_BASE = 0x80000000
local RAMFS_BASE = 0x80010000
local RAM_SIZE = 8 * 1024 * 1024 -- 8 MiB

local serialChars: { string } = {}
local bootStartClock = LuteAdapter.clock()
local pendingBootLogs: { { level: string, tag: string, message: string, timestamp: number } } = {}
local activeBridge: SyscallBridge.SyscallBridge? = nil

local function inferLogLevel(msg: string): string
	if string.sub(msg, 1, 6) == "[FAIL]" then
		return "ERROR"
	end
	return "INFO"
end

local function halLog(msg: string)
	LuteAdapter.writeStdout(msg .. "\n")
	local cleaned = string.gsub(msg, "[\r\n]+$", "")
	if #cleaned > 0 then
		local level = inferLogLevel(cleaned)
		if activeBridge ~= nil then
			activeBridge:log(level, "boot", cleaned)
		else
			table.insert(pendingBootLogs, {
				level = level,
				tag = "boot",
				message = cleaned,
				timestamp = LuteAdapter.clock() - bootStartClock,
			})
		end
	end
end

local function bootStep(label: string, fn: () -> string?): boolean
	halLog(string.format("[INIT] %s...", label))
	local ok, resultOrErr = pcall(fn)
	if ok then
		if type(resultOrErr) == "string" and #resultOrErr > 0 then
			halLog(string.format("[ OK ] %s: %s", label, resultOrErr))
		else
			halLog(string.format("[ OK ] %s", label))
		end
		return true
	else
		halLog(string.format("[FAIL] %s: %s", label, tostring(resultOrErr)))
		return false
	end
end

local adapterName = (LuteAdapter :: any).name or "LuteAdapter"
halLog(string.format("[BOOT] Kelu Firmware v%s (HAL: %s)", Kernel.VERSION, tostring(adapterName)))

local projectRoot = LuteAdapter.getProjectRoot()
local bus: Bus.Bus
local cpu: CPU.CPU

local function bootKernel()
	for _ = 1, 10000 do
		assert(cpu:step(), "CPU halted unexpectedly during boot")
		if table.concat(serialChars) == Kernel.BOOT_BANNER and cpu.cycleCount >= 80 then
			for _ = 1, 128 do
				assert(cpu:step(), "CPU halted unexpectedly during RAMFS init")
			end
			return
		end
	end
	error("Kernel boot timed out")
end

if not bootStep("Virtual bus & memory initialization", function(): string?
	bus = Bus.new({
		ramSize = RAM_SIZE,
		cacheDir = projectRoot .. "/.cache",
		adapter = LuteAdapter,
		onSerialOut = function(byte: number)
			local ch = string.char(byte)
			table.insert(serialChars, ch)
			LuteAdapter.writeStdout(ch)
		end,
	})
	cpu = CPU.new(bus, KERNEL_BASE)
	local kernelBin = Kernel.buildKernel()
	bus:loadBinary(KERNEL_BASE, kernelBin)
	bootKernel()
	return nil
end) then
	if LuteAdapter.exit ~= nil then
		LuteAdapter.exit(1)
	end
	return
end

if not bootStep("Mount VFS (/bin, /sys RO; /home, /var RW)", function(): string?
	bus:mountCacheToRamfs(RAMFS_BASE)
	return nil
end) then
	if LuteAdapter.exit ~= nil then
		LuteAdapter.exit(1)
	end
	return
end

if not bootStep("Clean temporary directory (/home/tmp)", function(): string?
	bus:resetTmp()
	return nil
end) then
	if LuteAdapter.exit ~= nil then
		LuteAdapter.exit(1)
	end
	return
end

local bridge: SyscallBridge.SyscallBridge
local OS: SyscallBridge.OSAPI
local startupFailed = false

if not bootStep("Initialize scheduler & @os syscalls", function(): string?
	bridge = SyscallBridge.new(bus, cpu, {
		adapter = LuteAdapter,
		srcDir = projectRoot .. "/src",
	})
	activeBridge = bridge
	for _, entry in pendingBootLogs do
		bridge:log(entry.level, entry.tag, entry.message, entry.timestamp)
	end
	table.clear(pendingBootLogs)
	OS = bridge:createOS()
	bridge:spawnApp(function()
		if not bootStep("Execute startup.txt", function(): string?
			local launched = bridge:runStartupApps(OS)
			if #launched == 0 then
				return "no background daemons"
			end
			local parts: { string } = {}
			for _, item in launched do
				table.insert(parts, string.format("spawned '%s' (PID %d)", item.name, item.pid))
			end
			return table.concat(parts, ", ")
		end) then
			startupFailed = true
			bridge:shutdown()
			return
		end

		halLog("[INFO] Starting PID 1 (/sys/kernel/shell.luau)...\n")
		Shell.runInteractive(OS)
		bridge:shutdown()
	end)
	return nil
end) then
	if LuteAdapter.exit ~= nil then
		LuteAdapter.exit(1)
	end
	return
end

-- Single resident host-level Stdin reader loop running on Lute @std/task fiber
local stdinReaderTask = LuteAdapter.spawnTask(function()
	while true do
		local ok, line = LuteAdapter.readStdinLine()
		if not ok then
			bridge:pushStdinEof(line)
			break
		end
		local cleaned = string.gsub(line, "[\r\n]+$", "")
		bridge:pushStdin(cleaned)
	end
end)

bridge:run()
LuteAdapter.cancelTask(stdinReaderTask)
if LuteAdapter.exit ~= nil then
	LuteAdapter.exit(if startupFailed then 1 else 0)
end

