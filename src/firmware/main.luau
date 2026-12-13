--!strict

local LuteAdapter = require("./lute_adapter")
local Bus = require("./bus")
local CPU = require("./cpu")
local Kernel = require("../system/kernel")
local SyscallBridge = require("../system/syscall")
local Shell = require("../system/shell")

local KERNEL_BASE = 0x80000000
local RAMFS_BASE = 0x80010000
local RAM_SIZE = 1024 * 1024 -- 1 MiB

local serialChars: { string } = {}

local projectRoot = LuteAdapter.getProjectRoot()

local bus = Bus.new({
	ramSize = RAM_SIZE,
	cacheDir = projectRoot .. "/.cache",
	adapter = LuteAdapter,
	onSerialOut = function(byte: number)
		local ch = string.char(byte)
		table.insert(serialChars, ch)
		LuteAdapter.writeStdout(ch)
	end,
})

local cpu = CPU.new(bus, KERNEL_BASE)
local kernelBin = Kernel.buildKernel()
bus:loadBinary(KERNEL_BASE, kernelBin)
bus:resetTmp()
bus:mountCacheToRamfs(RAMFS_BASE)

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

bootKernel()

local bridge = SyscallBridge.new(bus, cpu, {
	adapter = LuteAdapter,
	srcDir = projectRoot .. "/src",
})
local OS = bridge:createOS()

bridge:spawnApp(function()
	bridge:runStartupApps(OS)
	Shell.runInteractive(OS)
end)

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

