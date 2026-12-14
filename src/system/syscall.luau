--!strict

local Bus = require("../firmware/bus")
local CPU = require("../firmware/cpu")
local LuteAdapter = require("../firmware/lute_adapter")
local Kernel = require("./kernel")
local OS = require("./os")
local HostFsDriver = require("./host_fs_driver")
local VFS = require("./vfs")

export type OSAPI = OS.OS
export type ProcessInfo = OS.ProcessInfo
export type DirEntry = OS.DirEntry
export type HostAdapter = LuteAdapter.HostAdapter
export type StorageDriver = HostFsDriver.StorageDriver

export type BridgeConfig = {
	adapter: HostAdapter?,
	fsDriver: StorageDriver?,
	srcDir: string?,
	onPrint: ((...any) -> ())?,
	onReadLine: ((prompt: string?) -> string)?,
	maxSyscallSteps: number?,
	watchdogTimeout: number?,
	debug: boolean?,
}

type SyscallRequest = {
	pid: number,
	thread: thread,
	syscallId: number,
	name: string?,
	data: string?,
}

type PendingWait = {
	pid: number,
	thread: thread,
	syscallId: number,
}

export type ProcessStatus = "READY" | "RUNNING" | "SLEEPING" | "SYSCALL_WAIT" | "EXEC_WAIT" | "INPUT_WAIT" | "DEAD" | "TIMEOUT_KILLED"

type Process = {
	pid: number,
	name: string,
	co: thread,
	status: ProcessStatus,
	wakeupTime: number?,
	pendingInputPrompt: string?,
	isBackground: boolean,
	isPiped: boolean,
	isSandboxed: boolean,
	resumeArgs: { any },
	parentWaiterPid: number?,
	sliceStart: number,
	hasReadLine: boolean,
	cwd: string,
	stdoutHandler: ((...any) -> ())?,
	stdinQueue: { string }?,
}

export type SyscallBridge = {
	bus: Bus.Bus,
	cpu: CPU.CPU,
	adapter: HostAdapter,
	fsDriver: StorageDriver,
	vfs: VFS.VFS,
	srcDir: string,
	onPrint: (...any) -> (),
	onReadLine: (prompt: string?) -> string,
	maxSyscallSteps: number,
	watchdogTimeout: number,
	debug: boolean,
	stdinQueue: { string },

	createOS: (self: SyscallBridge) -> OSAPI,
	createSandboxEnv: (self: SyscallBridge, osApi: OSAPI?) -> { [string]: any },
	spawnApp: (self: SyscallBridge, fn: (...any) -> ...any, ...any) -> thread,
	runScript: (self: SyscallBridge, codeString: string, chunkName: string?, ...any) -> (boolean, string?),
	runStartupApps: (self: SyscallBridge, osApi: OSAPI?) -> { { name: string, pid: number } },
	pushStdin: (self: SyscallBridge, line: string) -> (),
	pushStdinEof: (self: SyscallBridge, reason: string?) -> (),
	log: (self: SyscallBridge, level: string?, tag: string, message: string, timestampOverride: number?) -> (),
	_drainLogs: (self: SyscallBridge) -> { string },
	_peekLogs: (self: SyscallBridge) -> { string },
	shutdown: (self: SyscallBridge) -> (),
	run: (self: SyscallBridge) -> (),
}

local SyscallBridge = {}
SyscallBridge.__index = SyscallBridge

-- Mailbox MMIO Register Addresses (matches src/kernel/kernel.luau)
local BRIDGE_STATUS = 0x20000000
local BRIDGE_SYSCALL_ID = 0x20000004
local BRIDGE_ARG_LEN = 0x20000008
local BRIDGE_RET_VAL = 0x2000000C
local BRIDGE_NAME_BUF = 0x20000100
local BRIDGE_DATA_BUF = 0x20000200

local MAX_NAME_LEN = VFS.MAX_NAME_LEN
local MAX_DATA_LEN = VFS.MAX_DATA_LEN
local MAX_RING_LOGS = 128

local ALLOWED_LOG_LEVELS: { [string]: boolean } = {
	DEBUG = true,
	INFO = true,
	WARN = true,
	ERROR = true,
	EVENT = true,
	HEARTBEAT = true,
}

type LogEntry = {
	timestamp: number,
	level: string,
	tag: string,
	message: string,
}

local function formatLogTimestamp(seconds: number): string
	local total = math.max(0, math.floor(seconds))
	local hrs = math.floor(total / 3600)
	local mins = math.floor((total % 3600) / 60)
	local secs = total % 60
	return string.format("%02d:%02d:%02d", hrs, mins, secs)
end

local function formatLogEntry(entry: LogEntry): string
	return string.format("[%s] [%s] [%s] %s", formatLogTimestamp(entry.timestamp), entry.level, entry.tag, entry.message)
end

local STATUS_IDLE = 0
local STATUS_REQUEST = 1
local STATUS_DONE = 2

local SYSCALL_WRITE_FILE = 1
local SYSCALL_READ_FILE = 2
local SYSCALL_LIST_FILES = 3
local SYSCALL_DELETE_FILE = 4

local U32_MOD = 4294967296
local DEFAULT_MAX_SYSCALL_STEPS = 500000
local DEFAULT_WATCHDOG_TIMEOUT = 0.2
local WATCHDOG_CHECK_INTERVAL = 256

-- Private unforgeable tokens for coroutine.yield() verification
local SYSCALL_TOKEN = table.freeze({})
local HOST_FS_TOKEN = table.freeze({})
local SLEEP_TOKEN = table.freeze({})
local EXEC_WAIT_TOKEN = table.freeze({})
local INPUT_WAIT_TOKEN = table.freeze({})
local TIMEOUT_TOKEN = table.freeze({})

type InsertionPoint = {
	line: number,
	col: number,
}

local function computeLineStarts(code: string): { number }
	local starts: { number } = { 1 }
	local idx = 1
	while true do
		local nl = string.find(code, "\n", idx, true)
		if nl == nil then
			break
		end
		table.insert(starts, nl + 1)
		idx = nl + 1
	end
	return starts
end

local function collectLoopInsertions(node: any, out: { InsertionPoint }, visited: { [any]: boolean })
	if type(node) ~= "table" or visited[node] then
		return
	end
	visited[node] = true

	local tag = node.tag
	if tag == "while" or tag == "for" or tag == "forin" then
		local kw = node.doKeyword
		if type(kw) == "table" and type(kw.location) == "table" then
			table.insert(out, {
				line = kw.location.endLine :: number,
				col = kw.location.endColumn :: number,
			})
		end
	elseif tag == "repeat" then
		local kw = node.repeatKeyword
		if type(kw) == "table" and type(kw.location) == "table" then
			table.insert(out, {
				line = kw.location.endLine :: number,
				col = kw.location.endColumn :: number,
			})
		end
	end

	for k, v in node do
		if type(v) == "table" and k ~= "location" and k ~= "leadingTrivia" and k ~= "trailingTrivia" then
			collectLoopInsertions(v, out, visited)
		end
	end
end

local function instrumentWatchdog(adapter: HostAdapter, code: string): string
	local parseOk, ast = pcall(adapter.parseSyntax, code)
	if not parseOk or type(ast) ~= "table" then
		return code
	end

	local points: { InsertionPoint } = {}
	collectLoopInsertions((ast :: any).root, points, {})
	if #points == 0 then
		return code
	end

	table.sort(points, function(a: InsertionPoint, b: InsertionPoint): boolean
		if a.line ~= b.line then
			return a.line > b.line
		end
		return a.col > b.col
	end)

	local lineStarts = computeLineStarts(code)
	local result = code
	for _, pt in points do
		local lineStart = lineStarts[pt.line]
		if lineStart ~= nil then
			local offset = lineStart + pt.col - 1
			result = string.sub(result, 1, offset - 1) .. " __os_watchdog_tick__();" .. string.sub(result, offset)
		end
	end

	return result
end

local RAMFS_SUBDIRS: { [string]: boolean } = {
	app = true,
	data = true,
	log = true,
	tmp = true,
}

local function resolveExecutable(osApi: OSAPI, filename: string): (string?, string)
	local hasLuauExt = string.sub(filename, -5) == ".luau"
	local withExt = if hasLuauExt then filename else (filename .. ".luau")

	-- Explicit path (contains '/' or starts with '~')
	if string.find(filename, "/", 1, true) ~= nil or string.sub(filename, 1, 1) == "~" then
		local code = osApi.readFile(filename)
		if code ~= nil then
			return code, filename
		end
		if not hasLuauExt then
			code = osApi.readFile(withExt)
			if code ~= nil then
				return code, withExt
			end
		end
		return nil, filename
	end

	-- Search order: current directory (./<app>.luau) -> /home/app/<app>.luau -> /bin/<app>.luau
	local cwd = osApi.cwd()
	local cwdPrefix = if cwd == "/" then "/" else (cwd .. "/")

	local cwdCode = osApi.readFile(cwdPrefix .. withExt)
	if cwdCode ~= nil then
		return cwdCode, cwdPrefix .. withExt
	end
	if not hasLuauExt then
		local cwdRaw = osApi.readFile(cwdPrefix .. filename)
		if cwdRaw ~= nil then
			return cwdRaw, cwdPrefix .. filename
		end
	end

	local appCode = osApi.readFile("/home/app/" .. withExt)
	if appCode ~= nil then
		return appCode, "/home/app/" .. withExt
	end
	if not hasLuauExt then
		local appRaw = osApi.readFile("/home/app/" .. filename)
		if appRaw ~= nil then
			return appRaw, "/home/app/" .. filename
		end
	end

	local binCode = osApi.readFile("/bin/" .. withExt)
	if binCode ~= nil then
		return binCode, "/bin/" .. withExt
	end
	if not hasLuauExt then
		local binRaw = osApi.readFile("/bin/" .. filename)
		if binRaw ~= nil then
			return binRaw, "/bin/" .. filename
		end
	end

	return nil, filename
end

local function toSigned32(u: number): number
	if u >= 0x80000000 then
		return u - U32_MOD
	end
	return u
end

local function writeNullTerminatedString(bus: Bus.Bus, addr: number, str: string, maxLen: number)
	local len = math.min(#str, maxLen - 1)
	for i = 1, len do
		local b: number = string.byte(str, i)
		bus:write8(addr + i - 1, b)
	end
	bus:write8(addr + len, 0)
end

local function writeBytes(bus: Bus.Bus, addr: number, data: string, maxLen: number): number
	local len = math.min(#data, maxLen)
	for i = 1, len do
		local b: number = string.byte(data, i)
		bus:write8(addr + i - 1, b)
	end
	return len
end

local function readBytes(bus: Bus.Bus, addr: number, len: number): string
	local chars: { string } = {}
	for i = 1, len do
		table.insert(chars, string.char(bus:read8(addr + i - 1)))
	end
	return table.concat(chars)
end

local function readNullTerminatedString(bus: Bus.Bus, addr: number, maxLen: number): string
	local chars: { string } = {}
	for i = 0, maxLen - 1 do
		local b = bus:read8(addr + i)
		if b == 0 then
			break
		end
		table.insert(chars, string.char(b))
	end
	return table.concat(chars)
end

local function splitLines(str: string): { string }
	local result: { string } = {}
	for line in string.gmatch(str, "([^\n]+)") do
		if #line > 0 then
			table.insert(result, line)
		end
	end
	return result
end

local function stripLineEnding(line: string): string
	if string.sub(line, -2) == "\r\n" then
		return string.sub(line, 1, -3)
	elseif string.sub(line, -1) == "\n" or string.sub(line, -1) == "\r" then
		return string.sub(line, 1, -2)
	end
	return line
end

local function splitStdinLines(text: string): { string }
	local lines: { string } = {}
	if #text == 0 then
		return lines
	end
	local normalized = string.gsub(text, "\r\n", "\n")
	normalized = string.gsub(normalized, "\r", "\n")
	local pos = 1
	while pos <= #normalized do
		local nl = string.find(normalized, "\n", pos, true)
		if nl == nil then
			local tail = string.sub(normalized, pos)
			if #tail > 0 then
				table.insert(lines, tail)
			end
			break
		else
			table.insert(lines, string.sub(normalized, pos, nl - 1))
			pos = nl + 1
		end
	end
	return lines
end

function SyscallBridge.new(bus: Bus.Bus, cpu: CPU.CPU, config: BridgeConfig?): SyscallBridge
	local cfg: BridgeConfig = config or ({} :: BridgeConfig)
	local adapter = cfg.adapter or bus.adapter or LuteAdapter
	local defaultPrint = function(...: any)
		print(...)
	end
	local defaultReadLine = function(prompt: string?): string
		local ok, line = adapter.readStdinLine(prompt)
		if not ok then
			error(line)
		end
		return line
	end
	local srcDir = cfg.srcDir or (adapter.getProjectRoot() .. "/src")
	local fsDriver: StorageDriver = cfg.fsDriver or HostFsDriver.new(adapter)
	local vfs = VFS.new({
		driver = fsDriver,
		srcDir = srcDir,
		cacheDir = bus.cacheDir,
	})
	local systemDirCache: { [string]: { string } } = {}
	local systemFileCache: { [string]: string } = {}
	for _, sub in { "bin", "lib", "config" } do
		local entries = fsDriver:listDirectory(srcDir .. "/" .. sub)
		local list: { string } = {}
		if type(entries) == "table" then
			for _, entry in entries do
				if entry.type == "file" then
					local relPath = sub .. "/" .. entry.name
					table.insert(list, relPath)
					local content = fsDriver:readFile(srcDir .. "/" .. relPath)
					if content ~= nil then
						systemFileCache[relPath] = content
					end
				end
			end
			table.sort(list)
		end
		systemDirCache[sub] = list
	end
	local self = setmetatable({
		bus = bus,
		cpu = cpu,
		adapter = adapter,
		fsDriver = fsDriver,
		vfs = vfs,
		srcDir = srcDir,
		_cacheDir = bus.cacheDir,
		_defaultCwd = "/home",
		_systemDirCache = systemDirCache,
		_systemFileCache = systemFileCache,
		onPrint = cfg.onPrint or defaultPrint,
		onReadLine = cfg.onReadLine or defaultReadLine,
		_hasCustomReadLine = cfg.onReadLine ~= nil,
		maxSyscallSteps = cfg.maxSyscallSteps or DEFAULT_MAX_SYSCALL_STEPS,
		watchdogTimeout = cfg.watchdogTimeout or DEFAULT_WATCHDOG_TIMEOUT,
		debug = cfg.debug or false,
		_bootTime = adapter.clock(),
		_nextPid = 1,
		_processes = {} :: { [number]: Process },
		_threadToPid = {} :: { [thread]: number },
		_readyQueue = {} :: { number },
		_sleepingQueue = {} :: { number },
		_inputWaitQueue = {} :: { number },
		stdinQueue = {} :: { string },
		_inputEof = false,
		_inputError = nil :: string?,
		_foregroundStack = {} :: { number },
		_syscallQueue = {} :: { SyscallRequest },
		_activeSyscall = nil :: PendingWait?,
		_hostFsQueue = {} :: { { pid: number, fn: () -> ...any } },
		_logRing = {} :: { LogEntry },
		_diskWarnTriggered = false,
		_shutdownRequested = false,
	}, SyscallBridge)
	return (self :: any) :: SyscallBridge
end

function SyscallBridge.log(self: SyscallBridge, level: string?, tag: string, message: string, timestampOverride: number?)
	local anySelf: any = self
	local normalizedLevel = "INFO"
	if type(level) == "string" and #level > 0 then
		local upper = string.upper(level)
		if ALLOWED_LOG_LEVELS[upper] then
			normalizedLevel = upper
		end
	end
	local safeTag = if type(tag) == "string" and #tag > 0 then tag else "sys"
	local safeMsg = if message ~= nil then tostring(message) else ""
	local ts = if timestampOverride ~= nil then timestampOverride else (anySelf.adapter.clock() - anySelf._bootTime)

	local ring: { LogEntry } = anySelf._logRing
	if #ring >= MAX_RING_LOGS then
		table.remove(ring, 1)
	end
	table.insert(ring, {
		timestamp = ts,
		level = normalizedLevel,
		tag = safeTag,
		message = safeMsg,
	})
end

function SyscallBridge._peekLogs(self: SyscallBridge): { string }
	local anySelf: any = self
	local out: { string } = {}
	for _, entry in anySelf._logRing :: { LogEntry } do
		table.insert(out, formatLogEntry(entry))
	end
	return out
end

function SyscallBridge._drainLogs(self: SyscallBridge): { string }
	local anySelf: any = self
	local out = self:_peekLogs()
	table.clear(anySelf._logRing)
	return out
end

function SyscallBridge._checkDiskThreshold(self: any)
	local usedSlots, usedBytes, overThreshold = self.vfs:checkDiskUsage(self.bus.ram, self.bus.ramSize)
	if overThreshold and not self._diskWarnTriggered then
		self._diskWarnTriggered = true
		self:log(
			"WARN",
			"vfs",
			string.format(
				"Virtual disk usage exceeded 80%% (%d/%d slots, %d/%d B)",
				usedSlots,
				VFS.MAX_DISK_SLOTS,
				usedBytes,
				VFS.MAX_DISK_BYTES
			)
		)
	elseif not overThreshold and self._diskWarnTriggered then
		self._diskWarnTriggered = false
	end
end

function SyscallBridge._writeMailboxRequest(self: any, req: SyscallRequest)
	if req.name ~= nil then
		writeNullTerminatedString(self.bus, BRIDGE_NAME_BUF, req.name, MAX_NAME_LEN)
	else
		self.bus:write8(BRIDGE_NAME_BUF, 0)
	end

	if req.data ~= nil then
		local writtenLen = writeBytes(self.bus, BRIDGE_DATA_BUF, req.data, MAX_DATA_LEN)
		self.bus:write32(BRIDGE_ARG_LEN, writtenLen)
	else
		self.bus:write32(BRIDGE_ARG_LEN, 0)
	end

	self.bus:write32(BRIDGE_SYSCALL_ID, req.syscallId)
	self.bus:write32(BRIDGE_STATUS, STATUS_REQUEST)

	self._activeSyscall = {
		pid = req.pid,
		thread = req.thread,
		syscallId = req.syscallId,
	} :: PendingWait
end

function SyscallBridge._invokeSyscall(self: any, syscallId: number, name: string?, data: string?): (number, string)
	local co = coroutine.running()
	local pid: number? = if co ~= nil then self._threadToPid[co] else nil
	if co == nil or pid == nil then
		error("OS syscalls must be invoked inside an app coroutine")
	end

	local proc: Process? = self._processes[pid]
	if proc == nil or proc.status == "DEAD" or proc.status == "TIMEOUT_KILLED" then
		error("Cannot invoke syscall on terminated process")
	end

	local req: SyscallRequest = {
		pid = pid,
		thread = co,
		syscallId = syscallId,
		name = name,
		data = data,
	}

	proc.status = "SYSCALL_WAIT"

	if self._activeSyscall == nil and #self._syscallQueue == 0 then
		self:_writeMailboxRequest(req)
	else
		table.insert(self._syscallQueue, req)
	end

	-- Yield to scheduler with private SYSCALL_TOKEN while RISC-V kernel processes the mailbox request
	local retVal, outData = coroutine.yield(SYSCALL_TOKEN)
	return retVal :: number, outData :: string
end

function SyscallBridge._runHostFs(self: any, fn: () -> ...any): ...any
	local co = coroutine.running()
	local pid: number? = if co ~= nil then self._threadToPid[co] else nil
	if co == nil or pid == nil then
		return fn()
	end
	local proc: Process? = self._processes[pid]
	if proc == nil or proc.status == "DEAD" or proc.status == "TIMEOUT_KILLED" then
		error("Cannot invoke host FS on terminated process")
	end
	proc.status = "SYSCALL_WAIT"
	table.insert(self._hostFsQueue, { pid = pid, fn = fn })
	return coroutine.yield(HOST_FS_TOKEN)
end

function SyscallBridge.createSandboxEnv(self: SyscallBridge, osApi: OSAPI?): { [string]: any }
	local api = osApi or self:createOS()
	if not table.isfrozen(api) then
		table.freeze(api)
	end

	local moduleCache: { [string]: any } = {}
	local loadingModules: { [string]: boolean } = {}
	local env: { [string]: any }

	local function sandboxRequire(moduleName: string): any
		if type(moduleName) ~= "string" then
			error("Sandbox Violation: Access denied to module " .. tostring(moduleName))
		end

		if moduleName == "@os" then
			return api
		end

		if string.sub(moduleName, 1, 5) == "@lib/" then
			local rel = string.sub(moduleName, 6)
			if
				#rel == 0
				or string.find(rel, "..", 1, true) ~= nil
				or string.find(rel, "\\", 1, true) ~= nil
				or string.find(rel, "\0", 1, true) ~= nil
			then
				error("Sandbox Violation: Access denied to module " .. tostring(moduleName))
			end
			local libFilename = "lib/" .. (if string.sub(rel, -5) == ".luau" then rel else (rel .. ".luau"))
			if moduleCache[libFilename] ~= nil then
				return moduleCache[libFilename]
			end
			if loadingModules[libFilename] then
				error("Circular dependency detected while requiring " .. tostring(moduleName))
			end
			local anySelf: any = self
			local code: string? = anySelf._systemFileCache[libFilename]
			if code == nil then
				code = anySelf.vfs.driver:readFile(anySelf.srcDir .. "/" .. libFilename)
			end
			if code == nil then
				error("Library module not found: " .. libFilename)
			end
			local instrumented = instrumentWatchdog(self.adapter, code)
			local wrappedCode = "return function(__os_watchdog_tick__)\n" .. instrumented .. "\nend"
			local compileOk, bytecodeOrErr = pcall(self.adapter.compile, wrappedCode)
			if not compileOk then
				error(tostring(bytecodeOrErr))
			end
			local loadOk, factoryOrErr = pcall(self.adapter.load, bytecodeOrErr, "@" .. libFilename, env :: { [any]: any })
			if not loadOk then
				error(tostring(factoryOrErr))
			end
			local fnOrErr = (factoryOrErr :: () -> (any) -> any)()
			local tickCount = 0
			local anySelf: any = self
			local function libWatchdogTick()
				tickCount += 1
				if tickCount % WATCHDOG_CHECK_INTERVAL == 0 then
					local co = coroutine.running()
					local pid: number? = if co ~= nil then anySelf._threadToPid[co] else nil
					local proc: Process? = if pid ~= nil then anySelf._processes[pid] else nil
					if proc ~= nil and (anySelf.adapter.clock() - proc.sliceStart) >= anySelf.watchdogTimeout then
						coroutine.yield(TIMEOUT_TOKEN)
					end
				end
			end
			loadingModules[libFilename] = true
			local runOk, modResult = pcall(fnOrErr :: ((() -> ()) -> any), libWatchdogTick)
			loadingModules[libFilename] = nil
			if not runOk then
				error(modResult)
			end
			local exported = if modResult ~= nil then modResult else true
			moduleCache[libFilename] = exported
			return exported
		end

		if string.sub(moduleName, 1, 2) == "./" then
			local rel = string.sub(moduleName, 3)
			if
				#rel == 0
				or string.find(rel, "..", 1, true) ~= nil
				or string.find(rel, "/", 1, true) ~= nil
				or string.find(rel, "\\", 1, true) ~= nil
			then
				error("Sandbox Violation: Access denied to module " .. tostring(moduleName))
			end

			local filename = if string.sub(rel, -5) == ".luau" then rel else (rel .. ".luau")

			if moduleCache[filename] ~= nil then
				return moduleCache[filename]
			end

			if loadingModules[filename] then
				error("Circular dependency detected while requiring " .. tostring(moduleName))
			end

			local anySelf: any = self
			local code = api.readFile(filename)
			if code == nil then
				code = api.readFile("/home/app/" .. filename)
			end
			if code == nil then
				local libKey = "lib/" .. filename
				code = anySelf._systemFileCache[libKey]
				if code == nil then
					code = anySelf.vfs.driver:readFile(anySelf.srcDir .. "/" .. libKey)
				end
			end
			if code == nil then
				error("Module not found in RAMFS or src/lib: " .. filename)
			end

			local instrumented = instrumentWatchdog(self.adapter, code)
			local wrappedCode = "return function(__os_watchdog_tick__)\n" .. instrumented .. "\nend"
			local compileOk, bytecodeOrErr = pcall(self.adapter.compile, wrappedCode)
			if not compileOk then
				error(tostring(bytecodeOrErr))
			end

			local loadOk, factoryOrErr = pcall(self.adapter.load, bytecodeOrErr, "@" .. filename, env :: { [any]: any })
			if not loadOk then
				error(tostring(factoryOrErr))
			end

			local fnOrErr = (factoryOrErr :: () -> (any) -> any)()
			local tickCount = 0
			local anySelf: any = self
			local function moduleWatchdogTick()
				tickCount += 1
				if tickCount % WATCHDOG_CHECK_INTERVAL == 0 then
					local co = coroutine.running()
					local pid: number? = if co ~= nil then anySelf._threadToPid[co] else nil
					local proc: Process? = if pid ~= nil then anySelf._processes[pid] else nil
					if proc ~= nil and (anySelf.adapter.clock() - proc.sliceStart) >= anySelf.watchdogTimeout then
						coroutine.yield(TIMEOUT_TOKEN)
					end
				end
			end

			loadingModules[filename] = true
			local runOk, modResult = pcall(fnOrErr :: ((() -> ()) -> any), moduleWatchdogTick)
			loadingModules[filename] = nil

			if not runOk then
				error(modResult)
			end

			local exported = if modResult ~= nil then modResult else true
			moduleCache[filename] = exported
			return exported
		end

		error("Sandbox Violation: Access denied to module " .. tostring(moduleName))
	end

	-- Strict whitelist environment: block getfenv, setfenv, loadstring, debug, collectgarbage, os, io, @std/*
	env = {
		assert = assert,
		error = error,
		ipairs = ipairs,
		next = next,
		pairs = pairs,
		pcall = pcall,
		xpcall = xpcall,
		select = select,
		tonumber = tonumber,
		tostring = tostring,
		type = type,
		typeof = typeof,
		unpack = table.unpack,
		print = api.print,
		require = sandboxRequire,

		math = table.freeze(table.clone(math)),
		string = table.freeze(table.clone(string)),
		table = table.freeze(table.clone(table)),
		bit32 = table.freeze(table.clone(bit32)),
		buffer = table.freeze(table.clone(buffer)),
		utf8 = table.freeze(table.clone(utf8)),
		coroutine = table.freeze(table.clone(coroutine)),
	}
	env._G = env
	table.freeze(env)

	return env
end

function SyscallBridge.pushStdin(self: SyscallBridge, chunk: string)
	local anySelf: any = self
	if string.find(chunk, "\x0B", 1, true) ~= nil then
		local fgPid: number? = anySelf:_getForegroundPid()
		if fgPid ~= nil and fgPid > 1 then
			anySelf:_handleCtrlK()
		else
			table.clear(anySelf.stdinQueue)
		end
		return
	end
	local normalized = string.gsub(chunk, "\r\n", "\n")
	normalized = string.gsub(normalized, "\r", "\n")
	local firstNl = string.find(normalized, "\n", 1, true)
	if firstNl == nil then
		table.insert(anySelf.stdinQueue, stripLineEnding(normalized))
		return
	end

	local pos = 1
	while pos <= #normalized do
		local nl = string.find(normalized, "\n", pos, true)
		if nl == nil then
			local tail = string.sub(normalized, pos)
			if #tail > 0 then
				table.insert(anySelf.stdinQueue, stripLineEnding(tail))
			end
			break
		else
			table.insert(anySelf.stdinQueue, stripLineEnding(string.sub(normalized, pos, nl - 1)))
			pos = nl + 1
		end
	end
end

function SyscallBridge.pushStdinEof(self: SyscallBridge, reason: string?)
	local anySelf: any = self
	anySelf._inputEof = true
	anySelf._inputError = reason or "EOF"
end

function SyscallBridge._pushForeground(self: any, pid: number)
	self:_removeForeground(pid)
	table.insert(self._foregroundStack, pid)
end

function SyscallBridge._removeForeground(self: any, pid: number)
	for i = #self._foregroundStack, 1, -1 do
		if self._foregroundStack[i] == pid then
			table.remove(self._foregroundStack, i)
		end
	end
end

function SyscallBridge._getForegroundPid(self: any): number?
	for i = #self._foregroundStack, 1, -1 do
		local pid: number = self._foregroundStack[i]
		local proc: Process? = self._processes[pid]
		if proc ~= nil and proc.status ~= "DEAD" and proc.status ~= "TIMEOUT_KILLED" and coroutine.status(proc.co) ~= "dead" then
			return pid
		end
	end
	return nil
end

function SyscallBridge._getCurrentCwd(self: any): string
	local co = coroutine.running()
	local pid: number? = if co ~= nil then self._threadToPid[co] else nil
	if pid ~= nil then
		local proc: Process? = self._processes[pid]
		if proc ~= nil then
			return proc.cwd
		end
	end
	return self._defaultCwd or "/home"
end

function SyscallBridge._setCurrentCwd(self: any, newCwd: string)
	local co = coroutine.running()
	local pid: number? = if co ~= nil then self._threadToPid[co] else nil
	if pid ~= nil then
		local proc: Process? = self._processes[pid]
		if proc ~= nil then
			proc.cwd = newCwd
			return
		end
	end
	self._defaultCwd = newCwd
end

function SyscallBridge._registerProcess(
	self: any,
	name: string,
	co: thread,
	isBackground: boolean,
	isSandboxed: boolean,
	resumeArgs: { any },
	parentWaiterPid: number?,
	cwd: string?
): Process
	local pid = self._nextPid
	self._nextPid += 1

	local proc: Process = {
		pid = pid,
		name = name,
		co = co,
		status = "READY",
		wakeupTime = nil,
		pendingInputPrompt = nil,
		isBackground = isBackground,
		isPiped = false,
		isSandboxed = isSandboxed,
		resumeArgs = resumeArgs,
		parentWaiterPid = parentWaiterPid,
		sliceStart = os.clock(),
		hasReadLine = false,
		cwd = cwd or self:_getCurrentCwd(),
		stdoutHandler = nil,
		stdinQueue = nil,
	}

	self._processes[pid] = proc
	self._threadToPid[co] = pid
	if not isBackground then
		self:_pushForeground(pid)
	end
	table.insert(self._readyQueue, pid)
	return proc
end

function SyscallBridge._wakeParent(self: any, proc: Process, ok: boolean, errMsg: string?)
	local parentPid = proc.parentWaiterPid
	if parentPid == nil then
		return
	end
	proc.parentWaiterPid = nil
	local parentProc: Process? = self._processes[parentPid]
	if parentProc ~= nil and parentProc.status ~= "DEAD" and parentProc.status ~= "TIMEOUT_KILLED" then
		parentProc.status = "READY"
		parentProc.resumeArgs = { ok, errMsg }
		table.insert(self._readyQueue, parentPid)
	end
end

function SyscallBridge._cleanupProcess(self: any, proc: Process)
	self:_removeForeground(proc.pid)
	self._processes[proc.pid] = nil
	self._threadToPid[proc.co] = nil
end

function SyscallBridge._killProcess(self: any, pid: number, reason: string?, markStatus: ProcessStatus?): boolean
	-- Protect PID 1 (Main Shell)
	if pid == 1 then
		return false
	end

	local proc: Process? = self._processes[pid]
	if proc == nil or proc.status == "DEAD" or proc.status == "TIMEOUT_KILLED" then
		return false
	end

	local finalStatus: ProcessStatus = markStatus or "DEAD"
	proc.status = finalStatus

	for i = #self._readyQueue, 1, -1 do
		if self._readyQueue[i] == pid then
			table.remove(self._readyQueue, i)
		end
	end
	for i = #self._sleepingQueue, 1, -1 do
		if self._sleepingQueue[i] == pid then
			table.remove(self._sleepingQueue, i)
		end
	end
	for i = #self._inputWaitQueue, 1, -1 do
		if self._inputWaitQueue[i] == pid then
			table.remove(self._inputWaitQueue, i)
		end
	end
	for i = #self._syscallQueue, 1, -1 do
		if self._syscallQueue[i].pid == pid then
			table.remove(self._syscallQueue, i)
		end
	end
	for i = #self._hostFsQueue, 1, -1 do
		if self._hostFsQueue[i].pid == pid then
			table.remove(self._hostFsQueue, i)
		end
	end

	local runningCo = coroutine.running()
	if proc.co ~= runningCo then
		pcall(coroutine.close, proc.co)
	end

	self:_wakeParent(proc, false, reason or "Process killed")
	self:_cleanupProcess(proc)
	return true
end

function SyscallBridge._handleCtrlK(self: any): boolean
	local fgPid: number? = self:_getForegroundPid()
	if fgPid == nil or fgPid <= 1 then
		table.clear(self.stdinQueue)
		return false
	end
	local fgProc: Process? = self._processes[fgPid]
	if fgProc == nil then
		return false
	end
	local procName = fgProc.name
	self.onPrint("^K")
	self.onPrint(string.format("[Interrupted] PID %d (%s) terminated (Ctrl+K)", fgPid, procName))
	self:log("WARN", "kernel", string.format("PID %d (%s) interrupted by user (Ctrl+K)", fgPid, procName))
	return self:_killProcess(fgPid, "Interrupted by user (Ctrl+K)", "DEAD")
end

function SyscallBridge._compileSandboxedCode(self: any, codeString: string, chunkName: string, osApi: OSAPI): (boolean, (((() -> ()), ...any) -> ...any)?, string?)
	local sandboxEnv = self:createSandboxEnv(osApi)
	local instrumented = instrumentWatchdog(self.adapter, codeString)
	local wrappedCode = "return function(__os_watchdog_tick__, ...)\n" .. instrumented .. "\nend"

	local compileOk, compileResult = pcall(self.adapter.compile, wrappedCode)
	if not compileOk then
		return false, nil, tostring(compileResult)
	end

	local loadOk, factoryOrErr = pcall(self.adapter.load, compileResult, chunkName, sandboxEnv :: { [any]: any })
	if not loadOk then
		return false, nil, tostring(factoryOrErr)
	end

	local okFactory, appFnOrErr = pcall(factoryOrErr :: () -> any)
	if not okFactory or type(appFnOrErr) ~= "function" then
		return false, nil, tostring(appFnOrErr)
	end

	return true, appFnOrErr :: ((() -> ()), ...any) -> ...any, nil
end

function SyscallBridge.createOS(self: SyscallBridge): OSAPI
	local bridge: any = self

	local function writeFileImpl(filename: string, content: string): (number, string?)
		local target = bridge.vfs:resolvePath(bridge:_getCurrentCwd(), filename)
		if not target.ok then
			return -1, target.err
		end
		if target.zone == "unmapped" then
			return -1, VFS.NOT_FOUND_ERR
		end
		if target.readOnly or target.zone ~= "rw" then
			return -1, VFS.READONLY_ERR
		end
		if target.isMountRoot or target.relCachePath == nil or target.relCachePath == "" or target.hostPath == nil then
			return -1, VFS.READONLY_ERR
		end
		local targetHost = target.hostPath :: string
		local parentHost = bridge.vfs:getParentHostPath(target)
		if parentHost == nil then
			return -1, "Parent directory does not exist"
		end
		local isTargetDir, isParentDir = bridge:_runHostFs(function(): (boolean, boolean)
			return bridge.vfs.driver:getType(targetHost) == "dir", bridge.vfs.driver:getType(parentHost) == "dir"
		end)
		if isTargetDir then
			return -1, "Is a directory: " .. target.virtualPath
		end
		if not isParentDir then
			return -1, "Parent directory does not exist"
		end
		if bridge.vfs:isRamfsPath(target.relCachePath) and #content <= MAX_DATA_LEN then
			local retVal = bridge:_invokeSyscall(SYSCALL_WRITE_FILE, target.relCachePath, content)
			if retVal < 0 then
				return -1, "Failed to write file (RAMFS full)"
			end
			return retVal, nil
		else
			local ok, err = bridge:_runHostFs(function(): (boolean, any)
				return pcall(function()
					bridge.vfs.driver:writeFile(targetHost, content)
				end)
			end)
			if not ok then
				return -1, tostring(err)
			end
			return #content, nil
		end
	end

	local osApi: OSAPI
	osApi = {
		name = Kernel.OS_NAME,
		version = function(): string
			return Kernel.VERSION
		end,
		writeFile = writeFileImpl,

		appendFile = function(path: string, content: string): (boolean, string?)
			local target = bridge.vfs:resolvePath(bridge:_getCurrentCwd(), path)
			if not target.ok then
				return false, target.err
			end
			if target.zone == "unmapped" then
				return false, VFS.NOT_FOUND_ERR
			end
			if target.readOnly or target.zone ~= "rw" then
				return false, VFS.READONLY_ERR
			end
			local existing = osApi.readFile(path)
			local newContent = if existing ~= nil then (existing .. content) else content
			local written, writeErr = writeFileImpl(path, newContent)
			if written < 0 then
				return false, writeErr or "Failed to write file (RAMFS full or invalid path)"
			end
			return true, nil
		end,

		readFile = function(filename: string): string?
			local target = bridge.vfs:resolvePath(bridge:_getCurrentCwd(), filename)
			if not target.ok or target.zone == "unmapped" or target.zone == "virtual_dir" then
				return nil
			end
			if target.zone == "rw" and target.hostPath ~= nil then
				if bridge.vfs:isRamfsPath(target.relCachePath) then
					local retVal, outData = bridge:_invokeSyscall(SYSCALL_READ_FILE, target.relCachePath, nil)
					if retVal >= 0 then
						return outData
					end
				end
				local hostPath = target.hostPath
				return bridge:_runHostFs(function(): string?
					if bridge.vfs.driver:getType(hostPath) == "file" then
						return bridge.vfs.driver:readFile(hostPath)
					end
					return nil
				end)
			elseif target.zone == "ro" and target.hostPath ~= nil then
				local hostPath = target.hostPath
				return bridge:_runHostFs(function(): string?
					if bridge.vfs.driver:getType(hostPath) == "file" then
						return bridge.vfs.driver:readFile(hostPath)
					end
					return nil
				end)
			end
			return nil
		end,

		listFiles = function(dir: string?): { string }
			if dir ~= nil then
				local cleaned = if string.sub(dir, -1) == "/" then string.sub(dir, 1, -2) else dir
				if cleaned == "bin" or cleaned == "/bin" then
					local cached: { string }? = bridge._systemDirCache["bin"]
					if cached ~= nil then
						return table.clone(cached)
					end
					return {}
				end
				if cleaned == "app" or cleaned == "data" or cleaned == "log" or cleaned == "tmp" then
					local retVal, outData = bridge:_invokeSyscall(SYSCALL_LIST_FILES, nil, nil)
					if retVal <= 0 or #outData == 0 then
						return {}
					end
					local prefix = cleaned .. "/"
					local result: { string } = {}
					for _, name in splitLines(outData) do
						if string.sub(name, 1, #prefix) == prefix then
							table.insert(result, name)
						end
					end
					table.sort(result)
					return result
				end
				return {}
			end
			local retVal, outData = bridge:_invokeSyscall(SYSCALL_LIST_FILES, nil, nil)
			if retVal <= 0 or #outData == 0 then
				return {}
			end
			return splitLines(outData)
		end,

		deleteFile = function(filename: string): boolean
			local ok = osApi.remove(filename, false)
			return ok
		end,

		cwd = function(): string
			return bridge:_getCurrentCwd()
		end,

		chdir = function(path: string?): (boolean, string?)
			local raw = if path == nil or #path == 0 then "/home" else path
			local target = bridge.vfs:resolvePath(bridge:_getCurrentCwd(), raw)
			if not target.ok then
				return false, target.err
			end
			if target.zone == "virtual_dir" then
				bridge:_setCurrentCwd(target.virtualPath)
				return true, nil
			end
			if target.zone == "unmapped" or target.hostPath == nil then
				return false, VFS.NOT_FOUND_ERR
			end
			local hostPath = target.hostPath
			local ftype = bridge:_runHostFs(function(): string?
				return bridge.vfs.driver:getType(hostPath)
			end)
			if ftype == nil then
				return false, VFS.NOT_FOUND_ERR
			end
			if ftype ~= "dir" then
				return false, "Not a directory: " .. target.virtualPath
			end
			bridge:_setCurrentCwd(target.virtualPath)
			return true, nil
		end,

		listDir = function(path: string?): ({ DirEntry }?, string?)
			local raw = if path == nil or #path == 0 then "." else path
			local target = bridge.vfs:resolvePath(bridge:_getCurrentCwd(), raw)
			if not target.ok then
				return nil, target.err
			end
			if target.zone == "virtual_dir" then
				local vEntries = bridge.vfs:getVirtualDirEntries(target.virtualPath)
				return vEntries or {}, nil
			end
			if target.zone == "unmapped" or target.hostPath == nil then
				return nil, VFS.NOT_FOUND_ERR
			end
			local hostPath = target.hostPath
			local ftype, entries = bridge:_runHostFs(function(): (string?, { DirEntry }?)
				local t = bridge.vfs.driver:getType(hostPath)
				if t ~= "dir" then
					return t, nil
				end
				return t, bridge.vfs.driver:listDirectory(hostPath)
			end)
			if ftype == nil then
				return nil, VFS.NOT_FOUND_ERR
			end
			if ftype ~= "dir" then
				return nil, "Not a directory: " .. target.virtualPath
			end
			local out: { DirEntry } = {}
			if entries ~= nil then
				local hideHomeLog = (target.virtualPath == "/home")
				for _, e in entries do
					if not (hideHomeLog and e.name == "log") then
						table.insert(out, { name = e.name, type = e.type })
					end
				end
			end
			table.sort(out, function(a: DirEntry, b: DirEntry): boolean
				local aIsDir = a.type == "dir"
				local bIsDir = b.type == "dir"
				if aIsDir ~= bIsDir then
					return aIsDir
				end
				return a.name < b.name
			end)
			return out, nil
		end,

		mkdir = function(path: string): (boolean, string?)
			local target = bridge.vfs:resolvePath(bridge:_getCurrentCwd(), path)
			if not target.ok then
				return false, target.err
			end
			if target.zone == "unmapped" then
				return false, VFS.NOT_FOUND_ERR
			end
			if target.readOnly or target.zone ~= "rw" then
				return false, VFS.READONLY_ERR
			end
			if target.hostPath == nil or target.isMountRoot then
				return false, VFS.READONLY_ERR
			end
			local hostPath = target.hostPath
			local parentHost = bridge.vfs:getParentHostPath(target)
			if parentHost == nil then
				return false, "Parent directory does not exist"
			end
			local ok, errMsg = bridge:_runHostFs(function(): (boolean, string?)
				if bridge.vfs.driver:exists(hostPath) then
					return false, "Already exists: " .. target.virtualPath
				end
				if bridge.vfs.driver:getType(parentHost) ~= "dir" then
					return false, "Parent directory does not exist"
				end
				local created, cerr = pcall(function()
					bridge.vfs.driver:createDirectory(hostPath, false)
				end)
				if not created then
					return false, tostring(cerr)
				end
				return true, nil
			end)
			return ok, errMsg
		end,

		rmdir = function(path: string): (boolean, string?)
			local target = bridge.vfs:resolvePath(bridge:_getCurrentCwd(), path)
			if not target.ok then
				return false, target.err
			end
			if target.zone == "unmapped" then
				return false, VFS.NOT_FOUND_ERR
			end
			if target.readOnly or target.zone ~= "rw" then
				return false, VFS.READONLY_ERR
			end
			if target.isMountRoot or target.hostPath == nil then
				return false, "Permission denied (cannot remove mount point)"
			end
			local hostPath = target.hostPath
			local ok, errMsg = bridge:_runHostFs(function(): (boolean, string?)
				local ftype = bridge.vfs.driver:getType(hostPath)
				if ftype == nil then
					return false, VFS.NOT_FOUND_ERR
				end
				if ftype ~= "dir" then
					return false, "Not a directory: " .. target.virtualPath
				end
				local entries = bridge.vfs.driver:listDirectory(hostPath)
				if #entries > 0 then
					return false, "Directory not empty: " .. target.virtualPath .. " (use 'rm -r' to remove)"
				end
				local removed, rerr = pcall(function()
					bridge.vfs.driver:removeDirectory(hostPath, false)
				end)
				if not removed then
					return false, tostring(rerr)
				end
				return true, nil
			end)
			return ok, errMsg
		end,

		remove = function(path: string, recursive: boolean?): (boolean, string?)
			local target = bridge.vfs:resolvePath(bridge:_getCurrentCwd(), path)
			if not target.ok then
				return false, target.err
			end
			if target.zone == "unmapped" then
				return false, VFS.NOT_FOUND_ERR
			end
			if target.readOnly or target.zone ~= "rw" then
				return false, VFS.READONLY_ERR
			end
			if target.isMountRoot or target.hostPath == nil then
				return false, "Permission denied (cannot delete mount point)"
			end
			local hostPath = target.hostPath
			local ftype = bridge:_runHostFs(function(): string?
				return bridge.vfs.driver:getType(hostPath)
			end)
			if ftype == nil then
				if bridge.vfs:isRamfsPath(target.relCachePath) then
					local retVal = bridge:_invokeSyscall(SYSCALL_DELETE_FILE, target.relCachePath, nil)
					if retVal == 0 then
						return true, nil
					end
				end
				return false, VFS.NOT_FOUND_ERR
			end
			if ftype == "dir" then
				if not recursive then
					return false, "Is a directory (use 'rm -r' to remove): " .. target.virtualPath
				end
				if target.relCachePath ~= nil and RAMFS_SUBDIRS[target.relCachePath] then
					local prefix = target.relCachePath .. "/"
					local retVal, outData = bridge:_invokeSyscall(SYSCALL_LIST_FILES, nil, nil)
					if retVal > 0 and #outData > 0 then
						for _, name in splitLines(outData) do
							if string.sub(name, 1, #prefix) == prefix then
								bridge:_invokeSyscall(SYSCALL_DELETE_FILE, name, nil)
							end
						end
					end
				end
				local ok, err = bridge:_runHostFs(function(): (boolean, any)
					return pcall(function()
						bridge.vfs.driver:removeDirectory(hostPath, true)
					end)
				end)
				if not ok then
					return false, tostring(err)
				end
				return true, nil
			else
				if bridge.vfs:isRamfsPath(target.relCachePath) then
					bridge:_invokeSyscall(SYSCALL_DELETE_FILE, target.relCachePath, nil)
				end
				local ok, err = bridge:_runHostFs(function(): (boolean, any)
					if bridge.vfs.driver:exists(hostPath) then
						return pcall(function()
							bridge.vfs.driver:remove(hostPath)
						end)
					end
					return true, nil
				end)
				if not ok then
					return false, tostring(err)
				end
				return true, nil
			end
		end,

		copy = function(src: string, dest: string): (boolean, string?)
			local cwd = bridge:_getCurrentCwd()
			local srcTarget = bridge.vfs:resolvePath(cwd, src)
			if not srcTarget.ok then
				return false, srcTarget.err
			end
			if srcTarget.zone == "virtual_dir" or srcTarget.zone == "unmapped" or srcTarget.hostPath == nil then
				return false, VFS.NOT_FOUND_ERR
			end
			local srcHost = srcTarget.hostPath
			local srcType, content = bridge:_runHostFs(function(): (string?, string?)
				local t = bridge.vfs.driver:getType(srcHost)
				if t == "file" then
					return t, bridge.vfs.driver:readFile(srcHost)
				end
				return t, nil
			end)
			if srcType == nil then
				return false, VFS.NOT_FOUND_ERR
			end
			if srcType == "dir" then
				return false, "Source is a directory (only file copy is supported): " .. srcTarget.virtualPath
			end
			if content == nil then
				return false, "Failed to read source file: " .. srcTarget.virtualPath
			end

			local destTarget = bridge.vfs:resolvePath(cwd, dest)
			if not destTarget.ok then
				return false, destTarget.err
			end
			if destTarget.zone == "unmapped" then
				return false, VFS.NOT_FOUND_ERR
			end
			if destTarget.readOnly or destTarget.zone ~= "rw" or destTarget.hostPath == nil then
				return false, VFS.READONLY_ERR
			end
			local destHost = destTarget.hostPath
			local isDestDir = bridge:_runHostFs(function(): boolean
				return bridge.vfs.driver:getType(destHost) == "dir"
			end)
			if isDestDir then
				local baseName = srcTarget.segments[#srcTarget.segments]
				local nextSegs = table.clone(destTarget.segments)
				table.insert(nextSegs, baseName)
				destTarget = bridge.vfs:buildTargetFromSegments(nextSegs)
			end
			local parentHost = bridge.vfs:getParentHostPath(destTarget)
			if parentHost == nil then
				return false, "Destination parent directory does not exist"
			end
			local isParentDir = bridge:_runHostFs(function(): boolean
				return bridge.vfs.driver:getType(parentHost) == "dir"
			end)
			if not isParentDir then
				return false, "Destination parent directory does not exist"
			end
			local written, writeErr = writeFileImpl(destTarget.virtualPath, content)
			if written < 0 then
				return false, writeErr or ("Failed to write destination: " .. destTarget.virtualPath)
			end
			return true, nil
		end,

		move = function(src: string, dest: string): (boolean, string?)
			local cwd = bridge:_getCurrentCwd()
			local srcTarget = bridge.vfs:resolvePath(cwd, src)
			if not srcTarget.ok then
				return false, srcTarget.err
			end
			if srcTarget.zone == "unmapped" then
				return false, VFS.NOT_FOUND_ERR
			end
			if srcTarget.readOnly or srcTarget.zone ~= "rw" or srcTarget.hostPath == nil then
				return false, VFS.READONLY_ERR
			end
			if srcTarget.isMountRoot then
				return false, "Permission denied (cannot move mount point)"
			end
			local srcHost = srcTarget.hostPath
			local srcType, content = bridge:_runHostFs(function(): (string?, string?)
				local t = bridge.vfs.driver:getType(srcHost)
				if t == "file" then
					return t, bridge.vfs.driver:readFile(srcHost)
				end
				return t, nil
			end)
			if srcType == nil then
				return false, VFS.NOT_FOUND_ERR
			end

			local destTarget = bridge.vfs:resolvePath(cwd, dest)
			if not destTarget.ok then
				return false, destTarget.err
			end
			if destTarget.zone == "unmapped" then
				return false, VFS.NOT_FOUND_ERR
			end
			if destTarget.readOnly or destTarget.zone ~= "rw" or destTarget.hostPath == nil then
				return false, VFS.READONLY_ERR
			end
			local initialDestHost = destTarget.hostPath
			local isDestDir = bridge:_runHostFs(function(): boolean
				return bridge.vfs.driver:getType(initialDestHost) == "dir"
			end)
			if isDestDir then
				local baseName = srcTarget.segments[#srcTarget.segments]
				local nextSegs = table.clone(destTarget.segments)
				table.insert(nextSegs, baseName)
				destTarget = bridge.vfs:buildTargetFromSegments(nextSegs)
			end
			if destTarget.hostPath == nil or destTarget.isMountRoot then
				return false, "Invalid destination"
			end
			local destHost = destTarget.hostPath
			local parentHost = bridge.vfs:getParentHostPath(destTarget)
			if parentHost == nil then
				return false, "Destination parent directory does not exist"
			end
			local isParentDir = bridge:_runHostFs(function(): boolean
				return bridge.vfs.driver:getType(parentHost) == "dir"
			end)
			if not isParentDir then
				return false, "Destination parent directory does not exist"
			end
			if srcHost == destHost then
				return true, nil
			end

			if srcType == "file" then
				if bridge.vfs:isRamfsPath(srcTarget.relCachePath) then
					bridge:_invokeSyscall(SYSCALL_DELETE_FILE, srcTarget.relCachePath, nil)
				end
				if bridge.vfs:isRamfsPath(destTarget.relCachePath) and content ~= nil and #content <= MAX_DATA_LEN then
					local retVal = bridge:_invokeSyscall(SYSCALL_WRITE_FILE, destTarget.relCachePath, content)
					if retVal < 0 then
						return false, "Failed to move file (RAMFS full)"
					end
					bridge:_runHostFs(function()
						if bridge.vfs.driver:exists(srcHost) then
							pcall(function()
								bridge.vfs.driver:remove(srcHost)
							end)
						end
					end)
				else
					local ok, err = bridge:_runHostFs(function(): (boolean, any)
						if bridge.vfs.driver:exists(srcHost) then
							return pcall(function()
								bridge.vfs.driver:move(srcHost, destHost)
							end)
						elseif content ~= nil then
							return pcall(function()
								bridge.vfs.driver:writeFile(destHost, content)
							end)
						end
						return true, nil
					end)
					if not ok then
						return false, tostring(err)
					end
				end
				return true, nil
			else
				local ok, err = bridge:_runHostFs(function(): (boolean, any)
					return pcall(function()
						bridge.vfs.driver:move(srcHost, destHost)
					end)
				end)
				if not ok then
					return false, tostring(err)
				end
				return true, nil
			end
		end,

		print = function(...: any)
			local co = coroutine.running()
			local pid: number? = if co ~= nil then bridge._threadToPid[co] else nil
			if pid ~= nil then
				local proc: Process? = bridge._processes[pid]
				if proc ~= nil and proc.stdoutHandler ~= nil then
					proc.stdoutHandler(...)
					return
				end
			end
			bridge.onPrint(...)
		end,

		exec = function(filename: string, ...: any): (boolean, string?)
			local code, resolvedName = resolveExecutable(osApi, filename)
			if code == nil then
				return false, string.format("File not found: %s", filename)
			end
			return bridge:runScript(code, resolvedName, ...)
		end,

		sleep = function(seconds: number)
			local co = coroutine.running()
			local pid: number? = if co ~= nil then bridge._threadToPid[co] else nil
			if co == nil or pid == nil then
				error("OS.sleep() must be invoked inside an app coroutine")
			end
			local proc: Process? = bridge._processes[pid]
			if proc == nil then
				error("Process not found")
			end
			local dur = if seconds > 0 then seconds else 0
			proc.wakeupTime = os.clock() + dur
			proc.status = "SLEEPING"
			table.insert(bridge._sleepingQueue, pid)
			coroutine.yield(SLEEP_TOKEN)
		end,

		getpid = function(): number
			local co = coroutine.running()
			local pid: number? = if co ~= nil then bridge._threadToPid[co] else nil
			if pid == nil then
				error("OS.getpid() must be invoked inside an app coroutine")
			end
			return pid
		end,

		isBackground = function(): boolean
			local co = coroutine.running()
			local pid: number? = if co ~= nil then bridge._threadToPid[co] else nil
			if pid == nil then
				error("OS.isBackground() must be invoked inside an app coroutine")
			end
			local proc: Process? = bridge._processes[pid]
			if proc == nil then
				error("Process not found")
			end
			return proc.isBackground
		end,

		isPiped = function(): boolean
			local co = coroutine.running()
			local pid: number? = if co ~= nil then bridge._threadToPid[co] else nil
			if pid ~= nil then
				local proc: Process? = bridge._processes[pid]
				if proc ~= nil then
					return proc.isPiped
				end
			end
			return false
		end,

		ps = function(): { ProcessInfo }
			local list: { ProcessInfo } = {}
			for pid, proc in bridge._processes do
				if proc.status ~= "DEAD" and proc.status ~= "TIMEOUT_KILLED" and coroutine.status(proc.co) ~= "dead" then
					local displayStatus: string = if proc.status == "SLEEPING" then "SLEEPING" else "RUNNING"
					table.insert(list, {
						pid = pid,
						name = proc.name,
						status = displayStatus,
						isBackground = proc.isBackground,
					})
				end
			end
			table.sort(list, function(a: ProcessInfo, b: ProcessInfo): boolean
				return a.pid < b.pid
			end)
			return list
		end,

		kill = function(pid: number): boolean
			if type(pid) ~= "number" then
				return false
			end
			return bridge:_killProcess(pid, "Killed by user", "DEAD")
		end,

		spawn = function(filename: string, isBackground: boolean?, ...: any): (number?, string?)
			local code, resolvedName = resolveExecutable(osApi, filename)
			if code == nil then
				return nil, string.format("File not found: %s", filename)
			end

			local childOsApi = bridge:createOS()
			local compileOk, appFn, compileErr = bridge:_compileSandboxedCode(code, resolvedName, childOsApi)
			if not compileOk or appFn == nil then
				return nil, compileErr or "Compile error"
			end

			local packedArgs = table.pack(...)
			local bg = isBackground == true
			local callerCo = coroutine.running()
			local callerPid: number? = if callerCo ~= nil then bridge._threadToPid[callerCo] else nil
			local parentWaiterPid: number? = if (not bg and callerPid ~= nil) then callerPid else nil

			local compiledFn = appFn :: ((() -> ()), ...any) -> ...any
			local childProc: Process
			local childCo = coroutine.create(function()
				local tickCount = 0
				local function watchdogTick()
					tickCount += 1
					if tickCount % WATCHDOG_CHECK_INTERVAL == 0 then
						if (os.clock() - childProc.sliceStart) >= bridge.watchdogTimeout then
							coroutine.yield(TIMEOUT_TOKEN)
						end
					end
				end
				compiledFn(watchdogTick, table.unpack(packedArgs, 1, packedArgs.n))
			end)

			childProc = bridge:_registerProcess(filename, childCo, bg, true, {}, parentWaiterPid)
			if not bg and callerPid ~= nil then
				local callerProc: Process? = bridge._processes[callerPid]
				if callerProc ~= nil then
					childProc.stdoutHandler = callerProc.stdoutHandler
					childProc.stdinQueue = callerProc.stdinQueue
				end
			end
			local childPid = childProc.pid

			if bg then
				return childPid, nil
			end

			if callerPid ~= nil then
				local callerProc: Process? = bridge._processes[callerPid]
				if callerProc ~= nil then
					callerProc.status = "EXEC_WAIT"
				end
				local ok, err = coroutine.yield(EXEC_WAIT_TOKEN)
				if ok then
					return childPid, nil
				else
					return nil, err :: string?
				end
			else
				bridge:run()
				return childPid, nil
			end
		end,

		readLine = function(prompt: string?): string?
			local co = coroutine.running()
			local pid: number? = if co ~= nil then bridge._threadToPid[co] else nil
			if co == nil or pid == nil then
				error("OS.readLine() must be invoked inside an app coroutine")
			end
			local proc: Process? = bridge._processes[pid]
			if proc == nil or proc.status == "DEAD" or proc.status == "TIMEOUT_KILLED" then
				error("Cannot invoke readLine on terminated process")
			end
			if proc.isBackground then
				error("Background process cannot read stdin")
			end
			proc.hasReadLine = true

			if proc.stdinQueue ~= nil then
				if #proc.stdinQueue > 0 then
					local nextLine = table.remove(proc.stdinQueue, 1) :: string
					return stripLineEnding(nextLine)
				end
				return nil
			end

			local fgPid: number? = bridge:_getForegroundPid()
			if fgPid == pid and #bridge.stdinQueue > 0 then
				local nextLine = table.remove(bridge.stdinQueue, 1) :: string
				return stripLineEnding(nextLine)
			end

			if bridge._inputEof then
				error(tostring(bridge._inputError or "EOF"))
			end

			proc.pendingInputPrompt = prompt
			proc.status = "INPUT_WAIT"
			table.insert(bridge._inputWaitQueue, pid)

			local ok, lineOrErr = coroutine.yield(INPUT_WAIT_TOKEN)
			if not ok then
				error(tostring(lineOrErr))
			end
			return stripLineEnding(tostring(lineOrErr))
		end,

		runWithStdio = function(fn: () -> (), stdinText: string?, captureStdout: boolean): string
			local co = coroutine.running()
			local pid: number? = if co ~= nil then bridge._threadToPid[co] else nil
			if co == nil or pid == nil then
				error("OS.runWithStdio() must be invoked inside an app coroutine")
			end
			local proc: Process? = bridge._processes[pid]
			if proc == nil or proc.status == "DEAD" or proc.status == "TIMEOUT_KILLED" then
				error("Cannot invoke runWithStdio on terminated process")
			end

			local prevStdoutHandler = proc.stdoutHandler
			local prevStdinQueue = proc.stdinQueue
			local prevIsPiped = proc.isPiped
			local capturedLines: { string } = {}

			if captureStdout then
				proc.stdoutHandler = function(...: any)
					local args = table.pack(...)
					local parts: { string } = {}
					for i = 1, args.n do
						table.insert(parts, tostring(args[i]))
					end
					table.insert(capturedLines, table.concat(parts, "\t"))
				end
			end

			if stdinText ~= nil then
				proc.stdinQueue = splitStdinLines(stdinText)
				proc.isPiped = true
			else
				proc.isPiped = false
			end

			local ok, err = pcall(fn)
			proc.stdoutHandler = prevStdoutHandler
			proc.stdinQueue = prevStdinQueue
			proc.isPiped = prevIsPiped

			if not ok then
				error(err)
			end
			return table.concat(capturedLines, "\n")
		end,

		uptime = function(): number
			return bridge.adapter.clock() - bridge._bootTime
		end,

		log = function(level: string, tag: string, message: string)
			bridge:log(level, tag, message)
		end,

		_drainLogs = function(): { string }
			return bridge:_drainLogs()
		end,

		_peekLogs = function(): { string }
			return bridge:_peekLogs()
		end,
	}

	return table.freeze(osApi)
end

function SyscallBridge.spawnApp(self: SyscallBridge, fn: (...any) -> ...any, ...: any): thread
	local anySelf: any = self
	local maybeSetfenv: any = (_G :: any).setfenv
	if type(maybeSetfenv) == "function" then
		local env = self:createSandboxEnv()
		pcall(maybeSetfenv, fn, env)
	end

	local co = coroutine.create(fn)
	local args = table.pack(...)
	local resumeArgs: { any } = {}
	for i = 1, args.n do
		resumeArgs[i] = args[i]
	end
	local name = if anySelf._nextPid == 1 then "shell" else string.format("app_%d", anySelf._nextPid)
	anySelf:_registerProcess(name, co, false, false, resumeArgs, nil)
	return co
end

function SyscallBridge.runScript(self: SyscallBridge, codeString: string, chunkName: string?, ...: any): (boolean, string?)
	local anySelf: any = self
	local osApi = self:createOS()
	local name = chunkName or "user_app"
	local compileOk, appFn, compileErr = anySelf:_compileSandboxedCode(codeString, name, osApi)
	if not compileOk or appFn == nil then
		return false, compileErr
	end

	local packedArgs = table.pack(...)
	local compiledFn = appFn :: ((() -> ()), ...any) -> ...any
	local callerCo = coroutine.running()
	local callerPid: number? = if callerCo ~= nil then anySelf._threadToPid[callerCo] else nil

	if callerPid ~= nil then
		local childProc: Process
		local childCo = coroutine.create(function()
			local tickCount = 0
			local function watchdogTick()
				tickCount += 1
				if tickCount % WATCHDOG_CHECK_INTERVAL == 0 then
					if (os.clock() - childProc.sliceStart) >= anySelf.watchdogTimeout then
						coroutine.yield(TIMEOUT_TOKEN)
					end
				end
			end
			compiledFn(watchdogTick, table.unpack(packedArgs, 1, packedArgs.n))
		end)
		childProc = anySelf:_registerProcess(name, childCo, false, true, {}, callerPid)
		local callerProc: Process? = anySelf._processes[callerPid]
		if callerProc ~= nil then
			childProc.stdoutHandler = callerProc.stdoutHandler
			childProc.stdinQueue = callerProc.stdinQueue
			childProc.isPiped = callerProc.isPiped
			callerProc.status = "EXEC_WAIT"
		end
		local ok, err = coroutine.yield(EXEC_WAIT_TOKEN)
		return ok :: boolean, err :: string?
	else
		local resultOk = true
		local resultErr: string? = nil
		local wrapperProc: Process
		local wrapper = coroutine.create(function()
			local tickCount = 0
			local function watchdogTick()
				tickCount += 1
				if tickCount % WATCHDOG_CHECK_INTERVAL == 0 then
					if (os.clock() - wrapperProc.sliceStart) >= anySelf.watchdogTimeout then
						coroutine.yield(TIMEOUT_TOKEN)
					end
				end
			end
			local ok, err = pcall(compiledFn, watchdogTick, table.unpack(packedArgs, 1, packedArgs.n))
			resultOk = ok
			if not ok then
				resultErr = tostring(err)
			end
		end)
		wrapperProc = anySelf:_registerProcess(name, wrapper, false, true, {}, nil)
		self:run()
		if wrapperProc.status == "TIMEOUT_KILLED" then
			return false, "timeout_killed"
		end
		return resultOk, resultErr
	end
end


function SyscallBridge.shutdown(self: SyscallBridge)
	local anySelf: any = self
	anySelf._shutdownRequested = true
	local runningCo = coroutine.running()
	for pid, proc in anySelf._processes do
		if proc.co ~= runningCo and coroutine.status(proc.co) ~= "dead" then
			pcall(coroutine.close, proc.co)
		end
		proc.status = "DEAD"
	end
	table.clear(anySelf._readyQueue)
	table.clear(anySelf._sleepingQueue)
	table.clear(anySelf._inputWaitQueue)
	table.clear(anySelf._syscallQueue)
	table.clear(anySelf._hostFsQueue)
	anySelf._activeSyscall = nil
end

function SyscallBridge.run(self: SyscallBridge)
	local anySelf: any = self
	anySelf._readerStopped = false

	local function hasLiveApps(): boolean
		for pid, proc in anySelf._processes do
			if proc.status ~= "DEAD" and proc.status ~= "TIMEOUT_KILLED" then
				if coroutine.status(proc.co) == "dead" then
					anySelf:_cleanupProcess(proc)
				else
					return true
				end
			else
				anySelf._processes[pid] = nil
			end
		end
		return false
	end

	while (not anySelf._shutdownRequested) and (#anySelf._readyQueue > 0 or #anySelf._sleepingQueue > 0 or anySelf._activeSyscall ~= nil or hasLiveApps()) do
		-- 0. Wake up any sleeping processes whose timer has expired
		local now = os.clock()
		for i = #anySelf._sleepingQueue, 1, -1 do
			local spid = anySelf._sleepingQueue[i]
			local sproc: Process? = anySelf._processes[spid]
			if sproc == nil or sproc.status ~= "SLEEPING" or coroutine.status(sproc.co) == "dead" then
				table.remove(anySelf._sleepingQueue, i)
			elseif sproc.wakeupTime ~= nil and now >= sproc.wakeupTime then
				table.remove(anySelf._sleepingQueue, i)
				sproc.wakeupTime = nil
				sproc.status = "READY"
				sproc.resumeArgs = {}
				table.insert(anySelf._readyQueue, spid)
			end
		end

		local nextTickPids: { number } = {}

		-- 1. Round-Robin: resume each currently ready process once per tick
		local readyCount = #anySelf._readyQueue
		for _ = 1, readyCount do
			if #anySelf._readyQueue == 0 then
				break
			end
			local pid: number = table.remove(anySelf._readyQueue, 1) :: number
			local proc: Process? = anySelf._processes[pid]
			if proc == nil or proc.status == "DEAD" or proc.status == "TIMEOUT_KILLED" then
				continue
			end

			local co = proc.co
			if coroutine.status(co) == "dead" then
				anySelf:_cleanupProcess(proc)
				continue
			end

			proc.status = "RUNNING"
			proc.sliceStart = os.clock()
			local argsToPass = proc.resumeArgs
			proc.resumeArgs = {}

			local ok, yieldVal = coroutine.resume(co, table.unpack(argsToPass))

			if not ok then
				print("[Kernel/App Error] " .. tostring(yieldVal))
				anySelf:log("ERROR", "kernel", string.format("PID %d (%s) crashed: %s", proc.pid, proc.name, tostring(yieldVal)))
				proc.status = "DEAD"
				if proc.parentWaiterPid ~= nil then
					anySelf:_wakeParent(proc, false, tostring(yieldVal))
				end
				anySelf:_cleanupProcess(proc)
				continue
			end

			if proc.status == "DEAD" then
				if coroutine.status(co) ~= "dead" then
					pcall(coroutine.close, co)
				end
				anySelf:_cleanupProcess(proc)
				continue
			end

			if coroutine.status(co) == "dead" then
				proc.status = "DEAD"
				if proc.parentWaiterPid ~= nil then
					anySelf:_wakeParent(proc, true, nil)
				end
				anySelf:_cleanupProcess(proc)
			else
				if yieldVal == TIMEOUT_TOKEN then
					self.onPrint(
						string.format(
							"[WATCHDOG] Process PID %d (%s) killed: CPU limit (%.2fs) exceeded (timeout_killed)",
							proc.pid,
							proc.name,
							self.watchdogTimeout
						)
					)
					anySelf:_killProcess(proc.pid, "timeout_killed", "TIMEOUT_KILLED")
				elseif yieldVal == SYSCALL_TOKEN or yieldVal == HOST_FS_TOKEN then
					proc.status = "SYSCALL_WAIT"
				elseif yieldVal == SLEEP_TOKEN then
					proc.status = "SLEEPING"
				elseif yieldVal == EXEC_WAIT_TOKEN then
					proc.status = "EXEC_WAIT"
				elseif yieldVal == INPUT_WAIT_TOKEN then
					proc.status = "INPUT_WAIT"
				elseif proc.isSandboxed then
					proc.status = "READY"
					table.insert(nextTickPids, pid)
				end
			end
		end

		-- 1.5. Execute any queued Host FS operations on the main Lute fiber
		local hadHostFs = #anySelf._hostFsQueue > 0
		while #anySelf._hostFsQueue > 0 do
			local req = table.remove(anySelf._hostFsQueue, 1) :: { pid: number, fn: () -> ...any }
			local hproc: Process? = anySelf._processes[req.pid]
			if hproc ~= nil and hproc.status ~= "DEAD" and hproc.status ~= "TIMEOUT_KILLED" then
				local results = table.pack(pcall(req.fn))
				local callOk = results[1]
				if callOk then
					local outArgs: { any } = {}
					for i = 2, results.n do
						table.insert(outArgs, results[i])
					end
					hproc.status = "READY"
					hproc.resumeArgs = outArgs
					table.insert(anySelf._readyQueue, req.pid)
				else
					hproc.status = "READY"
					hproc.resumeArgs = { nil }
					table.insert(anySelf._readyQueue, req.pid)
				end
			end
		end
		if hadHostFs then
			continue
		end

		-- 2. Step RISC-V CPU if a syscall request is active in the mailbox
		local active: PendingWait? = anySelf._activeSyscall
		if active ~= nil then
			local completed = false
			local executedSteps = 0
			for stepIdx = 1, self.maxSyscallSteps do
				if not self.cpu:step() then
					error(
						string.format(
							"CPU halted unexpectedly during syscall %d at step %d (PC=0x%08X, reason=%s)",
							active.syscallId,
							stepIdx,
							self.cpu.pc,
							self.cpu.haltReason
						)
					)
				end
				executedSteps = stepIdx
				if self.bus:read32(BRIDGE_STATUS) == STATUS_DONE then
					completed = true
					break
				end
			end

			if not completed then
				local statusVal = self.bus:read32(BRIDGE_STATUS)
				error(
					string.format(
						"Syscall %d timed out after %d steps waiting for STATUS == 2 (PC=0x%08X, STATUS=%d)",
						active.syscallId,
						executedSteps,
						self.cpu.pc,
						statusVal
					)
				)
			end

			if self.debug then
				self.onPrint(
					string.format(
						"[BRIDGE] Syscall %d completed in %d CPU steps (PC=0x%08X)",
						active.syscallId,
						executedSteps,
						self.cpu.pc
					)
				)
			end

			local retVal = toSigned32(self.bus:read32(BRIDGE_RET_VAL))
			local outData = ""
			if active.syscallId == SYSCALL_READ_FILE and retVal >= 0 then
				outData = readBytes(self.bus, BRIDGE_DATA_BUF, retVal)
			elseif active.syscallId == SYSCALL_LIST_FILES and retVal >= 0 then
				outData = readNullTerminatedString(self.bus, BRIDGE_DATA_BUF, 19968)
			end

			-- Reset mailbox status to IDLE before resuming app coroutine
			self.bus:write32(BRIDGE_STATUS, STATUS_IDLE)
			anySelf._activeSyscall = nil

			local activeProc: Process? = anySelf._processes[active.pid]
			if activeProc ~= nil and activeProc.status ~= "DEAD" and activeProc.status ~= "TIMEOUT_KILLED" then
				activeProc.status = "READY"
				activeProc.resumeArgs = { retVal, outData }
				table.insert(anySelf._readyQueue, active.pid)
			end

			if active.syscallId == SYSCALL_WRITE_FILE or active.syscallId == SYSCALL_DELETE_FILE then
				anySelf:_checkDiskThreshold()
			end

			-- Dispatch next queued syscall sequentially
			while #anySelf._syscallQueue > 0 do
				local nextReq: SyscallRequest = table.remove(anySelf._syscallQueue, 1) :: SyscallRequest
				local nextProc: Process? = anySelf._processes[nextReq.pid]
				if nextProc ~= nil and nextProc.status ~= "DEAD" and nextProc.status ~= "TIMEOUT_KILLED" then
					anySelf:_writeMailboxRequest(nextReq)
					break
				end
			end
		end

		for _, nextPid in nextTickPids do
			table.insert(anySelf._readyQueue, nextPid)
		end

		-- 3. Foreground stdin routing & 'q' force-stop
		for i = #anySelf._inputWaitQueue, 1, -1 do
			local wpid: number = anySelf._inputWaitQueue[i]
			local wproc: Process? = anySelf._processes[wpid]
			if wproc == nil or wproc.status ~= "INPUT_WAIT" or coroutine.status(wproc.co) == "dead" then
				table.remove(anySelf._inputWaitQueue, i)
			end
		end

		local fgPid: number? = anySelf:_getForegroundPid()
		if fgPid ~= nil then
			local fgProc: Process? = anySelf._processes[fgPid]
			if fgProc ~= nil then
				if fgProc.status == "INPUT_WAIT" and fgProc.pendingInputPrompt ~= nil and not anySelf._hasCustomReadLine then
					local p = fgProc.pendingInputPrompt
					fgProc.pendingInputPrompt = nil
					if #p > 0 then
						anySelf.adapter.writeStdout(p)
					end
				end
				if #anySelf.stdinQueue > 0 then
					if fgPid > 1 and fgProc.status == "INPUT_WAIT" then
						-- Case A: Foreground app (> 1) is waiting on OS.readLine()
						local nextLine = table.remove(anySelf.stdinQueue, 1) :: string
						for i = #anySelf._inputWaitQueue, 1, -1 do
							if anySelf._inputWaitQueue[i] == fgPid then
								table.remove(anySelf._inputWaitQueue, i)
							end
						end
						fgProc.pendingInputPrompt = nil
						fgProc.status = "READY"
						fgProc.resumeArgs = { true, nextLine }
						table.insert(anySelf._readyQueue, fgPid)
					elseif fgPid > 1 and fgProc.status ~= "INPUT_WAIT" and not fgProc.hasReadLine then
						-- Case B: Foreground app (> 1) is busy/sleeping without OS.readLine()
						local peekLine = anySelf.stdinQueue[1]
						if peekLine == "q" then
							table.remove(anySelf.stdinQueue, 1)
							anySelf:_killProcess(fgPid, "Stopped by q", "DEAD")
							self.onPrint("[Process stopped by q]")
						end
					elseif fgPid == 1 and fgProc.status == "INPUT_WAIT" then
						-- Case C: Main shell (PID 1) is waiting on OS.readLine("> ")
						local nextLine = table.remove(anySelf.stdinQueue, 1) :: string
						for i = #anySelf._inputWaitQueue, 1, -1 do
							if anySelf._inputWaitQueue[i] == 1 then
								table.remove(anySelf._inputWaitQueue, i)
							end
						end
						fgProc.pendingInputPrompt = nil
						fgProc.status = "READY"
						fgProc.resumeArgs = { true, nextLine }
						table.insert(anySelf._readyQueue, 1)
					end
				elseif anySelf._inputEof and fgProc.status == "INPUT_WAIT" then
					for i = #anySelf._inputWaitQueue, 1, -1 do
						if anySelf._inputWaitQueue[i] == fgPid then
							table.remove(anySelf._inputWaitQueue, i)
						end
					end
					fgProc.pendingInputPrompt = nil
					fgProc.status = "READY"
					fgProc.resumeArgs = { false, anySelf._inputError or "EOF" }
					table.insert(anySelf._readyQueue, fgPid)
				end
			end
		end

		-- Always yield each scheduler tick so host task.spawn stdin reader and background tasks progress concurrently
		anySelf.adapter.waitTask(0.01)
	end
end

function SyscallBridge.runStartupApps(self: SyscallBridge, osApi: OSAPI?): { { name: string, pid: number } }
	local api = osApi or self:createOS()
	local launched: { { name: string, pid: number } } = {}
	local startupContent = api.readFile("/home/startup.txt")
	if startupContent == nil then
		local defaultContent = self.fsDriver:readFile(self.srcDir .. "/config/startup.txt")
		if defaultContent ~= nil then
			api.writeFile("/home/startup.txt", defaultContent)
			startupContent = defaultContent
		end
	end
	if startupContent == nil then
		return launched
	end
	local normalized = string.gsub(startupContent, "\r\n", "\n")
	for rawLine in string.gmatch(normalized, "([^\n]+)") do
		local stripped = rawLine:gsub("#.*$", "")
		local line = stripped:match("^%s*(.-)%s*$") or ""
		if #line > 0 then
			local pid, err = api.spawn(line, true)
			if pid == nil then
				self.onPrint(string.format("[STARTUP] Failed to launch '%s': %s", line, tostring(err)))
			else
				table.insert(launched, { name = line, pid = pid })
				if self.debug then
					self.onPrint(string.format("[STARTUP] Launched '%s' (PID %d)", line, pid))
				end
			end
		end
	end
	return launched
end

return SyscallBridge

