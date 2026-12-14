--!strict

local LuteAdapter = require("./lute_adapter")

export type HostAdapter = LuteAdapter.HostAdapter

export type BusConfig = {
	ramSize: number?,
	cacheDir: string?,
	adapter: HostAdapter?,
	onSerialOut: ((byte: number) -> ())?,
	onBridgeSignal: ((val: number) -> ())?,
}

export type Bus = {
	ram: buffer,
	ramSize: number,
	bridge: buffer,
	cacheDir: string,
	adapter: HostAdapter,
	onSerialOut: ((byte: number) -> ())?,
	onBridgeSignal: ((val: number) -> ())?,

	read8: (self: Bus, addr: number) -> number,
	read16: (self: Bus, addr: number) -> number,
	read32: (self: Bus, addr: number) -> number,
	write8: (self: Bus, addr: number, val: number) -> (),
	write16: (self: Bus, addr: number, val: number) -> (),
	write32: (self: Bus, addr: number, val: number) -> (),
	loadBinary: (self: Bus, baseAddr: number, binBuffer: buffer) -> (),
	resetTmp: (self: Bus) -> (),
	mountCacheToRamfs: (self: Bus, ramfsBaseAddr: number) -> number,
}

local Bus = {}
Bus.__index = Bus

local RAM_BASE = 0x80000000
local DEFAULT_RAM_SIZE = 8 * 1024 * 1024 -- 8 MiB
local UART_ADDR = 0x10000000
local BRIDGE_BASE = 0x20000000
local BRIDGE_SIZE = 0x5000 -- 20 KiB (0x20000000 ~ 0x20004FFF)
local DISK_CMD_ADDR = 0x30000000

local BRIDGE_ARG_LEN_OFFSET = 0x08
local BRIDGE_NAME_OFFSET = 0x100
local BRIDGE_DATA_OFFSET = 0x200

local DISK_CMD_SYNC_WRITE = 1
local DISK_CMD_SYNC_DELETE = 2

local RAMFS_SLOT_SIZE = 16456 -- 72B header + 16384B data
local RAMFS_MAX_SLOTS = 256
local RAMFS_MAX_NAME = 64
local RAMFS_MAX_DATA = 16384
local DEFAULT_CACHE_DIR = ".cache"
local CACHE_SUBDIRS = { "app", "data", "log", "tmp" }

local function toU32(n: number): number
	return bit32.band(n, 0xFFFFFFFF)
end

local function isSafeSegment(seg: string): boolean
	if #seg == 0 or seg == "." or seg == ".." then
		return false
	end
	if string.find(seg, "/", 1, true) ~= nil then
		return false
	end
	if string.find(seg, "\\", 1, true) ~= nil then
		return false
	end
	if string.find(seg, "..", 1, true) ~= nil then
		return false
	end
	if string.find(seg, "\0", 1, true) ~= nil then
		return false
	end
	return true
end

local function isSafeFilename(name: string): boolean
	if #name == 0 or name == "." then
		return false
	end
	if string.find(name, "\\", 1, true) ~= nil or string.find(name, "..", 1, true) ~= nil or string.find(name, "\0", 1, true) ~= nil then
		return false
	end
	local slashPos = string.find(name, "/", 1, true)
	if slashPos == nil then
		return isSafeSegment(name)
	end
	local dirPart = string.sub(name, 1, slashPos - 1)
	local filePart = string.sub(name, slashPos + 1)
	if not isSafeSegment(filePart) then
		return false
	end
	for _, allowed in CACHE_SUBDIRS do
		if dirPart == allowed then
			return true
		end
	end
	return false
end

local function ensureCacheLayout(adapter: HostAdapter, cacheDir: string)
	if not adapter.fsExists(cacheDir) then
		adapter.fsCreateDirectory(cacheDir)
	end
	for _, sub in CACHE_SUBDIRS do
		local subPath = cacheDir .. "/" .. sub
		if not adapter.fsExists(subPath) then
			adapter.fsCreateDirectory(subPath)
		end
	end
end

local function readBridgeNullTerminatedString(bridge: buffer, offset: number, maxLen: number): string
	local chars: { string } = {}
	for i = 0, maxLen - 1 do
		local b = buffer.readu8(bridge, offset + i)
		if b == 0 then
			break
		end
		table.insert(chars, string.char(b))
	end
	return table.concat(chars)
end

local function handleDiskCommand(self: Bus, cmd: number)
	local filename = readBridgeNullTerminatedString(self.bridge, BRIDGE_NAME_OFFSET, RAMFS_MAX_NAME)
	if not isSafeFilename(filename) then
		return
	end

	local adapter = self.adapter
	local targetPath = self.cacheDir .. "/" .. filename

	if cmd == DISK_CMD_SYNC_WRITE then
		local rawLen = buffer.readu32(self.bridge, BRIDGE_ARG_LEN_OFFSET)
		local dataLen = math.min(rawLen, RAMFS_MAX_DATA)
		local data = if dataLen > 0 then buffer.readstring(self.bridge, BRIDGE_DATA_OFFSET, dataLen) else ""
		ensureCacheLayout(adapter, self.cacheDir)
		adapter.fsWriteFile(targetPath, data)
	elseif cmd == DISK_CMD_SYNC_DELETE then
		if adapter.fsExists(targetPath) then
			adapter.fsRemove(targetPath)
		end
	end
end

function Bus.new(config: BusConfig?): Bus
	local cfg: BusConfig = config or ({} :: BusConfig)
	local ramSize = cfg.ramSize or DEFAULT_RAM_SIZE
	local adapter = cfg.adapter or LuteAdapter
	local cacheDir = cfg.cacheDir or (adapter.getProjectRoot() .. "/" .. DEFAULT_CACHE_DIR)

	ensureCacheLayout(adapter, cacheDir)

	local self = setmetatable({
		ram = buffer.create(ramSize),
		ramSize = ramSize,
		bridge = buffer.create(BRIDGE_SIZE),
		cacheDir = cacheDir,
		adapter = adapter,
		onSerialOut = cfg.onSerialOut,
		onBridgeSignal = cfg.onBridgeSignal,
	}, Bus)
	return (self :: any) :: Bus
end

function Bus.resetTmp(self: Bus)
	local adapter = self.adapter
	local tmpDir = self.cacheDir .. "/tmp"
	if not adapter.fsExists(tmpDir) then
		adapter.fsCreateDirectory(tmpDir)
		return
	end
	local entries = adapter.fsListDirectory(tmpDir)
	for _, entry in entries do
		if isSafeSegment(entry.name) then
			local fullPath = tmpDir .. "/" .. entry.name
			pcall(adapter.fsRemove, fullPath)
		end
	end
end

function Bus.mountCacheToRamfs(self: Bus, ramfsBaseAddr: number): number
	local base = toU32(ramfsBaseAddr)
	local totalRamfsBytes = RAMFS_MAX_SLOTS * RAMFS_SLOT_SIZE
	if base < RAM_BASE or (base - RAM_BASE) + totalRamfsBytes > self.ramSize then
		error(string.format("mountCacheToRamfs out of RAM bounds: base=0x%08X", base))
	end

	local ramOffsetBase = base - RAM_BASE

	-- Clear used flags for all slots before mounting
	for i = 0, RAMFS_MAX_SLOTS - 1 do
		buffer.writeu8(self.ram, ramOffsetBase + i * RAMFS_SLOT_SIZE, 0)
	end

	local adapter = self.adapter
	if not adapter.fsExists(self.cacheDir) then
		return 0
	end

	local slotIdx = 0
	local function mountFile(virtualName: string, diskPath: string)
		if slotIdx >= RAMFS_MAX_SLOTS then
			return
		end
		if not isSafeFilename(virtualName) or #virtualName >= RAMFS_MAX_NAME then
			return
		end
		local content = adapter.fsReadFile(diskPath)
		if content ~= nil then
			local contentLen = math.min(#content, RAMFS_MAX_DATA)
			local slotOffset = ramOffsetBase + slotIdx * RAMFS_SLOT_SIZE

			-- [0] used flag (1B)
			buffer.writeu8(self.ram, slotOffset, 1)
			-- [4..7] length (4B)
			buffer.writeu32(self.ram, slotOffset + 4, contentLen)
			-- [8..71] filename (64B null-terminated)
			buffer.fill(self.ram, slotOffset + 8, 0, RAMFS_MAX_NAME)
			buffer.writestring(self.ram, slotOffset + 8, virtualName)
			-- [72..511] data (440B max)
			if contentLen > 0 then
				buffer.writestring(self.ram, slotOffset + 72, string.sub(content, 1, contentLen))
			end

			slotIdx += 1
		end
	end

	-- 1. Mount root files in .cache/ (for flat file compatibility)
	for _, entry in adapter.fsListDirectory(self.cacheDir) do
		if slotIdx >= RAMFS_MAX_SLOTS then
			break
		end
		if entry.type == "file" then
			mountFile(entry.name, self.cacheDir .. "/" .. entry.name)
		end
	end

	-- 2. Mount files in .cache/{app,data,log,tmp}/
	for _, sub in CACHE_SUBDIRS do
		if slotIdx >= RAMFS_MAX_SLOTS then
			break
		end
		local subDir = self.cacheDir .. "/" .. sub
		if adapter.fsExists(subDir) then
			for _, entry in adapter.fsListDirectory(subDir) do
				if slotIdx >= RAMFS_MAX_SLOTS then
					break
				end
				if entry.type == "file" then
					mountFile(sub .. "/" .. entry.name, subDir .. "/" .. entry.name)
				end
			end
		end
	end

	return slotIdx
end

function Bus.loadBinary(self: Bus, baseAddr: number, binBuffer: buffer)
	local base = toU32(baseAddr)
	local len = buffer.len(binBuffer)
	if base < RAM_BASE or (base - RAM_BASE) + len > self.ramSize then
		error(string.format("loadBinary out of RAM bounds: base=0x%08X, len=%d", base, len))
	end
	buffer.copy(self.ram, base - RAM_BASE, binBuffer, 0, len)
end

function Bus.read8(self: Bus, addr: number): number
	local a = toU32(addr)
	if a >= RAM_BASE and (a - RAM_BASE) < self.ramSize then
		return buffer.readu8(self.ram, a - RAM_BASE)
	elseif a >= BRIDGE_BASE and (a - BRIDGE_BASE) < BRIDGE_SIZE then
		return buffer.readu8(self.bridge, a - BRIDGE_BASE)
	elseif a == UART_ADDR or a == DISK_CMD_ADDR then
		return 0
	end
	error(string.format("Bus read8 out of bounds at 0x%08X", a))
end

function Bus.read16(self: Bus, addr: number): number
	local a = toU32(addr)
	if a >= RAM_BASE and (a - RAM_BASE) + 2 <= self.ramSize then
		return buffer.readu16(self.ram, a - RAM_BASE)
	elseif a >= BRIDGE_BASE and (a - BRIDGE_BASE) + 2 <= BRIDGE_SIZE then
		return buffer.readu16(self.bridge, a - BRIDGE_BASE)
	elseif a == UART_ADDR or a == DISK_CMD_ADDR then
		return 0
	end
	error(string.format("Bus read16 out of bounds at 0x%08X", a))
end

function Bus.read32(self: Bus, addr: number): number
	local a = toU32(addr)
	if a >= RAM_BASE and (a - RAM_BASE) + 4 <= self.ramSize then
		return buffer.readu32(self.ram, a - RAM_BASE)
	elseif a >= BRIDGE_BASE and (a - BRIDGE_BASE) + 4 <= BRIDGE_SIZE then
		return buffer.readu32(self.bridge, a - BRIDGE_BASE)
	elseif a == UART_ADDR or a == DISK_CMD_ADDR then
		return 0
	end
	error(string.format("Bus read32 out of bounds at 0x%08X", a))
end

function Bus.write8(self: Bus, addr: number, val: number)
	local a = toU32(addr)
	local b = bit32.band(val, 0xFF)
	if a >= RAM_BASE and (a - RAM_BASE) < self.ramSize then
		buffer.writeu8(self.ram, a - RAM_BASE, b)
	elseif a == UART_ADDR then
		if self.onSerialOut then
			self.onSerialOut(b)
		end
	elseif a == DISK_CMD_ADDR then
		handleDiskCommand(self, b)
	elseif a >= BRIDGE_BASE and (a - BRIDGE_BASE) < BRIDGE_SIZE then
		buffer.writeu8(self.bridge, a - BRIDGE_BASE, b)
		if a == BRIDGE_BASE and self.onBridgeSignal then
			self.onBridgeSignal(b)
		end
	else
		error(string.format("Bus write8 out of bounds at 0x%08X", a))
	end
end

function Bus.write16(self: Bus, addr: number, val: number)
	local a = toU32(addr)
	local h = bit32.band(val, 0xFFFF)
	if a >= RAM_BASE and (a - RAM_BASE) + 2 <= self.ramSize then
		buffer.writeu16(self.ram, a - RAM_BASE, h)
	elseif a == UART_ADDR then
		if self.onSerialOut then
			self.onSerialOut(bit32.band(h, 0xFF))
		end
	elseif a == DISK_CMD_ADDR then
		handleDiskCommand(self, h)
	elseif a >= BRIDGE_BASE and (a - BRIDGE_BASE) + 2 <= BRIDGE_SIZE then
		buffer.writeu16(self.bridge, a - BRIDGE_BASE, h)
		if a == BRIDGE_BASE and self.onBridgeSignal then
			self.onBridgeSignal(h)
		end
	else
		error(string.format("Bus write16 out of bounds at 0x%08X", a))
	end
end

function Bus.write32(self: Bus, addr: number, val: number)
	local a = toU32(addr)
	local w = toU32(val)
	if a >= RAM_BASE and (a - RAM_BASE) + 4 <= self.ramSize then
		buffer.writeu32(self.ram, a - RAM_BASE, w)
	elseif a == UART_ADDR then
		if self.onSerialOut then
			self.onSerialOut(bit32.band(w, 0xFF))
		end
	elseif a == DISK_CMD_ADDR then
		handleDiskCommand(self, w)
	elseif a >= BRIDGE_BASE and (a - BRIDGE_BASE) + 4 <= BRIDGE_SIZE then
		buffer.writeu32(self.bridge, a - BRIDGE_BASE, w)
		if a == BRIDGE_BASE and self.onBridgeSignal then
			self.onBridgeSignal(w)
		end
	else
		error(string.format("Bus write32 out of bounds at 0x%08X", a))
	end
end

return Bus
