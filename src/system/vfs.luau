--!strict

local HostFsDriver = require("./host_fs_driver")

export type StorageDriver = HostFsDriver.StorageDriver
export type DirEntry = HostFsDriver.DirEntry

export type VfsZone = "virtual_dir" | "ro" | "rw" | "unmapped"

export type VfsTarget = {
	ok: boolean,
	err: string?,
	virtualPath: string,
	zone: VfsZone,
	readOnly: boolean,
	hostPath: string?,
	relCachePath: string?,
	isMountRoot: boolean,
	segments: { string },
}

export type VfsConfig = {
	driver: StorageDriver,
	srcDir: string,
	cacheDir: string,
}

export type VFS = {
	driver: StorageDriver,
	srcDir: string,
	cacheDir: string,
	resolvePath: (self: VFS, cwd: string, rawPath: string) -> VfsTarget,
	buildTargetFromSegments: (self: VFS, segments: { string }) -> VfsTarget,
	getParentHostPath: (self: VFS, target: VfsTarget) -> string?,
	getVirtualDirEntries: (self: VFS, virtualPath: string) -> { DirEntry }?,
	isRamfsPath: (self: VFS, relCachePath: string?) -> boolean,
	checkDiskUsage: (self: VFS, ram: buffer, ramSize: number) -> (number, number, boolean),
}

local VFS = {}
VFS.__index = VFS

VFS.MAX_NAME_LEN = 64
VFS.MAX_DATA_LEN = 16384
VFS.MAX_DISK_SLOTS = 256
VFS.MAX_DISK_BYTES = 2097152 -- 2 MB (2 * 1024 * 1024)
VFS.DISK_WARN_THRESHOLD = 0.8
VFS.RAMFS_OFFSET = 0x10000
VFS.RAMFS_SLOT_SIZE = 16456

VFS.READONLY_ERR = "Read-only file system"
VFS.NOT_FOUND_ERR = "No such file or directory"

local RAMFS_SUBDIRS: { [string]: boolean } = {
	app = true,
	data = true,
	log = true,
	tmp = true,
}

local VIRTUAL_DIRS: { [string]: { DirEntry } } = {
	["/"] = {
		{ name = "bin", type = "dir" },
		{ name = "home", type = "dir" },
		{ name = "sys", type = "dir" },
		{ name = "var", type = "dir" },
	},
	["/sys"] = {
		{ name = "firmware", type = "dir" },
		{ name = "kernel", type = "dir" },
	},
	["/var"] = {
		{ name = "log", type = "dir" },
	},
}

local function pathToSegments(p: string): { string }
	local segs: { string } = {}
	if p == "" or p == "/" then
		return segs
	elseif p == "~" then
		table.insert(segs, "home")
		return segs
	end
	local rest = p
	if string.sub(p, 1, 2) == "~/" then
		table.insert(segs, "home")
		rest = string.sub(p, 3)
	elseif string.sub(p, 1, 1) == "/" then
		rest = string.sub(p, 2)
	end
	for tok in string.gmatch(rest, "[^/]+") do
		table.insert(segs, tok)
	end
	return segs
end

function VFS.new(config: VfsConfig): VFS
	local self = setmetatable({
		driver = config.driver,
		srcDir = config.srcDir,
		cacheDir = config.cacheDir,
	}, VFS)
	return (self :: any) :: VFS
end

function VFS.buildTargetFromSegments(self: VFS, segments: { string }): VfsTarget
	local count = #segments
	if count == 0 then
		return {
			ok = true,
			err = nil,
			virtualPath = "/",
			zone = "virtual_dir",
			readOnly = true,
			hostPath = nil,
			relCachePath = nil,
			isMountRoot = true,
			segments = segments,
		}
	end

	local first = segments[1]
	local vPath = "/" .. table.concat(segments, "/")

	-- /bin -> src/bin (Read-Only)
	if first == "bin" then
		local hPath = if count == 1 then (self.srcDir .. "/bin") else (self.srcDir .. "/bin/" .. table.concat(segments, "/", 2))
		return {
			ok = true,
			err = nil,
			virtualPath = vPath,
			zone = "ro",
			readOnly = true,
			hostPath = hPath,
			relCachePath = nil,
			isMountRoot = (count == 1),
			segments = segments,
		}
	end

	-- /sys, /sys/kernel -> src/system (RO), /sys/firmware -> src/firmware (RO)
	if first == "sys" then
		if count == 1 then
			return {
				ok = true,
				err = nil,
				virtualPath = "/sys",
				zone = "virtual_dir",
				readOnly = true,
				hostPath = nil,
				relCachePath = nil,
				isMountRoot = true,
				segments = segments,
			}
		end
		local second = segments[2]
		if second == "kernel" then
			local hPath = if count == 2 then (self.srcDir .. "/system") else (self.srcDir .. "/system/" .. table.concat(segments, "/", 3))
			return {
				ok = true,
				err = nil,
				virtualPath = vPath,
				zone = "ro",
				readOnly = true,
				hostPath = hPath,
				relCachePath = nil,
				isMountRoot = (count == 2),
				segments = segments,
			}
		elseif second == "firmware" then
			local hPath = if count == 2 then (self.srcDir .. "/firmware") else (self.srcDir .. "/firmware/" .. table.concat(segments, "/", 3))
			return {
				ok = true,
				err = nil,
				virtualPath = vPath,
				zone = "ro",
				readOnly = true,
				hostPath = hPath,
				relCachePath = nil,
				isMountRoot = (count == 2),
				segments = segments,
			}
		else
			return {
				ok = true,
				err = nil,
				virtualPath = vPath,
				zone = "unmapped",
				readOnly = true,
				hostPath = nil,
				relCachePath = nil,
				isMountRoot = false,
				segments = segments,
			}
		end
	end

	-- /home (~) -> .cache (Read-Write, /home/log is reserved for /var/log)
	if first == "home" then
		if count >= 2 and segments[2] == "log" then
			return {
				ok = true,
				err = nil,
				virtualPath = vPath,
				zone = "unmapped",
				readOnly = true,
				hostPath = nil,
				relCachePath = nil,
				isMountRoot = false,
				segments = segments,
			}
		end
		local rel = if count == 1 then "" else table.concat(segments, "/", 2)
		local hPath = if count == 1 then self.cacheDir else (self.cacheDir .. "/" .. rel)
		return {
			ok = true,
			err = nil,
			virtualPath = vPath,
			zone = "rw",
			readOnly = false,
			hostPath = hPath,
			relCachePath = rel,
			isMountRoot = (count == 1),
			segments = segments,
		}
	end

	-- /var, /var/log -> .cache/log (Read-Write)
	if first == "var" then
		if count == 1 then
			return {
				ok = true,
				err = nil,
				virtualPath = "/var",
				zone = "virtual_dir",
				readOnly = true,
				hostPath = nil,
				relCachePath = nil,
				isMountRoot = true,
				segments = segments,
			}
		end
		if segments[2] == "log" then
			local sub = if count == 2 then "" else table.concat(segments, "/", 3)
			local rel = if sub == "" then "log" else ("log/" .. sub)
			local hPath = self.cacheDir .. "/" .. rel
			return {
				ok = true,
				err = nil,
				virtualPath = vPath,
				zone = "rw",
				readOnly = false,
				hostPath = hPath,
				relCachePath = rel,
				isMountRoot = (count == 2),
				segments = segments,
			}
		else
			return {
				ok = true,
				err = nil,
				virtualPath = vPath,
				zone = "unmapped",
				readOnly = true,
				hostPath = nil,
				relCachePath = nil,
				isMountRoot = false,
				segments = segments,
			}
		end
	end

	return {
		ok = true,
		err = nil,
		virtualPath = vPath,
		zone = "unmapped",
		readOnly = true,
		hostPath = nil,
		relCachePath = nil,
		isMountRoot = false,
		segments = segments,
	}
end

function VFS.resolvePath(self: VFS, cwd: string, rawPath: string): VfsTarget
	if type(rawPath) ~= "string" then
		return {
			ok = false,
			err = "Invalid path",
			virtualPath = "",
			zone = "unmapped",
			readOnly = true,
			hostPath = nil,
			relCachePath = nil,
			isMountRoot = false,
			segments = {},
		}
	end
	if string.find(rawPath, "\\", 1, true) ~= nil or string.find(rawPath, "\0", 1, true) ~= nil then
		return {
			ok = false,
			err = "Invalid path",
			virtualPath = "",
			zone = "unmapped",
			readOnly = true,
			hostPath = nil,
			relCachePath = nil,
			isMountRoot = false,
			segments = {},
		}
	end

	local segments: { string }
	local rest: string
	if rawPath == "" or rawPath == "." then
		segments = pathToSegments(cwd)
		rest = ""
	elseif rawPath == "~" then
		segments = { "home" }
		rest = ""
	elseif string.sub(rawPath, 1, 2) == "~/" then
		segments = { "home" }
		rest = string.sub(rawPath, 3)
	elseif string.sub(rawPath, 1, 1) == "/" then
		segments = {}
		rest = string.sub(rawPath, 2)
	else
		segments = pathToSegments(cwd)
		rest = rawPath
	end

	for tok in string.gmatch(rest, "[^/]+") do
		if tok == "." then
			-- stay
		elseif tok == ".." then
			if #segments > 0 then
				table.remove(segments)
			end
		else
			table.insert(segments, tok)
		end
	end

	return self:buildTargetFromSegments(segments)
end

function VFS.getParentHostPath(self: VFS, target: VfsTarget): string?
	if target.zone ~= "rw" or target.isMountRoot then
		return nil
	end
	local first = target.segments[1]
	if first == "home" then
		if #target.segments == 2 then
			return self.cacheDir
		end
		return self.cacheDir .. "/" .. table.concat(target.segments, "/", 2, #target.segments - 1)
	elseif first == "var" and target.segments[2] == "log" then
		if #target.segments == 3 then
			return self.cacheDir .. "/log"
		end
		return self.cacheDir .. "/log/" .. table.concat(target.segments, "/", 3, #target.segments - 1)
	end
	return nil
end

function VFS.getVirtualDirEntries(_self: VFS, virtualPath: string): { DirEntry }?
	local entries = VIRTUAL_DIRS[virtualPath]
	if entries == nil then
		return nil
	end
	local copy: { DirEntry } = {}
	for _, e in entries do
		table.insert(copy, { name = e.name, type = e.type })
	end
	return copy
end

function VFS.isRamfsPath(_self: VFS, relCachePath: string?): boolean
	if relCachePath == nil or #relCachePath == 0 or #relCachePath >= VFS.MAX_NAME_LEN then
		return false
	end
	local slashPos = string.find(relCachePath, "/", 1, true)
	if slashPos == nil then
		return true
	end
	local sub = string.sub(relCachePath, 1, slashPos - 1)
	local rest = string.sub(relCachePath, slashPos + 1)
	if not RAMFS_SUBDIRS[sub] then
		return false
	end
	if #rest == 0 or string.find(rest, "/", 1, true) ~= nil then
		return false
	end
	return true
end

function VFS.checkDiskUsage(_self: VFS, ram: buffer, ramSize: number): (number, number, boolean)
	if ramSize < VFS.RAMFS_OFFSET + VFS.MAX_DISK_SLOTS * VFS.RAMFS_SLOT_SIZE then
		return 0, 0, false
	end
	local usedSlots = 0
	local usedBytes = 0
	for i = 0, VFS.MAX_DISK_SLOTS - 1 do
		local slotOffset = VFS.RAMFS_OFFSET + i * VFS.RAMFS_SLOT_SIZE
		if buffer.readu8(ram, slotOffset) ~= 0 then
			usedSlots += 1
			usedBytes += buffer.readu32(ram, slotOffset + 4)
		end
	end
	local overThreshold = (usedSlots / VFS.MAX_DISK_SLOTS) > VFS.DISK_WARN_THRESHOLD
		or (usedBytes / VFS.MAX_DISK_BYTES) > VFS.DISK_WARN_THRESHOLD
	return usedSlots, usedBytes, overThreshold
end

return VFS
