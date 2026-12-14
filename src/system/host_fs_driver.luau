--!strict

local LuteAdapter = require("../firmware/lute_adapter")

export type HostAdapter = LuteAdapter.HostAdapter
export type DirEntry = LuteAdapter.DirEntry

export type StorageDriver = {
	exists: (self: StorageDriver, path: string) -> boolean,
	getType: (self: StorageDriver, path: string) -> string?,
	readFile: (self: StorageDriver, path: string) -> string?,
	writeFile: (self: StorageDriver, path: string, content: string) -> (),
	remove: (self: StorageDriver, path: string) -> (),
	createDirectory: (self: StorageDriver, path: string, makeParents: boolean?) -> (),
	removeDirectory: (self: StorageDriver, path: string, recursive: boolean?) -> (),
	move: (self: StorageDriver, src: string, dest: string) -> (),
	copy: (self: StorageDriver, src: string, dest: string) -> (),
	listDirectory: (self: StorageDriver, path: string) -> { DirEntry },
}

local HostFsDriver = {}
HostFsDriver.__index = HostFsDriver

function HostFsDriver.new(adapter: HostAdapter?): StorageDriver
	local self = setmetatable({
		_adapter = adapter or LuteAdapter,
	}, HostFsDriver)
	return (self :: any) :: StorageDriver
end

function HostFsDriver.exists(self: any, path: string): boolean
	return self._adapter.fsExists(path)
end

function HostFsDriver.getType(self: any, path: string): string?
	return self._adapter.fsType(path)
end

function HostFsDriver.readFile(self: any, path: string): string?
	return self._adapter.fsReadFile(path)
end

function HostFsDriver.writeFile(self: any, path: string, content: string)
	self._adapter.fsWriteFile(path, content)
end

function HostFsDriver.remove(self: any, path: string)
	self._adapter.fsRemove(path)
end

function HostFsDriver.createDirectory(self: any, path: string, makeParents: boolean?)
	self._adapter.fsCreateDirectory(path, makeParents)
end

function HostFsDriver.removeDirectory(self: any, path: string, recursive: boolean?)
	self._adapter.fsRemoveDirectory(path, recursive)
end

function HostFsDriver.move(self: any, src: string, dest: string)
	self._adapter.fsMove(src, dest)
end

function HostFsDriver.copy(self: any, src: string, dest: string)
	self._adapter.fsCopy(src, dest)
end

function HostFsDriver.listDirectory(self: any, path: string): { DirEntry }
	return self._adapter.fsListDirectory(path)
end

return HostFsDriver
