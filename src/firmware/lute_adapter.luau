--!strict

local fs = require("@std/fs")
local stdio = require("@std/io")
local luau = require("@std/luau")
local pathlib = require("@std/path")
local process = require("@std/process")
local syntax = require("@std/syntax")
local task = require("@std/task")

export type DirEntry = {
	name: string,
	type: string,
}

export type HostAdapter = {
	-- Environment / Paths
	getProjectRoot: () -> string,

	-- Console / IO
	writeStdout: (str: string) -> (),
	readStdinLine: (prompt: string?) -> (boolean, string),

	-- Task / Timing
	spawnTask: (fn: () -> ()) -> any,
	waitTask: (seconds: number) -> (),
	cancelTask: (handle: any) -> (),
	clock: () -> number,
	exit: ((code: number?) -> ())?,

	-- Dynamic Luau Compilation & AST
	compile: (code: string) -> any,
	load: (bytecode: any, chunkName: string, env: { [any]: any }) -> () -> ...any,
	parseSyntax: (code: string) -> any,

	-- Host Filesystem
	fsExists: (path: string) -> boolean,
	fsType: (path: string) -> string?,
	fsCreateDirectory: (path: string, makeParents: boolean?) -> (),
	fsRemoveDirectory: (path: string, recursive: boolean?) -> (),
	fsReadFile: (path: string) -> string?,
	fsWriteFile: (path: string, content: string) -> (),
	fsRemove: (path: string) -> (),
	fsMove: (src: string, dest: string) -> (),
	fsCopy: (src: string, dest: string) -> (),
	fsListDirectory: (path: string) -> { DirEntry },
}

local function normalizeSlashes(p: string): string
	local s = string.gsub(p, "\\", "/")
	if #s > 1 and string.sub(s, -1) == "/" then
		s = string.sub(s, 1, -2)
	end
	return s
end

local function isProjectRoot(dirPath: string): boolean
	return fs.exists(dirPath .. "/src/system/kernel.luau") and fs.exists(dirPath .. "/src/config/startup.txt")
end

local function findProjectRootFrom(startPath: string): string?
	local current = normalizeSlashes(startPath)
	for _ = 1, 8 do
		if isProjectRoot(current) then
			return current
		end
		local parent = pathlib.dirname(current)
		if parent == nil then
			break
		end
		local parentStr = normalizeSlashes(tostring(parent))
		if parentStr == current or #parentStr == 0 then
			break
		end
		current = parentStr
	end
	return nil
end

local cachedProjectRoot: string? = nil

local LuteAdapter: HostAdapter = {
	getProjectRoot = function(): string
		if cachedProjectRoot ~= nil then
			return cachedProjectRoot
		end

		local envRoot = process.env["MY_OS_ROOT"]
		if type(envRoot) == "string" and #envRoot > 0 then
			local normalized = normalizeSlashes(envRoot)
			if isProjectRoot(normalized) then
				cachedProjectRoot = normalized
				return normalized
			end
		end

		local cwdStr = normalizeSlashes(tostring(process.cwd()))
		local fromCwd = findProjectRootFrom(cwdStr)
		if fromCwd ~= nil then
			cachedProjectRoot = fromCwd
			return fromCwd
		end

		local execDir = pathlib.dirname(process.execPath())
		if execDir ~= nil then
			local fromExec = findProjectRootFrom(tostring(execDir))
			if fromExec ~= nil then
				cachedProjectRoot = fromExec
				return fromExec
			end
		end

		cachedProjectRoot = cwdStr
		return cwdStr
	end,

	writeStdout = function(str: string)
		stdio.write(str)
	end,

	readStdinLine = function(prompt: string?): (boolean, string)
		local ok, line = pcall(function(): string
			if prompt ~= nil and #prompt > 0 then
				return stdio.input(prompt)
			end
			return stdio.input("")
		end)
		if not ok or type(line) ~= "string" then
			return false, if not ok then tostring(line) else "EOF"
		end
		return true, line
	end,

	spawnTask = function(fn: () -> ()): any
		return task.spawn(fn)
	end,

	waitTask = function(seconds: number)
		task.wait(seconds)
	end,

	cancelTask = function(handle: any)
		pcall(task.cancel, handle)
	end,

	clock = function(): number
		return os.clock()
	end,

	exit = function(code: number?)
		process.exit(code or 0)
	end,

	compile = function(code: string): any
		return luau.compile(code)
	end,

	load = function(bytecode: any, chunkName: string, env: { [any]: any }): () -> ...any
		return luau.load(bytecode, chunkName, env)
	end,

	parseSyntax = function(code: string): any
		return syntax.parse(code)
	end,

	fsExists = function(path: string): boolean
		return fs.exists(path)
	end,

	fsType = function(path: string): string?
		if not fs.exists(path) then
			return nil
		end
		local ok, t = pcall(fs.type, path)
		if ok and type(t) == "string" then
			return t
		end
		return nil
	end,

	fsCreateDirectory = function(path: string, makeParents: boolean?)
		if makeParents then
			fs.createDirectory(path, { makeParents = true })
		else
			fs.createDirectory(path)
		end
	end,

	fsRemoveDirectory = function(path: string, recursive: boolean?)
		if recursive then
			fs.removeDirectory(path, { recursive = true })
		else
			fs.removeDirectory(path)
		end
	end,

	fsReadFile = function(path: string): string?
		local ok, content = pcall(fs.readFileToString, path)
		if ok and type(content) == "string" then
			return content
		end
		return nil
	end,

	fsWriteFile = function(path: string, content: string)
		fs.writeStringToFile(path, content)
	end,

	fsRemove = function(path: string)
		fs.remove(path)
	end,

	fsMove = function(src: string, dest: string)
		fs.move(src, dest)
	end,

	fsCopy = function(src: string, dest: string)
		fs.copy(src, dest)
	end,

	fsListDirectory = function(path: string): { DirEntry }
		if not fs.exists(path) then
			return {}
		end
		local raw = fs.listDirectory(path)
		local result: { DirEntry } = {}
		for _, entry in raw do
			table.insert(result, {
				name = entry.name,
				type = entry.type,
			})
		end
		return result
	end,
}

return LuteAdapter
