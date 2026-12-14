--!strict

export type ProcessInfo = {
	pid: number,
	name: string,
	status: string,
	isBackground: boolean,
}

export type DirEntry = {
	name: string,
	type: string,
}

export type OS = {
	read name: string,
	read version: () -> string,
	read writeFile: (filename: string, content: string) -> (number, string?),
	read appendFile: (path: string, content: string) -> (boolean, string?),
	read readFile: (filename: string) -> string?,
	read listFiles: (dir: string?) -> { string },
	read deleteFile: (filename: string) -> boolean,
	read cwd: () -> string,
	read chdir: (path: string?) -> (boolean, string?),
	read listDir: (path: string?) -> ({ DirEntry }?, string?),
	read mkdir: (path: string) -> (boolean, string?),
	read rmdir: (path: string) -> (boolean, string?),
	read remove: (path: string, recursive: boolean?) -> (boolean, string?),
	read copy: (src: string, dest: string) -> (boolean, string?),
	read move: (src: string, dest: string) -> (boolean, string?),
	read print: (...any) -> (),
	read exec: (filename: string, ...any) -> (boolean, string?),
	read sleep: (seconds: number) -> (),
	read getpid: () -> number,
	read isBackground: () -> boolean,
	read isPiped: () -> boolean,
	read ps: () -> { ProcessInfo },
	read kill: (pid: number) -> boolean,
	read spawn: (filename: string, isBackground: boolean?, ...any) -> (number?, string?),
	read readLine: (prompt: string?) -> string?,
	read runWithStdio: (fn: () -> (), stdinText: string?, captureStdout: boolean) -> string,
	read uptime: () -> number,
	read log: (level: string, tag: string, message: string) -> (),
	read _drainLogs: () -> { string },
	read _peekLogs: () -> { string },
}

local function stubError(methodName: string): never
	return error(string.format("OS.%s() cannot be called outside the sandboxed OS runtime", methodName))
end

local OS: OS = table.freeze({
	name = "Kelu",
	version = function(): string
		return stubError("version")
	end,
	writeFile = function(_filename: string, _content: string): (number, string?)
		stubError("writeFile")
		return -1, nil
	end,
	appendFile = function(_path: string, _content: string): (boolean, string?)
		stubError("appendFile")
		return false, nil
	end,
	readFile = function(_filename: string): string?
		return stubError("readFile")
	end,
	listFiles = function(_dir: string?): { string }
		return stubError("listFiles")
	end,
	deleteFile = function(_filename: string): boolean
		return stubError("deleteFile")
	end,
	cwd = function(): string
		return stubError("cwd")
	end,
	chdir = function(_path: string?): (boolean, string?)
		stubError("chdir")
		return false, nil
	end,
	listDir = function(_path: string?): ({ DirEntry }?, string?)
		stubError("listDir")
		return nil, nil
	end,
	mkdir = function(_path: string): (boolean, string?)
		stubError("mkdir")
		return false, nil
	end,
	rmdir = function(_path: string): (boolean, string?)
		stubError("rmdir")
		return false, nil
	end,
	remove = function(_path: string, _recursive: boolean?): (boolean, string?)
		stubError("remove")
		return false, nil
	end,
	copy = function(_src: string, _dest: string): (boolean, string?)
		stubError("copy")
		return false, nil
	end,
	move = function(_src: string, _dest: string): (boolean, string?)
		stubError("move")
		return false, nil
	end,
	print = function(...: any)
		stubError("print")
	end,
	exec = function(_filename: string, ...: any): (boolean, string?)
		stubError("exec")
		return false, nil
	end,
	sleep = function(_seconds: number)
		stubError("sleep")
	end,
	getpid = function(): number
		return stubError("getpid")
	end,
	isBackground = function(): boolean
		return stubError("isBackground")
	end,
	isPiped = function(): boolean
		return stubError("isPiped")
	end,
	ps = function(): { ProcessInfo }
		return stubError("ps")
	end,
	kill = function(_pid: number): boolean
		return stubError("kill")
	end,
	spawn = function(_filename: string, _isBackground: boolean?, ...: any): (number?, string?)
		stubError("spawn")
		return nil, nil
	end,
	readLine = function(_prompt: string?): string?
		return stubError("readLine")
	end,
	runWithStdio = function(_fn: () -> (), _stdinText: string?, _captureStdout: boolean): string
		return stubError("runWithStdio")
	end,
	uptime = function(): number
		return stubError("uptime")
	end,
	log = function(_level: string, _tag: string, _message: string)
		stubError("log")
	end,
	_drainLogs = function(): { string }
		return stubError("_drainLogs")
	end,
	_peekLogs = function(): { string }
		return stubError("_peekLogs")
	end,
})

return OS
