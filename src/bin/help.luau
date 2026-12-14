--!strict

local OS = require("@os")
local TUI = (require :: any)("./tui") :: {
	box: (title: string, lines: { string }) -> (),
	bar: (label: string, current: number, max: number, width: number?) -> string,
	divider: (width: number?) -> (),
}

local cmdLines: { string } = {
	"help                  - Show shell commands & apps",
	"pwd                   - Print current working directory",
	"cd [path]             - Change directory (default: /home)",
	"ls [-a] [path]        - List directory contents",
	"mkdir <path>          - Create a new directory",
	"rmdir <path>          - Remove an empty directory",
	"rm [-r] <path>        - Delete a file (or directory with -r)",
	"cp <src> <dest>       - Copy a file",
	"mv <src> <dest>       - Move or rename a file/directory",
	"write <file> <text>   - Write text to a file",
	"cat <file>            - Print file contents",
	"run <app> [args] [&]  - Run an app (& for background)",
	"ps                    - List active processes",
	"kill <pid>            - Terminate a process by PID",
	"exit                  - Exit the shell",
}

TUI.box("Kelu Shell Commands", cmdLines)

local function filterLuau(files: { string }): { string }
	local out: { string } = {}
	for _, f in files do
		if string.sub(f, -5) == ".luau" then
			table.insert(out, f)
		end
	end
	return out
end

local binApps = filterLuau(OS.listFiles("bin"))
if #binApps == 0 then
	table.insert(binApps, "(none)")
end
TUI.box("Built-in Apps (/bin/)", binApps)

local userApps = filterLuau(OS.listFiles("app"))
if #userApps == 0 then
	table.insert(userApps, "(none)")
end
TUI.box("User Apps (/home/app/)", userApps)
