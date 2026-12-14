--!strict

local OS = require("@os")

export type OSAPI = OS.OS

local Shell = {}

local function printHelp(OS: OSAPI)
	OS.print("Available commands:")
	OS.print("  help                  - Show this help message")
	OS.print("  pwd                   - Print current working directory")
	OS.print("  cd [path]             - Change directory (default: /home)")
	OS.print("  ls [-a] [path]        - List directory contents")
	OS.print("  mkdir <path>          - Create a new directory")
	OS.print("  rmdir <path>          - Remove an empty directory")
	OS.print("  rm [-r] <path>        - Delete a file (or directory with -r)")
	OS.print("  cp <src> <dest>       - Copy a file")
	OS.print("  mv <src> <dest>       - Move or rename a file/directory")
	OS.print("  write <file> <text>   - Write text to a file")
	OS.print("  cat <file>            - Print file contents")
	OS.print("  run <file> [&]        - Execute a .luau file (append & for background)")
	OS.print("  ps                    - List active processes")
	OS.print("  kill <pid>            - Terminate a process by PID")
	OS.print("  exit                  - Exit the shell")
	OS.print("  Supports pipes (cmd1 | cmd2) and redirection (>, >>)")
end

local function trimString(s: string): string
	return s:match("^%s*(.-)%s*$") or ""
end

local function splitTokens(str: string): { string }
	local tokens: { string } = {}
	local i = 1
	local len = #str
	while i <= len do
		while i <= len and string.match(string.sub(str, i, i), "%s") ~= nil do
			i += 1
		end
		if i > len then
			break
		end
		local buf: { string } = {}
		local quote: string? = nil
		while i <= len do
			local ch = string.sub(str, i, i)
			if quote ~= nil then
				if ch == "\\" and quote == "\"" and i < len then
					table.insert(buf, string.sub(str, i + 1, i + 1))
					i += 2
				elseif ch == quote then
					quote = nil
					i += 1
				else
					table.insert(buf, ch)
					i += 1
				end
			else
				if ch == "\"" or ch == "'" then
					quote = ch
					i += 1
				elseif string.match(ch, "%s") ~= nil then
					break
				else
					table.insert(buf, ch)
					i += 1
				end
			end
		end
		table.insert(tokens, table.concat(buf))
	end
	return tokens
end

type RedirectSpec = {
	append: boolean,
	path: string,
}

local function parsePipelineAndRedirect(line: string): (boolean, { string }, RedirectSpec?, string?)
	local segments: { string } = {}
	local redirect: RedirectSpec? = nil
	local buf: { string } = {}
	local quote: string? = nil
	local i = 1
	local len = #line

	while i <= len do
		local ch = string.sub(line, i, i)
		if quote ~= nil then
			table.insert(buf, ch)
			if ch == "\\" and quote == "\"" and i < len then
				i += 1
				table.insert(buf, string.sub(line, i, i))
			elseif ch == quote then
				quote = nil
			end
			i += 1
		else
			if ch == "\"" or ch == "'" then
				quote = ch
				table.insert(buf, ch)
				i += 1
			elseif ch == "|" then
				if redirect ~= nil then
					return false, {}, nil, "Syntax error: unexpected '|' after redirection"
				end
				local seg = trimString(table.concat(buf))
				if #seg == 0 then
					return false, {}, nil, "Syntax error: empty command near '|'"
				end
				table.insert(segments, seg)
				buf = {}
				i += 1
			elseif ch == ">" then
				if redirect ~= nil then
					return false, {}, nil, "Syntax error: multiple redirections are not supported"
				end
				local isAppend = (i < len and string.sub(line, i + 1, i + 1) == ">")
				i += if isAppend then 2 else 1

				-- Skip whitespace before redirection target
				while i <= len and string.match(string.sub(line, i, i), "%s") ~= nil do
					i += 1
				end
				if i > len then
					return false, {}, nil, "Syntax error: missing redirection target"
				end

				-- Parse redirection target path (supports quotes)
				local pathBuf: { string } = {}
				local pathQuote: string? = nil
				while i <= len do
					local pch = string.sub(line, i, i)
					if pathQuote ~= nil then
						if pch == "\\" and pathQuote == "\"" and i < len then
							table.insert(pathBuf, string.sub(line, i + 1, i + 1))
							i += 2
						elseif pch == pathQuote then
							pathQuote = nil
							i += 1
						else
							table.insert(pathBuf, pch)
							i += 1
						end
					else
						if pch == "\"" or pch == "'" then
							pathQuote = pch
							i += 1
						elseif string.match(pch, "%s") ~= nil or pch == "|" or pch == ">" then
							break
						else
							table.insert(pathBuf, pch)
							i += 1
						end
					end
				end
				if pathQuote ~= nil then
					return false, {}, nil, "Syntax error: unterminated quote in redirection target"
				end
				local targetPath = table.concat(pathBuf)
				if #targetPath == 0 then
					return false, {}, nil, "Syntax error: missing redirection target"
				end
				redirect = {
					append = isAppend,
					path = targetPath,
				}
			else
				table.insert(buf, ch)
				i += 1
			end
		end
	end

	if quote ~= nil then
		return false, {}, nil, "Syntax error: unterminated quote"
	end

	local lastSeg = trimString(table.concat(buf))
	if #lastSeg == 0 then
		return false, {}, nil, "Syntax error: empty command"
	end
	table.insert(segments, lastSeg)

	return true, segments, redirect, nil
end

local function executeRunLine(OS: OSAPI, rawArgLine: string, isFallback: boolean)
	local trimmedRest = rawArgLine:match("^%s*(.-)%s*$") or ""
	local isBackground = false
	if string.sub(trimmedRest, -1) == "&" then
		isBackground = true
		trimmedRest = (string.sub(trimmedRest, 1, -2):match("^%s*(.-)%s*$")) or ""
	end
	local tokens = splitTokens(trimmedRest)
	if #tokens == 0 then
		if isFallback then
			OS.print("Command not found: " .. (rawArgLine:match("^%s*(.-)%s*$") or ""))
		else
			OS.print("Usage: run <filename> [args...] [&]")
		end
		return
	end
	local filename = tokens[1]
	local appArgs: { string } = {}
	for i = 2, #tokens do
		table.insert(appArgs, tokens[i])
	end
	local notFoundMsg = string.format("File not found: %s", filename)
	if isBackground then
		local pid, err = OS.spawn(filename, true, table.unpack(appArgs))
		if pid == nil then
			if isFallback and err == notFoundMsg then
				OS.print("Command not found: " .. filename)
			else
				OS.print("Execution error: " .. tostring(err))
			end
		else
			OS.print(string.format("[%d] Started in background", pid))
		end
	else
		local ok, err = OS.exec(filename, table.unpack(appArgs))
		if not ok and err ~= "Stopped by q" and err ~= "Interrupted by user (Ctrl+K)" then
			if isFallback and err == notFoundMsg then
				OS.print("Command not found: " .. filename)
			else
				OS.print("Execution error: " .. tostring(err))
			end
		end
	end
end

-- Executes a single command segment without pipes or redirection.
local function executeSingleCommand(OS: OSAPI, segment: string): boolean
	local trimmed = trimString(segment)
	if #trimmed == 0 then
		return true
	end

	local cmd, rest = trimmed:match("^(%S+)%s*(.-)$")
	if not cmd then
		return true
	end
	rest = rest or ""

	if cmd == "help" then
		printHelp(OS)
	elseif cmd == "pwd" then
		OS.print(OS.cwd())
	elseif cmd == "cd" then
		local tokens = splitTokens(rest)
		local target = tokens[1]
		local ok, err = OS.chdir(target)
		if not ok then
			OS.print("Error: " .. tostring(err))
		end
	elseif cmd == "ls" then
		local tokens = splitTokens(rest)
		local showAll = false
		local target: string? = nil
		for _, tok in tokens do
			if tok == "-a" then
				showAll = true
			elseif target == nil then
				target = tok
			end
		end
		local entries, err = OS.listDir(target)
		if entries == nil then
			OS.print("Error: " .. tostring(err))
		else
			local visible: { OS.DirEntry } = {}
			for _, entry in entries do
				if showAll or string.sub(entry.name, 1, 1) ~= "." then
					table.insert(visible, entry)
				end
			end
			if #visible == 0 then
				OS.print("(empty)")
			else
				for _, entry in visible do
					if entry.type == "dir" then
						OS.print(entry.name .. "/")
					else
						OS.print(entry.name)
					end
				end
			end
		end
	elseif cmd == "mkdir" then
		local tokens = splitTokens(rest)
		if #tokens == 0 then
			OS.print("Usage: mkdir <path>")
			return true
		end
		local ok, err = OS.mkdir(tokens[1])
		if ok then
			OS.print("Created directory: " .. tokens[1])
		else
			OS.print("Error: " .. tostring(err))
		end
	elseif cmd == "rmdir" then
		local tokens = splitTokens(rest)
		if #tokens == 0 then
			OS.print("Usage: rmdir <path>")
			return true
		end
		local ok, err = OS.rmdir(tokens[1])
		if ok then
			OS.print("Removed directory: " .. tokens[1])
		else
			OS.print("Error: " .. tostring(err))
		end
	elseif cmd == "cp" then
		local tokens = splitTokens(rest)
		if #tokens < 2 then
			OS.print("Usage: cp <source> <destination>")
			return true
		end
		local ok, err = OS.copy(tokens[1], tokens[2])
		if ok then
			OS.print(string.format("Copied %s -> %s", tokens[1], tokens[2]))
		else
			OS.print("Error: " .. tostring(err))
		end
	elseif cmd == "mv" then
		local tokens = splitTokens(rest)
		if #tokens < 2 then
			OS.print("Usage: mv <source> <destination>")
			return true
		end
		local ok, err = OS.move(tokens[1], tokens[2])
		if ok then
			OS.print(string.format("Moved %s -> %s", tokens[1], tokens[2]))
		else
			OS.print("Error: " .. tostring(err))
		end
	elseif cmd == "write" then
		local filename, content = rest:match("^(%S+)%s+(.*)$")
		if not filename then
			local singleName = rest:match("^(%S+)$")
			if singleName then
				filename = singleName
				content = ""
			end
		end
		if not filename or filename == "" then
			OS.print("Usage: write <filename> <content>")
			return true
		end
		local written, writeErr = OS.writeFile(filename, content or "")
		if written < 0 then
			OS.print("Error: " .. (writeErr or ("Failed to write file: " .. filename)))
		else
			OS.print(string.format("Wrote %d bytes to %s", written, filename))
		end
	elseif cmd == "cat" then
		local tokens = splitTokens(rest)
		local filename = tokens[1]
		if not filename or filename == "" then
			if OS.isPiped() then
				while true do
					local line = OS.readLine()
					if line == nil then
						break
					end
					OS.print(line)
				end
			else
				OS.print("Usage: cat <filename>")
			end
			return true
		end
		local content = OS.readFile(filename)
		if content == nil then
			OS.print("Error: File not found: " .. filename)
		else
			OS.print(content)
		end
	elseif cmd == "rm" then
		local tokens = splitTokens(rest)
		local recursive = false
		local target: string? = nil
		for _, tok in tokens do
			if tok == "-r" or tok == "-R" then
				recursive = true
			elseif target == nil then
				target = tok
			end
		end
		if target == nil or target == "" then
			OS.print("Usage: rm [-r] <path>")
			return true
		end
		local deleted, delErr = OS.remove(target, recursive)
		if deleted then
			OS.print("Deleted: " .. target)
		else
			OS.print("Error: " .. tostring(delErr))
		end
	elseif cmd == "run" then
		executeRunLine(OS, rest, false)
	elseif cmd == "ps" then
		local procs = OS.ps()
		OS.print(string.format("%-6s %-20s %-10s %-4s", "PID", "NAME", "STATUS", "MODE"))
		for _, p in procs do
			local mode = if p.isBackground then "BG" else "FG"
			OS.print(string.format("%-6d %-20s %-10s %-4s", p.pid, p.name, p.status, mode))
		end
	elseif cmd == "kill" then
		local pidStr = rest:match("^(%S+)$")
		local pid = if pidStr then tonumber(pidStr) else nil
		if pid == nil then
			OS.print("Usage: kill <pid>")
			return true
		end
		local killed = OS.kill(pid)
		if killed then
			OS.print(string.format("Killed process %d", pid))
		else
			OS.print(string.format("Failed to kill process %d (protected or not found)", pid))
		end
	elseif cmd == "exit" then
		return false
	else
		executeRunLine(OS, trimmed, true)
	end

	return true
end

-- Executes a command line (with optional pipes and output redirection); returns false if "exit" was requested.
function Shell.executeLine(OS: OSAPI, line: string): boolean
	local trimmed = trimString(line)
	if #trimmed == 0 then
		return true
	end

	local ok, segments, redirect, parseErr = parsePipelineAndRedirect(trimmed)
	if not ok then
		OS.print(parseErr or "Syntax error")
		return true
	end

	if #segments == 1 and redirect == nil then
		return executeSingleCommand(OS, segments[1])
	end

	local pipeInput: string? = nil
	for i = 1, #segments do
		local seg = segments[i]
		local isLast = (i == #segments)
		local captureStdout = (not isLast) or (redirect ~= nil)
		local captured = OS.runWithStdio(function()
			executeSingleCommand(OS, seg)
		end, pipeInput, captureStdout)
		if captureStdout then
			pipeInput = captured
		end
	end

	if redirect ~= nil then
		local content = pipeInput or ""
		if #content > 0 and string.sub(content, -1) ~= "\n" then
			content ..= "\n"
		end
		if redirect.append then
			local appOk, appErr = OS.appendFile(redirect.path, content)
			if not appOk then
				OS.print("Error: " .. tostring(appErr))
			end
		else
			local written, writeErr = OS.writeFile(redirect.path, content)
			if written < 0 then
				OS.print("Error: " .. tostring(writeErr))
			end
		end
	end

	return true
end

function Shell.runCommands(OS: OSAPI, commands: { string })
	for _, line in commands do
		OS.print("kelu:" .. OS.cwd() .. "> " .. line)
		local shouldContinue = Shell.executeLine(OS, line)
		if not shouldContinue then
			break
		end
	end
end

function Shell.runInteractive(OS: OSAPI)
	OS.print(string.format("%s v%s Shell (RISC-V Luau). Type 'help' for available commands.", OS.name, OS.version()))
	local running = true
	while running do
		local prompt = "kelu:" .. OS.cwd() .. "> "
		local ok, line = pcall(OS.readLine, prompt)
		if not ok or line == nil then
			if not ok and line ~= nil and tostring(line) ~= "EOF" then
				OS.print("Shell input error: " .. tostring(line))
			else
				OS.print("")
			end
			break
		end
		local shouldContinue = Shell.executeLine(OS, line)
		if not shouldContinue then
			running = false
			break
		end
	end
end

return Shell
