--!strict

export type Reg = number | string
export type CSR = number | string
export type Target = number | string

type EmitEntry = {
	size: number,
	write: (buf: buffer, offset: number, pc: number, labels: { [string]: number }) -> (),
}

local REG_MAP: { [string]: number } = {
	zero = 0, ra = 1, sp = 2, gp = 3, tp = 4,
	t0 = 5, t1 = 6, t2 = 7,
	s0 = 8, fp = 8, s1 = 9,
	a0 = 10, a1 = 11, a2 = 12, a3 = 13, a4 = 14, a5 = 15, a6 = 16, a7 = 17,
	s2 = 18, s3 = 19, s4 = 20, s5 = 21, s6 = 22, s7 = 23, s8 = 24, s9 = 25, s10 = 26, s11 = 27,
	t3 = 28, t4 = 29, t5 = 30, t6 = 31,
}

local CSR_MAP: { [string]: number } = {
	mstatus = 0x300,
	mtvec = 0x305,
	mepc = 0x341,
	mcause = 0x342,
}

local function parseReg(r: Reg): number
	if typeof(r) == "number" then
		if r < 0 or r > 31 or r % 1 ~= 0 then
			error(string.format("Invalid register number: %s", tostring(r)))
		end
		return r
	end
	local mapped = REG_MAP[r]
	if mapped ~= nil then
		return mapped
	end
	local numStr = string.match(r, "^x(%d+)$")
	if numStr then
		local n = tonumber(numStr)
		if n and n >= 0 and n <= 31 then
			return n
		end
	end
	error(string.format("Unknown register name: %s", r))
end

local function parseCSR(c: CSR): number
	if typeof(c) == "number" then
		return bit32.band(c, 0xFFF)
	end
	local mapped = CSR_MAP[c]
	if mapped ~= nil then
		return mapped
	end
	error(string.format("Unknown CSR name: %s", c))
end

local function encR(funct7: number, rs2: number, rs1: number, funct3: number, rd: number, opcode: number): number
	return bit32.bor(
		bit32.lshift(bit32.band(funct7, 0x7F), 25),
		bit32.lshift(bit32.band(rs2, 0x1F), 20),
		bit32.lshift(bit32.band(rs1, 0x1F), 15),
		bit32.lshift(bit32.band(funct3, 0x7), 12),
		bit32.lshift(bit32.band(rd, 0x1F), 7),
		bit32.band(opcode, 0x7F)
	)
end

local function encI(imm: number, rs1: number, funct3: number, rd: number, opcode: number): number
	return bit32.bor(
		bit32.lshift(bit32.band(imm, 0xFFF), 20),
		bit32.lshift(bit32.band(rs1, 0x1F), 15),
		bit32.lshift(bit32.band(funct3, 0x7), 12),
		bit32.lshift(bit32.band(rd, 0x1F), 7),
		bit32.band(opcode, 0x7F)
	)
end

local function encS(imm: number, rs2: number, rs1: number, funct3: number, opcode: number): number
	return bit32.bor(
		bit32.lshift(bit32.extract(imm, 5, 7), 25),
		bit32.lshift(bit32.band(rs2, 0x1F), 20),
		bit32.lshift(bit32.band(rs1, 0x1F), 15),
		bit32.lshift(bit32.band(funct3, 0x7), 12),
		bit32.lshift(bit32.extract(imm, 0, 5), 7),
		bit32.band(opcode, 0x7F)
	)
end

local function encB(imm: number, rs2: number, rs1: number, funct3: number, opcode: number): number
	return bit32.bor(
		bit32.lshift(bit32.extract(imm, 12, 1), 31),
		bit32.lshift(bit32.extract(imm, 5, 6), 25),
		bit32.lshift(bit32.band(rs2, 0x1F), 20),
		bit32.lshift(bit32.band(rs1, 0x1F), 15),
		bit32.lshift(bit32.band(funct3, 0x7), 12),
		bit32.lshift(bit32.extract(imm, 1, 4), 8),
		bit32.lshift(bit32.extract(imm, 11, 1), 7),
		bit32.band(opcode, 0x7F)
	)
end

local function encU(imm: number, rd: number, opcode: number): number
	return bit32.bor(
		bit32.band(imm, 0xFFFFF000),
		bit32.lshift(bit32.band(rd, 0x1F), 7),
		bit32.band(opcode, 0x7F)
	)
end

local function encJ(imm: number, rd: number, opcode: number): number
	return bit32.bor(
		bit32.lshift(bit32.extract(imm, 20, 1), 31),
		bit32.lshift(bit32.extract(imm, 1, 10), 21),
		bit32.lshift(bit32.extract(imm, 11, 1), 20),
		bit32.lshift(bit32.extract(imm, 12, 8), 12),
		bit32.lshift(bit32.band(rd, 0x1F), 7),
		bit32.band(opcode, 0x7F)
	)
end

local function resolveTargetOffset(target: Target, pc: number, labels: { [string]: number }): number
	if typeof(target) == "number" then
		return target
	end
	local addr = labels[target]
	if addr == nil then
		error(string.format("Undefined label: '%s'", target))
	end
	return addr - pc
end

local Asm = {}
Asm.__index = Asm

export type Asm = typeof(setmetatable({} :: {
	baseAddr: number,
	_entries: { EmitEntry },
	_labels: { [string]: number },
	_offset: number,
}, Asm))

function Asm.new(baseAddr: number?): Asm
	local self = setmetatable({
		baseAddr = baseAddr or 0x80000000,
		_entries = {} :: { EmitEntry },
		_labels = {} :: { [string]: number },
		_offset = 0,
	}, Asm)
	return self
end

function Asm._pushWord(self: Asm, word: number)
	table.insert(self._entries, {
		size = 4,
		write = function(buf: buffer, offset: number)
			buffer.writeu32(buf, offset, word)
		end,
	})
	self._offset += 4
end

function Asm.label(self: Asm, name: string)
	if self._labels[name] ~= nil then
		error(string.format("Duplicate label: '%s'", name))
	end
	self._labels[name] = self.baseAddr + self._offset
end

function Asm.align(self: Asm, alignment: number)
	local rem = self._offset % alignment
	if rem ~= 0 then
		local pad = alignment - rem
		table.insert(self._entries, {
			size = pad,
			write = function(buf: buffer, offset: number)
				buffer.fill(buf, offset, 0, pad)
			end,
		})
		self._offset += pad
	end
end

function Asm.asciz(self: Asm, str: string)
	local len = #str + 1
	table.insert(self._entries, {
		size = len,
		write = function(buf: buffer, offset: number)
			buffer.writestring(buf, offset, str)
			buffer.writeu8(buf, offset + #str, 0)
		end,
	})
	self._offset += len
end

function Asm.build(self: Asm): buffer
	local buf = buffer.create(self._offset)
	local offset = 0
	for _, entry in self._entries do
		entry.write(buf, offset, self.baseAddr + offset, self._labels)
		offset += entry.size
	end
	return buf
end

function Asm.getLabelAddress(self: Asm, name: string): number
	local addr = self._labels[name]
	if addr == nil then
		error(string.format("Undefined label: '%s'", name))
	end
	return addr
end

-- U-type
function Asm.lui(self: Asm, rd: Reg, imm: number)
	self:_pushWord(encU(imm, parseReg(rd), 0x37))
end

function Asm.auipc(self: Asm, rd: Reg, imm: number)
	self:_pushWord(encU(imm, parseReg(rd), 0x17))
end

-- J-type
function Asm.jal(self: Asm, rd: Reg, target: Target)
	local rdNum = parseReg(rd)
	table.insert(self._entries, {
		size = 4,
		write = function(buf: buffer, offset: number, pc: number, labels: { [string]: number })
			local rel = resolveTargetOffset(target, pc, labels)
			buffer.writeu32(buf, offset, encJ(rel, rdNum, 0x6F))
		end,
	})
	self._offset += 4
end

-- I-type: JALR, Loads, Arithmetic/Logic/Shift Imm
function Asm.jalr(self: Asm, rd: Reg, rs1: Reg, imm: number?)
	self:_pushWord(encI(imm or 0, parseReg(rs1), 0, parseReg(rd), 0x67))
end

function Asm.lb(self: Asm, rd: Reg, rs1: Reg, imm: number?)
	self:_pushWord(encI(imm or 0, parseReg(rs1), 0, parseReg(rd), 0x03))
end

function Asm.lh(self: Asm, rd: Reg, rs1: Reg, imm: number?)
	self:_pushWord(encI(imm or 0, parseReg(rs1), 1, parseReg(rd), 0x03))
end

function Asm.lw(self: Asm, rd: Reg, rs1: Reg, imm: number?)
	self:_pushWord(encI(imm or 0, parseReg(rs1), 2, parseReg(rd), 0x03))
end

function Asm.lbu(self: Asm, rd: Reg, rs1: Reg, imm: number?)
	self:_pushWord(encI(imm or 0, parseReg(rs1), 4, parseReg(rd), 0x03))
end

function Asm.lhu(self: Asm, rd: Reg, rs1: Reg, imm: number?)
	self:_pushWord(encI(imm or 0, parseReg(rs1), 5, parseReg(rd), 0x03))
end

function Asm.addi(self: Asm, rd: Reg, rs1: Reg, imm: number)
	self:_pushWord(encI(imm, parseReg(rs1), 0, parseReg(rd), 0x13))
end

function Asm.slti(self: Asm, rd: Reg, rs1: Reg, imm: number)
	self:_pushWord(encI(imm, parseReg(rs1), 2, parseReg(rd), 0x13))
end

function Asm.sltiu(self: Asm, rd: Reg, rs1: Reg, imm: number)
	self:_pushWord(encI(imm, parseReg(rs1), 3, parseReg(rd), 0x13))
end

function Asm.xori(self: Asm, rd: Reg, rs1: Reg, imm: number)
	self:_pushWord(encI(imm, parseReg(rs1), 4, parseReg(rd), 0x13))
end

function Asm.ori(self: Asm, rd: Reg, rs1: Reg, imm: number)
	self:_pushWord(encI(imm, parseReg(rs1), 6, parseReg(rd), 0x13))
end

function Asm.andi(self: Asm, rd: Reg, rs1: Reg, imm: number)
	self:_pushWord(encI(imm, parseReg(rs1), 7, parseReg(rd), 0x13))
end

function Asm.slli(self: Asm, rd: Reg, rs1: Reg, shamt: number)
	self:_pushWord(encR(0x00, bit32.band(shamt, 0x1F), parseReg(rs1), 1, parseReg(rd), 0x13))
end

function Asm.srli(self: Asm, rd: Reg, rs1: Reg, shamt: number)
	self:_pushWord(encR(0x00, bit32.band(shamt, 0x1F), parseReg(rs1), 5, parseReg(rd), 0x13))
end

function Asm.srai(self: Asm, rd: Reg, rs1: Reg, shamt: number)
	self:_pushWord(encR(0x20, bit32.band(shamt, 0x1F), parseReg(rs1), 5, parseReg(rd), 0x13))
end

-- S-type: Stores
function Asm.sb(self: Asm, rs2: Reg, rs1: Reg, imm: number?)
	self:_pushWord(encS(imm or 0, parseReg(rs2), parseReg(rs1), 0, 0x23))
end

function Asm.sh(self: Asm, rs2: Reg, rs1: Reg, imm: number?)
	self:_pushWord(encS(imm or 0, parseReg(rs2), parseReg(rs1), 1, 0x23))
end

function Asm.sw(self: Asm, rs2: Reg, rs1: Reg, imm: number?)
	self:_pushWord(encS(imm or 0, parseReg(rs2), parseReg(rs1), 2, 0x23))
end

-- B-type: Branches
local function pushBranch(self: Asm, funct3: number, rs1: Reg, rs2: Reg, target: Target)
	local r1 = parseReg(rs1)
	local r2 = parseReg(rs2)
	table.insert(self._entries, {
		size = 4,
		write = function(buf: buffer, offset: number, pc: number, labels: { [string]: number })
			local rel = resolveTargetOffset(target, pc, labels)
			buffer.writeu32(buf, offset, encB(rel, r2, r1, funct3, 0x63))
		end,
	})
	self._offset += 4
end

function Asm.beq(self: Asm, rs1: Reg, rs2: Reg, target: Target)
	pushBranch(self, 0, rs1, rs2, target)
end

function Asm.bne(self: Asm, rs1: Reg, rs2: Reg, target: Target)
	pushBranch(self, 1, rs1, rs2, target)
end

function Asm.blt(self: Asm, rs1: Reg, rs2: Reg, target: Target)
	pushBranch(self, 4, rs1, rs2, target)
end

function Asm.bge(self: Asm, rs1: Reg, rs2: Reg, target: Target)
	pushBranch(self, 5, rs1, rs2, target)
end

function Asm.bltu(self: Asm, rs1: Reg, rs2: Reg, target: Target)
	pushBranch(self, 6, rs1, rs2, target)
end

function Asm.bgeu(self: Asm, rs1: Reg, rs2: Reg, target: Target)
	pushBranch(self, 7, rs1, rs2, target)
end

-- R-type: RV32I
function Asm.add(self: Asm, rd: Reg, rs1: Reg, rs2: Reg)
	self:_pushWord(encR(0x00, parseReg(rs2), parseReg(rs1), 0, parseReg(rd), 0x33))
end

function Asm.sub(self: Asm, rd: Reg, rs1: Reg, rs2: Reg)
	self:_pushWord(encR(0x20, parseReg(rs2), parseReg(rs1), 0, parseReg(rd), 0x33))
end

function Asm.sll(self: Asm, rd: Reg, rs1: Reg, rs2: Reg)
	self:_pushWord(encR(0x00, parseReg(rs2), parseReg(rs1), 1, parseReg(rd), 0x33))
end

function Asm.slt(self: Asm, rd: Reg, rs1: Reg, rs2: Reg)
	self:_pushWord(encR(0x00, parseReg(rs2), parseReg(rs1), 2, parseReg(rd), 0x33))
end

function Asm.sltu(self: Asm, rd: Reg, rs1: Reg, rs2: Reg)
	self:_pushWord(encR(0x00, parseReg(rs2), parseReg(rs1), 3, parseReg(rd), 0x33))
end

function Asm.xor(self: Asm, rd: Reg, rs1: Reg, rs2: Reg)
	self:_pushWord(encR(0x00, parseReg(rs2), parseReg(rs1), 4, parseReg(rd), 0x33))
end

function Asm.srl(self: Asm, rd: Reg, rs1: Reg, rs2: Reg)
	self:_pushWord(encR(0x00, parseReg(rs2), parseReg(rs1), 5, parseReg(rd), 0x33))
end

function Asm.sra(self: Asm, rd: Reg, rs1: Reg, rs2: Reg)
	self:_pushWord(encR(0x20, parseReg(rs2), parseReg(rs1), 5, parseReg(rd), 0x33))
end

function Asm.or_(self: Asm, rd: Reg, rs1: Reg, rs2: Reg)
	self:_pushWord(encR(0x00, parseReg(rs2), parseReg(rs1), 6, parseReg(rd), 0x33))
end

function Asm.and_(self: Asm, rd: Reg, rs1: Reg, rs2: Reg)
	self:_pushWord(encR(0x00, parseReg(rs2), parseReg(rs1), 7, parseReg(rd), 0x33))
end

-- R-type: RV32M
function Asm.mul(self: Asm, rd: Reg, rs1: Reg, rs2: Reg)
	self:_pushWord(encR(0x01, parseReg(rs2), parseReg(rs1), 0, parseReg(rd), 0x33))
end

function Asm.mulh(self: Asm, rd: Reg, rs1: Reg, rs2: Reg)
	self:_pushWord(encR(0x01, parseReg(rs2), parseReg(rs1), 1, parseReg(rd), 0x33))
end

function Asm.mulhsu(self: Asm, rd: Reg, rs1: Reg, rs2: Reg)
	self:_pushWord(encR(0x01, parseReg(rs2), parseReg(rs1), 2, parseReg(rd), 0x33))
end

function Asm.mulhu(self: Asm, rd: Reg, rs1: Reg, rs2: Reg)
	self:_pushWord(encR(0x01, parseReg(rs2), parseReg(rs1), 3, parseReg(rd), 0x33))
end

function Asm.div(self: Asm, rd: Reg, rs1: Reg, rs2: Reg)
	self:_pushWord(encR(0x01, parseReg(rs2), parseReg(rs1), 4, parseReg(rd), 0x33))
end

function Asm.divu(self: Asm, rd: Reg, rs1: Reg, rs2: Reg)
	self:_pushWord(encR(0x01, parseReg(rs2), parseReg(rs1), 5, parseReg(rd), 0x33))
end

function Asm.rem(self: Asm, rd: Reg, rs1: Reg, rs2: Reg)
	self:_pushWord(encR(0x01, parseReg(rs2), parseReg(rs1), 6, parseReg(rd), 0x33))
end

function Asm.remu(self: Asm, rd: Reg, rs1: Reg, rs2: Reg)
	self:_pushWord(encR(0x01, parseReg(rs2), parseReg(rs1), 7, parseReg(rd), 0x33))
end

-- Zicsr & System
function Asm.csrrw(self: Asm, rd: Reg, csr: CSR, rs1: Reg)
	self:_pushWord(encI(parseCSR(csr), parseReg(rs1), 1, parseReg(rd), 0x73))
end

function Asm.csrrs(self: Asm, rd: Reg, csr: CSR, rs1: Reg)
	self:_pushWord(encI(parseCSR(csr), parseReg(rs1), 2, parseReg(rd), 0x73))
end

function Asm.csrrc(self: Asm, rd: Reg, csr: CSR, rs1: Reg)
	self:_pushWord(encI(parseCSR(csr), parseReg(rs1), 3, parseReg(rd), 0x73))
end

function Asm.csrrwi(self: Asm, rd: Reg, csr: CSR, uimm: number)
	self:_pushWord(encI(parseCSR(csr), bit32.band(uimm, 0x1F), 5, parseReg(rd), 0x73))
end

function Asm.csrrsi(self: Asm, rd: Reg, csr: CSR, uimm: number)
	self:_pushWord(encI(parseCSR(csr), bit32.band(uimm, 0x1F), 6, parseReg(rd), 0x73))
end

function Asm.csrrci(self: Asm, rd: Reg, csr: CSR, uimm: number)
	self:_pushWord(encI(parseCSR(csr), bit32.band(uimm, 0x1F), 7, parseReg(rd), 0x73))
end

function Asm.ecall(self: Asm)
	self:_pushWord(encI(0x000, 0, 0, 0, 0x73))
end

function Asm.ebreak(self: Asm)
	self:_pushWord(encI(0x001, 0, 0, 0, 0x73))
end

function Asm.mret(self: Asm)
	self:_pushWord(encI(0x302, 0, 0, 0, 0x73))
end

function Asm.fence(self: Asm)
	self:_pushWord(encI(0, 0, 0, 0, 0x0F))
end

-- Pseudoinstructions
function Asm.nop(self: Asm)
	self:addi(0, 0, 0)
end

function Asm.mv(self: Asm, rd: Reg, rs: Reg)
	self:addi(rd, rs, 0)
end

function Asm.ret(self: Asm)
	self:jalr(0, 1, 0)
end

function Asm.j(self: Asm, target: Target)
	self:jal(0, target)
end

function Asm.call(self: Asm, target: Target)
	self:jal(1, target)
end

function Asm.beqz(self: Asm, rs: Reg, target: Target)
	self:beq(rs, 0, target)
end

function Asm.bnez(self: Asm, rs: Reg, target: Target)
	self:bne(rs, 0, target)
end

function Asm.li(self: Asm, rd: Reg, imm: number)
	local rdNum = parseReg(rd)
	local u = bit32.band(imm, 0xFFFFFFFF)
	local s = if u >= 0x80000000 then u - 4294967296 else u
	if s >= -2048 and s <= 2047 then
		self:addi(rdNum, 0, s)
	else
		local lo = bit32.band(u, 0xFFF)
		local loSigned = if lo >= 0x800 then lo - 4096 else lo
		local hi = bit32.band(u - loSigned, 0xFFFFF000)
		self:lui(rdNum, hi)
		if loSigned ~= 0 then
			self:addi(rdNum, rdNum, loSigned)
		end
	end
end

function Asm.la(self: Asm, rd: Reg, labelName: string)
	local rdNum = parseReg(rd)
	table.insert(self._entries, {
		size = 8,
		write = function(buf: buffer, offset: number, pc: number, labels: { [string]: number })
			local targetAddr = labels[labelName]
			if targetAddr == nil then
				error(string.format("Undefined label: '%s'", labelName))
			end
			local delta = bit32.band(targetAddr - pc, 0xFFFFFFFF)
			local lo = bit32.band(delta, 0xFFF)
			local loSigned = if lo >= 0x800 then lo - 4096 else lo
			local hi = bit32.band(delta - loSigned, 0xFFFFF000)
			buffer.writeu32(buf, offset, encU(hi, rdNum, 0x17)) -- AUIPC rd, hi
			buffer.writeu32(buf, offset + 4, encI(loSigned, rdNum, 0, rdNum, 0x13)) -- ADDI rd, rd, lo
		end,
	})
	self._offset += 8
end

return Asm


