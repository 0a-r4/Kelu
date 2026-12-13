--!strict

local Bus = require("./bus")

export type BusType = Bus.Bus
export type HaltReason = "none" | "ebreak" | "illegal_instruction"

export type CPU = {
	bus: BusType,
	regs: buffer,
	csrs: { [number]: number },
	pc: number,
	halted: boolean,
	haltReason: HaltReason,
	cycleCount: number,

	reset: (self: CPU, entryPc: number?) -> (),
	getReg: (self: CPU, index: number) -> number,
	getRegSigned: (self: CPU, index: number) -> number,
	setReg: (self: CPU, index: number, value: number) -> (),
	getPC: (self: CPU) -> number,
	setPC: (self: CPU, pc: number) -> (),
	readCSR: (self: CPU, addr: number) -> number,
	writeCSR: (self: CPU, addr: number, val: number) -> (),
	triggerTrap: (self: CPU, cause: number) -> (),
	step: (self: CPU) -> boolean,
	run: (self: CPU, maxCycles: number?) -> number,
}

local CPU = {}
CPU.__index = CPU

local DEFAULT_PC = 0x80000000
local U32_MOD = 4294967296
local I32_MIN = -2147483648

local CSR_MSTATUS = 0x300
local CSR_MTVEC = 0x305
local CSR_MEPC = 0x341
local CSR_MCAUSE = 0x342

local function toSigned(u: number): number
	if u >= 0x80000000 then
		return u - U32_MOD
	end
	return u
end

local function toU32(n: number): number
	return bit32.band(n, 0xFFFFFFFF)
end

local function mulhu(a: number, b: number): number
	local a0 = bit32.band(a, 0xFFFF)
	local a1 = bit32.rshift(a, 16)
	local b0 = bit32.band(b, 0xFFFF)
	local b1 = bit32.rshift(b, 16)

	local p00 = a0 * b0
	local p01 = a0 * b1
	local p10 = a1 * b0
	local p11 = a1 * b1

	local mid = math.floor(p00 / 65536) + bit32.band(p01, 0xFFFF) + bit32.band(p10, 0xFFFF)
	local carryToHigh = math.floor(mid / 65536) + math.floor(p01 / 65536) + math.floor(p10 / 65536)

	return toU32(p11 + carryToHigh)
end

local function mul32(a: number, b: number): number
	local a0 = bit32.band(a, 0xFFFF)
	local a1 = bit32.rshift(a, 16)
	local b0 = bit32.band(b, 0xFFFF)
	local b1 = bit32.rshift(b, 16)

	local low = a0 * b0
	local mid = bit32.band(a0 * b1 + a1 * b0, 0xFFFF)
	return toU32(low + mid * 65536)
end

local function mulh(a: number, b: number): number
	local hi = mulhu(a, b)
	if a >= 0x80000000 then
		hi -= b
	end
	if b >= 0x80000000 then
		hi -= a
	end
	return toU32(hi)
end

local function mulhsu(a: number, b: number): number
	local hi = mulhu(a, b)
	if a >= 0x80000000 then
		hi -= b
	end
	return toU32(hi)
end

local function truncDiv(a: number, b: number): number
	local q = a / b
	if q >= 0 then
		return math.floor(q)
	else
		return math.ceil(q)
	end
end

function CPU.new(bus: BusType, entryPc: number?): CPU
	local csrs: { [number]: number } = {
		[CSR_MSTATUS] = 0,
		[CSR_MTVEC] = 0,
		[CSR_MEPC] = 0,
		[CSR_MCAUSE] = 0,
	}
	local self = setmetatable({
		bus = bus,
		regs = buffer.create(32 * 4),
		csrs = csrs,
		pc = toU32(entryPc or DEFAULT_PC),
		halted = false,
		haltReason = "none" :: HaltReason,
		cycleCount = 0,
	}, CPU)
	return (self :: any) :: CPU
end

function CPU.reset(self: CPU, entryPc: number?)
	buffer.fill(self.regs, 0, 0, 32 * 4)
	self.csrs = {
		[CSR_MSTATUS] = 0,
		[CSR_MTVEC] = 0,
		[CSR_MEPC] = 0,
		[CSR_MCAUSE] = 0,
	}
	self.pc = toU32(entryPc or DEFAULT_PC)
	self.halted = false
	self.haltReason = "none"
	self.cycleCount = 0
end

function CPU.getReg(self: CPU, index: number): number
	if index < 0 or index > 31 then
		error(string.format("Invalid register index: %d", index))
	end
	if index == 0 then
		return 0
	end
	return buffer.readu32(self.regs, index * 4)
end

function CPU.getRegSigned(self: CPU, index: number): number
	if index < 0 or index > 31 then
		error(string.format("Invalid register index: %d", index))
	end
	if index == 0 then
		return 0
	end
	return buffer.readi32(self.regs, index * 4)
end

function CPU.setReg(self: CPU, index: number, value: number)
	if index < 0 or index > 31 then
		error(string.format("Invalid register index: %d", index))
	end
	if index ~= 0 then
		buffer.writeu32(self.regs, index * 4, toU32(value))
	end
end

function CPU.getPC(self: CPU): number
	return self.pc
end

function CPU.setPC(self: CPU, pc: number)
	self.pc = toU32(pc)
end

function CPU.readCSR(self: CPU, addr: number): number
	return self.csrs[bit32.band(addr, 0xFFF)] or 0
end

function CPU.writeCSR(self: CPU, addr: number, val: number)
	self.csrs[bit32.band(addr, 0xFFF)] = toU32(val)
end

function CPU.triggerTrap(self: CPU, cause: number)
	self.csrs[CSR_MEPC] = self.pc
	self.csrs[CSR_MCAUSE] = toU32(cause)
	local mtvec = self.csrs[CSR_MTVEC] or 0
	self.pc = bit32.band(mtvec, 0xFFFFFFFC)
end

function CPU.step(self: CPU): boolean
	if self.halted then
		return false
	end

	local pc = self.pc
	local bus = self.bus
	local inst = bus:read32(pc)
	local nextPc = toU32(pc + 4)

	local opcode = bit32.extract(inst, 0, 7)
	local rd = bit32.extract(inst, 7, 5)
	local funct3 = bit32.extract(inst, 12, 3)
	local rs1 = bit32.extract(inst, 15, 5)
	local rs2 = bit32.extract(inst, 20, 5)
	local funct7 = bit32.extract(inst, 25, 7)

	local regs = self.regs

	if opcode == 0x37 then
		-- LUI
		local immU = bit32.band(inst, 0xFFFFF000)
		if rd ~= 0 then
			buffer.writeu32(regs, rd * 4, immU)
		end
	elseif opcode == 0x17 then
		-- AUIPC
		local immU = bit32.band(inst, 0xFFFFF000)
		if rd ~= 0 then
			buffer.writeu32(regs, rd * 4, toU32(pc + toSigned(immU)))
		end
	elseif opcode == 0x6F then
		-- JAL
		local j20 = bit32.extract(inst, 31, 1)
		local j19_12 = bit32.extract(inst, 12, 8)
		local j11 = bit32.extract(inst, 20, 1)
		local j10_1 = bit32.extract(inst, 21, 10)
		local raw = bit32.bor(
			bit32.lshift(j20, 20),
			bit32.lshift(j19_12, 12),
			bit32.lshift(j11, 11),
			bit32.lshift(j10_1, 1)
		)
		local immJ = toSigned(bit32.arshift(bit32.lshift(raw, 11), 11))
		if rd ~= 0 then
			buffer.writeu32(regs, rd * 4, nextPc)
		end
		nextPc = toU32(pc + immJ)
	elseif opcode == 0x67 then
		-- JALR
		if funct3 ~= 0 then
			self.halted = true
			self.haltReason = "illegal_instruction"
			return false
		end
		local immI = toSigned(bit32.arshift(inst, 20))
		local u1 = if rs1 == 0 then 0 else buffer.readu32(regs, rs1 * 4)
		local target = bit32.band(toU32(u1 + immI), 0xFFFFFFFE)
		if rd ~= 0 then
			buffer.writeu32(regs, rd * 4, nextPc)
		end
		nextPc = target
	elseif opcode == 0x63 then
		-- BRANCH
		local b12 = bit32.extract(inst, 31, 1)
		local b11 = bit32.extract(inst, 7, 1)
		local b10_5 = bit32.extract(inst, 25, 6)
		local b4_1 = bit32.extract(inst, 8, 4)
		local raw = bit32.bor(
			bit32.lshift(b12, 12),
			bit32.lshift(b11, 11),
			bit32.lshift(b10_5, 5),
			bit32.lshift(b4_1, 1)
		)
		local immB = toSigned(bit32.arshift(bit32.lshift(raw, 19), 19))
		local u1 = if rs1 == 0 then 0 else buffer.readu32(regs, rs1 * 4)
		local u2 = if rs2 == 0 then 0 else buffer.readu32(regs, rs2 * 4)
		local s1 = if rs1 == 0 then 0 else buffer.readi32(regs, rs1 * 4)
		local s2 = if rs2 == 0 then 0 else buffer.readi32(regs, rs2 * 4)

		local taken = false
		if funct3 == 0 then
			taken = (u1 == u2)
		elseif funct3 == 1 then
			taken = (u1 ~= u2)
		elseif funct3 == 4 then
			taken = (s1 < s2)
		elseif funct3 == 5 then
			taken = (s1 >= s2)
		elseif funct3 == 6 then
			taken = (u1 < u2)
		elseif funct3 == 7 then
			taken = (u1 >= u2)
		else
			self.halted = true
			self.haltReason = "illegal_instruction"
			return false
		end

		if taken then
			nextPc = toU32(pc + immB)
		end
	elseif opcode == 0x03 then
		-- LOAD via Bus
		local immI = toSigned(bit32.arshift(inst, 20))
		local u1 = if rs1 == 0 then 0 else buffer.readu32(regs, rs1 * 4)
		local addr = toU32(u1 + immI)
		local result = 0

		if funct3 == 0 then
			local b = bus:read8(addr)
			result = if b >= 0x80 then toU32(b - 256) else b
		elseif funct3 == 1 then
			local h = bus:read16(addr)
			result = if h >= 0x8000 then toU32(h - 65536) else h
		elseif funct3 == 2 then
			result = bus:read32(addr)
		elseif funct3 == 4 then
			result = bus:read8(addr)
		elseif funct3 == 5 then
			result = bus:read16(addr)
		else
			self.halted = true
			self.haltReason = "illegal_instruction"
			return false
		end

		if rd ~= 0 then
			buffer.writeu32(regs, rd * 4, result)
		end
	elseif opcode == 0x23 then
		-- STORE via Bus
		local raw = bit32.bor(bit32.lshift(bit32.extract(inst, 25, 7), 5), bit32.extract(inst, 7, 5))
		local immS = toSigned(bit32.arshift(bit32.lshift(raw, 20), 20))
		local u1 = if rs1 == 0 then 0 else buffer.readu32(regs, rs1 * 4)
		local u2 = if rs2 == 0 then 0 else buffer.readu32(regs, rs2 * 4)
		local addr = toU32(u1 + immS)

		if funct3 == 0 then
			bus:write8(addr, bit32.band(u2, 0xFF))
		elseif funct3 == 1 then
			bus:write16(addr, bit32.band(u2, 0xFFFF))
		elseif funct3 == 2 then
			bus:write32(addr, u2)
		else
			self.halted = true
			self.haltReason = "illegal_instruction"
			return false
		end
	elseif opcode == 0x13 then
		-- OP-IMM
		local immU = bit32.arshift(inst, 20)
		local immI = toSigned(immU)
		local u1 = if rs1 == 0 then 0 else buffer.readu32(regs, rs1 * 4)
		local s1 = if rs1 == 0 then 0 else buffer.readi32(regs, rs1 * 4)
		local result = 0

		if funct3 == 0 then
			result = toU32(u1 + immI)
		elseif funct3 == 2 then
			result = if s1 < immI then 1 else 0
		elseif funct3 == 3 then
			result = if u1 < immU then 1 else 0
		elseif funct3 == 4 then
			result = bit32.bxor(u1, immU)
		elseif funct3 == 6 then
			result = bit32.bor(u1, immU)
		elseif funct3 == 7 then
			result = bit32.band(u1, immU)
		elseif funct3 == 1 then
			if funct7 ~= 0x00 then
				self.halted = true
				self.haltReason = "illegal_instruction"
				return false
			end
			result = bit32.lshift(u1, bit32.extract(inst, 20, 5))
		elseif funct3 == 5 then
			local shamt = bit32.extract(inst, 20, 5)
			if funct7 == 0x00 then
				result = bit32.rshift(u1, shamt)
			elseif funct7 == 0x20 then
				result = bit32.arshift(u1, shamt)
			else
				self.halted = true
				self.haltReason = "illegal_instruction"
				return false
			end
		end

		if rd ~= 0 then
			buffer.writeu32(regs, rd * 4, result)
		end
	elseif opcode == 0x33 then
		-- OP (RV32I + RV32M)
		local u1 = if rs1 == 0 then 0 else buffer.readu32(regs, rs1 * 4)
		local u2 = if rs2 == 0 then 0 else buffer.readu32(regs, rs2 * 4)
		local s1 = if rs1 == 0 then 0 else buffer.readi32(regs, rs1 * 4)
		local s2 = if rs2 == 0 then 0 else buffer.readi32(regs, rs2 * 4)
		local result = 0

		if funct7 == 0x00 then
			if funct3 == 0 then
				result = toU32(u1 + u2)
			elseif funct3 == 1 then
				result = bit32.lshift(u1, bit32.band(u2, 0x1F))
			elseif funct3 == 2 then
				result = if s1 < s2 then 1 else 0
			elseif funct3 == 3 then
				result = if u1 < u2 then 1 else 0
			elseif funct3 == 4 then
				result = bit32.bxor(u1, u2)
			elseif funct3 == 5 then
				result = bit32.rshift(u1, bit32.band(u2, 0x1F))
			elseif funct3 == 6 then
				result = bit32.bor(u1, u2)
			elseif funct3 == 7 then
				result = bit32.band(u1, u2)
			end
		elseif funct7 == 0x20 then
			if funct3 == 0 then
				result = toU32(u1 - u2)
			elseif funct3 == 5 then
				result = bit32.arshift(u1, bit32.band(u2, 0x1F))
			else
				self.halted = true
				self.haltReason = "illegal_instruction"
				return false
			end
		elseif funct7 == 0x01 then
			if funct3 == 0 then
				result = mul32(u1, u2)
			elseif funct3 == 1 then
				result = mulh(u1, u2)
			elseif funct3 == 2 then
				result = mulhsu(u1, u2)
			elseif funct3 == 3 then
				result = mulhu(u1, u2)
			elseif funct3 == 4 then
				if s2 == 0 then
					result = 0xFFFFFFFF
				elseif s1 == I32_MIN and s2 == -1 then
					result = 0x80000000
				else
					result = toU32(truncDiv(s1, s2))
				end
			elseif funct3 == 5 then
				if u2 == 0 then
					result = 0xFFFFFFFF
				else
					result = math.floor(u1 / u2)
				end
			elseif funct3 == 6 then
				if s2 == 0 then
					result = u1
				elseif s1 == I32_MIN and s2 == -1 then
					result = 0
				else
					local q = truncDiv(s1, s2)
					result = toU32(s1 - q * s2)
				end
			elseif funct3 == 7 then
				if u2 == 0 then
					result = u1
				else
					result = u1 % u2
				end
			end
		else
			self.halted = true
			self.haltReason = "illegal_instruction"
			return false
		end

		if rd ~= 0 then
			buffer.writeu32(regs, rd * 4, result)
		end

	elseif opcode == 0x0F then
		-- FENCE
		if funct3 ~= 0 then
			self.halted = true
			self.haltReason = "illegal_instruction"
			return false
		end
	elseif opcode == 0x73 then
		-- SYSTEM & Zicsr
		local csrAddr = bit32.extract(inst, 20, 12)
		if funct3 == 0 then
			if rd == 0 and rs1 == 0 then
				if csrAddr == 0x000 then
					-- ECALL: Trap with cause 11 (Environment call from M-mode)
					self:triggerTrap(11)
					self.cycleCount += 1
					return true
				elseif csrAddr == 0x001 then
					-- EBREAK
					self.halted = true
					self.haltReason = "ebreak"
					self.pc = nextPc
					self.cycleCount += 1
					return false
				elseif csrAddr == 0x302 then
					-- MRET: Restore PC from mepc
					nextPc = self:readCSR(CSR_MEPC)
				else
					self.halted = true
					self.haltReason = "illegal_instruction"
					return false
				end
			else
				self.halted = true
				self.haltReason = "illegal_instruction"
				return false
			end
		elseif funct3 == 1 then
			-- CSRRW
			local src = if rs1 == 0 then 0 else buffer.readu32(regs, rs1 * 4)
			local old = if rd ~= 0 then self:readCSR(csrAddr) else 0
			self:writeCSR(csrAddr, src)
			if rd ~= 0 then
				buffer.writeu32(regs, rd * 4, old)
			end
		elseif funct3 == 2 then
			-- CSRRS
			local src = if rs1 == 0 then 0 else buffer.readu32(regs, rs1 * 4)
			local old = self:readCSR(csrAddr)
			if rs1 ~= 0 then
				self:writeCSR(csrAddr, bit32.bor(old, src))
			end
			if rd ~= 0 then
				buffer.writeu32(regs, rd * 4, old)
			end
		elseif funct3 == 3 then
			-- CSRRC
			local src = if rs1 == 0 then 0 else buffer.readu32(regs, rs1 * 4)
			local old = self:readCSR(csrAddr)
			if rs1 ~= 0 then
				self:writeCSR(csrAddr, bit32.band(old, bit32.bnot(src)))
			end
			if rd ~= 0 then
				buffer.writeu32(regs, rd * 4, old)
			end
		elseif funct3 == 5 then
			-- CSRRWI
			local old = if rd ~= 0 then self:readCSR(csrAddr) else 0
			self:writeCSR(csrAddr, rs1)
			if rd ~= 0 then
				buffer.writeu32(regs, rd * 4, old)
			end
		elseif funct3 == 6 then
			-- CSRRSI
			local old = self:readCSR(csrAddr)
			if rs1 ~= 0 then
				self:writeCSR(csrAddr, bit32.bor(old, rs1))
			end
			if rd ~= 0 then
				buffer.writeu32(regs, rd * 4, old)
			end
		elseif funct3 == 7 then
			-- CSRRCI
			local old = self:readCSR(csrAddr)
			if rs1 ~= 0 then
				self:writeCSR(csrAddr, bit32.band(old, bit32.bnot(rs1)))
			end
			if rd ~= 0 then
				buffer.writeu32(regs, rd * 4, old)
			end
		else
			self.halted = true
			self.haltReason = "illegal_instruction"
			return false
		end
	else
		self.halted = true
		self.haltReason = "illegal_instruction"
		return false
	end

	self.pc = nextPc
	self.cycleCount += 1
	return true
end

function CPU.run(self: CPU, maxCycles: number?): number
	local limit = maxCycles or 1000000
	local executed = 0
	while executed < limit and not self.halted do
		if self:step() then
			executed += 1
		else
			if self.haltReason == "ebreak" then
				executed += 1
			end
			break
		end
	end
	return executed
end

return CPU


