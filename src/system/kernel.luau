--!strict

-- Memory Map:
--   0x80000000+            : Kernel code & .rodata
--   0x80010000..0x804147FF : RAMFS Table (256 slots * 16456 bytes = 4,212,736 bytes)
--     Slot Layout (16456B):
--       [0]          (1B)    : used flag (0 = free, 1 = used)
--       [4..7]       (4B)    : file content length (uint32)
--       [8..71]      (64B)   : filename (null-terminated ASCII)
--       [72..16455]  (16384B): file data
--   0x807FFFF0             : Initial Kernel Stack Pointer (sp)
--   0x10000000             : UART TX (byte write)
--   0x20000000..0x20004FFF : Host-Guest Bridge Mailbox
--     0x20000000 (4B)    : STATUS (1 = host request, 2 = kernel done)
--     0x20000004 (4B)    : SYSCALL_ID (1=WRITE, 2=READ, 3=LIST, 4=DELETE)
--     0x20000008 (4B)    : ARG_LEN
--     0x2000000C (4B)    : RET_VAL (signed int32)
--     0x20000100 (64B)   : Filename buffer
--     0x20000200 (...)   : Data buffer

local Asm = require("../firmware/asm")

local Kernel = {}

Kernel.OS_NAME = "Kelu"
Kernel.VERSION = "0.1.1"
Kernel.BOOT_BANNER = string.format("[KERNEL] %s v%s Booted.\n", Kernel.OS_NAME, Kernel.VERSION)

local KERNEL_BASE = 0x80000000
local STACK_TOP = 0x807FFFF0
local UART_BASE = 0x10000000
local BRIDGE_BASE = 0x20000000
local DISK_CMD_ADDR = 0x30000000
local RAMFS_BASE = 0x80010000
local SLOT_SIZE = 16456
local MAX_SLOTS = 256
local MAX_DATA_SIZE = 16384

function Kernel.buildKernel(): buffer
	local a = Asm.new(KERNEL_BASE)

	-- =========================================================================
	-- Global Register Conventions (preserved across all kernel routines):
	--   sp : Kernel stack top (0x800FFFF0)
	--   s0 : UART_BASE   (0x10000000)
	--   s1 : BRIDGE_BASE (0x20000000)
	--   s2 : RAMFS_BASE  (0x80010000)
	--   s3 : SLOT_SIZE   (512)
	--   s4 : MAX_SLOTS   (16)
	-- =========================================================================

	a:label("kernel_entry")
	a:li("sp", STACK_TOP)
	a:li("s0", UART_BASE)
	a:li("s1", BRIDGE_BASE)
	a:li("s2", RAMFS_BASE)
	a:li("s3", SLOT_SIZE)
	a:li("s4", MAX_SLOTS)

	-- 1. Print boot banner via UART
	a:la("a0", "str_boot")
	a:call("uart_puts")

	-- Note: RAMFS slots (0x80010000..0x80011FFF) are pre-mounted by host (or zero-initialized by Bus RAM).
	-- Do not overwrite RAMFS used flags here so mounted .cache/ files are preserved.

	-- =========================================================================
	-- 2. Mailbox Polling Loop
	-- =========================================================================
	a:label("polling_loop")
	a:lw("t0", "s1", 0) -- t0 = STATUS (0x20000000)
	a:li("t1", 1)
	a:bne("t0", "t1", "polling_loop")

	-- Dispatch based on SYSCALL_ID (0x20000004)
	a:lw("t0", "s1", 4)
	a:li("t1", 1)
	a:beq("t0", "t1", "sys_write_file")
	a:li("t1", 2)
	a:beq("t0", "t1", "sys_read_file")
	a:li("t1", 3)
	a:beq("t0", "t1", "sys_list_files")
	a:li("t1", 4)
	a:beq("t0", "t1", "sys_delete_file")

	-- Unknown syscall ID -> RET_VAL = -1
	a:li("t0", -1)
	a:sw("t0", "s1", 12)
	a:j("syscall_done")

	a:label("syscall_done")
	a:li("t0", 2)
	a:sw("t0", "s1", 0) -- STATUS = 2 (Done)
	a:j("polling_loop")

	-- =========================================================================
	-- SYSCALL 1: WRITE_FILE
	--   Input  : 0x20000100 (filename), 0x20000008 (ARG_LEN), 0x20000200 (data)
	--   Output : RET_VAL (0x2000000C) = bytes written, or -1 if no free slot
	--   Locals : s5 = target slot addr, s6 = clamped byte length
	-- =========================================================================
	a:label("sys_write_file")
	a:call("find_slot_by_name")
	a:bnez("a0", "write_have_slot")
	a:beqz("a1", "write_no_space")
	a:mv("a0", "a1")

	a:label("write_have_slot")
	a:mv("s5", "a0") -- s5 = target slot base

	-- Load ARG_LEN and clamp to MAX_DATA_SIZE (440)
	a:lw("s6", "s1", 8)
	a:li("t0", MAX_DATA_SIZE)
	a:bgeu("t0", "s6", "write_len_ok")
	a:mv("s6", "t0")

	a:label("write_len_ok")
	-- Mark slot as used [0] = 1, store length [4] = s6
	a:li("t0", 1)
	a:sb("t0", "s5", 0)
	a:sw("s6", "s5", 4)

	-- Copy filename from 0x20000100 -> slot + 8 (up to 64 bytes)
	--   t0 = src, t1 = dst, t2 = counter, t3 = 64
	a:addi("t0", "s1", 0x100)
	a:addi("t1", "s5", 8)
	a:li("t2", 0)
	a:li("t3", 64)
	a:label("write_name_loop")
	a:lbu("t4", "t0", 0)
	a:sb("t4", "t1", 0)
	a:beqz("t4", "write_name_done")
	a:addi("t0", "t0", 1)
	a:addi("t1", "t1", 1)
	a:addi("t2", "t2", 1)
	a:blt("t2", "t3", "write_name_loop")

	a:label("write_name_done")
	-- Copy file data from 0x20000200 -> slot + 72 (s6 bytes)
	--   t0 = src, t1 = dst, t2 = counter
	a:addi("t0", "s1", 0x200)
	a:addi("t1", "s5", 72)
	a:li("t2", 0)
	a:label("write_data_loop")
	a:bgeu("t2", "s6", "write_data_done")
	a:lbu("t4", "t0", 0)
	a:sb("t4", "t1", 0)
	a:addi("t0", "t0", 1)
	a:addi("t1", "t1", 1)
	a:addi("t2", "t2", 1)
	a:j("write_data_loop")

	a:label("write_data_done")
	a:sw("s6", "s1", 12) -- RET_VAL = bytes written
	-- Trigger host storage sync (DISK_CMD = 1: SYNC_WRITE)
	a:li("t0", DISK_CMD_ADDR)
	a:li("t1", 1)
	a:sw("t1", "t0", 0)
	a:j("syscall_done")

	a:label("write_no_space")
	a:li("t0", -1)
	a:sw("t0", "s1", 12) -- RET_VAL = -1
	a:j("syscall_done")

	-- =========================================================================
	-- SYSCALL 2: READ_FILE
	--   Input  : 0x20000100 (filename)
	--   Output : 0x20000200 (data), RET_VAL (0x2000000C) = length or -1
	-- =========================================================================
	a:label("sys_read_file")
	a:call("find_slot_by_name")
	a:beqz("a0", "read_not_found")

	-- a0 = matching slot base
	a:lw("s6", "a0", 4) -- s6 = file length
	a:addi("t0", "a0", 72) -- src = slot + 72
	a:addi("t1", "s1", 0x200) -- dst = 0x20000200
	a:li("t2", 0) -- counter
	a:label("read_data_loop")
	a:bgeu("t2", "s6", "read_data_done")
	a:lbu("t4", "t0", 0)
	a:sb("t4", "t1", 0)
	a:addi("t0", "t0", 1)
	a:addi("t1", "t1", 1)
	a:addi("t2", "t2", 1)
	a:j("read_data_loop")

	a:label("read_data_done")
	a:sw("s6", "s1", 12) -- RET_VAL = file length
	a:j("syscall_done")

	a:label("read_not_found")
	a:li("t0", -1)
	a:sw("t0", "s1", 12) -- RET_VAL = -1
	a:j("syscall_done")

	-- =========================================================================
	-- SYSCALL 3: LIST_FILES
	--   Output : 0x20000200 (newline-separated filenames, null-terminated)
	--            RET_VAL (0x2000000C) = file count
	--   Locals : t0 = dst ptr, t1 = file count, t2 = slot ptr, t3 = slot index
	-- =========================================================================
	a:label("sys_list_files")
	a:addi("t0", "s1", 0x200)
	a:li("t1", 0)
	a:mv("t2", "s2")
	a:li("t3", 0)

	a:label("list_slot_loop")
	a:lbu("t4", "t2", 0) -- used flag
	a:beqz("t4", "list_next_slot")

	-- Copy filename from t2 + 8 until null byte
	a:addi("t5", "t2", 8)
	a:label("list_name_loop")
	a:lbu("t6", "t5", 0)
	a:beqz("t6", "list_name_done")
	a:sb("t6", "t0", 0)
	a:addi("t5", "t5", 1)
	a:addi("t0", "t0", 1)
	a:j("list_name_loop")

	a:label("list_name_done")
	a:li("t6", 10) -- '\n'
	a:sb("t6", "t0", 0)
	a:addi("t0", "t0", 1)
	a:addi("t1", "t1", 1) -- file count++

	a:label("list_next_slot")
	a:add("t2", "t2", "s3")
	a:addi("t3", "t3", 1)
	a:blt("t3", "s4", "list_slot_loop")

	a:sb("zero", "t0", 0) -- null-terminate output string
	a:sw("t1", "s1", 12) -- RET_VAL = file count
	a:j("syscall_done")

	-- =========================================================================
	-- SYSCALL 4: DELETE_FILE
	--   Input  : 0x20000100 (filename)
	--   Output : RET_VAL (0x2000000C) = 0 on success, -1 if not found
	-- =========================================================================
	a:label("sys_delete_file")
	a:call("find_slot_by_name")
	a:beqz("a0", "delete_not_found")

	a:sb("zero", "a0", 0) -- clear used flag
	a:sw("zero", "s1", 12) -- RET_VAL = 0
	-- Trigger host storage sync (DISK_CMD = 2: SYNC_DELETE)
	a:li("t0", DISK_CMD_ADDR)
	a:li("t1", 2)
	a:sw("t1", "t0", 0)
	a:j("syscall_done")

	a:label("delete_not_found")
	a:li("t0", -1)
	a:sw("t0", "s1", 12) -- RET_VAL = -1
	a:j("syscall_done")

	-- =========================================================================
	-- Subroutine: find_slot_by_name
	--   Compares 0x20000100 against used slots in RAMFS (0x80010000..).
	--   Returns:
	--     a0 : matching used slot address, or 0 if not found
	--     a1 : first free slot address seen, or 0 if RAMFS is full
	--   Clobbers: t0..t6, a2
	-- =========================================================================
	a:label("find_slot_by_name")
	a:li("a0", 0)
	a:li("a1", 0)
	a:mv("t0", "s2") -- t0 = current slot addr
	a:li("t1", 0) -- t1 = slot index (0..15)

	a:label("find_slot_loop")
	a:lbu("t2", "t0", 0) -- t2 = used flag
	a:bnez("t2", "find_check_name")

	-- Free slot: record first free slot in a1 if a1 == 0
	a:bnez("a1", "find_next_slot")
	a:mv("a1", "t0")
	a:j("find_next_slot")

	a:label("find_check_name")
	a:addi("t3", "t0", 8) -- t3 = slot filename ptr
	a:addi("t4", "s1", 0x100) -- t4 = target filename ptr
	a:li("t5", 0) -- t5 = char index (0..63)

	a:label("find_cmp_loop")
	a:lbu("t6", "t3", 0)
	a:lbu("a2", "t4", 0)
	a:bne("t6", "a2", "find_next_slot")
	a:beqz("t6", "find_match")
	a:addi("t3", "t3", 1)
	a:addi("t4", "t4", 1)
	a:addi("t5", "t5", 1)
	a:li("a2", 64)
	a:blt("t5", "a2", "find_cmp_loop")

	a:label("find_match")
	a:mv("a0", "t0")
	a:ret()

	a:label("find_next_slot")
	a:add("t0", "t0", "s3")
	a:addi("t1", "t1", 1)
	a:blt("t1", "s4", "find_slot_loop")
	a:ret()

	-- =========================================================================
	-- Subroutine: uart_puts
	--   Input  : a0 = null-terminated string address
	--   Uses   : s0 = UART_BASE (0x10000000)
	--   Clobbers: a0, t1
	-- =========================================================================
	a:label("uart_puts")
	a:lbu("t1", "a0", 0)
	a:beqz("t1", "uart_puts_done")
	a:sb("t1", "s0", 0)
	a:addi("a0", "a0", 1)
	a:j("uart_puts")
	a:label("uart_puts_done")
	a:ret()

	-- =========================================================================
	-- Read-Only Data (.rodata)
	-- =========================================================================
	a:label("str_boot")
	a:asciz(Kernel.BOOT_BANNER)
	a:align(4)

	return a:build()
end

return Kernel

