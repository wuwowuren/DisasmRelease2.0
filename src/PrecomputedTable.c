/*
 * ============================================================================
 * Precomputed Instruction Table Implementation
 * 预计算指令表实现
 * ============================================================================
 */

#include "PrecomputedTable.h"
#include <string.h>

/* ============================================================================
 * 统计信息 / Statistics
 * ============================================================================ */

static disasm_u64 g_lookups = 0;
static disasm_u64 g_hits = 0;

/* ============================================================================
 * 预计算表数据（由生成器填充）/ Precomputed table data (filled by generator)
 * ============================================================================ */

/* 预计算表大小 / Precomputed table size */
#define PRECOMPUTED_TABLE_SIZE 16384  /* 2^14, 使用14位哈希 / 2^14, use 14-bit hash */
#define PRECOMPUTED_TABLE_MASK (PRECOMPUTED_TABLE_SIZE - 1)

/* 预计算表条目 / Precomputed table entries */
static precomputed_fast_entry_t g_precomputed_table[PRECOMPUTED_TABLE_SIZE];
static disasm_u8 g_table_initialized = 0;

/* ============================================================================
 * 哈希函数 / Hash Function
 * ============================================================================ */

/* FNV-1a 哈希变体 - 快速且分布均匀 / FNV-1a hash variant - fast and well distributed */
static FORCE_INLINE disasm_u32 compute_hash(const disasm_u8* data, disasm_u8 len) {
    disasm_u32 hash = 2166136261u;  /* FNV offset basis */
    
    for (disasm_u8 i = 0; i < len && i < 8; i++) {  /* 最多8字节 / Max 8 bytes */
        hash ^= data[i];
        hash *= 16777619u;  /* FNV prime */
    }
    
    return hash;
}

/* ============================================================================
 * 预计算表初始化数据 / Precomputed Table Initialization Data
 * ============================================================================ */

/* 静态预计算数据 - 常用指令 / Static precomputed data - common instructions */
static const struct {
    disasm_u8 bytes[8];
    disasm_u8 len;
    precomputed_fast_entry_t entry;
} static_precomputed[] = {
    /* NOP (90) */
    {{0x90}, 1, {0, 1, 0x90, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}},
    
    /* RET (C3) */
    {{0xC3}, 1, {0, 1, 0xC3, 0, 1, 0x2000, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}},
    
    /* PUSH RAX (50) */
    {{0x50}, 1, {0, 1, 0x50, 0, 1, 0, 0, 0, 1, 2, 8, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0}},
    
    /* POP RAX (58) */
    {{0x58}, 1, {0, 1, 0x58, 0, 1, 0, 0, 0, 1, 2, 8, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0}},
    
    /* CALL rel32 (E8) */
    {{0xE8}, 1, {0, 5, 0xE8, 0, 1, 0x2008, 0, 0, 1, 4, 1, 4, 4, 4, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0}},
    
    /* JMP rel32 (E9) */
    {{0xE9}, 1, {0, 5, 0xE9, 0, 1, 0x2008, 0, 0, 1, 4, 0, 0, 1, 4, 4, 4, 4, 0, 0, 0, 0, 0, 0, 0, 0}},
    
    /* JMP rel8 (EB) */
    {{0xEB}, 1, {0, 2, 0xEB, 0, 1, 0x2008, 0, 0, 1, 4, 0, 0, 1, 1, 1, 1, 4, 0, 0, 0, 0, 0, 0, 0, 0}},
    
    /* INT3 (CC) */
    {{0xCC}, 1, {0, 1, 0xCC, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}},
    
    /* 结束标记 / End marker */
    {{0}, 0, {0}}
};

/* ============================================================================
 * 预计算表系统实现 / Precomputed Table System Implementation
 * ============================================================================ */

int precomputed_table_system_init(void) {
    if (g_table_initialized) {
        return 0;  /* 已初始化 / Already initialized */
    }
    
    /* 清空表 / Clear table */
    memset(g_precomputed_table, 0, sizeof(g_precomputed_table));
    
    /* 加载静态预计算数据 / Load static precomputed data */
    for (int i = 0; static_precomputed[i].len > 0; i++) {
        disasm_u32 hash = compute_hash(static_precomputed[i].bytes, static_precomputed[i].len);
        disasm_u32 index = hash & PRECOMPUTED_TABLE_MASK;
        
        /* 线性探测查找空槽 / Linear probing for empty slot */
        for (int probe = 0; probe < 16; probe++) {
            disasm_u32 slot = (index + probe) & PRECOMPUTED_TABLE_MASK;
            if (g_precomputed_table[slot].length == 0) {
                g_precomputed_table[slot] = static_precomputed[i].entry;
                g_precomputed_table[slot].hash = hash;
                break;
            }
        }
    }
    
    g_table_initialized = 1;
    return 0;
}

void precomputed_table_system_shutdown(void) {
    g_table_initialized = 0;
    memset(g_precomputed_table, 0, sizeof(g_precomputed_table));
}

int precomputed_table_lookup(
    const disasm_u8* raw_bytes,
    disasm_u8 max_len,
    precomputed_fast_entry_t* out_entry
) {
    if (!g_table_initialized || raw_bytes == NULL || out_entry == NULL) {
        return 0;
    }
    
    g_lookups++;
    
    /* 计算哈希 / Compute hash */
    disasm_u32 hash = compute_hash(raw_bytes, max_len);
    disasm_u32 index = hash & PRECOMPUTED_TABLE_MASK;
    
    /* 线性探测查找 / Linear probing lookup */
    for (int probe = 0; probe < 16; probe++) {
        disasm_u32 slot = (index + probe) & PRECOMPUTED_TABLE_MASK;
        const precomputed_fast_entry_t* entry = &g_precomputed_table[slot];
        
        /* 空槽表示未找到 / Empty slot means not found */
        if (entry->length == 0) {
            return 0;
        }
        
        /* 哈希匹配则返回 / Return if hash matches */
        if (entry->hash == hash) {
            *out_entry = *entry;
            g_hits++;
            return 1;
        }
    }
    
    return 0;  /* 未找到 / Not found */
}

void precomputed_entry_to_inst(
    const precomputed_fast_entry_t* entry,
    const disasm_u8* raw_bytes,
    disasm_inst_t* inst
) {
    if (entry == NULL || raw_bytes == NULL || inst == NULL) {
        return;
    }
    
    /* 清零结构体 / Zero structure */
    memset(inst, 0, sizeof(disasm_inst_t));
    
    /* 填充基本字段 / Fill basic fields */
    inst->length = entry->length;
    inst->opcode = entry->opcode1;
    inst->opcode2 = entry->opcode2;
    inst->category = entry->category;
    inst->opSize = entry->opSize;
    inst->operandCount = entry->operandCount;
    
    /* 复制原始字节 / Copy raw bytes */
    for (int i = 0; i < entry->length && i < DISASM_MAX_INSTRUCTION_LEN; i++) {
        inst->bytes[i] = raw_bytes[i];
    }
    
    /* 设置标志位 / Set flags */
    inst->hasModRM = (entry->flags & 0x0001) ? DISASM_TRUE : DISASM_FALSE;
    inst->hasSIB = (entry->flags & 0x0002) ? DISASM_TRUE : DISASM_FALSE;
    
    if (inst->hasModRM) {
        inst->modRM = entry->modrm;
        inst->mod = (entry->modrm >> 6) & 0x03;
        inst->reg = (entry->modrm >> 3) & 0x07;
        inst->rm = entry->modrm & 0x07;
    }
    
    if (inst->hasSIB) {
        inst->sib = entry->sib;
        inst->scale = (entry->sib >> 6) & 0x03;
        inst->index = (entry->sib >> 3) & 0x07;
        inst->base = entry->sib & 0x07;
    }
    
    /* 填充操作数 / Fill operands */
    if (entry->operandCount > 0) {
        inst->operands[0].type = (disasm_op_type_t)entry->op1_type;
        inst->operands[0].reg = (disasm_reg_t)entry->op1_reg;
        inst->operands[0].size = (disasm_mem_size_t)entry->opSize;
    }
    if (entry->operandCount > 1) {
        inst->operands[1].type = (disasm_op_type_t)entry->op2_type;
        inst->operands[1].reg = (disasm_reg_t)entry->op2_reg;
        inst->operands[1].size = (disasm_mem_size_t)entry->opSize;
    }
    if (entry->operandCount > 2) {
        inst->operands[2].type = (disasm_op_type_t)entry->op3_type;
        inst->operands[2].reg = (disasm_reg_t)entry->op3_reg;
        inst->operands[2].size = (disasm_mem_size_t)entry->opSize;
    }
    
    /* 提取位移 / Extract displacement */
    if (entry->disp_size > 0 && entry->disp_offset > 0) {
        inst->dispSize = entry->disp_size;
        switch (entry->disp_size) {
            case 1:
                inst->displacement = (disasm_s64)(disasm_s8)raw_bytes[entry->disp_offset];
                break;
            case 2:
                inst->displacement = (disasm_s64)(disasm_s16)(raw_bytes[entry->disp_offset] |
                    (raw_bytes[entry->disp_offset + 1] << 8));
                break;
            case 4:
                inst->displacement = (disasm_s64)(disasm_s32)(raw_bytes[entry->disp_offset] |
                    (raw_bytes[entry->disp_offset + 1] << 8) |
                    (raw_bytes[entry->disp_offset + 2] << 16) |
                    (raw_bytes[entry->disp_offset + 3] << 24));
                break;
        }
    }
    
    /* 提取立即数 / Extract immediate */
    if (entry->imm_size > 0 && entry->imm_offset > 0) {
        inst->immSize = entry->imm_size;
        switch (entry->imm_size) {
            case 1:
                inst->immediate = raw_bytes[entry->imm_offset];
                break;
            case 2:
                inst->immediate = raw_bytes[entry->imm_offset] |
                    (raw_bytes[entry->imm_offset + 1] << 8);
                break;
            case 4:
                inst->immediate = raw_bytes[entry->imm_offset] |
                    (raw_bytes[entry->imm_offset + 1] << 8) |
                    (raw_bytes[entry->imm_offset + 2] << 16) |
                    (raw_bytes[entry->imm_offset + 3] << 24);
                break;
            case 8:
                inst->immediate = (disasm_u64)raw_bytes[entry->imm_offset] |
                    ((disasm_u64)raw_bytes[entry->imm_offset + 1] << 8) |
                    ((disasm_u64)raw_bytes[entry->imm_offset + 2] << 16) |
                    ((disasm_u64)raw_bytes[entry->imm_offset + 3] << 24) |
                    ((disasm_u64)raw_bytes[entry->imm_offset + 4] << 32) |
                    ((disasm_u64)raw_bytes[entry->imm_offset + 5] << 40) |
                    ((disasm_u64)raw_bytes[entry->imm_offset + 6] << 48) |
                    ((disasm_u64)raw_bytes[entry->imm_offset + 7] << 56);
                break;
        }
    }
    
    /* 设置助记符（简化版）/ Set mnemonic (simplified) */
    switch (entry->opcode1) {
        case 0x90: inst->mnemonic = "nop"; break;
        case 0xC3: inst->mnemonic = "ret"; break;
        case 0x50: case 0x51: case 0x52: case 0x53:
        case 0x54: case 0x55: case 0x56: case 0x57:
            inst->mnemonic = "push"; break;
        case 0x58: case 0x59: case 0x5A: case 0x5B:
        case 0x5C: case 0x5D: case 0x5E: case 0x5F:
            inst->mnemonic = "pop"; break;
        case 0xE8: inst->mnemonic = "call"; break;
        case 0xE9: case 0xEB: inst->mnemonic = "jmp"; break;
        case 0xCC: inst->mnemonic = "int3"; break;
        default: inst->mnemonic = "???"; break;
    }
}

void precomputed_get_stats(
    disasm_u64* out_lookups,
    disasm_u64* out_hits,
    double* out_hit_rate
) {
    if (out_lookups) *out_lookups = g_lookups;
    if (out_hits) *out_hits = g_hits;
    if (out_hit_rate) {
        *out_hit_rate = (g_lookups > 0) ? ((double)g_hits / (double)g_lookups * 100.0) : 0.0;
    }
}

void precomputed_reset_stats(void) {
    g_lookups = 0;
    g_hits = 0;
}
