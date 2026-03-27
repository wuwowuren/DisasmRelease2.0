/*
 * ============================================================================
 * Precomputed Instruction Table Lookup
 * 预计算指令表查找
 * ============================================================================
 *
 * 提供基于原始字节码的快速指令解码
 * Provides fast instruction decoding based on raw byte patterns
 *
 * ============================================================================
 */

#ifndef PRECOMPUTED_TABLE_H
#define PRECOMPUTED_TABLE_H

#include "DisasmTypes.h"
#include "Decoder.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * 预计算表条目 / Precomputed Table Entry
 * ============================================================================ */

/* 简化版预计算条目（用于快速查找）/ Simplified precomputed entry for fast lookup */
typedef struct {
    /* 原始字节码哈希 / Raw bytes hash */
    disasm_u32 hash;
    
    /* 指令长度 / Instruction length */
    disasm_u8 length;
    
    /* 操作码信息 / Opcode info */
    disasm_u8 opcode1;
    disasm_u8 opcode2;
    disasm_u8 opcode_len;
    
    /* 标志位 / Flags */
    disasm_u16 flags;
    
    /* ModRM/SIB / ModRM/SIB */
    disasm_u8 modrm;
    disasm_u8 sib;
    
    /* 操作数数量 / Operand count */
    disasm_u8 operandCount;
    
    /* 类别 / Category */
    disasm_u8 category;
    
    /* 操作数大小 / Operand size */
    disasm_u8 opSize;
    
    /* 位移信息 / Displacement info */
    disasm_u8 disp_offset;
    disasm_u8 disp_size;
    
    /* 立即数信息 / Immediate info */
    disasm_u8 imm_offset;
    disasm_u8 imm_size;
    
    /* 操作数类型 / Operand types */
    disasm_u8 op1_type;
    disasm_u8 op1_reg;
    disasm_u8 op2_type;
    disasm_u8 op2_reg;
    disasm_u8 op3_type;
    disasm_u8 op3_reg;
    disasm_u8 op4_type;
    disasm_u8 op4_reg;
} precomputed_fast_entry_t;

/* ============================================================================
 * 预计算表管理 / Precomputed Table Management
 * ============================================================================ */

/* 初始化预计算表系统 / Initialize precomputed table system */
int precomputed_table_system_init(void);

/* 关闭预计算表系统 / Shutdown precomputed table system */
void precomputed_table_system_shutdown(void);

/* 查找预计算条目 / Lookup precomputed entry
 * 
 * 参数 / Parameters:
 *   raw_bytes - 原始字节码指针 / Pointer to raw bytes
 *   max_len   - 最大长度 / Maximum length
 *   out_entry - 输出条目 / Output entry
 * 
 * 返回 / Returns:
 *   1 - 找到 / Found
 *   0 - 未找到 / Not found
 */
int precomputed_table_lookup(
    const disasm_u8* raw_bytes,
    disasm_u8 max_len,
    precomputed_fast_entry_t* out_entry
);

/* 从预计算条目填充指令结构 / Fill instruction structure from precomputed entry */
void precomputed_entry_to_inst(
    const precomputed_fast_entry_t* entry,
    const disasm_u8* raw_bytes,
    disasm_inst_t* inst
);

/* 获取预计算表命中率统计 / Get cache hit statistics */
void precomputed_get_stats(
    disasm_u64* out_lookups,
    disasm_u64* out_hits,
    double* out_hit_rate
);

/* 重置统计 / Reset statistics */
void precomputed_reset_stats(void);

#ifdef __cplusplus
}
#endif

#endif /* PRECOMPUTED_TABLE_H */
