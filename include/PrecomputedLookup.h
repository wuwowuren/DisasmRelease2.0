/*
 * ============================================================================
 * Precomputed Table Lookup - Trie-based Lookup
 * 预计算表查找 - 基于前缀树的查找
 * ============================================================================
 *
 * 使用二叉树结构根据指令特性进行分层查找
 * Uses trie structure for hierarchical lookup based on instruction characteristics
 *
 * 查找层级 / Lookup hierarchy:
 *   Level 1: Opcode (1 byte) - 256-way branch
 *   Level 2: ModRM (if exists) - 256-way branch
 *   Level 3: Detailed matching
 *
 * ============================================================================
 */

#ifndef PRECOMPUTED_LOOKUP_H
#define PRECOMPUTED_LOOKUP_H

#include "DisasmTypes.h"
#include "Decoder.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * 预计算表查找 / Precomputed Table Lookup
 * ============================================================================ */

/* 初始化预计算查找表 / Initialize precomputed lookup table */
int precomputed_lookup_init(void);

/* 关闭预计算查找表 / Shutdown precomputed lookup table */
void precomputed_lookup_shutdown(void);

/* 从预计算表查找指令 / Lookup instruction from precomputed table
 *
 * 参数 / Parameters:
 *   raw_bytes - 原始字节码 / Raw instruction bytes
 *   len       - 字节长度 / Byte length
 *   inst      - 输出指令结构 / Output instruction structure
 *
 * 返回 / Returns:
 *   1 - 找到 / Found
 *   0 - 未找到 / Not found
 */
int precomputed_lookup_find(
    const disasm_u8* raw_bytes,
    disasm_u8 len,
    disasm_inst_t* inst
);

/* 使用已解码的值从预计算表查找指令 / Lookup using decoded values
 *
 * 参数 / Parameters:
 *   opcode     - 操作码 / Opcode
 *   hasModRM   - 是否有ModRM / Has ModRM
 *   modRM      - ModRM值 / ModRM value
 *   hasSIB     - 是否有SIB / Has SIB
 *   sib        - SIB值 / SIB value
 *   hasRex     - 是否有REX / Has REX
 *   rex        - REX值 / REX value
 *   prefixCount- 前缀数量 / Prefix count
 *   legacy     - 传统前缀数组 / Legacy prefix array
 *   length     - 指令长度 / Instruction length
 *   inst       - 输出指令结构 / Output instruction structure
 *   raw_bytes  - 原始字节 / Raw bytes
 *
 * 返回 / Returns:
 *   1 - 找到 / Found
 *   0 - 未找到 / Not found
 */
int precomputed_lookup_find_decoded(
    disasm_u8 opcode,
    disasm_bool hasModRM,
    disasm_u8 modRM,
    disasm_bool hasSIB,
    disasm_u8 sib,
    disasm_bool hasRex,
    disasm_u8 rex,
    disasm_u8 prefixCount,
    const disasm_u8* legacy,
    disasm_u8 length,
    disasm_inst_t* inst,
    const disasm_u8* raw_bytes,
    disasm_bool hasVex,
    const disasm_u8* vexBytes
);

/* 获取查找统计 / Get lookup statistics */
void precomputed_lookup_get_stats(
    disasm_u64* out_lookups,
    disasm_u64* out_hits,
    double* out_hit_rate
);

/* 重置统计 / Reset statistics */
void precomputed_lookup_reset_stats(void);

/* 检查预计算表是否已初始化 / Check if precomputed table is initialized */
int precomputed_lookup_is_initialized(void);

/* 打印未命中的调试信息 / Print debug info for misses */
void precomputed_lookup_print_debug_misses(void);

/* 使用已解析的值生成key / Generate key using parsed values
 * 参数 / Parameters:
 *   prefix_type - 前缀类型 / Prefix type
 *   prefix_rex  - REX前缀值 / REX prefix value
 *   opcode      - 操作码 / Opcode
 *   modrm_reg   - ModRM reg字段 / ModRM reg field
 *   vex_mmmmm   - VEX m-mmmm字段 / VEX m-mmmm field
 *   vex_w       - VEX W字段 / VEX W field
 *   vex_pp      - VEX pp字段 / VEX pp field
 * 返回 / Returns:
 *   64位key值 / 64-bit key value
 */
disasm_u64 precomputed_generate_key_from_parsed(
    disasm_u8 prefix_type,
    disasm_u8 prefix_rex,
    disasm_u8 opcode,
    disasm_u8 modrm_reg,
    disasm_u8 vex_mmmmm,
    disasm_u8 vex_w,
    disasm_u8 vex_pp
);

#ifdef __cplusplus
}
#endif

#endif /* PRECOMPUTED_LOOKUP_H */
