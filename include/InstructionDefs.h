#pragma once

/*
 * ============================================================================
 * Instruction Definition Layer (Layer 1)
 * ============================================================================
 *
 * Defines instruction descriptors, opcode tables, and register lookup tables
 *
 * Supports Windows Kernel/User mode, Cross-platform
 *
 * ============================================================================
 */

#include "DisasmTypes.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Operand Encoding Types
 * ============================================================================ */

typedef enum {
    DISASM_ENC_NONE = 0,
    DISASM_ENC_I,
    DISASM_ENC_O,
    DISASM_ENC_M,
    DISASM_ENC_MR,
    DISASM_ENC_RM,
    DISASM_ENC_MI,
    DISASM_ENC_RMI,
    DISASM_ENC_MOFFS,  /* mov with moffs (A0-A3) */
} disasm_op_enc_t;

/* ============================================================================
 * Instruction Descriptor
 * ============================================================================ */

typedef struct {
    const char* mnemonic;
    disasm_u8 mnemonicLen;
    disasm_inst_category_t category;
    disasm_u8 opcode;
    disasm_u8 opcode2;
    disasm_op_enc_t encoding;
    disasm_mem_size_t opSize;
    disasm_mem_size_t immSize;
    disasm_inst_attr_t attributes;  /* 指令属性 / Instruction attributes */
} disasm_inst_desc_t;

/* ============================================================================
 * Register Lookup Functions
 * ============================================================================ */

disasm_reg_t disasm_reg8(disasm_u8 index, disasm_u8 rex, disasm_bool high);
disasm_reg_t disasm_reg16(disasm_u8 index);
disasm_reg_t disasm_reg32(disasm_u8 index);
disasm_reg_t disasm_reg64(disasm_u8 index);
const char* disasm_reg_name(disasm_reg_t reg);
const char* disasm_reg_name_upper(disasm_reg_t reg);
disasm_u8 disasm_reg_name_length(disasm_reg_t reg);
disasm_u8 disasm_reg_name_upper_length(disasm_reg_t reg);

/* ============================================================================
 * Instruction Lookup Functions
 * ============================================================================ */

const disasm_inst_desc_t* disasm_lookup_opcode(disasm_u8 opcode);
const disasm_inst_desc_t* disasm_lookup_opcode2(disasm_u8 opcode2);
const disasm_inst_desc_t* disasm_lookup_modrm(disasm_u8 opcode, disasm_u8 modrm);
const disasm_inst_desc_t* disasm_lookup_opcode2_modrm(disasm_u8 opcode2, disasm_u8 modrm, disasm_inst_desc_t* out_desc);
const disasm_inst_desc_t* disasm_lookup_opcode3_modrm(disasm_u8 opcode2, disasm_u8 opcode3, disasm_u8 modrm, disasm_inst_desc_t* out_desc);

/* ============================================================================
 * Instruction Attribute Functions
 * ============================================================================ */

disasm_inst_attr_t disasm_inst_get_attributes(const disasm_inst_desc_t* desc);
disasm_bool disasm_inst_is_cacheable(const disasm_inst_desc_t* desc);

#ifdef __cplusplus
}
#endif

/* INSTRUCTION_DEFS_H */
