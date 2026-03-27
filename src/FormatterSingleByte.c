/*
 * ============================================================================
 * 单字节操作码格式化层 / Single-Byte Opcode Formatter Layer (Layer 3.3)
 * ============================================================================
 *
 * 单字节操作码指令格式化 (0x00 - 0xFF, 无 0x0F 前缀)
 * Single-byte opcode instruction formatting (0x00 - 0xFF, no 0x0F prefix)
 *
 * ============================================================================
 */

#include "FormatterSingleByte.h"
#include "FormatterUtils.h"
#include "FormatterOperand.h"

/* ============================================================================
 * 单字节操作码指令格式化 / Single-Byte Opcode Instruction Formatting
 * ============================================================================ */

/* 检查指令是否应该使用 repe 前缀而不是 rep */
/* Check if instruction should use repe prefix instead of rep */
static disasm_bool should_use_repe(const disasm_inst_t* inst) {
    return (inst->attributes & DISASM_ATTR_STRING_REPE) != 0;
}

/* 获取字符串指令的后缀 (b/w/d/q) */
/* Get suffix for string instructions (b/w/d/q) */
static const char* get_string_inst_suffix(const disasm_inst_t* inst) {
    if (!(inst->attributes & DISASM_ATTR_STRING)) {
        return "";
    }
    
    if (inst->mnemonicLen > 4) {
        char last_char = inst->mnemonic[inst->mnemonicLen - 1];
        if (last_char == 'b' || last_char == 'w' || last_char == 'd' || last_char == 'q') {
            return "";
        }
    }
    
    switch (inst->opSize) {
        case DISASM_SIZE_BYTE:  return "b";
        case DISASM_SIZE_WORD:  return "w";
        case DISASM_SIZE_DWORD: return "d";
        case DISASM_SIZE_QWORD: return "q";
        default: return "";
    }
}

/* 格式化单字节操作码指令 / Format single-byte opcode instruction */
disasm_bool  format_single_byte_inst(
    disasm_formatter_ctx_t* ctx,
    const disasm_inst_t* inst
) {
    if (inst->opcode == 0xCC) {
        if (ctx->opts.showMnemonic) {
            WRITE_MNEM(ctx, "int");
            WRITE_LIT_FAST(ctx, " 3");
        }
        return DISASM_TRUE;
    }

    if (ctx->opts.showMnemonic) {
        if (inst->hasLock) {
            WRITE_LIT_FAST(ctx, "lock ");
        }
        if (inst->hasRepne) {
            WRITE_LIT_FAST(ctx, "repne ");
        } else if (inst->hasRep) {
            if (inst->attributes & DISASM_ATTR_STRING_REPE) {
                WRITE_LIT_FAST(ctx, "repe ");
            } else {
                WRITE_LIT_FAST(ctx, "rep ");
            }
        }
        WRITE_MNEM_LEN(ctx, inst->mnemonic, inst->mnemonicLen);
        
        if (inst->attributes & DISASM_ATTR_STRING) {
            if (inst->mnemonicLen <= 4) {
                switch (inst->opSize) {
                    case DISASM_SIZE_BYTE:  WRITE_CHAR(ctx, 'b'); break;
                    case DISASM_SIZE_WORD:  WRITE_CHAR(ctx, 'w'); break;
                    case DISASM_SIZE_DWORD: WRITE_CHAR(ctx, 'd'); break;
                    case DISASM_SIZE_QWORD: WRITE_CHAR(ctx, 'q'); break;
                    default: break;
                }
            }
        }
    }

    if (ctx->opts.showOperands && inst->operandCount > 0) {
        WRITE_CHAR(ctx, ' ');

        for (disasm_u8 i = 0; i < inst->operandCount; i++) {
            if (i > 0) {
                WRITE_LIT_FAST(ctx, ", ");
            }
            disasm_format_operand(ctx, &inst->operands[i], inst->address);
        }
    }

    return DISASM_TRUE;
}
