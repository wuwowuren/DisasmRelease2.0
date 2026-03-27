/*
 * ============================================================================
 * 三字节操作码格式化层 / Three-Byte Opcode Formatter Layer (Layer 3.5)
 * ============================================================================
 *
 * 三字节操作码指令格式化 (0x0F 38 xx 和 0x0F 3A xx)
 * Three-byte opcode instruction formatting (0x0F 38 xx and 0x0F 3A xx)
 *
 * 包括：
 * - 0F 38 xx (SSSE3, SSE4.1, SSE4.2, AVX, BMI, AVX2)
 *   * 0F 38 00-0F (PSHUFB, PHADDW等)
 *   * 0F 38 10-1F (PMULLD等)
 *   * 0F 38 20-2F (PMOVSX等)
 *   * 0F 38 30-3F (PMOVZX等)
 *   * 0F 38 40-4F (PMULDQ等)
 *   * 0F 38 80-BF (INVPCID, TZCNT等)
 *   * 0F 38 F0-F9 (CRC32等)
 *
 * - 0F 3A xx (SSE4.1, SSE4.2, AVX, AVX2)
 *   * 0F 3A 00-0F (ROUNDPS, ROUNDPD等)
 *   * 0F 3A 10-1F (PBLENDVB, BLENDVPS等)
 *   * 0F 3A 20-2F (PINSRB, INSERTPS等)
 *   * 0F 3A 40-4F (DPPS, DPPD等)
 *   * 0F 3A 60-6F (PCMPESTRM, PCMPESTRI等)
 *
 * ============================================================================
 */

#include "FormatterThreeByte.h"
#include "FormatterUtils.h"
#include "FormatterOperand.h"  


 /* ============================================================================
  * 三字节操作码指令格式化 / Three-Byte Opcode Instruction Formatting
  * ============================================================================ */

  /* 格式化三字节操作码指令 (0F 38 xx) / Format three-byte opcode instruction (0F 38 xx) */
disasm_bool format_three_byte_38_inst(
    disasm_formatter_ctx_t* ctx,
    const disasm_inst_t* inst
) {
    disasm_u8 i;

    if (ctx->opts.showMnemonic) {
        if (inst->hasLock) {
            WRITE_LIT_FAST(ctx, "lock ");
        }
        if (inst->hasRepne) {
            WRITE_LIT_FAST(ctx, "repne ");
        }
        else if (inst->hasRep) {
            WRITE_LIT_FAST(ctx, "rep ");
        }
        WRITE_MNEM_LEN(ctx, inst->mnemonic, inst->mnemonicLen);
    }

    if (ctx->opts.showOperands && inst->operandCount > 0) {
        WRITE_CHAR(ctx, ' ');

        for (i = 0; i < inst->operandCount; i++) {
            if (i > 0) {
                WRITE_LIT_FAST(ctx, ", ");
            }
            disasm_format_operand(ctx, &inst->operands[i], inst->address);
        }
    }

    return DISASM_TRUE;
}

/* 格式化三字节操作码指令 (0F 3A xx) / Format three-byte opcode instruction (0F 3A xx) */
 disasm_bool format_three_byte_3a_inst(
    disasm_formatter_ctx_t* ctx,
    const disasm_inst_t* inst
) {
    disasm_u8 i;

    if (ctx->opts.showMnemonic) {
        if (inst->hasLock) {
            WRITE_LIT_FAST(ctx, "lock ");
        }
        if (inst->hasRepne) {
            WRITE_LIT_FAST(ctx, "repne ");
        }
        else if (inst->hasRep) {
            WRITE_LIT_FAST(ctx, "rep ");
        }
        WRITE_MNEM_LEN(ctx, inst->mnemonic, inst->mnemonicLen);
    }

    if (ctx->opts.showOperands && inst->operandCount > 0) {
        WRITE_CHAR(ctx, ' ');

        for (i = 0; i < inst->operandCount; i++) {
            if (i > 0) {
                WRITE_LIT_FAST(ctx, ", ");
            }
            disasm_format_operand(ctx, &inst->operands[i], inst->address);
        }
    }

    return DISASM_TRUE;
}