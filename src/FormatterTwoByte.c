/*
 * ============================================================================
 * 双字节操作码格式化层 / Two-Byte Opcode Formatter Layer (Layer 3.4)
 * ============================================================================
 *
 * 双字节操作码指令格式化 (0x0F xx)
 * Two-byte opcode instruction formatting (0x0F xx)
 *
 * 包括：
 * - 0F 38 xx (SSSE3/SSE4)
 * - 0F 3A xx (SSE4)
 * - 0F 10-5F (SSE)
 * - 0F 60-6F (MMX/SSE2)
 * - 0F 70-7F (MMX/SSE2)
 * - 0F 80-8F (条件跳转)
 * - 0F 90-9F (SETcc)
 * - 0F A0-AF (PUSH/POP/CPUID等)
 * - 0F B0-BF (CMPXCHG/MOVZX等)
 * - 0F C0-CF (BSWAP/XADD等)
 * - 0F D0-DF (SSE2)
 * - 0F E0-EF (SSE2)
 * - 0F F0-FF (SSE2)
 *
 * ============================================================================
 */

#include "FormatterTwoByte.h"
#include "FormatterUtils.h"
#include "FormatterOperand.h"

/* ============================================================================
 * 双字节操作码指令格式化 / Two-Byte Opcode Instruction Formatting
 * ============================================================================ */

/* 格式化双字节操作码指令 / Format two-byte opcode instruction */
 disasm_bool format_two_byte_inst(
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
        } else if (inst->hasRep) {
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
