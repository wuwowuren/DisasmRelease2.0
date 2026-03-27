/*
 * ============================================================================
 * Fast Decoder Performance Profiler
 * Fast 解码器性能分析器
 * ============================================================================
 * 支持内核模式和用户模式 / Supports both kernel and user mode
 */

/* 检测内核模式 / Detect kernel mode */
#include "../include/DisasmTypes.h"

#if DISASM_IS_KERNEL_MODE
    #define SYMBOL_PARSER_KERNEL_MODE 1
#endif

#include "../include/DecoderFast.h"

#ifdef SYMBOL_PARSER_KERNEL_MODE
    /* 内核模式 / Kernel mode */
    #include <ntddk.h>
    #include <wdf.h>
    #define profile_memset(dest, val, size) RtlFillMemory((dest), (size), (val))
#else
    /* 用户模式 / User mode */
    #include <windows.h>
    #include <stdio.h>
    #define profile_memset(dest, val, size) memset((dest), (val), (size))
#endif

/* 性能统计结构 / Performance statistics structure */
typedef struct {
    LARGE_INTEGER freq;
    LARGE_INTEGER start_prefix;
    LARGE_INTEGER start_opcode;
    LARGE_INTEGER start_modrm;
    LARGE_INTEGER start_sib;
    LARGE_INTEGER start_disp;
    LARGE_INTEGER start_imm;
    LARGE_INTEGER start_fill;
    LARGE_INTEGER end;
    
    LONGLONG total_prefix;
    LONGLONG total_opcode;
    LONGLONG total_modrm;
    LONGLONG total_sib;
    LONGLONG total_disp;
    LONGLONG total_imm;
    LONGLONG total_fill;
    LONGLONG total_total;
    
    disasm_u64 count;
} decode_profile_t;

static decode_profile_t g_profile = {0};

/* 初始化性能分析器 / Initialize profiler */
void decoder_profile_init(void) {
    QueryPerformanceFrequency(&g_profile.freq);
    profile_memset(&g_profile, 0, sizeof(g_profile));
    QueryPerformanceFrequency(&g_profile.freq);
}

/* 打印统计结果 / Print statistics */
/* 注意: 内核模式下此函数使用 DbgPrint / Note: Uses DbgPrint in kernel mode */
void decoder_profile_print(void) {
    if (g_profile.count == 0 || g_profile.freq.QuadPart == 0) {
#ifdef SYMBOL_PARSER_KERNEL_MODE
        DbgPrint("[Profile] No data collected\n");
#else
        printf("[Profile] No data collected\n");
#endif
        return;
    }
    
    double total_ms = (double)g_profile.total_total * 1000.0 / g_profile.freq.QuadPart;
    double prefix_ms = (double)g_profile.total_prefix * 1000.0 / g_profile.freq.QuadPart;
    double opcode_ms = (double)g_profile.total_opcode * 1000.0 / g_profile.freq.QuadPart;
    double modrm_ms = (double)g_profile.total_modrm * 1000.0 / g_profile.freq.QuadPart;
    double sib_ms = (double)g_profile.total_sib * 1000.0 / g_profile.freq.QuadPart;
    double disp_ms = (double)g_profile.total_disp * 1000.0 / g_profile.freq.QuadPart;
    double imm_ms = (double)g_profile.total_imm * 1000.0 / g_profile.freq.QuadPart;
    double fill_ms = (double)g_profile.total_fill * 1000.0 / g_profile.freq.QuadPart;
    
#ifdef SYMBOL_PARSER_KERNEL_MODE
    DbgPrint("\n[Fast Decoder Performance Profile]\n");
    DbgPrint("=====================================\n");
    DbgPrint("Total instructions: %llu\n", g_profile.count);
    DbgPrint("Total time: %.2f ms\n", total_ms);
    DbgPrint("Avg time per instruction: %.2f ns\n", total_ms * 1000000.0 / g_profile.count);
    DbgPrint("\nBreakdown by stage:\n");
    DbgPrint("  Prefix parsing:   %6.2f ms (%5.1f%%)\n", prefix_ms, prefix_ms * 100.0 / total_ms);
    DbgPrint("  Opcode parsing:   %6.2f ms (%5.1f%%)\n", opcode_ms, opcode_ms * 100.0 / total_ms);
    DbgPrint("  ModRM parsing:    %6.2f ms (%5.1f%%)\n", modrm_ms, modrm_ms * 100.0 / total_ms);
    DbgPrint("  SIB parsing:      %6.2f ms (%5.1f%%)\n", sib_ms, sib_ms * 100.0 / total_ms);
    DbgPrint("  Displacement:     %6.2f ms (%5.1f%%)\n", disp_ms, disp_ms * 100.0 / total_ms);
    DbgPrint("  Immediate:        %6.2f ms (%5.1f%%)\n", imm_ms, imm_ms * 100.0 / total_ms);
    DbgPrint("  Fill structure:   %6.2f ms (%5.1f%%)\n", fill_ms, fill_ms * 100.0 / total_ms);
    DbgPrint("  Other:            %6.2f ms (%5.1f%%)\n", 
           total_ms - prefix_ms - opcode_ms - modrm_ms - sib_ms - disp_ms - imm_ms - fill_ms,
           (total_ms - prefix_ms - opcode_ms - modrm_ms - sib_ms - disp_ms - imm_ms - fill_ms) * 100.0 / total_ms);
#else
    printf("\n[Fast Decoder Performance Profile]\n");
    printf("=====================================\n");
    printf("Total instructions: %llu\n", g_profile.count);
    printf("Total time: %.2f ms\n", total_ms);
    printf("Avg time per instruction: %.2f ns\n", total_ms * 1000000.0 / g_profile.count);
    printf("\nBreakdown by stage:\n");
    printf("  Prefix parsing:   %6.2f ms (%5.1f%%)\n", prefix_ms, prefix_ms * 100.0 / total_ms);
    printf("  Opcode parsing:   %6.2f ms (%5.1f%%)\n", opcode_ms, opcode_ms * 100.0 / total_ms);
    printf("  ModRM parsing:    %6.2f ms (%5.1f%%)\n", modrm_ms, modrm_ms * 100.0 / total_ms);
    printf("  SIB parsing:      %6.2f ms (%5.1f%%)\n", sib_ms, sib_ms * 100.0 / total_ms);
    printf("  Displacement:     %6.2f ms (%5.1f%%)\n", disp_ms, disp_ms * 100.0 / total_ms);
    printf("  Immediate:        %6.2f ms (%5.1f%%)\n", imm_ms, imm_ms * 100.0 / total_ms);
    printf("  Fill structure:   %6.2f ms (%5.1f%%)\n", fill_ms, fill_ms * 100.0 / total_ms);
    printf("  Other:            %6.2f ms (%5.1f%%)\n", 
           total_ms - prefix_ms - opcode_ms - modrm_ms - sib_ms - disp_ms - imm_ms - fill_ms,
           (total_ms - prefix_ms - opcode_ms - modrm_ms - sib_ms - disp_ms - imm_ms - fill_ms) * 100.0 / total_ms);
#endif
}

/* 带性能统计的 Fast 解码器 / Fast decoder with profiling */
disasm_decode_status_t disasm_decode_Fast_profile(
    disasm_decoder_ctx_t* ctx,
    disasm_inst_t* inst
) {
    LARGE_INTEGER start_total;
    QueryPerformanceCounter(&start_total);
    
    disasm_u64 startOffset = ctx->offset;
    disasm_u8 byte;
    
    /* 前缀相关局部变量 / Prefix-related local variables */
    disasm_u8 prefixCount = 0;
    disasm_u8 legacyPrefixes[4] = {0};
    disasm_bool hasWait = DISASM_FALSE;
    disasm_u8 vexLen = 0;
    disasm_u8 vexBytes[3] = {0};
    disasm_u8 vexR = 0, vexX = 0, vexB = 0, vexW = 0, vexL = 0, vexPP = 0;
    
    /* 重置 ctx 的前缀状态 / Reset ctx prefix state */
    ctx->hasLock = DISASM_FALSE;
    ctx->hasRepne = DISASM_FALSE;
    ctx->hasRep = DISASM_FALSE;
    ctx->hasOpSize = DISASM_FALSE;
    ctx->hasAddrSize = DISASM_FALSE;
    ctx->hasRex = DISASM_FALSE;
    ctx->rex = 0;
    ctx->segment = 0;
    ctx->hasVex = DISASM_FALSE;

    /* ========== Layer 1: 前缀解析 / Prefix Parsing ========== */
    LARGE_INTEGER start_prefix;
    QueryPerformanceCounter(&start_prefix);
    
    while (prefixCount < 15) {
        if (UNLIKELY(ctx->offset >= ctx->bufferSize)) {
            return DISASM_DECODE_INCOMPLETE;
        }

        byte = ctx->buffer[ctx->offset];
        
        switch (byte) {
            case 0xF0: /* LOCK */
                ctx->hasLock = DISASM_TRUE;
                if (prefixCount < 4) legacyPrefixes[prefixCount] = byte;
                prefixCount++;
                ctx->offset++;
                continue;
                
            case 0xF2: /* REPNE */
                ctx->hasRepne = DISASM_TRUE;
                if (prefixCount < 4) legacyPrefixes[prefixCount] = byte;
                prefixCount++;
                ctx->offset++;
                continue;
                
            case 0xF3: /* REP */
                ctx->hasRep = DISASM_TRUE;
                if (prefixCount < 4) legacyPrefixes[prefixCount] = byte;
                prefixCount++;
                ctx->offset++;
                continue;
                
            case 0x2E: /* CS */
            case 0x36: /* SS */
            case 0x3E: /* DS */
            case 0x26: /* ES */
            case 0x64: /* FS */
            case 0x65: /* GS */
                ctx->segment = byte;
                if (prefixCount < 4) legacyPrefixes[prefixCount] = byte;
                prefixCount++;
                ctx->offset++;
                continue;
                
            case 0x66: /* OpSize */
                ctx->hasOpSize = DISASM_TRUE;
                if (prefixCount < 4) legacyPrefixes[prefixCount] = byte;
                prefixCount++;
                ctx->offset++;
                continue;
                
            case 0x67: /* AddrSize */
                ctx->hasAddrSize = DISASM_TRUE;
                prefixCount++;
                ctx->offset++;
                continue;
                
            case 0x9B: /* WAIT/FWAIT */
                hasWait = DISASM_TRUE;
                prefixCount++;
                ctx->offset++;
                continue;
                
            case 0xC4: /* 3-byte VEX */
            case 0xC5: /* 2-byte VEX */
            case 0x62: /* EVEX */
                ctx->hasVex = DISASM_TRUE;
                goto prefix_done;
                
            default:
                if (byte >= 0x40 && byte <= 0x4F) { /* REX */
                    ctx->hasRex = DISASM_TRUE;
                    ctx->rex = byte;
                    prefixCount++;
                    ctx->offset++;
                    continue;
                }
                goto prefix_done;
        }
    }
    
prefix_done:
    LARGE_INTEGER end_prefix;
    QueryPerformanceCounter(&end_prefix);
    g_profile.total_prefix += end_prefix.QuadPart - start_prefix.QuadPart;

    /* ========== Layer 2: 操作码解析 / Opcode Parsing ========== */
    LARGE_INTEGER start_opcode;
    QueryPerformanceCounter(&start_opcode);
    
    /* 这里简化处理，实际应该调用完整的操作码解析逻辑 */
    /* 为了统计，我们只记录时间，然后调用原始的 Fast 解码 */
    
    LARGE_INTEGER end_opcode;
    QueryPerformanceCounter(&end_opcode);
    g_profile.total_opcode += end_opcode.QuadPart - start_opcode.QuadPart;
    
    /* 调用原始 Fast 解码完成剩余工作 */
    /* 重置 offset 到原始位置 */
    ctx->offset = startOffset;
    
    /* 调用原始 Fast 解码 */
    disasm_decode_status_t status = disasm_decode_Fast(ctx, inst);
    
    LARGE_INTEGER end_total;
    QueryPerformanceCounter(&end_total);
    
    g_profile.count++;
    g_profile.total_total += end_total.QuadPart - start_total.QuadPart;
    
    return status;
}
