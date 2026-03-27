/*
 * ============================================================================
 * DisasmLib - 快速 API 实现 / Quick API Implementation
 * ============================================================================
 */

#include "DisasmLib.h"
#include "DisasmEngine.h"
#include <string.h>

/* ============================================================================
 * 快速 API / Quick API
 * ============================================================================ */

disasm_status_t disasm_quick_decode(
    const disasm_u8* code,
    disasm_u32 codeSize,
    disasm_arch_mode_t mode,
    disasm_inst_t* inst
) {
    if (!code || codeSize == 0 || !inst) {
        return DISASM_STATUS_ERROR;
    }

    disasm_engine_opts_t opts = disasm_engine_opts_default();
    opts.mode = mode;
    
    disasm_engine_t engine = disasm_engine_create(&opts);
    if (!engine) {
        return DISASM_STATUS_ERROR;
    }

    disasm_status_t status = disasm_disassemble(engine, code, codeSize, (disasm_u64)(uintptr_t)code, inst);
    
    disasm_engine_destroy(engine);
    return status;
}

disasm_status_t disasm_quick_decode_ex(
    const disasm_u8* code,
    disasm_u32 codeSize,
    disasm_u64 address,
    disasm_arch_mode_t mode,
    disasm_inst_t* inst
) {
    if (!code || codeSize == 0 || !inst) {
        return DISASM_STATUS_ERROR;
    }

    disasm_engine_opts_t opts = disasm_engine_opts_default();
    opts.mode = mode;
    
    disasm_engine_t engine = disasm_engine_create(&opts);
    if (!engine) {
        return DISASM_STATUS_ERROR;
    }

    disasm_status_t status = disasm_disassemble(engine, code, codeSize, address, inst);
    
    disasm_engine_destroy(engine);
    return status;
}

int disasm_quick_format(
    const disasm_inst_t* inst,
    char* buffer,
    size_t bufferSize
) {
    if (!inst || !buffer || bufferSize == 0) {
        return -1;
    }

    disasm_format_opts_t opts = disasm_format_opts_default();
    opts.showAddress = DISASM_FALSE;
    opts.showBytes = DISASM_FALSE;
    opts.showMnemonic = DISASM_TRUE;
    opts.showOperands = DISASM_TRUE;
    
    disasm_formatter_ctx_t ctx;
    disasm_formatter_init(&ctx, buffer, bufferSize, &opts);
    disasm_format(&ctx, inst);
    
    return (int)ctx.length;
}

int disasm_quick_decode_format(
    const disasm_u8* code,
    disasm_u32 codeSize,
    disasm_arch_mode_t mode,
    char* buffer,
    size_t bufferSize
) {
    if (!code || codeSize == 0 || !buffer || bufferSize == 0) {
        return -1;
    }

    disasm_inst_t inst;
    disasm_status_t status = disasm_quick_decode(code, codeSize, mode, &inst);
    
    if (status != DISASM_STATUS_SUCCESS) {
        return -1;
    }

    return disasm_quick_format(&inst, buffer, bufferSize);
}

/* ============================================================================
 * 批量解码 API / Batch Decode API
 * ============================================================================ */

disasm_u64 disasm_batch_decode(
    const disasm_u8* code,
    disasm_u32 codeSize,
    disasm_u64 baseAddress,
    disasm_arch_mode_t mode,
    disasm_batch_callback_t callback,
    void* userData
) {
    if (!code || codeSize == 0 || !callback) {
        return 0;
    }

    disasm_engine_opts_t opts = disasm_engine_opts_default();
    opts.mode = mode;
    
    disasm_engine_t engine = disasm_engine_create(&opts);
    if (!engine) {
        return 0;
    }

    disasm_u64 count = 0;
    disasm_u64 offset = 0;
    
    while (offset < codeSize) {
        disasm_inst_t inst;
        disasm_status_t status = disasm_disassemble(
            engine,
            code + offset,
            (disasm_u32)(codeSize - offset),
            baseAddress + offset,
            &inst
        );
        
        if (status != DISASM_STATUS_SUCCESS) {
            break;
        }
        
        callback(&inst, baseAddress + offset, userData);
        count++;
        offset += inst.length;
    }
    
    disasm_engine_destroy(engine);
    return count;
}

/* ============================================================================
 * 工具函数 / Utility Functions
 * ============================================================================ */

const char* disasm_get_version(void) {
    return DISASM_LIB_VERSION_STRING;
}

disasm_u8 disasm_get_instruction_length(
    const disasm_u8* code,
    disasm_u32 codeSize,
    disasm_arch_mode_t mode
) {
    if (!code || codeSize == 0) {
        return 0;
    }

    disasm_inst_t inst;
    disasm_status_t status = disasm_quick_decode(code, codeSize, mode, &inst);
    
    return (status == DISASM_STATUS_SUCCESS) ? inst.length : 0;
}

disasm_u8 disasm_get_instruction_length_fast(
    const disasm_u8* code,
    disasm_u32 codeSize,
    disasm_arch_mode_t mode
) {
    if (!code || codeSize == 0) {
        return 0;
    }

    disasm_decoder_ctx_t ctx;
    disasm_decode_status_t status = disasm_decoder_init(
        &ctx,
        code,
        codeSize,
        0,
        mode
    );

    if (status != DISASM_DECODE_OK) {
        return 0;
    }

    disasm_inst_t inst;
    memset(&inst, 0, sizeof(inst));
    
    status = disasm_decode_Fast(&ctx, &inst);
    
    return (status == DISASM_DECODE_OK) ? inst.length : 0;
}

disasm_bool disasm_is_instruction_boundary(
    const disasm_u8* code,
    disasm_u32 codeSize,
    disasm_u32 offset,
    disasm_arch_mode_t mode
) {
    if (!code || codeSize == 0 || offset >= codeSize) {
        return DISASM_FALSE;
    }

    disasm_u64 currentOffset = 0;
    
    while (currentOffset < codeSize) {
        if (currentOffset == offset) {
            return DISASM_TRUE;
        }
        
        if (currentOffset > offset) {
            return DISASM_FALSE;
        }
        
        disasm_u8 length = disasm_get_instruction_length(
            code + currentOffset,
            (disasm_u32)(codeSize - currentOffset),
            mode
        );
        
        if (length == 0) {
            return DISASM_FALSE;
        }
        
        currentOffset += length;
    }
    
    return DISASM_FALSE;
}
