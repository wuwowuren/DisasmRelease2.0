/*
 * ============================================================================
 * API Interface Layer Implementation (Layer 4)
 * ============================================================================
 *
 * Provides simple and easy-to-use disassembly API interface
 *
 * Supports Windows Kernel/User mode, Cross-platform
 *
 * ============================================================================
 */

#include "DisasmTypes.h"

#if DISASM_IS_KERNEL_MODE
    /* 内核模式 / Kernel mode */
    #include <ntddk.h>
    #include <wdf.h>
#else
    /* 用户模式 / User mode */
    #include <string.h>
    #include <stddef.h>
#endif

#include "DisasmEngine.h"
#include "InstCache.h"

/* ============================================================================
 * Engine Internal Structure
 * ============================================================================ */

typedef struct disasm_engine {
    disasm_engine_opts_t opts;
    disasm_decoder_ctx_t decoder;
    disasm_formatter_ctx_t formatter;
    char format_buffer[512];
    disasm_bool is_stream;
    
    /* 指令缓存 / Instruction cache */
    inst_cache_t* cache;            /* 缓存实例 / Cache instance */
    disasm_bool useCache;           /* 是否使用缓存 / Use cache flag */
} disasm_engine_internal_t;

/* ============================================================================
 * Version Information
 * ============================================================================ */

#define DISASM_VERSION_MAJOR 2
#define DISASM_VERSION_MINOR 0
#define DISASM_VERSION_PATCH 0

/* ============================================================================
 * Engine API Implementation
 * ============================================================================ */

const char* disasm_version(void) {
    return "2.0.0";
}

disasm_engine_opts_t disasm_engine_opts_default(void) {
    disasm_engine_opts_t opts;
    opts.mode = DISASM_MODE_X86_32;
    opts.syntax = DISASM_SYNTAX_INTEL;
    opts.showAddress = DISASM_TRUE;
    opts.showBytes = DISASM_TRUE;
    opts.uppercase = DISASM_FALSE;
    opts.hexPrefix = DISASM_FALSE;
    return opts;
}

disasm_engine_t disasm_engine_create(const disasm_engine_opts_t* opts) {
    disasm_engine_internal_t* engine;

    engine = (disasm_engine_internal_t*)disasm_malloc(sizeof(disasm_engine_internal_t));
    if (engine == NULL) {
        return NULL;
    }

    if (opts != NULL) {
        engine->opts = *opts;
    } else {
        engine->opts = disasm_engine_opts_default();
    }

    memset(&engine->decoder, 0, sizeof(disasm_decoder_ctx_t));
    memset(&engine->formatter, 0, sizeof(disasm_formatter_ctx_t));
    engine->format_buffer[0] = '\0';
    engine->is_stream = DISASM_FALSE;
    engine->cache = NULL;
    engine->useCache = DISASM_FALSE;

    return (disasm_engine_t)engine;
}

void disasm_engine_destroy(disasm_engine_t engine) {
    if (engine != NULL) {
        disasm_engine_internal_t* internal = (disasm_engine_internal_t*)engine;
        
        /* 释放缓存 / Free cache */
        if (internal->cache != NULL) {
            inst_cache_destroy(internal->cache);
            disasm_free(internal->cache);
        }
        
        disasm_free(engine);
    }
}

disasm_bool disasm_engine_set_opts(disasm_engine_t engine, const disasm_engine_opts_t* opts) {
    disasm_engine_internal_t* internal = (disasm_engine_internal_t*)engine;

    if (internal == NULL || opts == NULL) {
        return DISASM_FALSE;
    }

    internal->opts = *opts;
    return DISASM_TRUE;
}

disasm_bool disasm_engine_get_opts(disasm_engine_t engine, disasm_engine_opts_t* opts) {
    disasm_engine_internal_t* internal = (disasm_engine_internal_t*)engine;

    if (internal == NULL || opts == NULL) {
        return DISASM_FALSE;
    }

    *opts = internal->opts;
    return DISASM_TRUE;
}

/* ============================================================================
 * Disassembly API Implementation
 * ============================================================================ */

disasm_status_t disasm_disassemble(
    disasm_engine_t engine,
    const disasm_u8* code,
    disasm_u64 codeSize,
    disasm_u64 address,
    disasm_inst_t* inst
) {
    disasm_engine_internal_t* internal = (disasm_engine_internal_t*)engine;
    disasm_decode_status_t decode_status;

    if (internal == NULL || code == NULL || inst == NULL || codeSize == 0) {
        return DISASM_ERROR_INVALID_PARAM;
    }

    // 快速路径：如果 buffer 和 mode 没有变化，只更新必要的字段
    if (internal->decoder.buffer == code && 
        internal->decoder.mode == internal->opts.mode) {
        // 只重置偏移和大小，避免完整的初始化
        internal->decoder.offset = 0;
        internal->decoder.bufferSize = codeSize;
        internal->decoder.baseAddress = address;
    } else {
        // 完整初始化
        decode_status = disasm_decoder_init(
            &internal->decoder,
            code,
            codeSize,
            address,
            internal->opts.mode
        );

        if (decode_status != DISASM_DECODE_OK) {
            return DISASM_ERROR_DECODE;
        }
    }

    decode_status = disasm_decode_Fast(&internal->decoder, inst);

    switch (decode_status) {
        case DISASM_DECODE_OK:
            return DISASM_SUCCESS;
        case DISASM_DECODE_INCOMPLETE:
            return DISASM_ERROR_INCOMPLETE;
        case DISASM_DECODE_INVALID_OPCODE:
            return DISASM_ERROR_INVALID_OPCODE;
        default:
            return DISASM_ERROR_DECODE;
    }
}

disasm_status_t disasm_disassemble_debug(
    disasm_engine_t engine,
    const disasm_u8* code,
    disasm_u64 codeSize,
    disasm_u64 address,
    disasm_inst_t* inst,
    disasm_u8 expectedLength
) {
    disasm_engine_internal_t* internal = (disasm_engine_internal_t*)engine;
    disasm_decode_status_t decode_status;

    UNREFERENCED_PARAMETER(expectedLength);

    if (internal == NULL || code == NULL || inst == NULL || codeSize == 0) {
        return DISASM_ERROR_INVALID_PARAM;
    }

    // 快速路径：如果 buffer 和 mode 没有变化，只更新必要的字段
    if (internal->decoder.buffer == code && 
        internal->decoder.mode == internal->opts.mode) {
        // 只重置偏移和大小，避免完整的初始化
        internal->decoder.offset = 0;
        internal->decoder.bufferSize = codeSize;
        internal->decoder.baseAddress = address;
    } else {
        // 完整初始化
        decode_status = disasm_decoder_init(
            &internal->decoder,
            code,
            codeSize,
            address,
            internal->opts.mode
        );

        if (decode_status != DISASM_DECODE_OK) {
            return DISASM_ERROR_DECODE;
        }
    }

    decode_status = disasm_decode_Fast(&internal->decoder, inst);

    switch (decode_status) {
        case DISASM_DECODE_OK:
            return DISASM_SUCCESS;
        case DISASM_DECODE_INCOMPLETE:
            return DISASM_ERROR_INCOMPLETE;
        case DISASM_DECODE_INVALID_OPCODE:
            return DISASM_ERROR_INVALID_OPCODE;
        default:
            return DISASM_ERROR_DECODE;
    }
}

disasm_bool disasm_format_instruction(
    disasm_engine_t engine,
    const disasm_inst_t* inst,
    disasm_u8* buffer,
    disasm_u64 bufferSize
) {
    disasm_engine_internal_t* internal = (disasm_engine_internal_t*)engine;
    disasm_format_opts_t format_opts;

    if (internal == NULL || inst == NULL || buffer == NULL || bufferSize == 0) {
        return DISASM_FALSE;
    }

    format_opts = disasm_format_opts_default();
    format_opts.showAddress = internal->opts.showAddress;
    format_opts.showBytes = internal->opts.showBytes;
    format_opts.uppercase = internal->opts.uppercase;
    format_opts.hexPrefix = internal->opts.hexPrefix;

    if (!disasm_formatter_init(&internal->formatter, buffer, bufferSize, &format_opts)) {
        return DISASM_FALSE;
    }

    return disasm_format(&internal->formatter, inst);
}

disasm_status_t disasm_one(
    disasm_engine_t engine,
    const disasm_u8* code,
    disasm_u64 codeSize,
    disasm_u64 address,
    disasm_u8* buffer,
    disasm_u64 bufferSize,
    disasm_inst_t* inst
) {
    int status;

    if (engine == NULL || code == NULL || buffer == NULL || bufferSize == 0) {
        return DISASM_ERROR_INVALID_PARAM;
    }

    status = disasm_disassemble(engine, code, codeSize, address, inst);
    if (status != DISASM_SUCCESS) {
        return status;
    }

    if (!disasm_format_instruction(engine, inst, buffer, bufferSize)) {
        return DISASM_ERROR_FORMAT;
    }

    return DISASM_SUCCESS;
}

/* ============================================================================
 * Streaming Disassembly API Implementation
 * ============================================================================ */

disasm_engine_t disasm_stream_create(
    const disasm_u8* code,
    disasm_u64 codeSize,
    disasm_u64 baseAddress,
    const disasm_engine_opts_t* opts
) {
    disasm_engine_internal_t* engine;
    disasm_decode_status_t decode_status;

    if (code == NULL || codeSize == 0) {
        return NULL;
    }

    engine = (disasm_engine_internal_t*)disasm_engine_create(opts);
    if (engine == NULL) {
        return NULL;
    }

    decode_status = disasm_decoder_init(
        &engine->decoder,
        code,
        codeSize,
        baseAddress,
        engine->opts.mode
    );

    if (decode_status != DISASM_DECODE_OK) {
        disasm_engine_destroy((disasm_engine_t)engine);
        return NULL;
    }

    engine->is_stream = DISASM_TRUE;

    return (disasm_engine_t)engine;
}

disasm_status_t disasm_stream_next(
    disasm_engine_t engine,
    disasm_inst_t* inst
) {
    disasm_engine_internal_t* internal = (disasm_engine_internal_t*)engine;
    disasm_decode_status_t decode_status;

    if (internal == NULL || inst == NULL || !internal->is_stream) {
        return DISASM_ERROR_INVALID_PARAM;
    }

    if (disasm_decoder_remaining(&internal->decoder) == 0) {
        return DISASM_ERROR_END_OF_STREAM;
    }

    decode_status = disasm_decode_Fast(&internal->decoder, inst);

    switch (decode_status) {
        case DISASM_DECODE_OK:
            return DISASM_SUCCESS;
        case DISASM_DECODE_INCOMPLETE:
            return DISASM_ERROR_INCOMPLETE;
        case DISASM_DECODE_INVALID_OPCODE:
            return DISASM_ERROR_INVALID_OPCODE;
        default:
            return DISASM_ERROR_DECODE;
    }
}

disasm_u64 disasm_stream_offset(disasm_engine_t engine) {
    disasm_engine_internal_t* internal = (disasm_engine_internal_t*)engine;

    if (internal == NULL || !internal->is_stream) {
        return 0;
    }

    return disasm_decoder_offset(&internal->decoder);
}

disasm_bool disasm_stream_seek(disasm_engine_t engine, disasm_u64 offset) {
    disasm_engine_internal_t* internal = (disasm_engine_internal_t*)engine;

    if (internal == NULL || !internal->is_stream) {
        return DISASM_FALSE;
    }

    if (offset > internal->decoder.bufferSize) {
        return DISASM_FALSE;
    }

    internal->decoder.offset = offset;
    return DISASM_TRUE;
}

/* ============================================================================
 * Helper Functions Implementation
 * ============================================================================ */

const char* disasm_status_string(disasm_status_t status) {
    switch (status) {
        case DISASM_SUCCESS:
            return "Success";
        case DISASM_ERROR_INVALID_PARAM:
            return "Invalid parameter";
        case DISASM_ERROR_DECODE:
            return "Decode error";
        case DISASM_ERROR_FORMAT:
            return "Format error";
        case DISASM_ERROR_INCOMPLETE:
            return "Incomplete instruction";
        case DISASM_ERROR_INVALID_OPCODE:
            return "Invalid opcode";
        case DISASM_ERROR_END_OF_STREAM:
            return "End of stream";
        default:
            return "Unknown error";
    }
}

const char* disasm_decode_status_string(disasm_decode_status_t status) {
    switch (status) {
        case DISASM_DECODE_OK:
            return "Decode OK";
        case DISASM_DECODE_ERROR:
            return "Decode error";
        case DISASM_DECODE_INCOMPLETE:
            return "Incomplete data";
        case DISASM_DECODE_INVALID_OPCODE:
            return "Invalid opcode";
        case DISASM_DECODE_INVALID_PREFIX:
            return "Invalid prefix";
        case DISASM_DECODE_INVALID_MODRM:
            return "Invalid ModR/M";
        case DISASM_DECODE_INVALID_SIB:
            return "Invalid SIB";
        default:
            return "Unknown decode status";
    }
}

const char* disasm_category_name(disasm_inst_category_t category) {
    switch (category) {
        case DISASM_CAT_NONE:
            return "None";
        case DISASM_CAT_DATA_TRANSFER:
            return "Data Transfer";
        case DISASM_CAT_ARITHMETIC:
            return "Arithmetic";
        case DISASM_CAT_LOGICAL:
            return "Logical";
        case DISASM_CAT_CONTROL_TRANSFER:
            return "Control Transfer";
        case DISASM_CAT_STRING:
            return "String";
        case DISASM_CAT_IO:
            return "I/O";
        case DISASM_CAT_FLAG_CONTROL:
            return "Flag Control";
        case DISASM_CAT_SEGMENT_REGISTER:
            return "Segment Register";
        case DISASM_CAT_MISC:
            return "Miscellaneous";
        case DISASM_CAT_PSEUDO:
            return "Pseudo";
        default:
            return "Unknown";
    }
}

disasm_bool disasm_is_jump(const disasm_inst_t* inst) {
    const char* mnem;
    if (inst == NULL || inst->mnemonic == NULL) {
        return DISASM_FALSE;
    }

    mnem = inst->mnemonic;
    if (inst->category == DISASM_CAT_CONTROL_TRANSFER) {
        if (mnem[0] == 'j' || mnem[0] == 'J') {
            return DISASM_TRUE;
        }
        if (mnem[0] == 'l' || mnem[0] == 'L') {
            return DISASM_TRUE;
        }
    }

    return DISASM_FALSE;
}

disasm_bool disasm_is_call(const disasm_inst_t* inst) {
    const char* mnem;
    if (inst == NULL || inst->mnemonic == NULL) {
        return DISASM_FALSE;
    }

    mnem = inst->mnemonic;
    if ((mnem[0] == 'c' || mnem[0] == 'C') &&
        (mnem[1] == 'a' || mnem[1] == 'A') &&
        (mnem[2] == 'l' || mnem[2] == 'L') &&
        (mnem[3] == 'l' || mnem[3] == 'L')) {
        return DISASM_TRUE;
    }

    return DISASM_FALSE;
}

disasm_bool disasm_is_return(const disasm_inst_t* inst) {
    const char* mnem;
    if (inst == NULL || inst->mnemonic == NULL) {
        return DISASM_FALSE;
    }

    mnem = inst->mnemonic;
    if ((mnem[0] == 'r' || mnem[0] == 'R') &&
        (mnem[1] == 'e' || mnem[1] == 'E') &&
        (mnem[2] == 't' || mnem[2] == 'T')) {
        return DISASM_TRUE;
    }
    if ((mnem[0] == 'i' || mnem[0] == 'I') &&
        (mnem[1] == 'r' || mnem[1] == 'R') &&
        (mnem[2] == 'e' || mnem[2] == 'E') &&
        (mnem[3] == 't' || mnem[3] == 'T')) {
        return DISASM_TRUE;
    }

    return DISASM_FALSE;
}

/* ============================================================================
 * Cache API Implementation
 * ============================================================================ */

disasm_bool disasm_engine_enable_cache(disasm_engine_t engine) {
    disasm_engine_internal_t* internal = (disasm_engine_internal_t*)engine;
    
    if (internal == NULL) {
        return DISASM_FALSE;
    }
    
    /* 如果已有缓存，直接返回成�?/ If cache already exists, return success */
    if (internal->cache != NULL) {
        internal->useCache = DISASM_TRUE;
        return DISASM_TRUE;
    }
    
    /* 分配缓存 / Allocate cache */
    internal->cache = (inst_cache_t*)disasm_malloc(sizeof(inst_cache_t));
    if (internal->cache == NULL) {
        return DISASM_FALSE;
    }
    
    /* 初始化缓�?/ Initialize cache */
    if (!inst_cache_init(internal->cache)) {
        disasm_free(internal->cache);
        internal->cache = NULL;
        return DISASM_FALSE;
    }
    
    internal->useCache = DISASM_TRUE;
    return DISASM_TRUE;
}

void disasm_engine_disable_cache(disasm_engine_t engine) {
    disasm_engine_internal_t* internal = (disasm_engine_internal_t*)engine;
    
    if (internal == NULL) {
        return;
    }
    
    internal->useCache = DISASM_FALSE;
}

void disasm_engine_get_cache_stats(
    disasm_engine_t engine,
    disasm_u32* hits,
    disasm_u32* misses,
    disasm_u32* nodes
) {
    disasm_engine_internal_t* internal = (disasm_engine_internal_t*)engine;
    
    if (internal == NULL || internal->cache == NULL) {
        if (hits) *hits = 0;
        if (misses) *misses = 0;
        if (nodes) *nodes = 0;
        return;
    }
    
    inst_cache_get_stats(internal->cache, hits, misses, nodes);
}

/* 带缓存的完整反汇编函�?/ Complete disassembly with cache */
disasm_status_t disasm_disassemble_cached(
    disasm_engine_t engine,
    const disasm_u8* code,
    disasm_u64 codeSize,
    disasm_u64 address,
    disasm_u8* buffer,
    disasm_u64 bufferSize,
    disasm_inst_t* inst
) {
    disasm_engine_internal_t* internal = (disasm_engine_internal_t*)engine;
    disasm_decode_status_t decode_status;
    disasm_format_opts_t format_opts;
    disasm_u8 cached_text_len = 0;
    
    if (internal == NULL || code == NULL || buffer == NULL || bufferSize == 0 || inst == NULL) {
        return DISASM_ERROR_INVALID_PARAM;
    }
    
    /* ========== 缓存查找 / Cache Lookup ========== */
    if (internal->useCache && internal->cache != NULL) {
        const char* cached_text = NULL;
        if (inst_cache_lookup(internal->cache, code, (disasm_u8)codeSize, &cached_text, &cached_text_len)) {
            if (cached_text != NULL && cached_text_len > 0) {
                disasm_u64 i;
                disasm_u64 copy_len = cached_text_len < bufferSize - 1 ? cached_text_len : bufferSize - 1;
                for (i = 0; i < copy_len; i++) {
                    buffer[i] = cached_text[i];
                }
                buffer[i] = '\0';
                return DISASM_SUCCESS;
            }
        }
    }
    
    /* ========== 解码 / Decode ========== */
    decode_status = disasm_decoder_init(
        &internal->decoder,
        code,
        codeSize,
        address,
        internal->opts.mode
    );
    
    if (decode_status != DISASM_DECODE_OK) {
        return DISASM_ERROR_DECODE;
    }
    
    decode_status = disasm_decode_Fast(&internal->decoder, inst);
    
    if (decode_status != DISASM_DECODE_OK) {
        switch (decode_status) {
            case DISASM_DECODE_INCOMPLETE:
                return DISASM_ERROR_INCOMPLETE;
            case DISASM_DECODE_INVALID_OPCODE:
                return DISASM_ERROR_INVALID_OPCODE;
            default:
                return DISASM_ERROR_DECODE;
        }
    }
    
    /* ========== 格式/ Format ========== */
    format_opts = disasm_format_opts_default();
    format_opts.showAddress = internal->opts.showAddress;
    format_opts.showBytes = internal->opts.showBytes;
    format_opts.uppercase = internal->opts.uppercase;
    format_opts.hexPrefix = internal->opts.hexPrefix;
    
    if (!disasm_formatter_init(&internal->formatter, buffer, bufferSize, &format_opts)) {
        return DISASM_ERROR_FORMAT;
    }
    
    if (!disasm_format(&internal->formatter, inst)) {
        return DISASM_ERROR_FORMAT;
    }
    
    /* ========== 缓存插入 / Cache Insert ========== */
    if (internal->useCache && internal->cache != NULL) {
        disasm_bool should_cache = DISASM_TRUE;
        disasm_u8 i;
        
        /* 检查是否是转移指令 / Check if control transfer instruction */
        if (disasm_is_jump(inst) || disasm_is_call(inst) || disasm_is_return(inst)) {
            should_cache = DISASM_FALSE;
        }
        
        /* 检查是否有RIP相对寻址操作�?/ Check for RIP-relative addressing */
        if (should_cache) {
            for (i = 0; i < inst->operandCount; i++) {
                if (inst->operands[i].type == DISASM_OP_REL) {
                    should_cache = DISASM_FALSE;
                    break;
                }
            }
        }
        
        /* 只有非转移、非RIP相对指令才缓�?/ Only cache non-branch, non-RIP-relative instructions */
        if (should_cache) {
            disasm_u64 j;
            char text[256];
            for (j = 0; j < bufferSize && buffer[j] != '\0' && j < sizeof(text) - 1; j++) {
                text[j] = buffer[j];
            }
            text[j] = '\0';
            
            inst_cache_insert(internal->cache, code, inst->length, text);
        }
    }
    
    return DISASM_SUCCESS;
}

disasm_bool disasm_get_jump_target(const disasm_inst_t* inst, disasm_u64* target) {
    disasm_u8 i;
    if (inst == NULL || target == NULL) {
        return DISASM_FALSE;
    }

    if (!disasm_is_jump(inst) && !disasm_is_call(inst)) {
        return DISASM_FALSE;
    }

    for (i = 0; i < inst->operandCount; i++) {
        if (inst->operands[i].type == DISASM_OP_REL) {
            *target = inst->operands[i].rel.target;
            return DISASM_TRUE;
        }
        if (inst->operands[i].type == DISASM_OP_IMM) {
            *target = inst->operands[i].imm;
            return DISASM_TRUE;
        }
    }

    return DISASM_FALSE;
}
