/*
 * ============================================================================
 * 指令缓存模块 / Instruction Cache Module
 * ============================================================================
 */

#pragma once

#include "DisasmTypes.h"

#ifdef __cplusplus
extern "C" {
#endif

#define INST_CACHE_INLINE_SIZE 23
#define INST_CACHE_MAX_DEPTH   15

typedef struct cache_node {
    struct cache_node* children;
    disasm_u8 text_len;
    union {
        char inline_text[INST_CACHE_INLINE_SIZE];
        char* text_ptr;
    };
} cache_node_t;

typedef struct {
    cache_node_t* root;
    volatile long hit_count;
    volatile long miss_count;
    volatile long node_count;
} inst_cache_t;

disasm_bool inst_cache_init(inst_cache_t* cache);
void inst_cache_destroy(inst_cache_t* cache);

disasm_bool inst_cache_lookup(
    inst_cache_t* cache,
    const disasm_u8* bytes,
    disasm_u8 len,
    const char** out_text,
    disasm_u8* out_len
);

disasm_bool inst_cache_insert(
    inst_cache_t* cache,
    const disasm_u8* bytes,
    disasm_u8 len,
    const char* text
);

void inst_cache_get_stats(
    inst_cache_t* cache,
    disasm_u32* hits,
    disasm_u32* misses,
    disasm_u32* nodes
);

#ifdef __cplusplus
}
#endif
