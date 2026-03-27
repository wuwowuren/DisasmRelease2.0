/*
 * ============================================================================
 * 指令缓存模块实现 / Instruction Cache Module Implementation
 * ============================================================================
 */

#include "DisasmTypes.h"
#include "InstCache.h"

#if DISASM_IS_KERNEL_MODE
    #define inst_malloc(size) ExAllocatePool2(POOL_FLAG_NON_PAGED, (size), 'tniI')
    #define inst_free(ptr) ExFreePool((ptr))
#else
    #include <stdlib.h>
    #include <string.h>
    #define inst_malloc(size) malloc((size))
    #define inst_free(ptr) free((ptr))
#endif

static void free_node(cache_node_t* node) {
    if (!node) return;
    if (node->children) {
        for (int i = 0; i < 256; i++) {
            free_node(&node->children[i]);
        }
        inst_free(node->children);
    }
    if (node->text_len > INST_CACHE_INLINE_SIZE) {
        inst_free(node->text_ptr);
    }
}

static void set_text(cache_node_t* node, const char* text, disasm_u8 len) {
    if (node->text_len > INST_CACHE_INLINE_SIZE) {
        inst_free(node->text_ptr);
    }
    if (len <= INST_CACHE_INLINE_SIZE) {
        memcpy(node->inline_text, text, len);
        node->inline_text[len] = '\0';
    } else {
        node->text_ptr = (char*)inst_malloc(len + 1);
        if (node->text_ptr) {
            memcpy(node->text_ptr, text, len);
            node->text_ptr[len] = '\0';
        }
    }
    node->text_len = len;
}

static const char* get_text(cache_node_t* node) {
    if (node->text_len == 0) return NULL;
    if (node->text_len <= INST_CACHE_INLINE_SIZE) {
        return node->inline_text;
    }
    return node->text_ptr;
}

disasm_bool inst_cache_init(inst_cache_t* cache) {
    if (!cache) return DISASM_FALSE;
    cache->root = inst_malloc(sizeof(cache_node_t) * 256);
    if (!cache->root) 
        return DISASM_FALSE;
    for (int i = 0; i < 256; i++) {
        cache->root[i].children = NULL;
        cache->root[i].text_len = 0;
    }
    cache->hit_count = 0;
    cache->miss_count = 0;
    cache->node_count = 256;
    return DISASM_TRUE;
}

void inst_cache_destroy(inst_cache_t* cache) {
    if (!cache) return;
    for (int i = 0; i < 256; i++) {
        free_node(&cache->root[i]);
    }
    inst_free(cache->root);
    cache->root = NULL;
}

disasm_bool inst_cache_lookup(
    inst_cache_t* cache,
    const disasm_u8* bytes,
    disasm_u8 len,
    const char** out_text,
    disasm_u8* out_len
) {
    if (!out_text) return DISASM_FALSE;
    cache_node_t* node = cache->root;
    
    for (disasm_u8 i = 0; i < len; i++) {
        if (node[bytes[i]].text_len != 0) {
            *out_text = get_text(&node[bytes[i]]);
            if (out_len) *out_len = node[bytes[i]].text_len;
            cache->hit_count++;
            return DISASM_TRUE;
        }
        if (!node[bytes[i]].children) {
            break;
        }
        node = node[bytes[i]].children;
    }
    
    cache->miss_count++;
    return DISASM_FALSE;
}

disasm_bool inst_cache_insert(
    inst_cache_t* cache,
    const disasm_u8* bytes,
    disasm_u8 len,
    const char* text
) {
    if (len > INST_CACHE_MAX_DEPTH || !text) 
        return DISASM_FALSE;
    
    cache_node_t* node = cache->root;

    for (disasm_u8 i = 0; i < len; i++) {
        if (node[bytes[i]].text_len != 0) {
            return DISASM_TRUE;
        }
        if (i < len - 1) {
            if (!node[bytes[i]].children) {
                node[bytes[i]].children = inst_malloc(sizeof(cache_node_t) * 256);
                if (!node[bytes[i]].children) 
                    return DISASM_FALSE;
                memset(node[bytes[i]].children, 0, sizeof(cache_node_t) * 256);
                cache->node_count += 256;
            }
            node = node[bytes[i]].children;
        } else {
            disasm_u8 text_len = 0;
            while (text[text_len] && text_len < 255) text_len++;
            set_text(&node[bytes[i]], text, text_len);
        }
    }
    return DISASM_TRUE;
}

void inst_cache_get_stats(
    inst_cache_t* cache,
    disasm_u32* hits,
    disasm_u32* misses,
    disasm_u32* nodes
) {
    if (!cache) return;
    if (hits) *hits = (disasm_u32)cache->hit_count;
    if (misses) *misses = (disasm_u32)cache->miss_count;
    if (nodes) *nodes = (disasm_u32)cache->node_count;
}
