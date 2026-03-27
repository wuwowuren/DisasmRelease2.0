/*
 * ============================================================================
 * 符号缓存模块实现 - 链表冲突解决版 / Symbol Cache Module Implementation - Linked List
 * ============================================================================
 * 支持内核模式和用户模式 / Supports both kernel and user mode
 */

#include "SymbolCache.h"

#ifdef SYMBOL_PARSER_KERNEL_MODE
    #include <ntstrsafe.h>  /* 安全字符串函数 / Safe string functions */
    /* 内核模式内存分配 / Kernel mode memory allocation */
    #define symbol_cache_malloc(size) ExAllocatePool2(POOL_FLAG_NON_PAGED, (size), 'mboS')
    #define symbol_cache_free(ptr) ExFreePool((ptr))
    /* 使用 ntstrsafe.h 提供的安全字符串函数 */
    #define symbol_cache_strncpy(dest, destsz, src) RtlStringCbCopyA((dest), (destsz), (src))
#else
    /* 用户模式标准库 / User mode standard library */
    #include <stdio.h>
    #include <string.h>
    #include <stdlib.h>
    #define symbol_cache_malloc(size) calloc(1, (size))
    #define symbol_cache_free(ptr) free((ptr))
    #define symbol_cache_strncpy(dest, destsz, src) strncpy_s((dest), (destsz), (src), _TRUNCATE)
#endif

/* 简单哈希：取地址低 bits / Simple hash: use lower bits of address */
static inline DWORD symbol_cache_bucket_index(ULONG64 address) {
    return (DWORD)(address & SYMBOL_CACHE_BUCKET_MASK);
}

/* ============================================================================
 * 缓存 API 实现 / Cache API Implementation
 * ============================================================================ */

void symbol_cache_init(symbol_cache_t* cache) {
    if (!cache) return;
    
#ifdef SYMBOL_PARSER_KERNEL_MODE
    RtlZeroMemory(cache, sizeof(symbol_cache_t));
    KeInitializeSpinLock(&cache->spin_lock);
#else
    memset(cache, 0, sizeof(symbol_cache_t));
    InitializeCriticalSection(&cache->cs);
#endif
}

void symbol_cache_cleanup(symbol_cache_t* cache) {
    if (!cache) return;
    
    symbol_cache_clear(cache);
#ifndef SYMBOL_PARSER_KERNEL_MODE
    DeleteCriticalSection(&cache->cs);
#endif
}

BOOL symbol_cache_lookup(symbol_cache_t* cache, 
                          ULONG64 address, 
                          char* name_buffer,
                          size_t name_size,
                          ULONG64* displacement) {
    if (!cache || !name_buffer || name_size == 0) {
        return FALSE;
    }
    
    /* 检查清理锁 / Check cleanup lock */
    if (cache->cleanup_lock != 0) {
        return FALSE;
    }
    
    DWORD idx = symbol_cache_bucket_index(address);
    
#ifdef SYMBOL_PARSER_KERNEL_MODE
    KIRQL old_irql;
    KeAcquireSpinLock(&cache->spin_lock, &old_irql);
#else
    EnterCriticalSection(&cache->cs);
#endif
    
    symbol_cache_entry_t* entry = cache->buckets[idx];
    while (entry) {
        if (entry->address == address) {
            /* 找到匹配 / Found match */
            symbol_cache_strncpy(name_buffer, name_size, entry->name);
            if (displacement) {
                *displacement = entry->displacement;
            }
            InterlockedIncrement(&cache->hit_count);
#ifdef SYMBOL_PARSER_KERNEL_MODE
            KeReleaseSpinLock(&cache->spin_lock, old_irql);
#else
            LeaveCriticalSection(&cache->cs);
#endif
            return TRUE;
        }
        entry = entry->next;
    }
    
#ifdef SYMBOL_PARSER_KERNEL_MODE
    KeReleaseSpinLock(&cache->spin_lock, old_irql);
#else
    LeaveCriticalSection(&cache->cs);
#endif

    InterlockedIncrement(&cache->miss_count);
    return FALSE;
}

const char* symbol_cache_lookup_ptr(symbol_cache_t* cache,
                                     ULONG64 address,
                                     disasm_u8* out_len) {
    if (!cache) {
        return NULL;
    }

    /* 检查清理锁 / Check cleanup lock */
    if (cache->cleanup_lock != 0) {
        return NULL;
    }

    DWORD idx = symbol_cache_bucket_index(address);

#ifdef SYMBOL_PARSER_KERNEL_MODE
    KIRQL old_irql;
    KeAcquireSpinLock(&cache->spin_lock, &old_irql);
#else
    EnterCriticalSection(&cache->cs);
#endif

    symbol_cache_entry_t* entry = cache->buckets[idx];
    while (entry) {
        if (entry->address == address) {
            /* 找到匹配 / Found match */
            if (out_len) {
                *out_len = (disasm_u8)strlen(entry->name);
            }
            InterlockedIncrement(&cache->hit_count);
#ifdef SYMBOL_PARSER_KERNEL_MODE
            KeReleaseSpinLock(&cache->spin_lock, old_irql);
#else
            LeaveCriticalSection(&cache->cs);
#endif
            return entry->name;
        }
        entry = entry->next;
    }

#ifdef SYMBOL_PARSER_KERNEL_MODE
    KeReleaseSpinLock(&cache->spin_lock, old_irql);
#else
    LeaveCriticalSection(&cache->cs);
#endif

    InterlockedIncrement(&cache->miss_count);
    return NULL;
}

void symbol_cache_insert(symbol_cache_t* cache, 
                          ULONG64 address, 
                          const char* name,
                          ULONG64 displacement) {
    if (!cache || !name) return;
    
    /* 检查清理锁 / Check cleanup lock */
    if (cache->cleanup_lock != 0) {
        return;
    }
    
    DWORD idx = symbol_cache_bucket_index(address);
    
#ifdef SYMBOL_PARSER_KERNEL_MODE
    KIRQL old_irql;
    KeAcquireSpinLock(&cache->spin_lock, &old_irql);
#else
    EnterCriticalSection(&cache->cs);
#endif
    
    /* 检查是否已存在 / Check if already exists */
    symbol_cache_entry_t* entry = cache->buckets[idx];
    while (entry) {
        if (entry->address == address) {
            /* 更新现有条目 / Update existing entry */
            symbol_cache_strncpy(entry->name, SYMBOL_CACHE_MAX_NAME_LEN, name);
            entry->displacement = displacement;
#ifdef SYMBOL_PARSER_KERNEL_MODE
            KeReleaseSpinLock(&cache->spin_lock, old_irql);
#else
            LeaveCriticalSection(&cache->cs);
#endif
            return;
        }
        entry = entry->next;
    }
    
    /* 创建新条目 / Create new entry */
    symbol_cache_entry_t* new_entry = (symbol_cache_entry_t*)symbol_cache_malloc(sizeof(symbol_cache_entry_t));
    if (!new_entry) {
#ifdef SYMBOL_PARSER_KERNEL_MODE
        KeReleaseSpinLock(&cache->spin_lock, old_irql);
#else
        LeaveCriticalSection(&cache->cs);
#endif
        return;
    }
    
    new_entry->address = address;
    symbol_cache_strncpy(new_entry->name, SYMBOL_CACHE_MAX_NAME_LEN, name);
    new_entry->displacement = displacement;
    new_entry->next = NULL;
    
    /* 插入到链表头部 / Insert at head of list */
    new_entry->next = cache->buckets[idx];
    cache->buckets[idx] = new_entry;
    
    InterlockedIncrement(&cache->entry_count);
    
#ifdef SYMBOL_PARSER_KERNEL_MODE
    KeReleaseSpinLock(&cache->spin_lock, old_irql);
#else
    LeaveCriticalSection(&cache->cs);
#endif
}

void symbol_cache_clear(symbol_cache_t* cache) {
    if (!cache) return;
    
    /* 获取清理锁 / Acquire cleanup lock */
    while (InterlockedCompareExchange(&cache->cleanup_lock, 1, 0) != 0) {
        /* 自旋等待 / Spin wait */
        _mm_pause();
    }
    
#ifdef SYMBOL_PARSER_KERNEL_MODE
    KIRQL old_irql;
    KeAcquireSpinLock(&cache->spin_lock, &old_irql);
#else
    EnterCriticalSection(&cache->cs);
#endif
    
    /* 释放所有条目 / Free all entries */
    for (DWORD i = 0; i < SYMBOL_CACHE_BUCKET_COUNT; i++) {
        symbol_cache_entry_t* entry = cache->buckets[i];
        while (entry) {
            symbol_cache_entry_t* next = entry->next;
            symbol_cache_free(entry);
            entry = next;
        }
        cache->buckets[i] = NULL;
    }
    
    cache->entry_count = 0;
    cache->hit_count = 0;
    cache->miss_count = 0;
    
#ifdef SYMBOL_PARSER_KERNEL_MODE
    KeReleaseSpinLock(&cache->spin_lock, old_irql);
#else
    LeaveCriticalSection(&cache->cs);
#endif
    
    /* 释放清理锁 / Release cleanup lock */
    InterlockedExchange(&cache->cleanup_lock, 0);
}

void symbol_cache_stats(symbol_cache_t* cache, 
                         LONG* hit_count, 
                         LONG* miss_count,
                         LONG* entry_count) {
    if (!cache) return;
    
    if (hit_count) *hit_count = cache->hit_count;
    if (miss_count) *miss_count = cache->miss_count;
    if (entry_count) *entry_count = cache->entry_count;
}

/* 兼容旧 API / Compatibility with old API */
void symbol_cache_destroy(symbol_cache_t* cache) {
    symbol_cache_cleanup(cache);
}

void symbol_cache_get_stats(symbol_cache_t* cache, LONG* hits, LONG* misses) {
    if (!cache) return;
    if (hits) *hits = cache->hit_count;
    if (misses) *misses = cache->miss_count;
}

#ifndef SYMBOL_PARSER_KERNEL_MODE
float symbol_cache_hit_rate(symbol_cache_t* cache) {
    if (!cache) return 0.0f;
    
    LONG total = InterlockedAdd(&cache->hit_count, 0) + InterlockedAdd(&cache->miss_count, 0);
    if (total == 0) return 0.0f;
    
    return (float)cache->hit_count / (float)total * 100.0f;
}
#endif

void symbol_cache_insert_from_exports(symbol_cache_t* cache, export_parser_t parser) {
    symbol_cache_load_exports(cache, parser);
}

/* ============================================================================
 * 导出表符号加载 / Export Table Symbol Loading
 * ============================================================================ */

/* 导出符号插入回调 / Export symbol insert callback */
static BOOL symbol_cache_insert_export_callback(export_info_t* export_info, void* user_data) {
    symbol_cache_t* cache = (symbol_cache_t*)user_data;
    if (export_info && export_info->name[0] != '\0' && export_info->address != 0) {
        symbol_cache_insert(cache, export_info->address, export_info->name, 0);
    }
    return TRUE; /* 继续枚举 / Continue enumeration */
}

void symbol_cache_load_exports(symbol_cache_t* cache, export_parser_t parser) {
    if (!cache || !parser) return;
    
    /* 检查清理锁 / Check cleanup lock */
    if (cache->cleanup_lock != 0) {
        return;
    }
    
    export_parser_enum_exports(parser, symbol_cache_insert_export_callback, cache);
}

/* ============================================================================
 * PDB 符号加载 / PDB Symbol Loading (仅用户模式 / User mode only)
 * ============================================================================ */

#ifndef SYMBOL_PARSER_KERNEL_MODE

/* PDB 符号插入回调上下文 / PDB symbol insert callback context */
typedef struct {
    symbol_cache_t* cache;
    DWORD count;
} pdb_insert_context_t;

/* PDB 符号插入回调 / PDB symbol insert callback */
static BOOL symbol_cache_insert_pdb_callback(symbol_info_t* symbol_info, void* user_data) {
    pdb_insert_context_t* ctx = (pdb_insert_context_t*)user_data;
    
    if (symbol_info && symbol_info->name) {
        symbol_cache_insert(ctx->cache, symbol_info->address, symbol_info->name, 0);
        ctx->count++;
    }
    
    return TRUE; /* 继续枚举 / Continue enumeration */
}

DWORD symbol_cache_insert_from_pdb(symbol_cache_t* cache, pdb_parser_t parser) {
    if (!cache || !parser) return 0;
    
    /* 检查清理锁 / Check cleanup lock */
    if (cache->cleanup_lock != 0) {
        return 0;
    }
    
    pdb_insert_context_t ctx = { cache, 0 };
    pdb_parser_enum_symbols(parser, symbol_cache_insert_pdb_callback, &ctx);
    
    return ctx.count;
}

#endif /* !SYMBOL_PARSER_KERNEL_MODE */
