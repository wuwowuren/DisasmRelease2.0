/*
 * ============================================================================
 * Precomputed Table Generator Header - Bucket + Trie Structure
 * ============================================================================
 */

#ifndef PRECOMPUTED_TABLE_GENERATOR_H
#define PRECOMPUTED_TABLE_GENERATOR_H

#include "../include/DisasmTypes.h"
#include "../include/Decoder.h"

/* Fallback type definitions if not defined */
#ifndef disasm_u64
    #ifdef _WIN32
        typedef unsigned __int64 disasm_u64;
        typedef __int64          disasm_s64;
    #else
        typedef unsigned long long disasm_u64;
        typedef long long          disasm_s64;
    #endif
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Initialize generator */
int precomputed_table_init(const char* filename);

/* Add entry to cache (auto dedup)
 * Return: 1=added, 0=exists, -1=error
 */
int precomputed_add_entry(
    const disasm_u8* raw_bytes,
    disasm_u8 raw_len,
    const disasm_inst_t* inst
);

/* Get cache entry count */
int precomputed_table_get_count(void);

/* Flush cache to file */
void precomputed_table_flush(void);

/* Close and cleanup */
void precomputed_table_close(void);

#ifdef __cplusplus
}
#endif

#endif /* PRECOMPUTED_TABLE_GENERATOR_H */
