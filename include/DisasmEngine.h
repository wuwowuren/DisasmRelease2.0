#pragma once

/*
 * ============================================================================
 * API 接口层/ API Interface Layer (Layer 4)
 * ============================================================================
 *
 * 提供简单易用的反汇编API 接口
 * Provides simple and easy-to-use disassembly API interface
 *
 * 支持 Windows 内核/用户层，跨平台 * Supports Windows Kernel/User mode, Cross-platform
 *
 * ============================================================================
 */

#include "Formatter.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * 引擎句柄 / Engine Handle
 * ============================================================================ */

typedef struct disasm_engine* disasm_engine_t;

/* ============================================================================
 * 引擎选项 / Engine Options
 * ============================================================================ */

typedef struct {
    disasm_arch_mode_t mode;        /* 架构模式 / Architecture mode */
    disasm_syntax_t syntax;         /* 语法类型 / Syntax type */
    disasm_bool showAddress;        /* 显示地址 / Show address */
    disasm_bool showBytes;          /* 显示字节数/ Show bytes */
    disasm_bool uppercase;          /* 大写 / Uppercase */
    disasm_bool hexPrefix;          /* 十六进制前缀 / Hex prefix */
} disasm_engine_opts_t;

/* ============================================================================
 * 引擎 API / Engine API
 * ============================================================================ */

/* 获取引擎版本 / Get engine version */
const char* disasm_version(void);

/* 获取默认引擎选项 / Get default engine options */
disasm_engine_opts_t disasm_engine_opts_default(void);

/* 创建引擎实例 / Create engine instance */
disasm_engine_t disasm_engine_create(const disasm_engine_opts_t* opts);

/* 销毁引擎实例/ Destroy engine instance */
void disasm_engine_destroy(disasm_engine_t engine);

/* 设置引擎选项 / Set engine options */
disasm_bool disasm_engine_set_opts(disasm_engine_t engine, const disasm_engine_opts_t* opts);

/* 获取引擎选项 / Get engine options */
disasm_bool disasm_engine_get_opts(disasm_engine_t engine, disasm_engine_opts_t* opts);

/* ============================================================================
 * 反汇编?API / Disassembly API
 * ============================================================================ */

/* 反汇编单条指令/ Disassemble single instruction */
disasm_status_t disasm_disassemble(
    disasm_engine_t engine,
    const disasm_u8* code,
    disasm_u64 codeSize,
    disasm_u64 address,
    disasm_inst_t* inst
);

/* 反汇编单条指令（带调试）/ Disassemble single instruction with debug */
disasm_status_t disasm_disassemble_debug(
    disasm_engine_t engine,
    const disasm_u8* code,
    disasm_u64 codeSize,
    disasm_u64 address,
    disasm_inst_t* inst,
    disasm_u8 expectedLength
);

/* 格式化指令/ Format instruction */
disasm_bool disasm_format_instruction(
    disasm_engine_t engine,
    const disasm_inst_t* inst,
    disasm_u8* buffer,
    disasm_u64 bufferSize
);

/* 一次性反汇编并格式化 / Disassemble and format in one call */
disasm_status_t disasm_one(
    disasm_engine_t engine,
    const disasm_u8* code,
    disasm_u64 codeSize,
    disasm_u64 address,
    disasm_u8* buffer,
    disasm_u64 bufferSize,
    disasm_inst_t* inst
);

/* ============================================================================
 * 缓存 API / Cache API
 * ============================================================================ */

/* 为引擎启用缓存/ Enable cache for engine */
disasm_bool disasm_engine_enable_cache(disasm_engine_t engine);

/* 禁用引擎缓存 / Disable engine cache */
void disasm_engine_disable_cache(disasm_engine_t engine);

/* 获取引擎缓存统计 / Get engine cache statistics */
void disasm_engine_get_cache_stats(
    disasm_engine_t engine,
    disasm_u32* hits,
    disasm_u32* misses,
    disasm_u32* nodes
);

/* 带缓存的完整反汇编（解码+格式化缓存令 Complete disassembly with cache */
disasm_status_t disasm_disassemble_cached(
    disasm_engine_t engine,
    const disasm_u8* code,
    disasm_u64 codeSize,
    disasm_u64 address,
    disasm_u8* buffer,
    disasm_u64 bufferSize,
    disasm_inst_t* inst
);

/* ============================================================================
 * 流式反汇编API / Streaming Disassembly API
 * ============================================================================ */

/* 创建流式解码/ Create streaming decoder */
disasm_engine_t disasm_stream_create(
    const disasm_u8* code,
    disasm_u64 codeSize,
    disasm_u64 baseAddress,
    const disasm_engine_opts_t* opts
);

/* 解码下一条指令/ Decode next instruction */
disasm_status_t disasm_stream_next(
    disasm_engine_t engine,
    disasm_inst_t* inst
);

/* 获取当前偏移 / Get current offset */
disasm_u64 disasm_stream_offset(disasm_engine_t engine);

/* 设置流位置/ Set stream position */
disasm_bool disasm_stream_seek(disasm_engine_t engine, disasm_u64 offset);

/* ============================================================================
 * 辅助函数 / Helper Functions
 * ============================================================================ */

/* 获取状态码描述 / Get status code description */
const char* disasm_status_string(disasm_status_t status);

/* 获取解码状态描述/ Get decode status description */
const char* disasm_decode_status_string(disasm_decode_status_t status);

/* 获取指令类别名称 / Get instruction category name */
const char* disasm_category_name(disasm_inst_category_t category);

/* 检查指令是否是跳转 / Check if instruction is a jump */
disasm_bool disasm_is_jump(const disasm_inst_t* inst);

/* 检查指令是否是调用 / Check if instruction is a call */
disasm_bool disasm_is_call(const disasm_inst_t* inst);

/* 检查指令是否是返回 / Check if instruction is a return */
disasm_bool disasm_is_return(const disasm_inst_t* inst);

/* 获取跳转目标地址 / Get jump target address */
disasm_bool disasm_get_jump_target(const disasm_inst_t* inst, disasm_u64* target);

#ifdef __cplusplus
}
#endif

/* DISASM_ENGINE_H */
