/*
 * ============================================================================
 * DisasmLib - x86/x64 反汇编静态库 / x86/x64 Disassembler Static Library
 * ============================================================================
 *
 * 版本: 1.0.0
 * 作者: DisasmRelease Team
 * 日期: 2026
 *
 * 功能特性:
 * - 快速 x86/x64 指令解码
 * - 支持所有 SSE/AVX/AVX-512 指令
 * - 支持符号解析
 * - 支持交叉引用分析
 * - 支持字符串引用标注
 *
 * 使用方法:
 * 1. 包含此头文件: #include "DisasmLib.h"
 * 2. 链接静态库: DisasmLib.lib
 * 3. 确保运行时库匹配 (Debug/Release, MT/MD)
 *
 * 示例代码:
 * ============================================================================
 * #include "DisasmLib.h"
 *
 * int main() {
 *     // 创建解码器
 *     disasm_engine_t engine = disasm_engine_create(NULL);
 *     if (!engine) return -1;
 *
 *     // 解码指令
 *     disasm_u8 code[] = { 0x48, 0x89, 0xE5 }; // mov rbp, rsp
 *     disasm_inst_t inst;
 *     disasm_status_t status = disasm_disassemble(engine, code, sizeof(code), 0, &inst);
 *
 *     if (status == DISASM_STATUS_SUCCESS) {
 *         // 格式化输出
 *         char buffer[256];
 *         disasm_format_instruction(engine, &inst, buffer, sizeof(buffer));
 *         printf("%s\n", buffer);
 *     }
 *
 *     // 清理
 *     disasm_engine_destroy(engine);
 *     return 0;
 * }
 * ============================================================================
 */

#ifndef DISASM_LIB_H
#define DISASM_LIB_H

#include "DisasmTypes.h"
#include "DisasmEngine.h"
#include "Decoder.h"
#include "Formatter.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * 导出宏定义 / Export Macro Definition
 * ============================================================================ */

#ifdef DISASM_STATIC_LIB
    /* 静态库使用 / Static library usage */
    #define DISASM_API
#else
    #ifdef DISASM_EXPORTS
        /* 编译库时导出 / Export when building library */
        #define DISASM_API __declspec(dllexport)
    #else
        /* 使用库时导入 / Import when using library */
        #define DISASM_API __declspec(dllimport)
    #endif
#endif

/* ============================================================================
 * 库版本信息 / Library Version Information
 * ============================================================================ */

#define DISASM_LIB_VERSION_MAJOR 1
#define DISASM_LIB_VERSION_MINOR 0
#define DISASM_LIB_VERSION_PATCH 0
#define DISASM_LIB_VERSION_STRING "1.0.0"

/* ============================================================================
 * 快速 API / Quick API
 * ============================================================================ */

/*
 * 快速解码单条指令
 * Quick decode single instruction
 *
 * 参数:
 *   code - 指令字节指针 / Pointer to instruction bytes
 *   codeSize - 字节长度 / Byte length
 *   mode - 解码模式 (DISASM_MODE_X86_32 或 DISASM_MODE_X64) / Decode mode
 *   inst - 输出指令结构 / Output instruction structure
 *
 * 返回:
 *   DISASM_STATUS_SUCCESS - 成功
 *   DISASM_STATUS_ERROR - 失败
 */
DISASM_API disasm_status_t disasm_quick_decode(
    const disasm_u8* code,
    disasm_u32 codeSize,
    disasm_arch_mode_t mode,
    disasm_inst_t* inst
);

/*
 * 快速解码单条指令（带地址）
 * Quick decode single instruction with address
 *
 * 参数:
 *   code - 指令字节指针 / Pointer to instruction bytes
 *   codeSize - 字节长度 / Byte length
 *   address - 指令实际地址 / Actual instruction address
 *   mode - 解码模式 (DISASM_MODE_X86_32 或 DISASM_MODE_X64) / Decode mode
 *   inst - 输出指令结构 / Output instruction structure
 *
 * 返回:
 *   DISASM_STATUS_SUCCESS - 成功
 *   DISASM_STATUS_ERROR - 失败
 */
DISASM_API disasm_status_t disasm_quick_decode_ex(
    const disasm_u8* code,
    disasm_u32 codeSize,
    disasm_u64 address,
    disasm_arch_mode_t mode,
    disasm_inst_t* inst
);

/*
 * 快速格式化单条指令
 * Quick Format single instruction
 *
 * 参数:
 *   inst - 指令结构 / Instruction structure
 *   buffer - 输出缓冲区 / Output buffer
 *   bufferSize - 缓冲区大小 / Buffer size
 *
 * 返回:
 *   格式化字符串长度 / Formatted string length
 */
DISASM_API int disasm_quick_format(
    const disasm_inst_t* inst,
    char* buffer,
    size_t bufferSize
);

/*
 * 快速解码并格式化单条指令
 * Quick decode and format single instruction
 *
 * 参数:
 *   code - 指令字节指针 / Pointer to instruction bytes
 *   codeSize - 字节长度 / Byte length
 *   mode - 解码模式 / Decode mode
 *   buffer - 输出缓冲区 / Output buffer
 *   bufferSize - 缓冲区大小 / Buffer size
 *
 * 返回:
 *   格式化字符串长度，负数表示错误 / Formatted string length, negative on error
 */
DISASM_API int disasm_quick_decode_format(
    const disasm_u8* code,
    disasm_u32 codeSize,
    disasm_arch_mode_t mode,
    char* buffer,
    size_t bufferSize
);

/* ============================================================================
 * 批量解码 API / Batch Decode API
 * ============================================================================ */

/*
 * 批量解码回调函数类型
 * Batch decode callback function type
 */
typedef void (*disasm_batch_callback_t)(
    const disasm_inst_t* inst,
    disasm_u64 address,
    void* userData
);

/*
 * 批量解码代码块
 * Batch decode code block
 *
 * 参数:
 *   code - 代码字节指针 / Pointer to code bytes
 *   codeSize - 字节长度 / Byte length
 *   baseAddress - 基地址 / Base address
 *   mode - 解码模式 / Decode mode
 *   callback - 回调函数 / Callback function
 *   userData - 用户数据 / User data
 *
 * 返回:
 *   解码的指令数量 / Number of decoded instructions
 */
DISASM_API disasm_u64 disasm_batch_decode(
    const disasm_u8* code,
    disasm_u32 codeSize,
    disasm_u64 baseAddress,
    disasm_arch_mode_t mode,
    disasm_batch_callback_t callback,
    void* userData
);

/* ============================================================================
 * 工具函数 / Utility Functions
 * ============================================================================ */

/*
 * 获取库版本字符串
 * Get library version string
 *
 * 返回:
 *   版本字符串指针 / Pointer to version string
 */
DISASM_API const char* disasm_get_version(void);

/*
 * 获取指令长度
 * Get instruction length
 *
 * 参数:
 *   code - 指令字节指针 / Pointer to instruction bytes
 *   codeSize - 字节长度 / Byte length
 *   mode - 解码模式 / Decode mode
 *
 * 返回:
 *   指令长度，0 表示无效 / Instruction length, 0 if invalid
 */
DISASM_API disasm_u8 disasm_get_instruction_length(
    const disasm_u8* code,
    disasm_u32 codeSize,
    disasm_arch_mode_t mode
);

/*
 * 快速获取指令长度（高性能版本）
 * Fast get instruction length (high performance version)
 *
 * 此函数比 disasm_get_instruction_length() 更快，因为它直接使用解码器上下文，
 * 不需要创建完整的引擎。适用于只需要指令长度的场景。
 * This function is faster than disasm_get_instruction_length() because it uses
 * the decoder context directly without creating a full engine. Suitable for
 * scenarios where only instruction length is needed.
 *
 * 参数:
 *   code - 指令字节指针 / Pointer to instruction bytes
 *   codeSize - 字节长度 / Byte length
 *   mode - 解码模式 / Decode mode
 *
 * 返回:
 *   指令长度，0 表示无效 / Instruction length, 0 if invalid
 */
DISASM_API disasm_u8 disasm_get_instruction_length_fast(
    const disasm_u8* code,
    disasm_u32 codeSize,
    disasm_arch_mode_t mode
);

/*
 * 检查地址是否对齐到指令边界
 * Check if address is aligned to instruction boundary
 *
 * 参数:
 *   code - 代码字节指针 / Pointer to code bytes
 *   codeSize - 字节长度 / Byte length
 *   offset - 要检查的偏移 / Offset to check
 *   mode - 解码模式 / Decode mode
 *
 * 返回:
 *   DISASM_TRUE - 对齐 / Aligned
 *   DISASM_FALSE - 不对齐 / Not aligned
 */
DISASM_API disasm_bool disasm_is_instruction_boundary(
    const disasm_u8* code,
    disasm_u32 codeSize,
    disasm_u32 offset,
    disasm_arch_mode_t mode
);

#ifdef __cplusplus
}
#endif

#endif /* DISASM_LIB_H */
