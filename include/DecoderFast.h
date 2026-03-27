/*
 * ============================================================================
 * 高速单函数解码器头文件 / High Speed Single Function Decoder Header
 * ============================================================================
 */

#ifndef DECODER_FAST_H
#define DECODER_FAST_H

#include "Decoder.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * 高速解码函数 / High speed decode functions
 * ============================================================================ */

/**
 * @brief 高速单函数解码器 - 合并所有解码层
 *        High speed single function decoder - merges all decode layers
 *
 * 特性:
 *   - 无memset，直接栈初始化
 *   - 无缓存查找
 *   - 无调试代码
 *   - 内联所有解码逻辑
 *   - 表驱动操作码解析
 *   - 支持 VEX 前缀
 *
 * @param ctx 解码器上下文
 * @param inst 指令结构体（输出）
 * @return 解码状态
 */
disasm_decode_status_t disasm_decode_Fast(
    disasm_decoder_ctx_t* ctx,
    disasm_inst_t* inst
);

/**
 * @brief 批量高速解码
 *        Batch high speed decode
 *
 * @param ctx 解码器上下文
 * @param insts 指令数组（输出）
 * @param count 最大解码数量
 * @param decoded_count 实际解码数量（输出，可为NULL）
 * @return 解码状态
 */
disasm_decode_status_t disasm_decode_fast_batch(
    disasm_decoder_ctx_t* ctx,
    disasm_inst_t* insts,
    disasm_u64 count,
    disasm_u64* decoded_count
);

/* ============================================================================
 * 性能统计函数 / Performance statistics functions
 * ============================================================================ */
#ifdef DISASM_PROFILE
/**
 * @brief 重置性能统计
 *        Reset performance statistics
 */
void disasm_decode_reset_stats(void);

/**
 * @brief 打印性能统计
 *        Print performance statistics
 */
void disasm_decode_print_stats(void);
#endif

#ifdef __cplusplus
}
#endif

#endif /* DECODER_FAST_H */
