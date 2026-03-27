/*
 * ============================================================================
 * DisasmLib 使用示例 / DisasmLib Usage Example
 * ============================================================================
 *
 * 此文件演示如何使用 DisasmLib 静态库
 * This file demonstrates how to use DisasmLib static library
 *
 * 编译命令 / Compile command:
 * cl.exe example_usage.c /I"..\include" /link "..\lib\Release\DisasmLib.lib"
 *
 * 或者使用 MSBuild 编译示例项目
 * Or use MSBuild to compile the example project
 */

#include <stdio.h>
#include <stdlib.h>
#include "DisasmLib.h"

/* ============================================================================
 * 示例 1: 快速解码单条指令 / Example 1: Quick Decode Single Instruction
 * ============================================================================ */
void example_quick_decode(void) {
    printf("\n=== 示例 1: 快速解码单条指令 ===\n");
    printf("=== Example 1: Quick Decode Single Instruction ===\n\n");

    /* x64 指令: mov rbp, rsp */
    disasm_u8 code[] = { 0x48, 0x89, 0xE5 };

    disasm_inst_t inst;
    disasm_status_t status = disasm_quick_decode(
        code,
        sizeof(code),
        DISASM_MODE_X64,
        &inst
    );

    if (status == DISASM_STATUS_SUCCESS) {
        printf("解码成功 / Decode success:\n");
        printf("  助记符 / Mnemonic: %s\n", inst.mnemonic);
        printf("  长度 / Length: %d bytes\n", inst.length);
        printf("  操作数数量 / Operand count: %d\n", inst.operandCount);
    } else {
        printf("解码失败 / Decode failed\n");
    }
}

/* ============================================================================
 * 示例 2: 快速格式化指令 / Example 2: Quick Format Instruction
 * ============================================================================ */
void example_quick_format(void) {
    printf("\n=== 示例 2: 快速格式化指令 ===\n");
    printf("=== Example 2: Quick Format Instruction ===\n\n");

    /* x64 指令: push rbp */
    disasm_u8 code[] = { 0x55 };

    char buffer[256];
    int len = disasm_quick_decode_format(
        code,
        sizeof(code),
        DISASM_MODE_X64,
        buffer,
        sizeof(buffer)
    );

    if (len > 0) {
        printf("格式化结果 / Formatted result: %s\n", buffer);
    } else {
        printf("格式化失败 / Format failed\n");
    }
}

/* ============================================================================
 * 示例 3: 批量解码代码块 / Example 3: Batch Decode Code Block
 * ============================================================================ */

/* 批量解码回调函数 / Batch decode callback function */
void batch_decode_callback(
    const disasm_inst_t* inst,
    disasm_u64 address,
    void* userData
) {
    (void)userData;  /* 未使用的参数 / Unused parameter */

    char buffer[256];
    disasm_quick_format(inst, buffer, sizeof(buffer));

    printf("  0x%016llX: %s\n", address, buffer);
}

void example_batch_decode(void) {
    printf("\n=== 示例 3: 批量解码代码块 ===\n");
    printf("=== Example 3: Batch Decode Code Block ===\n\n");

    /* x64 代码片段 / x64 code snippet */
    disasm_u8 code[] = {
        0x55,                   /* push rbp */
        0x48, 0x89, 0xE5,       /* mov rbp, rsp */
        0x48, 0x83, 0xEC, 0x20, /* sub rsp, 0x20 */
        0x48, 0x89, 0x4D, 0xF8, /* mov [rbp-8], rcx */
        0x48, 0x8B, 0x45, 0xF8, /* mov rax, [rbp-8] */
        0x48, 0x83, 0xC4, 0x20, /* add rsp, 0x20 */
        0x5D,                   /* pop rbp */
        0xC3                    /* ret */
    };

    printf("解码代码块 / Decoding code block:\n");
    disasm_u64 count = disasm_batch_decode(
        code,
        sizeof(code),
        0x140001000,  /* 基地址 / Base address */
        DISASM_MODE_X64,
        batch_decode_callback,
        NULL
    );

    printf("\n总共解码 %llu 条指令 / Total %llu instructions decoded\n",
           (unsigned long long)count, (unsigned long long)count);
}

/* ============================================================================
 * 示例 4: 使用引擎 API / Example 4: Using Engine API
 * ============================================================================ */
void example_engine_api(void) {
    printf("\n=== 示例 4: 使用引擎 API ===\n");
    printf("=== Example 4: Using Engine API ===\n\n");

    /* 创建引擎选项 / Create engine options */
    disasm_engine_opts_t opts = disasm_engine_opts_default();
    opts.mode = DISASM_MODE_X64;

    /* 创建引擎 / Create engine */
    disasm_engine_t engine = disasm_engine_create(&opts);
    if (!engine) {
        printf("创建引擎失败 / Failed to create engine\n");
        return;
    }

    /* x64 指令: xor eax, eax */
    disasm_u8 code[] = { 0x31, 0xC0 };

    disasm_inst_t inst;
    disasm_status_t status = disasm_disassemble(
        engine,
        code,
        sizeof(code),
        0x140001000,
        &inst
    );

    if (status == DISASM_STATUS_SUCCESS) {
        char buffer[256];
        disasm_quick_format(&inst, buffer, sizeof(buffer));
        printf("解码结果 / Decode result: %s\n", buffer);
    }

    /* 清理引擎 / Cleanup engine */
    disasm_engine_destroy(engine);
}

/* ============================================================================
 * 示例 5: 获取指令长度 / Example 5: Get Instruction Length
 * ============================================================================ */
void example_instruction_length(void) {
    printf("\n=== 示例 5: 获取指令长度 ===\n");
    printf("=== Example 5: Get Instruction Length ===\n\n");

    /* 各种长度的指令 / Instructions of various lengths */
    struct {
        const char* desc;
        disasm_u8 code[15];
        disasm_u32 size;
    } tests[] = {
        { "nop", { 0x90 }, 1 },
        { "push rbp", { 0x55 }, 1 },
        { "mov rbp, rsp", { 0x48, 0x89, 0xE5 }, 3 },
        { "sub rsp, 0x20", { 0x48, 0x83, 0xEC, 0x20 }, 4 },
        { "mov rax, [0x140001000]", { 0x48, 0xA1, 0x00, 0x10, 0x00, 0x40, 0x01, 0x00, 0x00, 0x00 }, 10 },
    };

    for (int i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        disasm_u8 len = disasm_get_instruction_length(
            tests[i].code,
            tests[i].size,
            DISASM_MODE_X64
        );

        printf("  %s: %d bytes (expected: %d)\n",
               tests[i].desc, len, tests[i].size);
    }
}

/* ============================================================================
 * 示例 6: 快速获取指令长度 / Example 6: Fast Get Instruction Length
 * ============================================================================ */
void example_instruction_length_fast(void) {
    printf("\n=== 示例 6: 快速获取指令长度 ===\n");
    printf("=== Example 6: Fast Get Instruction Length ===\n\n");

    printf("比较 disasm_get_instruction_length() 和 disasm_get_instruction_length_fast()\n");
    printf("Comparing disasm_get_instruction_length() and disasm_get_instruction_length_fast()\n\n");

    struct {
        const char* desc;
        disasm_u8 code[15];
        disasm_u32 size;
    } tests[] = {
        { "nop", { 0x90 }, 1 },
        { "push rbp", { 0x55 }, 1 },
        { "mov rbp, rsp", { 0x48, 0x89, 0xE5 }, 3 },
        { "sub rsp, 0x20", { 0x48, 0x83, 0xEC, 0x20 }, 4 },
        { "vzeroupper", { 0xC5, 0xF8, 0x77 }, 3 },
    };

    printf("  %-20s | Normal | Fast | Match\n", "Instruction");
    printf("  %s\n", "--------------------+--------+------+------");

    for (int i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        disasm_u8 len_normal = disasm_get_instruction_length(
            tests[i].code,
            tests[i].size,
            DISASM_MODE_X64
        );

        disasm_u8 len_fast = disasm_get_instruction_length_fast(
            tests[i].code,
            tests[i].size,
            DISASM_MODE_X64
        );

        printf("  %-20s |   %2d    |  %2d  |  %s\n",
               tests[i].desc,
               len_normal,
               len_fast,
               (len_normal == len_fast) ? "OK" : "FAIL");
    }
}

/* ============================================================================
 * 示例 7: 检查指令边界 / Example 7: Check Instruction Boundary
 * ============================================================================ */
void example_instruction_boundary(void) {
    printf("\n=== 示例 7: 检查指令边界 ===\n");
    printf("=== Example 7: Check Instruction Boundary ===\n\n");

    /* 代码: nop; nop; mov rbp, rsp */
    disasm_u8 code[] = { 0x90, 0x90, 0x48, 0x89, 0xE5 };

    printf("代码: nop; nop; mov rbp, rsp\n");
    printf("Code: nop; nop; mov rbp, rsp\n\n");

    for (disasm_u32 offset = 0; offset < sizeof(code); offset++) {
        disasm_bool isBoundary = disasm_is_instruction_boundary(
            code,
            sizeof(code),
            offset,
            DISASM_MODE_X64
        );

        printf("  Offset %d: %s\n", offset,
               isBoundary ? "指令边界 / Instruction boundary" :
                           "指令中间 / Inside instruction");
    }
}

/* ============================================================================
 * 示例 8: CET 影子栈指令 / Example 8: CET Shadow Stack Instructions
 * ============================================================================ */
void example_cet_instructions(void) {
    printf("\n=== 示例 8: CET 影子栈指令 ===\n");
    printf("=== Example 8: CET Shadow Stack Instructions ===\n\n");

    struct {
        const char* desc;
        disasm_u8 code[15];
        disasm_u32 size;
    } tests[] = {
        /* 影子栈管理指令 / Shadow Stack Management Instructions */
        { "setssbsy", { 0xF3, 0x0F, 0x01, 0xE8 }, 4 },
        { "saveprevssp", { 0xF3, 0x0F, 0x01, 0xEA }, 4 },
        { "rstorssp [rcx]", { 0xF3, 0x0F, 0x01, 0x29 }, 4 },
        { "clrssbsy [rax]", { 0xF3, 0x0F, 0x01, 0x30 }, 4 },
        /* 间接分支追踪指令 / Indirect Branch Tracking Instructions */
        { "endbr64", { 0xF3, 0x0F, 0x1E, 0xFA }, 4 },
        { "endbr32", { 0xF3, 0x0F, 0x1E, 0xFB }, 4 },
        /* 影子栈读取指令 / Shadow Stack Read Instructions (mod=11 only) */
        { "rdsspd eax", { 0xF3, 0x0F, 0x1E, 0xC8 }, 4 },
        { "rdsspq rcx", { 0xF3, 0x48, 0x0F, 0x1E, 0xC9 }, 5 },
        { "rdsspq r9", { 0xF3, 0x4D, 0x0F, 0x1E, 0xC9 }, 5 },
        /* 影子栈写入指令 / Shadow Stack Write Instructions */
        { "wrssd [rax], ecx", { 0x0F, 0x38, 0xF6, 0x08 }, 4 },
        { "wrssq [rax], rcx", { 0x48, 0x0F, 0x38, 0xF6, 0x08 }, 5 },
        { "wrussd [rax], ecx", { 0x66, 0x0F, 0x38, 0xF5, 0x08 }, 5 },
        { "wrussq [rax], rcx", { 0x66, 0x48, 0x0F, 0x38, 0xF5, 0x08 }, 6 },
        /* RDPID 指令 / RDPID Instruction (F3 0F C7 /7, mod=3) */
        { "rdpid rbx", { 0xF3, 0x0F, 0xC7, 0xFB }, 4 },
        { "rdpid r11", { 0xF3, 0x49, 0x0F, 0xC7, 0xFB }, 5 },
        /* INCSSPD/INCSSPQ 指令 / INCSSPD/INCSSPQ Instructions (F3 0F AE /5, mod=3) */
        { "incsspd ecx", { 0xF3, 0x0F, 0xAE, 0xE9 }, 4 },
        { "incsspq rcx", { 0xF3, 0x48, 0x0F, 0xAE, 0xE9 }, 5 },
        { "incsspq r11", { 0xF3, 0x49, 0x0F, 0xAE, 0xEB }, 5 },
    };

    printf("测试 CET 影子栈指令解码:\n");
    printf("Testing CET Shadow Stack instruction decoding:\n\n");

    for (int i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        char buffer[256];
        int len = disasm_quick_decode_format(
            tests[i].code,
            tests[i].size,
            DISASM_MODE_X64,
            buffer,
            sizeof(buffer)
        );

        if (len > 0) {
            printf("  %-20s -> %s\n", tests[i].desc, buffer);
        }
        else {
            disasm_inst_t inst;
            memset(&inst, 0, sizeof(inst));
            inst.copyBytes = 1;
            disasm_status_t status = disasm_quick_decode(
                tests[i].code, tests[i].size, DISASM_MODE_X64, &inst);
            printf("  %-20s -> FAILED (status=%d, len=%d, mnemonic=%s)\n",
                   tests[i].desc, (int)status, (int)inst.length,
                   inst.mnemonic ? inst.mnemonic : "(null)");
        }
    }
}

/* ============================================================================
 * 示例 9: AES-NI 和 AVX 指令 / Example 9: AES-NI and AVX Instructions
 * ============================================================================ */
void example_aesni_avx_instructions(void) {
    printf("\n=== 示例 9: AES-NI 和 AVX 指令 ===\n");
    printf("=== Example 9: AES-NI and AVX Instructions ===\n\n");

    struct {
        const char* desc;
        disasm_u8 code[15];
        disasm_u32 size;
    } tests[] = {
        /* AES-NI 指令 (66 0F 38 xx) */
        { "aesimc xmm0, xmm1", { 0x66, 0x0F, 0x38, 0xDB, 0xC1 }, 5 },
        { "aesenc xmm0, xmm1", { 0x66, 0x0F, 0x38, 0xDC, 0xC1 }, 5 },
        { "aesdec xmm0, xmm1", { 0x66, 0x0F, 0x38, 0xDD, 0xC1 }, 5 },
        { "aesenclast xmm0, xmm1", { 0x66, 0x0F, 0x38, 0xDE, 0xC1 }, 5 },
        { "aesdeclast xmm0, xmm1", { 0x66, 0x0F, 0x38, 0xDF, 0xC1 }, 5 },
        /* AES-NI 指令 (66 0F 3A xx) */
        { "aeskeygenassist xmm0, xmm1, 0x01", { 0x66, 0x0F, 0x3A, 0xDF, 0xC1, 0x01 }, 6 },
        /* PCLMULQDQ 指令 (66 0F 3A 44) */
        { "pclmulqdq xmm0, xmm1, 0x00", { 0x66, 0x0F, 0x3A, 0x44, 0xC1, 0x00 }, 6 },
        /* SSE2 pandn (66 0F DF) */
        { "pandn xmm0, xmm1", { 0x66, 0x0F, 0xDF, 0xC1 }, 4 },
        /* AVX 广播指令 (VEX.66.0F38) */
        { "vbroadcastss xmm0, [rax]", { 0xC4, 0xE2, 0x79, 0x18, 0x00 }, 5 },
        { "vbroadcastf128 ymm0, [rax]", { 0xC4, 0xE2, 0x7D, 0x19, 0x00 }, 5 },
        { "vpbroadcastb xmm0, xmm1", { 0xC4, 0xE2, 0x79, 0x78, 0xC1 }, 5 },
        { "vpbroadcastw xmm0, xmm1", { 0xC4, 0xE2, 0x79, 0x79, 0xC1 }, 5 },
        { "vpbroadcastd xmm0, xmm1", { 0xC4, 0xE2, 0x79, 0x58, 0xC1 }, 5 },
        { "vpbroadcastq xmm0, xmm1", { 0xC4, 0xE2, 0x79, 0x59, 0xC1 }, 5 },
        /* AVX AES 指令 */
        { "vaesenc xmm0, xmm1, xmm2", { 0xC4, 0xE2, 0x71, 0xDC, 0xC2 }, 5 },
        { "vaesdec xmm0, xmm1, xmm2", { 0xC4, 0xE2, 0x71, 0xDD, 0xC2 }, 5 },
        /* AVX PCLMULQDQ */
        { "vpclmulqdq xmm0, xmm1, xmm2, 0x00", { 0xC4, 0xE3, 0x71, 0x44, 0xC2, 0x00 }, 6 },
        /* AVX VPMOVSX/VPMOVZX 指令 */
        { "vpmovsxbw xmm0, xmm1", { 0xC4, 0xE2, 0x79, 0x20, 0xC1 }, 5 },
        { "vpmovsxbd xmm0, xmm1", { 0xC4, 0xE2, 0x79, 0x21, 0xC1 }, 5 },
        { "vpmovsxbq xmm0, xmm1", { 0xC4, 0xE2, 0x79, 0x22, 0xC1 }, 5 },
        { "vpmovsxwd xmm0, xmm1", { 0xC4, 0xE2, 0x79, 0x23, 0xC1 }, 5 },
        { "vpmovsxwq xmm0, xmm1", { 0xC4, 0xE2, 0x79, 0x24, 0xC1 }, 5 },
        { "vpmovsxdq xmm0, xmm1", { 0xC4, 0xE2, 0x79, 0x25, 0xC1 }, 5 },
        { "vpmovzxbw xmm0, xmm1", { 0xC4, 0xE2, 0x79, 0x30, 0xC1 }, 5 },
        { "vpmovzxbd xmm0, xmm1", { 0xC4, 0xE2, 0x79, 0x31, 0xC1 }, 5 },
        { "vpmovzxbq xmm0, xmm1", { 0xC4, 0xE2, 0x79, 0x32, 0xC1 }, 5 },
        { "vpmovzxwd xmm0, xmm1", { 0xC4, 0xE2, 0x79, 0x33, 0xC1 }, 5 },
        { "vpmovzxwq xmm0, xmm1", { 0xC4, 0xE2, 0x79, 0x34, 0xC1 }, 5 },
        { "vpmovzxdq xmm0, xmm1", { 0xC4, 0xE2, 0x79, 0x35, 0xC1 }, 5 },
        /* FMA 指令 */
        { "vfmadd132ps xmm0, xmm1, xmm2", { 0xC4, 0xE2, 0x71, 0x98, 0xC2 }, 5 },
        { "vfmadd132pd xmm0, xmm1, xmm2", { 0xC4, 0xE2, 0xF1, 0x98, 0xC2 }, 5 },
        { "vfmadd213ps xmm0, xmm1, xmm2", { 0xC4, 0xE2, 0x71, 0xA4, 0xC2 }, 5 },
        { "vfmadd231ps xmm0, xmm1, xmm2", { 0xC4, 0xE2, 0x71, 0xB0, 0xC2 }, 5 },
    };

    printf("测试 AES-NI 和 AVX 指令解码:\n");
    printf("Testing AES-NI and AVX instruction decoding:\n\n");

    for (int i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        char buffer[256];
        int len = disasm_quick_decode_format(
            tests[i].code,
            tests[i].size,
            DISASM_MODE_X64,
            buffer,
            sizeof(buffer)
        );

        if (len > 0) {
            printf("  %-30s -> %s\n", tests[i].desc, buffer);
        }
        else {
            disasm_inst_t inst;
            memset(&inst, 0, sizeof(inst));
            inst.copyBytes = 1;
            disasm_status_t status = disasm_quick_decode(
                tests[i].code, tests[i].size, DISASM_MODE_X64, &inst);
            printf("  %-30s -> FAILED (status=%d, len=%d)\n",
                   tests[i].desc, (int)status, (int)inst.length);
        }
    }
}

/* ============================================================================
 * 主函数 / Main Function
 * ============================================================================ */
int main(void) {
    printf("============================================================\n");
    printf("DisasmLib 使用示例 / DisasmLib Usage Examples\n");
    printf("版本 / Version: %s\n", disasm_get_version());
    printf("============================================================\n");

    /* 运行所有示例 / Run all examples */
    example_quick_decode();
    example_quick_format();
    example_batch_decode();
    example_engine_api();
    example_instruction_length();
    example_instruction_length_fast();
    example_instruction_boundary();
    example_cet_instructions();
    example_aesni_avx_instructions();

    printf("\n============================================================\n");
    printf("所有示例完成 / All examples completed\n");
    printf("============================================================\n");

    return 0;
}
