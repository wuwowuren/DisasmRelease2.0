#pragma once

/* 抑制 C4201 警告：非标准扩展: 无名称的结构/联合 */
#pragma warning(disable: 4201)

/*
 * ============================================================================
 * Basic Type Definition Layer (Layer 0)
 * ============================================================================
 *
 * Provides cross-platform basic type definitions, supports Windows Kernel/User mode
 *
 * Supported Platforms:
 *   - Windows (Kernel Mode & User Mode)
 *   - Linux
 *   - macOS
 *
 * ============================================================================
 */

/* ============================================================================ * Platform Detection * ============================================================================ */

// 首先检查是否定义了内核模式宏

#ifndef DISASM_MODE_KERNEL
    #if defined(_KERNEL_MODE) || defined(KERNEL_MODE)
        #define DISASM_MODE_KERNEL      1
        #define DISASM_MODE_USER        0
    #else
        #define DISASM_MODE_KERNEL      0
        #define DISASM_MODE_USER        1
    #endif
#endif

// 定义内核模式检查宏
#define DISASM_IS_KERNEL_MODE (DISASM_MODE_KERNEL == 1)

#if defined(_WIN32) || defined(_WIN64)
    #define DISASM_PLATFORM_WINDOWS     1
#else
    #define DISASM_PLATFORM_WINDOWS     0
#endif

#if defined(__linux__)
    #define DISASM_PLATFORM_LINUX       1
#else
    #define DISASM_PLATFORM_LINUX       0
#endif

#if defined(__APPLE__)
    #define DISASM_PLATFORM_MACOS       1
#else
    #define DISASM_PLATFORM_MACOS       0
#endif

/* ============================================================================
 * Standard Headers
 * ============================================================================
 */

#if DISASM_MODE_KERNEL
    /* Windows Kernel Mode */
    #include <ntddk.h>
    #include <wdm.h>
#else
    /* User Mode */
    #include <stdint.h>
    #include <stddef.h>
    #include <stdbool.h>
#endif

/* ============================================================================
 * Basic Types
 * ============================================================================
 */

#if DISASM_MODE_KERNEL
    /* Windows Kernel uses Windows types */
    typedef UCHAR       disasm_u8;
    typedef USHORT      disasm_u16;
    typedef ULONG       disasm_u32;
    typedef ULONG64     disasm_u64;
    typedef CHAR        disasm_s8;
    typedef SHORT       disasm_s16;
    typedef LONG        disasm_s32;
    typedef LONG64      disasm_s64;
    typedef ULONG_PTR   disasm_usize;
    typedef LONG_PTR    disasm_ssize;
    typedef BOOLEAN     disasm_bool;
    #define DISASM_TRUE     TRUE
    #define DISASM_FALSE    FALSE
#else
    /* User mode uses standard C types */
    typedef uint8_t     disasm_u8;
    typedef uint16_t    disasm_u16;
    typedef uint32_t    disasm_u32;
    typedef uint64_t    disasm_u64;
    typedef int8_t      disasm_s8;
    typedef int16_t     disasm_s16;
    typedef int32_t     disasm_s32;
    typedef int64_t     disasm_s64;
    typedef size_t      disasm_usize;
    typedef ptrdiff_t   disasm_ssize;
    typedef bool        disasm_bool;
    #define DISASM_TRUE     true
    #define DISASM_FALSE    false
#endif

/* ============================================================================
 * Inline Helper
 * ============================================================================
 */

#if defined(_MSC_VER)
    #define FORCE_INLINE __forceinline
#elif defined(__GNUC__) || defined(__clang__)
    #define FORCE_INLINE __attribute__((always_inline)) inline
#else
    #define FORCE_INLINE inline
#endif

/* ============================================================================
 * Constants
 * ============================================================================
 */

enum {
    DISASM_MAX_INSTRUCTION_LEN  = 15,
    DISASM_MAX_OPERANDS         = 4,      /* x86/x64最多4个操作数(如vblendvpd: ymm1, ymm2, ymm3, ymm4) */
    DISASM_MAX_MNEMONIC_LEN     = 32,
    DISASM_MAX_FORMAT_LEN       = 256,
};

/* ============================================================================
 * Architecture Modes
 * ============================================================================
 */

typedef enum {
    DISASM_MODE_X86_16 = 0,
    DISASM_MODE_X86_32 = 1,
    DISASM_MODE_X64    = 2,
} disasm_arch_mode_t;

/* ============================================================================
 * Syntax Types
 * ============================================================================
 */

typedef enum {
    DISASM_SYNTAX_INTEL = 0,
    DISASM_SYNTAX_ATT   = 1,
    DISASM_SYNTAX_MASM  = 2,
} disasm_syntax_t;

/* ============================================================================
 * Decode Status
 * ============================================================================
 */

typedef enum {
    DISASM_STATUS_SUCCESS = 0,
    DISASM_STATUS_INVALID_OPCODE,
    DISASM_STATUS_INVALID_MODRM,
    DISASM_STATUS_INVALID_SIB,
    DISASM_STATUS_NEED_MORE_BYTES,
    DISASM_STATUS_UNSUPPORTED,
    DISASM_STATUS_ERROR,
    DISASM_STATUS_INVALID_PARAM,
    DISASM_STATUS_DECODE_ERROR,
    DISASM_STATUS_FORMAT_ERROR,
    DISASM_STATUS_INCOMPLETE,
    DISASM_STATUS_END_OF_STREAM,
} disasm_status_t;

/* 兼容旧版命名 / Backward compatible naming */
#define DISASM_SUCCESS              DISASM_STATUS_SUCCESS
#define DISASM_ERROR_INVALID_PARAM  DISASM_STATUS_INVALID_PARAM
#define DISASM_ERROR_DECODE         DISASM_STATUS_DECODE_ERROR
#define DISASM_ERROR_FORMAT         DISASM_STATUS_FORMAT_ERROR
#define DISASM_ERROR_INCOMPLETE     DISASM_STATUS_INCOMPLETE
#define DISASM_ERROR_INVALID_OPCODE DISASM_STATUS_INVALID_OPCODE
#define DISASM_ERROR_END_OF_STREAM  DISASM_STATUS_END_OF_STREAM

/* ============================================================================
 * Instruction Attributes (for cacheable/non-cacheable determination)
 * 指令属性（用于确定是否可缓存）
 * ============================================================================
 */

typedef enum {
    DISASM_ATTR_NONE        = 0x0000,  /* 无特殊属性 / No special attributes */
    DISASM_ATTR_BRANCH      = 0x1001,  /* 分支指令（条件/无条件跳转）/ Branch instruction (conditional/unconditional) */
    DISASM_ATTR_CALL        = 0x1002,  /* 调用指令 / Call instruction */
    DISASM_ATTR_RET         = 0x0004,  /* 返回指令 / Return instruction */
    DISASM_ATTR_RIP_REL     = 0x1008,  /* RIP相对寻址 / RIP-relative addressing */
    DISASM_ATTR_INDIRECT    = 0x1010,  /* 间接跳转/调用 / Indirect jump/call */
    DISASM_ATTR_SYSTEM      = 0x0020,  /* 系统指令（syscall, sysret, int等）/ System instruction */
    DISASM_ATTR_PRIVILEGE   = 0x0040,  /* 特权指令 / Privileged instruction */
    DISASM_ATTR_NOT_CACHEABLE = 0x0080, /* 明确标记为不可缓存 / Explicitly non-cacheable */
    DISASM_ATTR_STRING      = 0x0100,  /* 字符串指令 / String instruction */
    DISASM_ATTR_STRING_REPE = 0x0200,  /* 字符串指令使用 repe (cmps/scas) / String instruction using repe */
    DISASM_ATTR_SCALAR      = 0x0400,  /* SSE标量指令（以sd结尾）/ SSE scalar instruction (ending with sd) */
    DISASM_ATTR_ZEROING     = 0x0800,  /* EVEX零掩码 / EVEX zeroing mask */
    
    /* 常用组合 / Common combinations */
    DISASM_ATTR_ALL_BRANCH = DISASM_ATTR_BRANCH | DISASM_ATTR_CALL | DISASM_ATTR_RET,
} disasm_inst_attr_t;

/* ============================================================================
 * Operand Types
 * ============================================================================
 */

typedef enum {
    DISASM_OP_NONE = 0,
    DISASM_OP_REG,
    DISASM_OP_MEM,
    DISASM_OP_IMM,
    DISASM_OP_REL,
} disasm_op_type_t;

/* ============================================================================
 * Memory Size
 * ============================================================================
 */

typedef enum {
    DISASM_SIZE_UNSPECIFIED = 0,
    DISASM_SIZE_BYTE = 1,
    DISASM_SIZE_WORD = 2,
    DISASM_SIZE_DWORD = 4,
    DISASM_SIZE_QWORD = 8,
    DISASM_SIZE_XMM = 16,
    DISASM_SIZE_YMM = 32,
    DISASM_SIZE_ZMM = 64,
} disasm_mem_size_t;

/* ============================================================================
 * Registers
 * ============================================================================
 */

typedef enum {
    DISASM_REG_NONE = 0,

    /* 8-bit registers (with REX prefix) */
    DISASM_REG_AL = 1, DISASM_REG_CL, DISASM_REG_DL, DISASM_REG_BL,
    DISASM_REG_SPL, DISASM_REG_BPL, DISASM_REG_SIL, DISASM_REG_DIL,
    DISASM_REG_R8B, DISASM_REG_R9B, DISASM_REG_R10B, DISASM_REG_R11B,
    DISASM_REG_R12B, DISASM_REG_R13B, DISASM_REG_R14B, DISASM_REG_R15B,

    /* 8-bit high registers (no REX) */
    DISASM_REG_AH = 17, DISASM_REG_CH, DISASM_REG_DH, DISASM_REG_BH,

    /* 16-bit registers */
    DISASM_REG_AX = 21, DISASM_REG_CX, DISASM_REG_DX, DISASM_REG_BX,
    DISASM_REG_SP, DISASM_REG_BP, DISASM_REG_SI, DISASM_REG_DI,
    DISASM_REG_R8W, DISASM_REG_R9W, DISASM_REG_R10W, DISASM_REG_R11W,
    DISASM_REG_R12W, DISASM_REG_R13W, DISASM_REG_R14W, DISASM_REG_R15W,

    /* 32-bit registers */
    DISASM_REG_EAX = 37, DISASM_REG_ECX, DISASM_REG_EDX, DISASM_REG_EBX,
    DISASM_REG_ESP, DISASM_REG_EBP, DISASM_REG_ESI, DISASM_REG_EDI,
    DISASM_REG_R8D, DISASM_REG_R9D, DISASM_REG_R10D, DISASM_REG_R11D,
    DISASM_REG_R12D, DISASM_REG_R13D, DISASM_REG_R14D, DISASM_REG_R15D,

    /* 64-bit registers */
    DISASM_REG_RAX = 53, DISASM_REG_RCX, DISASM_REG_RDX, DISASM_REG_RBX,
    DISASM_REG_RSP, DISASM_REG_RBP, DISASM_REG_RSI, DISASM_REG_RDI,
    DISASM_REG_R8, DISASM_REG_R9, DISASM_REG_R10, DISASM_REG_R11,
    DISASM_REG_R12, DISASM_REG_R13, DISASM_REG_R14, DISASM_REG_R15,

    /* RIP */
    DISASM_REG_RIP = 69,

    /* Segment registers */
    DISASM_REG_ES = 70, DISASM_REG_CS, DISASM_REG_SS, DISASM_REG_DS, DISASM_REG_FS, DISASM_REG_GS,

    /* FPU registers */
    DISASM_REG_ST0 = 76, DISASM_REG_ST1, DISASM_REG_ST2, DISASM_REG_ST3,
    DISASM_REG_ST4, DISASM_REG_ST5, DISASM_REG_ST6, DISASM_REG_ST7,

    /* MMX registers */
    DISASM_REG_MM0 = 84, DISASM_REG_MM1, DISASM_REG_MM2, DISASM_REG_MM3,
    DISASM_REG_MM4, DISASM_REG_MM5, DISASM_REG_MM6, DISASM_REG_MM7,

    /* XMM registers */
    DISASM_REG_XMM0 = 92, DISASM_REG_XMM1, DISASM_REG_XMM2, DISASM_REG_XMM3,
    DISASM_REG_XMM4, DISASM_REG_XMM5, DISASM_REG_XMM6, DISASM_REG_XMM7,
    DISASM_REG_XMM8, DISASM_REG_XMM9, DISASM_REG_XMM10, DISASM_REG_XMM11,
    DISASM_REG_XMM12, DISASM_REG_XMM13, DISASM_REG_XMM14, DISASM_REG_XMM15,

    /* YMM registers */
    DISASM_REG_YMM0 = 108, DISASM_REG_YMM1, DISASM_REG_YMM2, DISASM_REG_YMM3,
    DISASM_REG_YMM4, DISASM_REG_YMM5, DISASM_REG_YMM6, DISASM_REG_YMM7,
    DISASM_REG_YMM8, DISASM_REG_YMM9, DISASM_REG_YMM10, DISASM_REG_YMM11,
    DISASM_REG_YMM12, DISASM_REG_YMM13, DISASM_REG_YMM14, DISASM_REG_YMM15,

    /* ZMM registers (AVX-512) */
    DISASM_REG_ZMM0 = 124, DISASM_REG_ZMM1, DISASM_REG_ZMM2, DISASM_REG_ZMM3,
    DISASM_REG_ZMM4, DISASM_REG_ZMM5, DISASM_REG_ZMM6, DISASM_REG_ZMM7,
    DISASM_REG_ZMM8, DISASM_REG_ZMM9, DISASM_REG_ZMM10, DISASM_REG_ZMM11,
    DISASM_REG_ZMM12, DISASM_REG_ZMM13, DISASM_REG_ZMM14, DISASM_REG_ZMM15,
    DISASM_REG_ZMM16, DISASM_REG_ZMM17, DISASM_REG_ZMM18, DISASM_REG_ZMM19,
    DISASM_REG_ZMM20, DISASM_REG_ZMM21, DISASM_REG_ZMM22, DISASM_REG_ZMM23,
    DISASM_REG_ZMM24, DISASM_REG_ZMM25, DISASM_REG_ZMM26, DISASM_REG_ZMM27,
    DISASM_REG_ZMM28, DISASM_REG_ZMM29, DISASM_REG_ZMM30, DISASM_REG_ZMM31,

    /* Mask registers (AVX-512) */
    DISASM_REG_K0 = 156, DISASM_REG_K1, DISASM_REG_K2, DISASM_REG_K3,
    DISASM_REG_K4, DISASM_REG_K5, DISASM_REG_K6, DISASM_REG_K7,

    /* Control registers */
    DISASM_REG_CR0 = 140, DISASM_REG_CR1, DISASM_REG_CR2, DISASM_REG_CR3,
    DISASM_REG_CR4, DISASM_REG_CR5, DISASM_REG_CR6, DISASM_REG_CR7,
    DISASM_REG_CR8, DISASM_REG_CR9, DISASM_REG_CR10, DISASM_REG_CR11,
    DISASM_REG_CR12, DISASM_REG_CR13, DISASM_REG_CR14, DISASM_REG_CR15,

    /* Debug registers */
    DISASM_REG_DR0 = 140, DISASM_REG_DR1, DISASM_REG_DR2, DISASM_REG_DR3,
    DISASM_REG_DR4, DISASM_REG_DR5, DISASM_REG_DR6, DISASM_REG_DR7,
    DISASM_REG_DR8, DISASM_REG_DR9, DISASM_REG_DR10, DISASM_REG_DR11,
    DISASM_REG_DR12, DISASM_REG_DR13, DISASM_REG_DR14, DISASM_REG_DR15,
} disasm_reg_t;

/* ============================================================================
 * Relative Operand
 * ============================================================================
 */

typedef struct {
    disasm_s64 offset;
    disasm_u64 target;
} disasm_rel_t;

/* ============================================================================
 * Operand (Compact Version - 32 bytes)
 * 操作数（紧凑版本 - 32字节）
 * ============================================================================
 */

typedef struct {
    disasm_u8 type;          /* 原来 disasm_op_type_t (4字节) → 1字节 */
    disasm_u8 _pad1[3];      /* 填充到4字节对齐 */

    union {
        disasm_u8 reg;       /* 原来 disasm_reg_t (4字节) → 1字节 */
        disasm_u64 imm;
        disasm_s64 simm;
        struct disasm_rel_short {
            disasm_s32 offset;  /* 32位偏移足够 */
            disasm_u32 target;  /* 32位目标地址足够 */
        } rel;
    };

    struct disasm_mem_info {
        disasm_u8 base;      /* 原来 disasm_reg_t (4字节) → 1字节 */
        disasm_u8 index;     /* 原来 disasm_reg_t (4字节) → 1字节 */
        disasm_u8 scale;
        disasm_u8 _pad2;
        disasm_s32 disp;     /* 原来 disasm_s64 (8字节) → 4字节 */
        disasm_u8 size;      /* 原来 disasm_mem_size_t (4字节) → 1字节 */
        disasm_u8 segment;   /* 原来 disasm_reg_t (4字节) → 1字节 */
        disasm_u8 _pad3[2];
    } mem;

    disasm_u8 size;          /* 原来 disasm_mem_size_t (4字节) → 1字节 */
    disasm_u8 _pad4[7];      /* 填充到8字节对齐 */
} disasm_operand_t;

/* ============================================================================
 * Instruction (Compact Version - Reordered, No Symbol Fields, Bools Grouped)
 * 指令结构（紧凑版本 - 重新排列字段，布尔类型放在一起）
 * ============================================================================
 */

typedef struct {
    /* ========== 8字节对齐的字段 (64位指针和整数) ========== */
    disasm_u64 address;           /* 指令地址 */
    const char* mnemonic;         /* 助记符指针 */
    disasm_u8 mnemonicLen;        /* 助记符长度 */
    disasm_u8 _pad_mnem;
    disasm_s64 displacement;      /* 位移值 */
    disasm_u64 immediate;         /* 立即数 */
    /* 注意：符号相关字段移至格式化阶段处理 */
    
    /* ========== 操作数数组 (32字节对齐) ========== */
    disasm_operand_t operands[DISASM_MAX_OPERANDS];  /* 4个操作数 = 128字节 */
    
    /* ========== 原始字节 (15字节) ========== */
    disasm_u8 bytes[DISASM_MAX_INSTRUCTION_LEN];     /* 15字节原始字节码 */
    
    /* ========== 基本字段 ========== */
    disasm_u8 length;             /* 指令长度 */
    disasm_u8 category;           /* 指令类别 */
    disasm_u8 opcode;             /* 操作码 */
    disasm_u8 opcode2;            /* 第二操作码 */
    
    /* ========== 所有布尔/标志字段使用位域压缩到2字节 ========== */
    /* 使用位域确保编译器生成TEST指令而非复杂位操作 */
    disasm_u8 hasModRM   : 1;      /* bit 0: 是否有ModRM */
    disasm_u8 hasSIB     : 1;      /* bit 1: 是否有SIB */
    disasm_u8 hasLock    : 1;      /* bit 2: LOCK前缀 */
    disasm_u8 hasRep     : 1;      /* bit 3: REP前缀 */
    disasm_u8 hasRepne   : 1;      /* bit 4: REPNE前缀 */
    disasm_u8 cacheable  : 1;      /* bit 5: 是否可缓存 */
    disasm_u8 copyBytes  : 1;      /* bit 6: 是否复制原始字节 */
    disasm_u8 hasOpSize  : 1;      /* bit 7: 操作数大小前缀 */
    
    disasm_u8 hasAddrSize : 1;     /* bit 0: 地址大小前缀 */
    disasm_u8 hasRex      : 1;     /* bit 1: REX前缀 */
    disasm_u8 hasVex      : 1;     /* bit 2: VEX前缀 */
    disasm_u8 hasEvex     : 1;     /* bit 3: EVEX前缀 */
    disasm_u8 _flags_reserved : 4; /* bit 4-7: 保留 */

    /* ========== 前缀数据 (10字节) ========== */
    disasm_u8 rex;                  /* REX 字节 / REX byte */
    disasm_u8 segment;              /* 段覆盖前缀 / Segment override */
    disasm_u8 vex[3];               /* VEX 字节 / VEX bytes */
    disasm_u8 evex[4];              /* EVEX 字节 (4字节) / EVEX bytes */

    /* ========== ModRM/SIB 数据字段 (8字节) ========== */
    disasm_u8 modRM;              /* ModRM字节 */
    disasm_u8 mod;                /* Mod字段 */
    disasm_u8 reg;                /* Reg字段 */
    disasm_u8 rm;                 /* R/M字段 */
    disasm_u8 sib;                /* SIB字节 */
    disasm_u8 scale;              /* 比例因子 */
    disasm_u8 index;              /* 索引寄存器 */
    disasm_u8 base;               /* 基址寄存器 */
    
    /* ========== 大小字段 (4字节) ========== */
    disasm_u8 dispSize;           /* 位移大小 */
    disasm_u8 immSize;            /* 立即数大小 */
    disasm_u8 opSize;             /* 操作数大小 */
    disasm_u8 operandCount;       /* 操作数数量 */
    
    /* ========== 属性 (2字节) ========== */
    disasm_u16 attributes;        /* 指令属性 */
} disasm_inst_t;

/* ============================================================================
 * Precomputed Instruction Cache Entry (64 bytes)
 * 预计算指令缓存条目 - 64字节，支持传统前缀/VEX/EVEX
 * ============================================================================
 */

/* 扩展前缀类型 / Extended prefix type */
#define EXT_PREFIX_NONE     0       /* 无扩展前缀 / No extended prefix */
#define EXT_PREFIX_VEX2     2       /* 2字节 VEX / 2-byte VEX */
#define EXT_PREFIX_VEX3     3       /* 3字节 VEX / 3-byte VEX */
#define EXT_PREFIX_EVEX     4       /* 4字节 EVEX / 4-byte EVEX */

/* 可变值大小编码 / Variable size encoding */
#define VAR_SIZE_NONE       0       /* 无 / None */
#define VAR_SIZE_8          1       /* 8位 / 8-bit */
#define VAR_SIZE_16         2       /* 16位 / 16-bit */
#define VAR_SIZE_32         3       /* 32位 / 32-bit */
#define VAR_SIZE_64         4       /* 64位 / 64-bit */
#define VAR_SIZE_128        5       /* 128位 / 128-bit */

/* EVEX 标志位 / EVEX flags */
#define EVEX_Z_FLAG         0x80    /* 零掩码 / Zeroing mask */
#define EVEX_LL_MASK        0x60    /* 向量长度 / Vector length */
#define EVEX_LL_128         0x00    /* 128位 / 128-bit */
#define EVEX_LL_256         0x20    /* 256位 / 256-bit */
#define EVEX_LL_512         0x40    /* 512位 / 512-bit */
#define EVEX_B_FLAG         0x10    /* 广播 / Broadcast */
#define EVEX_V_FLAG         0x08    /* V' 扩展 / V' extension */

/* 预计算条目标志位 / Precomputed entry flags */
#define DISASM_ENTRY_HAS_MODRM      0x00000001
#define DISASM_ENTRY_HAS_SIB        0x00000002
#define DISASM_ENTRY_HAS_DISP       0x00000004
#define DISASM_ENTRY_HAS_IMM        0x00000008
#define DISASM_ENTRY_HAS_VEX        0x00000010
#define DISASM_ENTRY_HAS_EVEX       0x00000020
#define DISASM_ENTRY_HAS_EXT_IMM    0x00000040  /* VEX/EVEX 立即数 / VEX/EVEX immediate */
#define DISASM_ENTRY_HAS_MASK       0x00000080  /* EVEX 掩码 / EVEX mask */
#define DISASM_ENTRY_IS_BROADCAST   0x00000100  /* EVEX 广播 / EVEX broadcast */
#define DISASM_ENTRY_IS_ZEROING     0x00000200  /* EVEX 零掩码 / EVEX zeroing */
#define DISASM_ENTRY_HAS_LOCK       0x00000400
#define DISASM_ENTRY_HAS_REP        0x00000800
#define DISASM_ENTRY_HAS_REPNE      0x00001000
#define DISASM_ENTRY_IS_BRANCH      0x00002000

/* 64位索引键 / 64-bit index key */
/* 格式: [63:56]=前缀类型, [55:48]=前缀/REX, [47:40]=操作码, [39:32]=ModRM, [31:24]=SIB, [23:0]=保留
 * Format: [63:56]=prefix type, [55:48]=prefix/REX, [47:40]=opcode, [39:32]=ModRM, [31:24]=SIB, [23:0]=reserved
 */
typedef disasm_u64 disasm_inst_key_t;

typedef struct {
    /* === 第一缓存行 (32 bytes) === */
    /* 64位索引键 (8 bytes) - 用于快速查找 */
    /* 格式: [63:56]=前缀类型, [55:48]=前缀/REX, [47:40]=操作码, [39:32]=ModRM, [31:24]=SIB, [23:0]=保留 */
    disasm_inst_key_t key;

    /* 操作码和ModRM/SIB (6 bytes) */
    disasm_u8  opcode1;              /* 主操作码 */
    disasm_u8  opcode2;              /* 第二操作码 (0F/0F38/0F3A) */
    disasm_u8  opcode3;              /* 第三操作码 */
    disasm_u8  ext_prefix_type;      /* 扩展前缀类型: 0/2/3/4 */
    disasm_u8  modrm;                /* ModRM 字节 */
    disasm_u8  sib;                  /* SIB 字节 */

    /* 核心信息 (6 bytes) */
    disasm_u8  length;               /* 指令总长度 */
    disasm_u8  prefix_count;         /* 传统前缀数量 */
    disasm_u8  opcode_len;           /* 操作码长度 (1-3) */
    disasm_u8  ext_prefix_len;       /* 扩展前缀长度: 0/2/3/4 */
    disasm_u8  category;             /* 指令类别 */
    disasm_u8  opSize;               /* 操作数大小 */

    /* 可变值位置 (6 bytes) - 紧凑格式 */
    disasm_u8  disp_offset;          /* 位移偏移 */
    disasm_u8  disp_size;            /* 位移大小 */
    disasm_u8  imm_offset;           /* 立即数偏移 */
    disasm_u8  imm_size;             /* 立即数大小 */
    disasm_u8  ext_imm_offset;       /* 扩展立即数偏移 */
    disasm_u8  ext_imm_size;         /* 扩展立即数大小 */

    /* 操作数和标志 (6 bytes) */
    disasm_u8  operandCount;         /* 操作数数量 */
    disasm_u8  reserved1;
    disasm_u16 flags;                /* 标志位 (压缩为16位) */
    disasm_u8  op_type[2];           /* 前两个操作数类型 */

    /* === 第二缓存行 (32 bytes) === */
    /* 操作数详细信息 (16 bytes) */
    struct {
        disasm_u8 reg;               /* 寄存器索引 */
        disasm_u8 flags;             /* 操作数标志 */
        disasm_u8 size;              /* 操作数大小 */
        disasm_u8 reserved;
    } op[4];                         /* 4个操作数 */

    /* EVEX 专用信息 (4 bytes) */
    disasm_u8  evex_byte4;           /* EVEX 第4字节 */
    disasm_u8  evex_vvvv;            /* 源寄存器 */
    disasm_u8  evex_aaa;             /* 掩码寄存器 */
    disasm_u8  evex_flags;           /* z, L'L, b, V' 等 */

    /* 助记符指针 (8 bytes) */
    const char* mnemonic;

    /* 保留 (4 bytes) */
    disasm_u32 reserved2;
} disasm_inst_cache_entry_t;         /* 64 bytes */

/* ============================================================================
 * Context
 * ============================================================================
 */

typedef struct {
    const disasm_u8* code;
    disasm_usize size;
    disasm_usize pos;
    disasm_u64 address;
    disasm_arch_mode_t mode;
} disasm_context_t;

/* ============================================================================
 * Options
 * ============================================================================
 */

typedef struct {
    disasm_syntax_t syntax;
    disasm_bool showAddress;
    disasm_bool showBytes;
    disasm_bool showMnemonic;
    disasm_bool showOperands;
    disasm_bool uppercase;
    disasm_u8 radix;
    disasm_u8 padding;
} disasm_options_t;

/* ============================================================================
 * Callback Data
 * ============================================================================
 */

typedef struct {
    disasm_status_t status;
    disasm_u64 address;
    disasm_usize offset;
    struct disasm_instruction* inst;
    void* userData;
} disasm_callback_data_t;

typedef disasm_bool (*disasm_callback_t)(disasm_callback_data_t* data);

/* ============================================================================
 * Handle
 * ============================================================================
 */

typedef struct {
    disasm_context_t ctx;
    disasm_options_t opts;
    disasm_arch_mode_t mode;
    disasm_u64 baseAddress;
} disasm_handle_t;



/* ============================================================================
 * Category
 * ============================================================================
 */

typedef enum {
    DISASM_CAT_NONE = 0,
    DISASM_CAT_DATA_TRANSFER,
    DISASM_CAT_ARITHMETIC,
    DISASM_CAT_LOGICAL,
    DISASM_CAT_CONTROL_TRANSFER,
    DISASM_CAT_STRING,
    DISASM_CAT_IO,
    DISASM_CAT_FLAG_CONTROL,
    DISASM_CAT_SEGMENT_REGISTER,
    DISASM_CAT_MISC,
    DISASM_CAT_PSEUDO,
    DISASM_CAT_BIT_MANIPULATION,
} disasm_inst_category_t;

/* ============================================================================ * Memory Management * ============================================================================ */

#if DISASM_IS_KERNEL_MODE
    #define DISASM_MEMORY_KERNEL_MODE 1
    // 包含必要的内核头文件
    #include <ntddk.h>
    #define disasm_malloc(size) ExAllocatePool2(POOL_FLAG_NON_PAGED, (size), 'msaD')
    #define disasm_free(ptr) ExFreePool((ptr))
    #define disasm_memset(ptr, val, size) RtlFillMemory((ptr), (size), (val))
    #define disasm_memcpy(dst, src, size) RtlCopyMemory((dst), (src), (size))
#else
    #define DISASM_MEMORY_USER_MODE 1
    #include <stdlib.h>
    #include <string.h>
    #define disasm_malloc(size) malloc((size))
    #define disasm_free(ptr) free((ptr))
    #define disasm_memset(ptr, val, size) memset((ptr), (val), (size))
    #define disasm_memcpy(dst, src, size) memcpy((dst), (src), (size))
#endif
