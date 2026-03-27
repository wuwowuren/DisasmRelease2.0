# DisasmLib 静态库使用指南 / DisasmLib Static Library Usage Guide

## 目录结构 / Directory Structure

```
DisasmRelease/
├── include/              # 头文件目录 / Header files directory
│   ├── DisasmLib.h       # 主 API 头文件 / Main API header
│   ├── DisasmTypes.h     # 类型定义 / Type definitions
│   ├── DisasmEngine.h    # 引擎 API / Engine API
│   ├── Decoder.h         # 解码器 API / Decoder API
│   └── Formatter.h       # 格式化 API / Formatter API
├── lib/                  # 静态库目录 / Static library directory
│   ├── Release/          # Release 版本 / Release version
│   │   └── DisasmLib.lib
│   └── Debug/            # Debug 版本 / Debug version
│       └── DisasmLib.lib
└── examples/             # 示例代码 / Example code
    ├── example_usage.c   # 使用示例 / Usage examples
    └── DisasmExample.vcxproj
```

## 快速开始 / Quick Start

### 1. 包含头文件 / Include Header

```c
#include "DisasmLib.h"
```

### 2. 链接静态库 / Link Static Library

**方法 1: 使用 MSBuild 项目 / Method 1: Using MSBuild Project**

在项目属性中设置 / Set in project properties:
- **附加包含目录 / Additional Include Directories**: `..\include`
- **附加库目录 / Additional Library Directories**: `..\lib\Release`
- **附加依赖项 / Additional Dependencies**: `DisasmLib.lib`
- **预处理器定义 / Preprocessor Definitions**: `DISASM_STATIC_LIB`

**方法 2: 使用命令行编译 / Method 2: Using Command Line**

```cmd
cl.exe your_code.c /I"..\include" /DDISASM_STATIC_LIB /link "..\lib\Release\DisasmLib.lib"
```

### 3. 运行时库匹配 / Runtime Library Matching

确保您的项目使用与 DisasmLib 相同的运行时库:
Make sure your project uses the same runtime library as DisasmLib:

| 配置 / Configuration | 运行时库 / Runtime Library |
|---------------------|--------------------------|
| Debug               | Multi-threaded Debug DLL (/MDd) |
| Release             | Multi-threaded DLL (/MD) |

## API 使用示例 / API Usage Examples

### 快速解码单条指令 / Quick Decode Single Instruction

```c
#include "DisasmLib.h"

void example_decode(void) {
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
        printf("助记符: %s\n", inst.mnemonic);
        printf("长度: %d bytes\n", inst.length);
    }
}
```

### 快速格式化指令 / Quick Format Instruction

```c
void example_format(void) {
    disasm_u8 code[] = { 0x55 };  /* push rbp */

    char buffer[256];
    int len = disasm_quick_decode_format(
        code,
        sizeof(code),
        DISASM_MODE_X64,
        buffer,
        sizeof(buffer)
    );

    if (len > 0) {
        printf("指令: %s\n", buffer);  /* 输出: PUSH RBP */
    }
}
```

### 批量解码代码块 / Batch Decode Code Block

```c
void batch_callback(
    const disasm_inst_t* inst,
    disasm_u64 address,
    void* userData
) {
    char buffer[256];
    disasm_quick_format(inst, buffer, sizeof(buffer));
    printf("0x%llX: %s\n", address, buffer);
}

void example_batch(void) {
    disasm_u8 code[] = {
        0x55,                   /* push rbp */
        0x48, 0x89, 0xE5,       /* mov rbp, rsp */
        0x5D,                   /* pop rbp */
        0xC3                    /* ret */
    };

    disasm_u64 count = disasm_batch_decode(
        code,
        sizeof(code),
        0x140001000,  /* 基地址 */
        DISASM_MODE_X64,
        batch_callback,
        NULL
    );

    printf("解码了 %llu 条指令\n", count);
}
```

### 使用引擎 API / Using Engine API

```c
void example_engine(void) {
    /* 创建引擎 */
    disasm_engine_opts_t opts = disasm_engine_opts_default();
    opts.mode = DISASM_MODE_X64;

    disasm_engine_t engine = disasm_engine_create(&opts);
    if (!engine) {
        return;
    }

    /* 解码指令 */
    disasm_u8 code[] = { 0x31, 0xC0 };  /* xor eax, eax */
    disasm_inst_t inst;

    disasm_status_t status = disasm_disassemble(
        engine,
        code,
        sizeof(code),
        0x140001000,
        &inst
    );

    if (status == DISASM_STATUS_SUCCESS) {
        /* 使用 inst ... */
    }

    /* 清理 */
    disasm_engine_destroy(engine);
}
```

## 主要 API 函数 / Main API Functions

### 快速 API / Quick API

| 函数 / Function | 说明 / Description |
|----------------|-------------------|
| `disasm_quick_decode()` | 快速解码单条指令 / Quick decode single instruction |
| `disasm_quick_format()` | 快速格式化指令 / Quick format instruction |
| `disasm_quick_decode_format()` | 快速解码并格式化 / Quick decode and format |

### 批量 API / Batch API

| 函数 / Function | 说明 / Description |
|----------------|-------------------|
| `disasm_batch_decode()` | 批量解码代码块 / Batch decode code block |

### 工具函数 / Utility Functions

| 函数 / Function | 说明 / Description |
|----------------|-------------------|
| `disasm_get_version()` | 获取库版本 / Get library version |
| `disasm_get_instruction_length()` | 获取指令长度 / Get instruction length |
| `disasm_is_instruction_boundary()` | 检查指令边界 / Check instruction boundary |

## 解码模式 / Decode Modes

| 模式 / Mode | 值 / Value | 说明 / Description |
|------------|-----------|-------------------|
| `DISASM_MODE_X86_16` | 0 | 16 位模式 / 16-bit mode |
| `DISASM_MODE_X86_32` | 1 | 32 位模式 / 32-bit mode |
| `DISASM_MODE_X64` | 2 | 64 位模式 / 64-bit mode |

## 编译静态库 / Build Static Library

### 使用 MSBuild / Using MSBuild

```cmd
MSBuild DisasmLib.vcxproj /p:Configuration=Release /p:Platform=x64
```

### 输出文件 / Output Files

- **Release 版本**: `lib\Release\DisasmLib.lib`
- **Debug 版本**: `lib\Debug\DisasmLib.lib`

## 注意事项 / Notes

1. **运行时库匹配**: 确保使用相同版本的运行时库 (Debug/Release, MT/MD)
2. **预处理器定义**: 必须定义 `DISASM_STATIC_LIB`
3. **头文件顺序**: 建议只包含 `DisasmLib.h`，它会自动包含其他必要的头文件
4. **线程安全**: 所有 API 函数都是线程安全的，可以在多线程环境中使用

## 故障排除 / Troubleshooting

### 链接错误: 无法解析的外部符号 / Link Error: Unresolved External Symbol

确保:
- 正确设置库目录路径
- 添加 `DisasmLib.lib` 到附加依赖项
- 定义 `DISASM_STATIC_LIB` 预处理器宏

### 运行时错误: 找不到 DLL / Runtime Error: DLL Not Found

静态库不需要 DLL。如果出现此错误，说明可能没有定义 `DISASM_STATIC_LIB`。

### 内存访问违规 / Access Violation

确保:
- 传递有效的缓冲区指针
- 缓冲区大小足够
- 解码模式正确 (X86_32/X64)

## 版本历史 / Version History

| 版本 / Version | 日期 / Date | 变更 / Changes |
|---------------|-------------|---------------|
| 1.0.0 | 2026-04 | 初始版本 / Initial release |

## 许可证 / License

MIT License

## 联系方式 / Contact

如有问题或建议，请在 GitHub 上提交 Issue。
For questions or suggestions, please submit an Issue on GitHub.
