# Reverse Engineering Cases

逆向分析案例合集：每个案例包含分析文章（DecryptHub）与可复现的测试代码/数据。

## 案例目录

| 日期 | 案例 | 类型 | 文章 | 代码 |
|---|---|---|---|---|
| 2026-12-21 | Southwest Shape `ee30zvqlwf-*` 纯算还原 | Web / JSVMP / WebAssembly | [DecryptHub](https://decrypthub.cn/p/southwest-shape-ee30zvqlwf-jsvmp-webassembly-1cbda8) | [`cases/southwest-shape-ee30`](cases/southwest-shape-ee30/) |

## 目录规范

```text
cases/<case-slug>/
├── README.md          # 案例说明、运行方式、验证与限制
├── generate_headers.py# 或 src/：可运行入口
├── vm_bundle2/        # 运行时与必要的数据文件
├── tools/             # 抽取、匹配、构建等分析过程脚本
└── samples/           # 输入示例（不含凭据/会话）
```

新增案例时：

1. 在 `cases/` 下新建 `<case-slug>/` 目录，放 README、运行入口、必要数据和分析脚本；
2. 在根 README 的案例目录表里加一行，文章链到 DecryptHub，代码链到目录；
3. 不提交代理配置、Cookie、私钥、账号密码或真实会话样本。

## 相关链接

- WDH（WebDecryptHub，MIT）：https://github.com/decrypthub/WebDecryptHub
- DecryptHub：https://decrypthub.cn

仅用于安全研究与学习。
