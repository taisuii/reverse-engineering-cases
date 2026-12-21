# Southwest Shape `ee30zvqlwf-*` 纯算还原（bundle2）

Southwest 登录接口 `POST /api/security/v4/security/token` 的 Shape 反爬签名，纯 Python 复现生成，不运行浏览器 JS。

- DecryptHub 文章：https://decrypthub.com/p/southwest-shape-ee30zvqlwf-jsvmp-webassembly-1cbda8
- DecryptHub 站点：https://decrypthub.com
- WDH（WebDecryptHub，MIT）：https://github.com/decrypthub/WebDecryptHub
- 本目录：https://github.com/taisuii/reverse-engineering-cases/tree/main/web/southwest-shape-ee30

## 运行

只依赖 Python 标准库。

```bash
python generate_headers.py samples/event.example.json --json
```

`event.example.json` 是结构示例，实际运行需替换为当次页面捕获的签名事件（`type` + `detail`）。`generate_headers.py` 也支持直接传 Playwright/抓包保存的事件数组，会自动挑 `detail` 末项包含 `swa-common` 的事件。

输入（bundle2，事件类型 `NloRzUVRl`）：

```text
detail[0]  88 字符令牌（= ee30zvqlwf-f）
detail[1]  65 字符 challenge
detail[2]  []
detail[3]  8×u32
detail[4]  nonce
detail[5]  nonce
detail[6]  []
detail[7]  undefined（JSON 用 {"__u":1} 占位）
detail[8]  swa-common.js URL
```

输出：

```text
ee30zvqlwf-{f,b,c,d,z,a}
```

## 对应构建

| 项 | 值 |
|---|---|
| 文件 | `swa-common.js`（bundle2） |
| 大小 / SHA-256 | 409337B / `b187bda1b3b10e8074e77a28477849719d7147c38fd2de65cbdd5350cee0b8f2` |
| IIFE / 事件 | `function g(Dg,c,U,A)` / `NloRzUVRl` |
| VM 参数 | `BASE=178759, ROW=474, f64基址=177319` |
| 规模 | handler 202 个（0..201），伪操作 35 个（202..236），字符串表 1487，闭包元数据 648 |
| 处理 | 150 个 handler 复用，52 个单独移植（`custom2.py`） |

`swa-common.js` 模板会轮换：bundle1（`IMgDCWXTG`，198 handler）、bundle2（`NloRzUVRl`，202 handler）、bundle3（`boHbjOQuO`，203 handler，约 63 个 handler 语义不同）。本目录只对应已线上验证的 bundle2；其他构建按文章里的移植流程处理。

## 分析流程

1. WDH 抓 token 请求，确认 400 `invalid_grant`（过 Shape）与 403 `403050700`（反爬拒绝）的判读；
2. `break_on_xhr` 断在 token 接口，沿调用栈定位 `swa-common.js` 的 fetch 拦截器；
3. 监控 `dispatchEvent` 拿到签名事件 `detail`；WDH 搜索/保存脚本；
4. 静态抽取字符串表、闭包元数据、handler 数组、两个 WASM 模块、183499B 程序镜像；
5. `wasm2c` 转 `mod01` 为 C，提取 opcode 长度/立即数/伪操作语义；
6. Node 沙箱跑真实 bundle 做 oracle，给 handler 打 `id|imms|stacklen|top3` trace，与 Python 逐条对比修复宿主语义差异；
7. Python 重写字节码解释器（栈、槽环境、闭包、宿主对象），按事件 detail 生成六个头；
8. fresh 会话 + 同代理出口线上验证：Python 头 400 `invalid_grant`，改坏 `f` → 403 `403050700`。

`b` 校验：`s=f+a`，16 位大端字步长 2，`h=(h*31+w) & 0xFFFFFFFF`，有符号 int32 转 base36（奇数长度末字符按高字节）。

## 目录

```text
generate_headers.py            # CLI：事件 JSON -> ee30 六头
vm_bundle2/
  vmpy4.py                     # 纯 Python JSVMP 解释器
  sign2.py                     # 启动 VM、投喂事件、读取 headers
  new_custom.py / custom2.py   # handler Python 实现
  program.bin                  # 初始内存镜像
  G.json / Lh.json             # 字符串表 / 闭包元数据
  opcodes.json                 # opcode 长度与立即数布局
  hmap1.json / hmap2.json      # handler 映射
  qobj_src.txt                 # IIFE 源码（toString 用）
tools/
  bundle2_extract.py           # 抽取表/handler/程序/wasm（分析脚本，路径按需修改）
  bundle2_extract_wasm.py      # 单独抽 wasm/程序镜像
  gen_opcodes2.py              # mod01.c -> opcodes2.json
  match_b2.py                  # bundle2 -> bundle1 handler 规范化匹配
  build_vmpy4.py               # 组装 vmpy4.py 与运行数据
  pseudo_block2.txt            # 伪操作 Python 实现块
samples/
  event.example.json           # 事件结构示例（占位值）
```

`tools/` 保留了分析时实际使用的脚本，里面有原始工作路径与分析文件名，复现新构建时先改路径再运行；运行时（`generate_headers.py` + `vm_bundle2/`）可直接运行。

## 限制

- 输入依赖页面捕获的挑战事件 `detail` 与会话 Cookie；旧 Cookie/旧头重放一般 403；
- `a` 是环境指纹负载，长度随环境输入变化（真实 Chrome ~5992、Node 2520、Python 桩 1751），`b` 随 `f+a` 变化；
- 线上验证用假账号密码，400 `invalid_grant` 表示 Shape 通过，不代表登录成功；
- 不包含任何代理凭据、Cookie、私钥或真实会话样本。
