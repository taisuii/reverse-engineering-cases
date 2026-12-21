# 某航司网站 Shape `ee30zvqlwf-*` 纯算还原（bundle2）

某航司网站登录接口 `POST /api/security/v4/security/token` 的 Shape 反爬签名，纯 Python 复现生成，不运行浏览器 JS。输入是当次会话下载的 `swa-common.js`（抽成程序镜像和表）与页面派发的挑战事件 `detail`；Cookie 用于发请求时保持同一会话。

- DecryptHub 文章：[https://decrypthub.com/p/southwest-shape-ee30zvqlwf-jsvmp-webassembly-1cbda8](https://decrypthub.com/p/southwest-shape-ee30zvqlwf-jsvmp-webassembly-1cbda8)
- WDH（WebDecryptHub，MIT）：[https://github.com/decrypthub/WebDecryptHub](https://github.com/decrypthub/WebDecryptHub)
- 本目录：[https://github.com/taisuii/reverse-engineering-cases/tree/main/web/airline-shape-ee30](https://github.com/taisuii/reverse-engineering-cases/tree/main/web/airline-shape-ee30)

## 运行

只依赖 Python 标准库。

```bash
python generate_headers.py samples/event.example.json --json
```

`event.example.json` 是结构示例，实际运行需替换为当次页面捕获的签名事件（`type` + `detail`）。`generate_headers.py` 也支持直接传 Playwright/抓包保存的事件数组，会自动挑 `detail` 末项包含 `swa-common` 的事件。

仓库内的 `vm_bundle2/program.bin` 等数据从 fresh4 会话下载的 bundle2 抽取；`c/d/z` 来自该次下载内嵌的会话数据，不随 `detail` 变（`c` 含页面加载时间戳）。换会话/换构建时，需要从该次下载的 `swa-common.js` 重新抽取程序镜像和表，旧镜像只会输出旧的 `c/d`。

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
7. Python 重写字节码解释器（栈、槽环境、闭包、宿主对象），用抽取的 bundle 数据 + 事件 detail 生成六个头；
8. fresh4 会话（同一次页面加载的事件与 Cookie）+ 同代理出口线上验证：Python 头 400 `invalid_grant`，改坏 `f` → 403 `403050700`。

`b` 校验：`s=f+a`，每 2 个字符组成 `w=(ord(s[i])<<16)|ord(s[i+1])`（奇数长度末字符放高 8 位），`h=(h*31+w) & 0xFFFFFFFF`，有符号 int32 转 base36。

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
  node_oracle/
    dual_base.mjs              # node:vm 沙箱（DOM/Headers/Request/fetch 桩、固定时钟与随机源）
    run_b2_oracle.mjs          # 跑真实 bundle2：DI trace + 事件监听 + fetch 头采集
  bundle2_extract.py           # 抽取表/handler/程序/wasm（分析脚本，路径按需修改）
  bundle2_extract_wasm.py      # 单独抽 wasm/程序镜像
  gen_opcodes2.py              # mod01.c -> opcodes2.json
  match_b2.py                  # bundle2 -> bundle1 handler 规范化匹配
  build_vmpy4.py               # 组装 vmpy4.py 与运行数据
  pseudo_block2.txt            # 伪操作 Python 实现块
samples/
  event.example.json           # 事件结构示例（占位值）
diagrams/
  fig1-overview.png            # 分析流程总览
  fig2-event-flow.png          # 签名事件到六个头
  fig3-vm-structure.png        # 两模块 VMP 与主循环
  fig4-trace-align.png         # Node oracle 轨迹对齐
  fig5-validation.png          # 线上验证矩阵
```

运行时（`generate_headers.py` + `vm_bundle2/`）可直接运行。Node oracle 也可直接运行，需要自备该次构建的 `swa-common.js` 与事件 JSON：

```bash
node tools/node_oracle/run_b2_oracle.mjs <swa-common.js> <events.json> <outdir>
```

输出 `node_b2_boot_trace.json` / `node_b2_trace_listener.json` / `node_b2_trace_fetch.json` / `node_b2_fetch_calls.json`，其中 `node_b2_fetch_calls.json` 里的 `ee30zvqlwf-*` 头可与 Python 输出逐字节对照。

`tools/` 其余抽取/匹配脚本是分析时实际脚本的留存，路径和依赖（如 `fingerprint_lf.py`、bundle1 的 LF JSON、`mod01.c`）按当时临时工作目录写死且未随仓库分发，不能直接运行。

## 限制

- 输入依赖该次会话下载的 bundle 数据、页面捕获的挑战事件 `detail` 与会话 Cookie；旧 Cookie/旧头重放一般 403；
- `a` 是环境指纹 + 事件数据负载，长度随环境和事件内容变化（Chrome 抓包 5992–7471、Node 2520、Python 桩 527–1751），`b` 随 `f+a` 变化；`c/d/z` 来自该次下载 bundle 内嵌的会话数据，不随 `detail` 变；`a` 由固定 mock 环境生成（固定时钟、随机种子与 mock 指纹），线上 400 说明服务端接受该指纹；
- 线上验证用假账号密码，400 `invalid_grant` 表示 Shape 通过，不代表登录成功；
- 不包含任何代理凭据、Cookie、私钥或真实会话样本。

本文/本仓库仅展示研究逆向分析学习过程，如有侵权请邮件联系decrypthubsupport@gmail.com删除
