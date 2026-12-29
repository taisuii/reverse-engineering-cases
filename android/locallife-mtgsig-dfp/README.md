# 某本地生活 App mtgsig v3.0 与 DFP fingerPrintData 还原

某本地生活 App `com.example.locallife` 12.71.402（versionCode `1200710402`，Generic Android / Android 15 / arm64-v8a）请求头 `mtgsig` 的 12 个字段离线生成，以及 `a7` 对应的 DFP 指纹上报 `POST https://api.example.com/api/dfp` 的 `fingerPrintData` 离线生成。

- DecryptHub 文章：[https://decrypthub.com/p/ai-app-mtgsig-dfp-3e842e](https://decrypthub.com/p/ai-app-mtgsig-dfp-3e842e)
- 本目录：[https://github.com/taisuii/reverse-engineering-cases/tree/main/android/locallife-mtgsig-dfp](https://github.com/taisuii/reverse-engineering-cases/tree/main/android/locallife-mtgsig-dfp)

## 运行

需要 Python 3.10+ 和 `pycryptodome`：

```bash
pip install pycryptodome
python test_request.py
```

实测输出：

```text
HTTP 200 code 0 result_len 178
```

`test_request.py` 会真实请求接口两次：先用抓包样本重放取一个服务端签发的 XID，再生成新的 DFP body + 完整 `mtgsig` 发送正式请求。

## 调用流程

```python
from test_request import Device, URL, post

dev = Device()                    # 加载本机模板：snapshot + inner
dev.bootstrap_xid()               # 取服务端下发 XID，作为 a7
body = dev.make_dfp_body()        # 新 K + 当前 a10 + 刷新 inner + seg1/seg2
sig = dev.sign("POST", URL, body) # 生成完整 12 字段 mtgsig
status, resp = post(body, sig)
```

对应关系：

- `Device.snapshot`：从真机抓包提取的 `a1/a3/a8/a10` 与 `a5/a9` 环境 JSON 快照（`samples/device_template.json`）
- `Device.inner`：169 个 `m20..m327` TLV 字段的 DFP inner（`samples/inner_envelope.bin`）
- `Device.bootstrap_xid()`：用 `samples/bootstrap_body.bin` + 最小头重放取 `data.result`，之后写入 `a7`
- `make_dfp_body()`：`a10` 当前时间派生；`inner` 刷新 `m150/m315/m324`；`seg2` 变体由 `a10` 中数 `%3` 决定；随机 16 字节 `K` 做 `seg1` RSA-1024
- `sign()`：`offline_sign.sign_offline` 生成完整 `mtgsig`（`a0,a1,a3,a4,a5,a6,a7,a8,a9,a10,x0,a2`）

## 算法

### 1. mtgsig

| 字段 | 生成 |
|---|---|
| `a0/a3/a6/x0` | `"3.0"` / `26` / `0` / `1` |
| `a1/a8` | 本机 UUID / localdfpid，来自模板快照 |
| `a4` | 当前 Unix 秒 |
| `a5` | `base64(custom_RC4_native_deflate(J))`；key 为 `(a1 + str(a3) + str(a4)) XOR MASK`，自定义 RC4 KSA `j += S[i] + K[i%len(K)] + i` |
| `a9` | `S = "%08x" % CRC32(deflate(P))`；`ct = CBC_PKCS7(P, (S+"MXMYBS@H") XOR MASK, IV="0102030405060708")`；`a9 = S + base64(ct)`；CBC 有三套等价实现：`aes_cbc` / `custom_b4` / `custom_bc` |
| `a10` | `"6,<n>,1.1.1"`，`srand(time(0))` → bionic `rand() % 254 + 1` |
| `a7` | `"1:" + base64url(37B 固定头 + 95B XID 体)`，服务端签发的缓存 XID（不本地生成） |
| `a2` | `SC = HMAC-SHA1(key36, msg)`；`T1 = AES-128-ECB(K2, SC[:16])`；按固定 `C_HALF1/K_HALF2/MASKS` 混合 `SC[:8]/T1[:8]/b2` 得 16B hex；`key36 = BASE XOR (a10_n & 0xff)` |

`msg = METHOD + " " + path + " " + sorted_query + (非 GET 的 body) + compact_json(fields_without_a2)`。

<details>
<summary>固定常量</summary>

```text
MASK = b28abb58702b4dabdc3a23ea96333069
K2   = 4a3268447037444d5035596f34774731
HMAC_KEY_BASE = 7b2b010d2071505514557b59604458530e04440e2227494354515e380c5a7e5e172e1810
```

</details>

### 2. DFP fingerPrintData

```text
inner（169 字段 TLV，MTG envelope）
  → zlib deflate
  → seg2 = CBC_PKCS7(variant, K, IV="0102030405060708", inner)
           variant 由 mtgsig.a10 中间数 n%3 决定：
           2 → aes_cbc；1 → custom_b4；0 → custom_bc
  → seg1 = RSA-1024(K XOR MASK, e=65537, RSA_N) 128B
  → fingerPrintData = base64(seg1) + base64(seg2)
  → 外层 TLV：fingerPrintData / encryptVersion="3" / src="0"
```

`RSA_N` 与完整实现见 `dfp_offline.py`；外层解码/重编码见 `ristretto_tlv.py`。

## 文件

```text
offline_sign.py      # a5/a9/a2/a10 生成与 mtgsig 组装
a2_model.py          # HMAC-SHA1/白盒 AES/混合公式
a9_cipher.py         # a9 三套等价 CBC 实现（AES/custom_b4/custom_bc）
dfp_offline.py       # DFP inner 刷新、seg1 RSA、seg2 CBC、外层 body
ristretto_tlv.py     # MTG TLV 解码/重编码
test_request.py      # Device 类 + 可真实发送的测试脚本
samples/
  device_template.json  # 本机 Generic 抓包快照（a1/a3/a8/a10 与 a5/a9 环境 JSON）
  inner_envelope.bin    # 本机 DFP inner 模板
  bootstrap_body.bin    # 用于取初始 XID 的抓包 DFP body
```

## 边界

- 设备模板全部来自同一台 Generic Android 真机；`Device` 是加载该模板并轮换会话状态，不是伪造一台任意新设备。
- `m150/m315` 按当前时间刷新；`m324` 按 34 字符 ASCII hex 格式（`16B.hex() + "00"`）刷新。它们的真实 native 生成函数未逐一追到。
- `a7` 是服务端下发 XID；`test_request.py` 的 bootstrap 用抓包样本重放取新鲜 XID，正式请求使用完整离线 `mtgsig`。
- 服务端响应 `b50Chunk` 的消费方未确认；响应 JSON 首次写入 `xid_id` 的精确 native 函数未单独 hook。
- `mtgsig` 的 `a5/a9` 环境 JSON 快照与 `a1/a8/a10` 来自同一台真机抓包；`a9` 三变体运行时选择规则、VMP 字节码级全量语义尚未逐条件确认。
- `a2` 混合使用的是签名时的实时调用计数 `b2`；并发请求下 a5 环境 JSON 里的 `b2` 可能滞后（实测 61 条中 12 条偏移 -1/+1/+5），需要时用 `offline_sign.sign_offline(..., a2_b2=...)` 单独指定。`a2` 输出 `out[8]/out[13]` 的两个固定 bit 已按 12.71.402 真机抓包修正（见 `a2_model.py`）。
