# 某购物 App 10.70.20 `libsgmainso.so` 签名与设备注册纯算法还原

某购物 App（Android 10.70.20 / SG 6.8.261102）MTOP 请求签名 `x-sign`、`x-mini-wua`、`x-sgext`、长 WUA（`wua`）与 `x-gst` 的纯 Python 实现，以及设备注册与持久化材料提取工具。核心算法与离线自检只依赖 Python 标准库（内置纯 Python DES / AES-128），不依赖原厂 `.so`、unidbg 或 RPC。

- DecryptHub 文章：[https://decrypthub.com/p/app-10-70-20-66c51a](https://decrypthub.com/p/app-10-70-20-66c51a)
- 本目录：[https://github.com/taisuii/reverse-engineering-cases/tree/main/android/shopping-xsign-wua](https://github.com/taisuii/reverse-engineering-cases/tree/main/android/shopping-xsign-wua)
- 分析工具 ADH（AndroidDecryptHub，MIT）：[https://github.com/decrypthub/AndroidDecryptHub](https://github.com/decrypthub/AndroidDecryptHub)

> 脱敏说明：仓库内仅提供合成占位模板 `samples/device_ctx.example.json`，不含目标包名、线上域名、真实 `appKey`、真机 `UTDID` / `device_id` / `EEID` / `x-umt` / `wua_uuid` 或任何登录凭据。

## 运行

要求 Python 3.10+（离线自检零第三方依赖；如需真实发包可额外安装 `requests`）：

```bash
python verify_offline.py
```

预期输出：

```text
[PASS] pure-Python DES NIST KAT
[PASS] pure-Python AES-128 NIST KAT
[PASS] INPUT 22-field formula (lowercase api, md5(data), use_wua extra '&')
[PASS] ordinary mode x-mini-wua(281c/EEID+ext)/x-sgext(22f)/x-sign/x-gst: 8/8
[PASS] WUA mode (len=285, EEID=98B) + WUA-mode x-sign positive/negative verify
[PASS] virtual device context synthesis + full WUA signing verify
ALL PASS
```

### 离线生成一组完整签名参数

```python
from pure_xgen import PureXGen

gen = PureXGen("samples/device_ctx.example.json")
req = gen.generate(
    api="mtop.sys.newdeviceid",
    v="4.0",
    data='{"new_device":"true"}',
    include_eeid=True,
    include_wua=True,
)
print(req["tokens"]["x-sign"], len(req["tokens"]["x-mini-wua"]), req["wua"][:16])
```

### 合成虚拟设备与从真机提取持久化材料

```bash
# 仅离线生成一套虚拟设备 ctx（新 utdid / 98B EEID / wua_uuid / 可选 x_umt）
python virtual_device.py --out local_virt_ctx.json --fresh-umid

# 从已 root 自有测试机只读提取 Alvin2 / MtopConfigStore / .uu212 / .4jjd 持久化材料
python extract_device_ctx.py --pkg <TARGET_PKG> --serial <ADB_SERIAL> --out local_ctx.json
```

## 算法要点

| 参数 | 长度 | 核心流程 |
|---|---|---|
| `INPUT` | 变长 ASCII | 22 字段 `&` 拼接（`api` 小写、带 `md5hex(data)`，`use_wua=True` 时空 `extdata` 多一个 `&`） |
| `x-mini-wua` | 101 / 229 / 281c | 14B 头 + 5 TLV（98B EEID / `bool7` / `nib11` / `fixed32` / 40B `ext`）→ `[5:]` 交替 XOR → 按 `len-2` 对齐补 `1..7B` → 第 `j=buf[0]%n` 块 XOR `buf[0]`、其余 DES-ECB(`639d7z1a`) → `"a"+b64` |
| `x-sgext` | 变长 Base64 | 13B 魔数 + 45 项 `head`（`head[2]=L`）+ 22 个动态字段（含 `field 14` 多时间戳平移）→ 交替 XOR → `[0x24, 0x14, k_odd, k_even]` + b64 |
| `wua` | 285 / 305c | 98B EEID + 22B 头 + 微秒戳/计数/环境尾 → 交替 XOR + `62 7b 1d` → `00000002` + zlib → `key=iv=md5(wua_uuid).hexdigest()[:16]` AES-128-CBC-PKCS7 → `"FKr2_"+b64` |
| `x-sign` | 102c | 113B `M`（`MD5(INPUT&xmw&&xsg)` 或 WUA 模式 `MD5(INPUT&xmw&wua&xsg)` + 41B 常量 + `u32le(L)` + 43B 含 24B `x-umt` + 9B 尾）→ `t65 = SHA1(M)[1:10] + M[57:113]` → 周期 2 XOR → `"azYBCM007x"+b64(69B)` |
| `x-gst` | 60c (44B) | `head2(h0^h1=0x0c)` + 40B PRNG 随机体 + `tail2(t0^t1=0x0d)` → b64（不进 `x-sign`） |

## 文件说明

```text
pure_xgen.py              # 统一纯 Python 生成器（x-mini-wua / x-sgext / x-sign / wua / x-gst）
input_builder.py          # MTOP 22 字段 INPUT 构造
xminiwua_codec.py         # x-mini-wua 容器与 TLV 编解码
xsgext_codec.py           # x-sgext 容器与 22 动态字段编解码
xsign_codec.py            # x-sign 两段 Base64 编解码与验签等价自检
wua_long.py               # 长 WUA (FKr2_) 编解码与生成
des_pure.py / aes_pure.py # 纯 Python DES-ECB 与 AES-128-CBC-PKCS7
virtual_device.py         # 虚拟设备上下文生成器（支持可选在线注册/验证）
extract_device_ctx.py     # 设备持久化文件（Alvin2 / MtopConfigStore / .4jjd / .uu212）提取器
verify_offline.py         # 离线自检入口（零第三方依赖）
samples/
  device_ctx.example.json # 脱敏占位配置模板（不含任何真机身份材料）
```

## 边界与限制

- 本目录不分发目标 App 的 `.apk`、`.dex` 或 `libsgmainso.so`。
- `x-sgext` 内 `28/31/32/34/14` 高熵字节在强风控登录态接口中的校验逻辑、`x-mini-wua` 内 `bool7/nib11` 位图动态规则，以及 DFP 上报密文 `body` 的内部编码尚未逐字节还原。
- 仅用于安全研究与学习。

本文/本仓库仅展示研究逆向分析学习过程，如有侵权请邮件联系decrypthubsupport@gmail.com删除
