# 快手 App `sig` / `__NS_sig3` 签名还原

快手 App `com.smile.gifmaker` 14.11.30.51813（versionCode 51813）主 API `*.ksapisrv.com/rest/...` 的请求签名 `sig`（32 hex）与 `__NS_sig3`（48 hex）纯 Python 离线复现。只用 Python 标准库，不运行 App、不依赖动态库。

- DecryptHub 文章：[https://decrypthub.com/p/ai-app-sig-ns-sig3-2ede00](https://decrypthub.com/p/ai-app-sig-ns-sig3-2ede00)
- DecryptHub 站点：[https://decrypthub.com](https://decrypthub.com)
- 本目录：[https://github.com/taisuii/reverse-engineering-cases/tree/main/android/shortvideo-sign-sig3](https://github.com/taisuii/reverse-engineering-cases/tree/main/android/shortvideo-sign-sig3)

## 运行

要求 Python 3.10+。

```bash
python sig_offline.py --selftest     # 3/3 留存样本（分析时 12 条真机样本）
python sig3_offline.py --selftest    # 20/20 真机样本
python verify_live.py                 # 离线核对抓包请求的 sig 与 sig3 hash
python verify_live.py --live          # 从本机重放请求并跑对照（会真实请求接口）
```

仓库内运行输出：

```text
PASS capture 892124 len=1884 sig=d61fcc2457f262ce857c95a15d452067 want=d61fcc2457f262ce857c95a15d452067
PASS capture 892128 len=530 sig=187d0fa15e6c2cccadcdb7bdaf28e0d7 want=187d0fa15e6c2cccadcdb7bdaf28e0d7
PASS capture live-894204 len=1883 sig=aadd850e33d48b08c72e88c93c309e0e want=aadd850e33d48b08c72e88c93c309e0e

selftest: 20/20 OK

plaintext len: 1883
sig: aadd850e33d48b08c72e88c93c309e0e (captured aadd850e33d48b08c72e88c93c309e0e) OK
calc_hash(path+sig): fd294218 (captured sig3 hash fd294218) OK
```

离线生成 `__NS_sig3`：

```bash
python sig3_offline.py --path '/rest/n/feed/photo/info' --sig <32位sig>
# 输出 48 位 hex，直接替换 URL query 里的 __NS_sig3
```

```python
import sig3_offline
sig3 = sig3_offline.build_sig3(("/rest/n/feed/photo/info" + sig).encode(),
                                seed=0x12345678, counter=1, time_sec=int(time.time()))
```

## 算法要点

- `sig = MD5(plaintext + "382700b563f4")`。`plaintext`：取 URL query 参数（form 请求合并 form body），过滤 `__NS` 前缀，按 Java `String.compareTo` 排序，每项拼 `key=value` 后直接首尾相接（无 `&`）。盐 `382700b563f4` 在 `libcore.so` 里由 8 轮分组解密得到。
- `__NS_sig3 = hex(24B blob)`，输入是 `KSecurity.atlasSign(path + sig)` → `JNICLibrary.doCommandNative(0x28b2, args)`。blob = `"AQ"` + u16 version(0x27) + u32 seed + u32 counter + u32 hash + u32 unix_sec + flags(0x00) + 0x0d + 0x00 + checksum；`checksum = (-sum(blob[:23])) & 0xff`，再对 `blob[i] ^= checksum ^ i`（i<23）。
- `hash = CRC32(hash2(hash1(input)))`：hash1 = 前缀块 b5/b6 的 SHA-256 变体；hash2 = PKCS#7 补齐到 48B 后每 16B 块做 9 轮置换+4 张 T 表异或，再置换 + 16 个 S 盒；表数据（T 0x24000 + S 0xa000 + b5 + b6 = 188544B）内嵌在 `sig3_offline.py`。
- `seed` = 进程加载 `libkwsgmain.so` 时 `srand(time(NULL)); rand()+1`；`counter` = 进程内 0x28b2 调用计数；`time` = `gettimeofday` 秒。三者是客户端状态量，服务端无法验证，离线可任取。

## 验证结果

1. `sig`：12 条真机 `CPU.getClock` 样本全部满足 `MD5(plaintext + "382700b563f4")`，仓库留存 3 条完整明文样本。
2. `__NS_sig3`：20 条真机样本（短输入 oracle、真实请求 `path+sig`、同输入连续调用、重启后新进程）全部通过；Unicorn 仿真 `FUN_001218d0` / `FUN_00126320` 与 Python 逐字节一致。
3. 真实请求重放（`samples/live_verify_result.json`，请求在 `samples/live_request_894204.json`）：

| 用例 | 响应 |
|---|---|
| 原始抓包请求 | HTTP 200 `{"result":1,...}` |
| `__NS_sig3` 换成离线 `build_sig3(path+sig, seed=0x12345678, counter=1, time=now)` | HTTP 200 `result:1` |
| `__NS_sig3` 换成默认 seed（按当前时间模拟 glibc rand）+ counter=1 + time=now | HTTP 200 `result:1` |
| 篡改 sig3 末位 / 篡改 blob 内 hash / 篡改 `sig` / 删除 `__NS_sig3` | `{"result":50,"error_msg":"签名验证失败"}` |

## 目录

```text
sig_offline.py            # sig 离线计算 + selftest
sig3_offline.py           # __NS_sig3 离线计算（内嵌表数据）+ selftest
verify_live.py             # 抓包请求的离线核对与线上重放对照
diagrams/                  # 文章用结构图/流程图（fig1–fig6 PNG）
tools/
  emu_native.py              # Unicorn ARM64 仿真器（校验 hash1/hash2，需自备 libkwsgmain.so）
samples/
  sig_samples.json         # 3 条 sig 样本（plaintext + sig）
  sig3_samples.json        # 20 条 sig3 样本
  live_request_894204.json # 抓到的真实请求（URL + URL-encoded body）
  live_verify_result.json  # 7 组重放对照结果
```

`tools/emu_native.py` 需要从设备/APK 提取的 `libkwsgmain.so`（放在本目录或设环境变量 `KWSG_SO`），仓库不分发 App 的 so 文件。

## 限制

- `__NS_xfalcon` 尚未还原（`libksxgs.so`，XGS native，输出 = 165 字符 base64 常量 + `$TE_` + 90 hex）；`verify_live.py --live` 重放时沿用抓包里的 `__NS_xfalcon` 原值，`sig` 与 `__NS_sig3` 是脱机算的。
- `__NStokensig` 只在登录态出现（`SHA256(sig + tokenSalt)`），本次未登录未出现，未做运行时验证。
- 表数据与前缀块对应 v14.11.30.51813；换版本需从新进程内存重新 dump 并重跑 selftest。
- 抓包请求里的 `photoAcceptTime` 等字段是抓包当时的值，重放时未改写；接口本身返回 `result:1` 说明签名校验通过。
