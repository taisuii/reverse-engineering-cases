# 某购物 App `jdgs` 签名还原（App）

某购物 App `<bundle-id>` 16.2.50（build 171288，`<ua-tag>`）的 `jdgs` 请求头纯 Python 离线复现。只用 Python 标准库，不运行 App、不依赖动态库。

- DecryptHub 文章：https://decrypthub.com/p/app-jdgs-545150
- DecryptHub 站点：https://decrypthub.com
- 本目录：https://github.com/taisuii/reverse-engineering-cases/tree/main/ios/shopping-jdgs

## 运行

要求 Python 3.10+。

```bash
python -I jdgs_repro.py
```

仓库内运行输出：

```text
Full-chain samples verified: 0
Public oracle samples b5 verified: 15
Synthetic b4/b6 roundtrip verified: True
```

说明：`samples/oracle_samples.json` 保留了 15 组真机 oracle 的 URL/body/b5 等脱敏样本，可直接验证 b5；完整的 b4/b6 全链路验证需要当时抓取的事件（含设备环境字段），未放入仓库。脚本在本地存在完整抓包事件时会额外验证 b4/b6（`Full-chain samples verified: 15`），否则用占位环境跑一次合成 b4/b6 往返校验。

离线生成新 `jdgs`：

```python
import json, time
import jdgs_repro as J

env = {
    "e1": "<eid>", "e2": "<device-fingerprint>", "e4": "<lid>",
    "e5": "<umidT>", "e6": "<e6-b64>",
}
sig = J.build_signature(
    "https://api.example.com/client.action?functionId=start",
    b'{"deviceLevel":"3"}', int(time.time() * 1000), env,
    "application/x-www-form-urlencoded", "POST", False,
)
print(json.dumps(sig, separators=(",", ":")))
```

`env` 的 5 个字段可从任意一次真机 `jdgs` 的 `b4` 解密结果获得：
`e1`=`_eid`、`e2`=设备指纹、`e4`=`_lid`、`e5`=`_umidT`、`e6`=每进程固定 16B base64。

## 算法要点

- 字段：`b1` AppKey、`b2` SDK 版本 `3.0.69_1`、`b3` 协议版本 `3.0`、`b4` 设备环境密文、`b5` 请求签名、`b6` 整体校验、`b7` 毫秒时间戳；最终 JSON 字段序 `b1,b2,b3,b4,b5,b7,b6`。
- `b5 = hex(T(HMAC_SHA256(KEY36, F2(MD5(canon)))))`
- `b6 = hex(T(HMAC_SHA256(KEY36, F2(MD5(P)))))`，`P` 为去掉 `b6` 的前缀 JSON
- `b4 = base64(RC4(K20, zlib(env_json)))`，`K20[i] = LE8(b7)[i % 8] ^ C20[i]`；zlib 头强制为 `78 9c`
- 空 body 特例：不追加 sha256，也没有 `=&`，结果 `"<METHOD> <PATH> <canonical_query>"`
- 常量与 `F2`/`T` 映射见 `jdgs_repro.py` 与 DecryptHub 文章

## 验证结果

1. **真机 oracle 全链路**：15/15 组样本（常规 + 边界，涵盖空 body、form、query 排序、uppercaseBD）的 canonical/b5/b6/b4 解密重加密全部一致；`e3 - b7` 的分布在 ±65536ms 内。
2. **真实 App 请求**：`hook_method` 抓到的 `signWithUrlString:...` 入参与网络请求 `jdgs` 头一致；普通 `api.example.com` 接口的签名体是 form 参数 `body` 解码后的 JSON，登录 `wlogin/applogin` 则是对整段 HTTP form body 取 SHA256。
3. **登录请求**：`POST https://login.example.com/cgi-bin/wlogin/applogin`（Host 头 `login.example.com`，实际连 IP `<redacted-ip>`）带完整 `jdgs`；离线 `compute_b5` 与抓到的 `b5` 一致，规范串为 `POST /cgi-bin/wlogin/applogin <sha256(entire_form_body)>=`。
4. **强校验接口 `wsgw_bypass`**：登录流程中的 `api.example.com/client.action?functionId=wsgw_bypass` 实测会校验 b5：

| jdgs 变体 | HTTP | 业务响应 |
|---|---|---|
| 原始 jdgs | 200 | `code: 0` 正常响应（99B） |
| 随机 b5，b6 不改 | 200 | `{"code":"600","echo":"signature verification failed"}`（53B） |
| 随机 b5，按算法重算 b6 | 200 | `{"code":"600","echo":"signature verification failed"}`（53B） |
| 删除 jdgs 头 | 200 | `code: 0` 正常响应（100B） |

脱敏结果见 [`samples/strong_verify_results.json`](samples/strong_verify_results.json)。

## 目录

```text
jdgs_repro.py                 # 纯算法 + 自测入口
samples/
  oracle_samples.json                # 15 组脱敏 oracle 样本（URL/body/b5/b6/b7）
  strong_verify_results.json     # 登录与 wsgw_bypass 对照结果摘要
```

## 限制

- `wsgw_bypass` 只在请求带 `jdgs` 时验签；删除 `jdgs` 头仍返回 `code:0`，不是强制拦截型接口，但可作为 b5 验签 oracle。
- `wsgw_bypass` 的原始 b5 尚未用“最终 URL + 解码后的 body 参数”复算对上，signer 实际传入的 URL/bodyData 待 hook 确认；登录 `wlogin/applogin` 响应为加密信封，HTTP 层无法判断内部错误码。
- `e2` 设备指纹的动态段、`e6` 的精确来源、`e3` 抖动的随机数生成方式、`KEY36`/`C20` 的编译期/配置来源、`e4` 的进程级重生时机未完全展开。
- 样本不包含任何 Cookie、token、账号密码、设备环境明文或真实会话；`samples/oracle_samples.json` 仅保留公开签名计算所需的 URL/body 和 oracle b5。
