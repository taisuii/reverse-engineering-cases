# Reverse Engineering Cases

逆向分析案例合集：按平台分目录，每个案例包含分析文章（DecryptHub）与可复现的测试代码/数据。

## 平台目录

- [`web/`](web/)：网页、JS/JSVMP、WebAssembly、浏览器与接口逆向（WDH，WebDecryptHub：[https://github.com/decrypthub/WebDecryptHub](https://github.com/decrypthub/WebDecryptHub)）
- [`android/`](android/)：Android 应用/so/系统逆向（ADH，AndroidDecryptHub：[https://github.com/decrypthub/AndroidDecryptHub](https://github.com/decrypthub/AndroidDecryptHub)）
- [`ios/`](ios/)：iOS 应用/动态库/系统逆向（IDH，IOSDecryptHub：[https://github.com/decrypthub/IOSDecryptHub](https://github.com/decrypthub/IOSDecryptHub)）

## 案例目录

| 平台 | 日期 | 案例 | 类型 | 文章 | 代码 |
|---|---|---|---|---|---|
| Web | 2026-12-21 | 某航司网站 Shape `ee30zvqlwf-*` 纯算还原 | JSVMP / WebAssembly | [DecryptHub](https://decrypthub.com/p/southwest-shape-ee30zvqlwf-jsvmp-webassembly-1cbda8) | [`web/airline-shape-ee30`](web/airline-shape-ee30/) |
| iOS | 2026-12-21 | 某购物 App `jdgs` 签名还原（iOS） | JDGuard VM / 请求签名 | [DecryptHub](https://decrypthub.com/p/app-jdgs-545150) | [`ios/shopping-jdgs`](ios/shopping-jdgs/) |
| Android | 2026-12-21 | 某短视频 App `sig` / `__NS_sig3` / `__NS_xfalcon` 签名还原 | 请求签名 / native 算法还原 | [DecryptHub](https://decrypthub.com/p/ai-app-sig-ns-sig3-2ede00) | [`android/shortvideo-sign-sig3`](android/shortvideo-sign-sig3/) |
| Android | 2026-12-24 | 某本地生活 App `mtgsig` v3.0 与 DFP `fingerPrintData` 还原 | 请求签名 / DFP 指纹 / native 算法还原 | [DecryptHub](https://decrypthub.com/p/ai-app-mtgsig-dfp-3e842e) | [`android/locallife-mtgsig-dfp`](android/locallife-mtgsig-dfp/) |
| Android | 2026-12-26 | 某购物 App 10.70.20 `libsgmainso.so` 签名（`x-sign`/`x-mini-wua`/`x-sgext`/`wua`）与设备注册还原 | 请求签名 / 自建 VM / 设备注册 | [DecryptHub](https://decrypthub.com/p/app-10-70-20-66c51a) | [`android/shopping-xsign-wua`](android/shopping-xsign-wua/) |

## 目录规范

```text
web/<case-slug>/
android/<case-slug>/
ios/<case-slug>/
├── README.md          # 案例说明、运行方式、验证与限制
├── generate_headers.py# 或 src/：可运行入口
├── vm_bundle2/        # 运行时与必要的数据文件
├── tools/             # 抽取、匹配、构建等分析过程脚本
└── samples/           # 输入示例（不含凭据/会话）
```

新增案例时：

1. 按平台放到 `web/`、`android/` 或 `ios/` 下的 `<case-slug>/` 目录，放 README、运行入口、必要数据和分析脚本；
2. 在根 README 的案例目录表里加一行，文章链到 DecryptHub，代码链到对应平台目录；
3. 不提交代理配置、Cookie、私钥、账号密码或真实会话样本。

## 相关链接

- DecryptHub：[https://decrypthub.com](https://decrypthub.com)

仅用于安全研究与学习。

本文/本仓库仅展示研究逆向分析学习过程，如有侵权请邮件联系decrypthubsupport@gmail.com删除
