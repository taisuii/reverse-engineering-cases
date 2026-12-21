#!/usr/bin/env python3
"""快手 App __NS_sig3 离线计算（com.smile.gifmaker 14.11.30.51813 实测还原，纯脱机，不需要设备）。

__NS_sig3 = KSecurity.atlasSign(path + sig) → JNICLibrary.doCommandNative(10418/0x28b2, args)
输出 48 位小写 hex，解码后是一个 24 字节的 blob（含 "AQ" 魔数、版本、seed、调用计数、
输入哈希、Unix 秒时间、标志、校验和），再按 checksum^i 逐字节异或得到。

blob(24B) 布局（小端）：
  [0:2]   b"AQ" (0x41 0x51)
  [2:4]   version u16  = 0x0027 (39, 配置常量)
  [4:8]   seed u32     = 进程加载 libkwsgmain.so 时 srand(time(NULL)); rand()+1
  [8:12]  counter u32  = 进程内 atlasSign 调用序号（首次为 1，每次 +1）
  [12:16] hash u32     = CRC32( hash2( hash1(input) ) )
  [16:20] time u32     = 当前 Unix 秒（gettimeofday tv_sec）
  [20]    flags        = 0x00
  [21]    = 0x0d
  [22]    = 0x00
  [23]    checksum     = (-sum(blob[0:23])) & 0xff
mask: for i in 0..22: blob[i] ^= blob[23] ^ i  （byte23 不变）

hash1(x): SHA-256 变体（HMAC 风格，前缀块为配置里的 64 字节 b5 / b6）：
  inner = SHA256( b5 || x )     （标准 IV/K，长度含 b5 的 64 字节）
  out   = SHA256( b6 || inner ) （长度 768 bit）
hash2(y): PKCS#7 补齐到 16 字节倍数（32B→48B），每 16 字节块独立做：
  9 轮 { 字节置换 perm → 4 个字各查 4 张 T 表(每轮每字节位置一张, 256×u32) 异或，按大端写回 }
  再 perm，再 16 个 S-box（表偏移 0x9000 + i*0x100）→ 48 字节
perm[i] = [0,5,10,15,4,9,14,3,8,13,2,7,12,1,6,11]（new[i]=old[perm[i]]）

表数据（T 表 0x24000 + S 表 0xa000 + b5 + b6，共 188544 字节）从真机进程内存 dump 后
以 zlib+base64 内嵌在下方（跨进程重启校验一致，是 app 内置静态数据）。

seed/counter/time 是客户端状态量，服务端无法得知（seed 是进程启动秒经 glibc rand 生成、
counter 是进程内调用次数）；离线生成时可任取（默认 seed 按当前时间用 glibc rand 模拟、
counter=1、time=当前时间）。

用法：
  python kuaishou_sig3.py --selftest
  python kuaishou_sig3.py --input "/rest/n/feed/photo/info<sig>"
  python kuaishou_sig3.py --path "/rest/n/feed/photo/info" --sig d61fcc2457f262ce857c95a15d452067
  python kuaishou_sig3.py --input "..." --seed 0x588dedee --counter 74 --time 1797858391
"""
import argparse
import base64
import json
import os
import struct
import sys
import time
import zlib

_TABLES_B64 = (
    "eNrsnUXbVdfWtNHg7k5wdw/uDkGDS3B3TXB3dye4uwV3CO7u7u7wzXqvrzrVGY3Z2A3ODzg57P2sOfaqe1bVCBIkSJB0z57t"
    "fle58sJmp05tObRmTfdntWptrJ84ccFEX7/eubRjR9MyuXN32NGixdniR4+OfPjHH6tLnzgx8Hrp0hPOli07pVO6dH9kiBs3"
    "W7wwYaLO6t8/wfOaNdd/mTOnVvp48XKsbdPmaoPz5zcdX7fu7/eVKv1T7rffurTPmLHu5AEDovVMnbpS/jt3ru0qWLDPsNGj"
    "Q775/fd53+fPr1MyV652Id69e7Vi3LgC/86c+Wvny5dX/fnrr4Vv/Pvvn7s3buwa8c2bb61Pn96ZKXLkxHF//Lh3b+nSCjG/"
    "fHnW8uTJbWlevNhfNWvWJhMGDoyyv0iRQRfKlZv2S7BgIfr27v39RLFiwyJ/+vRo6+zZye8sXlzmZcWKc4rmzdut4OHDQwf/"
    "/ffnYkeOjJ7Zr1+iwyVKjAr38uWXGJ8/v3hSo8bab/Pm1Xu8alWxpytWFGp69uy6SR063K21a9f0nTNmJP3wzz+Vp3bt+nxk"
    "z57vF/z554EBf/31cU3btter7N8/NsLr1z+2t2x5fknTpsf/Tpu2WsVMmeoHDxo02P1ly8pN69LlaZzv3x80vHBhQ+OkSYvX"
    "3bt3ZvgQIUJXOnhwYqSQIcNumDYtY6rYsTPNnTQp5/Q+feLlu337RphQoSLmiBo12bG1a3vP7tz5cYonT441T5my/Mrx4/O1"
    "SJGi7J5NmzrH//btVrAPH95V+O+//jVz5GhVqECBXtnu3TsV+tWrT7WzZWv2dsGC3ytnztywQIwYaca3b3+748WLy/Zt2NB+"
    "aZMm/41p1+5m4fz5/wr6/v2HqBEjxr9YsuSYkMGD//KpevWVJ7dsaT6/QYM99bJnb5EyQYI8W2bNSjl20KBYf+zePbVt8uSl"
    "O2TIUPvc1q1th3Tr9vLg+vUdfz9wYHKy+PFzvVq4sPqMTp0e/pooUf6kDx8e/evatbmDhg+PMHDYsEjXypSZdHX79gZ9hg4N"
    "EytChLijR4wI/nHu3BoHChcesLlZs5OXd+5snPn+/Qtd06evGSVSpIR7CxXqt3rq1NTnt21rnSdmzHRHV6/u+bVKlcXrpkxJ"
    "mzVKlCS5bt26FO3jxydDR40KtWjChKzbmjc/3e7SpSXjBg+OkfjRo8Mbp09PnyRhwrzdUqWq2OPGjQWljh8f/KNq1aWnKlSY"
    "1fvq1flz6tffNaVv3zjLxoz5rf+QIeGaJElStFeaNFXObN7cMm/06KmOFC8+IvXz5wcThAsXs8uVKyu6X7++6Hbduv9mjxYt"
    "RcanT/eWPXasb/Tw4WP/V7TokNyxYmW4Va/ejnmTJ2fv16vX1xL58vWovm/f+NeLFlVNGydOlokdO95f3qjRoQd16mytkTNn"
    "m02tW1/O8uDBuSKHDg0/Xb78jJtLlpQaMXJk0Ebnzq0J9fbtm+SPH59Y36rVxc/Vqi1/tHJlidihQ0de1bjxkVE9erwtnydP"
    "p4Rhw0b/7ebNK9WyZGnUKlmykndr1958pVSpcWF/+SX8i+XLiyxs2HBfnT17Zrc5c2Z7zrt3zwzv3v314rFjc/8zcWJmd+ze"
    "uGP33R3DXe4YDnPHboU7dv+6Y1jSHcMQ7tjdcMdutzuGnd0x/NMdu0zu2MV1xzCiO4at3bFr6Y5dGncM77ljGNMdu/3u2F1w"
    "x7CqO4YT3LE74Y5dZHcMf3HHsK87di/dsSvqjuFWdwzvuLHzzo2dZm4MBXFjKJ0bO/Xd2EnkxtAhN4aeubGzw42d4m4MXXJj"
    "qIwbO9fd2DnrxtBDN4ZKu7ETz42dWW4MdXJjKIMbO+nd2FnrxtBzN4a+uLHz3o2dcm4MNXBj6LgbOz3d2MnvxlB7N4Ymu2MX"
    "3h27Su4YNnbHsK47dqncsZvrjmEkdww3uGMXxh27HO4YTnfHMJ87dincsWvujuExdwxnu2O3xx27+O4YrnTHsIU7djXdsSvk"
    "jmEwdwwruGNX2x27t+4YZnPHMLQ7duPdsevojmFldwwLuLFTzI2dmW4MFXRjaLAbOzHc2HnixtBhN4bCubHz1I2dpm4MfXNj"
    "6LEbOzvd2PngxtAkN4ZqubGzwI2dAW4MTXVjaKQbOxHc2NnuxtAaN4aquLFT0Y2d4G4MLXFj6G83duK4sdPQjaH7bgxNc8du"
    "tDt2H90x7OOOYSx37C67Y5fZHcMD7hhudsdurzt2q90x7OqOYRR37I66Y/fVHcPz7hjmccculzt20dwxXOeOYVZ37La5Y9fO"
    "HcOh7hgucsduozt2SdwxHOeOYWJ37Eq5Y/fDHcNu7hj2cGNnjBs7hd0Y2ufG0FI3di66sRPSjaGgbgxFdWNnvhs79dwY+uTG"
    "0Ek3dsa6sfOHG0Mp3Rja4sbOOTd2hrgx1NaNoQ5u7CRzY+eVG0MH3Rj63Y2dpG7s/OXG0Aw3hn51Y+eaGztX3Rga5MbQQHfs"
    "srhjV8QdwxruGG5yx26EO3aN3DE87Y7hTXfs1rtj99kdw1DuGCZ3x26VO3aj3DF85I5hbHfsfnPHrpo7huXdMUzojt0Vd+zC"
    "umPYyh3Du+7Y1XHHro07hi/cMVzojt1id+z+cccwpzuGw93YmePGzhQ3hk65MdTbjZ0mbuz0cmNomRtD/d3YOeLGTmo3hs64"
    "MZTXjZ3ubuzcdmMogRtDXdzYKevGTnQ3hrK7MZTRjZ1bbuzMc2PoPzeGcruxU92NndduDPVzY6iEGzvL3dh54MZQWjeGJrpj"
    "tcMdq9zumLVwx+yoO1Z/uGN1wh2z0u6Ylf2/c7k73TN3TCu7Y3rKHcs17ljWcsc0sTumX92xOu+O1Tp3zCq5Y/abO1YZ3bEa"
    "4I5ZanfM7rhjmc4dy7jumIZxx7S/O5Y13bGc445pPHdM27ixctmNlV/dmPnXjZmNbqy8cWPltBszkd2Y+eHGUkE3lka7MfW7"
    "G1Pz3VjK5cbSOzemxrkxNdONlWBurPR2Y6aYGzOf3FiZ7cbKYjdmKroxk9eNpaVuLH1xY+qkG1Mv3FjK6sbSQDemirgxVc4d"
    "q3nuWK1yx2yFO2Zn3bHq4I7VLnfMZrhj9o87lofdsfzbHdMj7pj2c8eyhDuWL90x/eyOaQ13rJq6Y5XWHbNM7pgFdcdqmTtW"
    "Xdwx++6O2QV3LLu6Y9nTHdM/3TH9yx3Ltu5Y7nfH9LU7pi3dWOnjxsptN2ZCuTET1Y2VtW6sdHZj5okbMyndWErqxtJeN6ZC"
    "uDF10I2lkG4sTXNjKrYbU5PcWLnnxsorN2ayuTGzwI2VzG6sxHBjpr0bMxfdWBrvxlIKN6Y2uTH1zY2lD24s/efGVA43pgq4"
    "Y1XdHast7pg1cMcsuztWCdyxmuWO2SB3zHa7Y7nBHcsm7pi2c8c0vzuW792xjOiOaUl3TIO7Y9XJHatE7pg9dMfsmjtWw92x"
    "GuaOWRl3zLa7Y5ncHcsM7phudce0mzuW692xPOCOaXx3TBe6sZLejZVIbswUcmNmqhsr29xYienGzGo3Zqq4sTTUjaUIbkyN"
    "cGNqrhtLhd1YaubG1E43pu67sTLYjZVHbsxMd2MmoRsrqdxYueHGzHE3Zqq6sTTFjaUobkzdcmPqoxtLo9xYmuDGVHM3pi65"
    "Y7XZHavo7pgVd8fsuTtW4dyxuuKO2XV3zOq6Y1nBHcur7pjWd8e0rzuWY9yxHOKOaRJ3TNO4Y9XLHat87pjtc8dskTtWcdyx"
    "6uiOWSN3zOq4YxnNHcun7pgec8c0vDuWRd2xjOWOaT13TCe7sfLWjZXHbsy0cmOmmhsrK91YCe3GTGM3Znq4sZTTjaXWbkw9"
    "cGPqkBtL5d1YWuLG1Eg3ps65sbLcjZWGbszscWPmjBsrd91Y6e7GzFg3Zia6sZTHjaWwbkzddGMqixtLydxYqu3GVCk3pn5x"
    "R6e3O0LB3NH55I5QMXd0FrsjNNsdnbzuCFV0R+eLO0JL3dF54Y7QSXd0BrojlNUdnXLuCBVxR/dXd4Qvu6O70R3hf93RPe2O"
    "8Bt3dH+4IxzZHd3R7ggXdEd3vjvCv7uj+84d4Vzu6M50R3icGx3r3Ag570bHb26EVHKjY4AbIRnd6LjjRkhqNzriuhGSzo2O"
    "/m6EhHGjY44bITXd6GjjRkg8N7pyuxG2w42uo26EtXCj64QbYX+40VXWjbDSbnQ9wwxzo+uUG2GV3eiq5UbYGje6vroRltgd"
    "nVfuCN1zR2eBO0LZ3NGJ4Y5QZnd0Lroj1N4dnRTuCI13R+ebO0Kb3NH5zx2hD+7oFHBHKIc7urfdEe7jjm5Ud4RDuaPb2R3h"
    "te7opnRH+Ik7unvdEU7qju5Bd4RDuKM7zR3hkO7oTnJHOLYbHWndCGnqRkdQN0IyudHRxY2QZW50XHAj5LsbHT3dCOnqRsdf"
    "boT86UbHfjdC2rrR0dKNkNdudK1yI2yeG11n3Qhb4UbXLjfCOrjR9Y8bYTPc6PrbjbDDbnT1cyPsiBtdL90IK+FGVw03wj67"
    "o/PIHaHB7ugkdEdoujs6N9wRSuWOTlV3hI67oxPFHaEp7uh8dEfoljs6E9wRGuWOziV3hJq7oxvJHeH07uhOdUe4kDu6Md0R"
    "3uaObhV3hFe7oxvBHeGh7ujOdUd4hDu6zdwRLuyO7n13hHe60ZHIjZBObnRccyPkoRsdw9wIGe5Gx3Y3Qsq40ZHBjZDkbnR0"
    "cyNkqxsdB9wIWe9Gx0I3QuK70bXFjbDqbnRldyOsgRtds9wIS+BG1243wga50dXEjbANbnTldyOsnRtdEd0Ie+9GV3A3wkq6"
    "o9PQHaHl7uiccUdojzs63d0RuuuOzkR3hMa6oxPWHaE87uhkcUfopjs6td0RSuaOzi/uCJVyR/exO8Jv3dGt5o5wK3d0Q7sj"
    "vNId3R7uCDd2R7e1O8I53dE95I7wA3d0l7gjXN4d3XPuCI90oyOfGyG93OhY5EbIPjc6OroREseNjjpuhDRyo+OpGyHR3OgI"
    "70bIMTc6YrkRUtSNjsluhNRzoyu6G2Gb3eh67kZYcTe6rrgRFs6NrrpuhF13o+uqG2EV3Ojq60ZYfTe6hrgRNsaNrjRuhCWh"
    "7qQOpe6kDqXupA6l7qQOpe6kDqXupA6l7qQOpe6kDqXupg6n7qYOp+6mDqfupg6n7qYOp+6mDqfupg6n7qYOJ3cghyB3IIcg"
    "dyCHIHcghyB3IIcgdyCHIHcghyB3IIcgdwny/zkMuQs5DLkLOQy5CzkMuQs5DLkLOQy5CzkMuQs5DHUndSh1J3UodSd1KHUn"
    "dSh1J3UodSd1KHUndSh1J3UodTd1OHU3dTh1N3U4dTd1OHU3dTh1N3U4dTd1OHU3dTi5AzkEuQM5BLkDOQS5AzkEuQM5BLkD"
    "OQS5AzkEuQM5BLkLOQy5CzkMuQs5DLkLOQy5CzkMuQs5DLkLOQy5CzkMdT11PnU9dT65ADkBuQA5AXU9dT51PXU+uQA5AbkA"
    "OQF1PXU+dT11PrkAOQG5ADkBdT11PnU9dT65ADkBuQA5AXU9dT51PXU+uQA5AbkAOQF1PXU+dT11PrkAOQG5ADkBdT11PnU9"
    "dT65ADkBuQA5AXU9dT51PXU+uQA5AbkAOQF1PXU+dT11PrkAOQG5ADkBdT11PnU9dT65ADkBuQA5AXU9dT51PXU+uQA5AbkA"
    "OQF1PXU+dT11PrkAOQG5ADkBdT11PnU9dT65ADkBuQA5AXU9dT51PXU+uQA5AbkAOQF1PXU+dT11PrkAOQG5ADkBdT11PnU9"
    "dT65ADkBuQA5AbQ1NDa0NTQ2tDU0NrQ1NDa0OTQ6tDk0OrQ5NDq0OTQ6tDU0NrQ1NDa0NTQ2tDU0NrQ5NDq0OTQ6tDk0OrQ5"
    "NDrYAs442AIYA9gCGAPYAhgD2AQYBdgEGAXYBBgF2AQYBdgCGAPYAhgD2AIYA9gCGAPYBBgF2AQYBdgEGAXYBBgFtDU0NrQ1"
    "NDa0NTQ2tDU0NrQ5NDq0OTQ6tDk0OrQ5NDq0NTQ2tDU0NrQ1NDa0NTQ2tDk0OrQ5NDq0OTQ6tDk0OtgCGAPYAhgD2AIYA9gC"
    "GAPYBBgF2AQYBdgEGAXYBBgF2AIYA9gCGAPYAhgD2AIYA9gEGAXYBBgF2AQYBdgEGAW0NTQ2tDU0NrQ1NDa0NTQ2tDk0OrQ5"
    "NDq0OTQ6tDk0OrQ1NDa0NTQ2tDU0NrQ1NDa0OTQ6tDk0OrQ5NDq0OTQ62AIYA9gCGAPYAhgD2AIYA9gEGAXYBBgF2AQYBdgE"
    "GAXYAhgD2AIYA9gCGAPYAhgD2AQYBdgEGAXYBBgF2AQYBbQ1NDa0NTQ2tDU0NrQ1NDa0OTQ6tDk0OrQ5NDq0OTQ6tDU0NrQ1"
    "NDa0NTQ2tDU0NrQ5NDq0OTQ6tDk0OrQ5NDrYAhgD2AIYA9gCGAPYAhgD2AQYBdgEGAXYBBgF2AQYBdgCGAPYAhgD2AIYA9gC"
    "GAPYBBgF2AQYBdgEGAXYxP8xiv+vy6nTqcup06nrqfOp66nzyQXICcgFyAnIFcgZyBXIGajLqdOpy6nTqeup86nrqfPJBcgJ"
    "yAXICcgVyBnIFcgZqMup06nLqdOp66nzqeup88kFyAnIBcgJyBXIGcgVyBmoy6nTqcup06nrqfOp66nzyQXICcgFyAnIFcgZ"
    "yBXIGajLqdOpy6nTqeup86nrqfPJBcgJyAXICcgVyBnIFcgZqMup06nLqdOp66nzqeup88kFyAnIBcgJyBXIGcgVyBmoy6nT"
    "qcup06nrqfOp66nzyQXICcgFyAnIFcgZyBXIGajLqdOpy6nTqeup86nrqfPJBcgJyAXICcgVyBnIFcgZoDWhOaE1oTmhRaFJ"
    "oUVxHqE1oTmhNaE5oUWhSaFFoUmhNaE5oTWhOaFFoUmhRaFJoTWhOaE1oTmhRaFJoUWhSaG1obmhtaG5ocWhyaHFocmhtaG5"
    "obWhuaHFocmhxaHJobWhuaG1obmhxaHJocWhyaG1obmhtaG5ocWhyaHFocnBGsAcwBrAHMAiwCTAIsAkwBrAHMAawBzAIsAk"
    "wCLAJMAawBzAGsAcwCLAJMAiwCTAGsAcwBrAHMAiwCTAIsAkwFrAXMBawFzAYsBkwGLAZMBawFzAWsBcwGLAZMBiwGTAWsBc"
    "wFrAXMBiwGTAYsBkwFrAXMBawFzAYsBkwGLAZKA1oTmhNaE5oUWhSaFFoUmhNaE5oTWhOaFFoUmhRaFJoTWhOaE1oTmhRaFJ"
    "oUWhSaE1oTmhNaE5oUWhSaFFoUmhtaG5obWhuaHFocmhxaHJobWhuaG1obmhxaHJocWhyaG1obmhtaG5ocWhyaHFocmhtaG5"
    "obWhuaHFocmhxaHJwRrAHMAawBzAIsAkwCLAJMAawBzAGsAcwCLAJMAiwCTAGsAcwBrAHMAiwCTAIsAkwBrAHMAawBzAIsAk"
    "wCLAJMBawFzAWsBcwGLAZMBiwGTAWsBcwFrAXMBiwGTAYsBkwFrAXMBawFzAYsBkwGLAZMBawFzAWsBcwGLAZMBiwGSg4aHl"
    "oemh7aHxofWh+aH9wQDAAsAEwAbACMAKwAzADqDhoeWh6aHtofGh9aH5of3BAMACwATABsAIwArADMAOoOGh5aHpoe2h8aH1"
    "ofkxf8AAwALABMAGwAjACsAMwA6g4aHloemh7aHxofWh+aH9wQDAAsAEwAbACMAKwAzADqDhoeWh6aHtofGh9aH5of3BAMAC"
    "wATABsAIwArADMAOoOGh5aHpoe2h8aH1ofmh/cEAwALABMAGwAjACsAMwA6g4aHloemh7aHxofWh+aH9wQDAAsAEwAbACMAK"
    "wAzADqDhoeWh6aHtofGh9aH5of3BAMACwATABsAIwArADMAOoOGh5aHpoe2h8aH1ofmh/cEAwALABMAGwAjACsAMwA6g4aHl"
    "oemh7aHxofWh+aH9wQDAAsAEwAbACMAKwAzADqDhoeWh6aHtofGh9aH5of3BAMACwATABsAIwArADMAOoOGh5aHpoe2h8aH1"
    "ofmh/cEAwALABMAGwAjACsAMwA6g4aHloemh7aHxofWh+aH9wQDAAsAEwAbACMAKwAzADqDhoeWh6aHtofGh9aH5of3BAMAC"
    "wATABsAIwArADMAOoOGh5aHpoe2h8aH1ofmh/cEAwALABMAGwAjACsAMwA6g4aHloemh7aHxofWh+aH9wQDAAsAEwAbACMAK"
    "wAzADqz7Zet+2rpftu6nrft1637eul+37uctf4HlT7D8BZY/wfJXWP4My19h+TOs+2Xrftq6X7bup637det+3rpft+7nLX+B"
    "5U+w/AWWP8HyV1j+DMtfYfkzoNmh3aHhoeWh2aHdoeGh5aHZod2h4aHlodmh3aHhoeXBDMAOwBDAEsAMwA7AEMASwAzADsAQ"
    "wBLADMAOwBDAEqDZod2h4aHlodmh3aHhoeWh2aHdoeGh5aHZod2h4aHlcX7ADsAQwBLADMAOwBDAEsAMwA7AEMASwAzADsAQ"
    "wBKg2aHdoeGh5aHZod2h4aHlodmh3aHhoeWh2aHdoeGh5cEMwA7AEMASwAzADsAQwBLADMAOwBDAEsAMwA7AEMASoNmh3aHh"
    "oeWh2aHdoeGh5aHZod2h4aHlodmh3aHhoeXBDMAOwBDAEsAMwA7AEMASwAzADsAQwBLADMAOwBDAEqDZod2h4aHlodmh3aHh"
    "oeWh2aHdoeGh5aHZod2h4aHlwQzADsAQwBLADMAOwBDAEsAMwA7AEMASwAzADsAQwBKg2aHdoeGh5aHZod2h4aHlodmh3aHh"
    "oeWh2aHdoeGh5cEMwA7AEMASwAzADsAQwBLADMAOwBDAEsAMwA7AEMASoNmh3aHhoeWh2aHdoeGh5aHZod2h4aHlodmh3aHh"
    "oeXBDMAOwBDAEsAMwA7AEMASwAzADsAQwBLADMAOwBDAEqDZod2h4aHlodmh3aHhoeWh2aHdoeGh5aHZod2h4aHlwQzADsAQ"
    "wBLADMAOwBDAEsAMwA7AEMASwAzADsAQwBKo06nbqeOp66nTqdup46nryQnIDcgRyBXICcgNyBHIFajTqdup46nrqdOp26nj"
    "qevJCcgNyBHIFcgJyA3IEcgVqNOp26njqeup06nbqeOp68kJyA3IEcgVyAnIDcgRyBWo06nbqeOp66nTqdup46nryQnIDcgR"
    "yBXICcgNyBHIFajTqdup46nrqdOp26njqevJCcgNyBHIFcgJyA3IEcgVqNOp26njqeup06nbqeOp68kJyA3IEcgVyAnIDcgR"
    "yBWo06nbqeOp66nTqdup46nryQnIDcgRyBXICcgNyBHIFajTqdup46nrqdOp26njqevJCcgNyBHIFcgJyA3IEcgVqMOpy6nT"
    "qdup46nrqfOp+8kByAXICcgNyBHIFcgZyB2ow6nLqdOp26njqeup86n7yQHIBcgJyA3IEcgVyBnIHajDqcup06nbqeOp66nz"
    "qfvJAcgFyAnIDcgRyBXIGcgdqMOpy6nTqdup46nrqfOp+8kByAXICcgNyBHIFcgZyB2ow6nLqdOp26njqeup86n7yQHIBcgJ"
    "yA3IEcgVyBnIHajDqcup06nbqeOp66nzqfvJAcgFyAnIDcgRyBXIGcgdqMOpy6nTqdup46nrqfOp+8kByAXICcgNyBHIFcgZ"
    "yB2ow6nLqdOp26njqeup86n7yQHIBcgJyA3IEcgVyBnIHVTvqh5Wvat6WPWu6mHVu6qHVe+qHla9q3pY9a7qYdW7qoeVdygP"
    "Ud6hPER5h/IQ5R3KQ5R3KA9R3qE8RHmH8hDlHcpDVO+qHla9q3pY9a7qYdW7qodV76oeVr2relj1ruph1buqh5V3KA9R3qE8"
    "RHmH8hDlHcpDlHcoD1HeoTxEeYfyEOUdykOo86n7yQHIBajzqfvJAcgFqPOp+8kByAWo86n7yQHIBajzqfvJAcgFqPOp+8kB"
    "yAWo86n7yQHIBajzqfvJAcgFqPOp+8kByAWo86n7yQHIBajzqfvJAcgFqPOp+8kByAWo86n7yQHIBajzqfvJAcgFqPOp+8kB"
    "yAWo86n7yQHIBajzqfvJAcgFqPOp+8kByAWo86n7yQHIBajzqfvJAcgFqPOp+8kByAWo86n7yQHIBajzqfvJAcgFqPOp+8kB"
    "yAWo86n7yQHIBajzqfvJAcgFqPOp+8kByAWo86n7yQHIBajzqfvJAcgFqPOp+8kByAWo86n7yQHIBajzqfvJAcgFNI+teW3N"
    "c2veW/PgmhfXPLnmzTWPrXltzXNr3lvz4JoX1zy55s01j615bc1za95b8+CaF9c8uebNNY+teW3Nc2veW/PgmhfXPLnmzbWP"
    "QfsatM9B+x60D0L7IrRPIoj0TWgfg/Y1aJ+D9j1oH4T2RWifhPZNaB+D9jVon4P2PWgfhPZFaJ+E9k1oH4P2NWifg/Y9aB+E"
    "9kVon4T2TWjeWPPImjfWPLLmjTWPrHljzSNr3lrz2Jq31jy25q01j615a81ja95c8+iaN9c8uubNNY+ueXPNo2veXvP4mrfX"
    "PL7m7TWPr3l7zeNr34D2EWjfgPYRaN+A9hFo34D2EWjfgvYxaN+C9jFo34L2MWjfgvYxaN+E9lFo34T2UWjfhPZRaN+E9lFo"
    "34b2cWjfhvZxaN+G9nFo34b2cdC3Tx8/ffv08dO3Tx8/ffv08TM3wBwBcwPMETA3wBwBcwPMEdC3Tx8/ffv08dO3Tx8/ffv0"
    "8TM3wBwBcwPMETA3wBwBcwPMEdC3Tx8/ffv08dO3Tx8/ffv08TM3wBwBcwPMETA3wBwBcwPMEdC3Tx8/ffv08dO3Tx8/ffv0"
    "8TM3wBwBcwPMETA3wBwBcwPMEdC3Tx8/ffv08dO3Tx8/ffv08TM3wBwBcwPMETA3wBwBcwPMEdC3Tx8/ffv08dO3Tx8/ffv0"
    "8TM3wBwBcwPMETA3wBwBcwPMEdC3Tx8/ffv08dO3Tx8/ffv08TM3wBwBcwPMETA3wBwBcwPMEdC3Tx8/ffv08dO3Tx8/ffv0"
    "8TM3wBwBcwPMETA3wBwBcwPMEeh9s95H632z3kfrfbPeR+t9s95H63273sfrfbvex+t9u97H63273ser30D9COo3UD+C+g3U"
    "j6B+A/UjqN9C/Rjqt1A/hvot1I+hfgv1Y+h9s95H632z3kfrfbPeR+t9s95H63273sfrfbvex+t9u97H63273ser30D9COo3"
    "UD+C+g3Uj6B+A/UjqN9C/Rjqt1A/hvot1I+hfgv1Y/jqZ1/97ssPfPmFr3721e++/MCXX/jqZ1/97ssPfPmFr3721e++/MCX"
    "X2heW/PcmtfWPLfmxTVPrnlxzZNrXlvz3JrX1jy35sU1T655cc2Ta15b89ya19Y8t+bFNU+ueXHNk2teW/PcmtfWPLfmxTVP"
    "rnlxzZNrX4P2OWhfg/Y5aF+E9kloX4T2SWhfg/Y5aF+D9jloX4T2SWhfhPZJaF+D9jloX4P2OWhfhPZJaF+E9kloX4P2OWhf"
    "g/Y5aF+E9kloX4T2SQTafx/o/EGg/feBzh8E2n8f6PxBoP33gc4f/K//73/9f//r//t5+/8sf7HlT7b8xZY/2fJXW/5sy19t"
    "+bMtf7nlT7f85ZY/3fLXW/58y19v+fOtfIGVT7DyBVY+wcpXWPkMK19h5TOsfImVT7HyJVY+xcrXWPkcK19j5XN8/cO+/mVf"
    "/7Svf9vXP+7rX/f1z/v6933zA775Bd/8hG9+wzc/4ptf8c3P+OZ39D5d79v1Pl7v6/U+Xe/b9T5e7+vVT6B+A/UjqF9B/QTq"
    "N1A/gvoV9D5d79v1Pl7v6/U+Xe/b9T5e7+vVT6B+A/UjqF9B/QTqN1A/gvoV9D5d79v1Pl7v6/U+Xe/b9T5e7+vVT6B+A/Uj"
    "qF9B/QTqN1A/gvoV9D5d79v1Pl7v6/U+Xe/b9T5e7+vVT6B+A/UjqF9B/QTqN1A/gvoVrH44q1/O6qez+u2sfjyrX8/q57P6"
    "/ax+QKtf0OontPoNrX5Eq1/R6me0+h2tfjirX87qp7P67ax+PKtfz+rns/r9rH5Aq1/Q6ie0+g2tfkSrX9HqZ7T6Ha1+cqvf"
    "3OpHt/rVrX5yq9/c6ke3+tWtfnqr397qx7f69a1+eqvf3urHt/r1rf0E1n4Daz+CtV/B2k9g7Tew9iNY+xWs/RTWfgtrP4a1"
    "X8PaT2Htt7D2Y1j7NXz9477+dV//vK9/3zc/4Jtf8M1P+OY3fP3jvv51X/+8r3/fNz/gm1/wzU/45jesfnurH9/qt7f68a1+"
    "e6sf3+q3t/rxrf0G1n4Ea7+BtR/B2m9g7Uew9htY+xGsfnurH9/qt7f68a1+e6sf3+q3t/rxrf0G1n4Ea7+BtR/B2m9g7Uew"
    "9htY+xFUb6oeVb2pelT1pupR1ZuqR1Vvqx5Xva16XPW26nHV26rHlTcoj1DeoDxCeYPyCOUNyiOUtyiPUd6iPEZ5i/IY5S3K"
    "Y1Rvqh5Vval6VPWm6lHVm6pHVW+rHle9rXpc9bbqcdXbqseVNyiPUN6gPEJ5g/II5Q3KI5S3KI9R3qI8RnmL8hjlLcpjfPWz"
    "r3735Qe+/MJXP/vqd19+4MsvfPWzr3735Qe+/MJXP/vqd19+4MsvtM9c+861D1370rXPXPvOtQ9d+9K1z1z7zrUPXfvStc9c"
    "+861D1370rXPXvvutQ9f+/K1z1777rUPX/vytc9e++61D1/78rXPXvvutQ9f+/J1n4HuO9B9CLovQfcZ6L4D3Yeg+xJ0n4Hu"
    "O9B9CLovQfcZ6L4D3Yeg+xJ0n4Xuu9B9GLovQ/dZ6L4L3Yeh+zJ0n4Xuu9B9GLovQ/dZ6L4L3Yeh+zLoK6fPnL5y+szpS6dP"
    "nb50+tTpK6fPnL5y+szpS6dPnb50+tTpq6fPnr56+uzpy6dPn758+vTpq6fPnr56+uzpy6dPn758+vSZK2DOgLkC5gyYS2BO"
    "gbkE5hSYK2DOgLkC5gyYS2BOgbkE5hSYq2DOgrkK5iyYy2BOg7kM5jSYq2DOgrkK5iyYy2BOg7kM5jToK6fPnL5y+szpS6dP"
    "nb50+tTpK6fPnL5y+szpS6dPnb50+tTpq6fPnr56+uzpy6dPn758+vTpq6fPnr56+uzpy6dPn758+vSZK2DOgLkC5gyYS2BO"
    "gbkE5hSYK2DOgLkC5gyYS2BOgbkE5hSYq2DOgrkK5iyYy2BOg7kM5jSYq2DOgrkK5iyYy2BOg7kM5jR8+8N9+8t9+9N9+9t9"
    "++N9++t9+/N9+/t99wf47i/w3Z/gu7/Bd3+E7/4K3/0Zvvs7rHyylW+28tFWvtrKJ1v5ZisfbeWrrXy6lW+38vFWvt7Kp1v5"
    "disfb+XrrX4Cq9/A6kew+hWsfgKr38DqR7D6Fax+CqvfwurHsPo1rH4Kq9/C6sew+jXUz6x+Z/VDq19a/czqd1Y/tPql1c+s"
    "fmf1Q6tfWv3M6ndWP7T6pdXPrn539cOrX1797Op3Vz+8+uXVz65+d/XDq19e/ezqd1c/vPrlNc+geQfNQ2heQvMMmnfQPITm"
    "JTTPoHkHzUNoXkLzDJp30DyE5iU0z6J5F83DaF5G8yyad9E8jOZlNM+ieRfNw2heRvMsmnfRPIzmZax8uJUvt/LpVr7dysdb"
    "+Xorn2/l+61+AKtfwOonsPoNrH4Eq1/B6mew+h2sfLiVL7fy6Va+3crHW/l6K59v5futfgCrX8DqJ7D6Dax+BKtfwepnsPod"
    "tK9d+9y1r1373LUvXvvktS9e++S1r1373LWvXfvctS9e++S1L1775LWvXfvcta9d+9y1L1775LUvXvvkta9d+9y1r1373LUv"
    "XvvktS9e++R1X4Puc9B9DbrPQfdF6D4J3Reh+yR0X4Puc9B9DbrPQfdF6D4J3Reh+yR0X4Puc9B9DbrPQfdF6D4J3Reh+yR0"
    "X4Puc9B9DbrPQfdF6D4J3Reh+ySs/eTWfnNrP7q1X93aT27tN7f2o1v71a399NZ+e+bsmbtnDp+5fObsmbtnDp+5fGs/vbXf"
    "nj0D7B1gDwF7CdgzwN4B9hCwl4A5e+bumcNnLp85e+bumcNnLp85e+bumcNnLp85e+bumcNnLp89A+wdYA8BewnYM8DeAfYQ"
    "sJeAPQPsHWAPAXsJ2DPA3gH2ELCXgDl75u6Zw2cunzl75u6Zw2cunzl75u6Zw2cunzl75u6Zw2cunz0D7B1gDwF7CdgzwN4B"
    "9hCwl4A9A+wdYA8BewnYM8DeAfYQsJfA8tdb/nzLX2/58618gZVPsPIFVj7B8tdb/nzLX2/58618gZVPsPIFVj7B8tdb/nzL"
    "X2/58618gZVPsPIFVj7B8tdb/nzLX2/58618gZVPsPIFVj7Btz/Pt7/Ptz/Qt7/Qtz/Pt7/Ptz/Qt7/Qtz/Pt7/Ptz/Qt7/Q"
    "tz/Pt7/Ptz/Qt7/QNz/sm1/2zU/75rd98+O++XXf/Lxvft+3P8C3v8C3P8G3v8G3P8K3v8K3P8O3v8PSF5Y+sfSFpU8sfWXp"
    "M0tfWfrM0peWPrX0paVPLX1t6XNLX1v63OILFp+w+ILFJyy+YvEZi69YfMbiSxafsviSxacsvmbxOYuvWXxO/drq51a/tvq5"
    "1S+ufnL1i6ufXP3a6udWv7b6udUvrn5y9Yurn1z92urnVr+2+rnVL65+cvWLq59c/drq51a/tvq51S+ufnL1i6ufXPMamufQ"
    "vIbmOTQvonkSzYtonkTzGprn0LyG5jk0L6J5Es2LaJ5E8xqa59C8huY5NC+ieRLNi2ieRPMamufQvIbmOTQvonkSzYtonsTa"
    "D2ftl7P201n77az9eNZ+PWs/n7Xfz9oPaO0XtPYTWvsNrf2I1n5Faz+jtd/R2g9n7Zez9tNZ++2s/XjWfj1rP5+138/aD2jt"
    "F7T2E1r7Da39iNZ+RWs/o7Xf0Xd/uO/+ct/96b772333x/vur1e/hfox1G+hfgz1W6gfQ/0W6sfQ+2a9j9b7Zr2P1vtmvY/W"
    "+2a9j9b7dr2P1/t2vY/X+3a9j9f7dr2PV7+B+hHUb6B+BPUbqB9B/QbqR1C/hfox1G+hfgz1W6gfQ/0W6sfQPnzty9c+fe3b"
    "1z5+7evXPn/t+9d9ALovQPcJ6L4B3Ueg+wp0n4HuO9A+fO3L1z597dvXPn7t69c+f+37130Aui9A9wnovgHdR6D7CnSfge47"
    "0D587cvXPn3t29c+fu3r1z5/7fvXfQC6L0D3Cei+Ad1HoPsKdJ+B7jvQPnzty9c+fe3b1z5+7evXPn/t+9d9ALovQPcJ6L4B"
    "3Ueg+wp0n4HuO7D2w1n75az9dNZ+O2s/nrVfz9rPZ+33s/YDWvsFrf2E1n5Daz+itV/R2s9o7Xe09sNZ++Ws/XTWfjtrP561"
    "X8/az2ft97P2A1r7Ba39hNZ+Q2s/orVf0drPaO131Ly45sk1L655cs2ra55d8+qaZ9e8vObpNS+veXrN62ueX/P6mufXvgDt"
    "E9C+AO0T0L4C7TPQvgLtM9C+BO1T0L4E7VPQvgbtc9C+Bu1z0Ly45sk1L655cs2ra55d8+qaZ9e8vObpNS+veXrN62ueX/P6"
    "mufXvgDtE9C+AO0T0L4C7TPQvgLtM9C+BO1T0L4E7VPQvgbtc9C+Bu1z8M0v++anffPLvvlp3/y6b37eN7/um5/37S/w7U/w"
    "7S/w7U/w7a/w7c/w7a/w7c/Q+0q9z9T7Sr3P1PtSvU/V+1K9T9X7Sr3P1PtKvc/U+1K9T9X7Ur1P1ftqvc/W+2q9z9b7cr1P"
    "1/tyvU/X+2q9z9b7ar3P1vtyvU/X+3K9T1e/gvoZ1K+gfgb1S6ifQv0S6qdQv4L6GdSvoH4G9Uuon0L9EuqnUL+K+lnUr6J+"
    "FvXLqJ9G/TLqp1G/ivpZ1K+ifhb1y6ifRv0y6qex+uGsfjmrn87qt7P68ax+Paufz+r3s/oBrX5Bq5/Q6je0+hGtfkWrn9Hq"
    "d7T64ax+Oaufzuq3s/rxrH49q5/P6vez+gGtfkGrn9DqN7T6Ea1+Rauf0ep3VL+7+uHV765+ePW7qx9e/e7qh1e/u/rh1e+u"
    "fnj1u6sfXv3u6ofXvIPmITTvoHkIzTtoHkLzDpqH0LyD5iE076B5CM07aB5C8w6ah1C/u/rh1e+ufnj1u6sfXv3u6odXv7v6"
    "4dXvrn549burH1797uqH17yD5iE076B5CM07aB5C8w6ah9C8g+YhNO+geQjNO2geQvMOmofw7S/37U/37S/37U/37a/37c/3"
    "7a/37c/33V/guz/Bd3+B7/4E3/0VvvszfPdX+O7P0L5x7SPXvnHtI9e+ce0j175x7SPXvnXtY9e+de1j17517WPXvnXtY9e+"
    "ee2j17557aPXvnnto9e+ee2j17597ePXvn3t49e+fe3j17597ePXfQO6j0D3Deg+At03oPsIdN+A7iPQfQu6j0H3Leg+Bt23"
    "oPsYdN+C7mPQfRO6j0L3Teg+Ct03ofsodN+E7qPQfRu6j0P3beg+Dt23ofs4dN+G7uMItP8+0PmDQPvvA50/CLT/PtD5g0D7"
    "7wOdP1C/uPrJ1S+ufnL1q6ufXf3q6mdXv7z66dUvr3569eurn1/9+urn17yA5gk0L6B5As0raJ5B8wqaZ9C8hOYpNC+heQrN"
    "a2ieQ/MamudQv7j6ydUvrn5y9aurn1396upnV7+8+unVL69+evXrq59f/frq59e8gOYJNC+geQLNK2ieQfMKmmfQvITmKTQv"
    "oXkKzWtonkPzGprn8PUv+/qnff3Lvv5pX/+6r3/e17/u65/3zS/45id88wu++Qnf/IpvfsY3v+Kbn7HuF637Set+0bqftO5X"
    "rftZ637Vup+17pet+2nrftm6n7bu1637eet+3bqft/wFlj/B8hdY/gTLX2H5Myx/heXPsPwllj/F8pdY/hTLX2P5cyx/jeXP"
    "sfrhrX55q5/e6re3+vGtfn2rn9/q97f2A1j7Baz9BNZ+A2s/grVfwdrPYO13sPrhrX55q5/e6re3+vGtfn2rn9/q97f2A1j7"
    "Baz9BNZ+A2s/grVfwdrPYO13sPzhlr/c8qdb/nbLH2/56y1/vuXvt/IBVr7AyidY+QYrH2HlK6x8hpXvsPzhlr/c8qdb/nbL"
    "H2/56y1/vuXvt/IBVr7AyidY+QYrH2HlK6x8hpXvCHT/fqD3DwS6fz/Q+wcC3b8f6P0Dge7fD/T+Ad/97b774333t/vuj/fd"
    "3+67P953f7vv/ni9L9b7ZL0v1vtkva/W+2y9r9b7bL0v1/t0vS/X+3S9r9f7fL2v1/t89Quon0D9AuonUL+C+hnUr6B+BvVL"
    "qJ9C/RLqp1C/hvo51K+hfg7N42teX/P8mvfXPgDtC9A+Ae0b0Dy+5vU1z695f+0D0L4A7RPQvgHN42teX/P8mvfXPgDtC9A+"
    "Ae0b0Dy+5vU1z695f+0D0L4A7RPQvgHN42teX/P8mvfXPgDtC9A+Ae0b0Dy+5vU1z695f+0D0L4A7RPQvgHN42teX/P8mvfX"
    "PgDtC9A+Ae0b0Dy+5vU1z695f+0D0L4A7RPQvoFA9+8Fun8w0P17ge4fDHT/XqD7BwPdvxfo/kFf/eirX331s69+9+UHvvzC"
    "l5/48htf/eirX331s69+9+UHvvzCl5/48ptA378G+v450Pevgb5/DrT/ItD+k0D7LwLtP9H7Zr2P1vtmvY/W+2a9j9b7Zr2P"
    "1vt2vY/X+3a9j9f7dr2P1/t2vY9Xv4H6EdRvoH4E9RuoH0H9BupHUL+F+jHUb6F+DPVbqB9D/Rbqx9D7Zr2P1vtmvY/W+2a9"
    "j9b7Zr2P1vt2vY/X+3a9j9f7dr2P1/t2vY9Xv4H6EdRvoH4E9RuoH0H9BupHUL+F+jHUb6F+DPVbqB9D/Rbqx6DOpO6kDqUu"
    "pc6k7qQOpS6lzqTupA6lLqXOpO6kDqUupc6m7qYOpy6nzqbupg6nLqfOpu6mDqcup86m7qYOpy4nZyB3IIcglyBnIHcghyCX"
    "IGcgdyCHIJcgZyB3IIcglyBnIXchhyGXIWchdyGHIZchZyF3IYchlyFnIXchhyGXoc6k7qQOpS6lzqTupA6lLqXOpO6kDqUu"
    "pc6k7qQOpS6lzqbupg6nLqfOpu6mDqcup86m7qYOpy6nzqbupg6nLidnIHcghyCXIGcgdyCHIJcgZyB3IIcglyBnIHcghyCX"
    "IGchdyGHIZchZyF3IYchlyFnIXchhyGXIWchdyGHIZfRvjzt09O+PO3T074+7fPTvj7t89O+QO0T1L5A7RPUvkLtM9S+Qu0z"
    "1L487dPTvjzt09O+Pu3z074+7fPTvkDtE9S+QO0T1L5C7TPUvkLtM9S+PO3T07487dPTvj7t89O+Pu3z075A7RPUvkDtE9S+"
    "Qu0z1L5C7TPUvjzt09O+PO3T074+7fPTvj7t89O+QO0T1L5A7RPUvkLtM9S+Qu0zDPT+tUDvnwv0/rVA758L9P7FQO+fDPT+"
    "xUDvn/TtL/ftT/ftL/ftT/ftr/ftz/ftr/ftz/fdX+C7P8F3f4Hv/gTf/RW++zN891f47s+w7oet+2Xrftq637bux637det+"
    "3rrft/wBlr/A8idY/gbLH2H5Kyx/huXvsO6Hrftl637aut+27set+3Xrft6637f8AZa/wPInWP4Gyx9h+Sssf4bl7/Dtj/ft"
    "r/ftz/ft7/fdH+C7v8B3f4Lv/gbf/njf/nrf/nzf/n7f/QG++wt89yf47m8IdP9aoPvnAt2/Fuj+uUD3Lwa6fzLQ/YuB7p+k"
    "LqVOpS6lTqWupc6lrqXOpS6mTqYupk6mrqbOpq6mzqYupU6lLqVOpa6lzqWupc6lLqZOpi6mTqaups6mrqbOJpcgpyCXIKcg"
    "1yDnINcg5yAXISchFyEnIVchZyFXIWchlyCnIJcgpyDXIOcg1yDnIBchJyEXISchVyFnIVchZ6EupU6lLqVOpa6lzqWupc6l"
    "LqZOpi6mTqaups6mrqbOpi6lTqUupU6lrqXOpa6lzqUupk6mLqZOpq6mzqaups4mlyCnIJcgpyDXIOcg1yDnIBchJyEXISch"
    "VyFnIVchZyGXIKcglyCnINcg5yDXIOcgFyEnIRchJyFXIWchVyFnsfrprH47qx/P6tez+umsfjurH8/q17P6Ca1+Q6sf0epX"
    "tPoJrX5Dqx/R6le0+umsfjurH8/q17P66ax+O6sfz+rXs/oJrX5Dqx/R6le0+gmtfkOrH9HqVwz0/rVA758L9P61QO+fC/T+"
    "xUDvnwz0/sVA75+kDqMuo06jbqOOo66jzqPuow6kLqROpG6kjqSupM6k7qQOoy6jTqNuo46jrqPOo+6jDqQupE6kbqSOpK6k"
    "zqTupA6jLqNOo26jjqOuo86j7qMOpC6kTqRupI6krqTOpO6kDqMuo06jbqOOo66jzqPuow6kLqROpG6kjqSupM6k7iSHIZch"
    "pyG3Icch1yHnIfchByIXIiciNyJHIlciZyJ3IochlyGnIbchxyHXIech9yEHIhciJyI3IkciVyJnIncihyGXIachtyHHIdch"
    "5yH3IQciFyInIjciRyJXImcidyKHIZchpyG3Icch1yHnIfchByIXIiciNyJHIlciZyJ3svazWfvdrP1w1n45az+btd/N2g9n"
    "7Zez9rNZ+92s/XDWfjlrP5u1383aD2ftl7P2M1r7Ha39kNZ+SWs/o7Xf0doPae2XtPYzWvsdrf2Q1n5Jaz+jtd/R2g9p7Zf8"
    "2fvPf/b++599/8HPvv/Cyodb+XIrn27l2618vJWvt/L5Vr7f6gew+gWsfgKr38DqR7D6Fax+BqvfwcqHW/lyK59u5dutfLyV"
    "r7fy+Va+3+oHsPoFrH4Cq9/A6kew+hWsfgar34E+ePri6ZOnb54+evrq6bOn754+fPry6dOnb58+fvr66fOn7585AOYCmBNg"
    "boA5AuYKmDNg7oA5BOYSmFNgboE5BuYamHNg7oE+ePri6ZOnb54+evrq6bOn754+fPry6dOnb58+fvr66fOn7585AOYCmBNg"
    "boA5AuYKmDNg7oA5BOYSmFNgboE5BuYamHNg7oE+ePri6ZOnb54+evrq6bOn754+fPry6dOnb58+fvr66fOn7585AOYCmBNg"
    "boA5AuYKmDNg7oA5BOYSmFNgboE5BuYamHNg7oE+ePri6ZOnb54+evrq6bOn754+fPry6dOnb58+fvr66fOn7585AOYCmBNg"
    "boA5AuYKmDNg7oA5BOYSmFNgboE5BuYamHNg7sHqZ7P63ax+OKtfzupns/rdrH44q1/O6mez+t2sfjirX87qZ7P63ax+OKtf"
    "zupntPodrX5Iq1/S6me0+h2tfkirX9LqZ7T6Ha1+SKtf0upntPodrX5Iq19S97XrPnfd16773HVfvO6T133xuk9e97XrPnfd"
    "16773HVfvO6T133xuk9e97XrPnfd16773HVfvO6T133xuk9e97XrPnfd16773HVfvO6T133xuk+eex6494F7ILgXgnseuPeB"
    "eyC4F4J7Hrj3gXsguBeCex6494F7ILgXgnseuPeBeyC4F4J7Hrj3gXsguBeCex6494F7ILgXgnseuPeBeyC4F4J7Hrj3gXsg"
    "uBeCex6494F7ILgXgnseuPeBeyC4F4J7Hrj3gXsguBeCex6494F7ILgXgnseuPeBeyC4F4J7Hrj3gXsguBeCex6494F7ILgX"
    "wlc/+upXX/3sq999+YEvv/DlJ778xlc/+upXX/3sq999+YEvv/DlJ778Ru/D9b5c79P1vl3v4/W+Xu/z9b5f/QDqF1A/gfoN"
    "1I+gfgX1M6jfQe/D9b5c79P1vl3v4/W+Xu/z9b5f/QDqF1A/gfoN1I+gfgX1M6jfQe/D9b5c79P1vl3v4/W+Xu/z9b5f/QDq"
    "F1A/gfoN1I+gfgX1M6jfQe/D9b5c79P1vl3v4/W+Xu/z9b5f/QDqF1A/gfoN1I+gfgX1M6jfwfK3W/54y99u+eMtf7vlj7f8"
    "7ZY/3so3WPkIK99g5SOsfIOVj7DyDVY+wvK3W/54y99u+eMtf7vlj7f87ZY/3so3WPkIK99g5SOsfIOVj7DyDVY+ItD540Dn"
    "rwOdPw90/j7Q/QOB7l8IdP9EoPs3LH+45S+3/OmWv93yx1v+esufb/n7rXyAlS+w8glWvsHKR1j5CiufYeU7LH+45S+3/OmW"
    "v93yx1v+esufb/n7rXyAlS+w8glWvsHKR1j5CiufYeU7Au2/DrT/PND+60D7zwOdvwh0/iTQ+YtA50+sfnar393qh7f65a1+"
    "dqvf3eqHt/rlrX52q9/d6oe3+uWtfnar393qh7f65a39DNZ+B2s/hLVfwtrPYO13sPZDWPslrP0M1n4Haz+EtV/C2s9g7Xew"
    "9kNY+yUCvX880PvXA71/nj4L+i7ow6Avgz4L+i7ow6Avgz4L+i7ow6Avgz4L+i7ow6Avg/fMvHfmPTTvpXnPzHtn3kPzXpr3"
    "zLx35j0076V5z8x7Z95D816a9+y8d+c9PO/lec/Oe3few/NenvfsvHfnPTzv5XnPznt33sPzXp4+A/oO6EOgL4E+A/oO6EOg"
    "L4E+A/oO6EOgL4E+A/oO6EOgL4E+C/ou6MOgL4M+C/ou6MOgL4M+C/ou6MOgL4M+C/ou6MOgLyPQ/utA+88D7b8OtP880PmL"
    "QOdPAp2/CHT+5H/5///l//+X//958/+++sVXP/nqF1/95KtfffWzr3711c++/MKXn/jyC19+4suvfPmZL7/y5Wc/+/5zy59g"
    "+Rssf4Tlr7D8CZa/wfJHWP4K637aut+27set+3Xrftq637bux637dcufYPkbLH+E5a+w/AmWv8HyR1j+iv/5///n//+f///n"
    "9f/rPjzdl6f79HTfnu7j0319us9P9/3pPkDdF6j7BHXfoO4j1H2Fus9Q9x3qPjzdl6f79HTfnu7j0319us9P9/3pPkDdF6j7"
    "BHXfoO4j1H2Fus9Q9x3qPjzdl6f79HTfnu7j0319us9P9/3pPkDdF6j7BHXfoO4j1H2Fus9Q9x3qPjzdl6f79HTfnu7j0319"
    "us9P9/3pPkDdF6j7BHXfoO4j1H2Fus9Q9x1a/XZWP57Vb2f141n9dlY/ntVvZ/XjWf2GVj+i1W9o9SNa/YZWP6LVb2j1I1r9"
    "dlY/ntVvZ/XjWf12Vj+e1W9n9eNZ/YZWP6LVb2j1I1r9hlY/otVvaPUj6r563Wev++p1nz11C3UMdQt1DHULdQx1C3WM7qvX"
    "ffa6r1732VO3UcdRt1HHUbdRx1G3UcdRN1JHUjdSR1I3UkdSN1JHUrdSx1K3UsdSt1LHUrdSx1I3U0dTN1NHUzdTR1M3U0dT"
    "t1PHU7dTx1O3U8dTt1PH67563Wev++p1nz25BTkGuQU5BrkFOQa5BTmG7qvXffa6r1732ZPbkOOQ25DjkNuQ45DbkOOQG5Ej"
    "kRuRI5EbkSORG5EjkVuRY5FbkWORW5FjkVuRY5GbkaORm5GjkZuRo5GbkaOR25HjkduR45HbkeOR25HjBXr/WqD3zwV6/1qg"
    "988Fev9ioPdPBnr/YqD3T2ofnvblaZ+e9u1pH5/29Wmfn/b9aR+g9gVqn6D2DWofofYVap+h9h1qH5725WmfnvbtaR+f9vVp"
    "n5/2/WkfoPYFap+g9g1qH6H2FWqfofYdah+e9uVpn5727Wkfn/b1aZ+f9v1pH6D2BWqfoPYNah+h9hVqn6H2HWofnvblaZ+e"
    "9u1pH5/29Wmfn/b9aR+g9gVqn6D2DWofofYVap+h9h2qXlU9q3pV9azqZdXTqpdVT6teVT2relX1rOpl1dOql1VPK69QnqG8"
    "QnmG8hLlKcpLlKcor1CeobxCeYbyEuUpykuUp6heVT2relX1rOpl1dOql1VPq15VPat6VfWs6mXV06qXVU8rr1CeobxCeYby"
    "EuUpykuUpyivUJ6hvEJ5hvIS5SnKS5SnqF9d/ezqV1c/u/rl1U+vfnn106tfXf3s6ldXP7v65dVPr3559dNrXkHzDJpX0DyD"
    "5iU0T6F5Cc1TaF5B8wyaV9A8g+YlNE+heQnNU6hfXf3s6ldXP7v65dVPr3559dOrX1397OpXVz+7+uXVT69+efXTa15B8wya"
    "V9A8g+YlNE+heQnNU2heQfMMmlfQPIPmJTRPoXkJzVME+v410PfPgb5/DfT9c6D9F4H2nwTafxFo/4nex+p9rd7n6n2v3gfr"
    "fbHeJ+t9s97H6n2t3ufqfa/eB+t9sd4n632z3sfqfa3e5+p9r94H632x3ifrfbPex+p9rd7n6n2v3gfrfbHeJ+t9s/ox1K+h"
    "fg71e6gfRP0i6idRv4n6MdSvoX4O9XuoH0T9IuonUb+J+jHUr6F+DvV7qB9E/SLqJ1G/ifox1K+hfg71e6gfRP0i6idRv4nV"
    "b2/141v99lY/vtVvb/XjW/32Vj++td/A2o9g7Tew9iNY+w2s/QjWfgNrP4LVb2/141v99lY/vtVvb/XjW/32Vj++td/A2o9g"
    "7Tew9iNY+w2s/QjWfgNrP8LPnn/+2fPvP3v/wc/ef2HpQ0tfWvrU0reWPrb0taXPLX1v8QGLL1h8wuIbFh+x+IrFZyy+Y+lD"
    "S19a+tTSt5Y+tvS1pc8tfW/xAYsvWHzC4hsWH7H4isVnLL7DHD1z9czZM3fPHD5z+czpM7fPHD1z9czZM3fPHD5z+czpM7fP"
    "HgH2CrBngL0D7CFgLwF7CthbwB4B9gqwZ4C9A+whYC8BewrYW8AcPXP1zNkzd88cPnP5zOkzt88cPXP1zNkzd88cPnP5zOkz"
    "t88eAfYKsGeAvQPsIWAvAXsK2FvAHgH2CrBngL0D7CFgLwF7CthbwBw9c/XM2TN3zxw+c/nM6TO3zxw9c/XM2TN3zxw+c/nM"
    "6TO3zx4B9gqwZ4C9A+whYC8BewrYW8AeAfYKsGeAvQPsIWAvAXsK2FvAHD1z9czZM3fPHD5z+czpM7fPHD1z9czZM3fPHD5z"
    "+czpM7fPHgH2CrBngL0D7CFgLwF7CthbwB4B9gqwZ4C9A+whYC8BewrYWxDo/XOB3r8X6P2Dgd6/GOj9c4Hevxfo/YOB3r+o"
    "fmv1Y6vfWv3Y6rdWP7b6rdWPrX5z9aOr31z96Oo3Vz+6+s3Vj65+a/Vjq99a/djqt1Y/tvqt1Y+tfnP1o6vfXP3o6jdXP7r6"
    "zdWPrnkLzWNo3kLzGJq30DyG5i00j6F5E82jaN5E8yiaN9E8iuZNNI+ieQvNY2jeQvMYmrfQPIbmLTSPoXkTzaNo3kTzKJo3"
    "0TyK5k00jwINCC0ITQhtCI0IrQjNCO0IDQktCU0JbQmNCa0JzQntCQ0KLQpNCm0KjQqtCs0K7QoNCy0LTQttC40LrQvNC+0L"
    "DQwtDE0MbQyNDK0MzQztDA0NLQ1NDW0NjQ2tDc0N7Q0NDi0OTQ5tDo0OrQ7NDu0ODQ8tD00PbQ+ND60PzQ/tDwYAFgAmADYA"
    "RgBWAGYAdgCGAJYApgC2AMYA1gDmAPYABgEWASYBNgFGAVYBZgF2AYYBlgGmAbYBxoHvH8wD7AMMBCwETARsBIwErATMBOwE"
    "DAUsBUwFbAWMBawFzAXsBQwGLAZMBmwGjAasBswG7AYMBywHTAdsB4wHrAfMB+wHGhBaEJoQ2hAaEVoRmhHaERoSWhKaEtoS"
    "GhNaE5oT2hMaFFoUmhTaFBoVWhWaFdoVGhZaFpoW2hYaF1oXmhfaFxoYWhiaGNoYGhlaGZoZ2hkaGloamhraGhobWhuaG9ob"
    "GhxaHJoc2hwaHVodmh3aHRoeWh6aHtoeGh9aH5of2h8MACwATABsAIwArADMAOwADAEsAUwBbAGMAawBzAHsAQwCLAJMAmwC"
    "jAKsAswC7AIMAywDTANsA4wDrAPMA+wDDAQsBEwEbASMBKwEzATsBAwFLAVMBWwFjAWsBcwF7AUMBiwGTAZsBowGrAbMBuwG"
    "DAcsB0wHbAeMB6wHzAfsx/f+1Pf+1vf+2Pf+2vf+1Pf+1vf+2Pf+2tc/4evf8PWP+PpXfP0Tvv4NX/+Ir38l0P1zge7fC3T/"
    "YKD7FwPdPxfo/r1A9w8Gun/R9/7Q9/7S9/7U9/7W9/7Y9/7a9/7c9/7e1z/g61/w9U/4+jd8/SO+/hVf/4yvf8dXv/jqJ1/9"
    "4quffPWrr3721a+++tmXX/jyE19+4ctPfPmVLz/z5Ve+/My3v993f4Bvf7/v/gDf/n7f/QG+/f2++wN8+/t99wf49vf77g/w"
    "7e/33R/g29/vuz9A76v1Plvvq/U+W+/L9T5d78v1Pl3vq/U+W++r9T5b78v1Pl3vy/U+Xf0K6mdQv4L6GdQvoX4K9Uuon0L9"
    "CupnUL+C+hnUL6F+CvVLqJ9C76v1Plvvq/U+W+/L9T5d78v1Pl3vq/U+W++r9T5b78v1Pl3vy/U+Xf0K6mdQv4L6GdQvoX4K"
    "9Uuon0L9CupnUL+C+hnUL6F+CvVLqJ+COou6izqMuow6i7qLOoy6jDqLuos6jLqMOou6izqMuow6k7qTOpS6lDqTupM6lLqU"
    "OpO6kzqUupQ6k7qTOpS6lDqLuos6jLqMOou6izqMuow6i7qLOoy6jDqLuos6jLqMOpO6kzqUupQ6k7qTOpS6lDqTupM6lLqU"
    "OpO6kzqUupSchdyFHIZchpyF3IUchlyGnIXchRyGXIachdyFHIZchpyJ3IkcilyKnInciRyKXIqcidyJHIpcipyJ3IkcilyK"
    "nIXchRyGXIachdyFHIZchpyF3IUchlyGnIXchRyGXIacidyJHIpcipyJ3IkcilyKnInciRyKXIqcidyJHIpcytL3Fh+w9L3F"
    "Byx9b/EBS99bfMDS9xYfsPS9xQcsfW/xAUvfW3zA0vcWH7D0vcUHLH1v8QFL31t8wNL3Fh+w9L3FByx9b/EBS99bfMC3P823"
    "v823P863v863P823v823P863v863P9G3v9G3P9K3v9K3P9G3v9G3P9K3vzLQ/fOB7t8P9P6BQO9fCHT/fKD79wO9fyDQ+xdU"
    "r6qeVb2qelb1supp1cuqp1Wvqp5Vvap6VvWy6mnVy6qnlVcoz1BeoTxDeYnyFOUlylOUVyjPUF6hPEN5ifIU5SXKU1Svqp5V"
    "vap6VvWy6mnVy6qnVa+qnlW9qnpW9bLqadXLqqeVVyjPUF6hPEN5ifIU5SXKU5RXKM9QXqE8Q3mJ8hTlJcpTfPWjr3711c++"
    "+t2XH/jyC19+4stvfPWjr3711c+++t2XH/jyC19+4stvVE+r3lY9rnpd9bTqbdXjqteVJyhvUB6hvEJ5gvIG5RHKK1RPq95W"
    "Pa56XfW06m3V46rXlScob1AeobxCeYLyBuURyitUT6veVj2uel31tOpt1eOq15UnKG9QHqG8QnmC8gblEcorVE+r3lY9rnpd"
    "9bTqbdXjqteVJyhvUB6hvEJ5gvIG5RHKK3z7+3z7A337+3z7A337+3z7A337+3z7A337+3z7A337+3z7A337+3z7A337+3z7"
    "A3VfvO6T133xuk9e99XrPnvdV6/77Nk7wB4C9g6wh4C9A+whYO8AewjYO8AeAvYOsIeAvQPsIWDvAHsImLtnDp+5e+bwmbtn"
    "Dp+5e+bwmbtnDp+5e+bwmbtnDp+5e+bw2TvAHgL2DrCHgL0D7CFg7wB7CNg7wB4C9g6wh4C9A+whYO8Aewh0X7zuk9d98bpP"
    "XvfV6z573Vev++zZO8AeAvYOsIeAvQPsIWDvAHsI2DvAHgL2DrCHgL0D7CFg7wB7CJi7Zw6fuXvm8Jm7Zw6fuXvm8Jm7Zw6f"
    "uXvm8Jm7Zw6fuXvm8Nk7wB4C9g6wh4C9A+whYO8AewjYO8AeAvYOsIeAvQPsIWDvAHsIqBuoI6gbqCOoG6gjqBuoI6hbqGOo"
    "W6hjqFuoY6hbqGOom6ijqJuoo6ibqKOom6ijqNuo46jbqOOo26jjqNuo46gbqSOpG6kjqRupI6kbqSOpW6ljqVupY6lbqWOp"
    "W6ljqZupo6mbqaOpm6mjqZupo6nbqeOp26njqdup46nbqePJDcgRyA3IEcgNyBHIDcgRyC3IMcgtyDHILcgxyC3IMchNyFHI"
    "TchRyE3IUchNyFHIbchxyG3IcchtyHHIbchxyI3IkciNyJHIjciRyI3IkcityLHIrcixyK3IscityLHIzcjRyM3I0cjNyNHI"
    "zcjRyO3I8cjtyPHI7cjxyO3I8dSPrX5t9XOr31v94OoXVz+5+s3Vj61+bfVzq99b/eDqF1c/ufrN1Y+tfm31c6vfW/3g6hdX"
    "P7n6zdWPrX5t9XOr31v94OoXVz+5+s01j6F5Dc1zaN5D8yCaF9E8ieZNNI+heQ3Nc2jeQ/MgmhfRPInmTTSPoXkNzXNo3kPz"
    "IJoX0TyJ5k00j6F5Dc1zaN5D8yCaF9E8ieZNrPtp637buh+37tet+2nrftu6H7fu1y1/guVvsPwRlr/C8idY/gbLH2H5K6z7"
    "aet+27oft+7Xrftp637buh+37tctf4Llb7D8EZa/wvInWP4Gyx9h+StUb6keU72lekz1luox1Vuqx1Rvqh5Vval6VPWm6lHV"
    "m6pHVW+pHlO9pXpM9ZbqMdVbqsdUb6oeVb2pelT1pupR1ZuqR5W3KI9R3qI8RnmL8hjlLcpjlDcpj1LepDxKeZPyKOVNyqOU"
    "tyiPUd6iPEZ5i/IY5S3KY5Q3KY9S3qQ8SnmT8ijlTcqjrP3o1n51az+7td/d2g9v7Ze39tNb++2t/ejWfnVrP7u1393aD2/t"
    "l7f201v77dlLz5569tKzp5699uy5Z689e+7Zi8+efPbisyefvfrs2WevPnv22UvPnnr20rOnnr327Llnrz177tmLz5589uKz"
    "J5+9+uzZZ68+e/a5l4B7CriXgHsKuNeAew6414B7DrgXgXsSuBeBexK4V4F7FrhXgXsWuJeAewq4l4B7CrjXgHsOuNeAew64"
    "F4F7ErgXgXsSuFeBexa4V4F7Fnz703372337433763370337233743376333J/jub/DdH+G7v8J3f4Lv/gbf/RG++yu0T077"
    "5rSPTvvqtE9O++a0j0776rRPT/v2tI9P+/q0T0/79rSPT/v6tE9Q+wa1j1D7CrVPUPsGtY9Q+wq1T1H7FrWPUfsatU9R+xa1"
    "j1H7GrVPTvvmtI9O++q0T0775rSPTvvqtE9P+/a0j0/7+rRPT/v2tI9P+/q0T1D7BrWPUPsKtU9Q+wa1j1D7CrVPUfsWtY9R"
    "+xq1T1H7FrWPUfsaA71/L9D7BwO9fy/Q+wcDvX8v0PsHA71/L9D7B637Vet+1rpfte5nrftl637aul+27qet+1Xrfta6X7Xu"
    "Z637Zet+2rpftu6nLX+F5c+w/BWWP8Pyl1j+FMtfYvlTLH+F5c+w/BWWP8Pyl1j+FMtfYvlTfP3Tvv5tX/+4r3/d1z/t69/2"
    "9Y/7+td98xO++Q3f/IhvfsU3P+Gb3/DNj/jmV+gbp4+cvnH6yOkbp4+cvnH6yOlbp4+dvnX62Olbp4+dvnX62Ombp4+evnn6"
    "6Ombp4+evnn66Onbp4+fvn36+Onbp4+fvn36+JkbYI6AuQHmCJgbYI6AuQHmCJhbYI6BuQXmGJhbYI6BuQXmGJibYI6CuQnm"
    "KJibYI6CuQnmKJjbYI6DuQ3mOJjbYI6DuQ3mOOgbp4+cvnH6yOkbp4+cvnH6yOlbp4+dvnX62Olbp4+dvnX62Ombp4+evnn6"
    "6Ombp4+evnn66Onbp4+fvn36+Onbp4+fvn36+JkbYI6AuQHmCJgbYI6AuQHmCJhbYI6BuQXmGJhbYI6BuQXmGJibYI6CuQnm"
    "KJibYI6CuQnmKJjbYI6DuQ3mOJjbYI6DuQ3mOALdvxfo/sFA9+8Fun8w0P17ge4fDHT/XqD7B33vj33vr33vz33v7339A77+"
    "BV//hK9/w/f+2Pf+2vf+3Pf+3tc/4Otf8PVP+Po3gjyrfGpNrcRfd+RucfSPE6XLposbpn/NOfHanF9X6beMA1LfKTj69/m5"
    "3o2b6UDQxjenI/9Y+uXki6wDi5QL1rvYp9mLK+Y9/PeRfiVefq4xb9WKsx12zfina88//2q7/3XLpmkzBV3W5fuFpHtDHAw5"
    "LfakPrdDRV3b+UnK8Sk2ffvwX44C915lW5A5RvuLG5q0y/8+Ysng1bc0yJ5g1qDdyTNs7bb+QPyFnRI9vDZ8WJntQyOMmFu4"
    "2c776SMVmrot5uoqU6Lc+jhqQvNLgx9NT5jqxvGqFa7W7ztmSJI0m6MXfx7uyvW60Z4eC180Vr3JvfLtWxSnY6M6OVs/OFR+"
    "ychzbx+3qrYydOMeecLezJKsdqlfljfcc+Zu97ETf59fcPS4mbne/bvx8q+Rf7w5ffLF0i9FymUdWOxTsN4V885eXPlUkGeJ"
    "v66p1eLojtyly/5xIkz/dHHjtak5p9Jv59elvpNxQIiDSffGnhRyWqiofW4/Sbm286Zv41PkKPDhv2wL7r1qfzFzjCP93OtJ"
    "jRIvV5ydt2rGPx12/flX156vW7bdnylo07TfLyzrMmLu0Ag77xduVmhq+kirq2yLeevjlCjNL42aMD3h4EfHq6a60S7/hiYl"
    "g7+P2CB79S2DdieYtbVb8gzxF64/8PBap0Rltg8f9uBQztYjz5Vf0qra28eNe6wMfTNLnrClfklWe8+Z5Q3HTrzbvX7fCleT"
    "pBkzpPjzzdGv1w135Vj4aE/rTS4aa9+iXvka1YnTkX93Pgf8u/M54N+dzwH/7nwO+Hfnc8C/O58D/t35HPDvzueAf3c+B/y7"
    "8zng353PAf/ufA74d+dzwL87nwP+3fkc8O/O56B3sE/FFs/OW/HL0hcnB2YtV+TXyxv/Pf3mR+TRBef//i7XzHHrzv9WaUDG"
    "O6njpusfZk7NNvFy7zja4sQfZUs/C3Kqcq01XxO/urcgW4zMF9unGP9t038fCuS43SdqqM5rUz7Zm/RgiGkhJ8VO2zRopi7L"
    "Lnzv2fWvP/e3bfl61byzK3Z1+GfG34f7HXlZosbnR4MTTr+RqurxKFM+3pow6lLzSOmnFoq5rcrqCEPnjmhW+P7ORJ2uPRw2"
    "fHuZDMm7bT2wfmH8LdWzN5iVYPegJhvyt4v4PnjJhsvP7Ol+d+LYsHmy3Kyd7JdSj99WaxV6ZY/GrXMeerCk/LmR+Xot2tcx"
    "Tp1GT6OFPxar6OR60Tc/L34lXN3rVyv0rT9kTJokvs+v7/nxfX59z4/1fFvnw3q+rfNhPd/W+bCeb+t88Dnnc89zwHPB55zP"
    "Pc8BzwWfcz73PAc8F3zO+dzzHPBc8Dnnc89zwHPB55zPPc8BzwWfcz73PAc8F3zO+dzzHPBczP99dMGZ497l2vjvr5d/RD79"
    "5sXJL0vLFRmY9VOx3sHyVlw8+1TlZ0G+Jq615miL3DvKOkt1/zBx07WJN6fmb5XWnb+TekDGgyH2Jp0Ue1rIqKFu90n5pPPa"
    "b5tSjC+Q478PC7K9unexfYzM/Y78fbjG55clzq5YNe+fGbs6/PVnz64tX+9vGzRT2qYXvndZNndEhKH3dzYrPLVQpPRVVsfc"
    "9vFWlCmXmk8YlXD6o8FVj99Ilb9dkw3BS0Z8n73Bluq7B81K0G1rhuQL4x9Yf+1hok7bywwbfuhB65znRi4pX63V47c9Gode"
    "meVm2Dy/lKqd7Myehssnju1+t2/9qxXSJBky5nnx6JvrXr8SLvyxp9Em14tVdNG+fL3qNOoYB58NnxGfDZ8Rnw2fEZ8NnxHf"
    "Db4jfDf4jvDd4DvCd4PvCJ8NnxGfDZ8Rnw2fEZ8NnxHfDb4jfDf4jvDd4DvCd4PvCJ8NnxGfDZ8Rnw2fEZ8NnxHfDb4jfDf4"
    "jvDd4DvCd4PvCJ8NnxGfDZ8Rnw2fEZ8NnxHfDb4jfDf4jvDd4DvCd4PvyPp81vdjfT7r+7E+n/X9WJ/P+n6s9zPr/c56P7Te"
    "L633M+v9zno/tN4v9d+rn0f/vfp59PvS71O/L/0+9d+rn0f/vfp59PvS71O/L/0+dZ7rvNffA/290Hmu815/D/T3Que5znv9"
    "PdDfC53nOu/190B/L3729z8863jm8azjmcdZwJnAWcCZwLOOZx7POp55nAWcCZwFnAk863jm8azjmcdZwJnAWcCZwLOOZx7P"
    "Op55nAWcCZwFnAk863jm8azjmcdZwJnAWcCZwLOOZx7POp55nAWcCZwFnAk863jm8azjmcdZwJnAWcCZwLOOZx7POp55nAWc"
    "CZwFnAm8q+KdFe+qeGfFuyzeafEui3davKvinRXvqnhnxbss3mnxLot3Wrwr450Z78p4Z8a7NN6p8S6Nd2q8K+OdGe/KeGfG"
    "uzTeqfEujXdqvKvinRXvqnhnxbss3mnxLot3Wryr4p0V76p4Z8W7LN5p8S6Ld1q8K+OdGe/KeGfGuzTeqfEujXdqvCvjnRnv"
    "ynhnxrs03qnxLo13an6P/F75PfN759+Bfxf+nfh34/fI75XfM793/h34d+HfiX83Pkd8rvic8bnjc8jnks8pn1s+R3yu+Jzx"
    "ueNzyOeSzymfW/0+9PvS71O/b/176N9L/57699bnQZ8XfZ70edPnUZ9XfZ71edf3XX0f1vddfR/W9119H9b3XX0f1vddfR/W"
    "9119H9b3XX0f1vddfR/WeaTzSueZzjudhzovdZ7qvNV5pPNK55nOO52HOi91nuq81fOs513ngc4LPc963nUe6LzQ86znXeeB"
    "zgs9z3redR7ovLDmmzUfrflmzUdrvlnz0Zpv1nz05be+/NiX3/ry45/9/c/3f+/77/f9/nz/fvp59PPq96Hfl34e/bz6fej3"
    "pZ9HP69+H/p96efRz6vfh35f5BjkGuQc5B7kIOQi5CTkJuQY5BrkHOQe5CDkIuQk5CbkGOQa5BzkHuQg5CLkJOQm5BjkGuQc"
    "5B7kIOQi5CTkJnwv4XsK30v4nsL3Gr7n8L2G7zl8L+J7Et+L+J7E9yq+Z/G9iu9ZfC/hewrfS/iewvcavufwvYbvOXwv4nsS"
    "34v4nsT3Kr5n8b2K71nk5OTm5Ojk6uTk5Obk6OTq5PTk9uT45Prk9OT25Pjk+rwn4L0B7xF4r8B7At4b8B6B9wq8p+C9Be8x"
    "eK/BewreW/Aeg/cagdZfgdaf1nyx5pM1X6z5ZM1Xaz5b89Waz9Z8s+ajNd+s+WjNN2s+WvPNmo96nvW86zzQeaHnWc+7zgOd"
    "F3qe9bzrPNB5oedZz7vOA50XOk913uo81nmt81Tnrc5jndf6e6K/N/p7pL9X+nuivzf6e6S/V9b3a/19rO/X+vtYz5f1fFrP"
    "l/V8Blp/BFp/WXzD4iMW37D4iMU3LD5i8Q2Lj+A3Cb9N+I3CbxV+k/DbhN8o/FbhNw2/bfiNw28dftPw24bfOPzW4TcRv434"
    "jcRvJX4T8duI30j8VuI3Fb+t+I3Fby1+U/Hbit9Y/NbiNwm/TfiNwm8VfpPw24TfKPxW4TcNv234jcNvHX7T8NuG3zj81uE3"
    "Eb+N+I3EbyV+E/HbiN9I/FbiNxW/rfiNxW8tflPx24rfWPzWqt9B/RDqd1A/hPod1A+hfgf1Q6jfQf0Q6ndQP4T6HdQPoX4H"
    "9UME2n8VaP+Zr37y1W+++tFXv/K9nu/5fK/nez51AXUCdQF1At/r+Z7P93q+51MXUCdQF1An8L2e7/l8r+d7PnUBdQJ1AXUC"
    "3+v5ns/3er7nUxdQJ1AXUCf43l/73p/73l/73p/7vr/5vj/6vr/5vj+q30X9MOp3UT+M+l3UD6N+F/XDqN9F/TDqd1E/jPpd"
    "1A+jfhf1w/jqN1/96KvffPWj9XxYz5f1fFrPt3U+rPNlnU/rfP/s97++74++76++78++7++WP8Tyl1j+FMvfYvljLH+N5c+x"
    "/D2+7w++7y++70++72/W+4n1fmO9H1nvV9b7ifV+Y70fWe9Xvv5hX/+yr3/a179t+Ussf4rlL7H8KZa/xvLnWP4ay5/jy298"
    "+ZEvv/HlR/q+pe9j+r6l72P6vqXvY/q+pe9j+r6p76P6vqnvo/q+qe+j+r6p76M6z3Xe6++B/l7oPNd5r78H+nuh81znvf4e"
    "6O+FznOd9/p7oL8XgeYPgeYvP/v9l3W/at3PWver1v2sdb9s3U9b98vW/bSvfvPVj776zVc/UkdQV1BnUHdQh1CXUKdQt1BH"
    "UFdQZ1B3UIdQl1CnULdQR1FXUWdRd1GHUZdRp1G3UUdRV1FnUXdRh1GXUadRt1n60NKXlj619K2ljy19belzS99bfN+6H7D4"
    "vnU/YPF9637A4vvW/YDlr7H8OZa/xvLnWP4iy59k+Yssf5J1P2TdL1n3U9b9lnU/Zt2vWfdz1v1eoP0HgfZf6HnU86rnWc+7"
    "zgOdFzpPdN7oedTzqudZz7vOA50XOk903vzs9x+WP9jyF1v+ZMvfbPmjLX+1r79b30f0fUXfZ/R9R9+H9H1J36f0fUvfR/R9"
    "Rd9n9H1H34f0fUnfp/R962fPP1r3a9b9nHW/Zt3PWfeL1v2kdb9o3U/65rd882O++S3f/Fig+WOg+evP3n9g8TWLz1l8zeJz"
    "Fl+0+KTFFy0+Gej//0B//779Jb79Kb79Jb79KYHu3wh0/4jv/aXv/anv/aXv/enPzj8D7T8KtP/qZ8+/+OanfPNbvvkx3/za"
    "z55/931/9H1/9X1/9n1/982v+uZnffOrvvlZ3/4M3/4O3/4Q3/4SX/+kr3/T1z/q61/17c/x7e/x7Q/y7S/y7Q/27S/27U/2"
    "7W8OdP4i0PkTq1/W6qe1+mWtflqrX9fq57X6da1+3p/d//6z559/dv3v21/q25/q21/q25/6s9///uzv/z/739/KF1j5BCtf"
    "YOUTrHyFlc+w8hVWPsPXv+Drn/D1L/j6J372/g/N62meT/N6mufTvKDmCTUvqHlCzetpnk/zeprn07yg5gk1L6h5wkD7DwLt"
    "v7D8aZa/zfLHWf46y59m+dssf5zlr/P1r/r6Z339q77+2Z89//+z77/62fnnz77/zcp3W/lwK99t5cOtfLeVD7fy3VY+PND3"
    "T4G+fwt0/ijQ+Svrv2/9+6z/vvXvs75f6+9jfb/W3yfQ+7cCvX/M4nMW37P4oMUXLT5n8T2LD1p80be/2Lc/2be/2Lc/OdD5"
    "g0DnL352/8vP3n/6s9//BLp/NdD9s9Z/3/r3Wf99699nfb/W38f6fq2/z8++/9W3P8y3v8y3P823v83i0xbftvi4xdctPm3x"
    "bYuPW3zdd3+M7/4a3/05vvt7fPPzvvl93/4A3/6Cn73/+Wfff+27v9N3f6jv/k7f/aHWfidrP5S138naD2Xtd7L2Q1n7naz9"
    "UD/75/fdX+C7P8F3f4Hv/oSfPf/7s/Pfn73/y7e/07c/1Le/07c/NND7RwO9f9XXv+3rH/f1b/v6x3/2/R8/u//jn9+25OzX"
    "cEGTaGdLD/q1yMJ11VpPnpVlcMzaY9af7F604sQQ93+v9bHZ1ZZJzzTIFzJ4xPCdjzeqfOT85T3Xwl6o1+XAsLFzplbJmvdW"
    "hpfBKnVcU7dnnwSxxiW7/TRczfbl84d5NXP+9bt/RP7ct87csq/bfWrz5FmiKUdbfAm69cTIbYuTjEo+pHDXqG+mvQidrtOk"
    "/4o3j7Rk35WqZY59GPjt4aLpywqNL3YxU7YIe//skDl1/+HP/96deGmP3j/ibHhQ4d7G7znWlmu1YvPp/V9vzGj8y53DCUuk"
    "Wp4+SNxNUd6NWHkzV8bsh7rlXl2wxtBebd+mKJlnZ/VVj+ZFP3hq9r8FUtZ/H3vXhBhNt4caMDrepTRpH8c/t6PUX7l2Ze9V"
    "sX/o4ovTflg9ukHw6i/7jUkTO1r5Ef9uH/536sJPrtftdHLobzsnb008suGg3PFWdZ23+UW9lCuPX3iU8M+PN9akWrFjYfzo"
    "j7tvqvYsX7OHSUZdbPdrh7nNLyfP86VYxpaVwpUc+3p2tzvbagX9fir/lLKVr+6pX7NF1Ey984YPcb7C6fmLqky797b14CMx"
    "r+R40PhTmx5/RRryrfakVn+kTxd3Q4G1cc4lGngzQqO9EZf9s6XLxKZ39x9OEetpn2HrQvbsfGzGpfuzloRtUirbiY4H2rf9"
    "r8yP9V/fFx23dOqE29Pf1Kizr1yh0lULzrx1KMHvOX9ZnnVOhncxXmUpMiDKtbMbk2X+vDtMkMgLjvZNGup5iYNnxgfrv7ld"
    "9+ZX136s2Wty/h1LH/c8V/pS9RGthpTJ863ZPytO1Ck5LHGy7dlyZU2X++6UNY1Sle+9M3TMDVkGHRs4Ot+TMzefTb995K9g"
    "4dffmzP7wcmOiTKV2xh2a9fT13ZFeppw5r+r67WZ+OnNixi/Vqn653/Fj9Zf3uTr1E4Jon9f13ZehVnx+8QKHrLLqwHJo7Us"
    "9Uuxzn+vyrHs8vX0d2aMvB902p4k3QYvLnEre5oF2+Ik/SPcxcjzaxfpl7da1LQdMj8cfvBG49bjgxzPOKFolLG1PswNc2X3"
    "pBR1L2xaOaZp3L4LD/1+NmWEJS8LH3i+t8bbeD8KNjwfceiXR5UbtMj5bv++1yEq/jZuUaEtZUOl/ty+wKlKow6/j90jw6hy"
    "w1rc+P1M2Vrllx1uMy/vl/Xf217u0nvgjqd/b14+Nlftbkf7Z+sTed2WiDPv3n/y7NzQ37KnyZI/ybYRKUp2b5hh1qYCtx/H"
    "PhDm7JV/2/9412z8xhrTty6cuvZOiLD/9VgdPkeZznFunZ8S959SG5pH/dgvabsPIYMPinKkYOXGKSs9itYh3ufZS+sfa9J3"
    "ZbJeM/bdDJUo+fztWdMVetBzSZGOFYLEaD1teNp7Vy9mWnEo9cRf/my5+9KiSHVexZo8rnCxAQtqXo9ZN8LzkZ1yRk+fp+LD"
    "/UV3rXr/a7iToYs3SvCp3us1i/84NSbxtYPVT885Hn/wpAZdc2f8WjpoiZ1/pXqZcMiJC1Uyv2na6kXV0d8mzK2W722wvXs6"
    "V3jmOpw2Rfl+KkOnCf9VX33lyIaeQ0Z8q/8pbdJoFRPlK1bvw9wIB0tE3dN9SrX9v2UdOvbajqbJ/i4apMXZGGHfFR9VJ+If"
    "fbLFXFJuXqSJm8dEX/ijVvt+oWa9vFA284GPt/qGbrdr8shu6crPmX0xxODmKZf3/j3ui1iv9rX+pdI/48bPb5A3Z8idK24k"
    "DDf1y+v8y1oluJ7nctDR8fun//frw2a7U4VfeXdYgYwpnp9bf2zbxoHbW146M/1kozsF6z5KHbtXlgfH17bt0bhNwycdulxd"
    "sGpvrjD3Hx8tubXGpOEDfn1a+2a8JqWSD1pz+P262zWrpJnR8fSixJWrFjpf+lCct7nvLS5cJsmJpZk+55gZeVr24MG6FtlS"
    "88PvG/57Pqfb/KF1QzV72rrg4fwZ1zcJ3eNH285DcnV/GSTO195NE2/8o8/ZWC+W3K4yeOyNFi2X1p74PUzeqim/ldh3otbU"
    "Co8GTI8RbuSmVSVbZTs/4pfUIae061Suf9Is+7cvfnDlSdAzj/MU2Fnj3aJI7ZvvPboyX9/6H8cN/Hf21eTFF7zf0eV1hHTP"
    "omZ9lfC3XXWqX4re8a+5bVYX7lVqzbU7s/6JfbrRvOVl4maOuCXDshX1Lg5PU3Hr7gS3wq/NdLzxoWA5K627vK3Q59HHvjxs"
    "WHlC2AMNgt9/c7fnp657ktxLcfLtmNwhIp8rGjP9hesdDlaLP/7Xv4sVKV82+8Io8TanmpH2z9KTE+UYdOTUzVHJog2bNK3f"
    "zPLj42Xpd/zc3WGJY40aN2vQ1MnJuxcqUbpk5nkxEv2bbkrGpmdfTsgXJPqpglFTn7ncZW+l2NXHRNzTONTtDzd7f+t4IMWt"
    "JEca/PdL1mqbru8s9n344R9Pm2xPs2pJraujM1TZsT/OvdAbs/Uot+HSg2lz4p+vv3BxhYTZw8bM+S5ugX01Kl+L3LXbghbr"
    "i3+d1Hfz9Iu/Fp77emuH92FSPXqe/7dtdV7ND9e59cETS3MPbBR0Rqd2pQanzLF7y/I7N16EvFDmWZ/ZUSINXbesbLNMp4cE"
    "S9+m7co/xn6OkOv3pJ+K7Dpab+bHnn8mW1t7wMloT1bcr9h/4pVjedKubhi+15eW7Ufk/fttiAR131Rdc+jxP38tGlkzeKuH"
    "zYvWqBTp2Jq9p1o2C7509revR/JG2VMqVPe+nQocT1w45qMWG181eTF60p1PKxPOetn86eJ6Sbb0+H7+S6LsYw91q/k8R4P/"
    "kh6c3qjn1vpZb6YqHebkuhBt0kRblut9rB8P6lT988TUzMv/Sr3k73LFJqet3D5/jCv/bIg4/vb9uAV3jrmee97nmf1/jdf7"
    "UoSorWu97XUhfZxW++aWTf7mjwl1p3VdmCzdgeHVyx/+N8HmjL/lG3FtyqLXRfNkC915VJYbD8uk/JjzbIp+FR7fq7Zi99EF"
    "A4Y0DR8kXPS1seMPrB25S4mgV+cMDbvj3fbBmTKMvHhu/uVNIc88+f3usF3b+pQsNGjc6SINi6/6ZX2V1R2fdbjVduKHxu2C"
    "7a84I1ywI6+G7VoZr+y98KnCTLn4X/JluRbl/pzw+/m4o0vmybj9xolqlT7WLVS6+N7Hk8pEyFsz5sFGPY592Pm24NypFb6N"
    "eTR7XK92ETc/Oz35QOug8yZ221eg8Ko5IQ+1mvX32vR7jr/oO/xB/BSVm87MtiNKyujXo25p+8uTUQl2j2jS5mm+k13bN35d"
    "/X3/EJ1+i9PgWqRQOZcvvlT0x/Ox9VY/7Djh8ruwFf8oMT777y0PX2i4tHual5kznKpRP1n5T9OKBEkUa8WGOv92uHXnzxz3"
    "e54ZmLrK3XVLru5fkO5Nsxi3Fybderbfld5V18xYn2lk80Fp//oncpZfpw/9MrhY7Ghd+mzcdO5mqSSd8x/NWi74kFrbviae"
    "Xzt0iwE7xked9GlO1zqD6kbOUmZVmH8efI84+ECX4WODDng/pfSpXTl/bdt9afzqUR6l6bWw5PWpfYM1XZA5z5bgl5bt+RCk"
    "5bwqEydc+Ngh1ZFxG38v1fHdk8Y9Yq1J/yNG8jjVivz237W/1w0b1eTLrN57K2bPN3n0qxrhFhXavS96tNNvwg8pGLrW5itJ"
    "GhTu2eqXf8uPqddv5OOUS+bn338z0rGnL0/c3VCp9rR092vWT5C0wqY+x8u+TnSnQNGVZzunmFu56skSM2KGzNo+xM5iycot"
    "P/w1x/RMF+NdzTs01MC4EWJ/m53rbYsVtxfnHpE49ZmHW9M+/3ywTdgMM881PF/83os/jq5dvX1b/xut//yrUbNOzy63S5gx"
    "W7dDt5qv/6Xxvz8Wzr6yJtLxUxlmVh10bkC6HufjzzgcZ16RkQlvPqxUOkiUNnMqV0+xLcnLj4eG77s/a+WEHKkWbW51JHnY"
    "d6sqxBrRMk2ijdeG9i5VstvWB0+vN+oSYv6HiT2LBr9Re+3Xrv8M253tvxpXi6UNP/lxgqR5ap5ZFq9stf61XhzrMKn72fJ/"
    "ljnxd7I+S1/vXfAob4zm6+fu2LAl05IVodrGrN+6bpPVwUIXDLcz1/SBWd43TZl1Xdw3FzoX+P3u22/ZI+4/WThx6nvtNh0I"
    "eSvo5SoH/xjzKXr7J78+K3600POLl5ZPabg4zF9fhoyaFmFstD0Zb+fvOHXwb7u2j/tep0XU9M1y9x39qkSvTrHvnM6XOfL4"
    "Bv3KVaz3OefcJh+zjX8VPWjMoeEGZjoZ62ySXxoefX875ca7N5Kn65P9n+cNzozetObfHQer3HlU+nKbS2M3N362r1OupFH/"
    "On+rW6Nm7dre3B386eEsqxakvd93VOUZhVeP2FYkY5RW1R4nnlSx7paHe7+WuVqj3oo03S/OK5n1RbTvBffknZzn5f45hVKV"
    "Whf67wJh4o7ZHq9L8wefehers3XWgWS93l750KLfoJ3t3YNXoWaM1HHe/Br70LFyy0JV/dZ/eubctU90HBe2ftfyrTNcWF89"
    "RNkBQX5cT7Q45PwS+eNXGvZ7z+XvpiWcvdY9eMUnfB4SYebgHkeGB3v9JOLIiaeLLu2Q4l6CWpEXdv4z/ZSpf6xsGv7L8UXn"
    "Im3IkW9Jy27dK2x5Nihj3GzFqzy/emFYyVYvsnYqs+Dg+K8hXm2dUOK/fukvL8obr/PT5k3+Sjv9Touw0e6WWlj4242W66at"
    "jl7uR8/Kvfo+WTXpxIiqOe5tbLwi4a3vBVJ/Wp7ufun463s0vHgyw/aO44bHbPrnmLq/Zlp5/u22j4d2Rf1ce8jk2L/8M6vW"
    "vyl7z96fJ0aXa1GuFEp2eE6lxTMePbze/ku+pTs2Hy2be8qSIhFPJ3qddG7N1sfnjXwZblPX3TvXhPkjQZLEQSPcPpOqaPlQ"
    "R9rW/3vt7/MH1Ege/tLEN3tyzpwaZOjAUWOz9KnWpk7FFPWCbVgWevRv7XI92Jumf/BY1Q/kD3ls39kGkYoNLnguTuQON981"
    "+9DoceZT2d+vzpT9XpDFn6vt+69Jr7ajssxdN2zmh1JpzozpvubT0ttJg32bMPx+wc39QsT97c8Sc1KE6X+pZ+/JYfOlG1H4"
    "4aK1R65GvHs2Y7N2b66Mrr7l2cKbsU/OGlKr8oJGjbP+8mpaydepak6qsuvo1rofq3ZddWtv6N8HLa/Q8E7TbYkzH3jZOVTz"
    "nIN71I8Z6UeX0h0yzMhTpFDZTdETLmmVbHzK3JGnFHtxff/QgfHT9h03cuLUwyGn1/76KHybbu87PUn9OP2xHLO/3ChzOVG4"
    "UxeTxIlW49Df8/75dWPyARcqRj2+oV6B7cGfRzjYYve5f+vk6vOu/PrWD97uifI9b4I/Kp3I1vGveOfL7Wyw8vSO4u1jLRv7"
    "dP6KlteC5o9RtP7KiIlSbahT4/2BdN8fjhl4JFeKOdMa7luy8cvctCH6NS4UZ+2r0C3P7Vw89kbioLuGXBlfq9PFYUkOxoo6"
    "rn/k5eVqF31+v0zy6qfvRgs2tcq19NkK/7Egxq29I6t2vfzXlGK7C7Ye9U/HNJvPJItSovjg9o9ud1nfLezJFtM7r/h0qlLp"
    "CN2X/vs6z54BJ1Ln+9j826Xt0es97pn5tyCf35TNcPR6ry0pn7yIdCjc4Wpnay578PVY061Z4m3btGr1/DD5F7X5s0HsHeEr"
    "Ngu55pfyw/PmmHh83dDslRvNeNkkZ/ykP0qN7hvzWbseBRJezTqiyMy2b3PX/T1u71kf7pS8l/Hm+f0VJrW6MK/Du4WhJgQf"
    "1Oe/X2cn+Hvy00wN2kZZ9PrYkEsdEm4f1vRK4jqrd8a90LFvwxVZrp16OWvCx+C5y3brl3ZuxFzhdkdY2C7O27HBro/v3v5N"
    "khPN2vR4VvLRjHjRE5x7PvHGmhCVP0fLGXPwwTN51qfcnOJe0FuHQ46pnjzTvF0nS5V7UKhu1RpX3w2tEjVpsTAXezY+/XDO"
    "k3o7BlW8Pfp9n5FlvizfuPfy1qxPu4b9tiXvgqMz99UvvbL/sozjuvy/AOYAGf+ZNGO7Dy0+hJbkmFoHDGmfqajK/1Y9aiHU"
    "LFIcl0Sk4z+8Qxd1m2skBn7CEBgos7fGW+DxjkCv92yLxeoVT0dYjCpOdNbIfbVmNe8uMc5GfztR5oVcHwAIsqpCo23+/Hwp"
    "+WTMmjZeWFhXAGVXWHBSB1gCBUx6XHVkRFJPQHpHXk98dEECd1kOeEZkVXNQX05gfmVDU2JbeXxyV1kCfUVjcmUEWF1mNDIy"
    "PWoPPTIaOG0yaG8mEDYfDi44JSoQLTQlFh4raB0zZBIsDj8ZOjUkChQPKTkIMRMWGD0zaBcvCRgPbjI3DNzHxbk="
)

_IV = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]
_K = [0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
      0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
      0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
      0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
      0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
      0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
      0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
      0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]
_PERM = [0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11]
_VERSION = 0x27
_FLAGS = 0x00

_TABLES = None


def _tables():
    global _TABLES
    if _TABLES is None:
        raw = zlib.decompress(base64.b64decode(_TABLES_B64))
        assert len(raw) == 0x24000 + 0xa000 + 128
        _TABLES = (raw[:0x24000], raw[0x24000:0x24000 + 0xa000],
                   raw[0x2e000:0x2e000 + 64], raw[0x2e040:0x2e040 + 64])
    return _TABLES


def _rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & 0xffffffff


def _compress(state, block):
    w = list(struct.unpack(">16I", block)) + [0] * 48
    for i in range(16, 64):
        s0 = _rotr(w[i - 15], 7) ^ _rotr(w[i - 15], 18) ^ (w[i - 15] >> 3)
        s1 = _rotr(w[i - 2], 17) ^ _rotr(w[i - 2], 19) ^ (w[i - 2] >> 10)
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & 0xffffffff
    a, b, c, d, e, f, g, h = state
    for i in range(64):
        S1 = _rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25)
        ch = (e & f) ^ ((~e & 0xffffffff) & g)
        t1 = (h + S1 + ch + _K[i] + w[i]) & 0xffffffff
        S0 = _rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22)
        maj = (a & b) ^ (a & c) ^ (b & c)
        t2 = (S0 + maj) & 0xffffffff
        h, g, f, e, d, c, b, a = g, f, e, (d + t1) & 0xffffffff, c, b, a, (t1 + t2) & 0xffffffff
    return [(x + y) & 0xffffffff for x, y in zip(state, [a, b, c, d, e, f, g, h])]


def _sha256_with_prefix(prefix_block, data):
    st = _compress(_IV, prefix_block)
    n = len(data)
    off = 0
    while n - off >= 64:
        st = _compress(st, data[off:off + 64])
        off += 64
    tail = data[off:]
    total_bits = (64 + n) * 8
    if len(tail) > 55:
        st = _compress(st, tail + b"\x80" + b"\x00" * (63 - len(tail)))
        st = _compress(st, b"\x00" * 56 + struct.pack(">Q", total_bits))
    else:
        st = _compress(st, tail + b"\x80" + b"\x00" * (55 - len(tail)) + struct.pack(">Q", total_bits))
    return struct.pack(">8I", *st)


def hash1(data):
    """SHA-256 变体：SHA256(b6 || SHA256(b5 || data))。"""
    _, _, b5, b6 = _tables()
    inner = _sha256_with_prefix(b5, data)
    return _sha256_with_prefix(b6, inner)


def _cipher_block(block):
    T, S, _, _ = _tables()
    b = bytearray(block)
    for r in range(9):
        b = bytearray(b[_PERM[i]] for i in range(16))
        out = bytearray(16)
        for j in range(4):
            w = 0
            for k in range(4):
                idx = r * 0x4000 + (4 * j + k) * 0x400 + b[4 * j + k] * 4
                w ^= struct.unpack("<I", T[idx:idx + 4])[0]
            out[4 * j:4 * j + 4] = struct.pack(">I", w)
        b = out
    b = bytearray(b[_PERM[i]] for i in range(16))
    for i in range(16):
        b[i] = S[0x9000 + i * 0x100 + b[i]]
    return bytes(b)


def hash2(digest):
    padlen = 16 - (len(digest) & 15)
    data = digest + bytes([padlen]) * padlen
    return b"".join(_cipher_block(data[o:o + 16]) for o in range(0, len(data), 16))


def calc_hash(inp):
    if isinstance(inp, str):
        inp = inp.encode("utf-8")
    return zlib.crc32(hash2(hash1(inp))) & 0xffffffff


def glibc_rand_first(seed):
    """glibc random()/rand() 第一个返回值（srand(seed); rand()）。"""
    if seed == 0:
        seed = 1
    r = [0] * 344
    r[0] = seed & 0xffffffff
    for i in range(1, 31):
        r[i] = (16807 * r[i - 1]) % 2147483647
    for i in range(31, 34):
        r[i] = r[i - 31]
    for i in range(34, 344):
        r[i] = (r[i - 31] + r[i - 3]) & 0xffffffff
    return ((r[313] + r[341]) & 0xffffffff) >> 1


def seed_from_process_start(start_sec):
    """进程启动秒 → libkwsgmain JNI_OnLoad 里的 srand(time(NULL)); rand()+1。"""
    return (glibc_rand_first(start_sec) + 1) & 0xffffffff


def build_sig3(inp, seed=None, counter=1, time_sec=None, version=_VERSION, flags=_FLAGS):
    if seed is None:
        seed = seed_from_process_start(int(time.time()))
    if time_sec is None:
        time_sec = int(time.time())
    h = calc_hash(inp)
    blob = bytearray(24)
    blob[0] = 0x41
    blob[1] = 0x51
    blob[2:4] = struct.pack("<H", version)
    blob[4:8] = struct.pack("<I", seed & 0xffffffff)
    blob[8:12] = struct.pack("<I", counter & 0xffffffff)
    blob[12:16] = struct.pack("<I", h)
    blob[16:20] = struct.pack("<I", time_sec & 0xffffffff)
    blob[20] = flags
    blob[21] = 0x0d
    blob[22] = 0x00
    cs = (-sum(blob[:23])) & 0xff
    blob[23] = cs
    for i in range(23):
        blob[i] ^= cs ^ i
    return blob.hex()


def decode_sig3(sig3):
    b = bytes.fromhex(sig3)
    cs = b[23]
    blob = bytearray(b)
    for i in range(23):
        blob[i] ^= cs ^ i
    return {
        "magic": blob[0:2].decode("latin1"),
        "version": int.from_bytes(blob[2:4], "little"),
        "seed": int.from_bytes(blob[4:8], "little"),
        "counter": int.from_bytes(blob[8:12], "little"),
        "hash": int.from_bytes(blob[12:16], "little"),
        "time": int.from_bytes(blob[16:20], "little"),
        "flags": blob[20],
        "b21": blob[21],
        "b22": blob[22],
        "checksum": cs,
        "sum_ok": (sum(blob) & 0xff) == 0,
    }


def _selftest():
    here = os.path.dirname(os.path.abspath(__file__))
    samples = json.load(open(os.path.join(here, "samples", "sig3_samples.json"), encoding="utf-8"))
    npass = 0
    for s in samples:
        d = decode_sig3(s["sig3"])
        want = (s["version"], s["seed"], s["counter"], s["hash"], s["time"], s["flags"])
        got = (d["version"], "%08x" % d["seed"], d["counter"], "%08x" % d["hash"], d["time"], d["flags"])
        re = build_sig3(s["input"], d["seed"], d["counter"], d["time"], d["version"], d["flags"])
        hit = (want == got) and (re == s["sig3"]) and d["magic"] == "AQ" and d["sum_ok"]
        npass += hit
        print("%s input=%r hash=%08x ctr=%d seed=%08x time=%d" % (
            "PASS" if hit else "FAIL", s["input"][:40], d["hash"], d["counter"], d["seed"], d["time"]))
    print("selftest: %d/%d %s" % (npass, len(samples), "OK" if npass == len(samples) else "FAILED"))
    sys.exit(0 if npass == len(samples) else 1)


def main():
    ap = argparse.ArgumentParser(description="快手 __NS_sig3 离线计算")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--input", help="传给 atlasSign 的字符串（path+sig）")
    ap.add_argument("--path", help="请求 path")
    ap.add_argument("--sig", help="32 位 sig（与 --path 拼成 input）")
    ap.add_argument("--seed", help="seed（默认按当前时间模拟 glibc rand）")
    ap.add_argument("--counter", type=int, default=1)
    ap.add_argument("--time", type=int, default=None, help="Unix 秒（默认当前时间）")
    a = ap.parse_args()
    if a.selftest:
        _selftest()
    inp = a.input
    if inp is None and a.path is not None and a.sig is not None:
        inp = a.path + a.sig
    if inp is None:
        ap.print_help()
        sys.exit(2)
    seed = int(a.seed, 0) if a.seed else None
    sig3 = build_sig3(inp, seed=seed, counter=a.counter, time_sec=a.time)
    print("input :", inp)
    print("hash  : %08x" % calc_hash(inp))
    print("sig3  :", sig3)
    print("decoded:", json.dumps({k: ("%08x" % v if k in ("seed", "hash") else v) for k, v in decode_sig3(sig3).items()}))


if __name__ == "__main__":
    main()
