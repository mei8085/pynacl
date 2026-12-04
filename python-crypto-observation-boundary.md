# PyNaCl 比较与签名验证的观察边界分析

> 面向把 PyNaCl 的**比较**与**签名验证**结果转换为对外错误的通信服务封装层。
> 核心问题：调用者能从返回值、异常类别、时序与错误传播中获知哪些事实；哪些差异属于公开格式校验；哪些差异可能触及应受保护的材料；恒定时间保证到底覆盖到哪一层；以及服务层应如何设计对外错误与日志。

| 项目 | 内容 |
|---|---|
| 分析对象 | PyNaCl 工作区快照（分支 `task/800`，HEAD `ca15a18`，`src/nacl/__init__.py` 标注 `__version__ = "1.6.2"`） |
| 内置原生库 | 仓库内 vendored libsodium 源码树 `src/libsodium`，`configure.ac` 标注 `1.0.20`，`ChangeLog` 顶部为 `1.0.20-stable`（1.6.2 changelog 记载其用于修复 `CVE-2025-69277`） |
| 分析日期 | 2026-12-04 |
| 方法 | 通读 Python 封装、CFFI 绑定、libsodium C 实现、测试与文档；在本机用已安装的 PyNaCl 1.6.2 wheel 做只读行为探针（异常矩阵 + 粗时序形态） |
| 证据分级 | **【源码事实】** 可直接定位到本仓库行号；**【本机观察】** 本环境探针结果，不代表所有部署；**【方案建议】** 本文提出的设计；**【未证实】** 源码与本次实验均不能确立的运行时/攻击结论 |

**最重要的结论先行：**

1. PyNaCl 的 Python 公共 API 在**异常类型与消息层面已经把验签失败折叠成单一事实**——所有"到达原生验签且返回非零"的情况都变成同一个 `nacl.exceptions.BadSignatureError("Signature was forged or corrupt")`，消息是固定字符串，不含任何输入片段。服务层应当**保持这一折叠**，而不是在自己的错误映射里把原生细分原因重新拆开对外。
2. 但"底层原语恒定时间"只覆盖原生 `sodium_memcmp` / `crypto_verify_*` 的**固定长度逐字节累加循环**。整条 Python 调用路径上的长度分支、类型检查、CFFI 编组与缓冲拷贝、异常构造，以及原生 Ed25519 验签中的 `*_vartime` 解码/标量乘和多个数据相关早退，都不在该保证范围内。源码没有、本文也不会把"端到端恒定时间"写成已证实。
3. 调用者通过现有 API 实际可以区分的结果不止"成功 / BadSignatureError"两类：Python 层的 `nacl.exceptions.ValueError`、`nacl.exceptions.TypeError` 是**独立类别**；此外 `binascii.Error` 与 CFFI 抛出的**内置 `TypeError` 会穿透** `nacl.exceptions.CryptoError` 文档承诺的异常边界。服务若只 `except nacl.exceptions.CryptoError`，这些情况可能变成框架 500 与堆栈外泄。
4. 公开格式差异（类型、长度、编码、信封长度）**应当**在对外错误中可区分（映射为 400 与字段级诊断），因为它们是协议公开契约、输入完全由调用者控制、不涉及秘密。密码学判定的内部阶段差异（非规范标量、小阶点、非法点编码、等式不成立）**不应**通过对外错误类别/消息/响应体区分，只应进入受控的内部日志与指标。
5. Ed25519 验签的全部输入（消息、签名、公钥）按设计都是公开的，验签路径本身不处理秘密；真正需要按"保护材料"对待的是服务用 `sodium_memcmp`/`==` 比较**客户端提供的秘密与存储秘密**（令牌、API key、共享密钥、HMAC 摘要）的场景，以及服务层的错误粒度、日志内容、密钥环选择与时序处理。

---

## 1. 分析范围与方法

### 1.1 实际阅读的代码路径

| 关注点 | 文件 |
|---|---|
| 异常体系与 `ensure()` | `src/nacl/exceptions.py` |
| `VerifyKey` / `SigningKey`、`verify()`、`__eq__` | `src/nacl/signing.py` |
| 高层公钥对象的 `__eq__` | `src/nacl/public.py` |
| `crypto_sign_open` 等 CFFI 绑定与错误翻译 | `src/nacl/bindings/crypto_sign.py` |
| `sodium_memcmp` 的 Python 封装 | `src/nacl/bindings/utils.py` |
| 编码器（Raw/Hex/Base32/Base64） | `src/nacl/encoding.py` |
| 绑定导出 | `src/nacl/bindings/__init__.py` |
| CFFI 构建与 cdef 头 | `src/bindings/build.py`、`src/bindings/crypto_sign.h`、`src/bindings/utils.h` |
| 原生 Ed25519 打开/验签 | `src/libsodium/src/libsodium/crypto_sign/ed25519/ref10/open.c` |
| 原生恒定时间比较 | `src/libsodium/src/libsodium/sodium/utils.c`（`sodium_memcmp`）、`src/libsodium/src/libsodium/crypto_verify/verify.c`（`crypto_verify_32`） |
| 点/标量校验与 vartime 解码 | `src/libsodium/src/libsodium/crypto_core/ed25519/ref10/ed25519_ref10.c` |
| 文档契约 | `docs/exceptions.rst`、`docs/signing.rst`、`docs/hashing.rst` |
| 既有测试约定 | `tests/test_signing.py`、`tests/test_exc.py` |

### 1.2 验证手段与证据边界

- 工作区源码与本机已安装的 PyNaCl 1.6.2 wheel（`/srv/fb2/claude-homes/mei8085/.local/lib/python3.12/site-packages/nacl`）做了逐文件 diff：关键控制流文件 `src/nacl/bindings/utils.py` 与已安装版本**完全一致**；`signing.py`、`exceptions.py`、`crypto_sign.py` 的差异仅为类型注解现代化（`Optional` → `| None`、`from __future__ import annotations`）与 `%` 格式化改 f-string，**分支、异常类型、错误文案均相同**。
- 探针在 Python 3.12.3 下运行，使用已安装 wheel；该 wheel 的 `_sodium.abi3.so` 经 `ldd` 确认只动态依赖 libc，即 libsodium 静态链入扩展（`nm -D` 可见 `sodium_memcmp`、`crypto_sign_ed25519_verify_detached` 符号）。
- 功能矩阵是**确定性**观察（异常类型/MRO/文案），可直接复核；时序数字是 3000 次进程内采样的中位数，**只是路径工作量形态的粗略观察**，不是时序侧信道评估，不能作为可利用性或恒定时间的证明。
- 未运行任何网络服务，未做远程计时攻击，未修改仓库内任何文件。

---

## 2. 比较路径：`sodium_memcmp` 与密钥对象的 `__eq__`

### 2.1 Python 封装逐行拆解【源码事实】

`src/nacl/bindings/utils.py:20-38`：

```python
def sodium_memcmp(inp1: bytes, inp2: bytes) -> bool:
    """Compare contents of two memory regions in constant time"""
    ensure(isinstance(inp1, bytes), raising=exc.TypeError)
    ensure(isinstance(inp2, bytes), raising=exc.TypeError)

    ln = max(len(inp1), len(inp2))

    buf1 = ffi.new("char []", ln)
    buf2 = ffi.new("char []", ln)

    ffi.memmove(buf1, inp1, len(inp1))
    ffi.memmove(buf2, inp2, len(inp2))

    eqL = len(inp1) == len(inp2)
    eqC = lib.sodium_memcmp(buf1, buf2, ln) == 0

    return eqL and eqC
```

由此得到的精确语义边界：

1. **类型门在 Python 层**：任一参数不是 `bytes`（注意 `bytearray` 也不行，`isinstance(bytearray(), bytes)` 为假）时，抛出 `nacl.exceptions.TypeError`，且因为 `ensure(...)` 没有传消息参数，异常字符串为空（探针实测 `nacl.exceptions.TypeError: ''`）。
2. **比较长度取两者最大值** `ln = max(len(inp1), len(inp2))`（`utils.py:27`）。两个 C 缓冲按 `ln` 分配；探针确认 CFFI `ffi.new("char[]", n)` 得到的是**零初始化**缓冲；`ffi.memmove` 只拷贝各自 `len(inpN)` 字节，短输入尾部是零。
3. **原生比较总是被调用**：`eqC` 是独立语句先求值（`utils.py:36`），不存在"长度不等就跳过原生比较"的短路；原生循环比较 `ln` 字节（含短缓冲的零填充尾部）。
4. **长度相等性在 Python 层用普通 `==` 判定**（`utils.py:35`），最终结果是 `eqL and eqC`。长度不同时无论原生比较结果如何都返回 `False`。
5. 原生实现 `src/libsodium/src/libsodium/sodium/utils.c:184-205`：

   ```c
   volatile unsigned char d = 0U;
   for (i = 0U; i < len; i++) {
       d |= b1[i] ^ b2[i];
   }
   return (1 & ((d - 1) >> 8)) - 1;
   ```

   循环次数只由 `len` 决定，累积值与比较字节的差异位置无关；使用 `volatile` 累积器与弱符号/LTO 阻断措施防止编译器把它优化成提前退出的 `memcmp`。这是**源码层面的恒定时间设计**，但保证对象是"一次调用、固定 `len` 的字节循环"。

### 2.2 三个 `__eq__` 使用点【源码事实】

| 方法 | 比较的字节 | 长度保证 | 位置 |
|---|---|---|---|
| `VerifyKey.__eq__` | `bytes(self)` = 构造时校验过的 32 字节公钥 `self._key` | 构造函数强制 `len(key) == crypto_sign_PUBLICKEYBYTES`（32），否则抛 `ValueError` | `src/nacl/signing.py:91-94`，长度校验在 `:78-81` |
| `SigningKey.__eq__` | `bytes(self)` = **种子 `self._seed`**（`SigningKey.__bytes__` 直接返回 seed，`signing.py:195-196`） | 构造强制 32 字节（`signing.py:183-187`） | `src/nacl/signing.py:201-204` |
| `PublicKey.__eq__`（Curve25519） | 32 字节公钥 | `PublicKey.__init__` 强制 `self.SIZE` | `src/nacl/public.py:60-66` |

三者的共同形态：

```python
def __eq__(self, other: object) -> bool:
    if not isinstance(other, self.__class__):
        return False
    return nacl.bindings.sodium_memcmp(bytes(self), bytes(other))
```

即：**类型不同直接返回 `False`（公开的类型事实）；同类对象之间进入 `sodium_memcmp`，而密钥对象的长度由构造函数钉死为定长**。因此在这些实际使用点上，Python 包装层面对的是等长 32 字节输入，`max(len)` 与 `eqL` 分支都是恒定取值，原生循环覆盖全部 32 字节。

另有两个值得记录的观察点：

- `VerifyKey.__hash__` / `SigningKey.__hash__` / `PublicKey.__hash__` 都是 `hash(bytes(self))`（`signing.py:88-89`、`:198-199`，`public.py:57-58`）。对 `SigningKey` 而言，这意味着**秘密种子会经过 Python 内置 `hash`（CPython 为带进程随机种子的 SipHash）**。哈希值主要影响对象在 `set`/`dict` 中的行为，不经过 `verify`/`__eq__` 的返回值对外；但任何能在同进程内观察哈希值或字典碰撞行为的代码都处在比网络调用者更近的位置。不应把 `SigningKey` 实例跨信任边界暴露。
- PyNaCl 自己的文档推荐的比较用法是比较**等长摘要**：`docs/hashing.rst:52` 导入 `sodium_memcmp`，`:81` 用它比较 SHA-256 的 Hex 编码摘要（双方都是 64 字节 ASCII）。这与本报告 §7.5 的定长归一建议一致。测试目录中没有对 `nacl.bindings.sodium_memcmp` 的直接单元测试（全仓 `tests/` 无 `memcmp` 引用）。

### 2.3 比较通道上调用者能知道什么

- `sodium_memcmp(a, b)` / `key_a == key_b` 的**布尔返回值**是该操作的定义性输出：调用者（或服务封装后的外部调用者）能获知"两段输入在该次比较中是否相等"。若比较的是公钥/公开摘要，这完全是公开信息；若比较的是客户端提交的秘密与服务端存储的秘密，这个布尔值就是一个**认证/确认预言机**——恒定时间原语保护的是"不要通过逐字节计时恢复秘密"，**不隐藏比较结果本身**。
- 类型不匹配、长度不等分别对应 `nacl.exceptions.TypeError` 与 `False`（注意长度不等不抛异常，而是返回 `False`），这些都是输入格式元数据。
- 探针实测（本环境）：32 字节相等与仅差 1 字节的 `sodium_memcmp` 中位耗时均为 **2.54 µs**（3000 次采样），在该分辨率下看不到差异，与原生定长循环的设计一致；但这只是本机粗测。

---

## 3. 签名验证与异常传播的完整调用链

### 3.1 `VerifyKey.verify`：两种输入形态与 Python 层格式校验【源码事实】

`src/nacl/signing.py:99-138`：

```python
def verify(self, smessage, signature=None, encoder=encoding.RawEncoder):
    if signature is not None:
        # 分离签名路径：先校验 signature 类型与长度，再拼接
        if not isinstance(signature, bytes):
            raise exc.TypeError(
                "Verification signature must be created from "
                f"{nacl.bindings.crypto_sign_BYTES} bytes",
            )
        if len(signature) != nacl.bindings.crypto_sign_BYTES:
            raise exc.ValueError(
                "The signature must be exactly "
                f"{nacl.bindings.crypto_sign_BYTES} bytes long",
            )
        smessage = signature + encoder.decode(smessage)
    else:
        # 合并信封路径：smessage = signature(64) + message
        smessage = encoder.decode(smessage)

    return nacl.bindings.crypto_sign_open(smessage, self._key)
```

必须注意的三个语义事实：

1. **Python 层只对"分离签名参数"做长度/类型预检**（`signing.py:121-131`），期望长度常量 `crypto_sign_BYTES = lib.crypto_sign_bytes()`，Ed25519 下为 64（`src/nacl/bindings/crypto_sign.py:20`）。合并信封路径（`signature=None`）**没有** Python 长度预检，短包直接进入原生层，由 `crypto_sign_open` 的长度门拒绝。
2. **`encoder` 只作用于消息（`smessage`），不作用于分离的 `signature`**。`signature` 被直接拼接，不经过 `encoder.decode`。因此使用 `HexEncoder` 时，调用方必须像官方测试那样自己先解码签名：`key.verify(message, HexEncoder.decode(signature), encoder=HexEncoder)`（`tests/test_signing.py:182-184`）。若把 Hex 文本签名（128 字节）直接传入，会在长度检查处得到 `nacl.exceptions.ValueError: The signature must be exactly 64 bytes long`（探针复现）。`docs/signing.rst` 的参数说明称 encoder 用于"the secret message and signature"，与代码实际行为存在措辞偏差，服务封装时应在 schema 层统一解码为原始字节后走 `RawEncoder` 路径。
3. **编码器是可插拔的，解码异常不被包装**。`RawEncoder.decode` 是恒等函数（`src/nacl/encoding.py:49-50`）；`HexEncoder.decode = binascii.unhexlify`（`encoding.py:59-60`），非法字符抛 `binascii.Error`；`Base64Encoder.decode = base64.b64decode`（`encoding.py:89-90`），填充错误同样抛 `binascii.Error`。这些异常继承内置 `ValueError`，但**不是** `nacl.exceptions.CryptoError` 的子类。自定义 encoder 还可能抛出任意异常。

### 3.2 CFFI 绑定层：唯一的错误翻译点【源码事实】

`src/nacl/bindings/crypto_sign.py:89-107`：

```python
def crypto_sign_open(signed: bytes, pk: bytes) -> bytes:
    message = ffi.new("unsigned char[]", len(signed))
    message_len = ffi.new("unsigned long long *")

    if (
        lib.crypto_sign_open(message, message_len, signed, len(signed), pk)
        != 0
    ):
        raise exc.BadSignatureError("Signature was forged or corrupt")

    return ffi.buffer(message, message_len[0])[:]
```

- 绑定层**不校验** `signed`/`pk` 的类型与长度；类型编组由 CFFI 完成：传 `str` 给 `const unsigned char *` 形参会在调用原生函数**之前**抛出 CFFI 的内置 `TypeError`（探针实测文案：`"initializer for ctype 'unsigned char *' must be a bytes or list or tuple, not str"`）。
- 原生返回值只有 0/非 0 两种处理：非 0 一律翻译为**同一个** `BadSignatureError`，消息是模块级固定字符串 `"Signature was forged or corrupt"`（与 `docs/signing.rst:66,122,178` 展示的输出一致）。没有 `raise ... from`，因此异常链上没有原生错误码或内部原因；异常对象不携带输入。
- 成功时返回原生写入的消息切片的副本（`ffi.buffer(...)[:]`）。
- 同类折叠还出现在预哈希验签 `crypto_sign_ed25519ph_final_verify`（`crypto_sign.py:318-322`），但该函数在调用原生前用 `ensure` 做了完整的类型/长度检查（`:293-317`），格式问题抛的是 `nacl.exceptions.TypeError`。

### 3.3 原生层：一个 `-1` 背后的多条不同路径【源码事实】

`crypto_sign_open`（`src/libsodium/src/libsodium/crypto_sign/ed25519/ref10/open.c:68-98`）先做信封长度门：

```c
if (smlen < 64 || smlen - 64 > crypto_sign_ed25519_MESSAGEBYTES_MAX) {
    goto badsig;
}
mlen = smlen - 64;
if (crypto_sign_ed25519_verify_detached(sm, sm + 64, mlen, pk) != 0) {
    if (m != NULL) { memset(m, 0, mlen); }
    goto badsig;
}
...
badsig:
    if (mlen_p != NULL) { *mlen_p = 0; }
    return -1;
```

`_crypto_sign_ed25519_verify_detached`（`open.c:14-57`）内部按顺序存在多个**语义不同、工作量不同**的拒绝点：

```c
/* 1) 签名标量 S（sig+32）必须规范；签名点 R（sig 前 32 字节）不得是小阶点 */
if (sc25519_is_canonical(sig + 32) == 0 ||
    ge25519_has_small_order(sig) != 0) {
    return -1;
}
/* 2) 公钥编码必须规范且不得是小阶点 */
if (ge25519_is_canonical(pk) == 0 ||
    ge25519_has_small_order(pk) != 0) {
    return -1;
}
/* 3) 公钥点解码（函数名明确带 _vartime；含曲线根判定分支） */
if (ge25519_frombytes_negate_vartime(&A, pk) != 0) {
    return -1;
}
/* 4) SHA-512(R ‖ pk ‖ m) → reduce；可变长消息参与哈希 */
...
crypto_hash_sha512_update(&hs, sig, 32);
crypto_hash_sha512_update(&hs, pk, 32);
crypto_hash_sha512_update(&hs, m, mlen);
crypto_hash_sha512_final(&hs, h);
sc25519_reduce(h);
/* 5) 可变时间双标量乘（A 是取负后的公钥点） */
ge25519_double_scalarmult_vartime(&R, h, &A, sig + 32);
ge25519_tobytes(rcheck, &R);
/* 6) 最终等式：32 字节恒定时间比较 */
return crypto_verify_32(rcheck, sig) | (-(rcheck == sig)) |
       sodium_memcmp(sig, rcheck, 32);
```

各校验函数的源码位置与性质：

- `sc25519_is_canonical`：`ed25519_ref10.c:2512-2530`，逐字节与阶 `L` 的编码比较，纯算术分支但输入是公开签名。
- `ge25519_is_canonical`：`ed25519_ref10.c:1057-1069`；`ge25519_has_small_order`：`:1074` 起，内置 7 个小阶/扭结编码黑名单（全零、`0x01` 恒等、两组 order-8、`p-1`/`p`/`p+1` 编码）。
- `ge25519_frombytes_negate_vartime`：`ed25519_ref10.c:332-370`，含 `fe25519_pow22523` 与两个平方根判定分支，任一根校验失败即 `return -1`——函数名与实现都表明它**不是恒定时间**的。
- 最终比较 `crypto_verify_32` → `crypto_verify_n`（`src/libsodium/src/libsodium/crypto_verify/verify.c:93-97`、`:62-83` 标量版 / `:31-56` SSE2 版）：定长 32 字节 OR 累加或向量 OR 归约，带 `volatile`/`optblocker` 防优化，与 `sodium_memcmp` 同属恒定时间设计。
- 一处代码阅读细节：`open.c:55` 中的 `-(rcheck == sig)` 项里，`rcheck` 是栈上 `unsigned char[32]` 数组（`open.c:23`），`sig` 是指针参数，该比较是**数组退化为地址后的指针比较**，通常恒为假，因此这一项对返回值没有实际贡献；真正承载恒定时间判定的是 `crypto_verify_32` 与 `sodium_memcmp` 两个调用。这是上游源码现状，不影响 PyNaCl 层的折叠行为。
- 验证失败时原生层会把输出缓冲 `memset` 清零（`open.c:80-82`）；PyNaCl 绑定随即丢弃该缓冲并抛异常。

**关键推论**：PyNaCl 把上述 6 类内部路径全部映射为同一个 `BadSignatureError`；但这些路径的**工作量与执行轨迹差异很大**（早退 vs 完整哈希+标量乘）。异常类型的折叠不等于时序轨迹的折叠（见 §6.2 的本机粗测）。

### 3.4 异常传播的完整清单与 MRO【源码事实 + 本机观察】

`src/nacl/exceptions.py` 的层级：

- `CryptoError(Exception)`（`:25-28`）是所有 PyNaCl 主动异常的基类。
- `BadSignatureError(CryptoError)`（`:31-34`）——**不继承任何内置异常**。
- `TypeError(builtins.TypeError, CryptoError)`（`:45-46`）、`ValueError(builtins.ValueError, CryptoError)`（`:49-50`）、`RuntimeError`（`:37-38`）、`AssertionError`（`:41-42`）都是多重继承的"混合类"。
- `ensure(cond, ..., raising=AssertionError)`（`:69-87`）：条件非真时 `raise raising(*args)`。

文档 `docs/exceptions.rst:6-16` 声称"All of the exceptions raised from PyNaCl-exposed methods/functions are subclasses of `nacl.exceptions.CryptoError`"。这句话对 **PyNaCl 代码主动 `raise` 的异常**成立；但同一次 `verify()` 调用栈还允许两类异常**穿透**：

1. 编码器抛出的标准库异常（`binascii.Error`，是内置 `ValueError` 子类但不是 `CryptoError`）；
2. CFFI 编组/拼接阶段抛出的**内置 `TypeError`**（不是 `nacl.exceptions.TypeError`）。

探针实测的完整异常矩阵（Python 3.12.3 + PyNaCl 1.6.2，2026-12-04 本机）：

| # | 输入情形 | 调用者观察到的结果 | 性质 |
|---|---|---|---|
| 1 | 合法合并信封 `vk.verify(sm)` | 返回消息 `bytes`（36 B） | 成功 |
| 2 | 合法分离签名 `vk.verify(msg, sig)` | 返回消息 `bytes` | 成功 |
| 3 | 篡改消息、签名合法（分离） | `nacl.exceptions.BadSignatureError: 'Signature was forged or corrupt'` | 密码判定（折叠） |
| 4 | 签名 R 首字节翻 1 bit（仍 64 B） | `BadSignatureError` | 最终等式失败 |
| 5 | 签名 S 低字节翻 1 bit（64 B） | `BadSignatureError` | 规范检查通过后等式失败 |
| 6 | 合并信封截断为 63 B / 10 B | `BadSignatureError` | 原生长度门 |
| 7 | 64 B 随机签名 + 空消息 | `BadSignatureError` | 原生校验拒绝 |
| 8 | 分离签名 `b""` | `nacl.exceptions.ValueError: 'The signature must be exactly 64 bytes long'` | Python 长度格式 |
| 9 | 分离签名 65 B | `nacl.exceptions.ValueError: 'The signature must be exactly 64 bytes long'` | Python 长度格式 |
| 10 | 分离签名为 `str` | `nacl.exceptions.TypeError: 'Verification signature must be created from 64 bytes'` | Python 类型格式 |
| 11 | `smessage="abc"`（str，无签名，Raw） | **`builtins.TypeError`**（CFFI 编组文案） | 穿透异常 |
| 12 | `HexEncoder` 解码非法 Hex `"zz"` | **`binascii.Error: 'Non-hexadecimal digit found'`** | 编码穿透 |
| 13 | `HexEncoder` 下把 Hex 文本签名（128 B）当 `signature` 传入 | `nacl.exceptions.ValueError`（128 ≠ 64） | encoder 不作用于签名 |
| 14 | `VerifyKey(b"\x00"*31)` | `nacl.exceptions.ValueError: 'The key must be exactly 32 bytes long'` | 密钥长度格式 |
| 15 | `VerifyKey("a-key")` | `nacl.exceptions.TypeError: 'VerifyKey must be created from 32 bytes'` | 密钥类型格式 |
| 16 | `VerifyKey(b"\x00"*32)` + 真实 sig/msg | `BadSignatureError` | 原生 pk 小阶/规范路径 |
| 17 | `VerifyKey(b"\x02"+b"\x00"*31)` + 真实 sig/msg | `BadSignatureError` | 原生 pk 点解码失败路径 |
| 18 | 签名 `R=zeros32, S=0xff*32` | `BadSignatureError` | 原生 S 非规范早退 |
| 19 | 签名 R = `0x01`+zeros（恒等点，小阶） | `BadSignatureError` | 原生小阶黑名单早退 |
| 20 | 签名 R = 黑名单 order-2 编码 `ec ff…7f` | `BadSignatureError` | 原生小阶黑名单早退 |
| 21 | `sodium_memcmp(pk, pk)` / 差 1 字节 | `True` / `False` | 比较结果 |
| 22 | `sodium_memcmp(b"a", b"aa")` | `False`（不抛异常） | 长度不等 |
| 23 | `sodium_memcmp(bytearray(b"a"), b"a")` | `nacl.exceptions.TypeError: ''` | 类型格式 |
| 24 | `vk == VerifyKey(pk)` / `vk == object()` | `True` / `False` | 公钥比较/类型门 |
| 25 | `sk == SigningKey(sk._seed)` | `True` | 种子秘密定长比较 |

层级关系实测确认：

```text
issubclass(BadSignatureError, builtins.ValueError)        == False
issubclass(nacl.exceptions.ValueError, builtins.ValueError) == True
issubclass(nacl.exceptions.TypeError, builtins.TypeError)   == True
issubclass(BadSignatureError, nacl.exceptions.CryptoError)   == True
```

这意味着：**只写 `except ValueError` 的服务抓不到 `BadSignatureError`**（会冒泡成框架 500）；只写 `except nacl.exceptions.CryptoError` 抓不到第 11、12 行的穿透异常。健壮的边界封装必须同时覆盖这三组（见 §7.3）。

---

## 4. 调用者可获知的事实：通道分级

### 4.1 返回值通道

- **验签成功**：`verify()` 返回恢复出的消息字节。对合并信封，消息本来就嵌在输入中；对分离签名，消息由调用者自己提供——返回值主要是契约确认与方便使用。成功这一事实等价于"调用者持有与该 `VerifyKey` 匹配的有效签名且消息完整"。
- **比较/相等**：布尔值表达两段输入是否相等；密钥对象的 `==` 还隐含"对方是同类对象"（否则 `False`）。
- 没有任何返回值会回显密钥、种子或签名内部材料；`SignedMessage` 虽然带 `.signature`/`.message` 属性（`src/nacl/signing.py:37-58`），但那是签名方自己持有的对象，验签入口返回的是裸 `bytes`。

### 4.2 错误类别通道（服务对外时的信息含量）

PyNaCl 直接提供的可区分类别有四档：

1. **成功**；
2. **`BadSignatureError`**：密码学验证未通过的统一信号（内部至少混合 §3.3 的 6 类原因）；
3. **`nacl.exceptions.ValueError`**：Python 层长度契约违反（签名必须 64 B、公钥/种子必须 32 B），文案含**期望长度常量**，不含输入值；
4. **`nacl.exceptions.TypeError`**：类型契约违反（必须是 `bytes`），文案含期望字节数；
5. （穿透档）**内置 `TypeError` / `binascii.Error`**：编码或 CFFI 编组失败，文案是标准库/CFFI 风格，可能包含类型名但不含密码材料。

如果通信服务把这些类别**原样**映射成不同的 HTTP 状态码/错误码/响应体（例如 `ValueError → 400 signature_length`、`BadSignatureError → 401 bad_signature`、穿透异常 → 500），外部调用者可以获知：

- 自己的请求在**哪个阶段**被拒：线路格式层、Python 契约层、原生密码层、还是库/运行时层；
- 长度/类型是否正确（这是公开格式事实，见 §5.1）；
- 服务使用 PyNaCl/特定验签实现（异常文案与堆栈还可能泄露版本、路径）。

这些事实中，格式类差异**可以且应该**对外；但"原生密码层内部为何失败"在 PyNaCl 异常类型层面已经不可区分——**服务若额外捕获原生阶段信息（例如自行调用未封装的 `crypto_sign_ed25519_verify_detached`，该符号在 wheel 扩展中存在但未在 `src/bindings/crypto_sign.h` 声明、未在 `crypto_sign.py` 包装）并映射成不同对外码，就会重新打开本已闭合的区分面**。

### 4.3 时序与工作量通道【源码事实 + 本机粗测观察】

在同一台机器、同一进程内对已安装 wheel 做 3000 次采样（含异常抛出/捕获开销，单位 µs，中位数）：

| 路径 | 源码阶段 | 中位数 |
|---|---|---:|
| Python 长度拒绝（分离签名 `b""`） | `signing.py:127-131` | 0.95 |
| 合并信封 <64 B 长度门 | `open.c:75-77` | 2.16 |
| S 非规范早退 | `open.c:33-36` | 2.23 |
| R 小阶早退 | `open.c:34` | 2.28 |
| `sodium_memcmp` 32 B（相等 / 差 1 bit） | `utils.py:20-38` | 2.54 / 2.54 |
| 完整验签：合法签名 | `open.c:42-56` 全路径 | 65.05 |
| 完整验签：R 翻 1 bit（最终比较失败） | 全路径 | 66.59 |
| 完整验签：S 翻 1 bit | 全路径 | 65.61 |

形态与源码结构完全一致：是否执行 SHA-512 与双标量乘造成约 **30 倍**的工作量落差；最终等式失败与合法验证耗时相当（都走完整密码学路径，仅末尾比较结果不同，而该比较定长恒定时间）。

**如何解读（避免过度结论）：**

- 【源码事实】被同一个 `BadSignatureError` 折叠的失败路径在源码上确实具有不同的执行轨迹与数据相关早退；PyNaCl 没有、也不可能通过异常折叠来统一时序。
- 【本机观察】上述量级差异在进程内、无网络噪声条件下可重复观察；`sodium_memcmp` 对 1 bit 差异在该分辨率下无时间差。
- 【未证实】这一差异经过 Python 服务框架、WSGI/ASGI、序列化、队列、网络抖动、调度与多租户噪声后是否可被远程利用，本文没有测量；不能据此声称存在可利用的时序漏洞，也不能声称服务"天然恒定时间"。
- 对**验签**场景，这些时间差主要编码的是**攻击者自己提交的输入落在哪条校验路径**（短包/非规范编码/小阶/坏点/等式不符），而 Ed25519 验签不使用秘密输入，故不直接泄露服务端受保护材料；对**秘密比较**场景，需要关注的是 §2.1 中包装层随长度变化的开销与服务层逻辑，原生 32 B 比较循环本身在源码设计上是等时的。

### 4.4 消息、日志与堆栈通道

- PyNaCl 自身异常消息是**固定常量**，不拼接输入（`crypto_sign.py:105`、`signing.py:124/130/186`）；`nacl.exceptions.TypeError('')` 甚至是空消息。这是良好的边界行为。
- 风险来自**服务层与运行框架**：若服务写成 `raise ServiceError(f"verify failed for token={token}: {e}")`，或在 debug 模式下把未捕获异常的堆栈（含本地路径、库版本、局部变量）返回给客户端，或把 `signature`/`smessage`/密钥写入日志，则受保护材料会经错误响应或日志通道离开信任边界。日志一旦接入聚合系统，其访问面通常远大于对外 API。

---

## 5. 边界判定：公开格式差异与受保护材料

### 5.1 A 类——公开格式校验差异：可以区分、应当用于诊断

以下差异由协议格式规范定义，输入完全由调用者提供，错误信息只涉及类型/期望长度/编码规则，**不依赖任何秘密**：

- 参数类型不是 `bytes`（含 `bytearray`、`str`）；
- 长度不符：Ed25519 公钥 32 B、种子 32 B、签名 64 B、合并信封至少 64 B 且不超 `MESSAGEBYTES_MAX`；
- 线路编码非法：Hex 非十六进制字符、Base32/Base64 字符集与填充错误；
- 信封结构缺失（合并信封过短）。

对通信服务的含义：这些应当映射为 **400 `CRYPTO_MALFORMED_INPUT`** 并给出字段级诊断（字段名、规则、期望长度、**实际长度**——实际长度是调用者自己发送的值，不算泄漏），以"保留有效调用和可诊断性"。合法调用方（尤其是集成方）依赖这类反馈纠正接入错误；把它们一律吞成"签名无效"会显著降低可运维性。

### 5.2 B 类——密码学判定差异：必须折叠为单一对外结果

以下属于密码学验证内部判定，PyNaCl 已将它们折叠为 `BadSignatureError`：

- 签名标量 S 非规范、签名点 R 或公钥为小阶/扭结点、公钥编码不在曲线上；
- 哈希挑战与标量运算后的最终等式不成立（伪造/篡改）。

对通信服务的含义：

- 对外只保留**一个**认证失败类别（建议 401 `SIGNATURE_INVALID`，统一文案与响应结构）；内部 stage 仅写入日志/指标（§7.4）。
- 不要依据异常类型之外的任何线索（例如自行细分原生返回码、按耗时分支返回不同错误、把 `str(e)` 透传）向调用者泄露内部阶段。
- 原因有三：(i) 统一认证语义，避免把库内部校验结构变成可探测面；(ii) 防止与其他认证路径（令牌、HMAC、key ring）组合成差异化预言机；(iii) 这些细分在库升级时可能变化（本工作区的 libsodium 1.0.20-stable 正包含近年的校验加固，见 `CHANGELOG.rst:1-6` 对 `CVE-2025-69277` 的记载），对外契约不应绑定内部阶段。

### 5.3 C 类——可能暴露应受保护材料的情形

PyNaCl 原语本身不输出秘密，但通信服务的以下设计会制造观察边界问题：

1. **把比较用于秘密等值判断**：`sodium_memcmp(client_provided, server_stored_secret)` 或对令牌/API key/HMAC 的 `==`。布尔结果是功能本身（认证判定），需要配套：定长归一后再比较（§7.5）、失败统一错误、**账号/密钥不存在时执行 dummy 比较**以消除类别与工作量差异、限流与告警。恒定时间原语只防逐字节计时，不防"猜对了就是 True"的预言机滥用——后者靠速率限制与锁定策略。
2. **错误类别映射过细**：例如区分"未知 key_id"（404）、"key 存在但签名错"（401）、"签名格式错"（400）、"key 已禁用"（403）。对签名验证，公钥本是公开的，但 **key_id 与租户/密钥集的对应关系可能是内部信息**；差异化状态码会形成 key 枚举。建议：key 解析失败与验证失败对外同构，内部日志区分。
3. **密钥环遍历的时序/命中差异**：服务若对一个请求依次尝试多个 `VerifyKey`，总耗时随候选数量与命中位置变化，且可能在命中后提前返回。应固定候选顺序/集合、避免提前退出带来的可观察差异（或接受该元数据风险并在威胁模型中说明），对外结果仍统一。
4. **异常/堆栈/调试信息外泄**：未捕获的 `binascii.Error`、CFFI `TypeError`、`AttributeError`（如 minimal libsodium 构建缺少符号时访问 `lib.crypto_sign_open`）等若被框架渲染为 500 调试页，可能暴露文件路径、库版本、代码结构。
5. **日志与指标中的敏感字段**：原始签名、报文、公钥（公钥敏感度低但仍属协议材料）、种子、私钥、令牌、完整异常消息中被上层拼入的输入。日志应只存元数据与内部 stage（§7.4）。
6. **`SigningKey`/种子对象跨边界**：`SigningKey.__eq__` 比较的是种子、`__hash__` 对种子取 Python 哈希；这些对象只能留在服务的密钥管理模块内，不能作为请求对象或日志内容。
7. **响应时间中的路径差异**：见 §4.3 与 §7.6。

### 5.4 一个需要明确的微妙判断

Ed25519 验签路径上**没有秘密输入**：`VerifyKey` 是公钥，签名与消息由请求提供且按密码学设计可公开。因此"验签失败的时序阶段差异"主要向调用者反馈**其自身输入的编码/校验类别**，不直接泄露服务端秘密；本节 C 类中真正涉及"应受保护材料"（服务端秘密、密钥归属、令牌）的观察面，集中在**秘密比较、密钥选择、错误映射与日志**四处。报告不应把所有时序差异都夸大为"密钥泄露"，也不应反过来因"原语恒定时间"而忽视包装层与服务层的边界。

---

## 6. 时间保证的范围：封装层 vs 原生原语

### 6.1 保证范围对照表

| 层次 | 代码位置 | 源码可支持的时间特性结论 | 保证覆盖什么 | 明确不覆盖什么 |
|---|---|---|---|---|
| 原生比较原语 | `libsodium/sodium/utils.c:184-205`；`crypto_verify/verify.c:31-103` | 对**固定长度** `len`，全量累积异或，无数据相关提前分支；`volatile`/`optblocker` 抑制编译器优化 | 单次调用中两个定长缓冲区的**字节内容**比较时长不依赖差异位置 | 不覆盖 `len` 本身变化（长度是公开元数据）；不覆盖调用前后的任何 Python/CFFI 行为；不保证所有编译器/CPU 上的微架构行为（源码有缓解措施，但无运行时认证） |
| Ed25519 最终等式比较 | `open.c:55-56` | 上述 32 B 恒定时间比较 | 签名校验末尾 `rcheck` 与 `R` 的 32 B 比对 | 不覆盖此前的校验/解码/标量乘 |
| Ed25519 验签原生主体 | `open.c:33-53`；`ed25519_ref10.c:332-370,1057-1105,2512-2530` | 存在数据相关早退；解码与双标量乘函数名带 `_vartime`；canonical/黑名单为分支与查表 | 无整体恒定时间承诺；其安全性依赖 Ed25519 设计（验证输入公开）与规范校验 | 不同失败 stage 的耗时差（本机粗测约 2 µs vs 65 µs） |
| CFFI 绑定 | `bindings/crypto_sign.py:98-107`；`bindings/utils.py:29-36` | 缓冲按输入长度分配、零初始化；`memmove` 按输入长度拷贝；CFFI 类型编组；返回码分支 | 无时间保证；行为正确性由绑定保证 | 分配/拷贝/编组耗时随输入长度与 Python 对象类型变化 |
| Python 封装 | `signing.py:118-138`；`bindings/utils.py:20-38` | `isinstance`、`len`、`==`、字节拼接、f-string、异常构造与传播均为普通 Python 操作 | 错误内容不携带秘密；长度/类型分支只依赖公开格式元数据 | 没有任何恒定时间语义；异常路径开销不同（粗测 0.95 µs 量级的格式拒绝 vs 完整验签） |
| PyNaCl 异常对象 | `exceptions.py:25-87`；`crypto_sign.py:104-105` | 固定文案、无输入回显、无 cause 链 | 信息内容边界 | 构造/抛出/捕获的时间与栈展开开销 |
| Python 运行时 / 编译器 / CPU / OS | 不在仓库源码内 | 源码无法提供结论 | — | GC、引用计数与分配器、调度、编译器代码生成、CPU 微架构、中断（CPython 本身无 JIT） |
| 网络与服务框架 | 不在 PyNaCl 内 | 源码无法提供结论 | — | 序列化、中间件、日志 I/O、网络抖动、并发噪声 |
| 通信服务包装层 | 本文 §7 方案 | 由服务自行设计 | 对外错误语义统一、日志脱敏、限流等 | 若不主动处理，PyNaCl 路径的全部时间/类别差异都会穿透到客户端 |

### 6.2 探针时序形态（环境观察，非保证）

§4.3 的数据表说明：错误类别被 PyNaCl 折叠，但**时间通道没有被折叠**。对服务设计的实际含义是：

- 对**公开输入的验签**：可以接受 stage 级时间差（输入本就公开），但应避免把 stage 信息再映射为对外差异；若威胁模型包含远程计时探测库内部校验路径，需要独立的实测与缓解（§7.6）。
- 对**秘密比较**：应保证进入 `sodium_memcmp` 的双方等长（最好是固定 32 B 摘要），使原生循环与包装层长度分支都取恒定值；不要直接比较长度可变的原始令牌。
- 任何文档/报告中"PyNaCl 使用恒定时间比较，因此整个验证/认证过程恒定时间"的表述都是**不成立的过度推断**。

### 6.3 明确未被源码或本次实验证实的事项

以下内容在本报告中**不写成已证实保证**：

1. 未证明 PyNaCl `VerifyKey.verify` 端到端（Python→CFFI→libsodium→异常传播）在任何部署上恒定时间；源码反而显示多个 `_vartime` 与早退路径。
2. 未证明 §4.3 的进程内时间差可经网络远程利用；未做统计计时攻击、未在真实服务/容器/负载下测量（本环境也不使用容器）。
3. 未逐字节比对已安装 wheel 内静态链接的 libsodium 与工作区 `src/libsodium` 源码树；二者版本标识同为 1.0.20 系列，行为矩阵一致，但构建选项（如 SSE2、optblocker、`ED25519_COMPAT`）可能不同。
4. 未审计编译器生成的机器码与 CPU 微架构侧信道；libsodium 的 volatile/optblocker 是源码级缓解措施，不等于对所有工具链的验证结论。
5. 本文给出的服务层错误/日志方案是**设计建议与参考代码**，未在某个真实通信服务中部署或验证。

---

## 7. 面向通信服务的对外错误与日志方案

目标：**保留有效调用的成功路径与合法调用方的可诊断性，同时把观察边界收敛到"公开格式"与"单一认证失败"两档，内部细节只进受控日志。**

### 7.1 设计原则

1. **成功路径零改写**：封装函数直接返回 `VerifyKey.verify` 的消息字节，不包成异常、不改变类型。
2. **线路编码在 schema 层归一**：hex/base64 等解码与字段校验放在服务的请求 schema（或显式解码步骤）完成，进入密码模块时一律是原始 `bytes` + `RawEncoder`，消除 encoder 异常穿透与"签名不自动解码"陷阱。
3. **对外两档半**：格式问题 → 400 + 字段级诊断（公开契约）；密码验证失败 → 401 + 统一文案；库/运行时故障 → 503/500 + 通用文案。所有错误响应使用同一 JSON 信封结构、不含异常原文/堆栈/输入回显。
4. **内部 stage 富化但不外泄**：用内部枚举记录失败阶段，进入结构化日志与指标；对外错误码保持稳定且粗粒度。
5. **异常捕获覆盖全 MRO**：先捕 `nacl.exceptions.BadSignatureError` 与 nacl 混合异常，再捕标准库/CFFI 穿透异常，最后 `except Exception` 兜底；兜底路径记录完整堆栈但对外只给通用错误 + `request_id`。
6. **秘密比较定长归一 + 同构失败 + 限流**（§7.5）。
7. **日志默认不记敏感字节**，只记长度、类型、stage、标识与关联 ID；日志本身按敏感数据管理（访问控制、留存、脱敏过滤）。

### 7.2 对外错误分类映射表

| 服务层观察到的情况 | 内部 `stage`（日志/指标标签） | 对外 `code` | HTTP | 对外 message / details |
|---|---|---|---|---|
| `verify` 正常返回 | `success` | — | 200 | 返回消息字节 |
| `nacl.exceptions.ValueError`（签名/密钥长度） | `python_length_check` | `CRYPTO_MALFORMED_INPUT` | 400 | 固定文案 + `details[{field, rule, expected, actual_length}]` |
| `nacl.exceptions.TypeError`（签名非 bytes 等） | `python_type_check` | `CRYPTO_MALFORMED_INPUT` | 400 | 固定文案 + 字段名 |
| `binascii.Error` / `base64` 解码错误 | `wire_decoding_failed` | `CRYPTO_MALFORMED_INPUT` | 400 | 固定文案 + 字段名（不回显输入） |
| CFFI 内置 `TypeError`、`bytes + str` 拼接错误 | `marshal_type_error` | `CRYPTO_MALFORMED_INPUT` | 400 | 固定文案 |
| `BadSignatureError`（原生全部 rc≠0） | `native_verify_rejected`（PyNaCl 不再细分） | `SIGNATURE_INVALID` | 401 | 统一 `"signature verification failed"` + `request_id` |
| 其他 `nacl.exceptions.CryptoError`（如绑定 `ensure` 失败的 `RuntimeError: Unexpected library error`、minimal 构建 `UnavailableError`） | `crypto_library_fault` | `CRYPTO_RUNTIME_FAULT` | 503 | 通用"暂不可用"；ERROR 日志 + 告警 |
| 未预期异常 | `unexpected` | `INTERNAL_ERROR` | 500 | 通用 `"internal error"` + `request_id`；堆栈仅内部 |

> 若该端点是纯粹的认证预言机、威胁模型要求连"格式 vs 认证"类别也不区分，则把前四行也折叠为同一个 401 `SIGNATURE_INVALID` 与同一响应体，格式细节只进日志。对一般通信服务，**推荐保留 400 档**：长度/编码是公开协议事实，区分它们能显著改善合法集成方的诊断效率，且不暴露任何秘密。

统一响应信封示例：

```json
{
  "error": {
    "code": "SIGNATURE_INVALID",
    "message": "signature verification failed",
    "request_id": "req_01J9XYZ..."
  }
}
```

格式错误可附 `details`，但每个 detail 只含字段名与规则元数据：

```json
{
  "error": {
    "code": "CRYPTO_MALFORMED_INPUT",
    "message": "cryptographic material has an invalid length",
    "request_id": "req_01J9XYZ...",
    "details": [
      {"field": "signature", "rule": "exact_bytes", "expected": 64, "actual_length": 128}
    ]
  }
}
```

### 7.3 参考封装代码

```python
# service_crypto_boundary.py — 通信服务侧边界封装（参考实现，需按自身框架接线）
from __future__ import annotations

import binascii
import logging
from dataclasses import dataclass
from typing import Any

import nacl.bindings as nacl_bindings
from nacl import exceptions as nacl_exc
from nacl.encoding import Encoder, RawEncoder
from nacl.signing import VerifyKey

logger = logging.getLogger("communication.crypto")

CODE_MALFORMED = "CRYPTO_MALFORMED_INPUT"
CODE_BAD_SIGNATURE = "SIGNATURE_INVALID"
CODE_CRYPTO_FAULT = "CRYPTO_RUNTIME_FAULT"
CODE_INTERNAL = "INTERNAL_ERROR"


class BoundaryError(Exception):
    def __init__(
        self,
        code: str,
        http_status: int,
        public_message: str,
        stage: str,
        request_id: str,
        key_id: str | None = None,
        field_details: list[dict[str, Any]] | None = None,
    ) -> None:
        super().__init__(public_message)
        self.code = code
        self.http_status = http_status
        self.public_message = public_message
        self.stage = stage                # 仅内部日志/指标，禁止进入响应
        self.request_id = request_id
        self.key_id = key_id              # 内部密钥别名，不是公钥字节
        self.field_details = field_details or []


@dataclass(frozen=True)
class CallContext:
    request_id: str
    key_id: str
    protocol: str = "attached"           # "attached" | "detached"


def _len(value: Any) -> int | None:
    try:
        return len(value)
    except TypeError:
        return None


def _record(ctx: CallContext, stage: str, exc: BaseException,
            level: int = logging.WARNING, **extra: Any) -> None:
    # 脱敏纪律：extra 中只允许长度/类型/stage/关联 ID 等元数据；
    # 禁止传入 signature / smessage / verify_key / seed / token 原文。
    logger.log(
        level,
        "crypto boundary failure",
        extra={
            "event": "crypto_boundary_failure",
            "request_id": ctx.request_id,
            "key_id": ctx.key_id,
            "protocol": ctx.protocol,
            "stage": stage,
            "exc_type": f"{type(exc).__module__}.{type(exc).__name__}",
            # PyNaCl 自身消息为固定文案；若将来上层包装过异常，
            # 这里应改用白名单字段或脱敏过滤器，不要直接记录 str(exc)。
            "exc_message": str(exc),
            **extra,
        },
    )


def verify_envelope(
    verify_key: VerifyKey,
    signed_or_message: bytes,
    signature: bytes | None = None,
    encoder: Encoder = RawEncoder,
    *,
    ctx: CallContext,
) -> bytes:
    """验证 Ed25519 信封；成功返回消息字节，失败抛 BoundaryError。

    推荐在 schema 层把线路编码解码为原始字节后以默认 RawEncoder 调用；
    若选择在本边界内解码，可传入 HexEncoder 等，解码异常会被归类为 400。
    """
    blob_len = _len(signed_or_message)
    sig_len = _len(signature)
    try:
        return verify_key.verify(signed_or_message, signature, encoder=encoder)
    except nacl_exc.BadSignatureError as exc:
        # PyNaCl 已把原生 rc != 0 的全部原因（短包、非规范 S、小阶 R/pk、
        # 非法点编码、等式不成立）折叠为此异常；对外保持单一类别。
        _record(ctx, "native_verify_rejected", exc,
                blob_len=blob_len, signature_len=sig_len)
        raise BoundaryError(
            CODE_BAD_SIGNATURE, 401,
            "signature verification failed",
            stage="native_verify_rejected",
            request_id=ctx.request_id, key_id=ctx.key_id,
        ) from exc
    except nacl_exc.ValueError as exc:
        _record(ctx, "python_length_check", exc,
                blob_len=blob_len, signature_len=sig_len)
        raise BoundaryError(
            CODE_MALFORMED, 400,
            "cryptographic material has an invalid length",
            stage="python_length_check",
            request_id=ctx.request_id, key_id=ctx.key_id,
            field_details=[{
                "field": "signature" if signature is not None else "key",
                "rule": "exact_bytes",
                "expected": 64 if signature is not None else 32,
                "actual_length": sig_len if signature is not None else blob_len,
            }],
        ) from exc
    except nacl_exc.TypeError as exc:
        _record(ctx, "python_type_check", exc,
                blob_type=type(signed_or_message).__name__,
                signature_type=type(signature).__name__)
        raise BoundaryError(
            CODE_MALFORMED, 400,
            "cryptographic material must be provided as bytes",
            stage="python_type_check",
            request_id=ctx.request_id, key_id=ctx.key_id,
        ) from exc
    except (binascii.Error, UnicodeDecodeError) as exc:
        # 使用编码器时的标准库解码穿透；推荐在 schema 层提前处理。
        _record(ctx, "wire_decoding_failed", exc)
        raise BoundaryError(
            CODE_MALFORMED, 400,
            "encoded cryptographic material is not valid",
            stage="wire_decoding_failed",
            request_id=ctx.request_id, key_id=ctx.key_id,
        ) from exc
    except TypeError as exc:
        # 注意：这是 builtins.TypeError（CFFI 编组 / bytes+str 拼接），
        # 不是 nacl.exceptions.TypeError，必须放在 nacl 类型异常之后捕获。
        _record(ctx, "marshal_type_error", exc,
                blob_type=type(signed_or_message).__name__)
        raise BoundaryError(
            CODE_MALFORMED, 400,
            "cryptographic material must be provided as bytes",
            stage="marshal_type_error",
            request_id=ctx.request_id, key_id=ctx.key_id,
        ) from exc
    except nacl_exc.CryptoError as exc:
        _record(ctx, "crypto_library_fault", exc, level=logging.ERROR)
        raise BoundaryError(
            CODE_CRYPTO_FAULT, 503,
            "cryptographic service temporarily unavailable",
            stage="crypto_library_fault",
            request_id=ctx.request_id, key_id=ctx.key_id,
        ) from exc
    except Exception as exc:  # 边界层兜底：杜绝未分类异常变成框架默认错误页
        _record(ctx, "unexpected", exc, level=logging.ERROR)
        logger.exception("unexpected failure in crypto boundary", extra={
            "event": "crypto_boundary_failure",
            "request_id": ctx.request_id, "key_id": ctx.key_id,
        })
        raise BoundaryError(
            CODE_INTERNAL, 500, "internal error",
            stage="unexpected", request_id=ctx.request_id, key_id=ctx.key_id,
        ) from exc


def render_error(err: BoundaryError) -> tuple[dict, int]:
    """框架无关的响应渲染：所有错误同一信封结构。"""
    body: dict[str, Any] = {
        "error": {
            "code": err.code,
            "message": err.public_message,
            "request_id": err.request_id,
        }
    }
    if err.field_details:
        body["error"]["details"] = err.field_details
    return body, err.http_status


def constant_time_digest_equals(provided_digest: bytes,
                                stored_digest: bytes) -> bool:
    """比较两个等长摘要（建议固定 32 B，如 SHA-256/BLAKE2b-256 输出）。

    调用方负责把可变长输入归一化为定长摘要；等长时 sodium_memcmp 的
    原生循环与 Python 包装层长度分支都取恒定值。
    """
    if not isinstance(provided_digest, bytes) or not isinstance(stored_digest, bytes):
        return False
    if len(provided_digest) != len(stored_digest):
        return False  # 长度为公开元数据；服务层对认证失败统一映射并限流
    return nacl_bindings.sodium_memcmp(provided_digest, stored_digest)
```

接线要点：

- HTTP 框架（Flask/FastAPI/aiohttp 等）注册 `BoundaryError` 处理器调用 `render_error`；再注册一个兜底 `Exception` 处理器返回 `INTERNAL_ERROR` 同构响应并记录堆栈，**确保任何穿透异常都不会产生框架默认 500 页面或调试信息**。
- `request_id` 应在入口生成/透传（如 `X-Request-ID`），同时出现在对外错误与日志中，使合法调用方报障时可关联内部记录。
- 密钥环场景：先按 `key_id` 解析 `VerifyKey`；解析失败与验签失败都抛 `SIGNATURE_INVALID`（401），内部 stage 分别记 `key_not_found` / `native_verify_rejected`；对候选 key 的遍历避免提前返回造成的时序/数量差异（至少在日志与指标中记录实际尝试数）。

### 7.4 结构化日志、脱敏与指标

推荐 JSON 结构化日志，失败事件字段示例：

```json
{
  "ts": "2026-12-04T10:00:00.123Z",
  "level": "warning",
  "event": "crypto_boundary_failure",
  "request_id": "req_01J9XYZ",
  "trace_id": "4f3a…",
  "key_id": "tenant-7/ed25519-kid-3",
  "protocol": "detached",
  "stage": "native_verify_rejected",
  "exc_type": "nacl.exceptions.BadSignatureError",
  "exc_message": "Signature was forged or corrupt",
  "blob_len": 128,
  "signature_len": 64,
  "duration_ms": 0.071
}
```

规则：

- **允许记录**：`request_id/trace_id`、内部 `key_id` 别名、`stage`、异常类型、PyNaCl 固定文案、各输入的**长度**与类型、耗时、协议形态。
- **禁止记录**：原始 `signature`、`smessage`/消息正文、`VerifyKey` 公钥字节（低敏感但避免无谓扩散）、`SigningKey`/seed、令牌/API key、HMAC 输入；禁止把包含输入的自定义异常 `str(e)` 直接落日志。
- 防御纵深：实现一个 logging Filter，按字段名（`signature`、`token`、`secret`、`key`、`smessage`）与正则（长 Hex/Base64 串）脱敏；调试需要比对时，只记录 `sha256` 前 8–12 字节或用日志专用密钥做 HMAC 的截断值。
- 日志系统启用访问控制、留存周期与审计；日志中的 `key_id` 与真实密钥材料分开存储。
- 指标：`crypto_verify_total{result,stage,key_id}` 计数与耗时直方图；对 `native_verify_rejected` 按来源 IP/租户做速率与突增告警（可能是伪造探测或重放）；对 `crypto_library_fault`/`unexpected` 立即告警（通常意味着版本/构建/最小库问题）。

关于更细的原生 stage 诊断：PyNaCl 公共 API 不暴露 §3.3 的阶段区分，`crypto_sign_ed25519_verify_detached` 虽存在于静态链接的 libsodium 中（探针在 wheel 扩展动态符号表中可见），但未在 `src/bindings/crypto_sign.h` 声明、未在 `src/nacl/bindings/crypto_sign.py` 包装。若运维确实需要 `non_canonical_s`/`small_order`/`invalid_point` 级别的日志，可维护**私有 CFFI 绑定**调用该函数，或在服务 schema 层做与原生一致的长度/规范预检；但该信息**只进日志与指标**，不参与对外错误映射，且要承担与上游 libsodium 版本漂移的维护成本——它不改善、也不应被宣传为改善对外安全边界。

### 7.5 秘密比较（令牌/API key）的加固模式

```python
import hashlib

# 高熵 API 令牌：服务端只存 SHA-256 摘要（不要存明文令牌）
DUMMY_TOKEN_DIGEST = hashlib.sha256(b"dummy-principal-record").digest()

def authenticate_api_token(provided_token: bytes, principal) -> bool:
    provided_digest = hashlib.sha256(provided_token).digest()  # 固定 32 B
    stored_digest = principal.token_digest if principal is not None else DUMMY_TOKEN_DIGEST
    matched = constant_time_digest_equals(provided_digest, stored_digest)

    # 无论主体是否存在都执行了一次等长比较；后续控制流/响应/日志也要同构，
    # 并在入口按 IP/凭据维度限流，使布尔预言机无法被批量利用。
    return bool(matched) and principal is not None
```

要点：

- 先哈希归一到固定宽度再 `sodium_memcmp`，避开 `sodium_memcmp` 包装层 `max(len)` 与长度分支的变长路径（虽然不等长也安全返回 `False`，但固定宽度使整条路径的取值恒定）。
- 对低熵口令不要用裸 SHA-256 比较；应使用 PyNaCl 的 `nacl.pwhash`（Argon2/scrypt）及其校验接口，按其专用语义处理。
- "用户/密钥不存在"分支执行 dummy 比较并走相同的失败响应，消除类别与粗略时间差异；数据库查询本身的时间差另需通过缓存/固定查询模式或计时填充评估。
- 根本防御是**速率限制、失败计数与锁定、令牌轮换、异常指标告警**；恒定时间比较只消除逐字节计时这一类通道。

### 7.6 时序统一化的措施与局限

按成本与确定性排序：

1. **【确定有效，必做】统一对外语义**：状态码、错误码、文案、响应体结构、字段集合一致；不在错误路径回显差异；框架兜底一致。这消除的是类别/内容通道，不依赖计时测量。
2. **【确定有效，必做】比较路径定长归一**：秘密比较一律走固定 32 B 摘要 + `sodium_memcmp`。
3. **【缓解，需实测验证】失败路径计时收敛**：若威胁模型要求抹平 `BadSignatureError` 内部 stage 的 ~2 µs vs ~65 µs 落差，PyNaCl 公共层无开关；可选方向包括：
   - 服务层对认证失败响应施加基于完整验证 P99 的统一下限延迟（简单但浪费吞吐，且固定延迟不能等价于恒定工作，仅作粗略掩饰）；
   - 维护私有绑定/补丁，让所有输入都走完完整验证工作集（改动 C 层、跟踪上游，且 `ge25519_..._vartime` 仍在）；
   - 在部署层降低网络计时噪声（同机房、稳定调度、连接复用），并建立**远程时序基线测试**（大量样本、统计检验、在预发环境用真实框架测量），用数据决定是否需要进一步措施。
4. **【根本】限流与监控**：即使存在时序差异，高延迟/高噪声 + 限流使远程逐字节/逐阶段攻击不现实；对验签场景，stage 差异只反映攻击者自有输入，风险优先级低于秘密比较与错误映射。

本报告不声称上述任一时序措施已经在目标服务中生效；任何"恒定时间"对外声明都应以针对实际部署的代码审计与测量为依据。

### 7.7 可诊断性保留清单

- 合法调用方：400 响应的字段级规则与实际长度；文档化错误码表；`request_id` 报障链路。
- 运维：结构化日志中的 `stage`/`exc_type`/长度/耗时；按 stage 与 key_id 的指标；`crypto_library_fault` 告警（版本/构建/minimal libsodium 缺失符号问题应在启动健康检查中覆盖一次 `crypto_sign_open` 自测）。
- 安全：失败突增、小阶/非规范编码占比、按来源的失败率；日志脱敏与访问审计。
- 兼容性：封装只捕获并映射异常，不修改 PyNaCl 成功返回；升级 PyNaCl/libsodium 时重跑 §8 的契约矩阵。

---

## 8. 落地检查清单与测试建议

**代码与配置**

- [ ] 所有密码材料在进入 `VerifyKey.verify` 前已在 schema 层解码为原始 `bytes`；服务内不向 `verify` 传 `str`、`bytearray` 或未解码的编码文本签名。
- [ ] 边界层捕获 `BadSignatureError`、`nacl.exceptions.ValueError/TypeError`、`binascii.Error`、内置 `TypeError` 与 `Exception` 兜底；不存在异常穿透到框架默认错误页。
- [ ] `BadSignatureError` 对外一律同一 code/status/body；内部 stage 不进入响应。
- [ ] 日志字段白名单 + 脱敏过滤器；无原始签名/消息/密钥/令牌；日志访问控制与留存策略明确。
- [ ] 秘密比较使用定长摘要 + `sodium_memcmp`（或等价的 `hmac.compare_digest` 定长用法）；主体不存在时 dummy 比较；入口限流。
- [ ] key 解析失败与验签失败对外同构；key 环遍历不产生可区分的对外类别。
- [ ] 锁定 PyNaCl 版本（分析基线 1.6.2）与部署平台 wheel；跟踪 libsodium 安全更新（1.6.2 已含 `CVE-2025-69277` 对应的 1.0.20-stable 构建）；CI 中运行 PyNaCl 自带测试与本文矩阵的服务层契约测试。

**建议新增的测试**

1. 异常映射契约测试：把 §3.4 矩阵的每个输入送入封装，断言 `BoundaryError.code/http_status` 与响应体；断言响应体字节中不包含原始输入片段、异常原文与堆栈。
2. MRO 捕获测试：确认服务的异常处理器对 `BadSignatureError`（非内置 `ValueError`）与穿透的 `binascii.Error`/内置 `TypeError` 都有归宿。
3. 日志脱敏测试：用 `caplog`/日志 handler 捕获记录，断言敏感原值不出现在任何日志输出中。
4. 比较助手属性测试：等长相等/差 1 bit/不等长/非 bytes 的结果与预期一致；与 `hmac.compare_digest` 在随机样本上结论一致。
5. （可选，定位为回归基线而非安全证明）预发环境远程计时采样：对不同失败 stage 测量端到端延迟分布，记录噪声水平与样本量；任何"恒定时间"结论需附测量方法与局限。

---

## 9. 证据索引（本仓库文件与行号）

- 异常体系：`src/nacl/exceptions.py:25-34`（`CryptoError`/`BadSignatureError`）、`:37-50`（内置混合异常）、`:69-87`（`ensure`）。
- 验签与密钥相等：`src/nacl/signing.py:70-97`（`VerifyKey` 构造与 `__eq__`）、`:99-138`（`verify` 全部分支）、`:170-204`（`SigningKey` 构造、`__bytes__` 返回 seed、`__eq__`）。
- 绑定折叠点：`src/nacl/bindings/crypto_sign.py:20-24`（长度常量）、`:89-107`（`crypto_sign_open` 与 `BadSignatureError`）、`:276-322`（ph 验签）。
- 比较封装：`src/nacl/bindings/utils.py:20-38`（`sodium_memcmp`）；导出 `src/nacl/bindings/__init__.py:257-275`、`:281-287`、`:516`。
- 编码穿透：`src/nacl/encoding.py:43-50`（Raw）、`:53-60`（Hex/`unhexlify`）、`:83-90`（Base64）。
- Curve25519 相等：`src/nacl/public.py:42-66`。
- 文档契约与示例：`docs/exceptions.rst:6-16,28-30,45-74`；`docs/signing.rst:58-66,114-122,170-178,241`；`docs/hashing.rst:52,81`。
- 测试约定：`tests/test_signing.py:189-220`（坏签名 → `BadSignatureError`；长度问题 → `ValueError`）；`tests/test_exc.py`。
- 原生验签：`src/libsodium/src/libsodium/crypto_sign/ed25519/ref10/open.c:14-57`（detached 校验与最终比较）、`:68-98`（`crypto_sign_ed25519_open` 长度门与 `badsig`）。
- 原生恒定时间：`src/libsodium/src/libsodium/sodium/utils.c:184-205`（`sodium_memcmp`）；`src/libsodium/src/libsodium/crypto_verify/verify.c:31-103`（`crypto_verify_n`/`crypto_verify_32`）。
- 原生校验函数：`src/libsodium/src/libsodium/crypto_core/ed25519/ref10/ed25519_ref10.c:332-370`（vartime 点解码）、`:1057-1069`（点规范）、`:1074-1105`（小阶黑名单）、`:2512-2530`（标量规范）。
- 版本与背景：`src/nacl/__init__.py:25`（`__version__ = "1.6.2"`）；`CHANGELOG.rst:1-6`（1.6.2 与 libsodium 1.0.20-stable / CVE-2025-69277）；`src/libsodium/configure.ac`（`AC_INIT([libsodium],[1.0.20])`）。

## 附：探针复现说明

- 环境：Linux x86-64，Python 3.12.3，已安装 PyNaCl 1.6.2 wheel（用户站点 `…/.local/lib/python3.12/site-packages/nacl`）；探针为只读脚本，运行于 `/tmp`（`probe_pynacl_boundary.py`、`probe_timing_shape.py`），不读取或执行仓库内下载归档，不修改项目文件。
- 功能矩阵通过对 `VerifyKey.verify` / `VerifyKey` / `SigningKey` / `nacl.bindings.sodium_memcmp` 注入 §3.4 表中输入并捕获 `type(e).__module__ + "." + type(e).__name__`、`str(e)` 与 MRO 得到；时序形态用 `time.perf_counter` 每例 3000 次采样取中位数（预热后），数值见 §4.3 与 §6.2。
- §7.3 的参考封装代码已从本 Markdown 中提取为独立模块，在本机 PyNaCl 1.6.2 上做了分支功能验证：合法合并/分离签名均原样返回消息；篡改、短包映射为 `SIGNATURE_INVALID/401/native_verify_rejected` 且异常链保留 `BadSignatureError`；空/超长签名映射为 `CRYPTO_MALFORMED_INPUT/400/python_length_check` 且 `details` 正确渲染；非 bytes 签名与 `str` 报文分别落到 `python_type_check` 与 `marshal_type_error`；非法 Hex 落到 `wire_decoding_failed`；`constant_time_digest_equals` 的等长/差 1 bit/不等长/非 bytes 语义符合预期。该验证只证明参考代码的分支与映射正确，不构成对其在真实服务中时序或安全效果的保证。
- 复现实验时请使用与生产一致的 PyNaCl 版本与构建；时序数字会随机器、负载、Python 版本与 libsodium 编译选项变化，引用时应附带同样的局限说明。
