# crypto-availability-policy.md

# PyNaCl 密码后端可用性判定与算法协商接入分析报告

- **分析对象**：当前工作区中的 PyNaCl 源码快照（通信组件拟基于它“按本机密码后端选择算法，并在部分功能不可用时保留兼容路径”）
- **代码版本**：`nacl.__version__ = "1.6.2"`（`src/nacl/__init__.py:21`）；Git HEAD `ca15a18`（2026-11-03）；捆绑 libsodium **1.0.20**（`src/libsodium/configure.ac:2`，CHANGELOG 记载含 `CVE-2025-69277` 修复）
- **报告日期**：2026-12-02
- **证据分级约定**：
  - **【代码事实】**：可在本仓库指定文件/行号直接复核的静态事实；
  - **【本机实证】**：在本机 Python 3.12.3 / x86_64 / Ubuntu 24.04 / gcc 13.3 上实际运行得到的结果（探针与日志见 §8）；
  - **【部署前提】**：不由 PyNaCl 代码保证、取决于安装形态/操作系统/CPU/对端的外部条件；
  - **【待实现】**：PyNaCl 作为绑定库不提供、需要通信组件自行建设的协议行为。

---

## 0. 结论速览

1. **“可调用接口”由绑定导出与链接成立**：CFFI 在构建期以 `src/bindings/*.h` 的 `cdef` 声明为唯一权威导出面（`src/bindings/build.py:24-42`），Python 侧再由 `src/nacl/bindings/__init__.py` 显式重导出 229 个 `__all__` 名字并在导入末尾执行 `sodium_init()`（`src/nacl/bindings/__init__.py:523`）。**名字出现在 `__all__` 不等于名字可解析**：本快照 `__all__` 中的 `crypto_core_ed25519_UNIFORMBYTES`（`src/nacl/bindings/__init__.py:356`）从未被导入或定义，实测 `from nacl.bindings import *` 直接抛 `AttributeError`（已安装的 1.6.2 wheel 同样复现）。
2. **“当前可执行运算”由三层证据共同成立**：
   - **编译期裁剪标志**：`has_crypto_core_ed25519` / `has_crypto_pwhash_scryptsalsa208sha256` / `has_crypto_scalarmult_ed25519` / `has_crypto_shorthash_siphashx24`，源自构建时烤入 C 扩展的 `PYNACL_HAS_*` 常量（最小构建时为 0，配套 NULL 函数指针 shim）；
   - **运行期硬件探针**：仅 AES-256-GCM 有 `lib.crypto_aead_aes256gcm_is_available()` 门控（`src/nacl/bindings/crypto_aead.py:862-866,941-945`），取决于 CPU AES-NI / ARM Crypto Extensions；
   - **调用期返回码**：每个 C 调用后 `ensure(res == 0, ...)`，非零即按原语映射为对应异常。
   门控失败统一抛 **`nacl.exceptions.UnavailableError`**（`src/nacl/exceptions.py:61-66`），它是 `CryptoError` 子类，语义是“**本机/本构建无法执行该算法**”。
3. **“允许协商的算法”不由 PyNaCl 成立**：仓库内不存在任何算法协商、能力通告、信封标签或策略模块（全仓 grep 无 negotiation/policy 协议代码）。可协商集合 = **双方当前可执行运算集合 ∩ 安全策略允许列表 ∩ 协议承诺机制**，这是通信组件必须自建的【待实现】层。
4. **异常语义必须双轨保留**：
   - `UnavailableError`（及预检 `has_*`/`is_available()` 为假）= **本机能力不足**，触发点是本地后端，不代表收到的报文有问题，更**不能**据此判定对端认证失败或擅自换用别的算法；
   - `BadSignatureError` / 各解密 `CryptoError` / secretstream 的 `nacl.exceptions.RuntimeError("Unexpected failure")` / `InvalidkeyError` = **收到消息的认证或凭据失败**（篡改、损坏、错钥、错 AAD、算法/帧不匹配），应走消息拒绝与协议处置。
   两者同属 `CryptoError` 家族但互不为子类；宽泛 `except CryptoError` 会把两类语义合并，接入层必须按捕获顺序显式分流。
5. **裁剪与硬件的实际影响面比想象小**：实测自构 `SODIUM_INSTALL_MINIMAL=1` 扩展上，四个裁剪标志全部为 `False`、被裁族调用全部抛 `UnavailableError`；而通信主力算法——`SecretBox`(XSalsa20-Poly1305)、`Box`/`SealedBox`(X25519+XSalsa20-Poly1305)、`Ed25519` 签名、ChaCha20-Poly1305（legacy/IETF）、XChaCha20-Poly1305、AES-256-GCM（本机有 AES 硬件）、AEGIS-256、Argon2id、BLAKE2b、SipHash-24、`crypto_kx`、secretstream——**全部往返成功**。官方 PyPI wheel 使用全量静态链接 libsodium，不启用 minimal。
6. **推荐接入路线**：在通信组件中建立“**算法标签信封 + 能力注册表 + 启动/会话自检 + 显式协商承诺 + 按标签精确分派 + 异常双轨归一化 + 旧密文只读兼容表**”。新会话默认选用全构建形态与无硬件依赖的 **XChaCha20-Poly1305-IETF / X25519+XSalsa20-Poly1305(或 kx+AEAD) / Ed25519 / Argon2id / BLAKE2b**；AES-GCM、AEGIS、scrypt 等仅在能力证据成立且对端显式承诺时使用。对已承诺/历史密文，本地缺能力时给出独立的“套件不可用”错误并走兼容读取通道（完整后端或旁路读取器），**绝不静默改用另一算法解密**。

---

## 1. 分析范围、方法与证据来源

### 1.1 代码面

- Python 包：`src/nacl/`（高层 API `secret.py` / `public.py` / `signing.py` / `hash.py` / `hashlib.py` / `pwhash/`，低层绑定 `src/nacl/bindings/`）。
- CFFI 构建描述：`src/bindings/build.py` 与 17 个 `*.h` cdef 头、`src/bindings/minimal/` 4 个裁剪 shim 头。
- 构建编排：`setup.py`（捆绑 libsodium 的 `build_clib` 与扩展 `build_ext`）、`pyproject.toml`、`.github/workflows/ci.yml`、`.github/workflows/wheel-builder.yml`、`noxfile.py`。
- 测试与文档：`tests/test_*.py`、`docs/exceptions.rst`、`docs/api/`、`INSTALL.rst`。

### 1.2 运行实证环境（本机）

| 项 | 实测值 |
|---|---|
| OS / 架构 | Linux 6.8（Ubuntu 24.04），x86_64 |
| Python | 3.12.3（`/usr/bin/python3`） |
| 工具链 | gcc 13.3.0、make、12 核 |
| 已安装 PyNaCl | 1.6.2 wheel（`~/.local/lib/python3.12/site-packages/nacl/`，被 paramiko 依赖），`_sodium.abi3.so` 静态链接 libsodium（`ldd` 无 libsodium 动态依赖） |
| CPU 特性 | `/proc/cpuinfo` 含 `aes`、`sse2`、`sse4_1`、`avx`、`avx2`；无 ARM `neon/asimd` |
| AES-GCM 探针 | `lib.crypto_aead_aes256gcm_is_available() == 1`，加解密往返成功 |
| 工作区自构产物 | `SODIUM_INSTALL_MINIMAL=1` 构建的 `src/nacl/_sodium.abi3.so`（最小裁剪实证） |

> 说明：异常分类探针分别在“已安装 1.6.2 全量 wheel”和“工作区源码 + 自构 minimal 扩展”两种解释器路径下复跑，结果一致；工作区与已安装 wheel 的 Python 文件差异仅为导入排序/空行等格式层面（`diff -rq` 逐文件比对，语义路径相同）。

### 1.3 可复现实验产物

均在工作区内 `.analysis/`（非跟踪目录，脚本与日志可复核）：

- `.analysis/probe_capabilities.py`：全量 wheel 上的导出盘点、能力标志、硬件探针、各原语往返/篡改异常；
- `.analysis/probe_minimal.py`：用 `PYTHONPATH=src` 加载自构 minimal 扩展后的能力与算法矩阵；
- `.analysis/probe_exc_taxonomy.py`：secretstream 认证失败异常类型、异常 MRO/捕获关系、`SealedBox` 公钥误用异常；
- `.analysis/minimal-build2.log`：`build_clib` + `build_ext --inplace` 完整构建日志（末尾 `BUILD_EXIT=0`）。

---

## 2. 绑定导出：可调用接口由什么证据成立

### 2.1 构建期：cdef 头是 CFFI 导出面的权威声明【代码事实】

`src/bindings/build.py` 的机制：

```python
HEADERS = sorted(glob.glob(.../src/bindings/*.h))          # build.py:24-26
MINIMAL_HEADERS = sorted(glob.glob(.../src/bindings/minimal/*.h))  # :28-34
ffi = FFI()
for header in HEADERS:
    with open(header) as hfile:
        ffi.cdef(hfile.read())                               # :40-42 声明 lib 可见符号
source = ["#include <sodium.h>"]                             # :53
for header in MINIMAL_HEADERS:
    source.append(hfile.read())                              # :55-57 仅作为 C 源文本编译
ffi.set_source("_sodium", "\n".join(source), libraries=["sodium"])  # :65
```

由此得到三条直接推论：

1. **Python 侧 `nacl._sodium.lib.<name>` 只能访问在 `src/bindings/*.h` 中 `cdef` 过的声明**。`<sodium.h>` 本身只被 `#include` 进 C 翻译单元，不等于对 CFFI 暴露。实证：`lib.sodium_version_string()` 在本机抛 `cffi library '_sodium' has no function, constant or global variable named 'sodium_version_string'`——尽管 libsodium 确实导出该函数。
2. **`src/bindings/minimal/*.h` 不参与 `cdef`，而是作为 C 源码片段编入 `_sodium`**，用于在最小构建下提供同名的 NULL 函数指针与 `PYNACL_HAS_*` 常量（见 §3.1）。
3. 扩展模块名固定为 `_sodium`，随包发布为 `nacl/_sodium.abi3.so`（abi3 稳定 ABI）；链接库名在 POSIX 为 `sodium`、Windows 为 `libsodium`（`build.py:59-62`）。

### 2.2 导入期：`nacl.bindings` 的显式重导出与一次性初始化【代码事实】

- `src/nacl/bindings/__init__.py:16-287` 从各子模块**显式 import** 全部公共名字，`:289-519` 维护 `__all__`（AST 实测 **229** 条），`:523` 在模块末尾调用 `sodium_init()`。
- `src/nacl/bindings/sodium_core.py:28-33`：

  ```python
  def sodium_init() -> None:
      ffi.init_once(_sodium_init, "libsodium")
  ```

  `_sodium_init`（`:20-25`）用 `ensure(lib.sodium_init() != -1, "Could not initialize sodium", raising=exc.RuntimeError)`。`ffi.init_once` 保证每进程只初始化一次；libsodium 的 `sodium_init()` 同时完成运行时 CPU 实现选择（docstring：“picking the best implementations available for this machine”）。
- 高层包 `nacl.secret` / `nacl.public` / `nacl.signing` / `nacl.hash` / `nacl.hashlib` / `nacl.pwhash.*` 都 `import nacl.bindings`，因此**导入任一高层模块都会触发绑定初始化**。

### 2.3 实际导出面盘点与一个真实导出瑕疵【本机实证 + 代码事实】

对已安装 1.6.2 的 `nacl.bindings.__all__` 实测：

- `__all__` 共 **229** 项；导入后 `callable`（函数/类）**93** 项，其余 **136** 项为整型/字节常量；
- **228** 个名字可在 `nacl.bindings` 属性上解析；唯一缺失：

  ```
  names in __all__ but missing attribute: ['crypto_core_ed25519_UNIFORMBYTES']
  ```

  代码侧复核：`src/nacl/bindings/__init__.py:356` 的 `__all__` 列了该名字，但 `:83-99` 的 `crypto_core` 显式导入清单没有它，`src/nacl/bindings/crypto_core.py` 与 `src/bindings/crypto_core.h` 也都没有定义/声明 `crypto_core_ed25519_uniformbytes`（libsodium 中 `crypto_core_ed25519_UNIFORMBYTES` 是宏 `32`，CFFI 无法经未 cdef 的宏访问）。实测后果：

  ```text
  $ python3 -c "from nacl.bindings import *"
  AttributeError: module 'nacl.bindings' has no attribute
  'crypto_core_ed25519_UNIFORMBYTES'. Did you mean: 'crypto_core_ed25519_SCALARBYTES'?
  ```

  直接 `from nacl.bindings import crypto_core_ed25519_UNIFORMBYTES` 同样 `ImportError`。该问题在 PyPI 1.6.2 wheel 与本工作区快照中均存在；测试套件没有 `__all__` 完整性/星号导入检查（`tests/test_bindings.py` 无相关断言），故未被 CI 拦截。

- 另一个导出边界：AES-GCM 的硬件谓词 `crypto_aead_aes256gcm_is_available` 在 cdef 头中声明（`src/bindings/crypto_aead.h:152`），可经 `from nacl._sodium import lib; lib.crypto_aead_aes256gcm_is_available()` 调用，但**未**在 `nacl.bindings` 的重导出清单中（`hasattr(nacl.bindings, "crypto_aead_aes256gcm_is_available") == False`）。

**对接入方案的含义**：

- 可调用接口的证据是“**cdef 声明 + 扩展成功链接/加载 + Python 名字实际可解析**”三者齐备；`__all__` 只能作为公共 API 清单参考，不能作为存在性保证。
- 通信组件应**显式导入**所需名字，禁止 `from nacl.bindings import *`；能力探测优先使用官方 `has_crypto_*` 标志与包装器自身的门控行为，必要时经 `nacl._sodium.lib` 调 `is_available()`，不要用 `hasattr` 猜测算法是否可用。

---

## 3. 可用性判定代码：当前可执行运算由什么成立

PyNaCl 对“算法现在能不能跑”设置了**三类、三个时间点**的判定。

### 3.1 编译期裁剪判定：`SODIUM_LIBRARY_MINIMAL` 与四个 `has_crypto_*` 标志

#### 3.1.1 宏传播链【代码事实】

1. `setup.py:139-140`：环境变量 `SODIUM_INSTALL_MINIMAL` 非空时，给捆绑 libsodium 的 `./configure` 追加 `--enable-minimal`（默认构建参数见 `setup.py:128-134`，不含 minimal）。
2. 捆绑 libsodium `configure.ac:131` 在 minimal 时生成 `SODIUM_LIBRARY_MINIMAL_DEF="#define SODIUM_LIBRARY_MINIMAL 1"`，由 `src/libsodium/src/libsodium/include/sodium/version.h.in:11` 替换进安装后的 `sodium/version.h`。
3. `sodium.h:62-72` 在 `#ifndef SODIUM_LIBRARY_MINIMAL` 下才包含 `crypto_core_ed25519.h`、`crypto_pwhash_scryptsalsa208sha256.h`、`crypto_scalarmult_ed25519.h` 等头——即 minimal 库中这些族的符号不被编译/导出。
4. pynacl 的 shim 头（以 `src/bindings/minimal/crypto_core.h` 为例）在同一宏下把缺失符号定义为 **NULL 函数指针**并烤入能力常量：

   ```c
   #ifdef SODIUM_LIBRARY_MINIMAL
   static const int PYNACL_HAS_CRYPTO_CORE_ED25519 = 0;
   size_t (*crypto_core_ed25519_bytes)() = NULL;
   int (*crypto_core_ed25519_add)(...) = NULL;
   ...
   #else
   static const int PYNACL_HAS_CRYPTO_CORE_ED25519 = 1;
   #endif
   ```

   四个 shim 分别覆盖：`crypto_core.h`（ed25519 点/标量运算）、`crypto_pwhash.h`（scryptsalsa208sha256）、`crypto_scalarmult.h`（`crypto_scalarmult_ed25519*`）、`crypto_shorthash.h`（`siphashx24`）。
5. Python 侧在模块导入时把常量转成布尔标志：

   | 标志 | 位置 | 证据来源 |
   |---|---|---|
   | `has_crypto_core_ed25519` | `src/nacl/bindings/crypto_core.py:20` | `bool(lib.PYNACL_HAS_CRYPTO_CORE_ED25519)` |
   | `has_crypto_pwhash_scryptsalsa208sha256` | `src/nacl/bindings/crypto_pwhash.py:23-25` | 同上 |
   | `has_crypto_scalarmult_ed25519` | `src/nacl/bindings/crypto_scalarmult.py:20` | 同上 |
   | `has_crypto_shorthash_siphashx24` | `src/nacl/bindings/crypto_shorthash.py:20-22` | 同上 |

#### 3.1.2 常量降级与调用门控模式【代码事实】

- 被裁族的尺寸/前缀常量在标志为假时**安全降级为 `0`/`b""`**，且只有标志为真才解引用 C 函数指针。例：`crypto_core.py:22-31`、`crypto_pwhash.py:27-88`、`crypto_shorthash.py:27-32`。因此 `import nacl.bindings` 与高层模块导入在 minimal 下不会因调用 NULL 指针而崩溃（本机 minimal 构建实测导入正常）。
- 每个被裁族的可调用函数在**任何参数处理之前**先做门控，例如：

  ```python
  # src/nacl/bindings/crypto_core.py:47-51
  ensure(has_crypto_core_ed25519, "Not available in minimal build",
         raising=exc.UnavailableError)
  ```

  同类门控见 `crypto_pwhash.py:293-297,346-350,380-384`（scrypt 三个函数）、`crypto_scalarmult.py:83-85` 等四处、`crypto_shorthash.py:64-68`；高层 `nacl/pwhash/scrypt.py:118-120,171-174,196-198` 与 `nacl/hashlib.py:139`（直接透传绑定门控）、`nacl/hash.py:47` 的 `SIPHASHX_AVAILABLE` 布尔属性。
- `UnavailableError` 定义与文档语义（`src/nacl/exceptions.py:61-66`）：

  ```python
  class UnavailableError(RuntimeError):
      """...raised when trying to call functions not available in a minimal
      build of libsodium or due to hardware limitations."""
  ```

  注意 docstring 同时覆盖“最小构建”与“硬件限制”两种成因——AES-GCM 门控复用同一异常。

#### 3.1.3 最小构建实测【本机实证】

用 `SODIUM_INSTALL_MINIMAL=1 LIBSODIUM_MAKE_ARGS="-j12" python3 setup.py build_clib` 再 `python3 setup.py build_ext --inplace`（日志 `.analysis/minimal-build2.log`，`BUILD_EXIT=0`；`build/` 与 `src/nacl/_sodium.abi3.so` 均被 `.gitignore` 忽略，受跟踪文件无改动；实验当时未跟踪项仅 `.analysis/`，本报告文件为随后新增的交付物）。随后以工作区 `src` 加载该扩展，`.analysis/probe_minimal.py` 输出：

```text
nacl file: .../src/nacl/__init__.py
flags: {'core_ed25519': False, 'scrypt': False,
        'scalarmult_ed25519': False, 'siphashx24': False}
lib PYNACL_HAS_* = 0 （四个常量）
[RAISE] core_ed25519_scalar_invert / is_valid_point
        -> nacl.exceptions.UnavailableError: Not available in minimal build
[RAISE] scalarmult_ed25519_base -> UnavailableError
[RAISE] siphashx24              -> UnavailableError
[RAISE] scrypt_ll / scrypt_str_verify -> UnavailableError
collapsed constants: core_BYTES=0 scrypt_STRBYTES=0 siphashx XBYTES=0
nacl.pwhash.scrypt.AVAILABLE = False
nacl.hashlib.SCRYPT_AVAILABLE = False
nacl.hash.SIPHASHX_AVAILABLE = False
```

而以下通信相关运算在同一 minimal 扩展上全部成功（往返或自检）：

| 运算 | 结果 |
|---|---|
| `nacl.secret.SecretBox`（XSalsa20-Poly1305，24B nonce） | 往返 OK |
| `nacl.signing.SigningKey` / `VerifyKey`（Ed25519） | 签名验证 OK |
| `nacl.public.Box`（X25519+XSalsa20-Poly1305） | 往返 OK |
| `crypto_aead_chacha20poly1305_ietf`（RFC 7539，12B nonce） | 往返 True |
| `crypto_aead_xchacha20poly1305_ietf`（24B nonce） | 往返 True |
| `crypto_aead_aes256gcm`（本机硬件） | `is_available()=1`，往返 True |
| `crypto_aead_aegis256`（32B key/nonce） | 往返 True |
| `crypto_pwhash_str_alg`(Argon2id) + `crypto_pwhash_str_verify` | True（自描述哈希） |
| `crypto_shorthash_siphash24` | OK（该族保留） |
| `crypto_generichash_blake2b_salt_personal` | OK |
| `crypto_kx_keypair` | OK |
| secretstream xchacha20poly1305 push/pull | `(True, TAG_MESSAGE=0)` |

CI 侧的对应约定【代码事实】：`.github/workflows/ci.yml:36` 有 `NOTE: "minimal", SODIUM_INSTALL_MINIMAL: "1"` 矩阵（Linux，Python 3.14），`:80` macOS 也有 minimal 作业；`tests/test_bindings.py:981-1023` 的 `test_ed25519_unavailable` / `test_scalarmult_ed25519_unavailable` 以 `@pytest.mark.skipif(c.has_crypto_core_ed25519, reason="Requires minimal build of libsodium")` 反向验证——即这些 `UnavailableError` 路径只在 minimal 构建中被测试覆盖；`tests/test_shorthash.py:236`、`tests/test_pwhash.py:659-663` 同类。

### 3.2 运行期硬件判定：AES-256-GCM 的 `is_available()` 门控【代码事实 + 本机实证】

`src/nacl/bindings/crypto_aead.py` 中 AES-GCM 两个函数把硬件探针作为**第一行检查**（先于类型/长度校验）：

```python
# crypto_aead.py:862-866（encrypt）与 :941-945（decrypt）
ensure(
    lib.crypto_aead_aes256gcm_is_available() == 1,
    "Construction requires hardware acceleration",
    raising=exc.UnavailableError,
)
```

docstring 明确（`:846-850,925-929`）：“Requires the Intel AES-NI extensions, or the ARM Crypto extensions.” libsodium 的 AES-256-GCM 实现依赖硬件指令，没有可替代的纯软件回退；因此在无 AES-NI 的 x86 老机器/部分虚拟化或无 Crypto Extensions 的 ARM 上，**接口照常可导入、函数照常可调用，但每次调用都抛 `UnavailableError`**。

本机实证：CPU 标志含 `aes`，探针返回 `1`，AES-GCM 往返成功；篡改密文后抛 `nacl.exceptions.CryptoError: Decryption failed.`（`crypto_aead.py:995` 的返回码检查），**不是** `UnavailableError`——同一个函数内“硬件不可用”与“认证失败”由不同异常表达。

其余 AEAD 族**没有** `is_available` 门控：ChaCha20-Poly1305（legacy，8B nonce）、ChaCha20-Poly1305-IETF（12B）、XChaCha20-Poly1305-IETF（24B）、AEGIS-128L（16B key/nonce，32B tag）、AEGIS-256（32B key/nonce，32B tag）的尺寸常量在模块导入时直接取自 lib（实测值见上；`crypto_aead.py:26-117`）。这些构造有可移植软件实现或库内运行时分派，不属于“硬件缺失即不可用”的判定对象。

`tests/test_aead.py:101-102` 同样以该探针决定是否跑 AES-GCM 向量：

```python
if lib.crypto_aead_aes256gcm_is_available() != 1:
    pytest.skip("aes256gcm not supported")
```

### 3.3 调用期返回码与输入校验：运算执行的最后证据【代码事实】

- 通用检查器 `ensure(cond, *args, raising=...)`（`src/nacl/exceptions.py:69-87`）：仅当 `cond is True` 时返回，否则 `raise raising(*args)`；对 `cond` 做的是**身份为 True** 的严格判断。
- 每个绑定函数先做 Python 层输入校验（`isinstance(bytes)`、nonce/key 精确长度、消息上限），违规抛 `nacl.exceptions.TypeError` / `nacl.exceptions.ValueError`（这两个类同时继承内置同名异常与 `CryptoError`，见 `exceptions.py:45-50`）。
- 然后调用 C 函数并检查返回值：成功约定为 `0`；认证类解密返回 `-1`（或非 0）表示验证失败。返回码到异常的映射是本报告 §4 的核心。

**三层判定的时序关系**：导入时确定编译期标志与常量 → 每次 AES-GCM 调用时查硬件 → 每次运算做参数校验与返回码检查。因此“`has_*=True` 且 `is_available()=1`”只证明**具备执行资格**；一次真实往返/向量自检通过才构成“当前可执行”的操作证据。

---

## 4. 异常传播追踪

### 4.1 异常层级【代码事实 + 本机实证】

`src/nacl/exceptions.py` 定义的层级（MRO 实测）：

```text
Exception
└─ CryptoError                              # exceptions.py:25  所有 nacl 错误基类
   ├─ BadSignatureError(CryptoError)        # :31  签名伪造/损坏
   ├─ InvalidkeyError(CryptoError)          # :53
   │  └─ CryptPrefixError(InvalidkeyError)  # :57
   ├─ RuntimeError(builtins.RuntimeError, CryptoError)   # :37
   │  └─ UnavailableError(RuntimeError)     # :61  裁剪/硬件不可用
   ├─ AssertionError(builtins.AssertionError, CryptoError)  # :41
   ├─ TypeError(builtins.TypeError, CryptoError)            # :45
   └─ ValueError(builtins.ValueError, CryptoError)         # :49
```

本机实测捕获关系：

```text
issubclass(UnavailableError, exc.RuntimeError)            = True
issubclass(UnavailableError, builtins.RuntimeError)       = True   # 多重继承
issubclass(UnavailableError, exc.CryptoError)             = True
issubclass(BadSignatureError, exc.CryptoError)             = True
UnavailableError is NOT BadSignatureError                 = True
secretstream 篡改抛出的 nacl.exceptions.RuntimeError:
    isinstance(..., exc.UnavailableError)                 = False
    isinstance(..., exc.CryptoError)                      = True
```

含义：任何 `except nacl.exceptions.CryptoError` 都会同时兜住“能力不足”和“认证失败”；而 `except RuntimeError`（内置）也会捕获整个 nacl RuntimeError 家族（含 `UnavailableError` 与 secretstream 失败）。接入层若要保留语义，必须**先捕获 `UnavailableError`，再按原语归一化认证类异常**。

### 4.2 初始化链上的异常【代码事实】

```text
import nacl.bindings
  → from nacl._sodium import ffi, lib        # 加载/链接 CFFI 扩展 _sodium.abi3.so
  → 各 bindings 子模块读取 lib.*bytes() 常量、定义包装函数
  → nacl/bindings/__init__.py:523 sodium_init()
      → ffi.init_once(_sodium_init, "libsodium")
          → lib.sodium_init() != -1 ?
              否 → nacl.exceptions.RuntimeError("Could not initialize sodium")
```

扩展加载失败（如系统 libsodium 符号缺失、ABI 不兼容）发生在 `import nacl._sodium` 阶段，表现为 `ImportError`/`OSError`（CFFI 扩展加载），**不是** `CryptoError`——这属于部署/安装前提问题（§7.2）。

### 4.3 收包/验签路径的返回码→异常映射总表

下表每条均有代码位置，且“本机实证”列对应 §8 探针的实际抛出。

| # | 操作（入口） | 代码位置 | C 非零返回的含义 | 实际抛出异常 | 语义域 | 本机篡改实证 |
|---|---|---|---|---|---|---|
| 1 | `crypto_sign_open`（`VerifyKey.verify` 底层） | `crypto_sign.py:101-105` | 签名验证失败 | **`BadSignatureError("Signature was forged or corrupt")`** | 消息认证失败 | 篡改签名/报文末字节 → `BadSignatureError` |
| 2 | `crypto_sign_ed25519ph_final_verify` | `crypto_sign.py:320` | 预哈希签名验证失败 | `BadSignatureError` | 消息认证失败 | — |
| 3 | `crypto_secretbox_open_easy`（`SecretBox.decrypt` 底层） | `crypto_secretbox.py:146-153` | Poly1305 校验失败 | `CryptoError("Decryption failed. Ciphertext failed verification")` | 消息认证失败 | 篡改末字节 → 该 `CryptoError` |
| 4 | `crypto_secretbox_open`（带 zero-padding 旧接口） | `crypto_secretbox.py:77-82` | 同上 | `CryptoError("Decryption failed. Ciphertext failed verification")` | 消息认证失败 | — |
| 5 | `crypto_box_open_easy`（`Box.decrypt` 底层） | `crypto_box.py:297-302` | MAC 校验失败 | `CryptoError("An error occurred trying to decrypt the message")` | 消息认证失败 | 篡改 → 该 `CryptoError` |
| 6 | `crypto_box_open_easy_afternm` | `crypto_box.py:367-370` | 同上（共享密钥路径） | `CryptoError`（同类消息） | 消息认证失败 | — |
| 7 | `crypto_box_seal_open`（`SealedBox.decrypt` 底层） | `crypto_box.py:450-463` | 临时公钥/Box 校验失败 | `CryptoError` | 消息认证失败 | — |
| 8 | 六个 AEAD `*_decrypt`（chacha 旧/ietf、xchacha、aegis256、aegis128l、aes256gcm） | `crypto_aead.py:257-261,403-407,548-552,691-695,834-838,991-995` | 标签/AAD 校验失败 | `CryptoError("Decryption failed.")` | 消息认证失败 | chacha-ietf 与 aesgcm 篡改均 → 该异常 |
| 9 | AES-GCM 加/解密的硬件门 | `crypto_aead.py:862-866,941-945` | `is_available()==0` | **`UnavailableError("Construction requires hardware acceleration")`** | **本机能力不足** | 本机硬件可用，未触发；逻辑与测试 skip 条件互证 |
| 10 | secretstream `pull` | `crypto_secretstream.py:320-330` | 认证失败**或**其它内部错误（rc≠0 被合并） | **`nacl.exceptions.RuntimeError("Unexpected failure")`** | 主要是消息认证失败，但异常类型不专属 | 篡改密文 → `nacl.exceptions.RuntimeError`（实测 MRO 含 `CryptoError`，非 `UnavailableError`） |
| 11 | 通用 `crypto_pwhash_str_verify`（Argon2i/ID 自描述） | `crypto_pwhash.py:568-570` | 口令不匹配/哈希非法 | `InvalidkeyError("Wrong password")` | 凭据校验失败 | Argon2id 正确口令往返 True；错误口令路径由测试覆盖 |
| 12 | scrypt `..._str_verify` | `crypto_pwhash.py:392-395` | 口令不匹配 | `InvalidkeyError("Wrong password")` | 凭据校验失败 | minimal 下先被 `UnavailableError` 门控拦截（`:380-384`） |
| 13 | 密钥生成/签名/派生等“非收包”C 调用 | 如 `crypto_sign.py:41,63,84`、`crypto_kx.py:50` | 库内部错误（内存等） | `nacl.exceptions.RuntimeError("Unexpected library error", ...)` | 本机/运行时故障 | — |
| 14 | 可选族门控（§3.1 四族） | 各绑定 `ensure(has_*, ...)` | 构建裁剪 | `UnavailableError("Not available in minimal build")` | **本机能力不足** | minimal 扩展实测全部触发 |
| 15 | 参数类型/长度/上限 | 各函数前置 `ensure(..., raising=exc.TypeError/ValueError)` | 调用方/帧格式错误 | `nacl.exceptions.TypeError/ValueError`（也是 `CryptoError`） | 协议帧/编程错误 | 如 AEGIS-128L 传 32B key → `nacl.exceptions.TypeError: Key must be a 16 bytes long...` |

### 4.4 高层 API 不做语义翻译，以及两个边界瑕疵【代码事实 + 本机实证】

- `nacl.secret.SecretBox.decrypt`（`src/nacl/secret.py:151-153`）、`nacl.secret.Aead.decrypt`（`:303-305`）、`nacl.public.Box.decrypt`（`src/nacl/public.py:293-297`）、`nacl.signing.VerifyKey.verify`（`src/nacl/signing.py:138`）都**直接 return 绑定层结果，不捕获、不转换**。因此上层看到的异常类型就是 §4.3 表中的类型。
- **瑕疵 A（异常命名空间不一致）**：`SealedBox.decrypt` 在对象仅持有公钥时执行 `raise TypeError("SealedBoxes created with a public key cannot decrypt")`（`src/nacl/public.py:407-410`），这里的 `TypeError` 是**内置异常**，不是 `nacl.exceptions.TypeError`，实测 `isinstance(e, nacl.exceptions.CryptoError) == False`。它属于编程用法错误，通信组件的收包处理不应把它归入消息认证失败。
- **瑕疵 B（secretstream 认证失败无专用类型）**：与 `crypto_sign_open` 专门翻译 `BadSignatureError` 不同，secretstream 的 rc=-1（标签校验失败）与其它失败共用 `nacl.exceptions.RuntimeError("Unexpected failure")`。接入层在 secretstream 适配器内需要结合“该调用是 pull、输入已过长度校验”的上下文把它归一化为认证失败；更彻底的做法是向上游反馈增加专用异常（列入 §7.3 改进项）。
- 文档与实际的一处措辞差异：`VerifyKey.verify` docstring（`signing.py:106-108`）承诺抛 `BadSignatureError`，与实现一致；但 `SecretBox`/`Box` 的类 docstring 只说“raise an exception”（`secret.py:30-32,166-168`、`public.py:171-173`），实际是基类 `CryptoError` 而非 `BadSignatureError`——**不能**用 `except BadSignatureError` 统一捕获对称解密失败。

### 4.5 两类语义在传播链上的严格分界（接入层必须保持）

| 维度 | 本机能力不足 | 收到消息认证失败 |
|---|---|---|
| 典型异常 | `nacl.exceptions.UnavailableError` | `BadSignatureError` / 解密 `CryptoError` / secretstream `nacl.RuntimeError` / `InvalidkeyError`（凭据） |
| 判定证据 | 构建标志 `has_*=False`；`is_available()=0`；门控异常 | C 验证函数返回非 0；异常消息含 verification/forged |
| 事实主体 | **本进程/本部署**缺少算法执行能力 | **收到的报文/凭据**未通过验证（或帧/密钥上下文不匹配） |
| 触发时机 | 加密前/解密前/协商能力采集时即可预知 | 必须持有完整报文并执行验证后 |
| 正确处置方向 | 能力清单降级、协商换套件（仅对新会话）、兼容读取通道、运维补后端 | 拒绝该消息、计数/告警、按协议决定断连或重协商；**不得**因“解密失败”而切换算法重试 |
| 错误是否可归因于对端 | 否（对端可能完全合规地使用了已承诺算法） | 是（篡改/损坏/错钥/算法语境不符） |

关键陷阱：若收包循环写成 `except CryptoError: <当作认证失败丢弃>`，则当本机不支持报文所声明的算法时（例如 minimal 后端收到 scrypt 相关流程、或无 AES 硬件收到 AES-GCM 报文），会把**自己的能力缺陷误报为对端认证失败**，甚至触发错误的重协商/拉黑；反之若把 `UnavailableError` 当成可重试的临时错误反复换算法，又可能违反“不改变对端已承诺方案”。

---

## 5. 库裁剪与硬件条件对可用性判断的影响

### 5.1 四种部署形态的能力矩阵【代码事实 + 本机实证 + 部署前提】

| 部署形态 | 产生方式 | libsodium 链接 | 四个 `has_*` | AES-GCM | 通信主力套件 |
|---|---|---|---|---|---|
| **官方 PyPI wheel**（本机即此形态，1.6.2） | `wheel-builder.yml` 构建；Linux/macOS 走捆绑全量 libsodium 静态链接；Windows 作业用 CI 预置 `C:/libsodium` 全量静态库并设 `SODIUM_INSTALL=system` + `PYNACL_SODIUM_STATIC=1`（`.github/workflows/wheel-builder.yml:228-240`） | 实测 `_sodium.abi3.so` 无动态 libsodium 依赖（静态打入） | 全 `True`（本机探针） | 取决于目标机 CPU；本机 `=1` | 全部可用（硬件门控除外） |
| **源码默认构建**（`pip install pynacl`，无环境变量） | `setup.py:90-91` 非 system 时编译捆绑库；`configure` 标志 `--disable-shared --enable-static ...`（`:128-134`），无 `--enable-minimal` | 静态捆绑 | 全 `True` | 运行期按 CPU | 全部可用 |
| **最小裁剪源码构建** | `SODIUM_INSTALL_MINIMAL=1`（`setup.py:139-140`），CI minimal 矩阵同路径 | 静态 minimal 库 + pynacl NULL shim | **全 `False`（本机实测）** | 代码仍在；本机硬件下 `=1` 且可用 | §3.1.3 表中主力套件全部实测可用 |
| **系统 libsodium** | `SODIUM_INSTALL=system`（`INSTALL.rst:40`；CI `ci.yml:35,44-57` 会从官方 tarball 构建并 `make install`） | 动态链接系统 `libsodium.so` | 取决于系统库是否 minimal 及其头文件宏传播 | 取决于 CPU 与库实现 | 取决于系统库版本/裁剪 |

部署前提性风险（代码不保证）：

- `SODIUM_INSTALL=system` 时，pynacl 1.6.2 的 cdef 面要求较新 libsodium：AEGIS 系列需要 libsodium ≥ 1.0.19；本快照捆绑 1.0.20 并含 `CVE-2025-69277` 修复。若系统库过旧，**构建期**即可能因 cdef 符号/函数缺失而失败（CFFI 编译/链接报错），不会静默降级。
- 若系统 libsodium 是第三方裁剪版且裁掉了 pynacl shim 未覆盖的符号（shim 只处理四个族），同样在构建/链接期暴露。
- 官方 wheel 面向 manylinux2014/manylinux_2_24/musllinux/macOS universal2/Windows ARM（CHANGELOG 1.5.0/1.6.0），其捆绑 libsodium 为全量；**容器内使用官方 wheel 时，裁剪与否不取决于容器镜像里的 libsodium，而取决于 wheel 自带的静态库**（除非显式 `SODIUM_INSTALL=system` 从源码构建）。

### 5.2 裁剪究竟移除了什么——与通信协议的相关性

被 minimal 移除并由 pynacl 门控的四个族，**没有一个是 PyNaCl 高层报文加密/签名/密钥交换的默认算法**：

- `crypto_core_ed25519_*`：Ed25519 点有效性、点加减、标量求逆/约减等**底层代数 API**；标准 `nacl.signing.SigningKey` 走的是 `crypto_sign_ed25519_*`（`crypto_sign` 族保留，minimal 实测签名验签正常）。
- `crypto_pwhash_scryptsalsa208sha256_*`：scrypt 口令哈希/KDF；Argon2i/ID（`crypto_pwhash` 通用族）保留且 minimal 实测可用。
- `crypto_scalarmult_ed25519*`：Ed25519 标量乘法原语；`crypto_scalarmult`（Curve25519，Box/kx 的基础）保留。
- `crypto_shorthash_siphashx24`：SipHash-X24 非密码学短 MAC；标准 SipHash-24 保留。

因此对通信组件而言，**选择 XChaCha20-Poly1305 / XSalsa20-Poly1305 / X25519 / Ed25519 / Argon2id / BLAKE2b 作为策略基线，可以在“官方 wheel、默认源码构建、minimal 裁剪构建”三种形态下都成立**；裁剪主要影响的是高级原语与 scrypt 旧口令哈希的可读性。裁剪的收益是库体积与攻击面缩小（本机 `build/` 中间产物 154M 含调试对象，不代表安装体积；实际 `_sodium.abi3.so` 与静态库体积可在构建后另测），代价是上述可选族缺失时必须有明确的兼容策略。

### 5.3 硬件条件的作用边界

- 硬件条件**只改变 AES-256-GCM 的运行期可执行性**（`is_available()`），不改变任何导出符号集合；AEGIS/ChaCha 等有可移植实现。
- 不应根据 `platform.machine()`、OS 发行版或云厂商类型推断 AES-GCM 可用性；必须在目标机上调用探针或做自检。本机（含 `aes` 标志的 x86_64）证据不能外推到无 AES-NI 的老旧 x86、未实现 Crypto Extensions 的 ARM（如部分嵌入式/低端板卡）或透传受限的虚拟化环境。
- libsodium 在 `sodium_init()` 中对各原语选择最快实现（如 ChaCha/AES 的 SIMD 变体），这一运行时分派对调用方透明，不产生新的“不可用”类别。

### 5.4 能力判断应采用的证据强度分级

| 证据 | 回答的问题 | 强度/时效 |
|---|---|---|
| 名字在 `nacl.bindings` 可解析、扩展已导入 | 接口是否存在（可调用） | 进程级；但 `__all__` 可能虚报（§2.3） |
| `has_crypto_*` 标志 | 该裁剪族是否随本扩展编译进来 | 导入期常量，等价于构建配置证据 |
| `lib.crypto_aead_aes256gcm_is_available()==1` | 本机硬件是否支持 AES-GCM | 每次调用的运行期探针 |
| 对候选套件做一次固定向量/随机往返自检 | 此刻该算法端到端可运算 | 最强操作证据；建议启动时与协商前各做一次 |
| 对端能力通告 + 握手确认 | 对端是否也能执行同一套件 | 协议证据，需防降级/防篡改（认证通道内协商） |

---

## 6. 接入方案：兼顾安全策略与既有密文可读性

> 本节是给通信组件的**设计与参考实现**；PyNaCl 本身不含这些协议行为，落地属于【待实现】（§7.3）。

### 6.1 设计原则

1. **算法身份显式化、随信封/握手携带**：密文格式必须有算法标签与协议版本；不要靠 nonce 长度或“逐个尝试解密”推断算法。
2. **三层证据分用**：导出存在 → 查能力标志/硬件探针 → 启动自检；协商只在“可执行且策略允许”的集合中进行。
3. **能力采集前置、进程内缓存 + 关键节点复核**：启动生成 `CapabilityReport`；长驻进程在协商新会话前复核 AES-GCM 探针与自检。
4. **错误双轨归一化**：`LocalCryptoUnavailable`（本机能力域）与 `MessageAuthenticationFailed`（消息认证域）是两个不同的应用异常；另设 `ProtocolFrameError`（帧/长度/AAD 上下文）与 `CredentialMismatch`（口令校验）。
5. **已承诺方案不可单方变更**：握手一旦选定套件并完成密钥派生，该会话/该批密文在生命周期内按承诺标签分派；本机事后发现能力不足（如换了后端/热加载）也只能报能力错误并走兼容通道，不能替换算法。
6. **认证失败不触发算法降级重试**：解密/验签失败意味着消息或密钥语境有问题；“换个算法再试”只允许出现在**有显式标签的旧格式分派**或离线迁移工具中，且必须按标签精确选择。
7. **策略基线选择跨构建/跨硬件可用的套件**；硬件加速与新算法作为“显式可选 + 双方确认”。

### 6.2 建议的算法策略分层

| 层级 | 推荐套件（标签建议） | PyNaCl 入口 | 选择理由 / 前提 |
|---|---|---|---|
| 新协议对称加密（默认） | `XCHACHA20-POLY1305-IETF` | `nacl.secret.Aead` 或 `bindings.crypto_aead_xchacha20poly1305_ietf_*` | 24B nonce 随机复用风险可忽略；软件实现；全构建形态可用；支持 AAD |
| 新协议公钥加密/密钥协商 | `X25519 + XSALSA20-POLY1305`（`Box`/`SealedBox`）或 `crypto_kx` 派生会话密钥后接 AEAD | `nacl.public.Box/SealedBox`、`nacl.bindings.crypto_kx_*` | 全形态可用；SealedBox 适合一次性匿名投递；kx 适合双向会话 |
| 签名/身份认证 | `ED25519` | `nacl.signing.SigningKey/VerifyKey` | 全形态可用；注意签名后加密的组合顺序与应用层防重放 |
| 口令派生 | `ARGON2ID13`（自描述串 `$argon2id$`） | `nacl.bindings.crypto_pwhash_str_alg/str_verify`、`nacl.pwhash.argon2id` | minimal 也可用；哈希串自带算法/参数，校验自动分派 |
| 通用哈希/键ed MAC | `BLAKE2b` / `SIPHASH24` | `nacl.bindings.crypto_generichash_*`、`crypto_shorthash_siphash24` | 全形态可用；不要依赖 `siphashx24` |
| 标准互操作（可选） | `AES-256-GCM`（12B nonce） | `bindings.crypto_aead_aes256gcm_*` | **必须** `is_available()==1` 且双方协商承诺；用于对接要求 AES-GCM 的外部栈 |
| 新算法评估（可选） | `AEGIS-256` / `AEGIS-128L` | `bindings.crypto_aead_aegis*_*` | 需 pynacl/libssodium ≥1.6.0/1.0.19 的绑定面与双方能力确认；标签与 nonce/key 长度不同 |
| 旧格式只读兼容 | 见 §6.4 兼容表 | 对应精确原语 | 仅用于读取历史密文/旧数据；不用于新发送 |
| 不建议作为跨部署依赖 | scrypt、`crypto_core_ed25519` 代数、`siphashx24` | 对应门控 API | minimal 构建中直接 `UnavailableError`；如必须支持旧 scrypt 哈希，走兼容读取通道 |

安全策略还应明确：允许列表（allow-list）而非黑名单；最小套件集合；协商过程本身在已认证通道内或带签名保护，防止降级攻击；版本与标签不可被中间方篡改（标签纳入 AAD 或握手转录）。

### 6.3 能力注册表与异常归一化参考骨架

```python
# comms/capabilities.py —— 证据采集（全部基于本报告核实的真实入口）
from dataclasses import dataclass
import nacl.bindings as b
from nacl._sodium import lib
import nacl.exceptions as ne

@dataclass(frozen=True)
class CapabilityReport:
    minimal_families: dict[str, bool]   # True = 该裁剪族可用
    aes256gcm_hw: bool                   # 运行期硬件探针
    selftest: dict[str, bool]            # 每个候选套件往返自检

    @classmethod
    def collect(cls) -> "CapabilityReport":
        minimal_families = {
            "crypto_core_ed25519": b.has_crypto_core_ed25519,
            "scryptsalsa208sha256": b.has_crypto_pwhash_scryptsalsa208sha256,
            "scalarmult_ed25519": b.has_crypto_scalarmult_ed25519,
            "siphashx24": b.has_crypto_shorthash_siphashx24,
        }
        aes_hw = lib.crypto_aead_aes256gcm_is_available() == 1
        selftest = _run_suite_selftests(aes_hw)   # 对每个策略内套件做固定向量/随机往返
        return cls(minimal_families, aes_hw, selftest)

    def executable(self, tag: str) -> bool:
        # 注册表中每个 tag 的谓词必须同时满足：导出存在 + 构建标志 + 硬件 + 自检
        return SUITE_REGISTRY[tag].is_executable(self)
```

```python
# comms/errors.py —— 双轨语义，严禁合并为一个“解密失败”
class CommsCryptoError(Exception): ...
class LocalCryptoUnavailable(CommsCryptoError):
    """本机后端/构建/硬件无法执行对端已承诺或信封声明的套件。
    事实主体在本地；不得据此判定消息认证失败，也不得擅自换算法。"""
    def __init__(self, tag: str, reason: str): ...
class MessageAuthenticationFailed(CommsCryptoError):
    """收到的消息未通过认证/验签/口令校验：篡改、损坏、错钥、AAD 或算法语境不符。"""
class ProtocolFrameError(CommsCryptoError): ...
class CredentialMismatch(CommsCryptoError): ...

def normalize_verify_error(exc: BaseException, tag: str) -> CommsCryptoError:
    # 顺序至关重要：UnavailableError 也是 CryptoError/RuntimeError 子类
    if isinstance(exc, ne.UnavailableError):
        return LocalCryptoUnavailable(tag, f"backend unavailable: {exc}")
    if isinstance(exc, ne.BadSignatureError):
        return MessageAuthenticationFailed(f"signature invalid ({tag})")
    if isinstance(exc, ne.InvalidkeyError):
        return CredentialMismatch(f"credential verify failed ({tag})")
    if isinstance(exc, (ne.TypeError, ne.ValueError)):
        return ProtocolFrameError(f"malformed frame/params ({tag}): {exc}")
    if isinstance(exc, ne.CryptoError):
        # 覆盖 secretbox/box/aead 的认证失败，以及 secretstream 的
        # nacl.exceptions.RuntimeError("Unexpected failure")。
        # 注意：secretstream 适配器应在调用点把 pull 失败显式转成认证语义，
        # 这里的兜底仅用于未特化路径。
        return MessageAuthenticationFailed(f"authenticator check failed ({tag}): {exc}")
    if isinstance(exc, TypeError):   # 例如 SealedBox 公钥误用的内置 TypeError
        return ProtocolFrameError(f"usage/frame error ({tag}): {exc}")
    raise exc
```

收包分派的推荐结构（伪代码）：

```python
def receive(envelope: Envelope, keys: KeyRing, caps: CapabilityReport) -> bytes:
    tag = envelope.alg_tag                 # 来自受保护信封/握手承诺，不是猜测
    profile = SUITE_REGISTRY.get(tag)
    if profile is None:
        raise ProtocolFrameError(f"unknown algorithm tag {tag!r}")

    if not profile.is_executable(caps):   # 预检：证据不足直接走能力域
        raise LocalCryptoUnavailable(tag, "local capability evidence missing")

    try:
        plaintext = profile.open(envelope, keys)   # 内部调用对应 nacl 原语
    except BaseException as e:
        raise normalize_verify_error(e, tag) from e
    # 成功后再做协议层校验：序号/重放窗口/会话 epoch/AAD 绑定等
    return plaintext
```

会话协商状态机要点：

```text
发起方 Offer{版本, 支持标签列表(按策略优先级排序, 仅列 caps.executable 的)}
  → 响应方在自己的 caps ∩ policy 中选择第一个双方共有标签
  → Answer{选中 tag, 会话参数(非ce策略/AAD规则/密钥派生)}
  → 双方在认证通道内确认（或对 Offer/Answer 签名/纳入 AAD）
  → CommittedSession(tag=选中值, epoch=...)：此后所有报文/密钥派生绑定该 tag
  → 重协商必须开启新 epoch，旧 epoch 密文仍按旧 tag 走只读分派
```

**兼容性红线**：

- 协商结果只约束**协商之后**的新数据；历史密文按其自带/归档上下文的标签读取。
- 当 `receive` 归一化出 `LocalCryptoUnavailable` 时，传输层应向调用方/运维暴露“**某已承诺套件在本机不可执行**”（可带 `tag` 与原因 `minimal_build|no_hardware|missing_symbol`），处置选项只能是：① 在具备能力的节点/容器中运行该读取组件；② 部署全量官方 wheel 或完整 libsodium 后端；③ 对离线归档使用带相同算法的专用迁移读取器；④ 若协议允许，为**新会话**重新协商。**不得**在同一接收路径里捕获该错误后改调另一个算法尝试解同一报文。
- 当归一化出 `MessageAuthenticationFailed` 时，按协议安全策略处理（丢弃、限流、告警；连续失败可触发会话终止/重协商），但**算法标签保持不变**——降级协商只能由显式的新握手发起，不能由认证失败隐式触发。

### 6.4 既有密文可读性：旧格式分派表

PyNaCl 高层类不把算法 ID 写入密文，算法由“使用的类/通道约定”隐含。接入既有系统时，应在归档/信封层补齐标签（或为每条旧通道配置固定 profile），按下表精确选择原语；非ce 与开销常量均以代码/lib 实测为准：

| 历史数据形态 | 隐含算法 | 关键参数（实测/代码） | 读取入口 | 本地能力缺失时 |
|---|---|---|---|---|
| `nacl.secret.SecretBox` 密文（常见 `nonce(24)‖ciphertext`，编码器可再 base64/hex） | XSalsa20-Poly1305 | key 32B，nonce 24B，MAC 16B | `SecretBox(key).decrypt(ct, nonce=None)` 自动切前 24B；或 `crypto_secretbox_open_easy` | 全构建形态均可用；几乎不会缺失 |
| `nacl.secret.Aead` 密文 | XChaCha20-Poly1305-IETF | key 32B，nonce 24B，tag 16B，支持 AAD | `Aead(key).decrypt(ct, aad, nonce=None)` | 全形态可用 |
| `nacl.public.Box` 密文 | X25519 + XSalsa20-Poly1305 | nonce 24B，MAC 16B | `Box(sk, pk).decrypt(...)` / `crypto_box_open_easy_afternm` | 全形态可用 |
| `nacl.public.SealedBox` 密文 | 临时 X25519 公钥(32B) + Box | 固定开销 48B（32 临时 pk + 16 MAC） | `SealedBox(PrivateKey).decrypt` | 全形态可用；注意必须持私钥且不能用公钥对象解密（否则内置 `TypeError`） |
| `nacl.signing` 签名报文 | Ed25519 | 签名 64B，`SignedMessage = sig‖msg` | `VerifyKey(pk).verify(smessage)` 或 `verify(msg, signature=...)` | 全形态可用；失败为 `BadSignatureError` |
| 低层 AEAD（legacy） | ChaCha20-Poly1305 draft | nonce **8B**，tag 16B | `crypto_aead_chacha20poly1305_decrypt` | 全形态可用 |
| 低层 AEAD（IETF） | ChaCha20-Poly1305 RFC8439 | nonce **12B** | `crypto_aead_chacha20poly1305_ietf_decrypt` | 全形态可用 |
| 低层 AEAD（XCha） | XChaCha20-Poly1305-IETF | nonce **24B** | `crypto_aead_xchacha20poly1305_ietf_decrypt` | 全形态可用 |
| 低层 AEAD（AES-GCM） | AES-256-GCM | key 32B，nonce 12B，tag 16B | `crypto_aead_aes256gcm_decrypt` | **需硬件探针=1**，否则 `UnavailableError`；兼容通道/换硬件节点 |
| 低层 AEAD（AEGIS） | AEGIS-128L / AEGIS-256 | 128L：key/nonce 16B、tag 32B；256：key/nonce 32B、tag 32B | `crypto_aead_aegis128l_decrypt` / `crypto_aead_aegis256_decrypt` | 需 pynacl≥1.6.0 绑定面与 libsodium≥1.0.19；版本不符是构建期问题 |
| `crypto_secretstream` 流 | XChaCha20-Poly1305 流式 | header 24B，逐段 tag（MESSAGE/PUSH/REKEY/FINAL），有状态 | `init_pull` + 循环 `pull` | 全形态可用；pull 失败按认证失败归一化（§4.4 瑕疵 B） |
| Argon2 口令哈希串 | Argon2i13/Argon2id13（`$argon2i$`/`$argon2id$`） | 自描述 | `crypto_pwhash_str_verify` / `pwhash.argon2*` | minimal 仍可用（实测 Argon2id OK） |
| 旧 scrypt 口令哈希串 | scryptsalsa208sha256（`$7$` 前缀，STRBYTES=102/串长 101） | 含 n/r/p/salt | `crypto_pwhash_scryptsalsa208sha256_str_verify` / `pwhash.scrypt.verify` | **minimal 下 `UnavailableError`**；需完整后端、系统 libsodium 全量构建或独立 scrypt 校验器按原参数验证；**不得**用 Argon2 校验 scrypt 串 |

对于**完全没有标签的历史归档**（例如早期直接落盘的裸 `SecretBox` 记录），建议：① 优先用归档元数据/目录约定固定 profile；② 仅在离线迁移工具中允许按“key 长度 + nonce 长度 + 密文最小长度”做结构性筛选后有序尝试，每次失败按认证失败记录日志，且尝试成功的结果只用于数据迁移、不反向改写在线协议的协商策略；③ 在线接收路径不做无序多算法试探。

### 6.5 运维与验证建议

- 生产优先使用**官方 wheel**（全量静态 libsodium、版本与安全补丁随发布；本机 wheel 即 1.6.2）。若因合规/体积必须源码裁剪，固化构建环境并把 `SODIUM_INSTALL_MINIMAL=1`、`LIBSODIUM_MAKE_ARGS`、Python/编译器版本写入构建记录；部署后运行能力探针（可把 `.analysis/probe_capabilities.py` / `probe_minimal.py` 改造成 `comms.capcheck` 启动命令），断言策略基线套件自检全绿。
- 使用 `SODIUM_INSTALL=system` 时，在启动日志记录 libsodium 版本（可在应用内用 ctypes 调 `sodium_version_string`，或在构建期记录 `pkg-config --modversion libsodium`；pynacl 未重导出该函数）与 `sodium_library_minimal()` 语义。
- 监控指标分两类计数：`local_crypto_unavailable{tag,reason}` 与 `message_auth_failed{tag,stage}`；前者上涨是部署/后端问题，后者上涨是攻击/损坏/密钥错配信号。
- 密钥与 nonce 纪律沿用 PyNaCl 文档：对称 key 32B 高熵；`SecretBox`/`Box` 的 24B nonce 必须每密钥唯一（随机 24B 可接受，或收发双方奇偶计数器）；`Aead` 的 24B 随机 nonce 风险可忽略但仍建议持久化计数备份；不要跨密钥复用 nonce。
- 测试矩阵至少覆盖：全量 wheel、minimal 扩展（本报告已提供构建方法）、AES-GCM 探针为假的环境（可用无 AES 主机/QEMU 模拟，或在应用层用 monkeypatch 验证归一化分支）、各原语篡改/错 AAD/错钥、`UnavailableError` 与认证异常的分流单测。

---

## 7. 事实边界：代码事实 / 部署前提 / 尚待实现

### 7.1 本仓库代码已经成立的事实（可直接复核）

1. 绑定导出面由 `src/bindings/*.h` 的 CFFI `cdef` 与 `src/nacl/bindings/__init__.py` 显式重导出共同决定；导入 `nacl.bindings` 末尾执行 `sodium_init()`（`build.py:40-65`；`bindings/__init__.py:523`；`sodium_core.py:20-33`）。
2. 存在两套可用性机制：编译期四族 `PYNACL_HAS_*` 标志 + minimal NULL shim（`setup.py:139-140`；`src/bindings/minimal/*.h`；四个 `has_crypto_*` 定义点），以及 AES-GCM 运行期 `crypto_aead_aes256gcm_is_available()` 门控（`crypto_aead.py:862-866,941-945`）。
3. 能力不足统一抛 `nacl.exceptions.UnavailableError`（`exceptions.py:61-66`），它是 `nacl.RuntimeError`/内置 `RuntimeError`/`CryptoError` 的子类，与 `BadSignatureError` 无继承关系。
4. 认证失败的异常映射因原语而异：签名→`BadSignatureError`；secretbox/box/aead→基类 `CryptoError`（消息文案不同）；secretstream→`nacl.exceptions.RuntimeError("Unexpected failure")`；口令校验→`InvalidkeyError`；高层 API 基本透传不翻译。
5. minimal 构建下四族被裁且门控生效，其余通信主力算法保留（本报告 §3.1.3 已用自构扩展实测）。
6. 官方 CI 同时测试默认全量、`SODIUM_INSTALL_MINIMAL=1` 与 `SODIUM_INSTALL=system` 路径（`ci.yml:35-96`）；测试以 skipif 方式分别覆盖全量向量与 minimal 的 `UnavailableError`。
7. 导出清单存在 `crypto_core_ed25519_UNIFORMBYTES` 虚报，星号导入会失败（`bindings/__init__.py:356`；本机实测）。

### 7.2 部署前提（代码不保证，需在接入方案中核实）

1. 安装形态：官方 wheel（全量静态）/ 源码默认（全量捆绑）/ minimal 源码构建 / 系统 libsodium——决定四个 `has_*` 与链接行为。
2. 目标机 CPU 特性决定 AES-256-GCM 是否可执行；本机证据（AES-NI 可用）不可外推。
3. 系统 libsodium 的版本（AEGIS 需 ≥1.0.19；1.6.2 捆绑 1.0.20 含 CVE-2025-69277 修复）与裁剪配置。
4. 对端实现的算法集合、版本与协商合规性；历史密文的格式/编码/nonce 拼接约定与密钥可用性。
5. 运行环境的随机源（`randombytes`/`nacl.utils.random` 依赖 libsodium 系统随机）、时钟/重放状态持久化、内存与口令哈希资源限额（Argon2/scrypt 的 memlimit/opslimit）。
6. 本报告所有运行实证来自单一 x86_64 主机与 1.6.2 代码线；跨架构（尤其 ARM 无 Crypto Extensions）与其他 libsodium 版本需按 §6.5 复测。

### 7.3 尚待实现的协议行为（PyNaCl 不提供，属通信组件工作）

1. **算法标签与信封格式**：标签枚举、版本字段、nonce 布局、AAD 覆盖范围、编码（raw/hex/base64）与防重放/序号。
2. **能力清单服务**：启动采集 `has_*` + `is_available()` + 套件自检，输出可协商集合（§6.3）。
3. **协商状态机**：Offer/Answer、策略 allow-list、双方能力交集、防降级（协商消息认证/签名或纳入 AAD）、会话 epoch 与重协商。
4. **承诺与分派**：会话绑定 `committed_tag`；收包按标签查注册表精确调用；标签与密钥/nonce 长度的强校验。
5. **异常归一化与双轨错误域**：`LocalCryptoUnavailable` vs `MessageAuthenticationFailed` 等（§6.3），并在 secretstream 适配器中补齐认证失败语义。
6. **旧密文兼容层**：历史格式 profile 注册表、scrypt `$7$` 等被裁算法的兼容读取通道（完整后端/旁路读取器/独立校验器）、离线迁移工具的有序尝试策略。
7. **可观测与测试**：两类错误指标、能力探针命令、跨构建/跨硬件 CI 矩阵与故障注入测试。
8. **可选的上游改进（可向 PyNaCl 反馈）**：① 补定义/导出 `crypto_core_ed25519_UNIFORMBYTES` 或从 `__all__` 移除，修复星号导入；② 在 `nacl.bindings` 重导出 `crypto_aead_aes256gcm_is_available`（或提供统一 `is_available(tag)`）；③ 让 secretstream `pull` 认证失败抛 `BadSignatureError`（或专用 `CryptoError` 子类），与其它 AEAD 语义对齐；④ 为 `SealedBox` 公钥解密误用使用 `nacl.exceptions.TypeError` 而非内置 `TypeError`。

---

## 8. 验证记录与复现实验

| 实验 | 命令/产物 | 关键结果 |
|---|---|---|
| 全量 wheel 能力与异常探针 | `python3 .analysis/probe_capabilities.py` | 229 个 `__all__`（93 callable/136 常量），1 个缺失名；四标志 True；AES-GCM 探针 1；各篡改路径异常类型如 §4.3 |
| 异常层级分类 | `python3 .analysis/probe_exc_taxonomy.py`（并以 `PYTHONPATH=src` 对 minimal 扩展复跑） | secretstream 篡改→`nacl.RuntimeError`；`UnavailableError` 捕获关系如 §4.1；SealedBox 公钥误用→内置 `TypeError` |
| 最小裁剪构建 | `SODIUM_INSTALL_MINIMAL=1 LIBSODIUM_MAKE_ARGS="-j12" python3 setup.py build_clib && SODIUM_INSTALL_MINIMAL=1 python3 setup.py build_ext --inplace`，日志 `.analysis/minimal-build2.log` | `BUILD_EXIT=0`；生成 `src/nacl/_sodium.abi3.so`（静态 minimal libsodium） |
| minimal 运行矩阵 | `python3 .analysis/probe_minimal.py`（脚本内 `sys.path.insert(0,".../src")`） | 四标志 False、六类门控调用抛 `UnavailableError`；§3.1.3 表中主力套件全部成功；高层 `AVAILABLE` 属性 False |
| 代码静态复核 | 本报告所有 `file:line` 引用均来自工作区源码直接阅读/grep | 机制链与实证一致 |

实验产生的 `build/`（154M 中间文件）、`src/nacl/_sodium.abi3.so`、`src/libsodium` 下的 configure 生成文件均被 `.gitignore` 覆盖（`build`、`*.so`、`src/libsodium/**/Makefile` 等），未改动任何受跟踪文件；`.analysis/` 保留探针脚本与日志作为证据。若需恢复“仅使用已安装 wheel”的环境，删除 `src/nacl/_sodium.abi3.so` 与 `build/` 即可（不影响站点包中的 1.6.2 wheel）。

---

## 9. 关键代码索引

| 主题 | 位置 |
|---|---|
| CFFI 导出构建（cdef/minimal 源/链接） | `src/bindings/build.py:24-65` |
| 绑定公共导出与初始化调用 | `src/nacl/bindings/__init__.py:16-287,289-519,523` |
| 异常体系与 `ensure` | `src/nacl/exceptions.py:25-87` |
| `sodium_init` 一次性初始化 | `src/nacl/bindings/sodium_core.py:20-33` |
| minimal shim（四族 NULL 指针 + 标志） | `src/bindings/minimal/crypto_core.h:16-40`、`crypto_pwhash.h:16-55`、`crypto_scalarmult.h:16-29`、`crypto_shorthash.h:16-27` |
| 裁剪构建开关 | `setup.py:89-146`（`use_system` `:33-35`；minimal `:139-140`） |
| minimal 宏传播 | `src/libsodium/configure.ac:131`、`src/libsodium/src/libsodium/include/sodium/version.h.in:11`、`.../include/sodium.h:62-72` |
| AES-GCM 硬件门控 | `src/nacl/bindings/crypto_aead.py:843-997`（门 `:862-866,:941-945`；认证失败 `:918,:995`） |
| 能力标志与门控范式 | `crypto_core.py:20-51`、`crypto_pwhash.py:23-88,293-397`、`crypto_scalarmult.py:20-85`、`crypto_shorthash.py:20-76` |
| 签名认证失败翻译 | `src/nacl/bindings/crypto_sign.py:89-107,308-320` |
| 对称/公钥解密返回码映射 | `crypto_secretbox.py:116-156`、`crypto_box.py:263-304,414-463`、`crypto_secretstream.py:251-336` |
| 口令哈希校验语义 | `crypto_pwhash.py:367-397,548-575`；`src/nacl/pwhash/scrypt.py:23-205`、`src/nacl/hashlib.py:31,121-141`、`src/nacl/hash.py:47-53` |
| 高层 API 透传 | `src/nacl/secret.py:121-155,272-307`、`src/nacl/public.py:263-299,387-417`、`src/nacl/signing.py:99-138` |
| 可用性测试与 CI 矩阵 | `tests/test_aead.py:100-105`、`tests/test_bindings.py:981-1023`、`tests/test_shorthash.py:236`、`tests/test_pwhash.py:659-663`；`.github/workflows/ci.yml:35-96`、`.github/workflows/wheel-builder.yml:228-240` |
| 异常文档 | `docs/exceptions.rst:27-50` |

---

*本报告基于工作区代码与本机可复现实验写成；凡涉及通信组件协议设计的内容均标注为【待实现】，不代表 PyNaCl 已提供相应协商或策略行为。*
