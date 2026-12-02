# 密钥用途与身份可追溯性诊断报告：裸字节存储下的签名密钥与密钥协商材料恢复

## 1. 问题背景

通信服务把两类不同用途的私钥材料以**同样长度（32 字节）的裸字节**形式保存：

- **签名密钥**：Ed25519 `SigningKey`，其序列化内容是 32 字节 **seed（种子）**；
- **密钥协商材料**：X25519（Curve25519）`PrivateKey`，其序列化内容是 32 字节 **标量（scalar）**。

恢复时仅依据长度无法区分二者，服务再用对象相等关系（`==`、哈希、字典键）关联对端身份。本报告基于仓库中实际的密钥构造、序列化与用途转换代码，配合可复现的密码运算实验，诊断：

1. “导入成功”与“对象相等”各自能证明什么、不能证明什么；
2. 恢复路径改变后，原有的密码身份是否仍然成立；
3. 在保留既有合法密钥资料的前提下，如何让材料用途与身份解释具备可追溯依据；
4. 严格区分三类结论：**原始字节相同**、**派生公钥相同**、**具备相应用途（能力）**。

分析对象为仓库 `src/nacl/` 下的 `signing.py`、`public.py`、`encoding.py`、`bindings/crypto_sign.py`、`bindings/crypto_box.py`、`bindings/crypto_scalarmult.py`，并以 `tests/test_public.py`、`tests/test_signing.py`、`tests/test_bindings.py` 中的官方测试向量作为交叉验证。运行环境 PyNaCl 1.6.2（libsodium 绑定），关键常量实测为：

| 常量 | 值 | 含义 |
|---|---|---|
| `crypto_sign_SEEDBYTES` | 32 | Ed25519 seed 长度 |
| `crypto_sign_PUBLICKEYBYTES` | 32 | Ed25519 公钥长度 |
| `crypto_sign_SECRETKEYBYTES` | 64 | Ed25519 扩展私钥长度（seed‖公钥） |
| `crypto_box_SECRETKEYBYTES` | 32 | X25519 私钥标量长度 |
| `crypto_box_PUBLICKEYBYTES` | 32 | X25519 公钥长度 |
| `crypto_box_SEEDBYTES` | 32 | X25519 确定性派生 seed 长度 |

**四类可被 32 字节构造的对象（`SigningKey`、`VerifyKey`、`PrivateKey`、`PublicKey`）在裸字节层面长度完全相同，字节本身不含任何用途标记。**

---

## 2. 实际密钥构造与序列化代码追踪

### 2.1 Ed25519 签名密钥：序列化的是 seed，不是可直接运算的私钥标量

`SigningKey.__init__`（`src/nacl/signing.py:170-193`）：

```python
seed = encoder.decode(seed)                       # 仅解码，不做密码变换
if len(seed) != nacl.bindings.crypto_sign_SEEDBYTES:   # 只校验长度 == 32
    raise exc.ValueError(...)
public_key, secret_key = nacl.bindings.crypto_sign_seed_keypair(seed)
self._seed = seed                                  # 保存原始 32 字节 seed
self._signing_key = secret_key                     # 64 字节扩展私钥（seed‖公钥）
self.verify_key = VerifyKey(public_key)            # 32 字节 Ed25519 公钥
```

而序列化（`src/nacl/signing.py:195-196`）只回吐 seed：

```python
def __bytes__(self) -> bytes:
    return self._seed
```

绑定层 `crypto_sign_seed_keypair`（`src/nacl/bindings/crypto_sign.py:49-68`）直接调用 libsodium `crypto_sign_seed_keypair`。因此：

- `bytes(SigningKey(seed)) == seed` **恒成立**（实测确认）；
- 真正参与签名的 `self._signing_key` 是 **64 字节**，由 libsodium 内部以 `SHA-512(seed)` 展开得到，**从不被序列化**；
- 构造函数的全部校验只有“是 `bytes` 且长度为 32”，**不验证该 seed 原本是不是签名用途**。

`VerifyKey.__init__`（`src/nacl/signing.py:70-83`）同样只做长度 32 校验。

### 2.2 X25519 密钥协商私钥：序列化的是原始标量，公钥在构造时即时重算

`PrivateKey.__init__`（`src/nacl/public.py:90-108`）：

```python
private_key = encoder.decode(private_key)
if not (isinstance(private_key, bytes) and len(private_key) == self.SIZE):
    raise exc.TypeError(...)                       # 同样只校验长度 == 32
raw_public_key = nacl.bindings.crypto_scalarmult_base(private_key)  # 即时重算公钥
self._private_key = private_key
self.public_key = PublicKey(raw_public_key)
```

`__bytes__`（`src/nacl/public.py:143-144`）回吐的是**未经 clamp 的原始 32 字节标量**。注意构造时的 `crypto_scalarmult_base`（`src/nacl/bindings/crypto_scalarmult.py:35-48`，对应 libsodium X25519 基点标量乘）在运算内部施加 clamp；存储的标量本身不被修改。

`PrivateKey.from_seed`（`src/nacl/public.py:110-141`）走的是另一条构造路径：`crypto_box_seed_keypair(seed)`（`src/nacl/bindings/crypto_box.py:52-83`）→ libsodium 内部 `SHA-512(seed)` 取前 32 字节作为标量。**即“seed → 标量”的哈希发生在 libsodium 内部，Python 层看到的入参仍只是 32 字节。**

### 2.3 序列化编码与裸字节无自描述能力

`encoding.py` 中 `RawEncoder` 是恒等变换（`src/nacl/encoding.py:43-50`），`HexEncoder`/`Base64Encoder` 等只是字符封装（`src/nacl/encoding.py:53-100`），均**不携带算法或用途标识**。`Encodable.encode`（`src/nacl/encoding.py:103-105`）只是对 `bytes(self)` 再编码。因此无论用哪种编码器落盘，恢复出的二进制材料都无法自证其用途。

### 2.4 对象相等关系的实际语义（关键）

四个类的 `__eq__` 都先做**同类型门槛检查**，再做常时比较（`sodium_memcmp`），跨类型一律不相等：

| 类 | 相等比较的内容 | 代码位置 |
|---|---|---|
| `VerifyKey` | 两个 Ed25519 公钥点字节 | `signing.py:91-94` |
| `SigningKey` | 两个 **seed**（即 `bytes(self)`） | `signing.py:201-204` |
| `PublicKey` | 两个 X25519 公钥点字节 | `public.py:61-64` |
| `PrivateKey` | **两个派生公钥** `self.public_key == other.public_key` | `public.py:149-152` |

要点：

1. **跨类型永远不相等**：`SigningKey == PrivateKey` 与 `VerifyKey == PublicKey` 恒为 `False`，即使二者底层 32 字节逐字节相同（实测 `bytes(sk) == bytes(x_priv_raw)` 为 `True` 而 `sk == x_priv_raw` 为 `False`）。类型身份由 Python 类承载，而类信息在裸字节落盘时已丢失。
2. **`PrivateKey` 比较的是派生公钥而非原始标量**（`public.py:149-152`），其 `__hash__` 也基于 `(type, public_key)`（`public.py:146-147`）。仓库自身的测试 `test_equivalent_keys_compare_as_equal`（`tests/test_public.py:66-89`）证明：两个仅在 X25519 clamp 位上不同的原始标量，`bytes(k1) != bytes(k2)` 但 `k1 == k2` 且哈希相同。本报告独立复现了该现象（见 4.2）。
3. `SigningKey`/`VerifyKey`/`PublicKey` 的哈希基于自身字节（`signing.py:198-199,88-89`；`public.py:58-59`）。

---

## 3. 用途转换过程追踪：Ed25519 → X25519 的密码学含义

### 3.1 唯一规范的转换入口

`SigningKey.to_curve25519_private_key`（`src/nacl/signing.py:242-251`）：

```python
sk = self._signing_key                       # 64 字节扩展私钥
raw_private = nacl.bindings.crypto_sign_ed25519_sk_to_curve25519(sk)
return _Curve25519_PrivateKey(raw_private)
```

`VerifyKey.to_curve25519_public_key`（`src/nacl/signing.py:140-148`）调用 `crypto_sign_ed25519_pk_to_curve25519`。绑定层（`src/nacl/bindings/crypto_sign.py:110-157`）分别封装 libsodium 的两个标准转换函数，且严格校验输入长度（私钥侧要求 **64 字节**扩展私钥，而非 32 字节 seed）。

这两个函数是 libsodium 规定的、有数学定义的身份桥接：

- 私钥侧：对扩展私钥中的哈希前缀 `SHA-512(seed)[0:32]` 做 X25519 clamp（清最低 3 位、清 bit255、置 bit254）得到 X25519 标量；
- 公钥侧：把 Edwards 曲线上的公钥点双射到 Montgomery（Curve25519）点。

### 3.2 三条恢复路径对同一 32 字节的不同解释（实测）

以官方测试 seed `421151a4…edee`（同 `tests/test_signing.py:256-272`、`tests/test_bindings.py:320-345`）为输入：

| 路径 | 代码入口 | 得到的 X25519 私钥标量（hex） | 得到的 X25519 公钥（hex） |
|---|---|---|---|
| 规范转换 | `SigningKey(seed).to_curve25519_private_key()` | `80520303…e166`（已 clamp） | `f1814f0e…ae50` |
| 公钥转换 | `verify_key.to_curve25519_public_key()` | — | `f1814f0e…ae50` |
| 误作标量直接构造 | `PrivateKey(seed)` | `421151a4…edee`（= 原 seed，未变换） | `1fd6cc21…8a12` |
| 误作 box seed | `PrivateKey.from_seed(seed)` | `82520303…e1e6`（哈希未 clamp 形式） | `f1814f0e…ae50` |

密码学推导（用 `hashlib` 与绑定函数独立验证）：

```
SHA512(seed)[0:32]               = 82520303…e1e6
clamp(SHA512(seed)[0:32])        = 80520303…e166   # == 规范转换输出
crypto_box_seed_keypair(seed) sk = 82520303…e1e6   # 存储未 clamp 标量，运算时 clamp
scalarmult_base(上述三者)         = f1814f0e…ae50   # 三条有效路径公钥一致
scalarmult_base(seed)            = 1fd6cc21…8a12   # 直接 PrivateKey(seed) 的错误公钥
```

结论：

- **`PrivateKey(seed)` 把 Ed25519 seed 当成 X25519 标量直接做基点乘，跳过了 `SHA-512` 与标准转换，得到一个完全不同的 X25519 身份**（`f181…` ≠ `1fd6…`）。这是恢复路径改变导致身份漂移的核心故障点。
- 规范转换输出（clamp 后标量）与 `from_seed` 输出（未 clamp 标量）虽然字节不同，但 X25519 在 `scalarmult` 内部统一 clamp，二者 `scalarmult_base` 公钥相同——**这正说明“原始字节相同”与“派生公钥相同”是两个独立的判断层级**。
- 实测 `PrivateKey(seed) == SigningKey(seed).to_curve25519_private_key()` 为 `False`，公钥比较也为 `False`。

### 3.3 反向误恢复：X25519 标量被当作 Ed25519 seed

用独立生成的 X25519 私钥（标量 `edcded4a…d43b`，公钥 `fb593784…3a00`）执行 `SigningKey(x_scalar)`：

- 得到的 Ed25519 `VerifyKey` 是 `54b3c6ba…6099`——一个**全新的、与原 X25519 身份无关联的 Ed25519 身份**；
- 再把这个新 Ed25519 身份转回 X25519，公钥为 `40e6479a…9e6a`，**不等于**原 X25519 公钥 `fb593784…`；
- 用它派生的私钥参与 ECDH，所得共享密钥与原会话**不一致**，即原密钥协商能力无法恢复；
- 但它对任意挑战消息的 Ed25519 签名可以被自己的 `VerifyKey` 验证通过——**“能签名、能验证”只证明它是一个自洽的 Ed25519 密钥，不证明它是原来那一个**。

---

## 4. 诊断：两类判断分别能说明什么

### 4.1 “导入成功”能说明什么

四个构造函数（`signing.py:170-193,70-83`；`public.py:90-103,41-53`）的成功条件只有：

1. 输入（经可选编码器解码后）是 `bytes`；
2. 长度恰为 32（`SigningKey`/`VerifyKey`/`PrivateKey`/`PublicKey` 的门槛长度相同）。

实测对 `os.urandom(32)` 任意随机字节，四个构造函数全部成功。因此：

> **导入成功仅证明“这是一段 32 字节、可被该类接受的输入”，既不证明材料的原始用途，也不证明恢复出的身份与历史身份一致。** 它是长度/类型格式校验，不是密码学归属校验。任何 32 字节都能同时被四类对象接受，裸字节里没有任何信息可用于反驳错误的用途指派。

### 4.2 “对象相等”能说明什么

按 2.4 的代码语义分层：

- **同类型 + `==` 为真**：
  - `SigningKey` 相等 ⇒ seed 逐字节相同（`sodium_memcmp`，`signing.py:201-204`）⇒ 在 Ed25519 算法下确定性派生出同一个 VerifyKey，**签名身份相同**；
  - `VerifyKey`/`PublicKey` 相等 ⇒ 对应算法下的公钥点字节相同 ⇒ **该算法域内的公开身份相同**；
  - `PrivateKey` 相等 ⇒ **派生 X25519 公钥相同**（`public.py:149-152`），但不要求原始标量相同。实测复现 clamp 等价：两个仅差 clamp 位的标量，`bytes()` 不同却 `==` 为真、哈希相同（与 `tests/test_public.py:66-89` 一致）。
- **跨类型 `==` 恒为 `False`**：相等关系无法跨越 Ed25519 与 X25519 两个算法域。即便裸字节完全相同，`SigningKey` 与 `PrivateKey` 也互不相等——对象的“类型标签”只存在于运行时，落盘即消失。
- **相等不等于能力证明**：`==` 是静态字节/派生值比较，不执行任何签名、验签或 ECDH 运算，无法证明持有者确实掌握对应私钥或能完成对应协议。

### 4.3 恢复路径改变后，原有密码身份是否仍成立

分场景结论（均有代码与运算依据）：

| 恢复场景 | 原始字节 | 同算法公钥身份 | 原用途能力 | 身份是否成立 |
|---|---|---|---|---|
| Ed25519 seed → `SigningKey(seed)` | 相同 | 相同（确定性 `crypto_sign_seed_keypair`） | 签名/验签保持，旧签名仍可验，重签签名一致（Ed25519 确定性，实测） | **成立** |
| Ed25519 seed → 规范 `to_curve25519_*` | 标量经哈希+clamp，不必相同 | X25519 公钥为标准映射值 | ECDH 可复现（实测共享密钥一致） | **成立**（桥接身份，有标准依据） |
| Ed25519 seed → 误 `PrivateKey(seed)` | 相同 | **不同**（跳过哈希，公钥 `1fd6…`≠`f181…`） | 无法解密发往原 X25519 公钥的密文（实测 `SealedBox.decrypt` 抛 `CryptoError`），ECDH 不一致 | **不成立** |
| X25519 标量 → `PrivateKey(scalar)` | 相同 | 相同（`scalarmult_base` 重算同一公钥） | ECDH 共享密钥可复现（实测一致） | **成立** |
| X25519 标量 → 误 `SigningKey(scalar)` | 相同 | 产生**无关联的新 Ed25519 身份**，转回 X25519 也不等于原公钥 | 原 X25519 会话能力丧失；新身份的自验签成功不构成归属证明 | **原身份不成立** |

核心判断：**密码身份由“算法域 + 派生公钥”共同定义，而不是由 32 字节本身定义。** 同一段裸字节在不同构造路径下被注入不同的密码函数（Ed25519 的 `SHA-512` 展开 vs X25519 的 clamp+基点乘），派生出不同的公钥点，即成为不同身份。恢复路径一旦改变，即便原始字节逐字节保留，原有身份也可能失效；而即便原始字节不同（clamp 等价标量、规范转换 vs `from_seed`），只要派生公钥相同，同算法身份仍然成立。

---

## 5. 保留既有合法密钥资料的存储与恢复方案

目标：不更换、不重算任何既有密钥材料，仅通过**显式用途标注 + 确定性恢复 + 派生值校验 + 能力证明**，让每一份材料的用途与身份解释都有可追溯依据。

### 5.1 存储：带类型标签的信封，原始字节原样保留

禁止再落“无标签 32 字节”。为每份材料保存一个自描述信封（字段示意，编码可用 JSON/ProtoBuf/列存，密态存储要求对私钥字段加密并由 KMS/信封加密管理）：

```json
{
  "version": 1,
  "role": "ed25519-signing-seed",
  "algorithm": "Ed25519",
  "material_encoding": "base64",
  "material": "<原始 32 字节 seed，逐字节保留，不做任何变换>",
  "derived_public": "<构造时落盘的 Ed25519 VerifyKey 32 字节>",
  "derived_x25519_public": "<可选：to_curve25519_public_key 的结果，固化桥接身份>",
  "kid": "<稳定密钥标识>",
  "fingerprint": "<对 derived_public 的哈希，如 BLAKE2b/SHA-256>",
  "created_at": "...",
  "source": "import|migration|generate"
}
```

`role` 取受控枚举，与类一一对应，使用途可追溯：

| role | 材料含义 | 恢复入口 | 序列化依据 |
|---|---|---|---|
| `ed25519-signing-seed` | Ed25519 seed | `SigningKey(material)` | `signing.py:195-196` 回吐 seed |
| `ed25519-verify-key` | Ed25519 公钥 | `VerifyKey(material)` | `signing.py:85-86` |
| `x25519-private-scalar` | X25519 私钥标量 | `PrivateKey(material)` | `public.py:143-144` 回吐标量 |
| `x25519-public-key` | X25519 公钥 | `PublicKey(material)` | `public.py:55-56` |

要点：

1. **`material` 始终是历史上已在使用的原始字节，原样保存**，既有密钥资料不被替换；标签只补充元数据，不改变材料。
2. 对历史无标签数据做一次性回填迁移：对每条 32 字节，依据**其在原系统中实际参与的协议记录**（签名验签记录 / ECDH 会话/密文）判定 role，而不是靠猜测；无法判定的隔离为 `unknown-32b` 并人工复核，**禁止默认按任一类型恢复**。
3. 同步落盘 `derived_public` 与 `fingerprint`，把“恢复后期望得到的身份”在存储时刻固化，供恢复时核对。
4. 若同一身份需要同时用于签名与密钥协商，存储中以 `kid` 关联两条记录，并固化 `derived_x25519_public`；转换只允许走 `to_curve25519_*` 标准路径（`signing.py:140-148,242-251`），其结果可在恢复时与落盘值比对。

### 5.2 恢复：按标签选择构造器，并做三级校验

```python
def restore(record):
    raw = decode(record["material"], record["material_encoding"])
    if record["role"] == "ed25519-signing-seed":
        key = SigningKey(raw)                                   # 确定性重展
        assert bytes(key) == raw                                # 层级①字节守恒
        assert bytes(key.verify_key) == b64d(record["derived_public"])  # 层级②公钥守恒
    elif record["role"] == "x25519-private-scalar":
        key = PrivateKey(raw)                                   # 内部 scalarmult_base 重算公钥
        assert bytes(key) == raw
        assert bytes(key.public_key) == b64d(record["derived_public"])
    elif record["role"] == "ed25519-verify-key":
        key = VerifyKey(raw)
        assert bytes(key) == raw
    elif record["role"] == "x25519-public-key":
        key = PublicKey(raw)
        assert bytes(key) == raw
    else:
        raise ValueError("unknown role; refuse to guess")
    return key
```

三级校验对应三类结论（详见第 6 节）：

1. **字节守恒**：`bytes(restored) == record.material`，证明恢复没有篡改原始资料；
2. **派生公钥守恒**：恢复对象即时重算的公钥等于落盘 `derived_public`，证明身份在正确算法域内被重建（`PrivateKey` 构造即执行 `crypto_scalarmult_base`，`SigningKey` 构造即执行 `crypto_sign_seed_keypair`，均为确定性运算）；
3. **用途能力校验（按需）**：在关键启用/轮换节点执行一次密码学持有性证明，而不是仅靠 `==`：
   - 签名用途：用恢复的 `SigningKey` 对固定挑战签名，由落盘 `VerifyKey` 验签通过（实测 Ed25519 确定性，重签与历史签名一致）；
   - 密钥协商用途：与一次性临时对等方执行 ECDH（`Box`/`crypto_scalarmult`），双方独立算出同一共享密钥（实测 `scalarmult(scalar, peer_pk) == scalarmult(eph_scalar, stored_pub)`）；
   - 桥接用途：校验 `verify_key.to_curve25519_public_key()` 等于落盘 `derived_x25519_public`，且 `to_curve25519_private_key()` 派生私钥的 `scalarmult_base` 与该公钥一致（实测成立）。

### 5.3 身份关联：基于带域的公钥指纹，而非裸对象相等

- 对端身份索引键使用 `(algorithm, fingerprint(derived_public))` 复合键，而不是 32 字节裸值或无类型对象。`fingerprint` 在存储时计算并落盘，恢复后重算比对。
- 同算法域内可用对象 `==` 做快速判断（其语义已在 2.4 明确：公钥/seed/派生公钥比较），但**跨域关联必须通过显式记录的标准转换关系**（Ed25519 VerifyKey → X25519 PublicKey 的映射值），不得因为“两段 32 字节相同”就认定同一对端。
- 利用 `PrivateKey.__eq__` 基于派生公钥的语义（`public.py:149-152`）时要明确：它认定的是“X25519 公钥身份相同”，对 clamp 等价的不同标量也判等——这在身份层面正确，但在审计原始字节时必须以层级①另行记录，不能把对象相等误读为字节相同。
- 任何校验失败（长度不符、公钥不匹配、能力证明失败、role 未知）都按**失败即关闭**处理：拒绝启用该材料并告警，不回退到“试另一个构造器”的启发式恢复。

### 5.4 对既有资料零破坏的迁移步骤

1. 盘点现有裸字节记录，按协议日志/密文归属判定 role，加写信封（含 `derived_public`、`fingerprint`、`kid`），`material` 原样保留；
2. 在影子环境用 5.2 流程恢复并跑三级校验，产出每条记录的核对报告；
3. 对需要跨域的身份，用标准 `to_curve25519_*` 计算并固化桥接公钥，与历史协商记录中的对端公钥比对确认；
4. 切换读取路径到信封模式；保留原裸字节表只读存档，作为可回溯的最终事实来源；
5. 长期废弃无标签写入入口，新密钥一律 `SigningKey.generate()`/`PrivateKey.generate()` 后立即生成信封落盘。

---

## 6. 三类结论的严格区分

| 结论层级 | 判定方法（代码/运算依据） | 能推出什么 | 不能推出什么 |
|---|---|---|---|
| **① 原始字节相同** | `bytes(a) == bytes(b)`，或 `SigningKey` 的 seed 比较（`signing.py:201-204`）、`sodium_memcmp` | 存储保真、恢复未改料；同构造器下确定性身份可重现 | 不能推出用途正确（任意 32 字节都能被四类构造器接受）；不能推出跨算法身份相同；对 `PrivateKey` 甚至不要求字节相同即可同身份（clamp 等价） |
| **② 派生公钥相同** | `VerifyKey`/`PublicKey` 字节比较（`signing.py:91-94`、`public.py:61-64`）；`PrivateKey.__eq__` 比较派生公钥（`public.py:149-152`）；`crypto_scalarmult_base`（`crypto_scalarmult.py:35-48`）、`crypto_sign_seed_keypair`（`crypto_sign.py:49-68`）重算核对 | **同一算法域内密码身份相同**；clamp 等价标量、规范转换与 `from_seed` 等不同字节路径可归为同一身份 | 不跨算法域（Ed25519 公钥 ≠ X25519 公钥，须经标准映射且单独记录）；不证明持有私钥（公钥是公开信息）；不证明恢复路径选对——误路径也会“成功”派生一个自洽公钥 |
| **③ 具备相应用途（能力）** | 实际密码运算：`SigningKey.sign` + `VerifyKey.verify`（`signing.py:221-240,99-138`）；ECDH `Box`/`crypto_scalarmult`（`public.py:190-200`、`crypto_scalarmult.py:51-65`）；SealedBox 加解密闭环（`public.py:340-417`） | 证明当前持有者掌握该算法域私钥、能履行签名或协商职责；与历史会话/签名闭环可证明身份连续 | 自洽闭环只证明“这是一个可用密钥”，不证明它是历史那一个（误恢复的新 Ed25519 身份也能自验签）；归属必须结合层级②与落盘指纹 |

判定优先级：**用途归属以信封 `role` 为准 → 身份以层级②（带域公钥/指纹）为准 → 资料保真以层级①为准 → 启用前以层级③做持有性确认。** 三者缺一不可互相替代：字节相同而公钥不同 = 身份漂移（4.3 的 `PrivateKey(seed)` 故障）；公钥相同而无能力证明 = 仅知公开身份；能力自洽而公钥对不上历史 = 新身份冒充，必须拒绝关联。

---

## 7. 关键证据索引

**代码事实**

- `src/nacl/signing.py:170-193`：`SigningKey` 仅校验 32 字节长度，经 `crypto_sign_seed_keypair` 展开，保留 `_seed` 与 64 字节 `_signing_key`。
- `src/nacl/signing.py:195-196,85-86`：`SigningKey`/`VerifyKey` 序列化分别回吐 seed/公钥原始字节，无用途标记。
- `src/nacl/public.py:90-108,143-144`：`PrivateKey` 仅校验长度，构造时 `crypto_scalarmult_base` 重算公钥，序列化回吐未 clamp 原始标量。
- `src/nacl/public.py:149-152,146-147`：`PrivateKey` 相等/哈希基于派生公钥，故 clamp 等价标量判等。
- `src/nacl/signing.py:91-94,201-204` 与 `src/nacl/public.py:61-64`：所有 `__eq__` 先做同类型门槛检查，跨类型恒不相等，再以 `sodium_memcmp` 常时比较。
- `src/nacl/signing.py:140-148,242-251` 与 `src/nacl/bindings/crypto_sign.py:110-157`：Ed25519→X25519 的唯一规范转换入口，私钥侧要求 64 字节扩展私钥。
- `src/nacl/bindings/crypto_box.py:52-83`：`from_seed` 经 libsodium `crypto_box_seed_keypair` 做 `SHA-512` 派生，与直接把 seed 当标量是不同函数。
- `src/nacl/encoding.py:43-105`：编码器不携带算法/用途信息，裸字节无自描述能力。

**仓库测试向量（独立复现一致）**

- `tests/test_signing.py:256-272`：seed `421151a4…edee` 规范转换得 X25519 私钥 `80520303…e166`、公钥 `f1814f0e…ae50`。
- `tests/test_bindings.py:320-345`：绑定层转换同向量；`crypto_sign_ed25519_sk_to_seed` 可从 64 字节扩展私钥还原 seed。
- `tests/test_public.py:66-89`：仅 clamp 位不同的两个标量 `bytes()` 不等但 `PrivateKey ==` 为真、哈希相同。

**实测补充（PyNaCl 1.6.2）**

- 同一 seed 下 `PrivateKey(seed)` 公钥 `1fd6cc21…8a12` ≠ 规范转换公钥 `f1814f0e…ae50`，且 `SealedBox` 解密抛 `CryptoError`，ECDH 共享密钥不一致。
- X25519 标量误作 Ed25519 seed 产生全新 VerifyKey，转回 X25519 公钥与原公钥不符，原会话能力丧失。
- 规范 typed 存储/恢复闭环：旧签名可验、重签一致（Ed25519 确定性）、ECDH 共享密钥逐字节复现。

## 8. 结论

1. 裸 32 字节在 PyNaCl 中对签名种子与协商标量**无任何可区分信息**；“导入成功”只证明长度合规，“对象相等”只在同类内证明 seed/公钥/派生公钥一致，且跨类型恒不成立，二者都不能证明用途归属或私钥持有。
2. 密码身份绑定在“算法域 + 派生公钥”上。恢复路径改变（把 seed 当 X25519 标量，或把 X25519 标量当 Ed25519 seed）会注入不同密码函数、派生不同公钥，**原始字节即使完全保留，原身份也不再成立**；标准 `to_curve25519_*` 桥接则保持身份可追溯。
3. 应在不改动既有材料的前提下，采用“带 `role` 标签与派生公钥指纹的信封存储 + 按标签恢复 + 字节/公钥/能力三级校验 + 带域公钥指纹关联身份”的方案，使材料用途与身份解释每一步都有代码路径与密码运算证据支撑。
4. 工程判定中始终分离三个层级：**原始字节相同（存储保真）≠ 派生公钥相同（同域身份相同）≠ 具备相应用途（持有私钥并能完成签名/协商）**。
