# XSec

XSec 是一个跨平台数据加密库。它生成并管理数据加密密钥（DEK），使用密码或调用方提供的系统/KMS 保护器包装 DEK，并提供稳定的 AES-256-GCM 加解密接口。

业务密文由调用方保存；`XSecStorage` 只保存 XSec 自身的 metadata。

## 特性

- 随机 DEK 与随机 nonce 的 AES-256-GCM 数据加密
- 与密文头一起认证的用户 AAD
- Argon2id 密码保护器（固定安全参数，阻塞计算由 Tokio 调度）
- canonical binary metadata 与 HKDF/HMAC-SHA256 整体认证
- Metadata 使用 `XSecMD` 标识，业务密文使用 `XSecCT` 标识
- 可扩展的异步 `XSecStorage` 和 `XSecProtector`
- 敏感密钥与解密结果使用 `SecretBox` / `Zeroizing`
- `file-storage` 默认 feature 提供单 blob 原子文件存储，并在 Storage 生命周期内持有独占文件锁
- Storage 后端错误统一归一化为 `XSecStorageError`，不向核心层暴露具体 I/O 错误
- Protector 后端错误统一归一化为 `XSecProtectorError`，不向核心层暴露平台 SDK 错误
- `password-protector` 默认 feature 提供 Argon2id 密码保护器

## Feature 和平台说明

默认启用 `file-storage` 和 `password-protector`。关闭默认 feature 后，
可使用自定义存储和保护器，核心库无需依赖 Tokio。三个内置 feature（`file-storage`、
`password-protector` 和 `system-protector`）各自都会启用 Tokio。

`system-protector` 默认关闭，
启用后只控制是否编译并导出 `XSecSystemProtector`，不会给 `XSec` 增加专属方法。
启用时，system protector 根据目标平台选择 backend：

| 平台 | 系统保护方式 |
| --- | --- |
| Windows | Windows Hello credential 签名 |
| macOS | Secure Enclave 和 Keychain 访问控制 |
| Linux | 仅当前进程会话内的受保护内存；不保证用户在场验证或持久化 |
| 其他目标 | 返回 `Unavailable` |

真实提示框、credential、entitlement、桌面 agent 和安全硬件必须在目标设备上
测试；交叉编译成功不等于运行时验证通过。

`XSecStorage` 和 `XSecProtector` 只定义抽象接口。具体实现位于对应子模块，并通过 feature 按需编译：`storage/file.rs`、`protector/password.rs`。

### 系统保护器的注册和清理

macOS 和 Windows 上，每个独立存储应使用不同的 identity（最多 4096 个 UTF-8 字节）。
平台密钥名称以 `xsec:system-protector-` 开头，后面拼接原始 identity 的 UTF-8 字节的
SHA-256 摘要，采用小写十六进制表示。
同名密钥已存在时返回
`XSecProtectorError::AlreadyExists`。调用方应确保同一 identity 的注册和删除跨进程串行执行。
macOS 系统保护器的异步操作需要在 Tokio 运行时内执行。
应用隔离由代码签名、entitlement 和钥匙串访问组决定。请在已配置 Touch ID 的设备上验证
签名应用的权限。注册和解锁使用 `biometryCurrentSet`，增删指纹会导致旧密钥失效，
建议保留独立的恢复保护器。

启用 `system-protector` 后，系统保护器和密码保护器都通过 `xsec.unlock(&protector)` 解锁。
macOS 和 Windows 加载已有存储后，必须传入注册时的 identity。

```rust
let protector = XSecSystemProtector::new("my-app")?;
xsec.unlock(&protector).await?;
```

Linux 只能使用原先的进程内保护器。
macOS 和 Windows 上，相同 identity 的新实例可以在重启后删除当前同名密钥。
对于新注册的具名密钥，保留其他恢复保护器并先移除记录，再删除密钥。

```rust
xsec.remove_key_protector(&protector).await?;
#[cfg(any(target_os = "macos", target_os = "windows"))]
protector.delete().await?;
```

删除密钥会影响引用它的所有备份。销毁整个存储时，先调用 `xsec.destroy().await?` 再删除密钥。
名称被重新使用后不能重试旧的删除请求。重复注册失败时不要删除已有密钥。
系统保护器创建的新密钥会暂时保留到 metadata 保存完成。确认写入未生效时，XSec 会回滚本次创建的密钥。
如果写入可能已生效，XSec 会保留密钥并要求重新加载。若返回 `EnrollmentRollbackFailed`，
错误会包含注册和清理失败的原因。Windows 注册需要 Tokio。取消后应保持运行时存活，
并在后台清理完成前协调同一 identity 的重试。

如果 `requires_reload()` 返回 true，请用 `into_storage()` 取回存储并加载到新实例，
确认结果后再重试或删除平台密钥。提交结果不确定，或者取消了不保证安全取消的自定义存储操作时，
都可能需要重新加载。此类后端必须在未完成的写操作结束后再读取结果。
进程异常退出仍可能残留临时注册的系统密钥，需要对照已持久化的 metadata 处理。

**不兼容变更**。macOS 仅接受 `XSecMP` v3，Windows 仅接受 `XSecSP` v4。
旧系统记录返回 `XSecProtectorError::Unsupported`，已有平台密钥不会自动迁移或删除。
如果只有系统保护器能解锁，请先用旧版迁移数据再升级。业务密文和密码格式保持不变。

## 快速开始

```rust
use secrecy::SecretBox;
use xsec::{XSec, XSecFileStorage, XSecPasswordProtector, XSecResult};

#[tokio::main]
async fn main() -> XSecResult<()> {
    let storage = XSecFileStorage::new("data/account.xsec.keys");
    let password = SecretBox::new(Box::new(b"correct horse battery staple".to_vec()));
    let protector = XSecPasswordProtector::new(password);
    let mut xsec = XSec::new();
    xsec.load(storage).await?;
    if xsec.is_initialized() {
        xsec.unlock(&protector).await?;
    } else {
        xsec.create(&protector).await?;
    }
    let ciphertext = xsec.encrypt_with_aad(b"alice@example.com", b"user:123/profile/email")?;
    xsec.lock()?;
    xsec.unlock(&protector).await?;
    let plaintext = xsec.decrypt_with_aad(&ciphertext, b"user:123/profile/email")?;
    assert_eq!(plaintext.as_slice(), b"alice@example.com");
    Ok(())
}
```

完整格式、安全边界和 API 契约以当前源码和测试为准；工作区入口见
[`../../README.md`](../../README.md)。

## 生命周期

一个 `XSec` 实例拥有一个 storage，并经过以下状态：

```text
new → load → uninitialized → create → unlocked ↔ locked
                                  └──────────────→ destroyed
```

新 storage 使用 `create`，已有 metadata 使用 `unlock`。只有 unlocked 状态可以
加解密。`lock` 会清理内存中的 DEK。`destroy` 删除当前元数据，备份或快照仍可能保留它。

`XSecStorage` 只保存 XSec metadata，业务密文由调用方负责保存。`XSecProtector`
负责包装和解包 DEK；自定义 protector 属于受信任代码，不得记录或长期保存明文密钥。

`encrypt_with_aad` 会认证调用方提供的上下文，但不会加密它。应使用记录 ID、字段名
等稳定且非秘密的标识。每次加密都会生成新的 nonce。

## 安全边界

- 密码强度决定 metadata 被窃取后的离线猜测难度。
- `create` 生成 DEK，使用首个保护器包装并保存 metadata，成功后实例处于解锁状态。
- `destroy` 删除当前存储中的元数据，但不保证磁盘、备份或快照已物理擦除。
- v1 不提供完整存储快照的防回滚、数据密钥轮换或多端同步。
- 移除保护器只更新当前元数据，旧备份仍可使用原保护器解锁。替换保护器仍会返回
  `ProtectorChangeRequiresKeyRotation`。
- 第三方 `XSecProtector` 能接触明文 DEK，必须视为受信任代码。
- 丢失 storage metadata 会导致受保护数据无法恢复，除非存在有效备份。

## License

Apache-2.0
