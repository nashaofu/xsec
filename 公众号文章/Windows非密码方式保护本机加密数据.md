# 不靠应用密码，Windows 如何守住加密数据？

日常使用电脑时，应用可能需要在本机保存访问令牌、数据库凭据、客户资料或其他敏感信息。直接明文写进配置文件，文件被拷走或恶意程序以当前账户运行时，信息都可能泄露。把数据加密后保存，可以降低磁盘文件被直接读取的风险；但要真正安全，还得保护好解密所需的密钥。

常见做法大致分为密码和非密码两类。本文重点讨论不另设应用密码时，Windows 的账户、凭据和硬件能力各自能做什么，以及它们能否限制其他用户或程序解密。

![密码方式与 Windows 非密码方式对比](01-数据密钥与两类保护方式.svg)

*本图只作对比：谁在保护这把数据密钥、读取时由谁解锁。细节见第 3 节的密钥保护链路图。*

## 1. 加密能保护什么？

加密主要保护磁盘上的数据：在加密可靠、解密密钥没有一并泄露的前提下，文件即使被复制，拿到文件的人也不能直接读懂内容。但应用要使用数据，就必须在某个时刻解密。安全问题因此落在两个地方：**谁能读到密文，谁能使用解密密钥？**

## 2. 两条路：密码保护与 Windows 非密码保护

### 密码方式：用户记住一个秘密

用户设置应用密码，应用根据密码生成保护密钥，再用它保护数据密钥。应用不应把密码明文写入文件；没有正确密码，就无法解开受保护的数据密钥。

这种方式直观，也便于设计跨设备恢复：如果应用把加密文件和受密码保护的数据密钥一起备份，用户可在另一台设备上重新输入密码。实际能否恢复，还取决于应用的加密格式和备份设计。密码较弱时，攻击者拿到加密文件后可能尝试猜测，因此应用应使用专门的密码派生算法增加猜测成本。

### 非密码方式：让 Windows 帮忙保护密钥

用户不再额外设置应用密码，而是依靠 Windows 用户关联的保护机制（如 DPAPI）、密钥存储提供程序或 TPM；Windows Hello 则可在特定应用场景中验证用户或使用应用凭据。体验更自然，但这些机制职责不同，关键在于各自允许谁解锁、允许谁请求密钥操作。

## 3. 先弄懂：密码和 Windows，怎样保护数据密钥？

先看共同点：无论用密码还是 Windows 的保护能力，文件内容都由一把随机生成的数据密钥加密。不同的是，**这把数据密钥怎么被保护，读取时又由谁来解锁**。

**密码方式**依赖用户记住的秘密：读取时，用户输入密码，应用通过专门算法把密码转换成保护密钥，再用它解开受保护的数据密钥。密码由用户记住，不应明文保存在配置文件里；没有正确密码，应用就不能正常解锁数据密钥。

**Windows 方式**不需要用户另记一个应用密码：应用可以用 DPAPI 保护数据密钥，也可以通过 CNG 密钥存储提供程序管理用于保护数据密钥的密钥。读取时，Windows 根据用户身份和密钥权限决定是否允许解锁或执行密钥操作；如果使用 TPM，硬件可以保管私钥并执行相应操作。Windows Hello 可以参与用户验证或应用凭据签名，但它本身不是通用的数据密钥保护方式。

两条链路最终都要让数据密钥参与文件解密，但依赖的秘密、授权判断和设备绑定方式不同：

![密码方式与 Windows 方式保护数据密钥的两条链路](04-密码与Windows两种密钥保护链路.svg)

*文件加密是两条链路的共同部分：密码由用户记住，非密码方式依靠 Windows 账户、密钥提供程序或硬件。Windows Hello 不在密钥保护链路上，它只负责用户验证和应用凭据。*

## 4. 不用应用密码，Windows 有哪些选择？

先说明：下面几种方式不完全是同一层面的“互斥选项”。DPAPI 可以直接保护一段数据；CNG 是密钥管理接口；微软平台加密提供程序可以调用 TPM；Windows Hello 则可用于用户验证，并在相应 API 中使用应用凭据。它们职责不同，实际应用中可以组合。

### Windows 用户账户：DPAPI

DPAPI 让应用借助 Windows 保护一小段数据，而不必另外保存保护它的长期密钥。比如，应用先用随机生成的数据密钥加密文件，再调用 DPAPI 保护这把密钥。以后读取文件时，应用先请 DPAPI 还原数据密钥，再用它解密文件。DPAPI 不负责应用的文件格式，也不会替应用管理解密后的明文。

![DPAPI 用户范围保护数据密钥流程](05-DPAPI保护数据密钥流程.svg)

*图中展示的是可保存数据的保护流程。受保护的数据密钥与文件密文都要保存，读取时才能还原文件。*

#### 主要 API 介绍

DPAPI 的四个主要加解密 API 分为“保存数据”和“短期内存保护”两组：

| API | 保护对象 | 作用范围 | 注意事项 |
| --- | --- | --- | --- |
| `CryptProtectData` / `CryptUnprotectData` | 可保存的 blob，可写入文件或数据库 | 默认是当前 Windows 用户范围；设置 `CRYPTPROTECT_LOCAL_MACHINE` 后变为本机范围，本机任何能取得 blob 的用户都可请求解密 | 如使用附加熵，解密时必须提供相同字节，并由应用另行保管。用户范围通常要求相同登录凭据和原设备；漫游用户配置文件等情况可能例外。这两种范围都不区分程序。 |
| `CryptProtectMemory` / `CryptUnprotectMemory` | 现有内存块，就地保护和还原 | 默认 `CRYPTPROTECTMEMORY_SAME_PROCESS`；也可指定 `CROSS_PROCESS` 或 `SAME_LOGON` | 加解密须使用相同标志；重启后无法还原，也不能防止已控制原进程的人接触明文。 |

**关键区别：**`SAME_PROCESS` 只约束内存 API，不会给保存的 DPAPI blob 增加进程隔离。四个 API 的参数、标志及失败处理见文末附录。

### Windows Hello：验证用户并使用应用凭据

Windows Hello 是 Windows 的本机用户验证能力。用户通过 PIN、指纹或人脸证明自己正在使用这台设备。PIN 和生物特征不会作为可复制的密码交给应用或服务；Windows Hello 凭据也绑定到特定用户和设备。

它在应用中常见的用法有两条链路：本机再次确认，以及通过应用凭据完成服务端签名认证。

#### 链路一：敏感操作前再次确认

这个链路只回答一件事：**当前用户是否刚刚在设备前完成了 Windows Hello 验证？**例如，用户已登录应用，应用在显示敏感信息或继续某项操作前，再要求用户通过 PIN、指纹或人脸确认在场。

**流程：**检查 Windows Hello 是否可用 → 请求用户验证（UWP 使用 `RequestVerificationAsync`；桌面应用使用 `RequestVerificationForWindowAsync`）→ Windows 显示验证界面 → `Verified` 后继续，否则中止并处理相应状态。应用只收到验证结果，不会取得 PIN、生物特征或 Windows Hello 私钥。

这条链路只适合客户端确认用户刚完成本机验证。`Verified` 是本地返回状态，没有服务端可验证的签名，也未绑定会话或具体操作，因此不能作为服务端的认证或授权依据；若要让服务端验证具体请求，应使用后文的挑战签名链路，将挑战和操作内容纳入签名。

#### 链路二：应用凭据的挑战签名认证

![Windows Hello 应用凭据签名与身份验证流程](02-Windows-Hello验证流程.svg)

注册时，应用调用 `KeyCredentialManager.RequestCreateAsync` 创建凭据，将公钥绑定到已验证的用户；私钥由 Windows 保管。认证时，客户端用 `KeyCredential.RequestSignAsync` 签署服务端的一次性挑战。

##### 验签要点

- **重建并验签。**签名数据应绑定挑战和请求内容；服务端根据自身记录重建数据，再用登记公钥和匹配的算法验签。微软 Windows Hello 教程示例使用 RSA、SHA-256 和 PKCS#1 v1.5；但 `KeyCredentialManager` 类参考页标注 RSA-PSS/SHA-256，两处对填充方式的说明不一致。服务端实现应依据目标 API 实际产生的签名格式确认填充方式，不能只照搬其中一个示例。[Windows Hello 教程](https://learn.microsoft.com/en-us/windows/apps/develop/security/windows-hello) · [KeyCredentialManager API](https://learn.microsoft.com/en-us/uwp/api/windows.security.credentials.keycredentialmanager)
- **防重放并授权。**拒绝过期或已使用的挑战。验签通过不等于获准操作，服务端仍须检查权限。

#### 相关 API

下表列出本文两条链路使用的 API，以及桌面应用需要留意的窗口版本；不是 Windows Hello 相关命名空间的完整 API 清单。

**用户再次确认**

| API | 作用 |
| --- | --- |
| `UserConsentVerifier.CheckAvailabilityAsync()` | 检查当前设备和用户能否进行 Windows Hello 验证。 |
| `UserConsentVerifier.RequestVerificationAsync(message)` | UWP 应用请求用户完成 PIN、指纹或人脸验证。 |
| `UserConsentVerifierInterop.RequestVerificationForWindowAsync(window, message)`（C#） | 桌面应用请求验证，并将验证界面关联到指定窗口。 |
| `IUserConsentVerifierInterop::RequestVerificationForWindowAsync(window, message)`（C++） | 桌面应用请求验证，并将验证界面关联到指定窗口。 |

**应用凭据管理与签名**

| API | 作用 |
| --- | --- |
| `KeyCredentialManager.IsSupportedAsync()` | 检查是否可创建或使用应用凭据。 |
| `KeyCredentialManager.RequestCreateAsync(name, option)` | 为当前用户和应用创建凭据。 |
| `KeyCredentialManager.RequestCreateForWindowAsync(window, name, option)` | 创建凭据，并将系统界面关联到桌面应用窗口。 |
| `KeyCredentialManager.OpenAsync(name)` | 按凭据名称打开已有凭据。 |
| `KeyCredentialManager.DeleteAsync(name)` | 删除指定凭据。 |
| `KeyCredential.RetrievePublicKey()` | 取得供服务端登记和验签的公钥。 |
| `KeyCredential.RetrievePublicKey(blobType)` | 以指定的 `CryptographicPublicKeyBlobType` 格式取得公钥。 |
| `KeyCredential.RequestSignAsync(data)` | 请求 Windows Hello 使用凭据签署数据。 |
| `KeyCredential.RequestSignForWindowAsync(window, data)` | 请求签名，并将系统界面关联到桌面应用窗口。 |
| `KeyCredential.GetAttestationAsync()` | 取得可选的密钥证明，供服务端判断密钥的来源和保护属性。 |
| `KeyCredentialManager.RenewAttestationAsync()` | 需要更新密钥证明时续期；不是基本注册和签名流程的必需项。 |

调用这些异步 API 时，应检查返回状态，并妥善处理用户取消、设备不可用或凭据不存在等情况。

**边界：**Windows Hello 确认和 `KeyCredential` 签名用于验证用户或凭据持有者，不能直接加密或解密本地文件，也不适合存放通用数据密钥。应用仍需用 DPAPI、CNG/TPM 等机制保护数据密钥，并自行完成文件加解密。`KeyCredential` 的私钥由 Windows 管理，应用只能请求签名，不能读取私钥明文。

### CNG：让 Windows 管理密钥

CNG（Cryptography API: Next Generation）是 Windows 的加密框架。它把**加密算法实现**与**密钥存储**分开：应用通过统一接口请求密码运算，密钥存储提供程序（KSP）负责创建、保存、打开和使用密钥。应用选择哪个 KSP，决定密钥由软件、智能卡还是硬件能力管理；CNG 这个名字本身不代表密钥一定在 TPM 中。

![CNG 通过密钥存储提供程序管理密钥的流程](06-CNG管理密钥流程.svg)

*应用把私钥操作交给 KSP；私钥实际存储和保护能力取决于选用的软件或硬件提供程序。*

本文关注 CNG 的**密钥存储接口**，即通过 `NCrypt*` 和 KSP 管理持久密钥。常见设计是用随机数据密钥（DEK）通过 AES-GCM 加密文件，再用 CNG 管理的非对称密钥保护 DEK。读取时，应用请求 KSP 解开 DEK，然后在应用进程中用 DEK 解密文件。不要把大文件直接交给 RSA 等非对称算法加密；文件格式、随机数、认证标签和 DEK 生命周期仍由应用负责。

**典型调用流程（以 RSA 信封加密为例）：**

1. 调用 `NCryptOpenStorageProvider` 打开所需 KSP，再用 `NCryptOpenKey` 按名称尝试打开已有 RSA 密钥。
2. 首次加密且确认密钥不存在时，调用 `NCryptCreatePersistedKey` 创建命名密钥；用 `NCryptSetProperty` 设置长度、用途和导出策略，再调用 `NCryptFinalizeKey` 完成创建。打开已有密钥后也要核对属性；权限不足等错误不能当作密钥不存在。
3. 应用生成随机 DEK 和 nonce，用 AES-GCM 加密数据，并调用 `NCryptEncrypt`，以 RSA-OAEP 使用公钥包装 DEK。将密文、认证标签、nonce、受保护 DEK，以及 KSP、密钥名称和算法信息一起保存，不保存私钥副本。
4. 读取时，按文件记录的 KSP 和密钥名称打开原密钥，调用 `NCryptDecrypt` 还原 DEK，再在应用进程中完成 AES-GCM 认证和解密。原密钥丢失或不可访问时应报错；新建同名密钥不能解开旧数据。
5. 用完后调用 `NCryptFreeObject` 释放密钥与提供程序句柄。轮换时应验证旧数据、重新包装 DEK，并按文件格式更新元数据及认证信息；确认旧数据迁移完成后，才调用 `NCryptDeleteKey` 删除旧密钥。

创建密钥时设置的属性必须符合所选算法和 KSP 支持范围；实际可用算法、硬件能力和错误行为都应检查返回状态，不能假定所有提供程序支持相同选项。

#### 主要 API 介绍

| 阶段 | API | 作用 |
| --- | --- | --- |
| 打开提供程序 | `NCryptOpenStorageProvider` | 加载并打开指定 KSP，取得后续密钥操作使用的提供程序句柄。 |
| 创建持久密钥 | `NCryptCreatePersistedKey` | 在指定 KSP 中创建密钥对象；传入名称时用于持久化，名称为 `NULL` 时创建临时密钥。 |
| 配置密钥 | `NCryptSetProperty` | 在完成密钥前设置属性，例如密钥长度、允许的用途、导出策略或 UI 策略；属性是否支持取决于 KSP。 |
| 完成创建 | `NCryptFinalizeKey` | 完成密钥生成或导入；在此之前新建的密钥不能用于密码运算。 |
| 打开已有密钥 | `NCryptOpenKey` | 通过 KSP 和持久化名称重新取得密钥句柄。 |
| 查询属性 | `NCryptGetProperty` | 读取密钥或提供程序属性，可用于核对算法、长度、用途和导出策略等信息。 |
| 加密/封装 | `NCryptEncrypt` | 使用密钥加密数据；在本例中以 RSA-OAEP 公钥运算包装 DEK，不直接加密整份文件。 |
| 解密/解封 | `NCryptDecrypt` | 请求 KSP 使用私钥解密数据，例如解开由公钥加密封装的数据密钥。 |
| 签名 | `NCryptSignHash` | 请求 KSP 使用私钥对摘要签名；私钥材料不需要返回应用。 |
| 密钥协商 | `NCryptSecretAgreement`、`NCryptDeriveKey` | 基于本地私钥和对端公钥建立共享秘密，并通过 KDF 派生对称密钥。 |
| 导入/导出 | `NCryptImportKey`、`NCryptExportKey` | 导入或导出密钥 BLOB；能否导出私钥取决于策略和提供程序，应用不应把“创建了 CNG 密钥”当作自动不可导出。 |
| 删除与释放 | `NCryptDeleteKey`、`NCryptFreeObject` | 删除持久密钥，或释放句柄/对象。删除密钥可能使对应密文永久无法恢复。 |

上表中的 `NCrypt*` 是 CNG 密钥存储 API。若应用还要直接调用 AES、哈希或对称加密等算法原语，通常使用 `BCryptOpenAlgorithmProvider`、`BCryptSetProperty`、`BCryptGenerateSymmetricKey`、`BCryptEncrypt` 和 `BCryptDecrypt` 等 `BCrypt*` API；它们与 `NCrypt*` 的密钥存储职责不同。也可以由经过审查的库封装文件加密，避免自行处理容易出错的缓冲区、nonce 和认证标签细节。

#### 与数据保护的关系

配套示例把这条链路分成两部分：数据由 RustCrypto 的 `aes-gcm` 库加密，KSP 管理的 RSA-2048 密钥通过 RSA-OAEP/SHA-256 保护 32 字节随机 DEK。每次加密还生成新的 12 字节 nonce。AES 运算在应用进程中执行，不因为选择 TPM KSP 就转移到 TPM 内。

示例提供三个选项：Microsoft Software Key Storage Provider（软件）、Microsoft Smart Card Key Storage Provider（智能卡）和 Microsoft Platform Crypto Provider（TPM）。界面列出某个选项不代表设备已具备全部能力；智能卡检测、打开 KSP、创建密钥和实际加解密是不同检查，PIN、设备状态、算法支持或策略都可能导致失败，不能静默改用其他 KSP。

导出的 JSON 将密文、认证标签、nonce 和受保护 DEK 放在一起，并记录版本、KSP、密钥名称和算法。版本、KSP、密钥名称和算法还作为附加认证数据（AAD）参与 AES-GCM 认证，防止这些元数据被修改后仍被当作有效内容接受。密钥名称只是查找标识，JSON 中没有 RSA 私钥；只复制 JSON 并不能保证另一台机器可以解密。

示例在创建时把导出策略设为 0，并在新建或打开密钥后回读检查长度、用途和导出策略；不满足要求就拒绝继续。导出策略限制的是私钥材料的导出，不是按应用身份授权。认证或解密失败时，应用拒绝数据；解密后的 DEK 和明文仍需在应用内存中处理。示例只校验固定的合成载荷，不是完整的文件加密工具，也不能据此推断三种 KSP 或不同 AppContainer 身份均已验证成功。

**适合：**需要在 Windows 上长期管理非对称密钥，并希望通过软件、智能卡或 TPM 提供程序执行密钥操作的应用。若只需按当前 Windows 用户保护少量字节，DPAPI 通常更直接。

**边界：**配置并核对密钥权限和使用策略；KSP 的具体行为以所选提供程序为准。同一 Windows 账户下的其他程序若能打开密钥或请求相同操作，仍可能借系统使用它。密钥不可导出只限制取出私钥材料，不自动限制谁能调用私钥，也不保护已交给应用的解封后 DEK 或明文。

**相关 API 文档：**[CNG 密钥存储函数](https://learn.microsoft.com/en-us/windows/win32/seccng/cng-key-storage-functions)、[NCryptEncrypt（RSA-OAEP）](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptencrypt)、[NCryptCreatePersistedKey](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptcreatepersistedkey)、[CNG 密钥存储提供程序](https://learn.microsoft.com/en-us/windows/win32/seccertenroll/cng-key-storage-providers)、[CNG 密钥存储与检索](https://learn.microsoft.com/en-us/windows/desktop/SecCNG/key-storage-and-retrieval)、[Windows 如何使用 TPM](https://learn.microsoft.com/en-us/windows/security/hardware-security/tpm/how-windows-uses-the-tpm)。
### TPM：让硬件保管密钥

TPM 是电脑上的安全硬件。使用支持 TPM 的 Windows 密钥提供程序时，私钥可以留在硬件中，由 TPM 执行密码操作，而不交给应用。

![通过 TPM 保护数据密钥的流程](07-TPM硬件密钥流程.svg)

*TPM 内的私钥可用于解封数据密钥；解封后的数据密钥仍会交给应用处理数据。*

**适合：**希望密钥与设备绑定，降低私钥被复制到另一台电脑上使用的风险。

**边界：**TPM 主要保护密钥材料，不负责识别哪个桌面程序在请求操作。密钥的访问权限通常按 Windows 账户授予，因此同一账户下的其他程序也常常可以使用它。设备更换、TPM 重置或故障，也可能影响数据恢复。

## 5. 怎样限制其他用户或程序解密？

需要分别看两道门：**文件权限决定谁能读取磁盘上的密文；密钥权限决定谁能取得密钥或请求系统执行解密。**只控制其中一道还不够。尤其要注意，同一 Windows 用户下的不同程序通常共享该用户的文件权限；DPAPI 用户范围不会自动区分这些程序。TPM 的不可导出属性保护的是私钥材料，也不等于 TPM 自动识别并只服务某个桌面应用。

### 第一把锁：限制谁能读加密文件

给文件和目录设置 Windows 访问控制权限（ACL），只允许需要的用户或服务账户读取。这样可以挡住没有文件权限的其他账户。

不过，如果另一个程序和目标应用以同一 Windows 用户运行，它通常拥有相同的文件权限。文件 ACL 本身不一定能区分这两个程序。

![同一 Windows 用户与独立服务账户的访问边界对比](03-用户边界与应用隔离.svg)

*独立服务只有在调用者拥有可区分的系统身份、且服务验证该身份时，才能形成应用间权限边界。*

### 第二把锁：限制谁能解密

DPAPI 用户范围主要绑定 Windows 用户；CNG 的密钥访问行为取决于所选 KSP 和密钥权限；TPM 可以让私钥留在硬件内执行操作，但 TPM 本身不负责识别哪个普通桌面程序在请求。Windows Hello 的 KeyCredential API 在其支持的应用模型中提供应用级凭据隔离和用户验证，但它不是本地数据密钥的通用存储方案。通用的 Windows Hello 用户确认提示，也不能自动限制谁能读取或调用另一套本地密钥。

因此，同一账户下的其他程序如果能读到密文，也可能尝试调用该账户有权使用的解密能力，甚至完全不经过原应用。**“密钥不可导出”只说明密钥材料不能被直接取走，不代表其他程序不能请求系统用它解密。**

### 需要应用级隔离时：使用独立安全主体

可以把解密能力放到独立 Windows 服务中，并让敏感文件和密钥只授予服务账户。客户端通过受保护的 IPC 接口提交经过授权的请求，服务验证后只执行必要操作。

关键点是让 Windows 能区分调用者身份，并让敏感资源或服务实际按这个身份授权。可以使用不同 Windows 账户/服务 SID；适用时，也可以把应用放进 AppContainer，并按包 SID 配置文件、IPC 或其他资源的 ACL。AppContainer 的访问令牌包含包身份，资源访问还要同时满足用户/组 SID 与 AppContainer SID 对 ACL 的授权。

但要分清“有包身份”和“形成了隔离”不是一回事：**包身份只是可供 Windows 识别和授权的主体；只有相关资源的 ACL 或密钥提供程序使用这个主体做了访问检查，才会形成权限边界。**而且包身份标识的是包，不是包内的某个进程或可执行文件。同一包内的所有程序使用同一个包标识，包内不同的应用入口（AUMID、可执行文件）不构成可授权的主体差异。

如果 A 和 B 属于同一个包，它们不是“可能没被隔离”，而是**整个授权层面都没有可用于区分二者的东西**：两者令牌里的包标识相同，Windows 不提供更细的程序级身份。这与前面的结论一致，也是不要用 AUMID、可执行文件路径或进程名代替授权判断的原因。

Windows 能区分调用者到什么程度，取决于调用者令牌里有哪些主体。同一台电脑上常见的调用者身份，区分粒度大致如下：

| 调用者身份 | 令牌里的可区分主体 | Windows 能区分到 |
| --- | --- | --- |
| 普通未打包程序 | 用户 SID | 只到用户 |
| 同一包内的另一个程序 | 用户 SID + 相同的包标识 | 无法区分 |
| 另一个包的程序 | 用户 SID + 不同的包标识 | 能区分到包 |
| 独立服务账户 | 不同的用户/服务 SID | 能区分到账户 |
| 同一账户下的管理员进程 | 用户 SID + 更高的完整性级别 | 能区分到完整性级别 |

调用者的身份来自进程令牌，而令牌是 Windows 分配的，程序自己无法声明。若 A 和 B 都是同一用户下的普通桌面程序，令牌里没有任何能区分二者的主体；此时服务既不能只看程序名，也不能只看可执行文件路径。需要真正的应用级边界时，应让它们具有不同的、Windows 能验证且彼此可区分的安全主体（例如不同用户或服务账户、不同包身份），并由服务端或资源 ACL 实际校验该主体。

打包本身也不自动产生边界：如果相关资源（文件、IPC、密钥）没有对包标识做访问检查，仅处于同一用户下的两个不同包的程序仍可能访问同一份数据。上表的“能区分到包”只是说系统具备区分能力，是否真的拒绝，取决于资源或密钥提供程序是否使用了这个主体。

如果密钥由 TPM/KSP 管理，也不能从“进程有不同包身份”直接推导出“TPM 一定拒绝 B”：那要看所选 KSP 的密钥访问控制是否按目标身份执行授权。要先确认密钥自身的访问权限授予了谁，并在目标 Windows 版本与实际部署方式下验证打开密钥及密码操作的结果。**私钥不可导出，只说明密钥材料不能被直接取走；不代表其他主体不能在权限范围内请求它执行解密或签名。**

如果只是把命名管道 ACL 设为“当前用户可访问”，同一用户下的其他普通桌面程序仍可能连接，无法实现应用区分。

### 防止其他程序冒充获准应用

即使把解密能力放进服务，也要确认服务如何判断“请求来自谁”。不能只看客户端自报的程序名、可执行文件路径、窗口标题或请求参数里的用户名：这些信息可能被伪造，不能单独作为授权依据。

服务应从 Windows 提供的 IPC 调用者安全上下文中取得身份，并在服务端按该身份检查权限；例如通过客户端令牌验证用户 SID、服务 SID，或在适用场景下验证包 SID/AppContainer 身份。对命名管道等 IPC，服务可以模拟客户端并检查其令牌，再按令牌中的系统身份作出授权；不要用请求正文里的程序名、路径或“A 程序”标记代替身份验证。

对支持 Windows Hello KeyCredential 的应用，也可把应用凭据用于随机挑战签名，由验证方检查签名，并将挑战绑定到本次操作以防重放。这证明请求方能使用对应凭据；服务仍需把凭据映射到授权策略，并检查当前请求允许执行的操作。它不能替代服务端授权。

Windows 的“包标识”也要准确理解：它由 Windows 分配，不是应用可以自称的声明。它标识的是包；已签名包的发布者字段须与签名证书的发布者字段匹配，Windows 在部署时验证签名与清单身份是否一致，开发用未签名包则有专门的未签名标记。攻击者可以复制 A 的名称、界面或清单中的发布者字符串，但没有相应的签名证书私钥，就无法落地一个通过校验、并取得 A 包身份的签名包。包系列名称由包名和发布者派生。包内的应用程序身份（AUMID）是另一概念，Windows 用它关联窗口、通知和生命周期等。**AUMID、包名、可执行文件路径或签名者名称，单独拿来当 IPC 授权凭据都不够；服务应验证 Windows 提供的调用者令牌，并确认所验证的身份粒度恰好符合授权目标。**如果要区分同一包中的多个程序，仅验证包标识做不到，还需要额外的、不可由客户端自报的凭据或独立安全主体。

### 应用自己做的校验，不构成密钥边界

有些应用会在本地保存一份元数据，记录密钥的用途或访问策略，并在使用密钥前校验它有没有被改动。这类元数据校验只约束应用自己，不约束别的程序：如果在请求系统使用密钥时只按密钥名称查找，那么别人只要知道密钥名称、算法的密文格式，就能跳过应用、直接向系统请求同一把密钥来执行解密或签名。也就是说，**密钥的可用范围由密钥自身的访问权限决定，而不是由应用写在磁盘上的那份策略文件决定**。需要强调的是，这类校验并非无用：它能防止有人改写策略来关闭用户确认提示，保护的是应用的流程完整性，而不是“只有本应用能用这把密钥”。

### 应用签名能做什么？

代码签名有用，但它本身不是 DPAPI 的应用权限。Authenticode 可以帮助验证某个文件来自哪个发布者、签名后是否被改动；DPAPI 的 `CryptUnprotectData` 不会检查调用程序的签名或发布者。签名通常证明“这是某发布者签过且未被改动的文件”，不等同于“当前 IPC 请求必然来自 A”，也不自动限制密钥调用。

对 MSIX 包签名还要多一层区分：Windows 验证发布者字段与签名证书一致，保证的是**包身份不可被第三方伪造**；它并不承诺“这个发布者签出的程序都能访问同一份数据”，也不承诺“别人不能使用某个密钥”。**所以，即使 A 已签名，只要 B 能以同一用户运行并读到 DPAPI 保护的数据，DPAPI 也不会因为调用者是 B 而自动拒绝。**

组织可以用 App Control for Business 或 AppLocker，按签名发布者等规则限制哪些程序能够运行。这能减少未批准程序启动的机会，但它是“哪些代码可以运行”的系统策略，不会把 DPAPI 变成“只有 A 能解密”。服务也可以把签名作为授权判断的一项依据，但必须可靠地把检查结果绑定到实际 IPC 调用者，并保护应用文件及其运行过程；只检查客户端传来的程序名或证书名称不够。更稳妥的隔离仍是让 A 与 B 具有不同、受 Windows 强制执行的安全身份，或由受限服务持有解密能力并验证每次请求。

此外，尽量让服务只返回业务所需的数据，不要把数据密钥交给客户端；如果客户端最终拿到完整明文，它仍可能自行保存或转发。

这类隔离主要用于限制普通、未授权的程序。如果攻击者已经取得管理员或内核级控制，或能控制目标应用/解密服务进程，就不能再把本机加密视为绝对屏障；此时要缩小进程权限、减少明文暴露，并考虑把解密放到受控的远端服务。

## 6. 这些保护方式的边界在哪里？

理解 Windows 的加密能力，可以分成四个层次：

1. **文件加密保护静态数据。**设备关机或密文文件被复制时，拿到文件的人不能直接读懂内容。
2. **密钥保护决定谁能解密。**密码、Windows 用户身份、Windows Hello、CNG 或 TPM 的职责和授权边界各不相同。DPAPI 用户范围和 TPM 硬件保护本身不会自动把数据密钥操作限制给某一个普通桌面应用；支持的 Windows Hello 应用凭据可以提供应用级凭据隔离，但仍不是通用的本地文件加密方案。
3. **调用者身份决定授权粒度。**Windows 按调用者令牌里的安全主体授权，所以能区分到哪一级，取决于令牌里有什么：普通未打包程序通常没有可供系统按包区分的包身份；若 A、B 在同一用户下以相同权限运行，仅凭用户 SID 不能区分它们。不同包的程序可以按包身份区分；不同账户或服务的程序可以按账户区分。同一用户、同一个包里的两个程序之间没有可用于授权区分的包主体，系统不能仅凭包身份把它们分开。
4. **应用使用数据时，明文必须被处理。**只要应用或解密服务需要读取内容，明文就会在相应的使用过程中出现；能控制这个进程的人，可能接触到明文。

视具体方案而定，本机保护可以降低密文被离线直接读懂、其他账户未经授权访问，或私钥材料被复制到别处使用的风险。它不能单独抵御已经控制目标应用、解密服务，或取得管理员、内核级权限的攻击者。需要限制同一用户下的其他程序时，还必须依靠独立安全主体和严格授权；需要防范整台设备被完全控制，则不能只依赖本机密钥保护。

**归根结底，Windows 只能按调用者令牌里的安全主体授权：同一用户、同一个包里的两个程序在这一层没有可区分的主体，因此不能指望 DPAPI、CNG 或 TPM 默认把它们分开。要分清三件事：谁能读密文、谁能使用密钥、谁能看到解密后的明文。**

## 参考资料

- [Microsoft：CryptProtectData（DPAPI）](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata)
- [Microsoft：CNG 密钥存储提供程序](https://learn.microsoft.com/en-us/windows/win32/seccertenroll/cng-key-storage-providers)
- [Microsoft：Windows 应用中的 Windows Hello](https://learn.microsoft.com/en-us/windows/apps/develop/security/windows-hello)
- [Microsoft：UserConsentVerifier 类](https://learn.microsoft.com/en-us/uwp/api/windows.security.credentials.ui.userconsentverifier)
- [Microsoft：KeyCredentialManager 类](https://learn.microsoft.com/en-us/uwp/api/windows.security.credentials.keycredentialmanager)
- [Microsoft：KeyCredential 类](https://learn.microsoft.com/en-us/uwp/api/windows.security.credentials.keycredential)
- [Microsoft：桌面应用中显示依赖窗口的 WinRT UI](https://learn.microsoft.com/en-us/windows/apps/develop/ui/display-ui-objects)
- [Microsoft：TPM 在 Windows 中的使用方式](https://learn.microsoft.com/en-us/windows/security/hardware-security/tpm/how-windows-uses-the-tpm)
- [Microsoft：命名管道安全与访问权限](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights)
- [Microsoft：模拟命名管道客户端的安全上下文](https://learn.microsoft.com/en-us/windows/win32/ipc/impersonating-a-named-pipe-client)
- [Microsoft：实现 AppContainer](https://learn.microsoft.com/en-us/windows/win32/secauthz/implementing-an-appcontainer)
- [Microsoft：Windows 应用中的包标识概述](https://learn.microsoft.com/zh-cn/windows/apps/desktop/modernize/package-identity-overview)
- [Microsoft：Authenticode 代码签名（Windows 驱动安装文档）](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/authenticode)
- [Microsoft：AppLocker 发布者规则如何识别签名软件](https://learn.microsoft.com/en-us/windows/security/threat-protection/windows-defender-application-control/applocker/understanding-the-publisher-rule-condition-in-applocker)
- [Microsoft：应用控件（App Control）与 AppLocker 概述](https://learn.microsoft.com/zh-cn/windows/security/application-security/application-control/app-control-for-business/appcontrol-and-applocker-overview)
- [Microsoft：Windows 访问令牌](https://learn.microsoft.com/en-us/windows/win32/secauthz/access-tokens)

---
