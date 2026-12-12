# keyguard —— 密钥材料内存/磁盘/网络全生命周期管控参考实现

`keyguard` 是一个独立的 C11/POSIX 参考组件，面向“同一把数据密钥（DEK）同时出现在内存、磁盘和网络边界”的审计场景。它不修改 libsodium 源码，只使用仓库内的 libsodium 头文件和本机 `libsodium.so.23` 运行库，提供可编译、可测试、可基准复跑的实现与证据。

本组件的目标不是替代 KMS、密钥分发系统或 TLS，而是把密钥在三个暴露面的存活期、最小可见性、崩溃恢复、并发访问和持续泄漏检查做成一条可验证的闭环。

## 需求与实现对照

| 验收要求 | 实现方式 | 自动化证据 |
| --- | --- | --- |
| 三处密钥存活期与可见性受控 | 内存使用不透明 `KgKey` 句柄和 libsodium 守卫堆；磁盘只保存 AEAD 信封；网络只发送 `crypto_box_seal` 密封帧。密钥支持 TTL、显式吊销和销毁 | `tests/test_basic.c`、`tests/test_zeroize.c`、`tests/test_leak.c` |
| 加解密开销不超过基线 1.2 倍 | 热路径与基线执行相同的 XChaCha20-Poly1305 调用和相同 nonce 生成；受控层只增加句柄访问、生命周期原子读取和长度检查，不在批量热路径加锁或复制密钥 | `bench.c`、`make bench-budget`、`evidence/benchmark.txt` |
| 进程崩溃后不残留 | 磁盘写入使用 `0600` 文件、`0700` 目录、唯一临时文件、`fsync`、原子 `rename` 和目录 fsync；测试用 `SIGKILL` 模拟崩溃并扫描目录 | `tests/test_crash.c`、`tests/test_zeroize.c` |
| 并发访问无竞争 | 密钥创建后不可变，可被多线程并发读取；磁盘按唯一 `kid`/临时文件原子写，同一信封可并发读；网络信封为无共享状态的值对象 | `tests/test_threads.c`、`make check-tsan` |
| 连续一周无泄漏 | 压缩模拟 7 天 × 24 小时共 168 个轮换周期，每轮覆盖 AEAD、磁盘信封、网络密封/解封和销毁；父进程通过 `/proc/<pid>/mem` 与磁盘递归扫描全部历史密钥 | `tests/test_leak.c`、`evidence/check.txt`、`evidence/asan.txt` |

## 三个暴露面的边界

### 内存

- `KgKey` 不暴露可写内部数组；`kg_key_bytes()` 只返回 `const unsigned char *`，供 libsodium 一次性密码学调用直接使用，避免额外普通栈/堆副本。
- 密钥对象由 `sodium_malloc()` 分配。libsodium 在 Linux 上使用带 guard page 的映射，并对受保护区域调用 `mlock()` 和 `madvise(MADV_DONTDUMP)`；`kg_key_destroy()` 调用 `sodium_free()`，由 libsodium 清零、munlock 并解除映射。
- `kg_key_generate_lifetime_ns()` 支持单调时钟 TTL；`kg_key_revoke()` 提供立即吊销。`kg_aead_seal()`/`kg_aead_open()` 和网络解封前检查可用性，过期或吊销返回 `KG_ERR_EXPIRED`。
- `kg_harden_process()` 将 `RLIMIT_CORE` 设为 0，并调用 `prctl(PR_SET_DUMPABLE, 0)`，降低 core dump 和同用户 ptrace 读取风险。生产进程应在启动早期调用。
- 对调用方提供的原始密钥，推荐 `kg_key_import_zero()`：复制进守卫内存后立即清零调用方缓冲区。

### 磁盘

磁盘上不出现裸 DEK 或 KEK。`kg_disk_save_key()` 使用调用方提供的 32 字节 KEK，以 XChaCha20-Poly1305 加密 DEK，并把版本、算法、`kid`、nonce 和密文长度写入自描述头；整个头作为 AEAD AAD，篡改 `kid`、版本或 nonce 都会导致认证失败。

信封布局为固定 100 字节头加 48 字节密文/标签：

```text
"KGDS" | version=1 | algorithm=1 | kid_len | flags | kid[64]
       | nonce[24] | ciphertext_length BE32 | XChaCha20-Poly1305(DEK)
```

写入过程为：

1. 确保存储目录存在且权限为 `0700`。
2. 用 `mkstemp()` 在同一目录创建 `.kg-tmp-XXXXXX`，`fchmod(0600)`。
3. 写入加密信封并 `fsync(fd)`。
4. 关闭后 `rename()` 为 `<kid>.kgkey`，再 `fsync(dirfd)`。
5. 任何失败都关闭并 unlink 临时文件。

读取时使用 `O_RDONLY | O_CLOEXEC | O_NOFOLLOW`，校验普通文件和 `0600` 权限、头格式、`kid`、长度与 AEAD 认证。`kg_disk_erase_key()` 先覆写再 unlink；`kg_disk_recover()`/`kg_disk_cleanup_temp_files()` 清理崩溃可能留下的 `.kg-tmp-*`。

### 网络

网络边界不发送裸密钥。`kg_net_wrap_key()` 使用接收方 X25519 公钥调用 `crypto_box_seal()`，输出 80 字节密封信封（32 字节临时公钥 + 32 字节 DEK 的密文和 16 字节 Poly1305 标签）。`kg_net_unwrap_key()` 使用接收方私钥执行 `crypto_box_seal_open()`。

长度前缀帧由 `kg_net_frame_send()`/`kg_net_frame_recv()` 处理，使用 4 字节大端长度和 `MSG_NOSIGNAL`，并限制最大帧为 1 MiB。测试用 `socketpair(AF_UNIX, SOCK_STREAM)` 验证帧往返；同一帧格式可承载于 TCP/TLS 或其他可靠字节流。

网络解封在一次性 pthread worker 中执行，`pthread_join()` 后该线程栈随线程结束回收。这是针对外部内存扫描观察到的、系统 libsodium sealed-open 路径在调用方栈上遗留瞬时明文字节的纵深措施；密钥输出仍位于 libsodium 守卫堆中。

密封盒提供机密性和完整性，但密封发送方是匿名的，不提供发送方认证。需要认证密钥分发时，应在 TLS/mTLS、KMS 或长期 `crypto_box` 密钥对之上接入本组件。

## 构建与验证

当前环境已验证使用 GCC 15、GNU Make、pthread 和 Ubuntu 的 `libsodium.so.23`（1.0.18）。Makefile 会从仓库的 `src/libsodium/include/sodium/version.h.in` 在 `build/include/sodium/version.h` 生成兼容版本头；若系统安装了 `libsodium-dev` 且 `pkg-config` 可用，则优先使用系统开发文件。

```bash
cd keyguard
make clean
make check
make bench-budget
make check-asan
make check-tsan
```

单独运行一周压缩浸泡和持续压力：

```bash
./test_leak
./soak --cycles=4096
./soak --cycles=0 --seconds=30
```

`make check` 会依次运行：

- `test_basic`：AEAD 往返、AAD/密文篡改、TTL、吊销、参数错误、进程加固。
- `test_zeroize`：子进程生成并使用密钥后销毁；父进程读取子进程 `/proc/<pid>/mem` 和存储目录，搜索原始 32 字节密钥。
- `test_crash`：子进程完成磁盘和网络封帧后 `SIGKILL`；验证信号、权限、原子信封可恢复、无明文和临时残留，并清理陈旧临时文件。
- `test_threads`：12 线程 × 24 轮并发 AEAD、同/异 `kid` 磁盘读写、网络密封/解封和帧传输。
- `test_leak`：168 个压缩小时轮换；扫描子进程可写匿名映射/栈和全部磁盘文件；逐代重新加载验证。

`bench` 使用交错配对测量：每轮交替先测基线或受控路径，多轮后取中位数；基线是栈上裸密钥 + 直接 libsodium AEAD 调用，受控路径是 `KgKey` + `kg_aead_*`。`--budget=1.2` 会在任一载荷档位比值超过 1.2 时返回非零。

本机一次 `--rounds=7 --budget=1.2` 的代表性结果为：

```text
case       baseline_ms  keyguard_ms  ratio
64B             3.266        3.284   1.005
1KiB            3.002        3.017   1.005
64KiB          20.775       20.915   1.007
1MiB           41.883       41.969   1.002
worst_ratio=1.007 budget=1.20 PASS
```

共享主机上的绝对毫秒会随其他任务波动；因此预算判断使用同机、同缓冲区、交错执行的中位数比值，而不是跨机器比较绝对性能。`evidence/` 保存了本次交付时的检查、基准和 sanitizer 输出。

## 最小调用示例

```c
#include "keyguard.h"

kg_init();
kg_harden_process();

KgKey *kek = NULL;
KgKey *dek = NULL;
kg_key_generate(&kek);
kg_key_generate(&dek);

kg_disk_save_key("/var/lib/keyguard", kek, dek, "dek-2026-001");

KgKey *loaded_dek = NULL;
if (kg_disk_load_key("/var/lib/keyguard", kek,
                     "dek-2026-001", &loaded_dek) == KG_OK) {
    unsigned char nonce[KG_AEAD_NONCE_BYTES];
    unsigned char ciphertext[4096 + KG_AEAD_TAG_BYTES];
    size_t ciphertext_length = 0;
    kg_aead_seal(loaded_dek, (const unsigned char *) "order-id", 8,
                 plaintext, plaintext_length, nonce,
                 ciphertext, sizeof(ciphertext), &ciphertext_length);
    kg_key_destroy(&loaded_dek);
}

KgBoxKeypair *recipient = NULL;
KgNetEnvelope *envelope = NULL;
kg_box_keypair_generate(&recipient);
kg_net_wrap_key(dek, kg_box_public_key(recipient), &envelope);
kg_net_frame_send(socket_fd, envelope);

kg_net_envelope_destroy(&envelope);
kg_box_keypair_destroy(&recipient);
kg_key_destroy(&dek);
kg_key_destroy(&kek);
```

## 文件结构

```text
keyguard/
├── .gitignore           # 忽略本地二进制与构建目录
├── GNUmakefile          # make 入口；根 .gitignore 忽略 Makefile，故使用 GNUmakefile
├── run_checks.sh         # 一键生成 build/check/benchmark/repeat/soak/sanitizer 证据
├── keyguard.h           # 公共 C API
├── keyguard.c           # 守卫密钥、AEAD、磁盘信封、网络密封与帧
├── bench.c              # 基线/受控路径配对基准与 1.2 预算
├── soak.c               # 可配置轮次/时长的持续生命周期压力程序
├── tests/
│   ├── testutil.h       # 临时目录、磁盘递归扫描、/proc/pid/mem 扫描
│   ├── test_basic.c
│   ├── test_zeroize.c
│   ├── test_crash.c
│   ├── test_threads.c
│   └── test_leak.c
└── evidence/            # 本次验证输出（.txt，避免被 *.log 忽略）
```

`run_checks.sh` 会重新执行干净构建、`make check`、9 轮预算基准、30 次 `test_zeroize`、5 次一周浸泡、30 秒压力、ASan/UBSan 和 TSan，并把输出写入 `evidence/`。本次流水线退出码为 0；关键结果包括基准最差比值 `1.008x`、30 秒浸泡完成 `65171` 个周期、30 次零残留扫描和 5 次 168 小时压缩浸泡全部通过。

## 边界与非目标

- KEK/主密钥的最初供给不在本组件内：应由 KMS、硬件安全模块、安全密钥服务或受保护的启动注入提供；组件不把 KEK 写入磁盘。
- 本组件是参考实现和可执行验收样例，不是经过正式安全认证的产品；生产接入前应结合威胁模型、操作系统加固、密钥轮换策略和审计系统评审。
- “连续一周无泄漏”在测试中用 168 个确定性压缩小时覆盖完整轮换与扫描；`soak --seconds=` 可执行真实墙钟压力，但不能替代长期生产审计。
- 外部扫描验证依赖 Linux `/proc/<pid>/mem`、`/proc/<pid>/maps` 和同用户父子 ptrace 权限；这是测试/审计工具，不是生产运行时依赖。
