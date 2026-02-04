# VPN-Go

一个高性能的加密代理隧道，使用 Go 语言从零构建。

## 特性

- **现代加密**: 支持 ChaCha20-Poly1305 和 AES-256-GCM (AEAD)
- **安全密钥交换**: RSA 非对称加密保护会话密钥
- **高效协议**: 自定义二进制协议，支持会话多路复用
- **SOCKS5 代理**: 客户端提供标准 SOCKS5 接口
- **远程 DNS**: 域名在服务端解析，有效防止 DNS 污染
- **跨平台**: 支持 Windows、Linux、macOS

## 架构

```
┌─────────────┐     加密隧道           ┌─────────────┐     明文连接      ┌─────────────┐
│   客户端     │ ══════════════════════►│   服务端     │ ═════════════════►│   目标站点   │
│  (SOCKS5)   │   ChaCha20/AES-GCM     │   (代理)    │                   │  (Internet) │
└─────────────┘                        └─────────────┘                   └─────────────┘
```

## 项目结构

```
vpn-go/
├── cmd/
│   ├── server/          # 服务端入口
│   ├── client/          # 客户端入口
│   └── gentoken/        # Token 生成工具
├── internal/
│   ├── crypto/          # 加密模块
│   │   ├── aead.go      # AEAD 接口抽象
│   │   ├── chacha20.go  # ChaCha20-Poly1305 实现
│   │   ├── aes.go       # AES-256-GCM 实现
│   │   └── rsa.go       # RSA 密钥操作
│   ├── protocol/        # 协议层
│   │   ├── frame.go     # 帧编解码
│   │   ├── message.go   # 消息类型定义
│   │   ├── multiplexer.go # 会话多路复用
│   │   └── pb/          # Protobuf 生成代码
│   ├── proxy/           # 代理实现
│   │   ├── server.go    # 服务端
│   │   └── client.go    # 客户端 (SOCKS5)
│   ├── token/           # Token 认证
│   └── config/          # 配置管理
├── proto/               # Protobuf 定义
├── configs/             # 配置文件示例
├── Makefile
└── README.md
```

## 快速开始

### 编译

```bash
# 编译所有组件
make build

# 单独编译
make build-server
make build-client
```

### 运行服务端

```bash
./bin/server -config configs/server.yaml
```

### 运行客户端

```bash
./bin/client -config configs/client.yaml
```

### 配置说明

**服务端 (`configs/server.yaml`)**:
```yaml
listen: ":45777"
log_level: "info"
```

**客户端 (`configs/client.yaml`)**:
```yaml
server: "your-server:45777"
local: ":1080"
token_file: "token.bin"
public_key_file: "server_pub.der"
crypto_type: 1  # 1=ChaCha20, 2=AES-GCM
```

## 协议设计

### 帧格式

所有数据通过加密帧传输，格式如下：

```
┌─────────────┬──────────────┬────────────────────────────────┐
│ 长度 (4B)   │ Nonce (12B)  │ 密文 + 认证标签 (16B)           │
│ Big Endian  │   随机生成    │                                │
└─────────────┴──────────────┴────────────────────────────────┘
```

### 消息类型

| 类型 | 名称 | 说明 |
|------|------|------|
| 1 | NEW | 新建连接请求 |
| 2 | KEEP | 数据传输 |
| 3 | CLOSE | 关闭连接 |

### 握手流程

```
┌─────────┬────────────┬──────────────┬───────────┬────────────┬────────────────────┐
│ 版本    │ Token长度   │ 加密Token    │ 加密类型   │ 密钥长度    │ RSA加密的会话密钥   │
│ (1B)    │ (2B, BE)   │ (变长)       │ (1B)      │ (2B, BE)   │ (变长)             │
└─────────┴────────────┴──────────────┴───────────┴────────────┴────────────────────┘
```

## 加密算法

| 类型 | 算法 | Nonce | 认证标签 |
|------|------|-------|----------|
| 1 | ChaCha20-Poly1305 | 12 字节 | 16 字节 |
| 2 | AES-256-GCM | 12 字节 | 16 字节 |

- 所有多字节整数使用 **Big Endian** 字节序
- 会话密钥为 256 位 (32 字节)
- Nonce 每次加密随机生成，确保语义安全

## 测试

```bash
# 运行所有测试
make test

# 带竞态检测
make test-race
```

## 跨平台编译

```bash
# Windows
make build-windows

# Linux
make build-linux

# macOS
make build-darwin
```

## 依赖

- Go 1.21+
- `golang.org/x/crypto` - ChaCha20-Poly1305 实现
- `google.golang.org/protobuf` - Protocol Buffers

## 安全说明

1. **会话密钥**: 每次连接生成随机 256 位密钥，通过 RSA 加密传输
2. **AEAD 加密**: 使用认证加密，防止篡改和重放攻击
3. **远程 DNS**: 域名在服务端解析，避免本地 DNS 污染

## 许可证

MIT License
