# zte-g7611v2-firmware-cracking

中兴 G7611V2 / G7611AV2（固件 V3.0.6P2T2）固件解包与 Web/OSGi 服务面分析用的配套脚本。
全部脚本都是独立命令行工具，目标地址、账号、密钥一律通过参数传入，不写死任何设备信息。

## 环境

- Python 3.8+
- `pycryptodome`（`cfg_all.py`、`web_ftp_enable.py`、`ftp_dec_test.py`、`ntlm_check.py`）
- `jawa`（仅 `jdis.py` 反汇编 Java 字节码时需要：`pip install jawa`）

```bash
pip install -r requirements.txt
```

## 目录

| 文件 | 用途 |
| --- | --- |
| `scripts/extract_jffs2.py` | 从整片 NAND dump 中解析 JFFS2 rootfs2（默认 `0x4c60000–0x71a0000`） |
| `scripts/cfg_all.py` | 解密 `etc/db_default_*.xml` 共 39 份默认配置容器 |
| `scripts/sqfs_extract.py` | 解包 SquashFS（osgi1/osgi2 分区） |
| `scripts/jdis.py` | 反汇编 jar 内的 Java 类 |
| `scripts/web_ftp_enable.py` | 通过管理员 Web 表单开启 FTP 并读取状态 |
| `scripts/ftp_dec_test.py` | 用 `/proc/csp/verdate` 前 16 字节解密 `ftp_password.log` |
| `scripts/ntlm_check.py` | 计算 Samba NT hash |
| `scripts/osgi_http_probe.py` | 探测 8080 / 5080 / 9278 的 HTTP 入口 |
| `scripts/appcore_apifunc_test.py` | 调用 `/appcore/apiFunction/<domain>/<Service>` |
| `scripts/web_user_pages.py` | 以普通用户登录并抓取页面 |
| `data/pubkey.pem` | Web 表单加密用的 RSA 公钥（从 Web JS 提取） |

## 典型流程

### 1. 解包 rootfs2

```bash
python scripts/extract_jffs2.py --src mtd0-whole.bin --out out/rootfs2
```

### 2. 解密默认配置

```bash
python scripts/cfg_all.py --rootfs out/rootfs2 --out out/cfg_plain
```

### 3. 解包 OSGi 分区

```bash
python scripts/sqfs_extract.py out/rootfs-osgi1.sqfs out/osgi1_py
python scripts/sqfs_extract.py out/rootfs-osgi2.sqfs out/osgi2_py
```

### 4. 反汇编 appcore

```bash
python scripts/jdis.py out/osgi1_py/bundle/com.chinamobile.smartgateway.appcore.default.jar \
    com/chinamobile/smartgateway/appcore/osgi/a/a
```

### 5. 探测 HTTP 服务面

```bash
python scripts/osgi_http_probe.py --host 192.168.1.1
```

### 6. 调用 appcore servlet

先取 `secretKey` 与网关 MAC：

```bash
curl -s http://192.168.1.1:8080/appcore/servletPermission
```

再调用：

```bash
python scripts/appcore_apifunc_test.py --host 192.168.1.1 \
    --mac 54:78:F0:20:0D:48 --sn ZTEGDC1C0486 \
    --key 6453E16C31E78527DA0A57FF65319B93
```

任意服务方法：

```bash
python scripts/appcore_apifunc_test.py --host 192.168.1.1 \
    --mac 54:78:F0:20:0D:48 --sn ZTEGDC1C0486 \
    --key 6453E16C31E78527DA0A57FF65319B93 \
    --domain lanservices --service WlanSecretQueryService \
    --method getWLANSSIDPassword --args '[1]'
```

### 7. Web 侧操作

```bash
# 管理员登录并开启 FTP
python scripts/web_ftp_enable.py --host 192.168.1.1 \
    --admin-user CMCCAdmin --admin-pass 'aDm8H%MdA' \
    --ftp-user useradmin --ftp-pass 'FtpTest12345' --pubkey data/pubkey.pem

# 普通用户登录并抓页面
python scripts/web_user_pages.py --host 192.168.1.1 --user user --pass 'X22fK%e5'
```

## 说明

- `mtd0-whole.bin`、`rootfs-osgi1.sqfs` 等镜像文件需从对应设备的固件或分区备份中取得，本仓库不包含。
- 脚本中的 MAC、序列号、密钥、密码示例只对测试机有效，换设备时以实际读回值为准。
- `extract_jffs2.py` 的默认起止偏移只适用于 256 MiB SPI-NAND 的 G7611AV2/G7611V2 布局；其他容量请用 `--start/--end` 指定。
