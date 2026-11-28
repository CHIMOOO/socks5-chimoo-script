#!/usr/bin/env bash
set -euo pipefail
umask 077
# 部署方式：--all = SOCKS5 + VLESS（已有 SOCKS5 的只补上 VLESS），--socks5，--vless；不带时交互选择。
MODE=''
MENU=1
YES=0
for arg in "$@"; do
    case $arg in
        --all) MODE=all ;;
        --socks5) MODE=socks5 ;;
        --vless) MODE=vless ;;
        --yes) YES=1 ;;
        --no-menu) MENU=0 ;;
        *) echo "未知参数：$arg（可用：--all / --socks5 / --vless / --yes / --no-menu）"; exit 1 ;;
    esac
done
[[ ${EUID} -eq 0 ]] || { echo '请使用 sudo bash install.sh'; exit 1; }
command -v systemctl >/dev/null || { echo '需要使用 systemd 的 Debian/Ubuntu 服务器'; exit 1; }
[[ -d /run/systemd/system ]] || { echo 'systemd 未运行，不能安装服务'; exit 1; }
SOURCE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
for f in cm.py common.py monitor.py vless.py; do
    [[ -f "$SOURCE/$f" ]] || { echo "缺少 $f，请上传整个目录或使用 dist/cm-install.sh"; exit 1; }
done

if ! command -v python3 >/dev/null || ! command -v curl >/dev/null || ! command -v ip >/dev/null || ! command -v ss >/dev/null; then
    command -v apt-get >/dev/null || { echo '请先安装 python3、curl、ca-certificates、iproute2'; exit 1; }
    apt-get update
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3 curl ca-certificates iproute2
fi
python3 -c 'import sys; assert sys.version_info >= (3,9), "需要 Python 3.9+"'
python3 -m py_compile "$SOURCE/cm.py" "$SOURCE/common.py" "$SOURCE/monitor.py" "$SOURCE/vless.py"
# 旧版 cm-socks 面板（CHIMOOO/cm-socks）也叫 cm，用同一份 /etc/gost-auto/config.json：备份后接管。
LEGACY_CM=0
if [[ -e /usr/local/bin/cm ]] && ! grep -q '/opt/cm/cm.py' /usr/local/bin/cm; then
    if grep -q 'CHIMOOO/cm-socks' /usr/local/bin/cm; then
        LEGACY_CM=1
        echo '检测到旧版 cm-socks 面板：沿用 /etc/gost-auto 里的代理，旧的 cm 备份后由新面板接管。'
    else
        echo '/usr/local/bin/cm 已属于其他程序，未覆盖'
        exit 1
    fi
fi

# Keep the previous application files if an in-place installation fails.
WORK=$(mktemp -d)
PREVIOUS=0
MONITOR_WAS_ACTIVE=0
if [[ -d /opt/cm ]]; then
    cp -a /opt/cm "$WORK/cm"
    PREVIOUS=1
fi
if systemctl is-active --quiet cm-monitor; then MONITOR_WAS_ACTIVE=1; fi
if [[ -f /etc/systemd/system/cm-monitor.service ]]; then
    cp -p /etc/systemd/system/cm-monitor.service "$WORK/cm-monitor.service"
fi
cleanup() { rm -rf -- "$WORK"; }
rollback() {
    systemctl stop cm-monitor >/dev/null 2>&1 || true
    if [[ $PREVIOUS == 1 ]]; then
        cp -a "$WORK/cm/." /opt/cm/
    fi
    if [[ -f "$WORK/cm-monitor.service" ]]; then
        cp -p "$WORK/cm-monitor.service" /etc/systemd/system/cm-monitor.service
    fi
    systemctl daemon-reload || true
    if [[ $MONITOR_WAS_ACTIVE == 1 ]]; then systemctl start cm-monitor || true; fi
    echo '安装失败。GOST 配置修改阶段会自动恢复；请保留上方错误信息。' >&2
}
trap cleanup EXIT
trap rollback ERR
systemctl stop cm-monitor >/dev/null 2>&1 || true
install -d -m 755 /opt/cm
install -d -m 700 /etc/cm /var/lib/cm
install -m 644 "$SOURCE/cm.py" "$SOURCE/common.py" "$SOURCE/monitor.py" "$SOURCE/vless.py" /opt/cm/
cat > /etc/systemd/system/cm-monitor.service <<'UNIT'
[Unit]
Description=CM GOST monthly traffic and read-only query
After=network.target gost.service

[Service]
ExecStart=/usr/bin/python3 /opt/cm/monitor.py
Restart=on-failure
RestartSec=5
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=/var/lib/cm
CapabilityBoundingSet=
MemoryAccounting=yes
CPUAccounting=yes

[Install]
WantedBy=multi-user.target
UNIT
chmod 644 /etc/systemd/system/cm-monitor.service
systemctl daemon-reload
python3 /opt/cm/cm.py init
if [[ $LEGACY_CM == 1 ]]; then
    LEGACY_BACKUP=/etc/cm/backups/cm-socks-$(date +%Y%m%d-%H%M%S)
    install -d -m 700 /etc/cm/backups
    install -m 700 /usr/local/bin/cm "$LEGACY_BACKUP"
    echo "旧的 cm-socks 面板已备份到 $LEGACY_BACKUP"
fi
cat > /usr/local/bin/cm <<'CLI'
#!/bin/sh
exec /usr/bin/python3 /opt/cm/cm.py "$@"
CLI
chmod 755 /usr/local/bin/cm
trap - ERR
echo '安装完成：cm 打开面板，cm --help 查看命令。'
if [[ -z $MODE && $MENU == 1 && -r /dev/tty ]]; then
    echo '部署方式：'
    echo ' 1. 一键部署：SOCKS5 + VLESS（已有 SOCKS5 的只补上 VLESS）'
    echo ' 2. 只部署 SOCKS5'
    echo ' 3. 只部署 VLESS（SOCKS5 只在本机监听，对外只有 VLESS）'
    echo ' 0. 先不部署，打开面板'
    read -r -p '请选择 [1]：' CHOICE < /dev/tty || CHOICE=0
    case ${CHOICE:-1} in
        1) MODE=all ;;
        2) MODE=socks5 ;;
        3) MODE=vless ;;
        *) MODE='' ;;
    esac
fi
if [[ -n $MODE ]]; then
    ARGS=(deploy --mode "$MODE")
    if [[ $YES == 1 ]]; then ARGS+=(--yes); fi
    if [[ -r /dev/tty ]]; then
        /usr/local/bin/cm "${ARGS[@]}" < /dev/tty
    else
        /usr/local/bin/cm "${ARGS[@]}"
    fi
    echo '部署完成。以后输入 cm 打开面板；cm vless links 再看 VLESS 链接。'
elif [[ $MENU == 1 && -r /dev/tty ]]; then
    /usr/local/bin/cm < /dev/tty
fi
