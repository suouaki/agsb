#!/bin/bash

# =========================
# sing-box 单 Argo 节点保活脚本
# vmess-ws-tls (tunnel only)
# 支持安装时选择临时隧道 / 固定隧道
# =========================

export LANG=en_US.UTF-8
# 定义颜色
re="\033[0m"
red="\033[1;91m"
green="\e[1;32m"
yellow="\e[1;33m"
purple="\e[1;35m"
skyblue="\e[1;36m"
red() { echo -e "\e[1;91m$1\033[0m"; }
green() { echo -e "\e[1;32m$1\033[0m"; }
yellow() { echo -e "\e[1;33m$1\033[0m"; }
purple() { echo -e "\e[1;35m$1\033[0m"; }
skyblue() { echo -e "\e[1;36m$1\033[0m"; }
reading() { read -p "$(red "$1")" "$2"; }

# 兼容日志输出函数
info() { purple "$1"; }
success() { green "$1"; }

# 定义常量
server_name="sing-box"
work_dir="/etc/sing-box"
config_dir="${work_dir}/config.json"
client_dir="${work_dir}/url.txt"
export argo_port=${ARGO_PORT:-8001}
export CFIP=${CFIP:-'cf.877774.xyz'}
export CFPORT=${CFPORT:-'443'}

# 检查是否为root下运行
[[ $EUID -ne 0 ]] && red "请在root用户下运行脚本" && exit 1

# 检查命令是否存在函数
command_exists() {
    command -v "$1" >/dev/null 2>&1
}

# 检查服务状态通用函数
check_service() {
    local service_name=$1
    local service_file=$2

    [[ ! -f "${service_file}" ]] && { red "not installed"; return 2; }

    if command_exists apk; then
        rc-service "${service_name}" status 2>/dev/null | grep -q "started" && green "running" || yellow "not running"
    else
        systemctl is-active "${service_name}" 2>/dev/null | grep -q "^active$" && green "running" || yellow "not running"
    fi
    return $?
}

# 检查sing-box状态
check_singbox() {
    check_service "sing-box" "${work_dir}/${server_name}"
}

# 检查argo状态
check_argo() {
    check_service "argo" "${work_dir}/argo"
}

# 检查nginx状态
check_nginx() {
    command_exists nginx || { red "not installed"; return 2; }
    check_service "nginx" "$(command -v nginx)"
}

# 检查看门狗状态
check_watchdog() {
    if command -v systemctl > /dev/null 2>&1; then
        systemctl is-active sing-box-watchdog >/dev/null 2>&1 && green "running" || yellow "not running"
    elif command -v rc-service > /dev/null 2>&1; then
        rc-service sing-box-watchdog status >/dev/null 2>&1 && green "running" || yellow "not running"
    else
        pgrep -f "watchdog.sh" >/dev/null && green "running" || yellow "not running"
    fi
}

# 根据系统类型安装、卸载依赖
manage_packages() {
    if [ $# -lt 2 ]; then
        red "Unspecified package name or action"
        return 1
    fi

    action=$1
    shift

    for package in "$@"; do
        if [ "$action" == "install" ]; then
            if command_exists "$package"; then
                green "${package} already installed"
                continue
            fi
            yellow "正在安装 ${package}..."
            if command_exists apt; then
                DEBIAN_FRONTEND=noninteractive apt install -y "$package"
            elif command_exists dnf; then
                dnf install -y "$package"
            elif command_exists yum; then
                yum install -y "$package"
            elif command_exists apk; then
                apk update
                apk add "$package"
            else
                red "Unknown system!"
                return 1
            fi
        elif [ "$action" == "uninstall" ]; then
            if ! command_exists "$package"; then
                yellow "${package} is not installed"
                continue
            fi
            yellow "正在卸载 ${package}..."
            if command_exists apt; then
                apt remove -y "$package" && apt autoremove -y
            elif command_exists dnf; then
                dnf remove -y "$package" && dnf autoremove -y
            elif command_exists yum; then
                yum remove -y "$package" && yum autoremove -y
            elif command_exists apk; then
                apk del "$package"
            else
                red "Unknown system!"
                return 1
            fi
        else
            red "Unknown action: $action"
            return 1
        fi
    done

    return 0
}

# 获取ip
get_realip() {
    ip=$(curl -4 -sm 2 ip.sb)
    ipv6() { curl -6 -sm 2 ip.sb; }
    if [ -z "$ip" ]; then
        echo "[$(ipv6)]"
    elif curl -4 -sm 2 http://ipinfo.io/org | grep -qE 'Cloudflare|UnReal|AEZA|Andrei'; then
        echo "[$(ipv6)]"
    else
        resp=$(curl -sm 8 "https://status.eooce.com/api/$ip" | jq -r '.status' 2>/dev/null)
        if [ "$resp" = "Available" ]; then
            echo "$ip"
        else
            v6=$(ipv6)
            [ -n "$v6" ] && echo "[$v6]" || echo "$ip"
        fi
    fi
}

# 处理防火墙
allow_port() {
    has_ufw=0
    has_firewalld=0
    has_iptables=0
    has_ip6tables=0

    command_exists ufw && has_ufw=1
    command_exists firewall-cmd && systemctl is-active firewalld >/dev/null 2>&1 && has_firewalld=1
    command_exists iptables && has_iptables=1
    command_exists ip6tables && has_ip6tables=1

    [ "$has_ufw" -eq 1 ] && ufw --force default allow outgoing >/dev/null 2>&1
    [ "$has_firewalld" -eq 1 ] && firewall-cmd --permanent --zone=public --set-target=ACCEPT >/dev/null 2>&1
    [ "$has_iptables" -eq 1 ] && {
        iptables -C INPUT -i lo -j ACCEPT 2>/dev/null || iptables -I INPUT 3 -i lo -j ACCEPT
        iptables -C INPUT -p icmp -j ACCEPT 2>/dev/null || iptables -I INPUT 4 -p icmp -j ACCEPT
        iptables -P FORWARD DROP 2>/dev/null || true
        iptables -P OUTPUT ACCEPT 2>/dev/null || true
    }
    [ "$has_ip6tables" -eq 1 ] && {
        ip6tables -C INPUT -i lo -j ACCEPT 2>/dev/null || ip6tables -I INPUT 3 -i lo -j ACCEPT
        ip6tables -C INPUT -p icmp -j ACCEPT 2>/dev/null || ip6tables -I INPUT 4 -p icmp -j ACCEPT
        ip6tables -P FORWARD DROP 2>/dev/null || true
        ip6tables -P OUTPUT ACCEPT 2>/dev/null || true
    }

    for rule in "$@"; do
        port=${rule%/*}
        proto=${rule#*/}
        [ "$has_ufw" -eq 1 ] && ufw allow in ${port}/${proto} >/dev/null 2>&1
        [ "$has_firewalld" -eq 1 ] && firewall-cmd --permanent --add-port=${port}/${proto} >/dev/null 2>&1
        [ "$has_iptables" -eq 1 ] && (iptables -C INPUT -p ${proto} --dport ${port} -j ACCEPT 2>/dev/null || iptables -I INPUT 4 -p ${proto} --dport ${port} -j ACCEPT)
        [ "$has_ip6tables" -eq 1 ] && (ip6tables -C INPUT -p ${proto} --dport ${port} -j ACCEPT 2>/dev/null || ip6tables -I INPUT 4 -p ${proto} --dport ${port} -j ACCEPT)
    done

    [ "$has_firewalld" -eq 1 ] && firewall-cmd --reload >/dev/null 2>&1

    if command_exists rc-service 2>/dev/null; then
        mkdir -p /etc/iptables
        [ "$has_iptables" -eq 1 ] && iptables-save > /etc/iptables/rules.v4 2>/dev/null
        [ "$has_ip6tables" -eq 1 ] && ip6tables-save > /etc/iptables/rules.v6 2>/dev/null
    else
        if ! command_exists netfilter-persistent; then
            manage_packages install iptables-persistent >/dev/null 2>&1 || true
            command_exists netfilter-persistent && netfilter-persistent save >/dev/null 2>&1
        elif command_exists service; then
            service iptables save 2>/dev/null
            service ip6tables save 2>/dev/null
        fi
    fi
}

# 安装时交互选择 Argo 隧道模式（临时 / 固定）
select_argo_mode_install() {
    clear
    green "=== 选择 Argo 隧道模式（仅部署单 Argo 节点） ===\n"
    green "1. 临时隧道 (Quick Tunnel，自动生成 trycloudflare.com 域名)"
    skyblue "------------------------------------------------------------"
    green "2. 固定隧道 (Named Tunnel，使用自有域名 + Token 或 TunnelSecret JSON)"
    skyblue "------------------------------------------------------------"
    reading "\n请选择 [1/2] (回车默认 1): " argo_mode_choice
    argo_mode_choice=${argo_mode_choice:-1}

    ARGO_MODE="quick"
    ARGO_FIXED_DOMAIN=""
    ARGO_FIXED_AUTH=""
    ARGO_TUNNEL_ID=""

    if [ "$argo_mode_choice" = "2" ]; then
        yellow "\n固定隧道说明：请确保 Cloudflare 后台该域名的 Public Hostname 指向 http://127.0.0.1:${argo_port}"
        yellow "JSON 凭据可在 f 佬站点获取：${purple}https://fscarmen.cloudflare.now.cc${re}\n"
        while true; do
            reading "请输入固定隧道域名 (如 argo.example.com): " argo_domain
            if [ -n "$argo_domain" ]; then
                break
            fi
            red "固定隧道域名不能为空，请重新输入！"
        done

        while true; do
            reading "请输入固定隧道密钥 (Token 或 TunnelSecret JSON): " argo_auth
            if [[ $argo_auth =~ TunnelSecret ]]; then
                ARGO_MODE="fixed_json"
                ARGO_FIXED_DOMAIN="$argo_domain"
                ARGO_FIXED_AUTH="$argo_auth"
                ARGO_TUNNEL_ID=$(echo "$argo_auth" | jq -r '.TunnelID // empty' 2>/dev/null)
                [ -z "$ARGO_TUNNEL_ID" ] && ARGO_TUNNEL_ID=$(cut -d\" -f12 <<< "$argo_auth")
                break
            elif [[ $argo_auth =~ ^[A-Za-z0-9=._-]{50,}$ ]]; then
                ARGO_MODE="fixed_token"
                ARGO_FIXED_DOMAIN="$argo_domain"
                ARGO_FIXED_AUTH="$argo_auth"
                break
            else
                red "密钥格式无效，请重新输入完整的 Token 或 TunnelSecret JSON！"
            fi
        done
    fi
}

# 写入固定隧道配置文件
write_fixed_tunnel_config() {
    local port=${1:-$argo_port}
    if [ "$ARGO_MODE" = "fixed_json" ]; then
        echo "$ARGO_FIXED_AUTH" > "${work_dir}/tunnel.json"
        cat > "${work_dir}/tunnel.yml" << EOF
tunnel: ${ARGO_TUNNEL_ID}
credentials-file: ${work_dir}/tunnel.json
protocol: http2

ingress:
  - hostname: ${ARGO_FIXED_DOMAIN}
    service: http://127.0.0.1:${port}
    originRequest:
      noTLSVerify: true
  - service: http_status:404
EOF
    fi
}

# 下载并安装 sing-box, cloudflared（仅单 Argo 节点配置）
install_singbox() {
    clear
    purple "正在安装 sing-box 与 Argo 节点中，请稍后..."
    ARCH_RAW=$(uname -m)
    case "${ARCH_RAW}" in
        'x86_64') ARCH='amd64' ;;
        'x86' | 'i686' | 'i386') ARCH='386' ;;
        'aarch64' | 'arm64') ARCH='arm64' ;;
        'armv7l') ARCH='armv7' ;;
        's390x') ARCH='s390x' ;;
        *) red "不支持的架构: ${ARCH_RAW}"; exit 1 ;;
    esac

    [ ! -d "${work_dir}" ] && mkdir -p "${work_dir}" && chmod 777 "${work_dir}"
    curl -sLo "${work_dir}/qrencode" "https://$ARCH.ssss.nyc.mn/qrencode"
    curl -sLo "${work_dir}/sing-box" "https://$ARCH.ssss.nyc.mn/sbx"
    curl -sLo "${work_dir}/argo" "https://$ARCH.ssss.nyc.mn/bot"
    chown root:root "${work_dir}" && chmod +x "${work_dir}/${server_name}" "${work_dir}/argo" "${work_dir}/qrencode"

    nginx_port=${SUB_PORT:-$(shuf -i 10000-60000 -n 1)}
    uuid=$(cat /proc/sys/kernel/random/uuid)
    password=$(< /dev/urandom tr -dc 'A-Za-z0-9' | head -c 24)

    # 保存节点元数据，方便后续管理与查看
    cat > "${work_dir}/meta.env" << EOF
uuid="${uuid}"
password="${password}"
argo_port="${argo_port}"
nginx_port="${nginx_port}"
argo_mode="${ARGO_MODE}"
argo_domain="${ARGO_FIXED_DOMAIN}"
EOF

    allow_port "${nginx_port}/tcp" > /dev/null 2>&1

    # 保存固定隧道凭据与配置（若选择固定隧道）
    if [ "$ARGO_MODE" = "fixed_token" ]; then
        printf '%s\n' "$ARGO_FIXED_AUTH" > "${work_dir}/tunnel.token"
        chmod 600 "${work_dir}/tunnel.token"
    elif [ "$ARGO_MODE" = "fixed_json" ]; then
        write_fixed_tunnel_config "$argo_port"
        chmod 600 "${work_dir}/tunnel.json"
    fi

    dns_strategy=$(ping -c 1 -W 3 8.8.8.8 >/dev/null 2>&1 && echo "prefer_ipv4" || (ping -c 1 -W 3 2001:4860:4860::8888 >/dev/null 2>&1 && echo "prefer_ipv6" || echo "prefer_ipv4"))

    # 仅保留单个 vmess-ws 回源入站，移除多余三协议与 WireGuard
    cat > "${config_dir}" << EOF
{
  "log": {
    "disabled": false,
    "level": "error",
    "output": "$work_dir/sb.log",
    "timestamp": true
  },
  "dns": {
    "servers": [
      {
        "tag": "local",
        "address": "local",
        "strategy": "$dns_strategy"
      }
    ]
  },
  "ntp": {
    "enabled": true,
    "server": "time.apple.com",
    "server_port": 123,
    "interval": "30m"
  },
  "inbounds": [
    {
      "type": "vmess",
      "tag": "vmess-ws",
      "listen": "127.0.0.1",
      "listen_port": ${argo_port},
      "users": [
        {
          "uuid": "$uuid"
        }
      ],
      "transport": {
        "type": "ws",
        "path": "/vmess-argo",
        "early_data_header_name": "Sec-WebSocket-Protocol"
      }
    }
  ],
  "outbounds": [
    {
      "type": "direct",
      "tag": "direct"
    }
  ],
  "route": {
    "final": "direct"
  }
}
EOF
}

# 添加进程保活看门狗服务
add_watchdog_service() {
    info "添加进程保活看门狗服务..."
    mkdir -p /var/log/sing-box

    cat > /etc/sing-box/watchdog.sh << EOF
#!/bin/bash
# Sing-box 单 Argo 节点进程保活看门狗脚本

INTERVAL=30
MAX_RETRIES=3
ARGO_PORT=${argo_port}
LOG_FILE="/var/log/sing-box/watchdog.log"

log() {
    echo "\$(date '+%Y-%m-%d %H:%M:%S') - \$1" >> "\$LOG_FILE"
}

check_singbox() {
    if ! pgrep -x "sing-box" > /dev/null; then
        return 1
    fi
    if command -v ss >/dev/null 2>&1; then
        ss -tln 2>/dev/null | grep -q ":\${ARGO_PORT} " || return 1
    elif command -v netstat >/dev/null 2>&1; then
        netstat -tln 2>/dev/null | grep -q ":\${ARGO_PORT} " || return 1
    fi
    return 0
}

check_argo() {
    if ! pgrep -f "cloudflared" > /dev/null && ! pgrep -f "/etc/sing-box/argo" > /dev/null; then
        return 1
    fi
    return 0
}

restart_singbox() {
    log "尝试重启 Sing-box 服务..."
    if command -v systemctl > /dev/null 2>&1; then
        systemctl restart sing-box
    elif command -v rc-service > /dev/null 2>&1; then
        rc-service sing-box restart
    else
        pkill -9 sing-box
        sleep 2
        /etc/sing-box/sing-box run -c /etc/sing-box/config.json &
    fi
    sleep 3
}

restart_argo() {
    log "尝试重启 Argo 服务..."
    if command -v systemctl > /dev/null 2>&1; then
        systemctl restart argo
    elif command -v rc-service > /dev/null 2>&1; then
        rc-service argo restart
    else
        pkill -f "/etc/sing-box/argo"
        sleep 2
        if [ -f /etc/sing-box/tunnel.json ] && [ -f /etc/sing-box/tunnel.yml ]; then
            /etc/sing-box/argo tunnel --edge-ip-version auto --config /etc/sing-box/tunnel.yml run > /etc/sing-box/argo.log 2>&1 &
        elif [ -f /etc/sing-box/tunnel.token ]; then
            TOKEN=\$(cat /etc/sing-box/tunnel.token)
            /etc/sing-box/argo tunnel --edge-ip-version auto --no-autoupdate --protocol http2 run --token "\$TOKEN" > /etc/sing-box/argo.log 2>&1 &
        else
            /etc/sing-box/argo tunnel --url "http://127.0.0.1:\${ARGO_PORT}" --no-autoupdate --edge-ip-version auto --protocol http2 > /etc/sing-box/argo.log 2>&1 &
        fi
    fi
    sleep 3
}

main() {
    log "Sing-box 单 Argo 看门狗服务启动"
    local singbox_retry=0
    local argo_retry=0

    while true; do
        if check_singbox; then
            if [ \$singbox_retry -gt 0 ]; then
                log "Sing-box 服务恢复正常"
                singbox_retry=0
            fi
        else
            singbox_retry=\$((singbox_retry + 1))
            log "Sing-box 服务异常，重启尝试 (\$singbox_retry/\$MAX_RETRIES)"
            restart_singbox
            check_singbox && singbox_retry=0
        fi

        if check_argo; then
            if [ \$argo_retry -gt 0 ]; then
                log "Argo 服务恢复正常"
                argo_retry=0
            fi
        else
            argo_retry=\$((argo_retry + 1))
            log "Argo 服务异常，重启尝试 (\$argo_retry/\$MAX_RETRIES)"
            restart_argo
            check_argo && argo_retry=0
        fi

        if [ \$singbox_retry -ge \$MAX_RETRIES ] || [ \$argo_retry -ge \$MAX_RETRIES ]; then
            log "达到最大重试次数，暂停监控 60 秒"
            sleep 60
            singbox_retry=0
            argo_retry=0
        fi

        sleep \$INTERVAL
    done
}

trap "log '看门狗服务停止'; exit 0" TERM INT
main
EOF

    chmod +x /etc/sing-box/watchdog.sh

    if command -v systemctl > /dev/null 2>&1; then
        cat > /etc/systemd/system/sing-box-watchdog.service << EOF
[Unit]
Description=Sing-box Watchdog Service
After=network.target sing-box.service argo.service
Wants=sing-box.service argo.service

[Service]
Type=simple
User=root
ExecStart=/etc/sing-box/watchdog.sh
Restart=always
RestartSec=10
LimitNOFILE=65536
MemoryLimit=32M
CPUQuota=20%

[Install]
WantedBy=multi-user.target
EOF
        systemctl daemon-reload
        systemctl enable sing-box-watchdog
        systemctl start sing-box-watchdog
    elif command -v rc-service > /dev/null 2>&1; then
        cat > /etc/init.d/sing-box-watchdog << 'EOF'
#!/sbin/openrc-run

name="sing-box-watchdog"
description="Sing-box Watchdog Service"
command="/etc/sing-box/watchdog.sh"
command_background=true
pidfile="/var/run/sing-box-watchdog.pid"

depend() {
    after sing-box argo
    need net
}

start_pre() {
    checkpath --directory --mode 755 /var/log/sing-box
}
EOF
        chmod +x /etc/init.d/sing-box-watchdog
        rc-update add sing-box-watchdog default
        rc-service sing-box-watchdog start
    fi

    success "进程保活看门狗服务已安装"
}

# 内存优化配置
optimize_memory() {
    info "应用内存优化配置..."

    if ! grep -q "Memory optimization for sing-box" /etc/sysctl.conf 2>/dev/null; then
        cat >> /etc/sysctl.conf << EOF
# Memory optimization for sing-box
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.ipv4.tcp_rmem = 4096 87380 16777216
net.ipv4.tcp_wmem = 4096 16384 16777216
net.ipv4.tcp_fin_timeout = 30
net.ipv4.tcp_tw_reuse = 1
vm.swappiness = 10
EOF
    fi

    sysctl -p >/dev/null 2>&1

    if [ -f "$config_dir" ] && command -v jq > /dev/null 2>&1; then
        jq '.log.level = "error"' "$config_dir" > "$config_dir.tmp" && mv "$config_dir.tmp" "$config_dir"
    fi

    success "内存优化完成"
}

# 生成 Argo 启动命令
get_argo_exec_cmd() {
    if [ "$ARGO_MODE" = "fixed_json" ] && [ -f "${work_dir}/tunnel.yml" ]; then
        echo "/etc/sing-box/argo tunnel --edge-ip-version auto --config ${work_dir}/tunnel.yml run > ${work_dir}/argo.log 2>&1"
    elif [ "$ARGO_MODE" = "fixed_token" ] && [ -f "${work_dir}/tunnel.token" ]; then
        local token
        token=$(cat "${work_dir}/tunnel.token")
        echo "/etc/sing-box/argo tunnel --edge-ip-version auto --no-autoupdate --protocol http2 run --token ${token} > ${work_dir}/argo.log 2>&1"
    else
        echo "/etc/sing-box/argo tunnel --url http://127.0.0.1:${argo_port} --no-autoupdate --edge-ip-version auto --protocol http2 > ${work_dir}/argo.log 2>&1"
    fi
}

# debian/ubuntu/centos 守护进程
main_systemd_services() {
    local argo_cmd
    argo_cmd=$(get_argo_exec_cmd)

    cat > /etc/systemd/system/sing-box.service << EOF
[Unit]
Description=sing-box service
Documentation=https://sing-box.sagernet.org
After=network.target nss-lookup.target

[Service]
User=root
WorkingDirectory=/etc/sing-box
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
ExecStart=/etc/sing-box/sing-box run -c /etc/sing-box/config.json
ExecReload=/bin/kill -HUP \$MAINPID
Restart=always
RestartSec=5
StartLimitInterval=60
StartLimitBurst=5
LimitNOFILE=infinity
MemoryLimit=128M
CPUQuota=50%

[Install]
WantedBy=multi-user.target
EOF

    cat > /etc/systemd/system/argo.service << EOF
[Unit]
Description=Cloudflare Tunnel
After=network.target

[Service]
Type=simple
NoNewPrivileges=yes
TimeoutStartSec=0
ExecStart=/bin/sh -c "${argo_cmd}"
Restart=always
RestartSec=5
StartLimitInterval=60
StartLimitBurst=3
LimitNOFILE=65536
MemoryLimit=64M
CPUQuota=30%

[Install]
WantedBy=multi-user.target
EOF

    if [ -f /etc/centos-release ]; then
        yum install -y chrony
        systemctl start chronyd
        systemctl enable chronyd
        chronyc -a makestep
        yum update -y ca-certificates
        bash -c 'echo "0 0" > /proc/sys/net/ipv4/ping_group_range'
    fi
    systemctl daemon-reload
    systemctl enable sing-box
    systemctl start sing-box
    systemctl enable argo
    systemctl start argo
}

# 适配 alpine 守护进程
alpine_openrc_services() {
    local argo_cmd
    argo_cmd=$(get_argo_exec_cmd)

    cat > /etc/init.d/sing-box << 'EOF'
#!/sbin/openrc-run

description="sing-box service"
command="/etc/sing-box/sing-box"
command_args="run -c /etc/sing-box/config.json"
command_background=true
pidfile="/var/run/sing-box.pid"
EOF

    cat > /etc/init.d/argo << EOF
#!/sbin/openrc-run

description="Cloudflare Tunnel"
command="/bin/sh"
command_args="-c '${argo_cmd}'"
command_background=true
pidfile="/var/run/argo.pid"
EOF

    chmod +x /etc/init.d/sing-box
    chmod +x /etc/init.d/argo

    rc-update add sing-box default > /dev/null 2>&1
    rc-update add argo default > /dev/null 2>&1
}

# 生成单 Argo 节点和订阅链接
get_info() {
    yellow "\nip检测中,请稍等...\n"
    server_ip=$(get_realip)
    clear
    isp=$(curl -s --max-time 2 https://speed.cloudflare.com/meta | awk -F\" '{print $26"-"$18}' | sed -e 's/ /_/g' || echo "vps")

    if [ "$ARGO_MODE" = "fixed_token" ] || [ "$ARGO_MODE" = "fixed_json" ]; then
        argodomain="$ARGO_FIXED_DOMAIN"
        green "\nArgo固定域名：${purple}${argodomain}${re}\n"
    else
        if [ -f "${work_dir}/argo.log" ]; then
            for i in {1..5}; do
                purple "第 $i 次尝试获取ArgoDomain中..."
                argodomain=$(sed -n 's|.*https://\([^/]*trycloudflare\.com\).*|\1|p' "${work_dir}/argo.log" | tail -n 1)
                [ -n "$argodomain" ] && break
                sleep 2
            done
        else
            restart_argo
            sleep 6
            argodomain=$(sed -n 's|.*https://\([^/]*trycloudflare\.com\).*|\1|p' "${work_dir}/argo.log" | tail -n 1)
        fi
        green "\nArgo临时域名：${purple}${argodomain}${re}\n"
    fi

    VMESS="{ \"v\": \"2\", \"ps\": \"${isp}-argo\", \"add\": \"${CFIP}\", \"port\": \"${CFPORT}\", \"id\": \"${uuid}\", \"aid\": \"0\", \"scy\": \"none\", \"net\": \"ws\", \"type\": \"none\", \"host\": \"${argodomain}\", \"path\": \"/vmess-argo?ed=2560\", \"tls\": \"tls\", \"sni\": \"${argodomain}\", \"alpn\": \"\", \"fp\": \"firefox\", \"allowlnsecure\": \"false\"}"

    cat > "${work_dir}/url.txt" << EOF
vmess://$(echo "$VMESS" | base64 -w0)
EOF

    echo ""
    while IFS= read -r line; do echo -e "${purple}$line"; done < "${work_dir}/url.txt"
    base64 -w0 "${work_dir}/url.txt" > "${work_dir}/sub.txt"
    chmod 644 "${work_dir}/sub.txt"
    green "\n订阅链接：http://${server_ip}:${nginx_port}/${password}\n"
    [ -x "$work_dir/qrencode" ] && "$work_dir/qrencode" "http://${server_ip}:${nginx_port}/${password}"
}

# nginx 订阅配置
add_nginx_conf() {
    if ! command_exists nginx; then
        red "nginx未安装,无法配置订阅服务"
        return 1
    else
        manage_service "nginx" "stop" > /dev/null 2>&1
        pkill nginx > /dev/null 2>&1
    fi

    mkdir -p /etc/nginx/conf.d
    [[ -f "/etc/nginx/conf.d/sing-box.conf" ]] && cp /etc/nginx/conf.d/sing-box.conf /etc/nginx/conf.d/sing-box.conf.bak.sb

    cat > /etc/nginx/conf.d/sing-box.conf << EOF
server {
    listen $nginx_port;
    listen [::]:$nginx_port;
    server_name _;

    add_header X-Frame-Options DENY;
    add_header X-Content-Type-Options nosniff;
    add_header X-XSS-Protection "1; mode=block";

    location = /$password {
        alias /etc/sing-box/sub.txt;
        default_type 'text/plain; charset=utf-8';
        add_header Cache-Control "no-cache, no-store, must-revalidate";
        add_header Pragma "no-cache";
        add_header Expires "0";
    }

    location / {
        return 404;
    }

    location ~ /\. {
        deny all;
        access_log off;
        log_not_found off;
    }
}
EOF

    if [ -f "/etc/nginx/nginx.conf" ]; then
        cp /etc/nginx/nginx.conf /etc/nginx/nginx.conf.bak.sb > /dev/null 2>&1
        if ! grep -q "include.*conf.d" /etc/nginx/nginx.conf; then
            http_end_line=$(grep -n "^}" /etc/nginx/nginx.conf | tail -1 | cut -d: -f1)
            if [ -n "$http_end_line" ]; then
                sed -i "${http_end_line}i \    include /etc/nginx/conf.d/*.conf;" /etc/nginx/nginx.conf > /dev/null 2>&1
            fi
        fi
    else
        cat > /etc/nginx/nginx.conf << EOF
user nginx;
worker_processes auto;
error_log /var/log/nginx/error.log;
pid /run/nginx.pid;

events {
    worker_connections 1024;
}

http {
    include       /etc/nginx/mime.types;
    default_type  application/octet-stream;
    sendfile        on;
    keepalive_timeout  65;
    include /etc/nginx/conf.d/*.conf;
}
EOF
    fi

    if nginx -t > /dev/null 2>&1; then
        nginx -s reload > /dev/null 2>&1 || start_nginx > /dev/null 2>&1
        green "nginx订阅配置已加载"
    else
        yellow "nginx配置失败,订阅不可用,但不影响节点使用"
    fi
}

# 通用服务管理函数
manage_service() {
    local service_name="$1"
    local action="$2"

    [ -z "$service_name" ] || [ -z "$action" ] && { red "缺少服务名或操作参数\n"; return 1; }
    local status
    status=$(check_service "$service_name" 2>/dev/null)

    case "$action" in
        "start")
            [ "$status" == "running" ] && { yellow "${service_name} 正在运行\n"; return 0; }
            [ "$status" == "not installed" ] && { yellow "${service_name} 尚未安装!\n"; return 1; }
            if command_exists rc-service; then rc-service "$service_name" start; else systemctl daemon-reload && systemctl start "$service_name"; fi
            ;;
        "stop")
            [ "$status" == "not installed" ] && { yellow "${service_name} 尚未安装！\n"; return 2; }
            [ "$status" == "not running" ] && { yellow "${service_name} 未运行\n"; return 1; }
            if command_exists rc-service; then rc-service "$service_name" stop; else systemctl stop "$service_name"; fi
            ;;
        "restart")
            [ "$status" == "not installed" ] && { yellow "${service_name} 尚未安装！\n"; return 1; }
            if command_exists rc-service; then rc-service "$service_name" restart; else systemctl daemon-reload && systemctl restart "$service_name"; fi
            ;;
        *) red "无效的操作: $action\n"; return 1 ;;
    esac
}

start_singbox() { manage_service "sing-box" "start"; }
stop_singbox() { manage_service "sing-box" "stop"; }
restart_singbox() { manage_service "sing-box" "restart"; }
start_argo() { manage_service "argo" "start"; }
stop_argo() { manage_service "argo" "stop"; }
restart_argo() { manage_service "argo" "restart"; }
start_nginx() { manage_service "nginx" "start"; }
restart_nginx() { manage_service "nginx" "restart"; }

# 看门狗服务管理
manage_watchdog() {
    clear
    green "=== 进程保活看门狗管理 ===\n"
    green "看门狗状态: $(check_watchdog)\n"
    green "1. 启动看门狗服务"
    green "2. 停止看门狗服务"
    green "3. 重启看门狗服务"
    green "4. 查看看门狗日志"
    green "5. 内存优化配置"
    purple "0. 返回主菜单"
    reading "\n请输入选择: " choice
    case "${choice}" in
        1) command -v systemctl >/dev/null 2>&1 && systemctl start sing-box-watchdog || rc-service sing-box-watchdog start ;;
        2) command -v systemctl >/dev/null 2>&1 && systemctl stop sing-box-watchdog || rc-service sing-box-watchdog stop ;;
        3) command -v systemctl >/dev/null 2>&1 && systemctl restart sing-box-watchdog || rc-service sing-box-watchdog restart ;;
        4) [ -f "/var/log/sing-box/watchdog.log" ] && tail -20 /var/log/sing-box/watchdog.log || yellow "日志不存在" ;;
        5) optimize_memory ;;
        0) return ;;
        *) red "无效的选项！" ;;
    esac
}

# 卸载 sing-box
uninstall_singbox() {
    reading "确定要卸载 sing-box 单 Argo 节点吗? (y/n): " choice
    case "${choice}" in
        y|Y)
            if command_exists rc-service; then
                rc-service sing-box stop 2>/dev/null || true
                rc-service argo stop 2>/dev/null || true
                rc-service sing-box-watchdog stop 2>/dev/null || true
                rm -f /etc/init.d/sing-box /etc/init.d/argo /etc/init.d/sing-box-watchdog
                rc-update del sing-box default 2>/dev/null || true
                rc-update del argo default 2>/dev/null || true
                rc-update del sing-box-watchdog default 2>/dev/null || true
            else
                systemctl stop "${server_name}" argo sing-box-watchdog 2>/dev/null || true
                systemctl disable "${server_name}" argo sing-box-watchdog 2>/dev/null || true
                systemctl daemon-reload || true
            fi
            rm -rf "${work_dir}" /etc/systemd/system/sing-box.service /etc/systemd/system/argo.service /etc/systemd/system/sing-box-watchdog.service /etc/nginx/conf.d/sing-box.conf /var/log/sing-box
            green "\nsing-box 单 Argo 节点卸载成功\n" && exit 0
            ;;
        *) purple "已取消卸载操作\n" ;;
    esac
}

# 创建快捷指令
create_shortcut() {
    cat > "$work_dir/sb.sh" << EOF
#!/usr/bin/env bash
bash <(curl -Ls https://raw.githubusercontent.com/suouaki/agsb/main/sing-box.sh) \$1
EOF
    chmod +x "$work_dir/sb.sh"
    ln -sf "$work_dir/sb.sh" /usr/bin/sb
    [ -s /usr/bin/sb ] && green "\n快捷指令 sb 创建成功\n" || red "\n快捷指令创建失败\n"
}

change_hosts() {
    sh -c 'echo "0 0" > /proc/sys/net/ipv4/ping_group_range'
    sed -i '1s/.*/127.0.0.1   localhost/' /etc/hosts
    sed -i '2s/.*/::1         localhost/' /etc/hosts
}

# 变更配置（仅保留单 Argo 节点相关项）
change_config() {
    check_singbox >/dev/null 2>&1
    [ $? -eq 2 ] && { yellow "sing-box 尚未安装！"; sleep 1; return; }

    clear
    green "=== 修改单 Argo 节点配置 ===\n"
    green "1. 修改本地回源端口"
    green "2. 修改UUID"
    green "3. 修改vmess-argo优选域名"
    purple "0. 返回主菜单"
    reading "请输入选择: " choice
    case "${choice}" in
        1)
            reading "\n请输入新的本地回源端口 (默认 8001): " new_port
            new_port=${new_port:-8001}
            jq --argjson p "$new_port" '.inbounds[0].listen_port = $p' "$config_dir" > "$config_dir.tmp" && mv "$config_dir.tmp" "$config_dir"
            if [ -f "${work_dir}/tunnel.yml" ]; then
                sed -i "s/127.0.0.1:[0-9]\+/127.0.0.1:${new_port}/g; s/localhost:[0-9]\+/127.0.0.1:${new_port}/g" "${work_dir}/tunnel.yml"
            fi
            argo_port="$new_port"
            sed -i "s/^argo_port=.*/argo_port=\"${new_port}\"/" "${work_dir}/meta.env" 2>/dev/null || true
            if command_exists rc-service; then alpine_openrc_services; else main_systemd_services; fi
            restart_singbox
            green "\n本地回源端口已修改为 ${new_port}\n"
            ;;
        2)
            reading "\n请输入新的UUID (留空随机): " new_uuid
            [ -z "$new_uuid" ] && new_uuid=$(cat /proc/sys/kernel/random/uuid)
            jq --arg u "$new_uuid" '.inbounds[0].users[0].uuid = $u' "$config_dir" > "$config_dir.tmp" && mv "$config_dir.tmp" "$config_dir"
            sed -i "s/^uuid=.*/uuid=\"${new_uuid}\"/" "${work_dir}/meta.env" 2>/dev/null || true
            restart_singbox
            vmess_url=$(grep -o 'vmess://[^ ]*' "$client_dir")
            decoded=$(echo "${vmess_url#vmess://}" | base64 --decode 2>/dev/null)
            updated=$(echo "$decoded" | jq --arg u "$new_uuid" '.id = $u' | base64 -w0)
            echo "vmess://${updated}" > "$client_dir"
            base64 -w0 "$client_dir" > "${work_dir}/sub.txt"
            green "\nUUID 已更新为 ${new_uuid}\n"
            ;;
        3) change_cfip ;;
        0) return ;;
        *) red "无效的选项！" ;;
    esac
}

# Argo 管理
manage_argo() {
    clear
    green "=== Argo 隧道管理 ===\n"
    green "Argo当前状态: $(check_argo)\n"
    green "1. 启动Argo服务"
    green "2. 停止Argo服务"
    green "3. 重启Argo服务"
    green "4. 切换/更新为固定隧道"
    green "5. 切换回Argo临时隧道"
    green "6. 重新获取Argo临时域名"
    purple "0. 返回主菜单"
    reading "\n请输入选择: " choice
    case "${choice}" in
        1) start_argo ;;
        2) stop_argo ;;
        3) restart_argo ;;
        4)
            reading "\n请输入固定隧道域名: " argo_domain
            reading "请输入固定隧道密钥(Token 或 TunnelSecret JSON): " argo_auth
            ARGO_FIXED_DOMAIN="$argo_domain"
            ARGO_FIXED_AUTH="$argo_auth"
            if [[ $argo_auth =~ TunnelSecret ]]; then
                ARGO_MODE="fixed_json"
                ARGO_TUNNEL_ID=$(echo "$argo_auth" | jq -r '.TunnelID // empty' 2>/dev/null)
                [ -z "$ARGO_TUNNEL_ID" ] && ARGO_TUNNEL_ID=$(cut -d\" -f12 <<< "$argo_auth")
                rm -f "${work_dir}/tunnel.token"
                write_fixed_tunnel_config "$argo_port"
            else
                ARGO_MODE="fixed_token"
                rm -f "${work_dir}/tunnel.yml" "${work_dir}/tunnel.json"
                printf '%s\n' "$argo_auth" > "${work_dir}/tunnel.token"
                chmod 600 "${work_dir}/tunnel.token"
            fi
            if command_exists rc-service; then alpine_openrc_services; else main_systemd_services; fi
            restart_argo
            ArgoDomain="$argo_domain"
            change_argo_domain
            ;;
        5)
            ARGO_MODE="quick"
            ARGO_FIXED_DOMAIN=""
            rm -f "${work_dir}/tunnel.yml" "${work_dir}/tunnel.json" "${work_dir}/tunnel.token"
            if command_exists rc-service; then alpine_openrc_services; else main_systemd_services; fi
            get_quick_tunnel
            change_argo_domain
            ;;
        6)
            if [ -f "${work_dir}/tunnel.yml" ] || [ -f "${work_dir}/tunnel.token" ]; then
                yellow "当前使用固定隧道，无法获取临时隧道"
            else
                get_quick_tunnel
                change_argo_domain
            fi
            ;;
        0) return ;;
        *) red "无效的选项！" ;;
    esac
}

get_quick_tunnel() {
    restart_argo
    yellow "获取临时argo域名中，请稍等...\n"
    sleep 3
    if [ -f /etc/sing-box/argo.log ]; then
        for i in {1..5}; do
            purple "第 $i 次尝试获取ArgoDomain中..."
            get_argodomain=$(sed -n 's|.*https://\([^/]*trycloudflare\.com\).*|\1|p' "/etc/sing-box/argo.log" | tail -n 1)
            [ -n "$get_argodomain" ] && break
            sleep 2
        done
    fi
    ArgoDomain=$get_argodomain
    green "ArgoDomain：${purple}${ArgoDomain}${re}\n"
}

change_argo_domain() {
    [ -z "$ArgoDomain" ] && return
    vmess_url=$(grep -o 'vmess://[^ ]*' "$client_dir")
    decoded_vmess=$(echo "${vmess_url#vmess://}" | base64 --decode 2>/dev/null)
    updated_vmess=$(echo "$decoded_vmess" | jq --arg d "$ArgoDomain" '.host = $d | .sni = $d' | base64 -w0)
    echo "vmess://${updated_vmess}" > "$client_dir"
    base64 -w0 "$client_dir" > "${work_dir}/sub.txt"
    green "vmess-argo 节点域名已更新为：${purple}${ArgoDomain}${re}\n"
}

check_nodes() {
    [ -f "${work_dir}/url.txt" ] && cat "${work_dir}/url.txt" || yellow "暂无节点信息"
}

change_cfip() {
    clear
    yellow "修改vmess-argo优选域名\n"
    reading "请输入优选域名或 IP:端口 (默认 cf.090227.xyz:443): " cfip_input
    cfip_input=${cfip_input:-"cf.090227.xyz"}
    if [[ "$cfip_input" =~ : ]]; then
        cfip=$(echo "$cfip_input" | cut -d':' -f1)
        cfport=$(echo "$cfip_input" | cut -d':' -f2)
    else
        cfip="$cfip_input"
        cfport="443"
    fi
    vmess_url=$(grep -o 'vmess://[^ ]*' "$client_dir")
    decoded=$(echo "${vmess_url#vmess://}" | base64 --decode 2>/dev/null)
    updated=$(echo "$decoded" | jq --arg add "$cfip" --argjson port "$cfport" '.add = $add | .port = $port' | base64 -w0)
    echo "vmess://${updated}" > "$client_dir"
    base64 -w0 "$client_dir" > "${work_dir}/sub.txt"
    green "\n优选地址已更新为 ${cfip}:${cfport}\n"
}

disable_open_sub() {
    yellow "请直接在 /etc/nginx/conf.d/sing-box.conf 中管理订阅端口与路径。"
}

manage_singbox() {
    clear
    green "=== sing-box 管理 ===\n"
    green "1. 启动  2. 停止  3. 重启  0. 返回"
    reading "请选择: " choice
    case "$choice" in
        1) start_singbox ;;
        2) stop_singbox ;;
        3) restart_singbox ;;
        0) return ;;
    esac
}

menu() {
    singbox_status=$(check_singbox 2>/dev/null)
    nginx_status=$(check_nginx 2>/dev/null)
    argo_status=$(check_argo 2>/dev/null)
    watchdog_status=$(check_watchdog)

    clear
    purple "=== sing-box 单 Argo 保活脚本 ===\n"
    purple "---Argo 状态: ${argo_status}"
    purple "--Nginx 状态: ${nginx_status}"
    purple "singbox 状态: ${singbox_status}"
    purple "看门狗状态: ${watchdog_status}\n"
    green "1. 安装单 Argo 节点 (可选固定隧道)"
    red "2. 卸载"
    green "3. sing-box 管理"
    green "4. Argo 隧道管理"
    green "5. 看门狗管理"
    green "6. 查看节点信息"
    green "7. 修改节点配置"
    green "8. 管理节点订阅"
    purple "9. ssh综合工具箱"
    red "0. 退出脚本"
    reading "请输入选择(0-9): " choice
    echo ""
}

trap 'red "已取消操作"; exit' INT

while true; do
    menu
    case "${choice}" in
        1)
            check_singbox &>/dev/null
            if [ $? -eq 0 ]; then
                yellow "sing-box 已经安装！\n"
            else
                select_argo_mode_install
                manage_packages install nginx jq tar openssl lsof coreutils
                install_singbox
                if command_exists systemctl; then
                    main_systemd_services
                elif command_exists rc-update; then
                    alpine_openrc_services
                    change_hosts
                    rc-service sing-box restart
                    rc-service argo restart
                else
                    echo "Unsupported init system"
                    exit 1
                fi
                sleep 5
                get_info
                add_nginx_conf
                create_shortcut
                add_watchdog_service
                optimize_memory
                green "\n✅ 单 Argo 节点安装完成！\n"
            fi
            ;;
        2) uninstall_singbox ;;
        3) manage_singbox ;;
        4) manage_argo ;;
        5) manage_watchdog ;;
        6) check_nodes ;;
        7) change_config ;;
        8) disable_open_sub ;;
        9) clear; bash <(curl -Ls ssh_tool.eooce.com) ;;
        0) exit 0 ;;
        *) red "无效的选项，请输入 0 到 9" ;;
    esac
    read -n 1 -s -r -p $'\033[1;91m按任意键返回...\033[0m'
done
