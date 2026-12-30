#!/usr/bin/env bash
# vps-stealth-init: Debian/Ubuntu VPS 隐身加固与运维交互菜单脚本
# 运行方式:
#   直接运行进入中文交互菜单: bash vps-init.sh
#   支持一键拉取运行:         bash <(curl -fsSL https://raw.githubusercontent.com/a1195992737/Firewall/main/vps-init.sh)
#   也兼容无交互命令行参数:   bash vps-init.sh --allow-ip 47.76.142.39,89.185.26.73 --ssh-port 55555

set -euo pipefail

SCRIPT_VERSION="1.4.2"
DEFAULT_REPO="a1195992737/Firewall"
DEFAULT_BRANCH="main"
DEFAULT_UPDATE_URL="https://raw.githubusercontent.com/${DEFAULT_REPO}/${DEFAULT_BRANCH}/vps-init.sh"
UPDATE_URL="${DEFAULT_UPDATE_URL}"
INSTALL_PATH="/usr/local/bin/vps-init"
SHORTCUT_PATH="/usr/local/bin/fw"
STATE_FILE="/etc/vps-stealth-init.conf"
NOTES_FILE="/etc/vps-stealth-notes.tsv"
PORTS_FILE="/etc/vps-stealth-ports.tsv"

# Defaults
SSH_PORT=""
ZRAM_SIZE="1G"
ENABLE_ZRAM=1
ENABLE_BBR=1
ONLY_FIREWALL=0
CLEAN_LEGACY_IPTABLES=1
ALLOW_IPS=""
ALLOW_ASNS=""
ASN_PORTS="all"
AUTO_ADD_CURRENT_IP=1
CONFIRM_ROLLBACK_SEC=0
DRY_RUN=0

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
DIM='\033[2m'
NC='\033[0m'

log()  { echo -e "${CYAN}[INFO]${NC} $*"; }
ok()   { echo -e "${GREEN}[OK]${NC} $*"; }
warn() { echo -e "${YELLOW}[WARN]${NC} $*"; }
err()  { echo -e "${RED}[ERR]${NC} $*" >&2; }

tty_read() {
    local __var="$1"
    local __prompt="$2"
    local __val=""
    if [[ -t 0 ]]; then
        read -r -p "${__prompt}" __val || exit 0
    elif (: </dev/tty) 2>/dev/null; then
        read -r -p "${__prompt}" __val </dev/tty || exit 0
    else
        read -r -p "${__prompt}" __val || exit 0
    fi
    printf -v "${__var}" '%s' "${__val}"
}

pause_key() {
    echo ""
    local _dummy=""
    tty_read _dummy "按回车键返回菜单..."
}

require_root() {
    if [[ "${EUID}" -ne 0 ]]; then
        err "请使用 root 权限运行（例如: sudo bash $0）。"
        exit 1
    fi
}

check_os() {
    if [[ ! -f /etc/os-release ]]; then
        err "不支持的系统：未找到 /etc/os-release。"
        exit 1
    fi
    # shellcheck disable=SC1091
    source /etc/os-release
    if [[ "${ID:-}" != "debian" && "${ID:-}" != "ubuntu" ]]; then
        warn "本脚本已在 Debian 12/13 和 Ubuntu 22.04/24.04 验证，当前系统: ${PRETTY_NAME:-unknown}"
    fi
}

ensure_packages() {
    local pkgs=("$@")
    local missing=()
    for p in "${pkgs[@]}"; do
        if ! dpkg -s "$p" >/dev/null 2>&1; then
            missing+=("$p")
        fi
    done
    if [[ ${#missing[@]} -gt 0 ]]; then
        log "正在安装依赖包: ${missing[*]}"
        export DEBIAN_FRONTEND=noninteractive
        apt-get update -qq
        apt-get install -y "${missing[@]}"
    fi
}

current_ssh_ip() {
    if [[ -n "${SSH_CLIENT:-}" ]]; then
        awk '{print $1}' <<<"${SSH_CLIENT}"
    fi
}

normalize_csv() {
    echo "$1" | sed 's/，/,/g; s/[[:space:]]\+/,/g; s/,\+/,/g; s/^,//; s/,$//' | awk -F',' '{
        out=""
        for (i=1; i<=NF; i++) {
            if ($i != "" && !seen[$i]++) {
                out = (out ? out "," : "") $i
            }
        }
        print out
    }'
}

get_ip_note() {
    local target="$1"
    [[ -f "${NOTES_FILE}" ]] || return 0
    awk -F'\t' -v ip="${target}" '$1 == ip { note=substr($0, length($1)+2) } END { if (note != "") print note }' "${NOTES_FILE}"
}

set_ip_note() {
    local target="$1"
    local raw_note="$2"
    local clean_note
    clean_note="$(printf '%s' "${raw_note}" | tr '\r\n\t' '   ' | sed 's/^ *//; s/ *$//')"
    local tmp_notes
    tmp_notes="$(mktemp /tmp/vps-notes.XXXXXX)"
    if [[ -f "${NOTES_FILE}" ]]; then
        awk -F'\t' -v ip="${target}" '$1 != ip { print }' "${NOTES_FILE}" > "${tmp_notes}"
    fi
    if [[ -n "${clean_note}" ]]; then
        printf '%s\t%s\n' "${target}" "${clean_note}" >> "${tmp_notes}"
    fi
    mv -f "${tmp_notes}" "${NOTES_FILE}"
    chmod 600 "${NOTES_FILE}"
}

del_ip_note() {
    set_ip_note "$1" ""
}

validate_port_spec() {
    local spec
    spec="$(normalize_csv "$1" | tr '[:upper:]' '[:lower:]')"
    [[ -z "${spec}" || "${spec}" == "all" || "${spec}" == "*" ]] && return 0
    local toks=()
    IFS=',' read -ra toks <<<"${spec}"
    for tok in "${toks[@]}"; do
        local p="${tok}"
        if [[ "${tok}" == tcp:* || "${tok}" == udp:* ]]; then
            p="${tok#*:}"
        fi
        if ! [[ "${p}" =~ ^[0-9]+$ ]] || (( p < 1 || p > 65535 )); then
            return 1
        fi
    done
    return 0
}

port_spec_allows_tcp() {
    local spec="$1"
    local port="$2"
    spec="$(normalize_csv "${spec}" | tr '[:upper:]' '[:lower:]')"
    [[ -z "${spec}" || "${spec}" == "all" || "${spec}" == "*" ]] && return 0
    local toks=()
    IFS=',' read -ra toks <<<"${spec}"
    for tok in "${toks[@]}"; do
        if [[ "${tok}" == "${port}" || "${tok}" == "tcp:${port}" ]]; then
            return 0
        fi
    done
    return 1
}

get_ip_ports() {
    local target="$1"
    if [[ ! -f "${PORTS_FILE}" ]]; then
        echo "all"
        return 0
    fi
    local val
    val="$(awk -F'\t' -v ip="${target}" '$1 == ip { v=$2 } END { if (v != "") print v }' "${PORTS_FILE}")"
    echo "${val:-all}"
}

set_ip_ports() {
    local target="$1"
    local raw_spec="$2"
    local clean_spec
    clean_spec="$(normalize_csv "${raw_spec}" | tr '[:upper:]' '[:lower:]')"
    [[ -z "${clean_spec}" || "${clean_spec}" == "*" ]] && clean_spec="all"
    local tmp_ports
    tmp_ports="$(mktemp /tmp/vps-ports.XXXXXX)"
    if [[ -f "${PORTS_FILE}" ]]; then
        awk -F'\t' -v ip="${target}" '$1 != ip { print }' "${PORTS_FILE}" > "${tmp_ports}"
    fi
    if [[ "${clean_spec}" != "all" ]]; then
        printf '%s\t%s\n' "${target}" "${clean_spec}" >> "${tmp_ports}"
    fi
    mv -f "${tmp_ports}" "${PORTS_FILE}"
    chmod 600 "${PORTS_FILE}"
}

del_ip_ports() {
    set_ip_ports "$1" "all"
}

merge_port_spec() {
    # Usage: merge_port_spec "<current_spec>" "<expr>"
    # expr supports: +41253,udp:443 (append) | -35222 (remove) | 35222,41253 (overwrite) | all
    CUR_SPEC_ENV="$1" EXPR_ENV="$2" python3 - <<'PYEOF'
import os, sys

cur_raw = (os.environ.get("CUR_SPEC_ENV") or "all").strip().lower()
expr_raw = (os.environ.get("EXPR_ENV") or "").strip().lower()
expr_raw = expr_raw.replace("，", ",")

mode = "set"
if expr_raw.startswith("+"):
    mode = "add"
    expr_raw = expr_raw[1:].strip()
elif expr_raw.startswith("-"):
    mode = "del"
    expr_raw = expr_raw[1:].strip()

def parse_ports(s):
    s = (s or "").strip().lower()
    if s in ("", "all", "*"):
        return None
    tcp, udp = set(), set()
    for tok in [t.strip() for t in s.replace(" ", ",").split(",") if t.strip()]:
        if tok.startswith("tcp:"):
            p = int(tok[4:])
            if not (1 <= p <= 65535):
                raise ValueError(tok)
            tcp.add(p)
        elif tok.startswith("udp:"):
            p = int(tok[4:])
            if not (1 <= p <= 65535):
                raise ValueError(tok)
            udp.add(p)
        else:
            p = int(tok)
            if not (1 <= p <= 65535):
                raise ValueError(tok)
            tcp.add(p)
    return (tcp, udp)

def fmt_ports(pair):
    if pair is None:
        return "all"
    tcp, udp = pair
    parts = [str(p) for p in sorted(tcp)] + [f"udp:{p}" for p in sorted(udp)]
    return ",".join(parts)

try:
    cur = parse_ports(cur_raw)
    delta = parse_ports(expr_raw)
except Exception:
    sys.exit(2)

if mode == "set":
    print(fmt_ports(delta))
elif mode == "add":
    if cur is None or delta is None:
        print("all")
    else:
        print(fmt_ports((cur[0] | delta[0], cur[1] | delta[1])))
elif mode == "del":
    if cur is None:
        sys.exit(3)
    if delta is None:
        sys.exit(4)
    res = (cur[0] - delta[0], cur[1] - delta[1])
    if not res[0] and not res[1]:
        sys.exit(4)
    print(fmt_ports(res))
PYEOF
}

resolve_ip_selection() {
    local raw="$1"
    shift
    local arr=("$@")
    local count=${#arr[@]}
    local norm
    norm="$(normalize_csv "${raw}")"
    [[ -z "${norm}" ]] && return 0

    local norm_lower
    norm_lower="$(printf '%s' "${norm}" | tr '[:upper:]' '[:lower:]')"
    if [[ "${norm_lower}" == "all" || "${norm_lower}" == "*" ]]; then
        printf '%s\n' "${arr[@]}"
        return 0
    fi

    local toks=() picked=()
    IFS=',' read -ra toks <<<"${norm}"
    local tok i a b found item
    for tok in "${toks[@]}"; do
        if [[ "${tok}" =~ ^([0-9]+)-([0-9]+)$ ]]; then
            a="${BASH_REMATCH[1]}"
            b="${BASH_REMATCH[2]}"
            if (( a > b )); then
                local tmp="${a}"; a="${b}"; b="${tmp}"
            fi
            for (( i = a; i <= b; i++ )); do
                if (( i >= 1 && i <= count )); then
                    picked+=("${arr[$((i - 1))]}")
                fi
            done
        elif [[ "${tok}" =~ ^[0-9]+$ ]]; then
            if (( tok >= 1 && tok <= count )); then
                picked+=("${arr[$((tok - 1))]}")
            else
                warn "编号超出范围: ${tok}（已忽略）" >&2
            fi
        else
            found=0
            for item in "${arr[@]}"; do
                if [[ "${item}" == "${tok}" ]]; then
                    picked+=("${item}")
                    found=1
                    break
                fi
            done
            if [[ "${found}" -eq 0 ]]; then
                warn "未在列表中找到: ${tok}（已忽略）" >&2
            fi
        fi
    done

    if [[ ${#picked[@]} -gt 0 ]]; then
        printf '%s\n' "${picked[@]}" | awk '!seen[$0]++'
    fi
}

print_whitelist_table() {
    local title="${1:-固定白名单}"
    if [[ -z "${ALLOW_IPS}" ]]; then
        echo -e "  ${title}: ${DIM}(未设置)${NC}"
        return 0
    fi
    local ip_arr=()
    IFS=',' read -ra ip_arr <<<"${ALLOW_IPS}"
    local cur_ip
    cur_ip="$(current_ssh_ip)"
    echo -e "  ${title} (共 ${BOLD}${#ip_arr[@]}${NC} 条):"
    local idx=1
    for item in "${ip_arr[@]}"; do
        local note pspec ptag tag=""
        note="$(get_ip_note "${item}")"
        pspec="$(get_ip_ports "${item}")"
        if [[ "${pspec}" == "all" ]]; then
            ptag="${DIM}[全端口]${NC}"
        else
            ptag="${YELLOW}[端口: ${pspec}]${NC}"
        fi
        [[ -n "${cur_ip}" && "${item}" == "${cur_ip}" ]] && tag=" ${GREEN}[当前SSH]${NC}"
        printf "    %b%2d.%b %-20s" "${GREEN}" "${idx}" "${NC}" "${item}"
        if [[ -n "${note}" ]]; then
            echo -e " ${ptag}${tag}  ${CYAN}# ${note}${NC}"
        else
            echo -e " ${ptag}${tag}"
        fi
        idx=$((idx + 1))
    done
}

load_saved_state() {
    if [[ -f "${STATE_FILE}" ]]; then
        # shellcheck disable=SC1090
        source "${STATE_FILE}"
        return
    fi
    # Fallback: parse existing /etc/nftables.conf if present
    if [[ -f /etc/nftables.conf ]] && command -v python3 >/dev/null 2>&1; then
        local parsed
        parsed="$(python3 - <<'PYEOF' 2>/dev/null || true
import re
try:
    txt = open("/etc/nftables.conf", "r", encoding="utf-8").read()
except Exception:
    raise SystemExit(0)

ips = []
m = re.search(r"set\s+whitelist_v4\s*\{[^}]*elements\s*=\s*\{([^}]*)\}", txt, re.S)
if m:
    ips = [x.strip() for x in m.group(1).split(",") if x.strip()]

asns = sorted(set(re.findall(r"set\s+asn_(\d+)_v4\b", txt)))
asns = [f"AS{a}" for a in asns]

ports = "all"
pm = re.search(r"@asn_\d+_v4\s+(tcp|udp)\s+dport\s+(\{[^}]+\}|\d+)", txt)
if pm:
    proto = pm.group(1)
    pstr = pm.group(2).strip("{} ").replace(" ", "")
    if proto == "tcp":
        ports = pstr
    else:
        ports = ",".join(f"udp:{p}" for p in pstr.split(",") if p)

print(f"ALLOW_IPS={','.join(ips)}")
print(f"ALLOW_ASNS={','.join(asns)}")
print(f"ASN_PORTS={ports}")
PYEOF
)"
        if [[ -n "${parsed}" ]]; then
            eval "${parsed}"
        fi
    fi
}

save_state() {
    cat <<EOF > "${STATE_FILE}"
# Saved by vps-stealth-init
ALLOW_IPS="${ALLOW_IPS}"
ALLOW_ASNS="${ALLOW_ASNS}"
ASN_PORTS="${ASN_PORTS}"
UPDATE_URL="${UPDATE_URL}"
EOF
    chmod 600 "${STATE_FILE}"
}

fetch_latest_script() {
    local dst="$1"
    local url="${UPDATE_URL:-${DEFAULT_UPDATE_URL}}"
    local fetch_url="${url}?_t=$(date +%s)"
    local latest_sha=""

    if [[ "${url}" == "${DEFAULT_UPDATE_URL}" ]]; then
        latest_sha="$(curl -fsSL --connect-timeout 10 --max-time 15 \
            -H "Accept: application/vnd.github+json" \
            "https://api.github.com/repos/${DEFAULT_REPO}/commits/${DEFAULT_BRANCH}" 2>/dev/null \
            | python3 -c 'import sys,json; print(json.load(sys.stdin).get("sha",""))' 2>/dev/null || true)"
        if [[ "${latest_sha}" =~ ^[0-9a-f]{40}$ ]]; then
            fetch_url="https://raw.githubusercontent.com/${DEFAULT_REPO}/${latest_sha}/vps-init.sh"
            log "已定位最新提交: ${latest_sha:0:10}（绕过 CDN 缓存）"
        fi
    fi

    if ! curl -fsSL --connect-timeout 15 --max-time 30 -H "Cache-Control: no-cache" "${fetch_url}" -o "${dst}"; then
        return 1
    fi
    sed -i 's/\r$//' "${dst}"
    if ! head -n 1 "${dst}" | grep -qE '^#!/usr/bin/env bash|^#!/bin/bash'; then
        return 2
    fi
    if ! bash -n "${dst}"; then
        return 3
    fi
    return 0
}

ensure_shortcut() {
    # Ensure /usr/local/bin/vps-init and short alias /usr/local/bin/fw exist
    if [[ ! -x "${INSTALL_PATH}" ]]; then
        if [[ -f "$0" && "$0" != /dev/fd/* && "$0" != /proc/self/fd/* ]]; then
            local src_real
            src_real="$(readlink -f "$0")"
            if [[ "${src_real}" != "${INSTALL_PATH}" ]]; then
                cp -f "${src_real}" "${INSTALL_PATH}"
                chmod 755 "${INSTALL_PATH}"
            fi
        elif command -v curl >/dev/null 2>&1; then
            local tmp_inst
            tmp_inst="$(mktemp /tmp/vps-init-inst.XXXXXX)"
            if fetch_latest_script "${tmp_inst}" >/dev/null 2>&1; then
                chmod 755 "${tmp_inst}"
                mv -f "${tmp_inst}" "${INSTALL_PATH}"
            else
                rm -f "${tmp_inst}"
            fi
        fi
    fi

    if [[ -x "${INSTALL_PATH}" && ! -L "${SHORTCUT_PATH}" && ! -e "${SHORTCUT_PATH}" ]]; then
        ln -sf "${INSTALL_PATH}" "${SHORTCUT_PATH}"
    fi
}

self_update() {
    ensure_packages curl
    load_saved_state

    echo ""
    echo -e "${BOLD}>>> 检查并更新脚本（当前版本: v${SCRIPT_VERSION}）${NC}"
    local url="${UPDATE_URL:-${DEFAULT_UPDATE_URL}}"
    echo -e "  更新源: ${CYAN}${url}${NC}"

    local tmp_file
    tmp_file="$(mktemp /tmp/vps-init-update.XXXXXX)"
    log "正在从 GitHub 下载最新脚本..."
    local rc=0
    fetch_latest_script "${tmp_file}" || rc=$?
    if [[ "${rc}" -eq 1 ]]; then
        rm -f "${tmp_file}"
        err "下载失败，请检查网络或确认 GitHub 地址正确。"
        return 1
    elif [[ "${rc}" -eq 2 ]]; then
        rm -f "${tmp_file}"
        err "下载的内容不是有效的 Bash 脚本（可能地址 404 或返回了 HTML），已中止更新。"
        return 1
    elif [[ "${rc}" -eq 3 ]]; then
        rm -f "${tmp_file}"
        err "新脚本语法校验未通过，已中止更新。"
        return 1
    fi

    local new_ver
    new_ver="$(awk -F'"' '/^SCRIPT_VERSION=/{v=$2} END{print (v?v:"unknown")}' "${tmp_file}" 2>/dev/null)"

    if [[ -f "${INSTALL_PATH}" ]]; then
        local old_sha new_sha
        old_sha="$(sha256sum "${INSTALL_PATH}" | awk '{print $1}')"
        new_sha="$(sha256sum "${tmp_file}" | awk '{print $1}')"
        if [[ "${old_sha}" == "${new_sha}" ]]; then
            rm -f "${tmp_file}"
            ln -sf "${INSTALL_PATH}" "${SHORTCUT_PATH}"
            ok "当前已是最新版本 (v${SCRIPT_VERSION})，无需更新。"
            return 0
        fi
    fi

    chmod 755 "${tmp_file}"
    mv -f "${tmp_file}" "${INSTALL_PATH}"
    ln -sf "${INSTALL_PATH}" "${SHORTCUT_PATH}"

    if [[ -f "$0" && "$0" != /dev/fd/* && "$0" != /proc/self/fd/* ]]; then
        local self_real
        self_real="$(readlink -f "$0")"
        if [[ "${self_real}" != "${INSTALL_PATH}" ]]; then
            cp -f "${INSTALL_PATH}" "${self_real}"
            chmod 755 "${self_real}"
        fi
    fi

    ok "更新成功: v${SCRIPT_VERSION} -> v${new_ver}，正在重新加载新版本..."
    sleep 1
    exec "${INSTALL_PATH}"
}

uninstall_self() {
    echo ""
    echo -e "${BOLD}${RED}>>> 卸载本脚本 / 还原配置${NC}"
    echo "  1. 仅卸载脚本与快捷命令（删除 fw / vps-init 与状态文件，保留防火墙、ZRAM、BBR 和 SSH 端口）"
    echo "  2. 卸载脚本并关闭/清空 nftables 防火墙（放行所有端口，保留 ZRAM、BBR 和 SSH 端口）"
    echo "  3. 彻底卸载并还原防火墙 + ZRAM + BBR 配置（SSH 端口保持不变以防断连）"
    echo "  0. 返回主菜单"
    echo ""
    local ch="" confirm=""
    tty_read ch "请选择 [0-3]: "
    case "${ch}" in
        0|"") return 0 ;;
        1|2|3) ;;
        *) warn "无效选项。"; return 0 ;;
    esac

    tty_read confirm "确认执行卸载选项 ${ch}? [y/N]: "
    if [[ ! "${confirm}" =~ ^[Yy]$ ]]; then
        warn "已取消卸载。"
        return 0
    fi

    if [[ "${ch}" -eq 2 || "${ch}" -eq 3 ]]; then
        log "正在停止并禁用 nftables，清空防火墙规则..."
        systemctl stop nftables 2>/dev/null || true
        systemctl disable nftables 2>/dev/null || true
        if command -v nft >/dev/null 2>&1; then
            nft flush ruleset 2>/dev/null || true
        fi
        cat <<'EOF' > /etc/nftables.conf
#!/usr/sbin/nft -f

flush ruleset

table inet filter {
    chain input {
        type filter hook input priority filter;
    }
    chain forward {
        type filter hook forward priority filter;
    }
    chain output {
        type filter hook output priority filter;
    }
}
EOF
        ok "nftables 已关闭并还原为空白默认配置。"
    fi

    if [[ "${ch}" -eq 3 ]]; then
        log "正在移除 ZRAM 服务与 BBR 配置..."
        systemctl stop zram-swap.service 2>/dev/null || true
        systemctl disable zram-swap.service 2>/dev/null || true
        rm -f /etc/systemd/system/zram-swap.service
        systemctl daemon-reload
        for d in /dev/zram*; do
            if [[ -b "$d" ]]; then
                swapoff "$d" 2>/dev/null || true
                zramctl --reset "$d" 2>/dev/null || true
            fi
        done
        rm -f /etc/modules-load.d/bbr.conf /etc/sysctl.d/99-bbr.conf
        sysctl --system >/dev/null 2>&1 || true
        ok "ZRAM 与 BBR 配置已移除（SSH 端口保持不变，原配置备份位于 /etc/ssh/sshd_config.bak.vps-init）。"
    fi

    log "正在删除脚本、快捷命令与状态文件..."
    local self_real=""
    if [[ -f "$0" && "$0" != /dev/fd/* && "$0" != /proc/self/fd/* ]]; then
        self_real="$(readlink -f "$0")"
    fi
    rm -f "${SHORTCUT_PATH}" "${INSTALL_PATH}" "${STATE_FILE}" "${NOTES_FILE}" "${PORTS_FILE}" /tmp/nftables.conf.bak.vps-init
    if [[ -n "${self_real}" && -f "${self_real}" ]]; then
        rm -f "${self_real}"
    fi
    ok "卸载完成，再见！"
    exit 0
}

configure_bbr() {
    log "正在开启 TCP BBR + FQ..."
    modprobe tcp_bbr
    modprobe sch_fq

    cat <<'EOF' > /etc/modules-load.d/bbr.conf
tcp_bbr
sch_fq
EOF

    cat <<'EOF' > /etc/sysctl.d/99-bbr.conf
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
EOF

    sysctl --system >/dev/null
    ok "BBR + FQ 已启用: $(sysctl -n net.ipv4.tcp_congestion_control) / $(sysctl -n net.core.default_qdisc)"
}

configure_zram() {
    log "正在配置 ZRAM 交换空间 (${ZRAM_SIZE})..."
    modprobe zram

    systemctl stop zram-swap.service 2>/dev/null || true
    for d in /dev/zram*; do
        if [[ -b "$d" ]]; then
            swapoff "$d" 2>/dev/null || true
            zramctl --reset "$d" 2>/dev/null || true
        fi
    done

    cat <<EOF > /etc/systemd/system/zram-swap.service
[Unit]
Description=Configure ${ZRAM_SIZE} ZRAM swap device
After=local-fs.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c 'modprobe zram && dev=\$(zramctl --find --size ${ZRAM_SIZE} --algorithm zstd 2>/dev/null || zramctl --find --size ${ZRAM_SIZE} --algorithm lz4) && mkswap "\$dev" && swapon -p 100 "\$dev"'
ExecStop=/bin/sh -c 'for d in /dev/zram*; do [ -b "\$d" ] && swapoff "\$d" 2>/dev/null || true; [ -b "\$d" ] && zramctl --reset "\$d" 2>/dev/null || true; done'

[Install]
WantedBy=multi-user.target
EOF

    systemctl daemon-reload
    systemctl disable zram-swap.service 2>/dev/null || true
    systemctl enable --now zram-swap.service
    ok "ZRAM (${ZRAM_SIZE}) 已启用并设为开机自启。"
    zramctl || true
}

configure_ssh_port() {
    local port="$1"
    if ! [[ "$port" =~ ^[0-9]+$ ]] || (( port < 1 || port > 65535 )); then
        err "无效端口: $port（应为 1-65535）"
        return 1
    fi

    log "正在将 SSH 端口修改为 ${port}..."
    cp -a /etc/ssh/sshd_config /etc/ssh/sshd_config.bak.vps-init

    if grep -qE '^[#[:space:]]*Port[[:space:]]+' /etc/ssh/sshd_config; then
        sed -i -E "0,/^[#[:space:]]*Port[[:space:]]+.*/s//Port ${port}/" /etc/ssh/sshd_config
    else
        printf '\nPort %s\n' "${port}" >> /etc/ssh/sshd_config
    fi

    if systemctl is-active --quiet ssh.socket 2>/dev/null; then
        mkdir -p /etc/systemd/system/ssh.socket.d
        cat <<EOF > /etc/systemd/system/ssh.socket.d/override.conf
[Socket]
ListenStream=
ListenStream=${port}
EOF
        systemctl daemon-reload
        sshd -t
        systemctl restart ssh.socket
    else
        sshd -t
        systemctl restart ssh 2>/dev/null || systemctl restart sshd
    fi

    ok "SSH 已监听新端口 ${port}（原配置备份: /etc/ssh/sshd_config.bak.vps-init）。"
    warn "请保持当前窗口不关，另开一个终端测试新端口 ${port} 登录成功！"
}

clean_legacy_iptables() {
    if command -v crontab >/dev/null 2>&1; then
        if crontab -l >/tmp/vps_init_cron.old 2>/dev/null; then
            grep -vE '^@reboot\s+(iptables-restore|ip6tables-restore)\s+<\s+/etc/iptables/rules\.v[46]\s*$' /tmp/vps_init_cron.old > /tmp/vps_init_cron.new || true
            if [[ -s /tmp/vps_init_cron.new ]]; then
                crontab /tmp/vps_init_cron.new
            else
                crontab -r 2>/dev/null || true
            fi
            rm -f /tmp/vps_init_cron.old /tmp/vps_init_cron.new
        fi
    fi
    rm -f /etc/iptables/rules.v4 /etc/iptables/rules.v6
    rmdir /etc/iptables 2>/dev/null || true
}

build_and_apply_nftables() {
    ensure_packages nftables python3 curl

    local cur_ip
    cur_ip="$(current_ssh_ip)"
    local combined_ips
    combined_ips="$(normalize_csv "${ALLOW_IPS}")"
    if [[ "${AUTO_ADD_CURRENT_IP}" -eq 1 && -n "${cur_ip}" ]]; then
        if [[ ",${combined_ips}," != *",${cur_ip},"* ]]; then
            warn "自动将当前 SSH 来源 IP (${cur_ip}) 加入白名单以防锁死。"
            combined_ips="$(normalize_csv "${combined_ips:+${combined_ips},}${cur_ip}")"
        fi
    fi

    if [[ -z "${combined_ips}" ]]; then
        err "白名单 IP 不能为空，已拒绝应用默认 DROP 防火墙！"
        return 1
    fi

    ALLOW_IPS="${combined_ips}"
    log "正在生成 /etc/nftables.conf（固定 IP: ${ALLOW_IPS}；ASN: ${ALLOW_ASNS:-无}；ASN 端口: ${ASN_PORTS}）..."

    ALLOW_IPS_ENV="${ALLOW_IPS}" \
    ALLOW_ASNS_ENV="${ALLOW_ASNS}" \
    ASN_PORTS_ENV="${ASN_PORTS}" \
    PORTS_FILE_ENV="${PORTS_FILE}" \
    python3 - <<'PYEOF'
import datetime
import ipaddress
import json
import os
import re
import urllib.request

allow_ips_raw = [x.strip() for x in os.environ["ALLOW_IPS_ENV"].split(",") if x.strip()]
allow_asns_raw = [x.strip().upper() for x in os.environ["ALLOW_ASNS_ENV"].split(",") if x.strip()]
asn_ports_raw = os.environ["ASN_PORTS_ENV"].strip().lower()
ports_file = os.environ.get("PORTS_FILE_ENV", "")

ip_ports_map = {}
if ports_file and os.path.isfile(ports_file):
    with open(ports_file, "r", encoding="utf-8") as pf:
        for line in pf:
            line = line.rstrip("\r\n")
            if "\t" in line:
                k, v = line.split("\t", 1)
                ip_ports_map[k.strip()] = v.strip().lower()

def canonical_port_spec(spec):
    spec = (spec or "").strip().lower()
    if spec in ("", "all", "*"):
        return "all"
    tcp_p, udp_p = set(), set()
    for tok in [t.strip() for t in spec.split(",") if t.strip()]:
        if tok.startswith("tcp:"):
            tcp_p.add(int(tok[4:]))
        elif tok.startswith("udp:"):
            udp_p.add(int(tok[4:]))
        else:
            tcp_p.add(int(tok))
    parts = [f"tcp:{p}" for p in sorted(tcp_p)] + [f"udp:{p}" for p in sorted(udp_p)]
    return ",".join(parts) if parts else "all"

wl_all_v4, wl_all_v6 = [], []
wl_scoped = {}
for item in allow_ips_raw:
    net = ipaddress.ip_network(item, strict=False)
    spec = canonical_port_spec(ip_ports_map.get(item, "all"))
    if spec == "all":
        if net.version == 4:
            wl_all_v4.append(net)
        else:
            wl_all_v6.append(net)
    else:
        wl_scoped.setdefault((net.version, spec), []).append(net)

wl_v4 = [str(n) if n.prefixlen < 32 else str(n.network_address) for n in ipaddress.collapse_addresses(wl_all_v4)]
wl_v6 = [str(n) if n.prefixlen < 128 else str(n.network_address) for n in ipaddress.collapse_addresses(wl_all_v6)]

def fetch_asn_prefixes(asn):
    if not re.match(r"^AS[0-9]+$", asn):
        if re.match(r"^[0-9]+$", asn):
            asn = "AS" + asn
        else:
            raise ValueError(f"无效的 ASN 格式: {asn}")
    url = f"https://stat.ripe.net/data/announced-prefixes/data.json?resource={asn}"
    req = urllib.request.Request(url, headers={"User-Agent": "vps-stealth-init/1.0"})
    with urllib.request.urlopen(req, timeout=25) as resp:
        payload = json.loads(resp.read().decode("utf-8"))
    prefixes = [p["prefix"] for p in payload.get("data", {}).get("prefixes", []) if "prefix" in p]
    v4_nets, v6_nets = [], []
    for p in prefixes:
        net = ipaddress.ip_network(p, strict=False)
        if net.version == 4:
            v4_nets.append(net)
        else:
            v6_nets.append(net)
    v4_col = list(ipaddress.collapse_addresses(v4_nets))
    v6_col = list(ipaddress.collapse_addresses(v6_nets))
    v4_total = sum(n.num_addresses for n in v4_col)
    print(f"[INFO] {asn}: {len(v4_nets)} -> {len(v4_col)} 段 IPv4 ({v4_total} IPs); {len(v6_nets)} -> {len(v6_col)} 段 IPv6")
    return asn, [str(n) for n in v4_col], [str(n) for n in v6_col], v4_total

def build_port_matchers(spec):
    if spec in ("", "all", "*"):
        return [""]
    tcp_ports, udp_ports = [], []
    for tok in [t.strip() for t in spec.split(",") if t.strip()]:
        if tok.startswith("tcp:"):
            tcp_ports.append(int(tok[4:]))
        elif tok.startswith("udp:"):
            udp_ports.append(int(tok[4:]))
        else:
            tcp_ports.append(int(tok))
    matchers = []
    if tcp_ports:
        p = str(tcp_ports[0]) if len(tcp_ports) == 1 else "{ " + ", ".join(map(str, sorted(set(tcp_ports)))) + " }"
        matchers.append(f"tcp dport {p} ")
    if udp_ports:
        p = str(udp_ports[0]) if len(udp_ports) == 1 else "{ " + ", ".join(map(str, sorted(set(udp_ports)))) + " }"
        matchers.append(f"udp dport {p} ")
    return matchers

def fmt_set(name, addr_type, elems, comment=""):
    lines = []
    if comment:
        lines.append(f"    # {comment}")
    lines.append(f"    set {name} {{")
    lines.append(f"        type {addr_type}")
    lines.append("        flags interval")
    lines.append("        auto-merge")
    lines.append("        elements = {")
    for e in elems:
        lines.append(f"            {e},")
    lines.append("        }")
    lines.append("    }")
    return "\n".join(lines)

today = datetime.date.today().isoformat()
sets_blocks = []
input_rules = []

if wl_v4:
    sets_blocks.append(fmt_set("whitelist_v4", "ipv4_addr", wl_v4, "Fixed IPv4 whitelist (all ports + Ping)"))
    input_rules.append("        ip saddr @whitelist_v4 counter accept")
if wl_v6:
    sets_blocks.append(fmt_set("whitelist_v6", "ipv6_addr", wl_v6, "Fixed IPv6 whitelist (all ports + Ping)"))
    input_rules.append("        ip6 saddr @whitelist_v6 counter accept")

scoped_idx = 1
for (ver, spec), nets in sorted(wl_scoped.items()):
    col = [str(n) if n.prefixlen < (32 if ver == 4 else 128) else str(n.network_address) for n in ipaddress.collapse_addresses(nets)]
    sname = f"wl_p{scoped_idx}_v{ver}"
    atype = "ipv4_addr" if ver == 4 else "ipv6_addr"
    proto_kw = "ip" if ver == 4 else "ip6"
    sets_blocks.append(fmt_set(sname, atype, col, f"Fixed IPv{ver} whitelist (ports: {spec})"))
    for pm in build_port_matchers(spec):
        input_rules.append(f"        {proto_kw} saddr @{sname} {pm}counter accept")
    scoped_idx += 1

port_matchers = build_port_matchers(asn_ports_raw)
for raw_asn in allow_asns_raw:
    asn, v4_list, v6_list, v4_total = fetch_asn_prefixes(raw_asn)
    num = asn[2:]
    if v4_list:
        sets_blocks.append(fmt_set(f"asn_{num}_v4", "ipv4_addr", v4_list, f"{asn} IPv4 ({v4_total} IPs, RIPEstat {today})"))
        for pm in port_matchers:
            input_rules.append(f"        ip saddr @asn_{num}_v4 {pm}counter accept")
    if v6_list:
        sets_blocks.append(fmt_set(f"asn_{num}_v6", "ipv6_addr", v6_list, f"{asn} IPv6 (RIPEstat {today})"))
        for pm in port_matchers:
            input_rules.append(f"        ip6 saddr @asn_{num}_v6 {pm}counter accept")

sets_section = "\n\n".join(sets_blocks)
rules_section = "\n".join(input_rules)

conf = f"""#!/usr/sbin/nft -f
# Generated by vps-stealth-init on {today}

flush ruleset

table inet filter {{
{sets_section}

    chain input {{
        type filter hook input priority filter; policy drop;

        # 1. Local loopback
        iifname "lo" accept

        # 2. Established and related traffic (active SSH, outbound WARP/DNS/APT/agents)
        ct state established,related accept

        # 3. Silently drop invalid packets (FIN/NULL/Xmas/spoofed scan probes)
        ct state invalid drop

        # 4. Whitelisted IPs & ASNs
{rules_section}

        # 5. Essential stateless PMTUD & IPv6 NDP (no echo-request/Ping from non-whitelist)
        ip protocol icmp icmp type {{ destination-unreachable, time-exceeded, parameter-problem }} accept
        meta l4proto icmpv6 icmpv6 type {{ destination-unreachable, packet-too-big, time-exceeded, parameter-problem, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert }} accept

        # 6. Silently drop everything else with counter
        counter drop
    }}

    chain forward {{
        type filter hook forward priority filter; policy drop;
    }}

    chain output {{
        type filter hook output priority filter; policy accept;
    }}
}}
"""

with open("/etc/.nftables.conf.new", "w", encoding="utf-8") as f:
    f.write(conf)
PYEOF

    nft -c -f /etc/.nftables.conf.new
    ok "候选 nftables 规则语法校验通过。"

    if [[ "${DRY_RUN}" -eq 1 ]]; then
        warn "--dry-run 模式：已保留 /etc/.nftables.conf.new，未实际应用。"
        return 0
    fi

    if [[ -f /etc/nftables.conf ]]; then
        cp -a /etc/nftables.conf /tmp/nftables.conf.bak.vps-init
    fi

    if (( CONFIRM_ROLLBACK_SEC > 0 )); then
        log "已挂起 ${CONFIRM_ROLLBACK_SEC} 秒防锁死自动回滚定时器..."
        systemctl stop vps-init-nft-rollback.timer 2>/dev/null || true
        systemctl reset-failed vps-init-nft-rollback.service 2>/dev/null || true
        if [[ -f /tmp/nftables.conf.bak.vps-init ]]; then
            systemd-run --unit=vps-init-nft-rollback --on-active="${CONFIRM_ROLLBACK_SEC}s" \
                /bin/sh -c 'cp -a /tmp/nftables.conf.bak.vps-init /etc/nftables.conf && /usr/sbin/nft -f /etc/nftables.conf' >/dev/null
        else
            systemd-run --unit=vps-init-nft-rollback --on-active="${CONFIRM_ROLLBACK_SEC}s" \
                /usr/sbin/nft flush ruleset >/dev/null
        fi
    fi

    mv -f /etc/.nftables.conf.new /etc/nftables.conf
    chmod 755 /etc/nftables.conf

    systemctl enable nftables >/dev/null 2>&1 || true
    if systemctl is-active --quiet nftables; then
        systemctl reload nftables
    else
        systemctl start nftables
    fi
    save_state
    ok "nftables 规则已生效并设为开机自启。"

    if (( CONFIRM_ROLLBACK_SEC > 0 )); then
        warn "请立刻测试新建 SSH 连接！在 ${CONFIRM_ROLLBACK_SEC} 秒内按 [回车] 确认保留，否则自动回滚..."
        local _ok=""
        if read -r -t "${CONFIRM_ROLLBACK_SEC}" _ok </dev/tty; then
            systemctl stop vps-init-nft-rollback.timer 2>/dev/null || true
            systemctl reset-failed vps-init-nft-rollback.service 2>/dev/null || true
            rm -f /tmp/nftables.conf.bak.vps-init
            ok "已确认保留规则，自动回滚定时器已取消。"
        else
            err "超时未确认，定时器将自动回滚原规则。"
            return 1
        fi
    else
        rm -f /tmp/nftables.conf.bak.vps-init
    fi

    if [[ "${CLEAN_LEGACY_IPTABLES}" -eq 1 ]]; then
        clean_legacy_iptables
    fi
}

verify_summary() {
    echo ""
    echo -e "${BOLD}==================== 系统状态验收 ====================${NC}"
    echo -e "${CYAN}• 异常服务 (systemctl --failed):${NC}"
    systemctl --failed --no-pager || true
    echo -e "${CYAN}• BBR / FQ:${NC}"
    sysctl net.core.default_qdisc net.ipv4.tcp_congestion_control 2>/dev/null || true
    echo -e "${CYAN}• ZRAM / 内存:${NC}"
    zramctl 2>/dev/null || echo "  (未启用 ZRAM)"
    free -h
    echo -e "${CYAN}• 监听端口:${NC}"
    ss -tulnp
    if command -v nft >/dev/null 2>&1; then
        echo -e "${CYAN}• nftables 活动表:${NC}"
        nft list tables
        echo -e "${CYAN}• nftables input 链与计数:${NC}"
        nft list chain inet filter input 2>/dev/null || echo "  (未配置 inet filter)"
    else
        echo -e "${YELLOW}• nftables 未安装${NC}"
    fi
    echo -e "${BOLD}======================================================${NC}"
}

# ======================= 交互式菜单 =======================

show_dashboard() {
    load_saved_state
    local os_name ssh_port bbr_cc qdisc zram_info nft_state drop_cnt dirty_tables cur_ip host_ip
    os_name="$(awk -F= '/^PRETTY_NAME=/{gsub(/"/,"",$2); print $2}' /etc/os-release 2>/dev/null || uname -s)"
    ssh_port="$(sshd -T 2>/dev/null | awk '/^port /{p=$2} END{print (p?p:"?")}')"
    bbr_cc="$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo '?')"
    qdisc="$(sysctl -n net.core.default_qdisc 2>/dev/null || echo '?')"
    zram_info="$(zramctl --noheadings --output NAME,ALGORITHM,DISKSIZE 2>/dev/null | awk 'NR==1{print $1" ("$2", "$3")"}')"
    [[ -z "${zram_info}" ]] && zram_info="未启用"
    cur_ip="$(current_ssh_ip)"
    [[ -z "${cur_ip}" ]] && cur_ip="本地控制台"
    host_ip="$(ip -4 -o addr show scope global 2>/dev/null | awk 'NR==1{split($4,a,"/"); print a[1]}')"

    if command -v nft >/dev/null 2>&1 && systemctl is-active --quiet nftables 2>/dev/null; then
        nft_state="${GREEN}运行中 (开机自启: $(systemctl is-enabled nftables 2>/dev/null || echo no))${NC}"
        drop_cnt="$(nft list chain inet filter input 2>/dev/null | awk '/counter packets .* drop/{s=$3" 包 / "$5" 字节"} END{print (s?s:"0")}')"
        dirty_tables="$(nft list tables 2>/dev/null | grep -v '^table inet filter$' | tr '\n' ' ' || true)"
    else
        nft_state="${RED}未启用${NC}"
        drop_cnt="-"
        dirty_tables=""
    fi

    clear 2>/dev/null || true
    echo -e "${BOLD}${CYAN}╔══════════════════════════════════════════════════════════╗${NC}"
    echo -e "${BOLD}${CYAN}║         VPS 隐身加固与一键初始化管理面板 v${SCRIPT_VERSION}          ║${NC}"
    echo -e "${BOLD}${CYAN}╚══════════════════════════════════════════════════════════╝${NC}"
    echo -e "  系统环境  : ${os_name}"
    echo -e "  本机 IP   : ${host_ip:-未知}    当前 SSH 来源: ${GREEN}${cur_ip}${NC}"
    echo -e "  SSH 端口  : ${BOLD}${ssh_port}${NC}    拥塞控制: ${BOLD}${bbr_cc} + ${qdisc}${NC}"
    echo -e "  ZRAM Swap : ${BOLD}${zram_info}${NC}"
    echo -e "  防火墙    : ${nft_state}    已静默拦截: ${YELLOW}${drop_cnt}${NC}"
    echo -e "  ASN 白名单: ${ALLOW_ASNS:-${DIM}(未设置)${NC}}  ${DIM}(端口: ${ASN_PORTS})${NC}"
    echo -e "  快捷命令  : ${GREEN}fw${NC} / ${GREEN}vps-init${NC}"
    print_whitelist_table "固定白名单"
    if [[ -n "${dirty_tables}" ]]; then
        echo -e "  ${YELLOW}⚠ 检测到外部脚本残留表: ${dirty_tables}(建议选 2 -> 8 清理)${NC}"
    fi
    echo -e "${DIM}────────────────────────────────────────────────────────────${NC}"
    echo -e "  ${GREEN}1.${NC} 一键全新 VPS 初始化（改 SSH 端口 + ZRAM + BBR/FQ + 隐身防火墙）"
    echo -e "  ${GREEN}2.${NC} 防火墙管理（固定 IP / ASN 白名单 / 清理脏表 / 查看规则）"
    echo -e "  ${GREEN}3.${NC} 修改 SSH 端口"
    echo -e "  ${GREEN}4.${NC} 开启 / 调整 ZRAM 交换空间"
    echo -e "  ${GREEN}5.${NC} 开启 TCP BBR + FQ"
    echo -e "  ${GREEN}6.${NC} 系统全量状态验收"
    echo -e "  ${GREEN}7.${NC} 重启 VPS"
    echo -e "  ${GREEN}8.${NC} 检查并更新脚本（从 GitHub 拉取最新版）"
    echo -e "  ${YELLOW}9.${NC} 卸载本脚本 / 还原配置"
    echo -e "  ${RED}0.${NC} 退出"
    echo -e "${DIM}────────────────────────────────────────────────────────────${NC}"
}

menu_quick_init() {
    load_saved_state
    local cur_ip def_ips in_ips in_asns in_ports in_ssh in_zram in_bbr in_rb
    cur_ip="$(current_ssh_ip)"
    def_ips="${ALLOW_IPS:-${cur_ip}}"

    echo -e "\n${BOLD}>>> 一键全新 VPS 初始化（直接回车使用括号内默认值）${NC}\n"

    tty_read in_ssh  "1) SSH 目标端口 [默认 55555，输入 skip 跳过]: "
    in_ssh="${in_ssh:-55555}"

    tty_read in_zram "2) ZRAM 大小 [默认 1G，输入 skip 跳过]: "
    in_zram="${in_zram:-1G}"

    tty_read in_bbr  "3) 是否开启 BBR + FQ? [Y/n]: "
    in_bbr="${in_bbr:-Y}"

    tty_read in_ips  "4) 固定白名单 IP（逗号分隔，全端口放行）[默认 ${def_ips:-必填}]: "
    in_ips="${in_ips:-${def_ips}}"

    tty_read in_asns "5) 附加 ASN 白名单（如 AS134972,AS41378，留空不加）[默认 ${ALLOW_ASNS:-无}]: "
    in_asns="${in_asns:-${ALLOW_ASNS}}"

    in_ports="${ASN_PORTS}"
    if [[ -n "${in_asns}" ]]; then
        tty_read in_ports "6) 上述 ASN 放行端口（如 35222 或 all）[默认 ${ASN_PORTS:-all}]: "
        in_ports="${in_ports:-${ASN_PORTS:-all}}"
    fi

    tty_read in_rb   "7) 是否开启 90 秒防火墙防锁死确认回滚? [y/N]: "

    echo ""
    echo -e "${YELLOW}即将执行：SSH=${in_ssh} | ZRAM=${in_zram} | BBR=${in_bbr} | 固定IP=${in_ips} | ASN=${in_asns:-无}(${in_ports})${NC}"
    local go=""
    tty_read go "确认开始执行? [Y/n]: "
    [[ "${go:-Y}" =~ ^[Nn]$ ]] && { warn "已取消。"; return; }

    if [[ "${in_bbr}" =~ ^[Yy]$ ]]; then
        configure_bbr
    fi
    if [[ "${in_zram}" != "skip" && "${in_zram}" != "0" ]]; then
        ZRAM_SIZE="${in_zram}"
        configure_zram
    fi
    if [[ "${in_ssh}" != "skip" ]]; then
        configure_ssh_port "${in_ssh}"
    fi

    ALLOW_IPS="${in_ips}"
    ALLOW_ASNS="${in_asns}"
    ASN_PORTS="${in_ports}"
    CONFIRM_ROLLBACK_SEC=0
    [[ "${in_rb}" =~ ^[Yy]$ ]] && CONFIRM_ROLLBACK_SEC=90

    build_and_apply_nftables
    verify_summary
}

menu_firewall() {
    while true; do
        load_saved_state
        echo ""
        echo -e "${BOLD}>>> 防火墙白名单管理${NC}"
        print_whitelist_table "当前固定 IP"
        echo -e "  当前 ASN  : ${ALLOW_ASNS:-${DIM}(未设置)${NC}}  ${DIM}(端口: ${ASN_PORTS})${NC}"
        echo -e "${DIM}────────────────────────────────────────────────────────────${NC}"
        echo "  1. 追加固定白名单 IP（保留原有，可指定放行端口与备注）"
        echo "  2. 删除固定白名单 IP（支持单个或批量，如 4,5,6 / 4-6）"
        echo "  3. 修改白名单 IP 的放行端口（支持单个或批量，如 4,5,6 / 4-6 / all）"
        echo "  4. 修改 / 添加白名单 IP 备注（支持单个或批量，如 4,5 / 4-6 / all）"
        echo "  5. 覆盖重设全部固定白名单 IP"
        echo "  6. 设置 / 刷新 ASN 白名单（自动从 RIPEstat 拉取最新 BGP 前缀）"
        echo "  7. 清空 ASN 白名单（仅保留固定 IP）"
        echo "  8. 一键清理第三方脚本脏表并重载防火墙（如 sing-box 脚本残留）"
        echo "  9. 查看当前完整 nftables 规则与计数"
        echo "  0. 返回主菜单"
        echo ""
        local ch=""
        tty_read ch "请选择 [0-9]: "
        case "${ch}" in
            1)
                local add_ips="" add_ports="" add_note=""
                tty_read add_ips "输入要追加的 IP / CIDR（多个用逗号或空格分隔）: "
                add_ips="$(normalize_csv "${add_ips}")"
                [[ -z "${add_ips}" ]] && { warn "未输入内容，已取消。"; continue; }
                tty_read add_ports "输入允许访问的端口（如 35222 / 23666,35222 / tcp:35222,udp:443）[默认 all 全端口]: "
                add_ports="$(normalize_csv "${add_ports:-all}" | tr '[:upper:]' '[:lower:]')"
                if ! validate_port_spec "${add_ports}"; then
                    err "端口格式无效: ${add_ports}（示例: all、35222、23666,35222、tcp:35222,udp:443）"
                    pause_key
                    continue
                fi
                tty_read add_note "输入备注（直接回车跳过，多个 IP 将共用该备注）: "
                local new_arr=() cur_ip cur_ssh_port
                cur_ip="$(current_ssh_ip)"
                cur_ssh_port="$(sshd -T 2>/dev/null | awk '/^port /{p=$2} END{print (p?p:"22")}')"
                IFS=',' read -ra new_arr <<<"${add_ips}"
                for nip in "${new_arr[@]}"; do
                    if [[ -n "${cur_ip}" && "${nip}" == "${cur_ip}" ]]; then
                        if ! port_spec_allows_tcp "${add_ports}" "${cur_ssh_port}"; then
                            err "拒绝操作：${nip} 是你当前 SSH 来源 IP，端口范围 (${add_ports}) 未包含当前 SSH 端口 ${cur_ssh_port}！"
                            pause_key
                            continue 2
                        fi
                    fi
                done
                for nip in "${new_arr[@]}"; do
                    if [[ ",${ALLOW_IPS}," == *",${nip},"* ]]; then
                        local existing_p merged_p
                        existing_p="$(get_ip_ports "${nip}")"
                        merged_p="$(merge_port_spec "${existing_p}" "+${add_ports}")"
                        set_ip_ports "${nip}" "${merged_p}"
                    else
                        set_ip_ports "${nip}" "${add_ports}"
                    fi
                    [[ -n "${add_note}" ]] && set_ip_note "${nip}" "${add_note}"
                done
                ALLOW_IPS="$(normalize_csv "${ALLOW_IPS:+${ALLOW_IPS},}${add_ips}")"
                CONFIRM_ROLLBACK_SEC=0
                build_and_apply_nftables
                pause_key
                ;;
            2)
                if [[ -z "${ALLOW_IPS}" ]]; then
                    warn "当前没有固定白名单 IP。"
                    pause_key
                    continue
                fi
                local ip_arr=() targets=()
                IFS=',' read -ra ip_arr <<<"${ALLOW_IPS}"
                local del_in=""
                tty_read del_in "输入要删除的编号或 IP（支持批量如 4,5,6 或 4-6，回车取消）: "
                [[ -z "${del_in}" ]] && { warn "已取消。"; continue; }
                mapfile -t targets < <(resolve_ip_selection "${del_in}" "${ip_arr[@]}")
                if [[ ${#targets[@]} -eq 0 ]]; then
                    warn "未匹配到任何有效条目。"
                    pause_key
                    continue
                fi
                local cur_ip
                cur_ip="$(current_ssh_ip)"
                local to_delete=() t
                for t in "${targets[@]}"; do
                    if [[ -n "${cur_ip}" && "${t}" == "${cur_ip}" ]]; then
                        warn "已自动跳过当前 SSH 来源 IP (${cur_ip})，防止断连锁死！"
                    else
                        to_delete+=("${t}")
                    fi
                done
                if [[ ${#to_delete[@]} -eq 0 ]]; then
                    warn "没有可删除的条目。"
                    pause_key
                    continue
                fi
                local kept=() item is_del
                for item in "${ip_arr[@]}"; do
                    is_del=0
                    for t in "${to_delete[@]}"; do
                        [[ "${item}" == "${t}" ]] && { is_del=1; break; }
                    done
                    [[ "${is_del}" -eq 0 ]] && kept+=("${item}")
                done
                if [[ ${#kept[@]} -eq 0 ]]; then
                    warn "至少需要保留 1 个白名单 IP，已取消删除。"
                    pause_key
                    continue
                fi
                ALLOW_IPS="$(IFS=','; echo "${kept[*]}")"
                CONFIRM_ROLLBACK_SEC=0
                if build_and_apply_nftables; then
                    for t in "${to_delete[@]}"; do
                        del_ip_note "${t}"
                        del_ip_ports "${t}"
                    done
                    ok "已删除 ${#to_delete[@]} 条白名单 IP: ${to_delete[*]}"
                fi
                pause_key
                ;;
            3)
                if [[ -z "${ALLOW_IPS}" ]]; then
                    warn "当前没有固定白名单 IP。"
                    pause_key
                    continue
                fi
                local ip_arr=() targets=()
                IFS=',' read -ra ip_arr <<<"${ALLOW_IPS}"
                local sel="" new_ports=""
                tty_read sel "输入要改端口的编号或 IP（支持批量如 4,5,6 / 4-6 / all，回车取消）: "
                [[ -z "${sel}" ]] && { warn "已取消。"; continue; }
                mapfile -t targets < <(resolve_ip_selection "${sel}" "${ip_arr[@]}")
                if [[ ${#targets[@]} -eq 0 ]]; then
                    warn "未匹配到任何有效条目。"
                    pause_key
                    continue
                fi
                echo -e "  已选中 ${BOLD}${#targets[@]}${NC} 条: ${CYAN}${targets[*]}${NC}"
                echo -e "  ${DIM}格式: +41253 追加保留原端口 | -35222 移除端口 | 35222,41253 覆盖 | all 全端口${NC}"
                tty_read new_ports "输入端口操作（回车取消）: "
                [[ -z "${new_ports}" ]] && { warn "已取消。"; continue; }
                local prefix="" raw_check="${new_ports}"
                if [[ "${new_ports}" == +* || "${new_ports}" == -* ]]; then
                    prefix="${new_ports:0:1}"
                    raw_check="${new_ports:1}"
                fi
                raw_check="$(normalize_csv "${raw_check}" | tr '[:upper:]' '[:lower:]')"
                if [[ -z "${raw_check}" ]] || ! validate_port_spec "${raw_check}"; then
                    err "端口格式无效: ${new_ports}"
                    pause_key
                    continue
                fi
                local expr="${prefix}${raw_check}"
                local cur_ip cur_ssh_port applied=() t cur_p merged_p mrc
                cur_ip="$(current_ssh_ip)"
                cur_ssh_port="$(sshd -T 2>/dev/null | awk '/^port /{p=$2} END{print (p?p:"22")}')"
                for t in "${targets[@]}"; do
                    cur_p="$(get_ip_ports "${t}")"
                    mrc=0
                    merged_p="$(merge_port_spec "${cur_p}" "${expr}")" || mrc=$?
                    if [[ "${mrc}" -eq 3 ]]; then
                        warn "已跳过 ${t}：当前为 [全端口]，不支持直接 -移除单个端口（请直接输入要保留的端口列表）。"
                        continue
                    elif [[ "${mrc}" -eq 4 ]]; then
                        warn "已跳过 ${t}：移除后剩余端口为空（如需删除该 IP 请选 2）。"
                        continue
                    elif [[ "${mrc}" -ne 0 ]]; then
                        err "端口解析失败: ${new_ports}"
                        continue
                    fi
                    if [[ -n "${cur_ip}" && "${t}" == "${cur_ip}" ]] && ! port_spec_allows_tcp "${merged_p}" "${cur_ssh_port}"; then
                        warn "已自动跳过当前 SSH 来源 IP (${t})：变更后端口 (${merged_p}) 未包含当前 SSH 端口 ${cur_ssh_port}！"
                        continue
                    fi
                    set_ip_ports "${t}" "${merged_p}"
                    applied+=("${t}(${merged_p})")
                done
                if [[ ${#applied[@]} -eq 0 ]]; then
                    warn "未修改任何条目。"
                    pause_key
                    continue
                fi
                CONFIRM_ROLLBACK_SEC=0
                if build_and_apply_nftables; then
                    ok "已批量更新 ${#applied[@]} 条 IP 端口: ${applied[*]}"
                fi
                pause_key
                ;;
            4)
                if [[ -z "${ALLOW_IPS}" ]]; then
                    warn "当前没有固定白名单 IP。"
                    pause_key
                    continue
                fi
                local ip_arr=() targets=()
                IFS=',' read -ra ip_arr <<<"${ALLOW_IPS}"
                local sel="" new_note=""
                tty_read sel "输入要备注的编号或 IP（支持批量如 4,5 / 4-6 / all，回车取消）: "
                [[ -z "${sel}" ]] && { warn "已取消。"; continue; }
                mapfile -t targets < <(resolve_ip_selection "${sel}" "${ip_arr[@]}")
                if [[ ${#targets[@]} -eq 0 ]]; then
                    warn "未匹配到任何有效条目。"
                    pause_key
                    continue
                fi
                echo -e "  已选中 ${BOLD}${#targets[@]}${NC} 条: ${CYAN}${targets[*]}${NC}"
                tty_read new_note "输入统一新备注（输入 - 或直接回车将清空这些条目的备注）: "
                local t
                if [[ "${new_note}" == "-" || -z "${new_note}" ]]; then
                    for t in "${targets[@]}"; do
                        del_ip_note "${t}"
                    done
                    ok "已清空 ${#targets[@]} 条 IP 的备注。"
                else
                    for t in "${targets[@]}"; do
                        set_ip_note "${t}" "${new_note}"
                    done
                    ok "已批量更新 ${#targets[@]} 条 IP 备注为: ${new_note}"
                fi
                pause_key
                ;;
            5)
                local cur_ip def_ips new_ips
                cur_ip="$(current_ssh_ip)"
                def_ips="${ALLOW_IPS:-${cur_ip}}"
                tty_read new_ips "输入完整的新固定白名单 IP（覆盖原有，逗号分隔）[当前: ${def_ips}]: "
                new_ips="$(normalize_csv "${new_ips}")"
                [[ -z "${new_ips}" ]] && { warn "未修改。"; continue; }
                ALLOW_IPS="${new_ips}"
                CONFIRM_ROLLBACK_SEC=0
                build_and_apply_nftables
                pause_key
                ;;
            6)
                local new_asns new_ports
                tty_read new_asns "输入 ASN 列表（逗号分隔，如 AS134972,AS41378）[当前: ${ALLOW_ASNS:-无}]: "
                new_asns="$(normalize_csv "${new_asns:-${ALLOW_ASNS}}")"
                [[ -z "${new_asns}" ]] && { warn "ASN 为空，已取消。"; continue; }
                echo -e "  ${DIM}格式: +41253 追加保留原端口 | -35222 移除端口 | 35222,41253 覆盖 | all 全端口${NC}"
                tty_read new_ports "输入这些 ASN 允许访问的端口 [当前: ${ASN_PORTS}]: "
                new_ports="${new_ports:-${ASN_PORTS}}"
                local asn_pfx="" asn_chk="${new_ports}"
                if [[ "${new_ports}" == +* || "${new_ports}" == -* ]]; then
                    asn_pfx="${new_ports:0:1}"
                    asn_chk="${new_ports:1}"
                fi
                asn_chk="$(normalize_csv "${asn_chk}" | tr '[:upper:]' '[:lower:]')"
                if [[ -z "${asn_chk}" ]] || ! validate_port_spec "${asn_chk}"; then
                    err "端口格式无效: ${new_ports}"
                    pause_key
                    continue
                fi
                local merged_asn_p mrc=0
                merged_asn_p="$(merge_port_spec "${ASN_PORTS}" "${asn_pfx}${asn_chk}")" || mrc=$?
                if [[ "${mrc}" -ne 0 ]]; then
                    err "端口变更无效（请检查当前是否为 all 或移除后为空）。"
                    pause_key
                    continue
                fi
                ALLOW_ASNS="${new_asns}"
                ASN_PORTS="${merged_asn_p}"
                CONFIRM_ROLLBACK_SEC=0
                build_and_apply_nftables
                pause_key
                ;;
            7)
                ALLOW_ASNS=""
                ASN_PORTS="all"
                CONFIRM_ROLLBACK_SEC=0
                build_and_apply_nftables
                pause_key
                ;;
            8)
                if [[ -f /etc/nftables.conf ]]; then
                    nft -c -f /etc/nftables.conf
                    systemctl reload nftables
                    clean_legacy_iptables
                    ok "已重载 /etc/nftables.conf 并清除外部脏表。"
                    nft list tables
                else
                    err "未找到 /etc/nftables.conf，请先设置白名单。"
                fi
                pause_key
                ;;
            9)
                nft list tables 2>/dev/null || true
                echo ""
                nft list ruleset 2>/dev/null || err "nftables 未安装或无规则。"
                pause_key
                ;;
            0|"")
                return
                ;;
            *)
                warn "无效选项。"
                ;;
        esac
    done
}

run_interactive_menu() {
    ensure_shortcut
    while true; do
        show_dashboard
        local choice=""
        tty_read choice "请输入操作编号 [0-9]: "
        case "${choice}" in
            1)
                menu_quick_init
                pause_key
                ;;
            2)
                menu_firewall
                ;;
            3)
                local p=""
                tty_read p "输入新的 SSH 端口 [默认 55555]: "
                configure_ssh_port "${p:-55555}"
                pause_key
                ;;
            4)
                local zs=""
                tty_read zs "输入 ZRAM 大小（如 1G / 2G / 512M）[默认 1G]: "
                ZRAM_SIZE="${zs:-1G}"
                configure_zram
                pause_key
                ;;
            5)
                configure_bbr
                pause_key
                ;;
            6)
                verify_summary
                pause_key
                ;;
            7)
                local rb=""
                tty_read rb "确认立即重启 VPS? [y/N]: "
                if [[ "${rb}" =~ ^[Yy]$ ]]; then
                    log "正在重启..."
                    systemctl reboot
                    exit 0
                fi
                ;;
            8)
                self_update
                pause_key
                ;;
            9)
                uninstall_self
                pause_key
                ;;
            0)
                echo "再见！"
                exit 0
                ;;
            *)
                warn "无效编号，请重新输入。"
                sleep 1
                ;;
        esac
    done
}

# ======================= 命令行参数兼容 =======================

usage() {
    cat <<'EOF'
直接无参数运行即可进入中文交互式菜单:
  bash vps-init.sh

也支持无交互命令行参数:
  --allow-ip LIST          固定白名单 IP/CIDR（逗号分隔）
  --allow-asn LIST         ASN 白名单（逗号分隔，如 AS134972,AS41378）
  --asn-ports SPEC         ASN 放行端口（如 35222 / 23666,35222 / all）
  --only-firewall          仅配置/重载防火墙
  --ssh-port PORT          修改 SSH 端口
  --zram SIZE / --no-zram  设置 ZRAM 大小或跳过
  --bbr / --no-bbr         开启或跳过 BBR + FQ
  --confirm-rollback SEC   防火墙变更后等待 SEC 秒确认，超时回滚
  --dry-run                仅校验 nftables 语法不实际应用
  -h, --help               显示帮助
EOF
}

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --allow-ip)             ALLOW_IPS="${2:-}"; shift 2 ;;
            --allow-asn)            ALLOW_ASNS="${2:-}"; shift 2 ;;
            --asn-ports)            ASN_PORTS="${2:-}"; shift 2 ;;
            --no-auto-current-ip)   AUTO_ADD_CURRENT_IP=0; shift ;;
            --only-firewall)        ONLY_FIREWALL=1; shift ;;
            --keep-legacy-iptables) CLEAN_LEGACY_IPTABLES=0; shift ;;
            --confirm-rollback)     CONFIRM_ROLLBACK_SEC="${2:-60}"; shift 2 ;;
            --ssh-port)             SSH_PORT="${2:-}"; shift 2 ;;
            --zram)                 ZRAM_SIZE="${2:-1G}"; ENABLE_ZRAM=1; shift 2 ;;
            --no-zram)              ENABLE_ZRAM=0; shift ;;
            --bbr)                  ENABLE_BBR=1; shift ;;
            --no-bbr)               ENABLE_BBR=0; shift ;;
            --dry-run)              DRY_RUN=1; shift ;;
            -h|--help)              usage; exit 0 ;;
            *)                      err "未知参数: $1"; usage; exit 1 ;;
        esac
    done
}

main() {
    require_root
    check_os

    # 无参数时直接进入中文交互式菜单
    if [[ $# -eq 0 ]]; then
        run_interactive_menu
        exit 0
    fi

    parse_args "$@"
    if [[ "${ONLY_FIREWALL}" -eq 0 ]]; then
        [[ "${ENABLE_BBR}" -eq 1 ]]    && configure_bbr
        [[ "${ENABLE_ZRAM}" -eq 1 ]]   && configure_zram
        [[ -n "${SSH_PORT}" ]]         && configure_ssh_port "${SSH_PORT}"
    fi

    build_and_apply_nftables
    verify_summary
    ok "全部完成！"
}

main "$@"
