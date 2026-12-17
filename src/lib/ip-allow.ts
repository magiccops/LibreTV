import { BlockList } from 'node:net';

/**
 * 局域网免密白名单（LibreTV 本地补丁）：
 * - 来源 IP 取自自定义入口 server-custom.js 写入的 `x-letv-peer` 头
 *   （= 真实 TCP 对端 socket.remoteAddress，客户端自带的同名头会被入口删掉）；
 * - 环境变量 TRUSTED_IP_CIDRS 可覆盖网段（逗号分隔），默认 192.168.1.0/24；
 * - 命中白名单的请求免密（视为已登录），未命中仍要求 PASSWORD。
 */

const DEFAULT_CIDRS = '192.168.1.0/24';
const PEER_HEADER = 'x-letv-peer';

function parseCidrs(raw: string): BlockList {
  const list = new BlockList();
  for (const entry of raw.split(',')) {
    const cidr = entry.trim();
    if (!cidr) continue;
    const slash = cidr.indexOf('/');
    if (slash === -1) continue;
    const addr = cidr.slice(0, slash).trim();
    const prefix = Number(cidr.slice(slash + 1).trim());
    const v6 = addr.includes(':');
    const max = v6 ? 128 : 32;
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > max) continue;
    try {
      list.addSubnet(addr, prefix, v6 ? 'ipv6' : 'ipv4');
    } catch {
      // 非法项忽略
    }
  }
  return list;
}

let cached: BlockList | null = null;
let cachedKey = '';

function getList(): BlockList {
  const key = process.env.TRUSTED_IP_CIDRS || DEFAULT_CIDRS;
  if (!cached || cachedKey !== key) {
    cached = parseCidrs(key);
    cachedKey = key;
  }
  return cached;
}

function normalize(ip: string): string {
  let v = ip.trim();
  // 去掉 IPv6 zone 后缀（fe80::1%eth0）与方括号
  v = v.replace(/^\[|\]$/g, '');
  const pct = v.indexOf('%');
  if (pct !== -1) v = v.slice(0, pct);
  // IPv4-mapped IPv6
  if (v.toLowerCase().startsWith('::ffff:')) {
    const tail = v.slice(7);
    if (tail.includes('.')) return tail;
  }
  return v;
}

/** 判断请求是否来自可信的局域网网段（免密） */
export function isTrustedRequest(req: Request): boolean {
  const raw = req.headers.get(PEER_HEADER);
  if (!raw) return false;
  const ip = normalize(raw);
  if (!ip) return false;
  try {
    const list = getList();
    if (ip.includes(':')) return list.check(ip, 'ipv6');
    return list.check(ip, 'ipv4');
  } catch {
    return false;
  }
}
