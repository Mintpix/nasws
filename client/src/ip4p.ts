/**
 * IP4P 解码（heiher/natmap 约定）：2001:0000:0000:0000:0000:PORT:IPHI:IPLO，
 * 识别前缀 2001::/80。与 Go 实现共用 vectors.json 向量。
 *
 * 文本先按 RFC 4291 IPv6 语法校验（至多一个 "::"，且必须代表至少一个零组；
 * 孤立的前导/尾随冒号非法），再应用 IP4P 语义。
 */

export const IP4P_REFERENCE_VECTOR = "2001:0000:0000:0000:0000:1f90:0102:0304";

export type Ip4pRecord = {
  /** 映射后的公网端口。 */
  port: number;
  /** 编码在 AAAA 中的 IPv4 地址（点分十进制）。 */
  address: string;
};

/**
 * 解析 IP4P AAAA 记录文本；非 IP4P 记录（前缀不符、语法非法、端口 0）返回 null。
 * 浏览器禁用端口的判定由调用方负责。
 */
export function decodeIp4p(aaaa: string): Ip4pRecord | null {
  const groups = parseIPv6Groups(aaaa.trim().toLowerCase());
  if (groups === null || groups.length !== 8) return null;
  const [g1, g2, g3, g4, g5, portGroup, ipHi, ipLo] = groups;
  if (
    g1 === undefined || g2 === undefined || g3 === undefined || g4 === undefined || g5 === undefined ||
    portGroup === undefined || ipHi === undefined || ipLo === undefined
  ) {
    return null;
  }
  if (g1 !== "2001" || g2 !== "0000" || g3 !== "0000" || g4 !== "0000" || g5 !== "0000") return null;
  const port = Number.parseInt(portGroup, 16);
  const hi = Number.parseInt(ipHi, 16);
  const lo = Number.parseInt(ipLo, 16);
  if (!Number.isInteger(port) || !Number.isInteger(hi) || !Number.isInteger(lo)) return null;
  if (port <= 0 || port > 0xffff) return null;
  const octets = [(hi >> 8) & 0xff, hi & 0xff, (lo >> 8) & 0xff, lo & 0xff];
  return { port, address: octets.join(".") };
}

/** 把可能含 "::" 压缩的 IPv6 文本展开为恰好 8 组 4 位十六进制；不合法返回 null。 */
function parseIPv6Groups(text: string): Array<string> | null {
  if (text === "") return null;
  let left: Array<string>;
  let right: Array<string>;
  const idx = text.indexOf("::");
  if (idx >= 0) {
    if (text.slice(idx + 2).includes("::")) return null; // 多于一个省略
    const l = splitGroups(text.slice(0, idx));
    if (l === null) return null;
    const r = splitGroups(text.slice(idx + 2));
    if (r === null) return null;
    left = l;
    right = r;
    if (left.length + right.length >= 8) return null; // "::" 必须代表至少一个组
  } else {
    const l = splitGroups(text);
    if (l === null || l.length !== 8) return null;
    left = l;
    right = [];
  }
  const out = [...left];
  for (let i = 8 - left.length - right.length; i > 0; i--) out.push("0000");
  out.push(...right);
  return out.map((g) => g.padStart(4, "0"));
}

/** 拆分一段显式组；空串得零个组。任何空组或超长组非法——孤立冒号不属于 "::"。 */
function splitGroups(run: string): Array<string> | null {
  if (run === "") return [];
  const parts = run.split(":");
  for (const p of parts) {
    if (p.length === 0 || p.length > 4 || !/^[0-9a-f]+$/.test(p)) return null;
  }
  return parts;
}
