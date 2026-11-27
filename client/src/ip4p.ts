/**
 * IP4P 解码（heiher/natmap 约定）：2001:0000:0000:0000:0000:PORT:IPHI:IPLO，
 * 识别前缀 2001::/80。与 Go 实现共用 vectors.json 向量。
 */

export const IP4P_REFERENCE_VECTOR = "2001:0000:0000:0000:0000:1f90:0102:0304";

export type Ip4pRecord = {
  /** 映射后的公网端口。 */
  port: number;
  /** 编码在 AAAA 中的 IPv4 地址（点分十进制）。 */
  address: string;
};

/**
 * 解析 IP4P AAAA 记录文本；非 IP4P 记录（前缀不符、组数不对、端口 0）返回 null。
 * 浏览器禁用端口的判定由调用方负责。
 */
export function decodeIp4p(aaaa: string): Ip4pRecord | null {
  const rawGroups = aaaa.trim().toLowerCase().split(":");
  const expanded = expandGroups(rawGroups);
  if (expanded === null) return null;
  const [g1, g2, g3, g4, g5, portGroup, ipHi, ipLo] = expanded;
  if (g1 !== "2001" || g2 !== "0000" || g3 !== "0000" || g4 !== "0000" || g5 !== "0000") return null;
  const port = Number.parseInt(portGroup, 16);
  const hi = Number.parseInt(ipHi, 16);
  const lo = Number.parseInt(ipLo, 16);
  if (!Number.isInteger(port) || !Number.isInteger(hi) || !Number.isInteger(lo)) return null;
  if (port <= 0 || port > 0xffff) return null;
  const octets = [(hi >> 8) & 0xff, hi & 0xff, (lo >> 8) & 0xff, lo & 0xff];
  return { port, address: octets.join(".") };
}

/** 恰好 8 组的展开结果。 */
type Groups8 = [string, string, string, string, string, string, string, string];

/** 把可能含 :: 压缩的 IPv6 文本展开为恰好 8 组 4 位十六进制；不合法返回 null。 */
function expandGroups(input: string[]): Groups8 | null {
  let groups = input;
  if (groups.length > 8) return null;
  const emptyCount = groups.filter((g) => g === "").length;
  if (emptyCount > 1) return null;
  if (emptyCount === 1) {
    const idx = groups.indexOf("");
    const head = groups.slice(0, idx).filter((g) => g !== "");
    const tail = groups.slice(idx + 1).filter((g) => g !== "");
    if (head.length + tail.length > 7) return null;
    const fill: string[] = [];
    for (let i = 0; i < 8 - head.length - tail.length; i++) fill.push("0000");
    groups = [...head, ...fill, ...tail];
  } else if (groups.length !== 8) {
    return null;
  }
  for (const group of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(group)) return null;
  }
  const at = (i: number): string => (groups[i] ?? "").padStart(4, "0");
  return [at(0), at(1), at(2), at(3), at(4), at(5), at(6), at(7)];
}
