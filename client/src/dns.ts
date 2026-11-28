/**
 * 服务发现：经 DNS-over-HTTPS 查询部署方配置的元数据主机名，
 * 按 IP4P 约定解析端口（CON-01/CON-02）。
 * 失败语义：缺记录、畸形记录或多条记录端口不一致 → 发现失败，不猜端口、不降级。
 */
import { decodeIp4p } from "./ip4p.ts";

export type DoHResolver = (name: string) => Promise<string[]>;

export class DiscoveryError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "DiscoveryError";
  }
}

const CLOUDFLARE_DOH = "https://cloudflare-dns.com/dns-query";

/** Cloudflare DoH JSON API 解析器；fetchImpl 可注入（测试/受限环境）。 */
export function cloudflareDoH(fetchImpl: typeof fetch = fetch): DoHResolver {
  return async (name: string) => {
    const url = `${CLOUDFLARE_DOH}?name=${encodeURIComponent(name)}&type=AAAA`;
    let res: Response;
    try {
      res = await fetchImpl(url, { headers: { accept: "application/dns-json" } });
    } catch (e) {
      throw new DiscoveryError(`DoH query failed: ${String(e)}`);
    }
    if (!res.ok) throw new DiscoveryError(`DoH query failed: HTTP ${res.status}`);
    let parsed: unknown;
    try {
      parsed = await res.json();
    } catch {
      throw new DiscoveryError("DoH query returned a non-JSON body");
    }
    if (typeof parsed !== "object" || parsed === null) {
      throw new DiscoveryError("DoH response is not a JSON object");
    }
    const status = (parsed as { Status?: unknown }).Status;
    if (typeof status !== "number" || !Number.isInteger(status)) {
      throw new DiscoveryError("DoH response Status is not an integer");
    }
    if (status !== 0) throw new DiscoveryError(`DoH query returned status ${status}`);
    const answer = (parsed as { Answer?: unknown }).Answer;
    if (answer === undefined) return [];
    if (!Array.isArray(answer)) throw new DiscoveryError("DoH response Answer is not an array");
    const records: string[] = [];
    for (const entry of answer) {
      if (typeof entry !== "object" || entry === null) {
        throw new DiscoveryError("DoH Answer entry is not an object");
      }
      const type = (entry as { type?: unknown }).type;
      const data = (entry as { data?: unknown }).data;
      if (typeof type !== "number" || !Number.isInteger(type)) {
        throw new DiscoveryError("DoH Answer entry type is not an integer");
      }
      if (typeof data !== "string") {
        throw new DiscoveryError("DoH Answer entry data is not a string");
      }
      if (type === 28) records.push(data);
    }
    return records;
  };
}

/**
 * 查询元数据主机名并解析端口。要求：至少一条 AAAA；每条 AAAA 都必须是合法
 * IP4P 且端口一致；否则失败（含 IP4P 前缀校验，普通 AAAA 直接判失败）。
 */
export async function discoverPort(metadataHostname: string, resolver: DoHResolver): Promise<number> {
  const records = await resolver(metadataHostname);
  if (records.length === 0) {
    throw new DiscoveryError(`no AAAA record for ${metadataHostname}`);
  }
  const ports = new Set<number>();
  for (const record of records) {
    const decoded = decodeIp4p(record);
    if (decoded === null) {
      throw new DiscoveryError(`malformed or non-IP4P AAAA record for ${metadataHostname}`);
    }
    ports.add(decoded.port);
  }
  if (ports.size !== 1) {
    throw new DiscoveryError(`ambiguous IP4P records for ${metadataHostname}`);
  }
  const port = ports.values().next().value;
  if (port === undefined) {
    throw new DiscoveryError(`no port decoded for ${metadataHostname}`);
  }
  return port;
}
