import { describe, expect, test } from "bun:test";
import { DiscoveryError, cloudflareDoH, discoverPort } from "../src/dns.ts";
import type { DoHResolver } from "../src/dns.ts";

// IP4P 向量与 protocol/vectors.json 一致：1.2.3.4:8080 → 2001::1f90:0102:0304。
const VALID_IP4P = "2001::1f90:0102:0304";
const OTHER_PORT_IP4P = "2001::1fbb:0102:0304"; // port 0x1fbb = 8123

function resolverAnswer(answer: Array<{ type: number; data: string }>): DoHResolver {
  const stub: DoHStub = async () => ({ ok: true, status: 200, json: async () => ({ Status: 0, Answer: answer }) });
  return cloudflareDoH(stub as unknown as typeof fetch);
}

type DoHStub = (url: string, init?: RequestInit) => Promise<{ ok: boolean; status: number; json: () => Promise<unknown> }>;

describe("cloudflareDoH error paths", () => {
  test("HTTP error surfaces as DiscoveryError", async () => {
    const resolve = cloudflareDoH((async () => ({ ok: false, status: 502, json: async () => ({}) })) as unknown as typeof fetch);
    await expect(resolve("nas6.example.com")).rejects.toMatchObject({
      name: "DiscoveryError",
      message: expect.stringContaining("HTTP 502"),
    });
  });

  test("fetch rejection surfaces as DiscoveryError", async () => {
    const resolve = cloudflareDoH((async () => {
      throw new TypeError("network down");
    }) as unknown as typeof fetch);
    await expect(resolve("nas6.example.com")).rejects.toMatchObject({
      name: "DiscoveryError",
      message: expect.stringContaining("network down"),
    });
  });

  test("non-JSON body surfaces as DiscoveryError", async () => {
    const resolve = cloudflareDoH((async () => ({
      ok: true,
      status: 200,
      json: async () => {
        throw new SyntaxError("not json");
      },
    })) as unknown as typeof fetch);
    await expect(resolve("nas6.example.com")).rejects.toMatchObject({
      name: "DiscoveryError",
      message: expect.stringContaining("non-JSON"),
    });
  });

  test("DNS status != 0 (NXDOMAIN) surfaces as DiscoveryError", async () => {
    const resolve = cloudflareDoH((async () => ({
      ok: true,
      status: 200,
      json: async () => ({ Status: 3 }),
    })) as unknown as typeof fetch);
    await expect(resolve("nas6.example.com")).rejects.toMatchObject({
      name: "DiscoveryError",
      message: expect.stringContaining("status 3"),
    });
  });

  test("missing Status field surfaces as DiscoveryError", async () => {
    const resolve = cloudflareDoH((async () => ({
      ok: true,
      status: 200,
      json: async () => ({}),
    })) as unknown as typeof fetch);
    await expect(resolve("nas6.example.com")).rejects.toMatchObject({
      name: "DiscoveryError",
      message: expect.stringContaining("Status is not an integer"),
    });
  });

  test("malformed shapes surface as DiscoveryError", async () => {
    const cases: Array<{ body: unknown; needle: string; label: string }> = [
      { body: "not-an-object", needle: "not a JSON object", label: "scalar body" },
      { body: { Status: "0" }, needle: "Status is not an integer", label: "string Status" },
      { body: { Status: 0, Answer: "x" }, needle: "Answer is not an array", label: "non-array Answer" },
      {
        body: { Status: 0, Answer: [42] },
        needle: "Answer entry is not an object",
        label: "scalar Answer entry",
      },
      {
        body: { Status: 0, Answer: [{ type: "28", data: "2001::1" }] },
        needle: "type is not an integer",
        label: "string type",
      },
      {
        body: { Status: 0, Answer: [{ type: 28, data: 42 }] },
        needle: "data is not a string",
        label: "numeric data",
      },
    ];
    for (const { body, needle, label } of cases) {
      const resolve = cloudflareDoH((async () => ({
        ok: true,
        status: 200,
        json: async () => body,
      })) as unknown as typeof fetch);
      await expect(resolve("nas6.example.com")).rejects.toMatchObject({
        name: "DiscoveryError",
        message: expect.stringContaining(needle),
      });
    }
  });

  test("URL encodes the queried name and requests AAAA", async () => {
    let seenUrl = "";
    const stub = (async (url: string) => {
      seenUrl = url;
      return { ok: true, status: 200, json: async () => ({ Status: 0, Answer: [] }) };
    }) as unknown as typeof fetch;
    const resolve = cloudflareDoH(stub);
    expect(await resolve("nas6.example.com")).toEqual([]); // empty answer resolves; discoverPort judges it
    expect(seenUrl).toBe("https://cloudflare-dns.com/dns-query?name=nas6.example.com&type=AAAA");
  });
});

describe("discoverPort", () => {
  test("single valid IP4P record yields its port", async () => {
    const port = await discoverPort("nas6.example.com", resolverAnswer([{ type: 28, data: VALID_IP4P }]));
    expect(port).toBe(8080);
  });

  test("empty answer fails without guessing", async () => {
    await expect(discoverPort("nas6.example.com", resolverAnswer([]))).rejects.toMatchObject({
      name: "DiscoveryError",
      message: expect.stringContaining("no AAAA record"),
    });
  });

  test("plain AAAA (non-IP4P) fails", async () => {
    await expect(
      discoverPort("nas6.example.com", resolverAnswer([{ type: 28, data: "2001:db8::1" }])),
    ).rejects.toMatchObject({ name: "DiscoveryError", message: expect.stringContaining("non-IP4P") });
  });

  test("ambiguous ports fail", async () => {
    await expect(
      discoverPort(
        "nas6.example.com",
        resolverAnswer([
          { type: 28, data: VALID_IP4P },
          { type: 28, data: OTHER_PORT_IP4P },
        ]),
      ),
    ).rejects.toMatchObject({ name: "DiscoveryError", message: expect.stringContaining("ambiguous") });
  });

  test("A records are ignored; AAAA-only drives the result", async () => {
    const port = await discoverPort(
      "nas6.example.com",
      resolverAnswer([
        { type: 1, data: "1.2.3.4" },
        { type: 28, data: VALID_IP4P },
      ]),
    );
    expect(port).toBe(8080);
  });
});
