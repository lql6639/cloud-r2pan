import { test } from "node:test";
import assert from "node:assert/strict";
import { crc32, inflateRawSync } from "node:zlib";
import { createZipStream, shouldCompress } from "../src/zip.ts";

const enc = new TextEncoder();

/** 把若干字节流拼成完整 zip buffer */
async function buildZip(files: { key: string; name: string; data: string }[]): Promise<Uint8Array> {
  const byKey = new Map(files.map((f) => [f.key, enc.encode(f.data)]));
  const stream = createZipStream(
    files.map((f) => ({ key: f.key, name: f.name, size: byKey.get(f.key)!.byteLength })),
    async (key) => {
      const data = byKey.get(key);
      if (!data) return null;
      return new ReadableStream<Uint8Array>({
        start(c) {
          // 故意拆成两段，验证跨 chunk 的 CRC 累加
          const mid = Math.floor(data.length / 2);
          if (mid > 0) c.enqueue(data.subarray(0, mid));
          c.enqueue(data.subarray(mid));
          c.close();
        },
      });
    }
  );

  const chunks: Uint8Array[] = [];
  for await (const chunk of stream as unknown as AsyncIterable<Uint8Array>) chunks.push(chunk);
  const total = chunks.reduce((n, c) => n + c.byteLength, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return out;
}

function u16(b: Uint8Array, i: number) {
  return b[i] | (b[i + 1] << 8);
}
function u32(b: Uint8Array, i: number) {
  return (b[i] | (b[i + 1] << 8) | (b[i + 2] << 16) | (b[i + 3] << 24)) >>> 0;
}

test("zip: 结构完整且 CRC 正确", async () => {
  const files = [
    { key: "k1", name: "README.md", data: "hello world" },
    { key: "k2", name: "src/a.js", data: "console.log(1)" },
  ];
  const zip = await buildZip(files);

  // EOCD 在末尾（无注释）
  const eocd = zip.length - 22;
  assert.equal(u32(zip, eocd), 0x06054b50, "EOCD 签名");
  assert.equal(u16(zip, eocd + 10), files.length, "中央目录条目数");

  const cdSize = u32(zip, eocd + 12);
  const cdOffset = u32(zip, eocd + 16);
  assert.equal(cdOffset + cdSize, eocd, "中央目录应紧邻 EOCD");

  // 逐条比对中央目录里的文件名与 CRC
  let p = cdOffset;
  for (const f of files) {
    assert.equal(u32(zip, p), 0x02014b50, "中央目录签名");
    const crc = u32(zip, p + 16);
    const size = u32(zip, p + 24);
    const nameLen = u16(zip, p + 28);
    const name = new TextDecoder().decode(zip.subarray(p + 46, p + 46 + nameLen));
    assert.equal(name, f.name, "条目名");
    assert.equal(size, enc.encode(f.data).byteLength, "条目大小");
    assert.equal(crc, crc32(enc.encode(f.data)) >>> 0, "CRC32 与 zlib.crc32 一致");
    p += 46 + nameLen + u16(zip, p + 30) + u16(zip, p + 32);
  }
});

test("zip: 本地头使用数据描述符（流式写入）", async () => {
  const zip = await buildZip([{ key: "k", name: "a.txt", data: "abc" }]);
  assert.equal(u32(zip, 0), 0x04034b50, "本地文件头签名");
  const flags = u16(zip, 6);
  assert.ok((flags & 0x0008) !== 0, "bit3 数据描述符");
  assert.ok((flags & 0x0800) !== 0, "bit11 UTF-8 文件名");
});

test("zip: 源文件缺失时跳过该条目而不是写坏包", async () => {
  const files = [
    { key: "ok", name: "a.txt", data: "aaa" },
    { key: "gone", name: "b.txt", data: "" },
  ];
  const byKey = new Map([["ok", enc.encode("aaa")]]); // gone 故意不存在
  const stream = createZipStream(
    files.map((f) => ({ key: f.key, name: f.name, size: 3 })),
    async (key) => {
      const d = byKey.get(key);
      return d ? new ReadableStream({ start: (c) => { c.enqueue(d); c.close(); } }) : null;
    }
  );
  const chunks: Uint8Array[] = [];
  for await (const c of stream as unknown as AsyncIterable<Uint8Array>) chunks.push(c);
  const zip = new Uint8Array(chunks.reduce((n, c) => n + c.byteLength, 0));
  let off = 0;
  for (const c of chunks) { zip.set(c, off); off += c.byteLength; }

  const eocd = zip.length - 22;
  assert.equal(u16(zip, eocd + 10), 1, "只剩 1 个条目");
});

test("zip: 文本类走 deflate 且能还原", async () => {
  const text = "hello world\n".repeat(400); // 约 4.8KB 可压缩内容
  const zip = await buildZip([{ key: "k", name: "notes.txt", data: text }]);

  const nameLen = u16(zip, 26);
  const dataStart = 30 + nameLen;
  const cdOffset = u32(zip, zip.length - 22 + 16);
  assert.equal(u16(zip, cdOffset + 10), 8, "中央目录 method 应为 8(deflate)");

  const compSize = u32(zip, cdOffset + 20);
  const uncompSize = u32(zip, cdOffset + 24);
  assert.equal(uncompSize, enc.encode(text).byteLength, "原始大小");
  assert.ok(compSize < uncompSize, "压缩后应更小");

  const raw = inflateRawSync(Buffer.from(zip.subarray(dataStart, dataStart + compSize)));
  assert.equal(raw.toString("utf8"), text, "解压结果应与原文一致");
});

test("zip: 已压缩类型保持 store", async () => {
  const zip = await buildZip([{ key: "k", name: "photo.png", data: "x".repeat(4096) }]);
  const cdOffset = u32(zip, zip.length - 22 + 16);
  assert.equal(u16(zip, cdOffset + 10), 0, "png 应 store");
  assert.equal(u32(zip, cdOffset + 20), u32(zip, cdOffset + 24), "store 时两个大小相等");
});

test("shouldCompress: 体积与类型门槛", () => {
  assert.equal(shouldCompress("a.md", 4096), true);
  assert.equal(shouldCompress("src/a.ts", 4096), true);
  assert.equal(shouldCompress("a.png", 4096), false);
  assert.equal(shouldCompress("a.txt", 100), false);              // 太小不值得
  assert.equal(shouldCompress("a.txt", 100 * 1024 * 1024), false); // 太大怕超 CPU
});
