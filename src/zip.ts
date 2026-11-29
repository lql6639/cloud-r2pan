/**
 * 极简 ZIP 流式打包器（store 存储、不压缩）
 *
 * 为什么自己写：Workers 里没有可用的 zip 库，且不能把整个目录读进内存再打包。
 * 这里用「本地头 + 数据描述符（bit 3）」的方式边读边出：
 *   本地头先写 crc=0、大小=0，真实 crc/大小放在数据块之后的数据描述符里，
 *   最后再写中央目录（此时 crc 都已算完）。这样内存占用恒定在单个 chunk。
 *
 * 压缩策略：文本类文件用 deflate（CompressionStream('deflate-raw')），
 *   其余（图片/视频/压缩包等已经压过的）保持 store，避免白烧 CPU。
 *   单文件超过 DEFLATE_MAX_ENTRY 或总量过大时不压，防止 Worker CPU 超时。
 *
 * 限制：单文件/总大小必须 < 4GB（经典 ZIP 上限，不做 zip64）。
 */

export interface ZipEntrySource {
  /** 存储后端对象 key */
  key: string;
  /** ZIP 内路径，用 / 分隔（如 src/index.ts） */
  name: string;
  /** 原始字节大小 */
  size: number;
}

/** 经典 ZIP 单条目/总大小上限 */
export const ZIP_MAX_BYTES = 0xffffffff;

/** 单条目压缩上限：超过就直接存，避免一次 deflate 吃掉太多 CPU */
const DEFLATE_MAX_ENTRY = 32 * 1024 * 1024;

/** 值得压缩的扩展名（文本/源码类） */
const COMPRESSIBLE_EXT = new Set([
  "txt", "md", "markdown", "json", "jsonc", "js", "mjs", "cjs", "ts", "tsx", "jsx",
  "css", "scss", "less", "html", "htm", "xml", "svg", "yml", "yaml", "toml", "ini",
  "csv", "tsv", "log", "sql", "sh", "bash", "zsh", "py", "rb", "go", "rs", "java",
  "c", "h", "cpp", "hpp", "cs", "php", "lua", "vue", "svelte", "gitignore", "env",
]);

/** 该条目是否值得 deflate */
export function shouldCompress(name: string, size: number): boolean {
  if (typeof CompressionStream === "undefined") return false;   // 运行时不支持就退回 store
  if (size <= 512 || size > DEFLATE_MAX_ENTRY) return false;    // 太小不值得，太大怕超 CPU
  const base = name.split("/").pop() || name;
  const dot = base.lastIndexOf(".");
  const ext = dot >= 0 ? base.slice(dot + 1).toLowerCase() : base.toLowerCase();
  return COMPRESSIBLE_EXT.has(ext);
}

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[i] = c >>> 0;
  }
  return t;
})();

/** 增量 CRC32：state 初值 0xffffffff，结束时再 ^0xffffffff */
function crc32Update(state: number, buf: Uint8Array): number {
  let c = state;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return c >>> 0;
}

/** DOS 时间戳：固定为 1980-01-01 00:00（打包时间不影响解压） */
const DOS_DATE = 0x0021;

function makeLocalHeader(name: Uint8Array, method: number): Uint8Array {
  const h = new Uint8Array(30 + name.length);
  const v = new DataView(h.buffer);
  v.setUint32(0, 0x04034b50, true); // 本地文件头签名
  v.setUint16(4, 20, true);         // 解压所需版本
  v.setUint16(6, 0x0808, true);     // bit3=数据描述符, bit11=UTF-8 文件名
  v.setUint16(8, method, true);     // 压缩方法 0=store / 8=deflate
  v.setUint16(10, 0, true);         // 时间
  v.setUint16(12, DOS_DATE, true);  // 日期
  v.setUint32(14, 0, true);         // crc（稍后由数据描述符给出）
  v.setUint32(18, 0, true);         // 压缩后大小
  v.setUint32(22, 0, true);         // 原始大小
  v.setUint16(26, name.length, true);
  v.setUint16(28, 0, true);         // extra 长度
  h.set(name, 30);
  return h;
}

function makeDataDescriptor(crc: number, compSize: number, uncompSize: number): Uint8Array {
  const h = new Uint8Array(16);
  const v = new DataView(h.buffer);
  v.setUint32(0, 0x08074b50, true); // 描述符签名
  v.setUint32(4, crc, true);
  v.setUint32(8, compSize, true);
  v.setUint32(12, uncompSize, true);
  return h;
}

function makeCentralHeader(
  name: Uint8Array,
  method: number,
  crc: number,
  compSize: number,
  uncompSize: number,
  localOffset: number
): Uint8Array {
  const h = new Uint8Array(46 + name.length);
  const v = new DataView(h.buffer);
  v.setUint32(0, 0x02014b50, true); // 中央目录签名
  v.setUint16(4, 20, true);         // 创建版本
  v.setUint16(6, 20, true);         // 解压所需版本
  v.setUint16(8, 0x0808, true);
  v.setUint16(10, method, true);    // 压缩方法
  v.setUint16(12, 0, true);
  v.setUint16(14, DOS_DATE, true);
  v.setUint32(16, crc, true);
  v.setUint32(20, compSize, true);
  v.setUint32(24, uncompSize, true);
  v.setUint16(28, name.length, true);
  v.setUint16(30, 0, true);         // extra
  v.setUint16(32, 0, true);         // comment
  v.setUint16(34, 0, true);         // 起始磁盘
  v.setUint16(36, 0, true);         // 内部属性
  v.setUint32(38, 0, true);         // 外部属性
  v.setUint32(42, localOffset, true);
  h.set(name, 46);
  return h;
}

function makeEocd(count: number, cdSize: number, cdOffset: number): Uint8Array {
  const h = new Uint8Array(22);
  const v = new DataView(h.buffer);
  v.setUint32(0, 0x06054b50, true); // EOCD 签名
  v.setUint16(4, 0, true);
  v.setUint16(6, 0, true);
  v.setUint16(8, count, true);
  v.setUint16(10, count, true);
  v.setUint32(12, cdSize, true);
  v.setUint32(16, cdOffset, true);
  v.setUint16(20, 0, true);
  return h;
}

/**
 * 生成 ZIP 流。
 * @param entries    打包清单（顺序即 ZIP 内顺序）
 * @param open       打开存储对象，返回可读流；返回 null 表示该文件已丢失（跳过，不中断整体）
 */
export function createZipStream(
  entries: ZipEntrySource[],
  open: (key: string) => Promise<ReadableStream<Uint8Array> | null>
): ReadableStream<Uint8Array> {
  const encoder = new TextEncoder();
  const central: Uint8Array[] = [];
  let offset = 0;
  let cdSize = 0;
  let count = 0;

  async function* gen(): AsyncGenerator<Uint8Array> {
    for (const e of entries) {
      let body: ReadableStream<Uint8Array> | null = null;
      try {
        body = await open(e.key);
      } catch {
        body = null;
      }
      if (!body) continue; // 源对象缺失：跳过该条目，避免写出半截数据

      const nameBytes = encoder.encode(e.name);
      const localOffset = offset;
      const method = shouldCompress(e.name, e.size) ? 8 : 0;
      const head = makeLocalHeader(nameBytes, method);
      offset += head.length;
      yield head;

      let crc = 0xffffffff;
      let uncomp = 0;
      let comp = 0;

      if (method === 8) {
        // 边读边算 CRC（对原始数据）再喂给 deflate-raw
        const meter = new TransformStream<Uint8Array, Uint8Array>({
          transform(chunk, controller) {
            crc = crc32Update(crc, chunk);
            uncomp += chunk.byteLength;
            controller.enqueue(chunk);
          },
        });
        const reader = body.pipeThrough(meter).pipeThrough(new CompressionStream("deflate-raw")).getReader();
        for (;;) {
          const { value, done } = await reader.read();
          if (done) break;
          if (!value || !value.length) continue;
          comp += value.byteLength;
          offset += value.byteLength;
          yield value;
        }
      } else {
        const reader = body.getReader();
        for (;;) {
          const { value, done } = await reader.read();
          if (done) break;
          if (!value || !value.length) continue;
          crc = crc32Update(crc, value);
          uncomp += value.byteLength;
          offset += value.byteLength;
          yield value;
        }
        comp = uncomp;
      }

      const finalCrc = (crc ^ 0xffffffff) >>> 0;
      const dd = makeDataDescriptor(finalCrc, comp, uncomp);
      offset += dd.length;
      yield dd;

      const chead = makeCentralHeader(nameBytes, method, finalCrc, comp, uncomp, localOffset);
      central.push(chead);
      cdSize += chead.length;
      count++;
    }

    const cdOffset = offset;
    for (const c of central) yield c;
    yield makeEocd(count, cdSize, cdOffset);
  }

  const iter = gen();
  return new ReadableStream<Uint8Array>({
    async pull(controller) {
      try {
        const { value, done } = await iter.next();
        if (done) controller.close();
        else controller.enqueue(value);
      } catch (err) {
        controller.error(err);
      }
    },
  });
}
