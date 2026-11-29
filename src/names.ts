/**
 * 文件名/路径清洗（纯函数，无副作用，方便单测）
 *
 * 规则：
 *   - 保留 / 作为目录分隔符（文件夹上传时存相对路径 a/b/c.txt）
 *   - 逐段去控制字符、trim、单段最长 120 字符
 *   - 丢弃空段、"."、".."（防目录穿越）
 *   - 整体最长 512 字符，按整段截断（不切断 UTF-16 代理对）
 */

export const MAX_SEGMENT_LEN = 120;
export const MAX_NAME_LEN = 512;

export function sanitizeName(name: string): string {
  const segs = String(name ?? "")
    .replace(/\\/g, "/")
    .split("/")
    // eslint-disable-next-line no-control-regex
    .map((s) => s.replace(/[\u0000-\u001f\u007f]/g, "").trim().slice(0, MAX_SEGMENT_LEN))
    .filter((s) => s && s !== "." && s !== "..");

  const out: string[] = [];
  let total = 0;
  for (const s of segs) {
    if (total + s.length + 1 > MAX_NAME_LEN) break;
    out.push(s);
    total += s.length + 1;
  }
  return out.join("/") || "unnamed";
}

/** 相对路径 → WebDAV 使用的绝对虚拟路径（a/b.png → /a/b.png） */
export function virtualPathOf(name: string): string {
  return "/" + String(name ?? "").replace(/^\/+/, "");
}
