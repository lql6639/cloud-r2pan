/**
 * 虚拟目录（文件夹）公共工具
 *
 * 本系统的「文件夹」不是独立实体，而是 files.name 里的相对路径前缀：
 *   上传 home-image/background1.jpg → 该文件属于目录 "home-image"
 * 这样无需额外的目录表，也天然支持多层嵌套；分享/下载时按前缀聚合即可。
 */

import type { Env } from "./types";

/** 目录 MIME 标记（不走在线预览、下载按 zip 处理） */
export const FOLDER_MIME = "application/x-directory";

/** 目录相对路径 → 文件名前缀（统一补一个结尾斜杠，去掉首尾多余斜杠） */
export function folderPrefix(path: string): string {
  const p = String(path || "").replace(/^\/+|\/+$/g, "");
  return p ? p + "/" : "";
}

/**
 * 目录 → GLOB 模式（用于走 name 索引的前缀查询）
 * 把 GLOB 的特殊字符 `* ? [` 用字符类转义，保证 `a*b` 这种目录名不会被当成通配符。
 */
export function folderGlob(folderPath: string): string {
  const p = String(folderPath || "").replace(/^\/+|\/+$/g, "");
  if (!p) return "";
  const escaped = p.replace(/[\[*?]/g, (m) => `[${m}]`);
  return escaped + "/*";
}

export interface FolderFileRow {
  id: string;
  key: string;
  name: string;
  size: number;
  mime: string;
}

/** 列出某目录下的所有文件（含子目录），按路径排序 */
export async function listFolderFiles(env: Env, folderPath: string): Promise<FolderFileRow[]> {
  const glob = folderGlob(folderPath);
  if (!glob) return [];
  // 用 GLOB 'dir/*' 而不是 substr(name,1,n)=prefix —— 前者能命中 idx_files_name，
  // 文件上万时不会退化成全表扫描（GLOB 的前缀常量可被 SQLite 走索引）
  const { results } = await env.db
    .prepare("SELECT id, key, name, size, mime FROM files WHERE name GLOB ?1 ORDER BY name")
    .bind(glob)
    .all<FolderFileRow>();
  return results ?? [];
}
